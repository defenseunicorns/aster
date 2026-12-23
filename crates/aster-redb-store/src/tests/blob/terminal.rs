use super::*;

#[test]
fn terminal_open_rejects_before_touching_unmarked_depot_artifacts() {
    let root = BlobTestRoot::new("terminal-gate");
    let services = blob_services(0x77);
    let mut store = Store::open_for_mission(&root.database, services.authority).expect("store");
    drop(store.blob_depot().expect("create fixed depot"));
    let orphan = root.depot().join(".aster-blob-tmp-terminal-proof");
    let orphan_bytes = b"unmarked ciphertext remains outside terminal reopen";
    std::fs::write(&orphan, orphan_bytes).expect("write orphan");
    let intent = ZeroizationIntent::new(
        b"mission bundle descriptor".to_vec(),
        b"carrier identity descriptor".to_vec(),
    )
    .expect("zeroization intent");
    store.begin_zeroization(&intent).expect("terminal marker");
    drop(store);

    assert!(matches!(
        Store::open_for_mission(&root.database, services.authority),
        Err(StoreError::StoreZeroized(
            StoreZeroizationState::CleanupPending
        ))
    ));
    assert_eq!(
        std::fs::read(&orphan).expect("terminal orphan preserved"),
        orphan_bytes,
        "terminal gate must run before depot scan or cleanup"
    );
}

#[test]
fn terminal_entry_closes_new_and_already_held_blob_depot_io_before_mutation() {
    let public_root = BlobTestRoot::new("terminal-depot-public-gate");
    let public_services = blob_services(0xb4);
    let mut public_store =
        Store::open_for_mission(&public_root.database, public_services.authority)
            .expect("public terminal store");
    drop(public_store.blob_depot().expect("initial depot adapter"));
    let before_terminal = depot_file_snapshot(&public_root.depot());
    let intent = ZeroizationIntent::new(
        b"terminal depot mission descriptor".to_vec(),
        b"terminal depot identity descriptor".to_vec(),
    )
    .expect("terminal intent");
    public_store
        .begin_zeroization(&intent)
        .expect("terminal entry");
    assert!(matches!(
        public_store.blob_depot(),
        Err(StoreError::StoreZeroized(
            StoreZeroizationState::CleanupPending
        ))
    ));
    assert_eq!(depot_file_snapshot(&public_root.depot()), before_terminal);

    let held_root = BlobTestRoot::new("terminal-depot-held-gate");
    let held_services = blob_services(0xb5);
    let held_store = Store::open_for_mission(&held_root.database, held_services.authority)
        .expect("held adapter store");
    let prepared = prepared_blob(b"held adapter gate");
    let mut held = held_store.blob_depot().expect("held adapter");
    let before_files = depot_file_snapshot(&held_root.depot());
    let before_rows = {
        let read = held_store.database.begin_read().expect("held gate read");
        (
            read.open_table(BLOB_IMPORTS)
                .expect("imports")
                .len()
                .expect("import rows"),
            read.open_table(BLOB_CHUNKS)
                .expect("chunks")
                .len()
                .expect("chunk rows"),
        )
    };
    held_store.live.store(false, Ordering::SeqCst);
    assert!(matches!(
        CoreBlobStore::plaintext_digest(&mut held, prepared.id(), 0),
        Err(StoreError::StoreZeroized(
            StoreZeroizationState::CleanupPending
        ))
    ));
    assert!(matches!(
        CoreBlobStore::put_plaintext_digest(&mut held, prepared.id(), 0, [0x55; 32]),
        Err(StoreError::StoreZeroized(
            StoreZeroizationState::CleanupPending
        ))
    ));
    let after_rows = {
        let read = held_store.database.begin_read().expect("held gate reread");
        (
            read.open_table(BLOB_IMPORTS)
                .expect("imports")
                .len()
                .expect("import rows"),
            read.open_table(BLOB_CHUNKS)
                .expect("chunks")
                .len()
                .expect("chunk rows"),
        )
    };
    assert_eq!(after_rows, before_rows);
    assert_eq!(depot_file_snapshot(&held_root.depot()), before_files);
    held_store.live.store(true, Ordering::SeqCst);
    drop(held);
}
