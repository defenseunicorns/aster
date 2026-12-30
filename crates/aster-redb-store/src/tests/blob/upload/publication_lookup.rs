use super::*;

fn publication_lookup_is_present(store: &Store, publication_id: BlobPublicationStreamId) -> bool {
    store
        .resume_blob_upload_by_publication_id(publication_id)
        .unwrap()
        .is_some()
}

fn publication_lookup_scans(store: &Store) -> u64 {
    store.blob_upload_publication_scans.load(Ordering::Relaxed)
}

#[test]
fn publication_lookup_scans_once_then_uses_direct_reads() {
    let fixture = fixture("publication-lookup-cache", 0x18, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"lookup-cache", 4096);
    let (_, _, open) = reserve_profile5(&fixture, &request);
    let publication_id = open.open().stream_id();

    assert!(publication_lookup_is_present(
        &fixture.store,
        publication_id
    ));
    assert!(publication_lookup_is_present(
        &fixture.store,
        publication_id
    ));
    assert_eq!(publication_lookup_scans(&fixture.store), 1);
}

#[test]
fn missing_publication_lookup_does_not_repeat_the_scan() {
    let fixture = fixture(
        "missing-publication-lookup-cache",
        0x19,
        BlobDepotLimits::DEFAULT,
    );
    let publication_id = BlobPublicationStreamId::from_bytes([0x91; 32]).unwrap();

    assert!(!publication_lookup_is_present(
        &fixture.store,
        publication_id
    ));
    assert!(!publication_lookup_is_present(
        &fixture.store,
        publication_id
    ));
    assert_eq!(publication_lookup_scans(&fixture.store), 1);
}

#[test]
fn new_upload_updates_an_initialized_publication_lookup() {
    let fixture = fixture(
        "new-upload-publication-lookup",
        0x1a,
        BlobDepotLimits::DEFAULT,
    );
    let request = request(&fixture, b"late-upload", 4096);
    let publication_id = local_blob_publication_stream_id(
        request.owner.publisher,
        request.owner.operation.as_bytes(),
    );

    assert!(!publication_lookup_is_present(
        &fixture.store,
        publication_id
    ));
    reserve_profile5(&fixture, &request);
    assert!(publication_lookup_is_present(
        &fixture.store,
        publication_id
    ));
    assert_eq!(publication_lookup_scans(&fixture.store), 1);
}

#[test]
fn publication_lookup_does_not_install_a_stale_snapshot() {
    let fixture = fixture(
        "stale-publication-lookup-cache",
        0x1b,
        BlobDepotLimits::DEFAULT,
    );
    let request = request(&fixture, b"concurrent-upload", 4096);
    let publication_id = local_blob_publication_stream_id(
        request.owner.publisher,
        request.owner.operation.as_bytes(),
    );
    let _stale_read = fixture.store.database.begin_read().unwrap();

    reserve_profile5(&fixture, &request);

    assert!(
        blob_upload_by_publication_id_read(
            &fixture.store,
            Arc::clone(&fixture.store.blob_completion_authority),
            publication_id,
        )
        .unwrap()
        .1
        .is_some()
    );
}
