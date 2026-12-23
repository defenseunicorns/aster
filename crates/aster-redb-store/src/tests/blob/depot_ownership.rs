use super::*;

#[test]
fn depot_owner_staging_recovers_every_durable_first_install_boundary() {
    let services = blob_services(0xa0);
    let authority = services.authority;
    drop(services);
    for (index, point) in [
        depot::DepotFaultPoint::OwnerStagingCreated,
        depot::DepotFaultPoint::OwnerTempCreated,
        depot::DepotFaultPoint::OwnerTempPartiallyWritten,
        depot::DepotFaultPoint::OwnerTempSynced,
        depot::DepotFaultPoint::OwnerMarkerRenamed,
        depot::DepotFaultPoint::OwnerMarkerDirectorySynced,
        depot::DepotFaultPoint::OwnerRootSynced,
        depot::DepotFaultPoint::OwnerRenamed,
        depot::DepotFaultPoint::OwnerDirectorySynced,
    ]
    .into_iter()
    .enumerate()
    {
        let root = BlobTestRoot::new(&format!("owner-crash-{index}"));
        let store = Store::open_for_mission(&root.database, authority).expect("empty store");
        depot::inject_test_fault(&root.path, point);
        assert!(store.blob_depot().is_err(), "fault {point:?} must fire");
        drop(store);
        let reopened = Store::open_for_mission(&root.database, authority)
            .expect("reopen interrupted owner election");
        drop(reopened.blob_depot().expect("same-DB owner-election retry"));
        assert_eq!(
            reopened.blob_stats().expect("owner-election retry stats"),
            BlobStoreStats::default()
        );
        let marker = root.depot().join(".aster-store-owner-v1");
        assert_eq!(std::fs::metadata(&marker).expect("owner marker").len(), 72);
        assert!(
            std::fs::read_dir(&root.path)
                .expect("state root")
                .map(|entry| entry.expect("state entry").file_name())
                .all(|name| !name
                    .to_string_lossy()
                    .starts_with(".aster-blob-depot-pending-v1-")),
            "successful retry must publish, not strand, its pending directory"
        );
    }
}

#[test]
fn distinct_same_parent_stores_elect_one_depot_without_mutating_the_loser() {
    let root = BlobTestRoot::new("same-parent-election");
    let second_path = root.path.join("second.redb");
    let services = blob_services(0xb1);
    let first = Store::open_for_mission(&root.database, services.authority).expect("first store");
    let second = Store::open_for_mission(&second_path, services.authority).expect("second store");
    let first_database_before = file_digest(&root.database);
    let second_database_before = file_digest(&second_path);
    let barrier = std::sync::Barrier::new(3);
    let (first_result, second_result) = std::thread::scope(|scope| {
        let first_thread = scope.spawn(|| {
            barrier.wait();
            first.blob_depot().map(drop)
        });
        let second_thread = scope.spawn(|| {
            barrier.wait();
            second.blob_depot().map(drop)
        });
        barrier.wait();
        (
            first_thread.join().expect("first election thread"),
            second_thread.join().expect("second election thread"),
        )
    });
    assert_ne!(first_result.is_ok(), second_result.is_ok());
    let marker = root.depot().join(".aster-store-owner-v1");
    let marker_before = std::fs::read(&marker).expect("winner marker");
    let (winner, loser, loser_database, loser_before) = if first_result.is_ok() {
        (&first, &second, &second_path, second_database_before)
    } else {
        (&second, &first, &root.database, first_database_before)
    };
    drop(winner.blob_depot().expect("winner retry"));
    let loser_error = match loser.blob_depot() {
        Err(error) => error,
        Ok(_) => panic!("loser must fail closed"),
    };
    assert_depot_integrity(&loser_error);
    assert_eq!(
        std::fs::read(&marker).expect("unchanged winner marker"),
        marker_before
    );
    assert_eq!(file_digest(loser_database), loser_before);
    assert_eq!(
        winner.blob_stats().expect("winner empty stats"),
        BlobStoreStats::default()
    );
}

#[test]
fn malformed_owner_marker_and_same_path_replacement_fail_without_repair() {
    let malformed = BlobTestRoot::new("owner-marker-malformed");
    let services = blob_services(0xb2);
    let store =
        Store::open_for_mission(&malformed.database, services.authority).expect("marker store");
    drop(store.blob_depot().expect("create marker"));
    drop(store);
    let marker = malformed.depot().join(".aster-store-owner-v1");
    std::fs::write(&marker, b"truncated-owner-marker").expect("truncate marker");
    let corrupted = depot_file_snapshot(&malformed.depot());
    assert_depot_integrity(
        &Store::inspect_existing(&malformed.database).expect_err("inspect malformed marker"),
    );
    let reopen_error = match Store::open_for_mission(&malformed.database, services.authority) {
        Err(error) => error,
        Ok(_) => panic!("reopen malformed marker must fail"),
    };
    assert_depot_integrity(&reopen_error);
    assert_eq!(depot_file_snapshot(&malformed.depot()), corrupted);

    #[cfg(unix)]
    {
        let replaced = BlobTestRoot::new("owner-same-path-replacement");
        let replacement_services = blob_services(0xb3);
        let live = Store::open_for_mission(&replaced.database, replacement_services.authority)
            .expect("live original");
        drop(live.blob_depot().expect("bind original depot"));
        let before = depot_file_snapshot(&replaced.depot());
        let parked = replaced.path.join("parked.redb");
        std::fs::rename(&replaced.database, &parked).expect("park original backing");
        assert!(
            Store::open_for_mission(&replaced.database, replacement_services.authority).is_err()
        );
        assert_eq!(depot_file_snapshot(&replaced.depot()), before);
        drop(live);
    }
}

#[test]
fn owner_binding_migration_is_empty_only_and_partial_or_relocated_state_fails_closed() {
    let services = blob_services(0xb6);
    let empty = BlobTestRoot::new("owner-binding-empty-migration");
    drop(
        Store::open_for_mission(&empty.database, services.authority).expect("empty binding store"),
    );
    {
        let database = Database::open(&empty.database).expect("raw empty binding database");
        let write = database.begin_write().expect("remove empty binding");
        let mut depot = write
            .open_table(BLOB_DEPOT_METADATA)
            .expect("depot metadata");
        for field in depot_owner_binding_fields() {
            depot.remove(field).expect("remove owner binding field");
        }
        drop(depot);
        write.commit().expect("commit absent owner binding");
    }
    assert!(Store::inspect_existing(&empty.database).is_err());
    drop(
        Store::open_for_mission(&empty.database, services.authority)
            .expect("canonical empty binding migration"),
    );
    Store::inspect_existing(&empty.database).expect("inspect migrated binding");

    let partial = BlobTestRoot::new("owner-binding-partial");
    drop(
        Store::open_for_mission(&partial.database, services.authority)
            .expect("partial binding base"),
    );
    {
        let database = Database::open(&partial.database).expect("raw partial database");
        let write = database.begin_write().expect("partial binding write");
        write
            .open_table(BLOB_DEPOT_METADATA)
            .expect("depot metadata")
            .remove(DEPOT_OWNER_BINDING_3)
            .expect("remove one binding field");
        write.commit().expect("commit partial binding");
    }
    assert!(Store::inspect_existing(&partial.database).is_err());
    assert!(Store::open_for_mission(&partial.database, services.authority).is_err());

    let copied = empty.path.join("copied.redb");
    std::fs::copy(&empty.database, &copied).expect("copy canonical empty database");
    assert!(Store::inspect_existing(&copied).is_err());
    assert!(Store::open_for_mission(&copied, services.authority).is_err());
    Store::inspect_existing(&empty.database).expect("original binding remains valid");

    let rooted = BlobTestRoot::new("owner-binding-empty-root-present");
    let rooted_store = Store::open_for_mission(&rooted.database, services.authority)
        .expect("empty rooted binding store");
    drop(
        rooted_store
            .blob_depot()
            .expect("bind empty physical depot"),
    );
    drop(rooted_store);
    {
        let database = Database::open(&rooted.database).expect("raw rooted database");
        let write = database.begin_write().expect("remove rooted binding");
        let mut depot = write
            .open_table(BLOB_DEPOT_METADATA)
            .expect("depot metadata");
        for field in depot_owner_binding_fields() {
            depot.remove(field).expect("remove rooted binding field");
        }
        drop(depot);
        write.commit().expect("commit rooted missing binding");
    }
    let database_before = blob_database_digest(&rooted.database);
    let depot_before = depot_file_snapshot(&rooted.depot());
    assert!(Store::inspect_existing(&rooted.database).is_err());
    assert!(Store::open_for_mission(&rooted.database, services.authority).is_err());
    assert_eq!(blob_database_digest(&rooted.database), database_before);
    assert_eq!(depot_file_snapshot(&rooted.depot()), depot_before);
}

#[test]
fn depot_owner_token_migration_is_rootless_empty_and_all_or_nothing() {
    let services = blob_services(0xbb);
    let remove_all_owner_fields = |path: &Path| {
        let database = Database::open(path).expect("raw owner-token database");
        let write = database.begin_write().expect("owner-token removal write");
        let mut depot = write
            .open_table(BLOB_DEPOT_METADATA)
            .expect("depot metadata");
        for field in depot_owner_token_fields() {
            depot.remove(field).expect("remove owner-token field");
        }
        for field in depot_owner_binding_fields() {
            depot.remove(field).expect("remove owner-binding field");
        }
        drop(depot);
        write.commit().expect("commit owner-token removal");
    };

    let migratable = BlobTestRoot::new("owner-token-empty-migration");
    drop(
        Store::open_for_mission(&migratable.database, services.authority)
            .expect("owner-token migration base"),
    );
    remove_all_owner_fields(&migratable.database);
    assert!(Store::inspect_existing(&migratable.database).is_err());
    drop(
        Store::open_for_mission(&migratable.database, services.authority)
            .expect("migrate exact empty pre-token schema"),
    );
    Store::inspect_existing(&migratable.database).expect("inspect migrated owner token");
    {
        let database = redb::Builder::new()
            .open_read_only(&migratable.database)
            .expect("read migrated owner token");
        let read = database.begin_read().expect("owner-token read transaction");
        assert_ne!(
            depot::depot_owner_token_read(&read).expect("canonical migrated owner token"),
            [0; 32]
        );
        let depot = read
            .open_table(BLOB_DEPOT_METADATA)
            .expect("migrated depot metadata");
        for field in depot_owner_binding_fields() {
            assert!(
                depot
                    .get(field)
                    .expect("migrated owner binding read")
                    .is_some()
            );
        }
    }

    let partial = BlobTestRoot::new("owner-token-partial");
    drop(
        Store::open_for_mission(&partial.database, services.authority)
            .expect("partial owner-token base"),
    );
    {
        let database = Database::open(&partial.database).expect("raw partial-token database");
        let write = database.begin_write().expect("partial-token removal write");
        write
            .open_table(BLOB_DEPOT_METADATA)
            .expect("depot metadata")
            .remove(DEPOT_OWNER_TOKEN_3)
            .expect("remove one owner-token field");
        write.commit().expect("commit partial owner token");
    }
    let partial_before = blob_database_digest(&partial.database);
    assert!(Store::inspect_existing(&partial.database).is_err());
    assert!(Store::open_for_mission(&partial.database, services.authority).is_err());
    assert_eq!(blob_database_digest(&partial.database), partial_before);
    assert!(!partial.depot().exists());

    for (name, table) in [
        ("publication", BLOB_PUBLICATIONS),
        ("import", BLOB_IMPORTS),
        ("chunk", BLOB_CHUNKS),
    ] {
        let populated = BlobTestRoot::new(&format!("owner-token-populated-{name}"));
        drop(
            Store::open_for_mission(&populated.database, services.authority)
                .expect("populated owner-token base"),
        );
        remove_all_owner_fields(&populated.database);
        {
            let database =
                Database::open(&populated.database).expect("raw populated owner-token database");
            let write = database.begin_write().expect("populated owner-token write");
            write
                .open_table(table)
                .expect("Blob row table")
                .insert(b"unattributed".as_slice(), b"row".as_slice())
                .expect("insert unattributed Blob row");
            write.commit().expect("commit unattributed Blob row");
        }
        let before = blob_database_digest(&populated.database);
        assert!(Store::inspect_existing(&populated.database).is_err());
        assert!(Store::open_for_mission(&populated.database, services.authority).is_err());
        assert_eq!(blob_database_digest(&populated.database), before);
        assert!(!populated.depot().exists());
    }

    let counted = BlobTestRoot::new("owner-token-nonzero-counter");
    drop(
        Store::open_for_mission(&counted.database, services.authority)
            .expect("counter owner-token base"),
    );
    remove_all_owner_fields(&counted.database);
    {
        let database = Database::open(&counted.database).expect("raw counter database");
        let write = database.begin_write().expect("counter corruption write");
        write
            .open_table(METADATA)
            .expect("global metadata")
            .insert(BLOB_ITEM_COUNT, 1)
            .expect("insert nonzero Blob counter");
        write.commit().expect("commit nonzero Blob counter");
    }
    let counted_before = blob_database_digest(&counted.database);
    assert!(Store::inspect_existing(&counted.database).is_err());
    assert!(Store::open_for_mission(&counted.database, services.authority).is_err());
    assert_eq!(blob_database_digest(&counted.database), counted_before);
    assert!(!counted.depot().exists());

    let rooted = BlobTestRoot::new("owner-token-root-present");
    let rooted_store = Store::open_for_mission(&rooted.database, services.authority)
        .expect("rooted owner-token base");
    drop(
        rooted_store
            .blob_depot()
            .expect("create attributed depot root"),
    );
    drop(rooted_store);
    remove_all_owner_fields(&rooted.database);
    let rooted_database_before = blob_database_digest(&rooted.database);
    let rooted_depot_before = depot_file_snapshot(&rooted.depot());
    assert!(Store::inspect_existing(&rooted.database).is_err());
    assert!(Store::open_for_mission(&rooted.database, services.authority).is_err());
    assert_eq!(
        blob_database_digest(&rooted.database),
        rooted_database_before
    );
    assert_eq!(depot_file_snapshot(&rooted.depot()), rooted_depot_before);
}

#[test]
fn populated_owner_marker_or_root_loss_never_recreates_or_repairs() {
    for remove_root in [false, true] {
        let root = BlobTestRoot::new(if remove_root {
            "populated-root-loss"
        } else {
            "populated-marker-loss"
        });
        let mut services = blob_services(if remove_root { 0xb7 } else { 0xb8 });
        let plaintext = b"owner loss must not repair".to_vec();
        let prepared = prepared_blob(&plaintext);
        let store =
            Store::open_for_mission(&root.database, services.authority).expect("owner store");
        publish_blob(
            &store,
            &mut services,
            &prepared,
            &plaintext,
            1,
            b"owner-loss-publication",
        );
        let stats = store.blob_stats().expect("owner loss stats");
        drop(store);
        if remove_root {
            std::fs::remove_dir_all(root.depot()).expect("remove populated depot root");
        } else {
            std::fs::remove_file(root.depot().join(".aster-store-owner-v1"))
                .expect("remove populated owner marker");
        }
        let database_before = blob_database_digest(&root.database);
        let depot_before = depot_file_snapshot(&root.depot());
        assert!(Store::inspect_existing(&root.database).is_err());
        assert!(Store::open_for_mission(&root.database, services.authority).is_err());
        assert_eq!(blob_database_digest(&root.database), database_before);
        assert_eq!(depot_file_snapshot(&root.depot()), depot_before);
        assert_eq!(stats.publications, 1);
    }

    let populated = BlobTestRoot::new("populated-prebinding-rejected");
    let mut populated_services = blob_services(0xb9);
    let plaintext = b"populated binding removal".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&populated.database, populated_services.authority)
        .expect("populated binding store");
    publish_blob(
        &store,
        &mut populated_services,
        &prepared,
        &plaintext,
        1,
        b"populated-binding-publication",
    );
    drop(store);
    {
        let database = Database::open(&populated.database).expect("raw populated binding");
        let write = database.begin_write().expect("remove populated binding");
        let mut depot = write
            .open_table(BLOB_DEPOT_METADATA)
            .expect("depot metadata");
        for field in depot_owner_binding_fields() {
            depot.remove(field).expect("remove populated binding field");
        }
        drop(depot);
        write.commit().expect("commit populated missing binding");
    }
    let files_before = depot_file_snapshot(&populated.depot());
    assert!(Store::inspect_existing(&populated.database).is_err());
    assert!(Store::open_for_mission(&populated.database, populated_services.authority).is_err());
    assert_eq!(depot_file_snapshot(&populated.depot()), files_before);
}
