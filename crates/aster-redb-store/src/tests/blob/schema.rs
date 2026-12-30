use super::*;

type StreamTableRows = Vec<(Vec<u8>, Vec<u8>)>;
type StreamOnlySnapshot = (BTreeSet<String>, Vec<StreamTableRows>);

#[test]
fn blob_schema_migrates_only_as_one_whole_absent_group() {
    let legacy = BlobTestRoot::new("whole-absent-schema");
    let services = blob_services(0x76);
    {
        let store =
            Store::open_for_mission(&legacy.database, services.authority).expect("schema base");
        drop(store);
        let database = Database::open(&legacy.database).expect("raw schema database");
        let write = database.begin_write().expect("raw schema write");
        write.delete_table(BLOB_PUBLICATIONS).expect("publications");
        write.delete_table(BLOB_BYTES).expect("bytes");
        write.delete_table(BLOB_SEMANTIC_ITEMS).expect("semantic");
        write.delete_table(BLOB_CONTENT_INDEX).expect("content");
        write
            .delete_table(BLOB_ACCEPTANCE_MARKERS)
            .expect("markers");
        write.delete_table(BLOB_OPERATIONS).expect("operations");
        write.delete_table(BLOB_UPLOADS).expect("uploads");
        write
            .delete_table(pack_lifecycle::BLOB_PROFILE5_PACKS)
            .expect("profile5 packs");
        write.delete_table(BLOB_IMPORTS).expect("imports");
        write.delete_table(BLOB_CHUNKS).expect("chunks");
        write
            .delete_table(BLOB_DEPOT_METADATA)
            .expect("depot metadata");
        write
            .delete_table(BLOB_PENDING_SOURCES)
            .expect("pending sources");
        write
            .delete_table(BLOB_CARRIER_PREFIXES)
            .expect("carrier prefixes");
        write
            .delete_table(BLOB_NETWORK_METADATA)
            .expect("network metadata");
        write
            .delete_table(BLOB_CARRIER_FETCH_CURSORS)
            .expect("carrier cursors");
        for table in [
            BLOB_STREAM_RESERVATIONS,
            BLOB_STREAM_OPERATIONS,
            BLOB_STREAM_PUBLICATIONS,
            BLOB_STREAM_CONFLICTS,
            BLOB_STREAM_VARIANTS,
            BLOB_STREAM_RETIREMENTS,
        ] {
            write.delete_table(table).expect("stream table");
        }
        write
            .delete_table(pressure::BLOB_PRESSURE_METADATA)
            .expect("pressure metadata");
        for table in [
            pressure::BLOB_PRESSURE_PUBLICATION_ROOTS,
            pressure::BLOB_PRESSURE_PENDING_ROOTS,
            pressure::BLOB_PRESSURE_VARIANT_SUMMARIES,
            pressure::BLOB_PRESSURE_PUBLICATIONS,
            pressure::BLOB_PRESSURE_CONTENT_PUBLICATIONS,
        ] {
            write.delete_table(table).expect("pressure table");
        }
        write
            .delete_table(pressure::BLOB_PRESSURE_PENDING_SOURCES)
            .expect("pending pressure index");
        write
            .delete_table(pressure::BLOB_PRESSURE_VARIANTS)
            .expect("variant pressure index");
        write
            .delete_table(pressure::BLOB_PRESSURE_REANCHOR_CURSORS)
            .expect("pressure reanchor cursors");
        for table in [
            pressure::BLOB_PRESSURE_DURABLE_PUBLICATIONS,
            pressure::BLOB_PRESSURE_DURABLE_CONTENT_PUBLICATIONS,
        ] {
            write.delete_table(table).expect("durable pressure table");
        }
        write
            .delete_table(pressure::BLOB_PRESSURE_DURABLE_PENDING_SOURCES)
            .expect("durable pending pressure index");
        write
            .delete_table(pressure::BLOB_PRESSURE_DURABLE_VARIANTS)
            .expect("durable variant pressure index");
        write
            .delete_table(BLOB_ACCEPTANCE_ORDER)
            .expect("acceptance order");
        write
            .delete_table(crate::blob_subscription::BLOB_SUBSCRIPTIONS)
            .expect("subscriptions");
        write
            .delete_table(crate::blob_subscription::BLOB_SUBSCRIPTION_PENDING)
            .expect("pending deliveries");
        write
            .delete_table(crate::blob_subscription::BLOB_DELIVERY_ACKNOWLEDGEMENTS)
            .expect("acknowledgements");
        write
            .delete_table(crate::blob_subscription::BLOB_DELIVERY_CURSORS)
            .expect("delivery cursors");
        write
            .delete_table(crate::blob_subscription::BLOB_RETIREMENT_DELIVERIES)
            .expect("retirement deliveries");
        write
            .delete_table(crate::blob_subscription::BLOB_RETIREMENT_DELIVERY_ORDER)
            .expect("retirement delivery order");
        write
            .delete_table(crate::blob_subscription::BLOB_RETIREMENT_ACKNOWLEDGEMENTS)
            .expect("retirement acknowledgements");
        write
            .delete_table(crate::blob_subscription::BLOB_RETIREMENT_DELIVERY_OWNERS)
            .expect("retirement delivery owners");
        {
            let mut metadata = write.open_table(METADATA).expect("metadata");
            for field in blob_global_metadata_fields() {
                metadata.remove(field).expect("remove Blob counter");
            }
            for field in [
                crate::blob_subscription::BLOB_SUBSCRIPTION_COUNT,
                crate::blob_subscription::BLOB_PENDING_DELIVERY_COUNT,
                crate::blob_subscription::BLOB_ACKNOWLEDGEMENT_COUNT,
                crate::blob_subscription::BLOB_DELIVERY_CURSOR_COUNT,
                crate::blob_subscription::BLOB_SELECTOR_GENERATION,
                crate::blob_subscription::BLOB_RETIREMENT_DELIVERY_COUNT,
                crate::blob_subscription::BLOB_RETIREMENT_DELIVERY_ORDER_COUNT,
                crate::blob_subscription::BLOB_RETIREMENT_ACKNOWLEDGEMENT_COUNT,
                crate::blob_subscription::BLOB_RETIREMENT_DELIVERY_OWNER_COUNT,
            ] {
                metadata
                    .remove(field)
                    .expect("remove Blob delivery counter");
            }
        }
        write.commit().expect("commit whole-absent schema");
    }
    for error in [
        Store::inspect_existing(&legacy.database)
            .expect_err("orphan lifecycle authority is not an absent Blob schema"),
        match Store::open_for_mission(&legacy.database, services.authority) {
            Ok(_) => panic!("writable open must not repair orphan lifecycle authority"),
            Err(error) => error,
        },
    ] {
        assert!(
            matches!(
                error,
                StoreError::Blob(BlobStoreError::SchemaInvariant(
                    "Blob lifecycle authority exists without its base schema"
                ))
            ),
            "unexpected orphan-schema error: {error:?}"
        );
    }
    {
        let database = Database::open(&legacy.database).expect("orphan lifecycle database");
        let write = database.begin_write().expect("orphan lifecycle cleanup");
        write
            .delete_table(lifecycle::BLOB_LIFECYCLE_METADATA)
            .expect("delete orphan lifecycle metadata");
        write
            .delete_table(lifecycle::BLOB_VARIANT_REFERENCES)
            .expect("delete orphan lifecycle references");
        write
            .delete_table(lifecycle::BLOB_LINEAGE_FENCES)
            .expect("delete orphan lineage fences");
        write
            .delete_table(lifecycle::BLOB_REPLAY_FENCES)
            .expect("delete orphan replay fences");
        write
            .delete_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
            .expect("delete orphan maintenance cursors");
        write
            .delete_table(lifecycle::BLOB_OPERATION_OWNERS)
            .expect("delete orphan operation owners");
        write
            .delete_table(lifecycle::BLOB_DELIVERY_OWNERS)
            .expect("delete orphan delivery owners");
        write
            .delete_table(lifecycle::BLOB_RETENTION_DEADLINES)
            .expect("delete orphan retention deadlines");
        write
            .delete_table(lifecycle::BLOB_RETIREMENT_RESOLVERS)
            .expect("delete orphan retirement resolvers");
        write
            .delete_table(lifecycle::BLOB_TTL_DEADLINES)
            .expect("delete orphan TTL deadlines");
        write
            .delete_table(lifecycle::BLOB_TTL_EXPIRY_CURSORS)
            .expect("delete orphan TTL expiry cursors");
        write.commit().expect("commit absent lifecycle schema");
    }
    assert!(matches!(
        Store::inspect_existing(&legacy.database)
            .expect_err("orphan deletion authority is not an absent Blob schema"),
        StoreError::Blob(BlobStoreError::SchemaInvariant(
            "Blob deletion authority exists without its base schema"
        ))
    ));
    {
        let database = Database::open(&legacy.database).expect("orphan deletion database");
        let write = database.begin_write().expect("orphan deletion cleanup");
        write
            .delete_table(deletion::BLOB_DELETION_METADATA)
            .expect("delete orphan deletion metadata");
        write
            .delete_table(deletion::BLOB_DELETION_MANIFESTS)
            .expect("delete orphan deletion manifests");
        write
            .delete_table(deletion::BLOB_DELETION_CHUNKS)
            .expect("delete orphan deletion chunks");
        write
            .delete_table(deletion::BLOB_DELETION_CONTINUITY)
            .expect("delete orphan deletion continuity");
        write.commit().expect("commit absent deletion schema");
    }
    assert_eq!(
        Store::inspect_existing(&legacy.database)
            .expect("inspect whole-absent Blob group")
            .blob_stats,
        BlobStoreStats::default()
    );
    let migrated = Store::open_for_mission(&legacy.database, services.authority)
        .expect("migrate whole-absent Blob group");
    assert_eq!(
        migrated.blob_stats().expect("migrated Blob stats"),
        BlobStoreStats::default()
    );
    drop(migrated);

    let partial = BlobTestRoot::new("partial-schema");
    {
        let store =
            Store::open_for_mission(&partial.database, services.authority).expect("partial base");
        drop(store);
        let database = Database::open(&partial.database).expect("partial database");
        let write = database.begin_write().expect("partial write");
        write.delete_table(BLOB_CHUNKS).expect("delete one table");
        write.commit().expect("commit partial schema");
    }
    let inspect_error = Store::inspect_existing(&partial.database)
        .expect_err("inspection rejects partial Blob schema");
    let reopen_error = match Store::open_for_mission(&partial.database, services.authority) {
        Ok(_) => panic!("reopen rejects partial Blob schema"),
        Err(error) => error,
    };
    for error in [inspect_error, reopen_error] {
        assert!(matches!(
            error,
            StoreError::Blob(BlobStoreError::SchemaInvariant(
                "mission-scoped Blob schema group is incomplete"
            ))
        ));
    }

    let missing_counter = BlobTestRoot::new("missing-counter");
    {
        let store = Store::open_for_mission(&missing_counter.database, services.authority)
            .expect("counter base");
        drop(store);
        let database = Database::open(&missing_counter.database).expect("counter database");
        let write = database.begin_write().expect("counter write");
        write
            .open_table(METADATA)
            .expect("metadata")
            .remove(BLOB_OPERATION_COUNT)
            .expect("remove Blob counter");
        write.commit().expect("commit missing counter");
    }
    assert!(matches!(
        Store::inspect_existing(&missing_counter.database),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "mission-scoped Blob schema group is incomplete"
        )))
    ));
    assert!(matches!(
        Store::open_for_mission(&missing_counter.database, services.authority),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "mission-scoped Blob schema group is incomplete"
        )))
    ));
    let database = redb::Builder::new()
        .open_read_only(&missing_counter.database)
        .expect("read missing counter");
    assert!(
        database
            .begin_read()
            .expect("read transaction")
            .open_table(METADATA)
            .expect("metadata")
            .get(BLOB_OPERATION_COUNT)
            .expect("counter read")
            .is_none(),
        "failed writable reopen must not repair a partial Blob schema"
    );

    let wrong_kind = BlobTestRoot::new("wrong-kind");
    {
        let store = Store::open_for_mission(&wrong_kind.database, services.authority)
            .expect("wrong-kind base");
        drop(store);
        let database = Database::open(&wrong_kind.database).expect("wrong-kind database");
        let write = database.begin_write().expect("wrong-kind write");
        write
            .delete_table(BLOB_OPERATIONS)
            .expect("delete normal Blob operations");
        let definition =
            redb::MultimapTableDefinition::<&[u8], &[u8]>::new("aster.blob-operations.v1");
        write
            .open_multimap_table(definition)
            .expect("wrong-kind Blob operations")
            .insert(b"operation".as_slice(), b"row".as_slice())
            .expect("wrong-kind row");
        write.commit().expect("commit wrong-kind schema");
    }
    assert!(matches!(
        Store::inspect_existing(&wrong_kind.database),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "mission-scoped Blob schema has the wrong table kind"
        )))
    ));
    assert!(matches!(
        Store::open_for_mission(&wrong_kind.database, services.authority),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "mission-scoped Blob schema has the wrong table kind"
        )))
    ));
}

fn blob_table_name_set(path: &Path) -> BTreeSet<String> {
    let database = redb::Builder::new()
        .open_read_only(path)
        .expect("read Blob schema table names");
    database
        .begin_read()
        .expect("Blob schema table-name transaction")
        .list_tables()
        .expect("Blob schema table names")
        .map(|table| table.name().to_owned())
        .collect()
}

#[test]
fn legacy_profile5_receipt_schema_fails_closed_with_reset_guidance() {
    for populated in [false, true] {
        let root = BlobTestRoot::new(if populated {
            "legacy-profile5-receipt-populated"
        } else {
            "legacy-profile5-receipt-empty"
        });
        let services = blob_services(0x70 + u8::from(populated));
        drop(
            Store::open_for_mission(&root.database, services.authority)
                .expect("current schema fixture"),
        );
        {
            let database = Database::open(&root.database).expect("legacy receipt fixture");
            let write = database.begin_write().expect("legacy receipt schema write");
            let definition =
                redb::TableDefinition::<&[u8], &[u8]>::new(OBSOLETE_PROFILE5_RECEIPT_TABLE_NAME);
            let mut receipts = write.open_table(definition).expect("legacy receipt table");
            if populated {
                receipts
                    .insert([0x41; 64].as_slice(), [0x52; 209].as_slice())
                    .expect("legacy receipt row");
            }
            drop(receipts);
            write.commit().expect("commit legacy receipt schema");
        }
        let before = blob_database_digest(&root.database);
        for error in [
            Store::inspect_existing(&root.database)
                .expect_err("read-only open rejects legacy receipt schema"),
            Store::open_for_mission(&root.database, services.authority)
                .err()
                .expect("writable open rejects legacy receipt schema"),
        ] {
            assert!(matches!(
                error,
                StoreError::Blob(BlobStoreError::UnsupportedLegacyProfile5ReceiptSchema)
            ));
            let guidance = error.to_string();
            assert!(guidance.contains("reset"));
            assert!(guidance.contains("reimport"));
        }
        assert_eq!(blob_database_digest(&root.database), before);
    }

    let root = BlobTestRoot::new("legacy-profile5-receipt-wrong-kind");
    let services = blob_services(0x72);
    drop(
        Store::open_for_mission(&root.database, services.authority)
            .expect("current schema fixture"),
    );
    {
        let database = Database::open(&root.database).expect("legacy receipt fixture");
        let write = database.begin_write().expect("legacy receipt schema write");
        let definition = redb::MultimapTableDefinition::<&[u8], &[u8]>::new(
            OBSOLETE_PROFILE5_RECEIPT_TABLE_NAME,
        );
        write
            .open_multimap_table(definition)
            .expect("wrong-kind legacy receipt table")
            .insert(b"receipt".as_slice(), b"row".as_slice())
            .expect("wrong-kind legacy receipt row");
        write.commit().expect("commit legacy receipt schema");
    }
    for error in [
        Store::inspect_existing(&root.database)
            .expect_err("read-only open rejects wrong-kind legacy receipt schema"),
        Store::open_for_mission(&root.database, services.authority)
            .err()
            .expect("writable open rejects wrong-kind legacy receipt schema"),
    ] {
        assert!(matches!(
            error,
            StoreError::Blob(BlobStoreError::UnsupportedLegacyProfile5ReceiptSchema)
        ));
        let guidance = error.to_string();
        assert!(guidance.contains("reset"));
        assert!(guidance.contains("reimport"));
    }
}

#[test]
fn pre_pr110_blob_database_requires_writable_extension_without_content_migration() {
    let root = BlobTestRoot::new("pre-pr110-canonical");
    let mut services = blob_services(0x71);
    let plaintext = b"pre-PR110 canonical Blob content remains byte-identical".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("current Blob fixture");
    let (stored, _, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"pre-pr110-canonical-operation",
    );
    drop(store);
    {
        let database = Database::open(&root.database).expect("raw predecessor database");
        let write = database.begin_write().expect("predecessor schema write");
        assert!(write.delete_table(BLOB_UPLOADS).unwrap());
        assert!(
            write
                .delete_table(pack_lifecycle::BLOB_PROFILE5_PACKS)
                .unwrap()
        );
        for table in [
            BLOB_STREAM_RESERVATIONS,
            BLOB_STREAM_OPERATIONS,
            BLOB_STREAM_PUBLICATIONS,
            BLOB_STREAM_CONFLICTS,
            BLOB_STREAM_VARIANTS,
            BLOB_STREAM_RETIREMENTS,
        ] {
            let _ = write.delete_table(table).unwrap();
        }
        write.commit().expect("commit pre-PR110 schema");
    }
    let canonical_before = blob_database_digest(&root.database);
    assert_blob_schema_invariant(
        &Store::inspect_existing(&root.database)
            .expect_err("read-only predecessor requires writable extension"),
    );
    assert_eq!(blob_database_digest(&root.database), canonical_before);
    drop(
        Store::open_for_mission(&root.database, services.authority)
            .expect("writable predecessor migration"),
    );
    assert_eq!(blob_database_digest(&root.database), canonical_before);
    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen migrated predecessor");
    assert_eq!(
        reopened
            .get_blob(stored.transfer_id)
            .expect("read preserved Blob")
            .expect("preserved Blob publication")
            .sealed,
        stored.sealed
    );
}

#[test]
fn empty_experimental_stream_tables_are_removed_atomically() {
    let root = BlobTestRoot::new("empty-experimental-stream-schema");
    let services = blob_services(0x72);
    drop(
        Store::open_for_mission(&root.database, services.authority)
            .expect("experimental schema fixture"),
    );
    {
        let database = Database::open(&root.database).expect("raw experimental database");
        let write = database.begin_write().expect("experimental schema write");
        let _ = write.open_table(BLOB_STREAM_RESERVATIONS).unwrap();
        let _ = write.open_table(BLOB_STREAM_OPERATIONS).unwrap();
        let _ = write.open_table(BLOB_STREAM_PUBLICATIONS).unwrap();
        let _ = write.open_table(BLOB_STREAM_CONFLICTS).unwrap();
        let _ = write.open_table(BLOB_STREAM_VARIANTS).unwrap();
        let _ = write.open_table(BLOB_STREAM_RETIREMENTS).unwrap();
        write.commit().expect("commit experimental schema");
    }
    let before = blob_table_name_set(&root.database);
    assert!(
        stream_blob_table_names()
            .iter()
            .all(|name| before.contains(*name))
    );
    drop(
        Store::open_for_mission(&root.database, services.authority)
            .expect("remove empty experimental schema"),
    );
    let after = blob_table_name_set(&root.database);
    assert!(
        stream_blob_table_names()
            .iter()
            .all(|name| !after.contains(*name))
    );
    assert!(after.contains(BLOB_UPLOADS.name()));
    assert!(!after.contains(OBSOLETE_PROFILE5_RECEIPT_TABLE_NAME));
}

#[test]
fn nonempty_experimental_stream_publications_fail_closed() {
    let tables = [
        BLOB_STREAM_RESERVATIONS,
        BLOB_STREAM_OPERATIONS,
        BLOB_STREAM_PUBLICATIONS,
        BLOB_STREAM_CONFLICTS,
        BLOB_STREAM_VARIANTS,
        BLOB_STREAM_RETIREMENTS,
    ];
    for (index, populated) in tables.into_iter().enumerate() {
        let root = BlobTestRoot::new(&format!("nonempty-experimental-stream-{index}"));
        let services = blob_services(0x73 + index as u8);
        drop(
            Store::open_for_mission(&root.database, services.authority)
                .expect("experimental schema fixture"),
        );
        {
            let database = Database::open(&root.database).expect("raw experimental database");
            let write = database.begin_write().expect("experimental row write");
            for table in tables {
                let mut table = write.open_table(table).unwrap();
                if table.name() == populated.name() {
                    table
                        .insert([0x11; 32].as_slice(), [0x22; 1].as_slice())
                        .expect("experimental authority row");
                }
            }
            write.commit().expect("commit experimental row");
        }
        let before = blob_table_name_set(&root.database);
        for error in [
            Store::inspect_existing(&root.database)
                .expect_err("read-only open rejects nonempty experimental authority"),
            Store::open_for_mission(&root.database, services.authority)
                .err()
                .expect("writable open rejects nonempty experimental authority"),
        ] {
            assert!(matches!(
                error,
                StoreError::Blob(BlobStoreError::UnsupportedExperimentalBlobStreamSchema)
            ));
        }
        assert_eq!(blob_table_name_set(&root.database), before);
    }
}

#[test]
fn read_only_open_never_migrates_stream_schema() {
    let root = BlobTestRoot::new("read-only-experimental-stream-schema");
    let services = blob_services(0x74);
    drop(
        Store::open_for_mission(&root.database, services.authority)
            .expect("experimental schema fixture"),
    );
    {
        let database = Database::open(&root.database).expect("raw experimental database");
        let write = database.begin_write().expect("experimental schema write");
        let _ = write.open_table(BLOB_STREAM_RESERVATIONS).unwrap();
        let _ = write.open_table(BLOB_STREAM_OPERATIONS).unwrap();
        let _ = write.open_table(BLOB_STREAM_PUBLICATIONS).unwrap();
        let _ = write.open_table(BLOB_STREAM_CONFLICTS).unwrap();
        let _ = write.open_table(BLOB_STREAM_VARIANTS).unwrap();
        let _ = write.open_table(BLOB_STREAM_RETIREMENTS).unwrap();
        write.commit().expect("commit experimental schema");
    }
    let before = blob_table_name_set(&root.database);
    Store::inspect_existing(&root.database).expect("read-only audit accepts empty predecessor");
    assert_eq!(blob_table_name_set(&root.database), before);
}

fn stream_only_schema_fixture(path: &Path, count: usize, populated: bool) {
    let database = Database::create(path).expect("create stream-only database");
    let write = database.begin_write().expect("stream-only schema write");
    let _ = write.open_table(METADATA).expect("metadata table");
    for (index, definition) in [
        BLOB_STREAM_RESERVATIONS,
        BLOB_STREAM_OPERATIONS,
        BLOB_STREAM_PUBLICATIONS,
        BLOB_STREAM_CONFLICTS,
        BLOB_STREAM_VARIANTS,
        BLOB_STREAM_RETIREMENTS,
    ]
    .into_iter()
    .take(count)
    .enumerate()
    {
        let mut table = write.open_table(definition).expect("stream table");
        if populated && index == 0 {
            table
                .insert([0x31; 32].as_slice(), [0x41; 3].as_slice())
                .expect("experimental stream row");
        }
    }
    write.commit().expect("commit stream-only schema");
}

fn stream_only_snapshot(path: &Path) -> StreamOnlySnapshot {
    let database = redb::Builder::new()
        .open_read_only(path)
        .expect("open stream-only snapshot");
    let read = database.begin_read().expect("read stream-only snapshot");
    let names = read
        .list_tables()
        .expect("stream-only table names")
        .map(|table| table.name().to_owned())
        .collect();
    let rows = [
        BLOB_STREAM_RESERVATIONS,
        BLOB_STREAM_OPERATIONS,
        BLOB_STREAM_PUBLICATIONS,
        BLOB_STREAM_CONFLICTS,
        BLOB_STREAM_VARIANTS,
        BLOB_STREAM_RETIREMENTS,
    ]
    .into_iter()
    .filter_map(|definition| {
        read.open_table(definition).ok().map(|table| {
            table
                .iter()
                .expect("stream-only rows")
                .map(|row| {
                    let (key, value) = row.expect("stream-only row");
                    (key.value().to_vec(), value.value().to_vec())
                })
                .collect()
        })
    })
    .collect();
    (names, rows)
}

#[test]
fn stream_only_experimental_schema_is_classified_before_whole_absent() {
    for (label, count, populated, unsupported) in [
        ("partial", 1, false, false),
        ("complete-nonempty", 6, true, true),
    ] {
        let root = BlobTestRoot::new(&format!("stream-only-{label}"));
        stream_only_schema_fixture(&root.database, count, populated);
        let before = stream_only_snapshot(&root.database);
        {
            let database = redb::Builder::new()
                .open_read_only(&root.database)
                .expect("read-only stream-only database");
            let error = match inspect_blob_tables_read(&database.begin_read().unwrap()) {
                Ok(_) => panic!("read-only stream-only schema must fail closed"),
                Err(error) => error,
            };
            assert_eq!(
                matches!(
                    error,
                    StoreError::Blob(BlobStoreError::UnsupportedExperimentalBlobStreamSchema)
                ),
                unsupported
            );
        }
        assert_eq!(stream_only_snapshot(&root.database), before);
        {
            let database = Database::open(&root.database).expect("writable stream-only db");
            let write = database.begin_write().expect("stream-only audit write");
            let error = blob_schema_present_write(&write)
                .expect_err("writable stream-only schema rejection");
            assert_eq!(
                matches!(
                    error,
                    StoreError::Blob(BlobStoreError::UnsupportedExperimentalBlobStreamSchema)
                ),
                unsupported
            );
        }
        assert_eq!(stream_only_snapshot(&root.database), before);
    }

    let root = BlobTestRoot::new("stream-only-complete-empty");
    stream_only_schema_fixture(&root.database, 6, false);
    let before = stream_only_snapshot(&root.database);
    {
        let database = redb::Builder::new()
            .open_read_only(&root.database)
            .expect("read-only complete-empty stream database");
        assert_eq!(
            inspect_blob_tables_read(&database.begin_read().unwrap())
                .expect("read-only complete-empty predecessor")
                .stats,
            BlobStoreStats::default()
        );
    }
    assert_eq!(stream_only_snapshot(&root.database), before);
    {
        let database = Database::open(&root.database).expect("faulted complete-empty db");
        let write = database
            .begin_write()
            .expect("faulted complete-empty migration");
        TEST_BLOB_SCHEMA_MIGRATION_FAULT.set(1);
        assert_blob_schema_invariant(
            &blob_schema_present_write(&write).expect_err("injected stream-only cleanup"),
        );
        TEST_BLOB_SCHEMA_MIGRATION_FAULT.set(0);
    }
    assert_eq!(stream_only_snapshot(&root.database), before);
    {
        let database = Database::open(&root.database).expect("writable complete-empty db");
        let write = database.begin_write().expect("complete-empty migration");
        assert!(!blob_schema_present_write(&write).expect("remove empty split group"));
        write.commit().expect("commit split cleanup");
    }
    let after = blob_table_name_set(&root.database);
    assert!(
        stream_blob_table_names()
            .iter()
            .all(|name| !after.contains(*name))
    );
}

#[test]
fn experimental_stream_schema_cleanup_faults_roll_back_exactly() {
    for boundary in [1, 2] {
        let root = BlobTestRoot::new(&format!("experimental-cleanup-fault-{boundary}"));
        let services = blob_services(0x75 + boundary);
        drop(
            Store::open_for_mission(&root.database, services.authority)
                .expect("current schema fixture"),
        );
        {
            let database = Database::open(&root.database).expect("raw migration database");
            let write = database.begin_write().expect("predecessor write");
            assert!(write.delete_table(BLOB_UPLOADS).unwrap());
            assert!(
                write
                    .delete_table(pack_lifecycle::BLOB_PROFILE5_PACKS)
                    .unwrap()
            );
            let _ = write.open_table(BLOB_STREAM_RESERVATIONS).unwrap();
            let _ = write.open_table(BLOB_STREAM_OPERATIONS).unwrap();
            let _ = write.open_table(BLOB_STREAM_PUBLICATIONS).unwrap();
            let _ = write.open_table(BLOB_STREAM_CONFLICTS).unwrap();
            let _ = write.open_table(BLOB_STREAM_VARIANTS).unwrap();
            let _ = write.open_table(BLOB_STREAM_RETIREMENTS).unwrap();
            write.commit().expect("commit migration predecessor");
        }
        let before_tables = blob_table_name_set(&root.database);
        let before_digest = blob_database_digest(&root.database);
        TEST_BLOB_SCHEMA_MIGRATION_FAULT.set(boundary);
        let error = Store::open_for_mission(&root.database, services.authority)
            .err()
            .expect("injected migration failure");
        TEST_BLOB_SCHEMA_MIGRATION_FAULT.set(0);
        assert_blob_schema_invariant(&error);
        assert_eq!(blob_table_name_set(&root.database), before_tables);
        assert_eq!(blob_database_digest(&root.database), before_digest);
        drop(
            Store::open_for_mission(&root.database, services.authority)
                .expect("migration retries atomically"),
        );
        let migrated = blob_table_name_set(&root.database);
        assert!(migrated.contains(BLOB_UPLOADS.name()));
        assert!(migrated.contains(pack_lifecycle::BLOB_PROFILE5_PACKS.name()));
        assert!(!migrated.contains(OBSOLETE_PROFILE5_RECEIPT_TABLE_NAME));
        assert!(
            stream_blob_table_names()
                .iter()
                .all(|name| !migrated.contains(*name))
        );
    }
}

#[test]
fn partial_experimental_stream_schema_fails_closed_without_repair() {
    let root = BlobTestRoot::new("partial-experimental-stream-schema");
    let services = blob_services(0x78);
    drop(
        Store::open_for_mission(&root.database, services.authority)
            .expect("current schema fixture"),
    );
    {
        let database = Database::open(&root.database).expect("raw partial database");
        let write = database.begin_write().expect("partial schema write");
        let _ = write.open_table(BLOB_STREAM_PUBLICATIONS).unwrap();
        write.commit().expect("commit partial schema");
    }
    let before = blob_table_name_set(&root.database);
    assert_blob_schema_invariant(
        &Store::inspect_existing(&root.database).expect_err("read-only partial schema rejection"),
    );
    assert_blob_schema_invariant(
        &Store::open_for_mission(&root.database, services.authority)
            .err()
            .expect("writable partial schema rejection"),
    );
    assert_eq!(blob_table_name_set(&root.database), before);

    let wrong_kind = BlobTestRoot::new("wrong-kind-experimental-stream-schema");
    drop(
        Store::open_for_mission(&wrong_kind.database, services.authority)
            .expect("wrong-kind schema fixture"),
    );
    {
        let database = Database::open(&wrong_kind.database).expect("raw wrong-kind database");
        let write = database.begin_write().expect("wrong-kind schema write");
        let definition =
            redb::MultimapTableDefinition::<&[u8], &[u8]>::new(BLOB_STREAM_PUBLICATIONS.name());
        let _ = write.open_multimap_table(definition).unwrap();
        write.commit().expect("commit wrong-kind schema");
    }
    assert_blob_schema_invariant(
        &Store::inspect_existing(&wrong_kind.database)
            .expect_err("read-only wrong-kind schema rejection"),
    );
    assert_blob_schema_invariant(
        &Store::open_for_mission(&wrong_kind.database, services.authority)
            .err()
            .expect("writable wrong-kind schema rejection"),
    );
}

#[test]
fn blob_schema_rejects_arbitrary_count_only_extension_combinations() {
    let services = blob_services(0x7a);
    for orphan in ["upload", "network"] {
        let root = BlobTestRoot::new(&format!("unsupported-extension-group-{orphan}"));
        drop(
            Store::open_for_mission(&root.database, services.authority)
                .expect("current extension schema fixture"),
        );
        {
            let database = Database::open(&root.database).expect("raw extension database");
            let write = database.begin_write().expect("unsupported extension write");
            if orphan == "upload" {
                assert!(write.delete_table(BLOB_PENDING_SOURCES).unwrap());
                assert!(write.delete_table(BLOB_CARRIER_PREFIXES).unwrap());
                assert!(write.delete_table(BLOB_NETWORK_METADATA).unwrap());
                assert!(write.delete_table(BLOB_CARRIER_FETCH_CURSORS).unwrap());
            } else {
                assert!(write.delete_table(BLOB_UPLOADS).unwrap());
            }
            write.commit().expect("commit unsupported extension group");
        }
        let before = blob_table_name_set(&root.database);
        assert_blob_schema_invariant(
            &Store::inspect_existing(&root.database)
                .expect_err("read-only rejects unsupported extension group"),
        );
        assert_blob_schema_invariant(
            &Store::open_for_mission(&root.database, services.authority)
                .err()
                .expect("writable rejects unsupported extension group"),
        );
        assert_eq!(blob_table_name_set(&root.database), before);
    }
}

#[test]
fn predecessor_blob_schema_requires_writable_network_and_pressure_migration() {
    let mut services = blob_services(0xc1);
    let remove_network_tables = |path: &Path| {
        downgrade_blob_policy_to_v4_for_test(path);
        let database = Database::open(path).expect("raw predecessor database");
        let write = database.begin_write().expect("predecessor schema write");
        write
            .delete_table(BLOB_PENDING_SOURCES)
            .expect("delete predecessor pending table");
        write
            .delete_table(BLOB_CARRIER_PREFIXES)
            .expect("delete predecessor carrier table");
        write
            .delete_table(BLOB_NETWORK_METADATA)
            .expect("delete predecessor network metadata");
        write
            .delete_table(BLOB_CARRIER_FETCH_CURSORS)
            .expect("delete predecessor cursor table");
        write
            .delete_table(BLOB_UPLOADS)
            .expect("delete predecessor upload table");
        write
            .delete_table(pack_lifecycle::BLOB_PROFILE5_PACKS)
            .expect("delete predecessor Profile-5 pack table");
        write
            .delete_table(pressure::BLOB_PRESSURE_METADATA)
            .expect("delete predecessor pressure metadata");
        for table in [
            pressure::BLOB_PRESSURE_PUBLICATION_ROOTS,
            pressure::BLOB_PRESSURE_PENDING_ROOTS,
            pressure::BLOB_PRESSURE_VARIANT_SUMMARIES,
            pressure::BLOB_PRESSURE_PUBLICATIONS,
            pressure::BLOB_PRESSURE_CONTENT_PUBLICATIONS,
        ] {
            write
                .delete_table(table)
                .expect("delete predecessor pressure table");
        }
        write
            .delete_table(pressure::BLOB_PRESSURE_PENDING_SOURCES)
            .expect("delete predecessor pending pressure table");
        write
            .delete_table(pressure::BLOB_PRESSURE_VARIANTS)
            .expect("delete predecessor variant pressure table");
        write.commit().expect("commit predecessor schema");
    };
    let table_names = |path: &Path| {
        let database = redb::Builder::new()
            .open_read_only(path)
            .expect("read predecessor database");
        database
            .begin_read()
            .expect("predecessor read")
            .list_tables()
            .expect("predecessor tables")
            .map(|table| table.name().to_owned())
            .collect::<BTreeSet<_>>()
    };

    let empty = BlobTestRoot::new("predecessor-empty-owner-token");
    drop(
        Store::open_for_mission(&empty.database, services.authority)
            .expect("empty predecessor base"),
    );
    remove_network_tables(&empty.database);
    assert_blob_schema_invariant(
        &Store::inspect_existing(&empty.database)
            .expect_err("read-only predecessor requires writable pressure migration"),
    );
    let inspected_names = table_names(&empty.database);
    assert!(
        network_blob_table_names()
            .iter()
            .all(|table| !inspected_names.contains(*table))
            && !inspected_names.contains(BLOB_UPLOADS.name())
            && !inspected_names.contains(pack_lifecycle::BLOB_PROFILE5_PACKS.name()),
        "read-only inspection must not migrate the additive network group"
    );
    drop(
        Store::open_for_mission(&empty.database, services.authority)
            .expect("writable predecessor migration"),
    );
    let migrated_names = table_names(&empty.database);
    assert!(
        network_blob_table_names()
            .iter()
            .all(|table| migrated_names.contains(*table))
            && migrated_names.contains(BLOB_UPLOADS.name())
            && migrated_names.contains(pack_lifecycle::BLOB_PROFILE5_PACKS.name()),
        "writable migration must install the complete additive network and Profile-5 group"
    );

    let populated = BlobTestRoot::new("predecessor-populated-owner-token");
    let plaintext = b"populated nine-table predecessor remains attributable".to_vec();
    let prepared = prepared_blob(&plaintext);
    let populated_store = Store::open_for_mission(&populated.database, services.authority)
        .expect("populated predecessor base");
    publish_blob(
        &populated_store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"predecessor-populated",
    );
    let populated_stats = populated_store
        .blob_stats()
        .expect("populated predecessor stats");
    drop(populated_store);
    remove_network_tables(&populated.database);
    assert_blob_schema_invariant(
        &Store::inspect_existing(&populated.database)
            .expect_err("populated predecessor requires writable pressure migration"),
    );
    let reopened = Store::open_for_mission(&populated.database, services.authority)
        .expect("migrate populated attributed predecessor");
    assert_eq!(
        reopened.blob_stats().expect("migrated populated stats"),
        populated_stats
    );
    drop(reopened);

    let pre_token = BlobTestRoot::new("predecessor-empty-pre-token");
    drop(
        Store::open_for_mission(&pre_token.database, services.authority)
            .expect("pre-token predecessor base"),
    );
    remove_network_tables(&pre_token.database);
    {
        let database = Database::open(&pre_token.database).expect("raw pre-token database");
        let write = database.begin_write().expect("pre-token removal write");
        let mut depot = write
            .open_table(BLOB_DEPOT_METADATA)
            .expect("pre-token depot metadata");
        for field in depot_owner_token_fields() {
            depot.remove(field).expect("remove predecessor token field");
        }
        for field in depot_owner_binding_fields() {
            depot
                .remove(field)
                .expect("remove predecessor binding field");
        }
        drop(depot);
        write.commit().expect("commit exact empty pre-token state");
    }
    assert!(
        Store::inspect_existing(&pre_token.database).is_err(),
        "read-only inspection cannot mint an absent owner token"
    );
    drop(
        Store::open_for_mission(&pre_token.database, services.authority)
            .expect("migrate exact empty pre-token predecessor"),
    );
    Store::inspect_existing(&pre_token.database).expect("inspect migrated pre-token predecessor");

    let partial = BlobTestRoot::new("predecessor-partial-network");
    drop(
        Store::open_for_mission(&partial.database, services.authority)
            .expect("partial-network base"),
    );
    {
        let database = Database::open(&partial.database).expect("raw partial-network database");
        let write = database.begin_write().expect("partial-network write");
        write
            .delete_table(BLOB_CARRIER_FETCH_CURSORS)
            .expect("delete one network table");
        write.commit().expect("commit partial network schema");
    }
    let partial_names = table_names(&partial.database);
    assert!(Store::inspect_existing(&partial.database).is_err());
    assert!(Store::open_for_mission(&partial.database, services.authority).is_err());
    assert_eq!(
        table_names(&partial.database),
        partial_names,
        "failed writable reopen must not repair a partial network group"
    );
}
