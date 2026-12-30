use super::*;

fn downgrade_blob_lifecycle_to_v1_for_test(path: &Path) {
    downgrade_blob_policy_to_v4_for_test(path);
    let database = Database::open(path).expect("raw lifecycle-v1 database");
    let write = database.begin_write().expect("raw lifecycle-v1 write");
    write
        .delete_table(lifecycle::BLOB_OPERATION_OWNERS)
        .expect("delete operation-owner index");
    write
        .delete_table(lifecycle::BLOB_DELIVERY_OWNERS)
        .expect("delete delivery-owner index");
    write
        .delete_table(lifecycle::BLOB_RETENTION_DEADLINES)
        .expect("delete deadline index");
    write
        .delete_table(lifecycle::BLOB_RETIREMENT_RESOLVERS)
        .expect("delete retirement-resolver index");
    {
        let mut metadata = write
            .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
            .expect("lifecycle-v1 metadata");
        metadata
            .insert("schema_version", 1)
            .expect("lifecycle-v1 version");
        for field in [
            "operation_owner_rows",
            "delivery_owner_rows",
            "deadline_rows",
            "retirement_resolver_rows",
            "retired_publication_rows",
            "retired_operation_rows",
            "next_retirement_generation",
        ] {
            metadata.remove(field).expect("remove lifecycle-v2 field");
        }
    }
    let publications = write
        .open_table(BLOB_PUBLICATIONS)
        .expect("lifecycle-v2 publications")
        .iter()
        .expect("publication rows")
        .map(|row| {
            let (key, value) = row.expect("publication row");
            (key.value().to_vec(), value.value().to_vec())
        })
        .collect::<Vec<_>>();
    let mut publication_table = write
        .open_table(BLOB_PUBLICATIONS)
        .expect("rewrite lifecycle-v1 publications");
    for (key, value) in publications {
        let value = downgrade_blob_publication_for_test(
            &value,
            lifecycle::LIFECYCLE_V1_PUBLICATION_RECORD_VERSION,
        );
        publication_table
            .insert(key.as_slice(), value.as_slice())
            .expect("write lifecycle-v1 publication");
    }
    drop(publication_table);
    let operations = write
        .open_table(BLOB_OPERATIONS)
        .expect("lifecycle-v2 operations")
        .iter()
        .expect("operation rows")
        .map(|row| {
            let (key, value) = row.expect("operation row");
            (key.value().to_vec(), value.value().to_vec())
        })
        .collect::<Vec<_>>();
    let mut operation_table = write
        .open_table(BLOB_OPERATIONS)
        .expect("rewrite lifecycle-v1 operations");
    for (key, value) in &operations {
        operation_table
            .insert(key.as_slice(), &value[2..])
            .expect("write lifecycle-v1 operation");
    }
    drop(operation_table);
    downgrade_pending_sources_to_v2_for_test(&write);
    downgrade_pressure_pending_roots_to_v3_for_test(&write);
    let mut metadata = write.open_table(METADATA).expect("Blob metadata");
    let operation_bytes = metadata
        .get(BLOB_OPERATION_TOTAL_BYTES)
        .expect("operation byte count")
        .expect("operation byte metadata")
        .value();
    metadata
        .insert(
            BLOB_OPERATION_TOTAL_BYTES,
            operation_bytes - 2 * u64::try_from(operations.len()).expect("operation count"),
        )
        .expect("lifecycle-v1 operation bytes");
    drop(metadata);
    write
        .open_table(pressure::BLOB_PRESSURE_METADATA)
        .expect("lifecycle-v1 pressure metadata")
        .insert(
            pressure::PRESSURE_SCHEMA_VERSION_FIELD,
            pressure::PREVIOUS_PRESSURE_SCHEMA_VERSION,
        )
        .expect("lifecycle-v1 pressure schema");
    write.commit().expect("commit lifecycle-v1 predecessor");
}

#[test]
fn blob_retention_schema_migrates_lifecycle_v1_without_read_only_mutation() {
    // Break caught: the deployed live-only lifecycle group remains safely
    // inspectable, then upgrades atomically on the first writable open.
    let root = BlobTestRoot::new("retention-schema-lifecycle-v1");
    let mut services = blob_services(0xc0);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("current retention schema");
    let plaintext = b"lifecycle v1 live publication";
    let prepared = prepared_blob(plaintext);
    publish_blob(
        &store,
        &mut services,
        &prepared,
        plaintext,
        1,
        b"lifecycle-v1-operation",
    );
    drop(store);
    {
        // A v1 database can legitimately retain a finalized orphan fence
        // after physical reclamation. The v2 migration must carry that
        // permanent authority and its exact accounting forward.
        let database = Database::open(&root.database).expect("raw current database");
        let write = database.begin_write().expect("orphan fence write");
        let encoded = {
            let fences = write
                .open_table(lifecycle::BLOB_LINEAGE_FENCES)
                .expect("current lineage fences");
            let (_, value) = fences
                .iter()
                .expect("lineage rows")
                .next()
                .expect("one lineage fence")
                .expect("lineage row");
            let mut encoded = value.value().to_vec();
            encoded[0] = 2;
            encoded
        };
        write
            .open_table(lifecycle::BLOB_LINEAGE_FENCES)
            .expect("current lineage fences")
            .insert([0xee; 32].as_slice(), encoded.as_slice())
            .expect("reclaimed orphan fence");
        let mut metadata = write
            .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
            .expect("current lifecycle metadata");
        let lineage_rows = metadata
            .get("lineage_rows")
            .expect("lineage rows")
            .expect("lineage row counter")
            .value();
        let lineage_bytes = metadata
            .get("lineage_bytes")
            .expect("lineage bytes")
            .expect("lineage byte counter")
            .value();
        metadata
            .insert("lineage_rows", lineage_rows + 1)
            .expect("increment lineage rows");
        metadata
            .insert(
                "lineage_bytes",
                lineage_bytes
                    + u64::try_from(32 + encoded.len()).expect("fixed lineage entry bytes"),
            )
            .expect("increment lineage bytes");
        drop(metadata);
        write.commit().expect("commit reclaimed orphan fence");
    }
    downgrade_blob_lifecycle_to_v1_for_test(&root.database);
    let before = blob_database_digest(&root.database);
    let inspected =
        Store::inspect_existing(&root.database).expect("read-only lifecycle-v1 inspection");
    assert_eq!(inspected.blob_stats.publications, 1);
    assert_eq!(inspected.blob_stats.lineage_fences, 2);
    assert_eq!(blob_database_digest(&root.database), before);

    drop(
        Store::open_for_mission(&root.database, services.authority)
            .expect("writable lifecycle-v1 migration"),
    );
    let database = redb::Builder::new()
        .open_read_only(&root.database)
        .expect("read migrated lifecycle-v2");
    assert_eq!(
        database
            .begin_read()
            .expect("lifecycle-v2 read")
            .open_table(lifecycle::BLOB_OPERATION_OWNERS)
            .expect("operation-owner index")
            .len()
            .expect("operation-owner rows"),
        1
    );
    assert_eq!(
        database
            .begin_read()
            .expect("lifecycle-v2 read")
            .open_table(lifecycle::BLOB_LINEAGE_FENCES)
            .expect("lineage fences")
            .len()
            .expect("lineage fence rows"),
        2
    );
}

#[test]
fn blob_retention_schema_migrates_live_predecessor_with_reverse_indexes() {
    // Break caught: upgrading a live-only predecessor must atomically add
    // both ownership inverses and the unified deadline authority.
    let root = BlobTestRoot::new("retention-schema-live-predecessor");
    let mut services = blob_services(0xc1);
    with_blob_lifecycle_predecessor_setup(|| {
        let store = Store::open_for_mission(&root.database, services.authority)
            .expect("live predecessor store");
        let plaintext = b"live predecessor retirement schema";
        let prepared = prepared_blob(plaintext);
        publish_blob(
            &store,
            &mut services,
            &prepared,
            plaintext,
            1,
            b"retention-schema-operation",
        );
    });
    strip_blob_lifecycle_schema_for_test(&root.database);
    Store::open_for_mission(&root.database, services.authority).expect("migrate retirement schema");

    let tables = blob_lifecycle_tables_present(&root.database);
    for expected in [
        "aster.blob-operation-owners.v1",
        "aster.blob-delivery-owners.v1",
        "aster.blob-retention-deadlines.v1",
    ] {
        assert!(tables.contains(expected), "missing {expected}");
    }
    let database = redb::Builder::new()
        .open_read_only(&root.database)
        .expect("read migrated retention schema");
    let read = database.begin_read().expect("retention schema read");
    assert_eq!(
        read.open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
            "aster.blob-operation-owners.v1",
        ))
        .expect("operation owner index")
        .len()
        .expect("operation owner count"),
        1
    );
    assert_eq!(
        read.open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
            "aster.blob-delivery-owners.v1",
        ))
        .expect("delivery owner index")
        .len()
        .expect("delivery owner count"),
        0
    );
    assert_eq!(
        read.open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
            "aster.blob-retention-deadlines.v1",
        ))
        .expect("retention deadline index")
        .len()
        .expect("deadline count"),
        0
    );
}

#[test]
fn retired_publication_status_preserves_selector_boundary() {
    // Break caught: decoding a retired row as active is an integrity error;
    // returning retirement before matching the selector leaks its existence.
    let root = BlobTestRoot::new("retired-status-selectors");
    let mut services = blob_services(0xd1);
    let fixture = seed_retired_store_fixture(&root, &mut services);
    let store = Store::open_for_mission(&root.database, services.authority).unwrap();
    let policy = store.control_policy_snapshot().unwrap();
    let owner = decode_blob_operation_owner_key(&fixture.operation_storage_key).unwrap();
    let local_id = local_blob_publication_stream_id(owner.publisher, owner.operation.as_bytes());
    for (topic, scope, visible) in [
        (blob_topic(), blob_scope(), true),
        (Topic::new("other-topic").unwrap(), blob_scope(), false),
        (blob_topic(), Scope::new("mission/other").unwrap(), false),
    ] {
        let local = store.blob_for_local_publication_with_policy(&policy, local_id, &topic, &scope);
        let received = store.blob_for_transfer_selector(fixture.transfer, &topic, &scope);
        for status in [local, received] {
            if visible {
                assert!(
                    matches!(
                        status,
                        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
                    ),
                    "matching retired selector must remain ordinary: {status:?}"
                );
            } else {
                assert!(
                    status.unwrap().is_none(),
                    "another selector must see absence"
                );
            }
        }
    }
}

#[test]
fn retired_publication_status_is_missing_after_selector_evidence_expires() {
    // Break caught: an operation tombstone may outlive its publication's
    // selector metadata. Absence is legitimate and must survive reopen.
    let root = BlobTestRoot::new("retired-status-expired-evidence");
    let mut services = blob_services(0xd2);
    let fixture = seed_retired_store_fixture(&root, &mut services);
    let store = Store::open_for_mission(&root.database, services.authority).unwrap();
    let owner = decode_blob_operation_owner_key(&fixture.operation_storage_key).unwrap();
    let local_id = local_blob_publication_stream_id(owner.publisher, owner.operation.as_bytes());
    let write = store.database.begin_write().unwrap();
    expire_retired_publication_write(
        &write,
        fixture.publication_deadline,
        fixture.transfer,
        fixture.publication_deadline,
    )
    .unwrap();
    write.commit().unwrap();
    drop(store);
    let store = Store::open_for_mission(&root.database, services.authority).unwrap();
    let policy = store.control_policy_snapshot().unwrap();
    let read = store.database.begin_read().unwrap();
    assert!(
        read.open_table(BLOB_OPERATIONS)
            .unwrap()
            .get(fixture.operation_storage_key.as_slice())
            .unwrap()
            .is_some()
    );
    drop(read);
    assert!(
            store
                .blob_for_local_publication_with_policy(
                    &policy,
                    local_id,
                    &blob_topic(),
                    &blob_scope(),
                )
                .unwrap()
                .is_none()
        );
    assert!(
        store
            .blob_for_transfer_selector(fixture.transfer, &blob_topic(), &blob_scope(),)
            .unwrap()
            .is_none()
    );
}

#[test]
fn blob_retired_operation_owner_audit_distinguishes_absence_from_identity_mismatch() {
    let root = BlobTestRoot::new("retired-operation-owner-identity");
    let mut services = blob_services(0xc1);
    let fixture = seed_retired_store_fixture(&root, &mut services);
    let database = Database::open(&root.database).expect("retired owner audit database");
    let read = database.begin_read().expect("retired owner fixture read");
    let publication = read
        .open_table(BLOB_PUBLICATIONS)
        .expect("retired owner publications")
        .get(fixture.transfer.as_bytes().as_slice())
        .expect("retired owner publication lookup")
        .expect("retired owner publication")
        .value()
        .to_vec();
    let operation = read
        .open_table(BLOB_OPERATIONS)
        .expect("retired owner operations")
        .get(fixture.operation_storage_key.as_slice())
        .expect("retired owner operation lookup")
        .expect("retired owner operation")
        .value()
        .to_vec();
    drop(read);
    let owner = decode_blob_operation_owner_key(&fixture.operation_storage_key)
        .expect("retired operation owner");
    let (reason, generation, operation_digest, intent_digest, age) =
        lifecycle::operation_retirement(&operation)
            .expect("decode retired owner operation")
            .expect("retired owner operation state");
    let audit = |owner: &BlobOperationOwner, operation: &[u8]| {
        let read = database.begin_read().expect("retired owner audit read");
        let encoding = lifecycle::publication_encoding_read(&read)
            .expect("retired owner publication encoding");
        let publications = read
            .open_table(BLOB_PUBLICATIONS)
            .expect("retired owner audit publications");
        audit_retired_operation_owner(&publications, encoding, owner, operation)
    };

    audit(&owner, &operation).expect("canonical retired owner relation");

    let different_reason = match reason {
        lifecycle::RetirementReason::Expired => lifecycle::RetirementReason::Evicted,
        lifecycle::RetirementReason::Invalidated | lifecycle::RetirementReason::Evicted => {
            lifecycle::RetirementReason::Expired
        }
    };
    let wrong_reason = lifecycle::retired_operation_record(
        different_reason,
        generation,
        operation_digest,
        intent_digest,
        age,
    );
    assert!(matches!(
        audit(&owner, &wrong_reason),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "retired Blob operation disagrees with its surviving publication"
        )))
    ));

    let wrong_generation = lifecycle::retired_operation_record(
        reason,
        generation.checked_add(1).expect("retirement generation"),
        operation_digest,
        intent_digest,
        age,
    );
    assert!(matches!(
        audit(&owner, &wrong_generation),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "retired Blob operation disagrees with its surviving publication"
        )))
    ));

    let mut wrong_intent_digest = intent_digest;
    wrong_intent_digest[0] ^= 0xff;
    let wrong_intent = lifecycle::retired_operation_record(
        reason,
        generation,
        operation_digest,
        wrong_intent_digest,
        age,
    );
    assert!(matches!(
        audit(&owner, &wrong_intent),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "retired Blob operation disagrees with its surviving publication"
        )))
    ));

    let mut wrong_owner = owner.clone();
    wrong_owner.publisher[0] ^= 0xff;
    assert!(matches!(
        audit(&wrong_owner, &operation),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "retired Blob operation owner differs from its publication publisher"
        )))
    ));

    let duplicate_transfer = BlobTransferId::new([0xc2; 32]);
    let write = database
        .begin_write()
        .expect("duplicate retired publication write");
    write
        .open_table(BLOB_PUBLICATIONS)
        .expect("duplicate retired publications")
        .insert(
            duplicate_transfer.as_bytes().as_slice(),
            publication.as_slice(),
        )
        .expect("duplicate retired publication");
    write
        .commit()
        .expect("commit duplicate retired publication");
    assert!(matches!(
        audit(&owner, &operation),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "retired Blob operation has ambiguous publication ownership"
        )))
    ));

    let write = database
        .begin_write()
        .expect("absent retired publication write");
    let mut publications = write
        .open_table(BLOB_PUBLICATIONS)
        .expect("absent retired publications");
    publications
        .remove(fixture.transfer.as_bytes().as_slice())
        .expect("remove canonical retired publication");
    publications
        .remove(duplicate_transfer.as_bytes().as_slice())
        .expect("remove duplicate retired publication");
    drop(publications);
    write.commit().expect("commit absent retired publications");
    audit(&owner, &operation).expect("truly absent publication evidence is independent");
}

#[test]
fn blob_retired_operation_owner_audit_prefers_exact_generation_over_active_same_intent() {
    let root = BlobTestRoot::new("retired-operation-owner-generation-precedence");
    let mut services = blob_services(0xc3);
    let fixture = seed_retired_store_fixture(&root, &mut services);
    let database = Database::open(&root.database).expect("retired owner audit database");
    let read = database.begin_read().expect("retired owner fixture read");
    let publication = read
        .open_table(BLOB_PUBLICATIONS)
        .expect("retired owner publications")
        .get(fixture.transfer.as_bytes().as_slice())
        .expect("retired owner publication lookup")
        .expect("retired owner publication")
        .value()
        .to_vec();
    let operation = read
        .open_table(BLOB_OPERATIONS)
        .expect("retired owner operations")
        .get(fixture.operation_storage_key.as_slice())
        .expect("retired owner operation lookup")
        .expect("retired owner operation")
        .value()
        .to_vec();
    let encoding =
        lifecycle::publication_encoding_read(&read).expect("retired owner publication encoding");
    let metadata = decode_retired_blob_metadata_for_encoding(&publication, encoding)
        .expect("decode retired publication")
        .expect("retired publication lookup payload")
        .0;
    drop(read);

    let write = database
        .begin_write()
        .expect("active same-intent publication write");
    let active_publication = lifecycle::live_publication_record(
        &write,
        &encode_blob_metadata(metadata).expect("encode same-intent publication"),
    )
    .expect("wrap same-intent publication");
    let active_transfer = BlobTransferId::new([0xc4; 32]);
    write
        .open_table(BLOB_PUBLICATIONS)
        .expect("active same-intent publications")
        .insert(
            active_transfer.as_bytes().as_slice(),
            active_publication.as_slice(),
        )
        .expect("insert active same-intent publication");
    write
        .commit()
        .expect("commit active same-intent publication");

    let owner = decode_blob_operation_owner_key(&fixture.operation_storage_key)
        .expect("retired operation owner");
    let read = database.begin_read().expect("retired owner audit read");
    let publications = read
        .open_table(BLOB_PUBLICATIONS)
        .expect("retired owner audit publications");
    audit_retired_operation_owner(&publications, encoding, &owner, &operation)
        .expect("the exact retired generation takes precedence over an active same-intent row");
}

#[test]
fn blob_retired_rows_pass_store_reopen_and_inspection_but_contradictions_fail_closed() {
    // Break caught: the outer Store audits must dispatch lifecycle state
    // before requiring live publication bytes/indexes or an active
    // operation payload; direct lifecycle audit coverage is insufficient.
    let root = BlobTestRoot::new("retired-store-entrypoints");
    let mut services = blob_services(0xc2);
    let fixture = seed_retired_store_fixture(&root, &mut services);

    downgrade_blob_lifecycle_to_v2_for_test(&root.database);
    let before_inspection = blob_database_digest(&root.database);

    let inspected = Store::inspect_existing(&root.database)
        .expect("read-only inspection accepts canonical lifecycle-v2 retired rows");
    assert_eq!(
        blob_database_digest(&root.database),
        before_inspection,
        "read-only lifecycle-v2 audit must not rewrite deadline keys"
    );
    assert_eq!(inspected.blob_stats.publications, 0);
    assert_eq!(inspected.blob_stats.operations, 1);
    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("writable reopen migrates canonical lifecycle-v2 retired rows");
    assert_eq!(
        reopened.blob_stats().expect("reopened stats").publications,
        0
    );
    let read = reopened
        .database
        .begin_read()
        .expect("migrated deadline read");
    assert_eq!(
        lifecycle::nearest_retention_deadline_read(&read, fixture.publication_deadline.clock_id,)
            .expect("migrated nearest deadline"),
        Some((
            fixture.publication_deadline,
            lifecycle::RetentionDeadlineOwner::Publication(fixture.transfer),
        )),
        "schema-v3 owner partition preserves the exact earliest deadline"
    );
    drop(read);
    drop(reopened);

    let database = Database::open(&root.database).expect("contradiction database");
    let write = database.begin_write().expect("contradiction write");
    lifecycle::remove_retention_deadline(
        &write,
        fixture.publication_deadline,
        lifecycle::RetentionDeadlineOwner::Publication(fixture.transfer),
    )
    .expect("remove one deadline");
    write
        .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
        .expect("lifecycle metadata")
        .insert("deadline_rows", 2)
        .expect("retain contradictory deadline count");
    write.commit().expect("commit deadline contradiction");
    drop(database);
    assert!(Store::inspect_existing(&root.database).is_err());
    assert!(Store::open_for_mission(&root.database, services.authority).is_err());
}

#[test]
fn blob_retired_publications_require_one_bound_replay_fence_at_store_entrypoints() {
    for case in ["missing", "mismatched", "duplicate", "orphan"] {
        let root = BlobTestRoot::new(case);
        let mut services = blob_services(0xc3);
        let fixture = seed_retired_store_fixture(&root, &mut services);
        let database = Database::open(&root.database).expect("replay contradiction database");
        let write = database.begin_write().expect("replay contradiction write");
        if matches!(case, "missing" | "mismatched" | "orphan") {
            let mut replays = write
                .open_table(lifecycle::BLOB_REPLAY_FENCES)
                .expect("replay fences");
            assert!(
                replays
                    .remove(fixture.replay_key.as_slice())
                    .expect("remove replay fence")
                    .is_some(),
                "canonical replay fence"
            );
            drop(replays);
            let mut metadata = write
                .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
                .expect("lifecycle metadata");
            metadata.insert("replay_rows", 0).expect("zero replay rows");
            metadata
                .insert("replay_bytes", 0)
                .expect("zero replay bytes");
        }
        if case != "missing" {
            let (publisher, counter, transfer) = match case {
                "mismatched" => ([0x83; 32], 7, BlobTransferId::new([0x87; 32])),
                "duplicate" => ([0x88; 32], 9, fixture.transfer),
                "orphan" => ([0x89; 32], 10, BlobTransferId::new([0x8a; 32])),
                _ => unreachable!(),
            };
            lifecycle::ensure_replay_fence(
                &write,
                BlobLifecycleLimits::default(),
                lifecycle::ReplayFence::new(
                    publisher,
                    counter,
                    BlobSemanticId::new([publisher[0].wrapping_add(1); 32]),
                    transfer,
                    654,
                    [publisher[0].wrapping_add(2); 32],
                ),
            )
            .expect("contradictory replay fence");
        }
        write.commit().expect("commit replay contradiction");
        drop(database);

        assert!(
            Store::inspect_existing(&root.database).is_err(),
            "read-only inspection accepted {case} retired replay relation"
        );
        assert!(
            Store::open_for_mission(&root.database, services.authority).is_err(),
            "writable reopen accepted {case} retired replay relation"
        );
    }
}

#[test]
fn blob_historical_replay_fence_remains_valid_without_a_publication_row() {
    let root = BlobTestRoot::new("historical-replay-without-publication");
    let services = blob_services(0xc4);
    let initialized = Store::open_for_mission(&root.database, services.authority)
        .expect("initialize historical-replay store");
    drop(
        initialized
            .blob_depot()
            .expect("initialize the bound depot root"),
    );
    drop(initialized);
    let database = Database::open(&root.database).expect("historical-replay database");
    let write = database.begin_write().expect("historical-replay write");
    lifecycle::ensure_replay_fence(
        &write,
        BlobLifecycleLimits::default(),
        lifecycle::ReplayFence::new(
            [0x8c; 32],
            11,
            BlobSemanticId::new([0x8d; 32]),
            BlobTransferId::new([0x8e; 32]),
            987,
            [0x8f; 32],
        ),
    )
    .expect("historical permanent replay fence");
    write.commit().expect("commit historical replay fence");
    drop(database);

    Store::inspect_existing(&root.database)
        .expect("read-only inspection retains historical replay authority");
    drop(
        Store::open_for_mission(&root.database, services.authority)
            .expect("writable reopen retains historical replay authority"),
    );
}

#[test]
fn blob_live_publication_rejects_a_second_replay_fence_at_store_entrypoints() {
    // Break caught: Live replay authority must be exact by both canonical
    // dot and transfer; another canonical dot cannot target the same
    // surviving publication transfer.
    let root = BlobTestRoot::new("live-publication-duplicate-replay");
    let mut services = blob_services(0xc5);
    let plaintext = b"one live publication has one replay fence".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("live duplicate-replay store");
    let (stored, _, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"live-duplicate-replay-operation",
    );
    drop(store);

    let database = Database::open(&root.database).expect("live duplicate-replay database");
    let write = database.begin_write().expect("live duplicate-replay write");
    lifecycle::ensure_replay_fence(
        &write,
        BlobLifecycleLimits::default(),
        lifecycle::ReplayFence::new(
            [0x90; 32],
            12,
            BlobSemanticId::new([0x91; 32]),
            stored.transfer_id,
            1_234,
            [0x92; 32],
        ),
    )
    .expect("second canonical replay fence for live transfer");
    write.commit().expect("commit second live replay fence");
    drop(database);

    let inspected = Store::inspect_existing(&root.database);
    let reopened = Store::open_for_mission(&root.database, services.authority);
    assert!(inspected.is_err());
    assert!(reopened.is_err());
}

#[test]
fn blob_active_operation_cannot_target_retired_publication_at_store_entrypoints() {
    let root = BlobTestRoot::new("active-operation-retired-publication");
    let mut services = blob_services(0xc6);
    let fixture = seed_retired_store_fixture(&root, &mut services);
    let database = Database::open(&root.database).expect("cross-state database");
    let write = database.begin_write().expect("cross-state write");
    let active = lifecycle::active_operation_record(
        &write,
        &encode_blob_operation_record(BlobOperationRecord {
            transfer_id: fixture.transfer,
            intent_digest: [0x8b; 32],
        }),
    )
    .expect("active operation wrapper");
    write
        .open_table(BLOB_OPERATIONS)
        .expect("operations")
        .insert(fixture.operation_storage_key.as_slice(), active.as_slice())
        .expect("replace retired operation");
    lifecycle::remove_retention_deadline(
        &write,
        fixture.operation_deadline,
        lifecycle::RetentionDeadlineOwner::Operation(fixture.operation_digest),
    )
    .expect("remove retired operation deadline");
    lifecycle::insert_operation_owner(&write, fixture.transfer, &fixture.operation_storage_key)
        .expect("active operation owner");
    write
        .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
        .expect("lifecycle metadata")
        .insert("retired_operation_rows", 0)
        .expect("zero retired operations");
    write
        .open_table(METADATA)
        .expect("store metadata")
        .insert(
            BLOB_OPERATION_TOTAL_BYTES,
            u64::try_from(fixture.operation_storage_key.len() + active.len())
                .expect("active operation bytes"),
        )
        .expect("active operation byte count");
    write.commit().expect("commit cross-state fixture");
    drop(database);

    assert!(Store::inspect_existing(&root.database).is_err());
    assert!(Store::open_for_mission(&root.database, services.authority).is_err());
}

#[test]
fn blob_retention_schema_read_only_does_not_migrate_and_partial_current_is_rejected() {
    // Break caught: inspection may validate an old complete schema but may
    // neither create the new group nor accept only one of its tables.
    let root = BlobTestRoot::new("retention-schema-read-only");
    let services = blob_services(0xc2);
    drop(
        Store::open_for_mission(&root.database, services.authority)
            .expect("retention predecessor base"),
    );
    let before = blob_database_digest(&root.database);
    Store::inspect_existing(&root.database).expect("inspect complete predecessor");
    assert_eq!(blob_database_digest(&root.database), before);

    let database = Database::open(&root.database).expect("partial retention database");
    let write = database.begin_write().expect("partial retention write");
    write
        .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
            "aster.blob-operation-owners.v1",
        ))
        .expect("one partial retention table");
    write
        .delete_table(lifecycle::BLOB_DELIVERY_OWNERS)
        .expect("remove second retention table");
    write
        .delete_table(lifecycle::BLOB_RETENTION_DEADLINES)
        .expect("remove third retention table");
    write.commit().expect("commit partial retention group");
    assert!(Store::inspect_existing(&root.database).is_err());
    assert!(Store::open_for_mission(&root.database, services.authority).is_err());
}

#[test]
fn blob_retention_schema_rejects_reverse_index_contradictions_and_counter_underflow() {
    // Break caught: a reverse owner without its forward operation and a
    // zero counter that cannot cover a retained owner must fail closed.
    let root = BlobTestRoot::new("retention-schema-reverse-contradiction");
    let services = blob_services(0xc3);
    drop(
        Store::open_for_mission(&root.database, services.authority)
            .expect("retention contradiction base"),
    );
    let database = Database::open(&root.database).expect("retention contradiction database");
    let write = database
        .begin_write()
        .expect("retention contradiction write");
    let mut owners = write
        .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
            "aster.blob-operation-owners.v1",
        ))
        .expect("operation owners");
    owners
        .insert([0x44; 64].as_slice(), b"missing-operation".as_slice())
        .expect("orphan owner");
    drop(owners);
    write
        .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
            "aster.blob-delivery-owners.v1",
        ))
        .expect("delivery owners");
    write
        .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
            "aster.blob-retention-deadlines.v1",
        ))
        .expect("deadlines");
    write
        .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
        .expect("lifecycle metadata")
        .insert("operation_owner_rows", 0)
        .expect("underflowing owner counter");
    write.commit().expect("commit owner contradiction");
    assert!(Store::inspect_existing(&root.database).is_err());
    assert!(Store::open_for_mission(&root.database, services.authority).is_err());
}

#[test]
fn blob_retention_deadline_index_returns_nearest_same_domain_and_rejects_underflow() {
    // Break caught: maintenance must not select another clock domain or a
    // later retained record while an earlier known deadline exists.
    let root = BlobTestRoot::new("retention-deadline-index");
    let services = blob_services(0xc4);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("retention deadline store");
    let clock_id = [0x61; 16];
    let first_owner =
        lifecycle::RetentionDeadlineOwner::Publication(BlobTransferId::new([0x11; 32]));
    let second_owner = lifecycle::RetentionDeadlineOwner::Operation([0x22; 32]);
    let write = store.database.begin_write().expect("deadline insert write");
    lifecycle::insert_retention_deadline(
        &write,
        BlobLifecycleLimits::default(),
        CustodySample {
            clock_id,
            tick_ms: 20,
        },
        second_owner,
    )
    .expect("later deadline");
    lifecycle::insert_retention_deadline(
        &write,
        BlobLifecycleLimits::default(),
        CustodySample {
            clock_id,
            tick_ms: 10,
        },
        first_owner,
    )
    .expect("earlier deadline");
    lifecycle::insert_retention_deadline(
        &write,
        BlobLifecycleLimits::default(),
        CustodySample {
            clock_id: [0x62; 16],
            tick_ms: 1,
        },
        lifecycle::RetentionDeadlineOwner::Operation([0x33; 32]),
    )
    .expect("other-domain deadline");
    write.commit().expect("commit deadlines");

    let read = store.database.begin_read().expect("deadline read");
    assert_eq!(
        lifecycle::nearest_retention_deadline_read(&read, clock_id).expect("nearest deadline"),
        Some((
            CustodySample {
                clock_id,
                tick_ms: 10,
            },
            first_owner,
        ))
    );
    drop(read);

    let write = store
        .database
        .begin_write()
        .expect("deadline removal write");
    lifecycle::remove_retention_deadline(
        &write,
        CustodySample {
            clock_id,
            tick_ms: 10,
        },
        first_owner,
    )
    .expect("remove nearest deadline");
    write.commit().expect("commit deadline removal");

    let write = store
        .database
        .begin_write()
        .expect("deadline underflow write");
    write
        .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
        .expect("deadline metadata")
        .insert("deadline_rows", 0)
        .expect("force deadline counter underflow");
    assert!(
        lifecycle::remove_retention_deadline(
            &write,
            CustodySample {
                clock_id,
                tick_ms: 20,
            },
            second_owner,
        )
        .is_err()
    );
    assert!(
        write
            .open_table(lifecycle::BLOB_RETENTION_DEADLINES)
            .expect("retained deadline table")
            .len()
            .expect("retained deadline rows")
            == 2,
        "counter underflow must fail before mutating the deadline index",
    );
}
