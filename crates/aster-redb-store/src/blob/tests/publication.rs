use super::*;

fn local_publication_lookup(
    store: &Store,
    policy: &ControlPolicySnapshot,
    publication_id: BlobPublicationStreamId,
) -> Option<StoredBlob> {
    store
        .blob_for_local_publication_with_policy(
            policy,
            publication_id,
            &blob_topic(),
            &blob_scope(),
        )
        .expect("local publication lookup")
}

#[test]
fn local_publication_lookup_scans_operations_once() {
    let root = BlobTestRoot::new("local-publication-lookup-cache");
    let mut services = blob_services(0xe0);
    let store = Store::open_for_mission(&root.database, services.authority).unwrap();
    let plaintext = b"cached local publication".to_vec();
    let prepared = prepared_blob(&plaintext);
    let (_, operation, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"cached-local-publication",
    );
    let publication_id =
        local_blob_publication_stream_id(services.publisher.identity(), operation.as_bytes());
    let policy = store.control_policy_snapshot().unwrap();

    assert!(local_publication_lookup(&store, &policy, publication_id).is_some());
    assert!(local_publication_lookup(&store, &policy, publication_id).is_some());
    assert_eq!(
        store
            .blob_operation_publication_scans
            .load(Ordering::Relaxed),
        1
    );
}

#[test]
fn new_operation_updates_an_initialized_publication_lookup() {
    let root = BlobTestRoot::new("new-local-publication-lookup");
    let mut services = blob_services(0xdf);
    let store = Store::open_for_mission(&root.database, services.authority).unwrap();
    let policy = store.control_policy_snapshot().unwrap();
    let missing = BlobPublicationStreamId::from_bytes([0x91; 32]).unwrap();
    assert!(local_publication_lookup(&store, &policy, missing).is_none());

    let plaintext = b"new cached local publication".to_vec();
    let prepared = prepared_blob(&plaintext);
    let (_, operation, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"new-cached-local-publication",
    );
    let publication_id =
        local_blob_publication_stream_id(services.publisher.identity(), operation.as_bytes());

    assert!(local_publication_lookup(&store, &policy, publication_id).is_some());
    assert_eq!(
        store
            .blob_operation_publication_scans
            .load(Ordering::Relaxed),
        1
    );
}

fn verified_blob_for_reservation(
    services: &mut BlobServices,
    reservation: &BlobReservation,
    finished: &FinishedBlob,
    priority: Priority,
    epoch: u64,
) -> (ContentVerifiedBlobEnvelope, Vec<u8>) {
    let header = reservation
        .header(
            priority,
            finished.route_commitment(),
            u64::try_from(finished.manifest_bytes().len()).expect("manifest length"),
            epoch,
        )
        .expect("Blob header");
    let sealed = services
        .publisher
        .seal_blob_manifest(&header, finished.manifest_bytes())
        .expect("seal Blob manifest")
        .bytes;
    let route = services
        .reader
        .verify_blob(&sealed)
        .expect("verify Blob route");
    let blob = match services
        .reader
        .verify_blob_content(route, &sealed)
        .expect("verify Blob content")
    {
        BlobContentVerification::ContentVerified { blob, .. } => blob,
        BlobContentVerification::RouteOnly(_) => panic!("member unexpectedly route-only"),
    };
    (blob, sealed)
}

#[test]
fn blob_operations_are_publisher_qualified_and_migrate_exactly() {
    // Break caught: one publisher's opaque application operation bytes
    // must neither resolve nor conflict with another publisher's bytes.
    let root = BlobTestRoot::new("publisher-qualified-operations");
    let mut services = blob_services(0xe1);
    let access = ProvisioningAccess::member(blob_scope(), vec![1, 2, 3], vec![blob_topic()])
        .expect("second publisher access");
    let second_publisher = services
        .provisioner
        .issue_node(&[access])
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("second Blob publisher");
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("publisher-qualified store");
    let operation = b"same-application-operation";

    let first_plaintext = b"first publisher owns these bytes".to_vec();
    let first_prepared = prepared_blob(&first_plaintext);
    let (first, first_key, first_intent) = publish_blob(
        &store,
        &mut services,
        &first_prepared,
        &first_plaintext,
        1,
        operation,
    );

    let first_publisher = std::mem::replace(&mut services.publisher, second_publisher);
    let second_plaintext = b"second publisher owns different bytes".to_vec();
    let second_prepared = prepared_blob(&second_plaintext);
    let (second, second_key, second_intent) = publish_blob(
        &store,
        &mut services,
        &second_prepared,
        &second_plaintext,
        1,
        operation,
    );
    assert_eq!(first_key, second_key);
    assert_ne!(
        first.header.stamp.dot.publisher,
        second.header.stamp.dot.publisher
    );
    let policy = store.control_policy_snapshot().expect("qualified policy");
    assert_eq!(
        store
            .blob_for_owned_operation_with_policy(
                &policy,
                &BlobOperationOwner {
                    publisher: first_publisher.identity(),
                    operation: first_key.clone(),
                },
                &first_intent,
            )
            .expect("first qualified operation")
            .expect("first qualified result")
            .transfer_id,
        first.transfer_id
    );
    assert_eq!(
        store
            .blob_for_owned_operation_with_policy(
                &policy,
                &BlobOperationOwner {
                    publisher: services.publisher.identity(),
                    operation: second_key,
                },
                &second_intent,
            )
            .expect("second qualified operation")
            .expect("second qualified result")
            .transfer_id,
        second.transfer_id
    );

    drop(store);
    let predecessor_digest = blob_database_digest(&root.database);
    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("idempotent qualified-operation reopen");
    drop(reopened);
    assert_eq!(
        blob_database_digest(&root.database),
        predecessor_digest,
        "current owner-qualified operation rows must not be rewritten"
    );

    let migration_root = BlobTestRoot::new("publisher-qualified-operation-migration");
    let mut migration_services = blob_services(0xe3);
    let migration_store =
        Store::open_for_mission(&migration_root.database, migration_services.authority)
            .expect("operation migration store");
    let migration_plaintext = b"pre-owner operation remains exact".to_vec();
    let migration_prepared = prepared_blob(&migration_plaintext);
    let (migrated_blob, migration_operation, migration_intent) = publish_blob(
        &migration_store,
        &mut migration_services,
        &migration_prepared,
        &migration_plaintext,
        1,
        b"raw-predecessor-operation",
    );
    let migration_owner = BlobOperationOwner::new(
        migration_services.publisher.identity(),
        migration_operation.clone(),
    );
    let owned_key = blob_operation_owner_key(&migration_owner).expect("owned operation key");
    drop(migration_store);

    let database = Database::open(&migration_root.database).expect("migration database");
    let write = database.begin_write().expect("migration predecessor write");
    let value = write
        .open_table(BLOB_OPERATIONS)
        .expect("migration operations")
        .remove(owned_key.as_slice())
        .expect("remove owned operation")
        .expect("owned operation exists")
        .value()
        .to_vec();
    write
        .open_table(BLOB_OPERATIONS)
        .expect("migration operations")
        .insert(migration_operation.as_bytes(), value.as_slice())
        .expect("insert raw predecessor operation");
    lifecycle::remove_operation_owner(&write, migrated_blob.transfer_id, &owned_key)
        .expect("remove owned inverse operation");
    lifecycle::insert_operation_owner(
        &write,
        migrated_blob.transfer_id,
        migration_operation.as_bytes(),
    )
    .expect("insert raw predecessor inverse operation");
    let mut metadata = write.open_table(METADATA).expect("migration metadata");
    let operation_bytes = metadata
        .get(BLOB_OPERATION_TOTAL_BYTES)
        .expect("read operation bytes")
        .expect("operation bytes exist")
        .value();
    metadata
        .insert(
            BLOB_OPERATION_TOTAL_BYTES,
            operation_bytes
                .checked_sub(BLOB_OPERATION_OWNER_KEY_PREFIX_BYTES as u64)
                .expect("owned-key overhead is accounted"),
        )
        .expect("downgrade operation byte accounting");
    metadata
        .remove(BLOB_OPERATION_KEY_SCHEMA_VERSION_FIELD)
        .expect("remove ownership schema marker");
    drop(metadata);
    write.commit().expect("commit raw operation predecessor");
    drop(database);

    let raw_digest = blob_database_digest(&migration_root.database);
    Store::inspect_existing(&migration_root.database)
        .expect("read-only inspection accepts exact raw predecessor");
    assert_eq!(blob_database_digest(&migration_root.database), raw_digest);
    let migrated = Store::open_for_mission(&migration_root.database, migration_services.authority)
        .expect("atomically migrate raw operation ownership");
    let migrated_policy = migrated
        .control_policy_snapshot()
        .expect("migrated operation policy");
    assert_eq!(
        migrated
            .blob_for_owned_operation_with_policy(
                &migrated_policy,
                &migration_owner,
                &migration_intent,
            )
            .expect("migrated owned lookup")
            .expect("migrated owned result")
            .transfer_id,
        migrated_blob.transfer_id
    );
    drop(migrated);
    let migrated_digest = blob_database_digest(&migration_root.database);
    assert_ne!(migrated_digest, raw_digest);
    drop(
        Store::open_for_mission(&migration_root.database, migration_services.authority)
            .expect("idempotent owned-operation migration reopen"),
    );
    assert_eq!(
        blob_database_digest(&migration_root.database),
        migrated_digest
    );

    let retired_root = BlobTestRoot::new("publisher-qualified-retired-operation");
    let mut retired_services = blob_services(0xe4);
    let retired = seed_retired_store_fixture(&retired_root, &mut retired_services);
    let retired_owner =
        decode_blob_operation_owner_key(&retired.operation_storage_key).expect("retired owner key");
    assert_eq!(
        retired_owner.publisher,
        retired_services.publisher.identity()
    );
    let retired_database = Database::open(&retired_root.database).expect("retired database");
    let write = retired_database
        .begin_write()
        .expect("retired predecessor write");
    let retired_value = write
        .open_table(BLOB_OPERATIONS)
        .expect("retired operations")
        .remove(retired.operation_storage_key.as_slice())
        .expect("remove retired operation")
        .expect("retired operation exists")
        .value()
        .to_vec();
    let (reason, generation, _, intent_digest, age) =
        lifecycle::operation_retirement(&retired_value)
            .expect("decode retired operation")
            .expect("operation is retired");
    let raw_digest: [u8; 32] = Sha256::digest(retired_owner.operation.as_bytes()).into();
    let raw_retired =
        lifecycle::retired_operation_record(reason, generation, raw_digest, intent_digest, age);
    write
        .open_table(BLOB_OPERATIONS)
        .expect("retired operations")
        .insert(retired_owner.operation.as_bytes(), raw_retired.as_slice())
        .expect("insert raw retired predecessor");
    lifecycle::replace_operation_retirement_authority(
        &write,
        retired.operation_digest,
        &retired.operation_storage_key,
        raw_digest,
        retired_owner.operation.as_bytes(),
        Some(retired.operation_deadline),
    )
    .expect("downgrade retired operation authority");
    let mut metadata = write.open_table(METADATA).expect("retired metadata");
    let operation_bytes = metadata
        .get(BLOB_OPERATION_TOTAL_BYTES)
        .expect("retired operation bytes")
        .expect("retired operation accounting exists")
        .value();
    metadata
        .insert(
            BLOB_OPERATION_TOTAL_BYTES,
            operation_bytes
                .checked_sub(BLOB_OPERATION_OWNER_KEY_PREFIX_BYTES as u64)
                .expect("owned retired key overhead is accounted"),
        )
        .expect("downgrade retired operation accounting");
    metadata
        .remove(BLOB_OPERATION_KEY_SCHEMA_VERSION_FIELD)
        .expect("remove retired ownership marker");
    drop(metadata);
    write.commit().expect("commit retired predecessor");
    drop(retired_database);

    let retired_predecessor_digest = blob_database_digest(&retired_root.database);
    Store::inspect_existing(&retired_root.database).expect("inspect retired operation predecessor");
    assert_eq!(
        blob_database_digest(&retired_root.database),
        retired_predecessor_digest
    );
    drop(
        Store::open_for_mission(&retired_root.database, retired_services.authority)
            .expect("migrate retired operation ownership"),
    );
    let migrated_retired_digest = blob_database_digest(&retired_root.database);
    assert_ne!(migrated_retired_digest, retired_predecessor_digest);
    let retired_database = Database::open(&retired_root.database).expect("retired database");
    let retired_read = retired_database.begin_read().expect("retired read");
    let retired_value = retired_read
        .open_table(BLOB_OPERATIONS)
        .expect("retired operations")
        .get(retired.operation_storage_key.as_slice())
        .expect("migrated retired operation lookup")
        .expect("migrated retired operation exists")
        .value()
        .to_vec();
    assert!(
        lifecycle::operation_retirement(&retired_value)
            .expect("decode migrated retired operation")
            .is_some()
    );
}

#[test]
fn prepared_local_blob_allocates_one_dot_only_at_atomic_commit() {
    // Break caught: provisional canonical preparation must not consume a
    // publisher dot that an unrelated publication can commit first.
    let root = BlobTestRoot::new("atomic-final-blob-allocation");
    let mut services = blob_services(0xe2);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("atomic allocation store");
    let policy = store
        .control_policy_snapshot()
        .expect("atomic allocation policy");
    let publisher = services.publisher.identity();

    let final_plaintext = b"prepared before its causal identity exists".to_vec();
    let final_prepared = prepared_blob(&final_plaintext);
    let finished = finish_variant(
        &store,
        &services.publisher,
        &final_prepared,
        &final_plaintext,
        1,
    )
    .expect("finish provisional content");
    let provisional_reservation = BlobReservation {
        control_policy: policy,
        publisher,
        topic: blob_topic(),
        scope: blob_scope(),
        ttl_ms: None,
        local_initial_sample: None,
        previous_counter: 0,
        counter: 1,
        context: VersionVector::default(),
        durable_counter: false,
    };
    let (provisional_blob, _) = verified_blob_for_reservation(
        &mut services,
        &provisional_reservation,
        &finished,
        Priority::Immediate,
        1,
    );
    let completion = store
        .completed_local_blob(&provisional_blob, finished.manifest_bytes())
        .expect("complete provisional content without semantic allocation");
    {
        let read = store
            .database
            .begin_read()
            .expect("preparation ledger read");
        assert_eq!(
            read.open_table(PUBLISHER_HIGH_WATER)
                .expect("publisher high-water")
                .get(publisher.as_slice())
                .expect("read publisher high-water")
                .map_or(0, |value| value.value()),
            0
        );
        assert!(
            read.open_table(CAUSAL_FRONTIER)
                .expect("causal frontier")
                .is_empty()
                .expect("frontier emptiness")
        );
    }

    let unrelated_plaintext = b"unrelated publication commits first".to_vec();
    let unrelated_prepared = prepared_blob(&unrelated_plaintext);
    let (unrelated, _, _) = publish_blob(
        &store,
        &mut services,
        &unrelated_prepared,
        &unrelated_plaintext,
        1,
        b"unrelated-before-final-allocation",
    );
    assert_eq!(unrelated.header.stamp.dot.counter, 1);

    let operation =
        BlobOperationKey::new(b"atomic-final-allocation".to_vec()).expect("atomic operation");
    let intent = BlobPublicationIntent::new(
        publisher,
        blob_topic(),
        blob_scope(),
        Priority::Immediate,
        final_prepared.id(),
    )
    .expect("atomic intent");
    let request = BlobOperationRequest::new(&operation, &intent);
    let inserted = store
        .commit_prepared_local_blob_once_with_policy(
            &policy,
            &request,
            None,
            None,
            None,
            &completion,
            |reservation| {
                Ok(verified_blob_for_reservation(
                    &mut services,
                    reservation,
                    &finished,
                    Priority::Immediate,
                    1,
                ))
            },
        )
        .expect("atomic final commit");
    assert!(inserted.inserted());
    assert_eq!(inserted.blob().header.stamp.dot.counter, 2);
    assert_eq!(inserted.blob().header.stamp.context.counter(&publisher), 1);

    let retried = store
        .commit_prepared_local_blob_once_with_policy(
            &policy,
            &request,
            None,
            None,
            None,
            &completion,
            |_| panic!("exact retry must not rebuild the canonical source"),
        )
        .expect("exact atomic retry");
    assert_eq!(retried.blob(), inserted.blob());
    assert!(!retried.inserted());
    let read = store
        .database
        .begin_read()
        .expect("final causal-ledger read");
    assert_eq!(
        read.open_table(PUBLISHER_HIGH_WATER)
            .expect("publisher high-water")
            .get(publisher.as_slice())
            .expect("read publisher high-water")
            .expect("publisher high-water row")
            .value(),
        2
    );
}

#[test]
fn blob_publication_intent_preserves_durable_digest_and_binds_exact_finite_ttl() {
    // Mutation caught: routing durable intent through the new finite
    // canonical form would change the historical operation digest.
    let durable = BlobPublicationIntent::new(
        [0x11; 32],
        Topic::new("ttl-intent").expect("topic"),
        Scope::new("mission/ttl-intent").expect("scope"),
        Priority::Immediate,
        BlobId::from_bytes([0x22; 32]),
    )
    .expect("durable intent");
    assert_eq!(
        durable.digest(),
        [
            0x13, 0x4b, 0x65, 0x52, 0xde, 0xbe, 0xb6, 0x25, 0x69, 0xe7, 0xf8, 0x74, 0xfa, 0x8d,
            0x41, 0x5b, 0xd2, 0xb5, 0x34, 0xda, 0xc0, 0xa1, 0xb2, 0xd7, 0xab, 0x0f, 0xf0, 0x03,
            0x4b, 0xda, 0x07, 0x22,
        ]
    );
    assert_eq!(durable.ttl_ms(), None);

    // Mutation caught: omitting the positive TTL (or its finite tag) from
    // canonical intent would make distinct retries falsely idempotent.
    let finite = BlobPublicationIntent::new_with_ttl(
        [0x11; 32],
        Topic::new("ttl-intent").expect("topic"),
        Scope::new("mission/ttl-intent").expect("scope"),
        Priority::Immediate,
        BlobId::from_bytes([0x22; 32]),
        Some(1_000),
    )
    .expect("finite intent");
    assert_eq!(
        finite.digest(),
        [
            0xe7, 0xa6, 0x8d, 0x9a, 0xea, 0xf2, 0x2b, 0xd3, 0x0c, 0xc4, 0xcb, 0x0b, 0xea, 0x04,
            0x5a, 0xeb, 0x78, 0xbd, 0x52, 0x87, 0x8e, 0x17, 0x6b, 0x59, 0x08, 0xc1, 0x6c, 0xd9,
            0x87, 0x21, 0x0e, 0xd0,
        ]
    );
    assert_eq!(finite.ttl_ms(), Some(1_000));
    assert_ne!(finite.digest(), durable.digest());

    let other_ttl = BlobPublicationIntent::new_with_ttl(
        [0x11; 32],
        Topic::new("ttl-intent").expect("topic"),
        Scope::new("mission/ttl-intent").expect("scope"),
        Priority::Immediate,
        BlobId::from_bytes([0x22; 32]),
        Some(1_001),
    )
    .expect("other finite intent");
    assert_ne!(finite.digest(), other_ttl.digest());

    // Mutation caught: accepting `Some(0)` would create a finite identity
    // that is expired at admission and contradicts the selected profile.
    assert!(matches!(
        BlobPublicationIntent::new_with_ttl(
            [0x11; 32],
            Topic::new("ttl-intent").expect("topic"),
            Scope::new("mission/ttl-intent").expect("scope"),
            Priority::Immediate,
            BlobId::from_bytes([0x22; 32]),
            Some(0),
        ),
        Err(StoreError::Blob(BlobStoreError::InvalidPublication(_)))
    ));
}

#[test]
fn publication_reopen_exact_retry_duplicate_no_growth_and_epoch_partition() {
    let root = BlobTestRoot::new("reopen-dedup-rekey");
    let mut services = blob_services(0x61);
    let plaintext = vec![0x5a; SELECTED_BLOB_CHUNK_SIZE as usize + 17];
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority).expect("store");
    let (stored, operation, intent) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"publish-one",
    );
    let first = store.blob_stats().expect("first Blob stats");
    assert_eq!(first.publications, 1);
    assert_eq!(first.operations, 1);
    assert_eq!(first.variants, 1);
    assert_eq!(first.finalized_variants, 1);
    assert_eq!(first.committed_chunks, 2);

    let policy = store.control_policy_snapshot().expect("retry policy");
    let request = BlobOperationRequest::new(&operation, &intent);
    assert_eq!(
        store
            .blob_for_operation_with_policy(&policy, &request)
            .expect("exact retry preflight"),
        Some(stored.clone())
    );
    let changed_intent = BlobPublicationIntent::new(
        services.publisher.identity(),
        blob_topic(),
        blob_scope(),
        Priority::Routine,
        prepared.id(),
    )
    .expect("changed intent");
    assert!(matches!(
        store.blob_for_operation_with_policy(
            &policy,
            &BlobOperationRequest::new(&operation, &changed_intent),
        ),
        Err(StoreError::Blob(BlobStoreError::OperationConflict))
    ));
    assert_eq!(store.blob_stats().expect("retry stats"), first);

    let same = finish_variant(&store, &services.publisher, &prepared, &plaintext, 1)
        .expect("repeat same variant");
    assert_eq!(same.id(), stored.blob_id);
    assert_eq!(store.blob_stats().expect("same variant stats"), first);

    let epoch_two = finish_variant(&store, &services.publisher, &prepared, &plaintext, 2)
        .expect("separate epoch variant");
    assert_eq!(epoch_two.id(), stored.blob_id);
    let partitioned = store.blob_stats().expect("partitioned stats");
    assert_eq!(partitioned.variants, 2);
    assert_eq!(partitioned.finalized_variants, 2);
    assert_eq!(partitioned.committed_chunks, 4);
    assert_ne!(
        blob_variant_id(stored.blob_id, &[0; 32], 1),
        blob_variant_id(stored.blob_id, &[0; 32], 2)
    );
    drop(store);

    let reopened = Store::open_for_mission(&root.database, services.authority).expect("reopen");
    assert_eq!(reopened.blob_stats().expect("reopened stats"), partitioned);
    let current = reopened.control_policy_snapshot().expect("reopened policy");
    assert_eq!(
        reopened
            .blob_for_operation_with_policy(
                &current,
                &BlobOperationRequest::new(&operation, &intent),
            )
            .expect("reopened exact retry"),
        Some(stored)
    );
    drop(reopened);
    assert_eq!(
        Store::inspect_existing(&root.database)
            .expect("strict Blob inspection")
            .blob_stats,
        partitioned
    );

    let finite_root = BlobTestRoot::new("local-finite-operation-retry");
    let finite_store = Store::open_for_mission(&finite_root.database, services.authority)
        .expect("local finite store");
    let finite_plaintext = b"local finite operation identity".to_vec();
    let finite_prepared = prepared_blob(&finite_plaintext);
    let finite_checkpoint = CustodySample {
        clock_id: [0x62; 16],
        tick_ms: 1_000,
    };
    let finite_generation = {
        let write = finite_store
            .database
            .begin_write()
            .expect("local finite continuity writer");
        let continuity = custody::observe_continuity_write(&write, finite_checkpoint)
            .expect("local finite continuity");
        write.commit().expect("commit local finite continuity");
        continuity.generation()
    };
    let finite_proof = prepare_blob_proof_with_lifetime(
        &finite_store,
        &mut services,
        &finite_prepared,
        &finite_plaintext,
        1,
        Priority::Immediate,
        Some(5_000),
    );
    let finite_age = custody::LowerBoundAgeCheckpoint {
        cumulative_age_ms: 250,
        checkpoint: Some(finite_checkpoint),
        continuity_generation: finite_generation,
        continuity_lost: false,
    };
    let finite_operation =
        BlobOperationKey::new(b"local-finite-operation".to_vec()).expect("finite operation");
    let finite_intent = BlobPublicationIntent::new_with_ttl(
        services.publisher.identity(),
        blob_topic(),
        blob_scope(),
        Priority::Immediate,
        finite_prepared.id(),
        Some(5_000),
    )
    .expect("finite intent");
    let finite_request = BlobOperationRequest::new(&finite_operation, &finite_intent);
    let inserted = finite_store
        .commit_reserved_local_finite_blob_once_with_policy(
            &finite_proof.policy,
            &finite_request,
            &finite_proof.reservation,
            &finite_proof.blob,
            &finite_proof.sealed,
            &finite_proof.completion,
            finite_age,
        )
        .expect("commit local finite Blob");
    let finite_transfer = match inserted {
        BlobOnceOutcome::Inserted { blob } => blob.transfer_id,
        other => panic!("unexpected local finite insertion: {other:?}"),
    };
    let stored_finite_lifetime = |store: &Store| {
        let read = store.database.begin_read().expect("local finite read");
        let encoded = read
            .open_table(BLOB_PUBLICATIONS)
            .expect("local finite publications")
            .get(finite_transfer.as_bytes().as_slice())
            .expect("local finite lookup")
            .expect("local finite publication")
            .value()
            .to_vec();
        decode_blob_metadata(&encoded)
            .expect("local finite metadata")
            .lifetime
    };
    let expected_finite = BlobLifetime::Finite {
        ttl_ms: 5_000,
        age: finite_age,
        provenance: BlobFiniteProvenance::Local,
    };
    assert_eq!(stored_finite_lifetime(&finite_store), expected_finite);
    let finite_stats = finite_store.blob_stats().expect("finite operation stats");
    assert!(matches!(
        finite_store
            .commit_reserved_local_finite_blob_once_with_policy(
                &finite_proof.policy,
                &finite_request,
                &finite_proof.reservation,
                &finite_proof.blob,
                &finite_proof.sealed,
                &finite_proof.completion,
                finite_age,
            )
            .expect("exact finite retry"),
        BlobOnceOutcome::Existing { .. }
    ));
    assert_eq!(
        finite_store.blob_stats().expect("finite retry stats"),
        finite_stats
    );

    for conflicting in [
        BlobPublicationIntent::new(
            services.publisher.identity(),
            blob_topic(),
            blob_scope(),
            Priority::Immediate,
            finite_prepared.id(),
        )
        .expect("durable conflict"),
        BlobPublicationIntent::new_with_ttl(
            services.publisher.identity(),
            blob_topic(),
            blob_scope(),
            Priority::Immediate,
            finite_prepared.id(),
            Some(5_001),
        )
        .expect("TTL conflict"),
    ] {
        assert!(matches!(
            finite_store.blob_for_operation_with_policy(
                &finite_proof.policy,
                &BlobOperationRequest::new(&finite_operation, &conflicting),
            ),
            Err(StoreError::Blob(BlobStoreError::OperationConflict))
        ));
    }
    assert!(matches!(
        finite_store.reserve_blob_with_lifetime_policy(
            &finite_proof.policy,
            services.publisher.identity(),
            &blob_topic(),
            &blob_scope(),
            Some(0),
        ),
        Err(StoreError::Blob(BlobStoreError::InvalidPublication(_)))
    ));
    // Mutation caught: local finite commit must bind exact TTL into the
    // reservation, intent, metadata, and operation retry identity.
    drop(finite_store);
    let finite_reopened = Store::open_for_mission(&finite_root.database, services.authority)
        .expect("reopen local finite store");
    assert_eq!(stored_finite_lifetime(&finite_reopened), expected_finite);

    // Mutation caught: a durable publication under the same operation key
    // cannot be reinterpreted as finite after restart.
    let durable_as_finite = BlobPublicationIntent::new_with_ttl(
        services.publisher.identity(),
        blob_topic(),
        blob_scope(),
        Priority::Immediate,
        prepared.id(),
        Some(5_000),
    )
    .expect("durable-to-finite conflict");
    let reopened_durable = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen durable operation store");
    assert!(matches!(
        reopened_durable.blob_for_operation_with_policy(
            &reopened_durable
                .control_policy_snapshot()
                .expect("durable policy"),
            &BlobOperationRequest::new(&operation, &durable_as_finite),
        ),
        Err(StoreError::Blob(BlobStoreError::OperationConflict))
    ));
}

#[test]
fn operation_preflight_rejects_orphan_without_depot_work() {
    let root = BlobTestRoot::new("orphan-operation-preflight");
    let mut services = blob_services(0x60);
    let plaintext = vec![0x60; 2_049];
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("orphan-operation store");
    let (_, operation, intent) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"orphan-operation",
    );
    let policy = store
        .control_policy_snapshot()
        .expect("orphan operation policy");
    let operation_key = blob_operation_owner_key(&BlobOperationOwner::new(
        intent.publisher(),
        operation.clone(),
    ))
    .expect("owned operation key");
    let before_io = depot::test_depot_io_counts(&store);
    let write = store
        .database
        .begin_write()
        .expect("truncated operation mutation write");
    write
        .open_table(BLOB_OPERATIONS)
        .expect("truncated operation table")
        .insert(operation_key.as_slice(), [0u8].as_slice())
        .expect("truncate operation row");
    write.commit().expect("commit truncated operation row");
    let truncated = store
        .blob_for_operation_with_policy(&policy, &BlobOperationRequest::new(&operation, &intent))
        .expect_err("truncated operation cannot become an ordinary error");
    assert!(matches!(
        truncated,
        StoreError::Blob(BlobStoreError::SchemaInvariant(_))
    ));

    let encoded = encode_blob_operation_record(BlobOperationRecord {
        transfer_id: BlobTransferId::new([0xf7; 32]),
        intent_digest: intent.digest(),
    });
    let write = store
        .database
        .begin_write()
        .expect("orphan operation mutation write");
    write
        .open_table(BLOB_OPERATIONS)
        .expect("orphan operation table")
        .insert(operation_key.as_slice(), encoded.as_slice())
        .expect("orphan operation mutation");
    write.commit().expect("commit orphan operation");
    let orphan = store
        .blob_for_operation_with_policy(&policy, &BlobOperationRequest::new(&operation, &intent))
        .expect_err("present operation cannot resolve as ordinary absence");
    assert!(matches!(
        orphan,
        StoreError::Blob(BlobStoreError::SchemaInvariant(_))
    ));
    assert_eq!(
        depot::test_depot_io_counts(&store),
        before_io,
        "operation preflight cannot open or mutate the depot"
    );
}

#[test]
fn operation_row_and_byte_caps_roll_back_atomically_and_survive_reopen() {
    for byte_cap in [false, true] {
        let root = BlobTestRoot::new(if byte_cap {
            "operation-bytes"
        } else {
            "operation-rows"
        });
        let mut services = blob_services(if byte_cap { 0x80 } else { 0x81 });
        let plaintext = vec![if byte_cap { 0x80 } else { 0x81 }; 512];
        let prepared = prepared_blob(&plaintext);
        let store = Store::open_for_mission(&root.database, services.authority).expect("store");
        let (stored, _, _) = publish_blob(
            &store,
            &mut services,
            &prepared,
            &plaintext,
            1,
            b"original-operation",
        );
        let write = store.database.begin_write().expect("seed operation ledger");
        let mut tracked_byte_cap_bytes = None;
        {
            let mut operations = write.open_table(BLOB_OPERATIONS).expect("operations");
            if byte_cap {
                let mut operation_bytes = operations
                    .iter()
                    .expect("operation rows")
                    .map(|row| {
                        row.map(|(key, value)| {
                            let key_bytes =
                                u64::try_from(key.value().len()).expect("operation key bytes");
                            let value_bytes =
                                u64::try_from(value.value().len()).expect("operation value bytes");
                            key_bytes
                                .checked_add(value_bytes)
                                .expect("operation row bytes")
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .expect("operation row lengths")
                    .into_iter()
                    .sum::<u64>();
                let mut index = 0u32;
                loop {
                    let mut raw_key = vec![b'b'; 200];
                    raw_key[..4].copy_from_slice(&index.to_be_bytes());
                    let key = blob_operation_owner_key(&BlobOperationOwner::new(
                        services.publisher.identity(),
                        BlobOperationKey::new(raw_key).expect("byte-cap operation key"),
                    ))
                    .expect("byte-cap operation owner key");
                    let encoded = lifecycle::active_operation_record(
                        &write,
                        &encode_blob_operation_record(BlobOperationRecord {
                            transfer_id: stored.transfer_id,
                            intent_digest: [u8::try_from(index % 251).expect("intent byte"); 32],
                        }),
                    )
                    .expect("wrap byte-cap operation");
                    let incoming_bytes = u64::try_from(key.len())
                        .expect("incoming operation key bytes")
                        .checked_add(
                            u64::try_from(encoded.len()).expect("incoming operation value bytes"),
                        )
                        .expect("incoming operation bytes");
                    let next_bytes = operation_bytes
                        .checked_add(incoming_bytes)
                        .expect("operation bytes");
                    let next_count = operations.len().expect("operation rows") + 1;
                    let next_limit = MAX_BLOB_OPERATION_BYTES
                        + next_count * BLOB_OPERATION_OWNER_KEY_PREFIX_BYTES as u64;
                    if next_bytes > next_limit - 64 {
                        break;
                    }
                    operations
                        .insert(key.as_slice(), encoded.as_slice())
                        .expect("seed byte-cap operation");
                    lifecycle::insert_operation_owner(&write, stored.transfer_id, key.as_slice())
                        .expect("index byte-cap operation owner");
                    operation_bytes = next_bytes;
                    index = index.checked_add(1).expect("operation index");
                }
                tracked_byte_cap_bytes = Some(operation_bytes);
            } else {
                for index in 1..MAX_BLOB_OPERATIONS {
                    let key = blob_operation_owner_key(&BlobOperationOwner::new(
                        services.publisher.identity(),
                        BlobOperationKey::new(format!("r{index:04}").into_bytes())
                            .expect("row-cap operation key"),
                    ))
                    .expect("row-cap operation owner key");
                    let encoded = lifecycle::active_operation_record(
                        &write,
                        &encode_blob_operation_record(BlobOperationRecord {
                            transfer_id: stored.transfer_id,
                            intent_digest: [u8::try_from(index % 251).expect("intent byte"); 32],
                        }),
                    )
                    .expect("wrap row-cap operation");
                    operations
                        .insert(key.as_slice(), encoded.as_slice())
                        .expect("seed row-cap operation");
                    lifecycle::insert_operation_owner(&write, stored.transfer_id, key.as_slice())
                        .expect("index row-cap operation owner");
                }
            }
        }
        let (count, bytes) = {
            let operations = write.open_table(BLOB_OPERATIONS).expect("operations");
            let count = operations.len().expect("operation count");
            let bytes = operations
                .iter()
                .expect("operation rows")
                .map(|row| {
                    row.map(|(key, value)| {
                        u64::try_from(key.value().len() + value.value().len())
                            .expect("operation row bytes")
                    })
                })
                .collect::<Result<Vec<_>, _>>()
                .expect("operation row lengths")
                .into_iter()
                .sum::<u64>();
            (count, bytes)
        };
        if byte_cap {
            assert_eq!(
                bytes,
                tracked_byte_cap_bytes.expect("tracked byte-cap operation bytes")
            );
        }
        {
            let mut metadata = write.open_table(METADATA).expect("metadata");
            metadata
                .insert(BLOB_OPERATION_COUNT, count)
                .expect("operation count accounting");
            metadata
                .insert(BLOB_OPERATION_TOTAL_BYTES, bytes)
                .expect("operation byte accounting");
        }
        write.commit().expect("commit seeded operation ledger");
        drop(store);

        let reopened = Store::open_for_mission(&root.database, services.authority)
            .expect("reopen seeded operation ledger");
        let before = reopened
            .blob_stats()
            .expect("operation stats before rejection");
        assert_eq!(before.operations, count);
        assert_eq!(before.operation_bytes, bytes);
        let operation = BlobOperationKey::new(vec![b'z'; 256]).expect("new operation");
        let intent = BlobPublicationIntent::new(
            services.publisher.identity(),
            blob_topic(),
            blob_scope(),
            Priority::Immediate,
            stored.blob_id,
        )
        .expect("operation intent");
        let request = BlobOperationRequest::new(&operation, &intent);
        let write = reopened
            .database
            .begin_write()
            .expect("rejected operation write");
        let error = insert_blob_operation(&write, reopened.limits, &request, stored.transfer_id)
            .expect_err("operation cap must reject");
        if byte_cap {
            assert!(matches!(
                error,
                StoreError::Blob(BlobStoreError::OperationByteLimitExceeded { .. })
            ));
        } else {
            assert!(matches!(
                error,
                StoreError::Blob(BlobStoreError::OperationLimitExceeded { .. })
            ));
        }
        drop(write);
        assert_eq!(reopened.blob_stats().expect("post-rejection stats"), before);
        drop(reopened);
        assert_eq!(
            Store::inspect_existing(&root.database)
                .expect("strict operation inspection")
                .blob_stats,
            before
        );
    }
}

#[test]
fn stale_future_epoch_and_revocation_reject_before_operation_replay() {
    let root = BlobTestRoot::new("policy-before-replay");
    let mut services = blob_services(0x82);
    let plaintext = vec![0x82; 1_024];
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority).expect("store");
    let (_stored, operation, intent) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"policy-operation",
    );
    let stale = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 1);
    let current = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 2);
    let future = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 3);
    for proof in [&stale, &current, &future] {
        proof
            .blob
            .verify_exact_manifest(&proof.manifest_bytes)
            .expect("proof retains exact manifest bytes");
    }
    let request = BlobOperationRequest::new(&operation, &intent);

    let effect_id = ControlTransferId::new([0x82; 32]);
    {
        let write = store.database.begin_write().expect("epoch write");
        let encoded = encode_scope_epoch_index(2, effect_id);
        write
            .open_table(CONTROL_SCOPE_EPOCHS)
            .expect("scope epochs")
            .insert(blob_scope().as_str(), encoded.as_slice())
            .expect("activate epoch two");
        write.commit().expect("commit epoch two");
    }
    assert!(matches!(
        store.commit_reserved_blob_once_with_policy(
            &stale.policy,
            &request,
            &stale.reservation,
            &stale.blob,
            &stale.sealed,
            &stale.completion,
        ),
        Err(StoreError::Blob(BlobStoreError::KeyEpochStale {
            current: 2,
            received: 1,
        }))
    ));
    assert!(matches!(
        store.commit_reserved_blob_once_with_policy(
            &future.policy,
            &request,
            &future.reservation,
            &future.blob,
            &future.sealed,
            &future.completion,
        ),
        Err(StoreError::Blob(BlobStoreError::KeyEpochNotActive {
            current: 2,
            received: 3,
        }))
    ));

    {
        let write = store.database.begin_write().expect("revocation write");
        let encoded = encode_revocation_index(services.authority, 1, effect_id);
        write
            .open_table(CONTROL_REVOCATIONS)
            .expect("revocations")
            .insert(services.publisher.identity().as_slice(), encoded.as_slice())
            .expect("revoke publisher");
        write.commit().expect("commit revocation");
    }
    assert!(matches!(
        store.commit_reserved_blob_once_with_policy(
            &current.policy,
            &request,
            &current.reservation,
            &current.blob,
            &current.sealed,
            &current.completion,
        ),
        Err(StoreError::Blob(BlobStoreError::PublisherRevoked(publisher)))
            if publisher == services.publisher.identity()
    ));
    assert_eq!(
        store
            .blob_stats()
            .expect("policy rejection stats")
            .publications,
        1
    );
}
