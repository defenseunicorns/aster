use super::*;

fn assert_blob_lifecycle_current_shape(
    path: &Path,
    lineage_rows: u64,
    replay_rows: u64,
    reference_rows: u64,
    publication_rows: u64,
    operation_rows: u64,
) {
    let expected = [
        lifecycle::BLOB_LIFECYCLE_METADATA.name(),
        lifecycle::BLOB_VARIANT_REFERENCES.name(),
        lifecycle::BLOB_LINEAGE_FENCES.name(),
        lifecycle::BLOB_REPLAY_FENCES.name(),
        lifecycle::BLOB_MAINTENANCE_CURSORS.name(),
        lifecycle::BLOB_OPERATION_OWNERS.name(),
        lifecycle::BLOB_DELIVERY_OWNERS.name(),
        lifecycle::BLOB_RETENTION_DEADLINES.name(),
        lifecycle::BLOB_TTL_DEADLINES.name(),
        lifecycle::BLOB_TTL_EXPIRY_CURSORS.name(),
        lifecycle::BLOB_RETIREMENT_RESOLVERS.name(),
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<BTreeSet<_>>();
    assert_eq!(blob_lifecycle_tables_present(path), expected);
    let database = redb::Builder::new()
        .open_read_only(path)
        .expect("read migrated lifecycle database");
    let read = database.begin_read().expect("read migrated lifecycle");
    assert_eq!(
        read.open_table(lifecycle::BLOB_LINEAGE_FENCES)
            .expect("lineage fences")
            .len()
            .expect("lineage fence count"),
        lineage_rows
    );
    assert_eq!(
        read.open_table(lifecycle::BLOB_REPLAY_FENCES)
            .expect("replay fences")
            .len()
            .expect("replay fence count"),
        replay_rows
    );
    assert_eq!(
        read.open_table(lifecycle::BLOB_VARIANT_REFERENCES)
            .expect("variant references")
            .len()
            .expect("variant reference count"),
        reference_rows
    );
    assert_eq!(
        read.open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
            .expect("maintenance cursors")
            .len()
            .expect("maintenance cursor count"),
        7
    );
    let publications = read
        .open_table(BLOB_PUBLICATIONS)
        .expect("wrapped publications");
    assert_eq!(
        publications.len().expect("publication count"),
        publication_rows
    );
    for row in publications.iter().expect("publication rows") {
        let (_, value) = row.expect("publication row");
        assert_eq!(&value.value()[..2], &[5, 1]);
    }
    let operations = read
        .open_table(BLOB_OPERATIONS)
        .expect("wrapped operations");
    assert_eq!(operations.len().expect("operation count"), operation_rows);
    for row in operations.iter().expect("operation rows") {
        let (_, value) = row.expect("operation row");
        assert_eq!(
            lifecycle::OperationState::decode(&value.value()[1..2])
                .expect("active operation wrapper"),
            lifecycle::OperationState::Active
        );
    }
}

fn blob_lifecycle_digest(path: &Path) -> [u8; 32] {
    let database = redb::Builder::new()
        .open_read_only(path)
        .expect("read lifecycle digest database");
    let read = database.begin_read().expect("lifecycle digest transaction");
    let mut digest = Sha256::new();
    for row in read
        .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
        .expect("lifecycle digest metadata")
        .iter()
        .expect("lifecycle digest metadata rows")
    {
        let (key, value) = row.expect("lifecycle digest metadata row");
        digest.update(key.value().as_bytes());
        digest.update(value.value().to_be_bytes());
    }
    for table in [
        lifecycle::BLOB_VARIANT_REFERENCES,
        lifecycle::BLOB_LINEAGE_FENCES,
        lifecycle::BLOB_REPLAY_FENCES,
        lifecycle::BLOB_OPERATION_OWNERS,
        lifecycle::BLOB_DELIVERY_OWNERS,
        lifecycle::BLOB_RETENTION_DEADLINES,
    ] {
        digest.update(table.name().as_bytes());
        for row in read
            .open_table(table)
            .expect("lifecycle digest table")
            .iter()
            .expect("lifecycle digest rows")
        {
            let (key, value) = row.expect("lifecycle digest row");
            digest.update(key.value());
            digest.update(value.value());
        }
    }
    for row in read
        .open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
        .expect("lifecycle digest cursors")
        .iter()
        .expect("lifecycle digest cursor rows")
    {
        let (key, value) = row.expect("lifecycle digest cursor row");
        digest.update([key.value()]);
        digest.update(value.value());
    }
    digest.finalize().into()
}

#[test]
fn blob_lifecycle_migration_empty_predecessor_is_atomic_and_idempotent() {
    let root = BlobTestRoot::new("lifecycle-empty-predecessor");
    let services = blob_services(0xd0);
    with_blob_lifecycle_predecessor_setup(|| {
        drop(
            Store::open_for_mission(&root.database, services.authority)
                .expect("create empty lifecycle predecessor"),
        );
    });
    strip_blob_lifecycle_schema_for_test(&root.database);
    assert!(blob_lifecycle_tables_present(&root.database).is_empty());

    let predecessor_digest = blob_database_digest(&root.database);
    assert_eq!(
        Store::inspect_existing(&root.database)
            .expect("inspect complete empty predecessor")
            .blob_stats,
        BlobStoreStats::default()
    );
    assert!(blob_lifecycle_tables_present(&root.database).is_empty());
    assert_eq!(blob_database_digest(&root.database), predecessor_digest);

    drop(
        Store::open_for_mission(&root.database, services.authority)
            .expect("migrate empty lifecycle predecessor"),
    );
    assert_blob_lifecycle_current_shape(&root.database, 0, 0, 0, 0, 0);
    let migrated_digest = blob_lifecycle_digest(&root.database);
    drop(
        Store::open_for_mission(&root.database, services.authority)
            .expect("idempotent empty lifecycle reopen"),
    );
    assert_blob_lifecycle_current_shape(&root.database, 0, 0, 0, 0, 0);
    assert_eq!(blob_lifecycle_digest(&root.database), migrated_digest);
}

#[test]
fn blob_ordinary_open_activates_exact_v5_policy_pair_after_authority_is_complete() {
    // Mutations caught: activating only one half of the lifecycle/pressure
    // pair, or omitting one of the persisted v5 deadline/reanchor tables.
    let root = BlobTestRoot::new("blob-policy-v5-active");
    let services = blob_services(0xd8);
    drop(
        Store::open_for_mission(&root.database, services.authority)
            .expect("open ordinary Blob policy store"),
    );
    let database = Database::open(&root.database).expect("ordinary Blob policy database");
    let read = database.begin_read().expect("ordinary Blob policy read");
    assert_eq!(
        read.open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
            .expect("lifecycle metadata")
            .get("schema_version")
            .expect("lifecycle version lookup")
            .expect("lifecycle version")
            .value(),
        5
    );
    assert_eq!(
        read.open_table(pressure::BLOB_PRESSURE_METADATA)
            .expect("pressure metadata")
            .get(pressure::PRESSURE_SCHEMA_VERSION_FIELD)
            .expect("pressure version lookup")
            .expect("pressure version")
            .value(),
        5
    );
    let tables = read
        .list_tables()
        .expect("ordinary Blob policy tables")
        .map(|table| table.name().to_owned())
        .collect::<BTreeSet<_>>();
    assert!(tables.contains(lifecycle::BLOB_TTL_DEADLINES.name()));
    assert!(tables.contains(lifecycle::BLOB_TTL_EXPIRY_CURSORS.name()));
    assert!(tables.contains(pressure::BLOB_PRESSURE_REANCHOR_CURSORS.name()));
}

#[test]
fn blob_policy_pairing_rejects_v4_with_historical_pressure_and_historical_with_v4() {
    // Mutations caught: a boolean current/not-current comparison accepts
    // lifecycle-v3 + pressure-v4, while loose predecessor handling can
    // accept lifecycle-v4 + pressure-v3. Both mixed pairs must fail closed.
    for (case, lifecycle_version, pressure_version) in
        [("v4-pressure-v3", 4, 3), ("v3-pressure-v4", 3, 4)]
    {
        let root = BlobTestRoot::new(case);
        let services = blob_services(if lifecycle_version == 4 { 0xd9 } else { 0xda });
        drop(
            Store::open_for_mission(&root.database, services.authority)
                .expect("create policy-pair fixture"),
        );
        let database = Database::open(&root.database).expect("policy-pair database");
        let write = database.begin_write().expect("policy-pair writer");
        write
            .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
            .expect("lifecycle metadata")
            .insert("schema_version", lifecycle_version)
            .expect("set lifecycle version");
        write
            .open_table(pressure::BLOB_PRESSURE_METADATA)
            .expect("pressure metadata")
            .insert(pressure::PRESSURE_SCHEMA_VERSION_FIELD, pressure_version)
            .expect("set pressure version");
        write.commit().expect("commit mixed policy pair");
        drop(database);
        assert!(
            Store::inspect_existing(&root.database).is_err(),
            "read-only inspection accepted mixed pair {case}"
        );
        assert!(
            Store::open_for_mission(&root.database, services.authority).is_err(),
            "writable open accepted mixed pair {case}"
        );
    }
}

#[test]
fn finite_lifetime_schema_v3_to_v4_is_read_only_safe_atomic_and_idempotent() {
    let root = BlobTestRoot::new("finite-lifetime-v3-migration");
    let source_root = BlobTestRoot::new("finite-lifetime-v3-pending-source");
    let mut services = blob_services(0xe1);
    let retired = seed_retired_store_fixture(&root, &mut services);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("current finite-lifetime schema");
    let plaintext = b"finite lifetime migration fixture";
    let prepared = prepared_blob(plaintext);
    let (first, first_operation, first_intent) = publish_blob(
        &store,
        &mut services,
        &prepared,
        plaintext,
        1,
        b"finite-lifetime-v3-operation-a",
    );
    let second = publish_blob(
        &store,
        &mut services,
        &prepared,
        plaintext,
        1,
        b"finite-lifetime-v3-operation-b",
    )
    .0;
    assert_eq!(first.variant_id, second.variant_id);
    drop(store);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("migration pending source store");
    let target = Store::open_for_mission(&root.database, services.authority)
        .expect("migration pending target store");
    let staging_plaintext = b"finite migration exact unpublished staging".to_vec();
    let staging_prepared = prepared_blob(&staging_plaintext);
    finish_variant(
        &target,
        &services.publisher,
        &staging_prepared,
        &staging_plaintext,
        1,
    )
    .expect("stage migration unpublished variant");
    let pending_plaintext = b"finite migration pending v2 authority".to_vec();
    let pending_prepared = prepared_blob(&pending_plaintext);
    let pending_access =
        ProvisioningAccess::member(blob_scope(), vec![1, 2, 3], vec![blob_topic()])
            .expect("migration pending access");
    let pending_publisher = services
        .provisioner
        .issue_node(&[pending_access])
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("migration pending publisher");
    let live_publisher = std::mem::replace(&mut services.publisher, pending_publisher);
    let pending = prepare_blob_proof(
        &source,
        &mut services,
        &pending_prepared,
        &pending_plaintext,
        1,
    );
    services.publisher = live_publisher;
    let pending_plan = pending
        .blob
        .transfer_plan(&pending.manifest_bytes)
        .expect("migration pending plan");
    let pending_transfer = BlobTransferId::new(pending.blob.envelope_id());
    let policy = target.control_policy_snapshot().expect("migration policy");
    target
        .stage_verified_blob_source_with_policy(
            &policy,
            &pending.blob,
            &pending.sealed,
            &pending_plan,
        )
        .expect("stage migration pending source");
    drop(target);
    drop(source);
    downgrade_blob_lifecycle_to_v3_for_test(&root.database);

    let predecessor = blob_database_digest(&root.database);
    // Mutation caught: read-only inspection must select the predecessor
    // codecs explicitly and must not rewrite any predecessor byte.
    Store::inspect_existing(&root.database).expect("read-only finite predecessor audit");
    assert_eq!(blob_database_digest(&root.database), predecessor);

    let predecessor_database = Database::open(&root.database).unwrap();
    let predecessor_read = predecessor_database.begin_read().unwrap();
    assert_eq!(
        predecessor_read
            .open_table(BLOB_PENDING_SOURCES)
            .unwrap()
            .get(pending_transfer.as_bytes().as_slice())
            .unwrap()
            .unwrap()
            .value()[0],
        PENDING_BLOB_SOURCE_VERSION_V2
    );
    assert!(
        lifecycle::publication_record_is_retired_for_encoding(
            predecessor_read
                .open_table(BLOB_PUBLICATIONS)
                .unwrap()
                .get(retired.transfer.as_bytes().as_slice())
                .unwrap()
                .unwrap()
                .value(),
            lifecycle::PublicationEncodingGeneration::LifecycleV2OrV3,
        )
        .unwrap()
    );
    assert!(
        lifecycle::operation_retirement(
            predecessor_read
                .open_table(BLOB_OPERATIONS)
                .unwrap()
                .get(retired.operation_storage_key.as_slice())
                .unwrap()
                .unwrap()
                .value(),
        )
        .unwrap()
        .is_some()
    );
    assert_eq!(
        predecessor_read
            .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
            .unwrap()
            .get("retired_publication_rows")
            .unwrap()
            .unwrap()
            .value(),
        1
    );
    let predecessor_pressure_root = predecessor_read
        .open_table(pressure::BLOB_PRESSURE_PENDING_ROOTS)
        .unwrap()
        .get(pending_transfer.as_bytes().as_slice())
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    assert!(
        pressure::decode_pending_root_for_generation(
            &predecessor_pressure_root,
            pressure::PressurePendingRootEncodingGeneration::PressureV3,
        )
        .is_ok()
    );
    assert!(pressure::decode_pending_root(&predecessor_pressure_root).is_err());
    assert_eq!(
        predecessor_read
            .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
            .unwrap()
            .get("retired_operation_rows")
            .unwrap()
            .unwrap()
            .value(),
        1
    );
    assert_eq!(
        predecessor_read
            .open_table(BLOB_NETWORK_METADATA)
            .unwrap()
            .get(BLOB_NETWORK_STAGING_ROWS)
            .unwrap()
            .unwrap()
            .value(),
        1
    );
    drop(predecessor_read);
    drop(predecessor_database);

    pressure::TEST_PRESSURE_MIGRATION_FAULT.set(true);
    assert!(Store::open_for_mission(&root.database, services.authority).is_err());
    pressure::TEST_PRESSURE_MIGRATION_FAULT.set(false);
    // Mutation caught: failing after lifecycle apply but during the final
    // pressure rebuild must roll the one top-level transaction back to a
    // wholly predecessor lifecycle and pressure image.
    assert_eq!(blob_database_digest(&root.database), predecessor);

    let migrated_store = Store::open_for_mission(&root.database, services.authority)
        .expect("atomic writable finite-lifetime migration");
    let migrated_policy = migrated_store
        .control_policy_snapshot()
        .expect("migrated active-operation policy");
    assert_eq!(
        migrated_store
            .blob_for_operation_with_policy(
                &migrated_policy,
                &BlobOperationRequest::new(&first_operation, &first_intent),
            )
            .expect("active operation remains active after migration")
            .expect("active operation target remains resolvable")
            .transfer_id,
        first.transfer_id
    );
    drop(migrated_store);
    let migrated_database = Database::open(&root.database).unwrap();
    let migrated_read = migrated_database.begin_read().unwrap();
    let shared_summary = pressure::decode_variant_summary(
        migrated_read
            .open_table(pressure::BLOB_PRESSURE_VARIANT_SUMMARIES)
            .unwrap()
            .get(first.variant_id.as_bytes().as_slice())
            .unwrap()
            .unwrap()
            .value(),
    )
    .unwrap();
    assert_eq!(shared_summary.publication_roots, 2);
    assert_eq!(shared_summary.pending_roots, 0);
    let migrated_pending = decode_pending_blob_source(
        migrated_read
            .open_table(BLOB_PENDING_SOURCES)
            .unwrap()
            .get(pending_transfer.as_bytes().as_slice())
            .unwrap()
            .unwrap()
            .value(),
    )
    .unwrap();
    let migrated_pressure_root = pressure::decode_pending_root(
        migrated_read
            .open_table(pressure::BLOB_PRESSURE_PENDING_ROOTS)
            .unwrap()
            .get(pending_transfer.as_bytes().as_slice())
            .unwrap()
            .unwrap()
            .value(),
    )
    .unwrap();
    assert_eq!(
        migrated_pressure_root.authenticated_source_binding,
        migrated_pending.authenticated_source_binding
    );
    let retired_publication = migrated_read
        .open_table(BLOB_PUBLICATIONS)
        .unwrap()
        .get(retired.transfer.as_bytes().as_slice())
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    assert_eq!(
        lifecycle::publication_retirement(&retired_publication)
            .unwrap()
            .expect("retired publication remains retired")
            .0,
        retired.retirement_reason
    );
    assert!(
        lifecycle::retired_publication_payload(&retired_publication)
            .unwrap()
            .is_some(),
        "retained compact retirement keeps its exact resolver payload"
    );
    let retired_operation = migrated_read
        .open_table(BLOB_OPERATIONS)
        .unwrap()
        .get(retired.operation_storage_key.as_slice())
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    let (reason, _, operation_digest, intent_digest, _) =
        lifecycle::operation_retirement(&retired_operation)
            .unwrap()
            .expect("retired operation remains retired");
    assert_eq!(reason, retired.retirement_reason);
    assert_eq!(operation_digest, retired.operation_digest);
    assert_eq!(intent_digest, retired.intent_digest);
    drop(migrated_read);
    let resolver_audit = migrated_database.begin_write().unwrap();
    lifecycle::require_publication_retirement_resolver_write(&resolver_audit, retired.transfer)
        .expect("retired publication remains resolvable");
    drop(resolver_audit);
    drop(migrated_database);
    let migrated = blob_database_digest(&root.database);
    let current = Database::open(&root.database).expect("current pressure database");
    lifecycle::reset_lifecycle_schema_enumerations_for_test();
    let audit = current.begin_write().expect("current pressure audit write");
    pressure::require_pressure_consistent_write(&audit).expect("current pressure audit");
    // Mutation caught: selecting a publication decoder by enumerating the
    // lifecycle table group would turn every current-schema transition
    // into an unbounded catalog scan.
    assert_eq!(lifecycle::take_lifecycle_schema_enumerations_for_test(), 0);
    drop(audit);
    drop(current);
    drop(
        Store::open_for_mission(&root.database, services.authority)
            .expect("idempotent current reopen"),
    );
    // Current reopen still performs the required strict cross-index startup
    // audit, but it must not run a second migration reconstruction or
    // rewrite the migrated rows into a different image.
    assert_eq!(blob_database_digest(&root.database), migrated);
}

#[test]
fn blob_lifecycle_migration_reconstructs_shared_pending_staging_and_operations() {
    let root = BlobTestRoot::new("lifecycle-populated-predecessor");
    let source_root = BlobTestRoot::new("lifecycle-pending-source");
    let mut services = blob_services(0xd1);
    let shared_plaintext = b"two publications share one exact retained variant".to_vec();
    let shared = prepared_blob(&shared_plaintext);
    let pending_plaintext = b"one pending authenticated source remains a live root".to_vec();
    let pending_prepared = prepared_blob(&pending_plaintext);
    let staging_plaintext = b"one unpublished import staging row has no semantic root".to_vec();
    let staging_prepared = prepared_blob(&staging_plaintext);

    let (first, first_operation, first_intent, second, pending_transfer) =
        with_blob_lifecycle_predecessor_setup(|| {
            let target = Store::open_for_mission(&root.database, services.authority)
                .expect("populated predecessor target");
            let source = Store::open_for_mission(&source_root.database, services.authority)
                .expect("pending predecessor source");
            let (first, first_operation, first_intent) = publish_blob(
                &target,
                &mut services,
                &shared,
                &shared_plaintext,
                1,
                b"lifecycle-first-operation",
            );
            let (second, _, _) = publish_blob(
                &target,
                &mut services,
                &shared,
                &shared_plaintext,
                1,
                b"lifecycle-second-operation",
            );
            assert_eq!(first.variant_id, second.variant_id);

            finish_variant(
                &target,
                &services.publisher,
                &staging_prepared,
                &staging_plaintext,
                1,
            )
            .expect("finish unpublished lifecycle staging variant");

            let pending = prepare_blob_proof(
                &source,
                &mut services,
                &pending_prepared,
                &pending_plaintext,
                1,
            );
            let pending_plan = pending
                .blob
                .transfer_plan(&pending.manifest_bytes)
                .expect("pending lifecycle plan");
            let policy = target
                .control_policy_snapshot()
                .expect("pending lifecycle policy");
            assert_eq!(
                target
                    .stage_verified_blob_source_with_policy(
                        &policy,
                        &pending.blob,
                        &pending.sealed,
                        &pending_plan,
                    )
                    .expect("stage pending lifecycle source"),
                BlobSourceStageOutcome::Inserted
            );
            let pending_transfer = BlobTransferId::new(pending.blob.envelope_id());
            drop(source);
            drop(target);
            (
                first,
                first_operation,
                first_intent,
                second,
                pending_transfer,
            )
        });
    strip_blob_lifecycle_schema_for_test(&root.database);
    let predecessor = Store::inspect_existing(&root.database)
        .expect("strict inspection accepts complete populated predecessor")
        .blob_stats;
    assert_eq!(predecessor.publications, 2);
    assert_eq!(predecessor.operations, 2);
    assert_eq!(predecessor.variants, 3);
    assert_eq!(predecessor.pending_sources, 1);
    assert_eq!(predecessor.lineage_fences, 3);
    assert_eq!(predecessor.lineage_fence_bytes, 291);
    assert_eq!(predecessor.replay_fences, 2);
    assert_eq!(predecessor.replay_fence_bytes, 370);
    assert_eq!(predecessor.publication_lifecycle_rows, 2);
    assert_eq!(predecessor.variant_references, 3);
    assert!(blob_lifecycle_tables_present(&root.database).is_empty());

    let migrated = Store::open_for_mission(&root.database, services.authority)
        .expect("migrate populated lifecycle predecessor");
    let mut expected_migrated = predecessor;
    expected_migrated.operation_bytes += 2 * predecessor.operations;
    // Current pending v3 restores the three-byte durable lifetime field
    // plus the independent 32-byte authenticated-source binding removed
    // by the exact predecessor fixture.
    expected_migrated.network_staging_bytes += 35 * predecessor.pending_sources;
    assert_eq!(
        migrated.blob_stats().expect("migrated Blob stats"),
        expected_migrated
    );
    assert_eq!(
        migrated
            .get_blob(first.transfer_id)
            .expect("first migrated publication")
            .expect("first publication retained")
            .sealed,
        first.sealed
    );
    assert_eq!(
        migrated
            .get_blob(second.transfer_id)
            .expect("second migrated publication")
            .expect("second publication retained")
            .sealed,
        second.sealed
    );
    assert!(
        migrated
            .pending_blob_source(pending_transfer)
            .expect("migrated pending source")
            .is_some()
    );
    let policy = migrated
        .control_policy_snapshot()
        .expect("migrated operation policy");
    assert_eq!(
        migrated
            .blob_for_operation_with_policy(
                &policy,
                &BlobOperationRequest::new(&first_operation, &first_intent),
            )
            .expect("migrated operation mapping")
            .expect("operation target retained")
            .transfer_id,
        first.transfer_id
    );
    drop(migrated);

    assert_blob_lifecycle_current_shape(&root.database, 3, 2, 3, 2, 2);
    let migrated_digest = blob_lifecycle_digest(&root.database);
    drop(
        Store::open_for_mission(&root.database, services.authority)
            .expect("idempotent populated lifecycle reopen"),
    );
    assert_blob_lifecycle_current_shape(&root.database, 3, 2, 3, 2, 2);
    assert_eq!(blob_lifecycle_digest(&root.database), migrated_digest);
}

#[test]
fn blob_lifecycle_migration_preflights_every_limit_without_mutation() {
    let root = BlobTestRoot::new("lifecycle-limit-rollback");
    let mut services = blob_services(0xd2);
    with_blob_lifecycle_predecessor_setup(|| {
        let store = Store::open_for_mission(&root.database, services.authority)
            .expect("limit predecessor store");
        for (index, plaintext) in [
            b"first independent migration variant".as_slice(),
            b"second independent migration variant".as_slice(),
        ]
        .into_iter()
        .enumerate()
        {
            let prepared = prepared_blob(plaintext);
            publish_blob(
                &store,
                &mut services,
                &prepared,
                plaintext,
                1,
                format!("migration-limit-operation-{index}").as_bytes(),
            );
        }
    });
    strip_blob_lifecycle_schema_for_test(&root.database);
    let before = blob_database_digest(&root.database);
    for (kind, limits) in [
        (
            "lineage rows",
            BlobLifecycleLimits::new(1, 1_000, 10, 10_000, 10).expect("lineage limit"),
        ),
        (
            "lineage bytes",
            BlobLifecycleLimits::new(10, 193, 10, 10_000, 10).expect("lineage byte limit"),
        ),
        (
            "replay rows",
            BlobLifecycleLimits::new(10, 10_000, 1, 1_000, 10).expect("replay limit"),
        ),
        (
            "replay bytes",
            BlobLifecycleLimits::new(10, 10_000, 10, 369, 10).expect("replay byte limit"),
        ),
        (
            "publication rows",
            BlobLifecycleLimits::new(10, 10_000, 10, 10_000, 1).expect("publication limit"),
        ),
    ] {
        let error = match Store::open_with_all_limits_for_mission(
            &root.database,
            StoreLimits::default(),
            BlobDepotLimits::default(),
            EventOperationLimits::DEFAULT,
            limits,
            services.authority,
        ) {
            Ok(_) => panic!("migration over a configured lifecycle cap must fail"),
            Err(error) => error,
        };
        match (kind, error) {
            (
                "lineage rows",
                StoreError::Blob(BlobStoreError::LineageFenceCapacity {
                    required_rows: 2,
                    required_bytes: 194,
                    max_rows: 1,
                    max_bytes: 1_000,
                }),
            )
            | (
                "lineage bytes",
                StoreError::Blob(BlobStoreError::LineageFenceCapacity {
                    required_rows: 2,
                    required_bytes: 194,
                    max_rows: 10,
                    max_bytes: 193,
                }),
            )
            | (
                "replay rows",
                StoreError::Blob(BlobStoreError::ReplayFenceCapacity {
                    required_rows: 2,
                    required_bytes: 370,
                    max_rows: 1,
                    max_bytes: 1_000,
                }),
            )
            | (
                "replay bytes",
                StoreError::Blob(BlobStoreError::ReplayFenceCapacity {
                    required_rows: 2,
                    required_bytes: 370,
                    max_rows: 10,
                    max_bytes: 369,
                }),
            )
            | (
                "publication rows",
                StoreError::Blob(BlobStoreError::PublicationLifecycleCapacity {
                    required_rows: 2,
                    max_rows: 1,
                }),
            ) => {}
            (_, error) => panic!("unexpected lifecycle limit error: {error}"),
        }
        assert_eq!(blob_database_digest(&root.database), before);
        assert!(blob_lifecycle_tables_present(&root.database).is_empty());
        assert_eq!(
            Store::inspect_existing(&root.database)
                .expect("failed capacity migration preserves predecessor")
                .blob_stats
                .publications,
            2
        );
    }
}

#[test]
fn blob_lifecycle_migration_rejects_missing_or_conflicting_lineage() {
    let missing = BlobTestRoot::new("lifecycle-missing-lineage");
    let services = blob_services(0xd3);
    let plaintext = b"unpublished import must retain authenticated lineage".to_vec();
    let prepared = prepared_blob(&plaintext);
    with_blob_lifecycle_predecessor_setup(|| {
        let store = Store::open_for_mission(&missing.database, services.authority)
            .expect("missing-lineage predecessor");
        finish_variant(&store, &services.publisher, &prepared, &plaintext, 1)
            .expect("stage lineage-bound unpublished import");
    });
    strip_blob_lifecycle_schema_for_test(&missing.database);
    {
        let database = Database::open(&missing.database).expect("raw missing-lineage database");
        let write = database.begin_write().expect("missing-lineage write");
        let variant = {
            let imports = write
                .open_table(BLOB_IMPORTS)
                .expect("missing-lineage imports");
            let row = imports
                .iter()
                .expect("missing-lineage rows")
                .next()
                .expect("one missing-lineage row")
                .expect("missing-lineage row");
            BlobVariantId::from_bytes(
                row.0
                    .value()
                    .try_into()
                    .expect("missing-lineage variant key"),
            )
        };
        depot::remove_import_physical_lineage_for_test(&write, variant)
            .expect("remove import lineage");
        write.commit().expect("commit missing import lineage");
    }
    let missing_before = blob_database_digest(&missing.database);
    assert!(
        Store::open_for_mission(&missing.database, services.authority).is_err(),
        "migration must not invent missing physical lineage"
    );
    assert_eq!(blob_database_digest(&missing.database), missing_before);
    assert!(blob_lifecycle_tables_present(&missing.database).is_empty());

    let conflict = BlobTestRoot::new("lifecycle-conflicting-lineage");
    let mut services = blob_services(0xd4);
    let plaintext = b"publication and import lineage must agree".to_vec();
    let prepared = prepared_blob(&plaintext);
    let stored = with_blob_lifecycle_predecessor_setup(|| {
        let store = Store::open_for_mission(&conflict.database, services.authority)
            .expect("conflicting-lineage predecessor");
        publish_blob(
            &store,
            &mut services,
            &prepared,
            &plaintext,
            1,
            b"conflicting-lineage-operation",
        )
        .0
    });
    strip_blob_lifecycle_schema_for_test(&conflict.database);
    {
        let database = Database::open(&conflict.database).expect("raw conflicting database");
        let write = database.begin_write().expect("conflicting-lineage write");
        depot::corrupt_completion_import_for_test(&write, stored.variant_id, "physical_lineage")
            .expect("corrupt import lineage");
        write.commit().expect("commit conflicting lineage");
    }
    let conflict_before = blob_database_digest(&conflict.database);
    assert!(Store::open_for_mission(&conflict.database, services.authority).is_err());
    assert_eq!(blob_database_digest(&conflict.database), conflict_before);
    assert!(blob_lifecycle_tables_present(&conflict.database).is_empty());
}

#[test]
fn blob_lifecycle_migration_fault_rolls_back_tables_and_wrappers() {
    let root = BlobTestRoot::new("lifecycle-injected-rollback");
    let mut services = blob_services(0xd5);
    with_blob_lifecycle_predecessor_setup(|| {
        let store =
            Store::open_for_mission(&root.database, services.authority).expect("fault predecessor");
        let plaintext = b"migration fault preserves complete predecessor".to_vec();
        let prepared = prepared_blob(&plaintext);
        publish_blob(
            &store,
            &mut services,
            &prepared,
            &plaintext,
            1,
            b"migration-fault-operation",
        );
    });
    strip_blob_lifecycle_schema_for_test(&root.database);
    let before = blob_database_digest(&root.database);
    lifecycle::TEST_BLOB_LIFECYCLE_MIGRATION_FAULT.set(true);
    let result = Store::open_for_mission(&root.database, services.authority);
    lifecycle::TEST_BLOB_LIFECYCLE_MIGRATION_FAULT.set(false);
    assert!(
        result.is_err(),
        "injected pre-commit migration fault must abort"
    );
    assert_eq!(blob_database_digest(&root.database), before);
    assert!(blob_lifecycle_tables_present(&root.database).is_empty());
    assert_eq!(
        Store::inspect_existing(&root.database)
            .expect("fault rollback preserves inspectable predecessor")
            .blob_stats
            .publications,
        1
    );
}

#[test]
fn blob_lifecycle_migration_physical_audit_failure_preserves_exact_predecessor() {
    let root = BlobTestRoot::new("lifecycle-physical-audit-rollback");
    let mut services = blob_services(0xd9);
    let stored = with_blob_lifecycle_predecessor_setup(|| {
        let store = Store::open_for_mission(&root.database, services.authority)
            .expect("physical-audit predecessor");
        let plaintext = b"missing physical evidence must roll back lifecycle migration";
        let prepared = prepared_blob(plaintext);
        publish_blob(
            &store,
            &mut services,
            &prepared,
            plaintext,
            1,
            b"migration-physical-audit-operation",
        )
        .0
    });
    strip_blob_lifecycle_schema_for_test(&root.database);
    let chunk = root.chunk_path(stored.variant_id, 0);
    std::fs::remove_file(&chunk).expect("remove marked migration chunk");
    let predecessor = blob_database_digest(&root.database);
    assert!(blob_lifecycle_tables_present(&root.database).is_empty());

    let error = match Store::open_for_mission(&root.database, services.authority) {
        Ok(_) => panic!("physical audit must reject Blob-only lifecycle migration"),
        Err(error) => error,
    };
    assert_depot_integrity(&error);
    assert_eq!(blob_database_digest(&root.database), predecessor);
    assert!(blob_lifecycle_tables_present(&root.database).is_empty());
    assert!(!chunk.exists(), "missing physical evidence remains missing");
}

#[test]
fn blob_lifecycle_migration_current_schema_corruption_is_never_repaired() {
    let services = blob_services(0xd6);

    let partial = BlobTestRoot::new("lifecycle-partial-current");
    drop(
        Store::open_for_mission(&partial.database, services.authority)
            .expect("create current lifecycle schema"),
    );
    {
        let database = Database::open(&partial.database).expect("partial lifecycle database");
        let write = database.begin_write().expect("partial lifecycle write");
        write
            .delete_table(lifecycle::BLOB_REPLAY_FENCES)
            .expect("delete one lifecycle table");
        write.commit().expect("commit partial lifecycle schema");
    }
    assert!(Store::inspect_existing(&partial.database).is_err());
    assert!(Store::open_for_mission(&partial.database, services.authority).is_err());
    assert!(
        !blob_lifecycle_tables_present(&partial.database)
            .contains(lifecycle::BLOB_REPLAY_FENCES.name())
    );

    let wrong_kind = BlobTestRoot::new("lifecycle-wrong-kind-current");
    drop(
        Store::open_for_mission(&wrong_kind.database, services.authority)
            .expect("create wrong-kind lifecycle base"),
    );
    {
        let database = Database::open(&wrong_kind.database).expect("wrong-kind lifecycle db");
        let write = database.begin_write().expect("wrong-kind lifecycle write");
        write
            .delete_table(lifecycle::BLOB_REPLAY_FENCES)
            .expect("delete normal replay table");
        write
            .open_multimap_table(redb::MultimapTableDefinition::<&[u8], &[u8]>::new(
                lifecycle::BLOB_REPLAY_FENCES.name(),
            ))
            .expect("create wrong-kind replay table")
            .insert(b"dot".as_slice(), b"fence".as_slice())
            .expect("insert wrong-kind replay row");
        write.commit().expect("commit wrong-kind lifecycle schema");
    }
    assert!(Store::inspect_existing(&wrong_kind.database).is_err());
    assert!(Store::open_for_mission(&wrong_kind.database, services.authority).is_err());

    let counter = BlobTestRoot::new("lifecycle-counter-current");
    drop(
        Store::open_for_mission(&counter.database, services.authority)
            .expect("create counter lifecycle base"),
    );
    {
        let database = Database::open(&counter.database).expect("counter lifecycle database");
        let write = database.begin_write().expect("counter lifecycle write");
        write
            .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
            .expect("lifecycle metadata")
            .insert("lineage_rows", 1)
            .expect("corrupt lineage counter");
        write.commit().expect("commit lifecycle counter corruption");
    }
    assert!(Store::inspect_existing(&counter.database).is_err());
    assert!(Store::open_for_mission(&counter.database, services.authority).is_err());
    let database = redb::Builder::new()
        .open_read_only(&counter.database)
        .expect("read unrepaired lifecycle counter");
    assert_eq!(
        database
            .begin_read()
            .expect("counter read")
            .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
            .expect("counter metadata")
            .get("lineage_rows")
            .expect("counter value")
            .expect("counter retained")
            .value(),
        1
    );
}

#[test]
fn blob_lifecycle_migration_malformed_or_mismatched_current_relations_fail_closed() {
    for (label, corrupt_reference) in [("malformed", false), ("relation", true)] {
        let root = BlobTestRoot::new(&format!("lifecycle-current-{label}"));
        let mut services = blob_services(if corrupt_reference { 0xd8 } else { 0xd7 });
        with_blob_lifecycle_predecessor_setup(|| {
            let store = Store::open_for_mission(&root.database, services.authority)
                .expect("current-corruption predecessor");
            let plaintext = format!("current lifecycle {label} corruption").into_bytes();
            let prepared = prepared_blob(&plaintext);
            publish_blob(
                &store,
                &mut services,
                &prepared,
                &plaintext,
                1,
                format!("current-{label}-operation").as_bytes(),
            );
        });
        strip_blob_lifecycle_schema_for_test(&root.database);
        drop(
            Store::open_for_mission(&root.database, services.authority)
                .expect("migrate current-corruption base"),
        );
        {
            let database = Database::open(&root.database).expect("raw current corruption db");
            let write = database.begin_write().expect("current corruption write");
            if corrupt_reference {
                let mut references = write
                    .open_table(lifecycle::BLOB_VARIANT_REFERENCES)
                    .expect("current references");
                let key = references
                    .iter()
                    .expect("reference rows")
                    .next()
                    .expect("one reference")
                    .expect("reference row")
                    .0
                    .value()
                    .to_vec();
                references
                    .remove(key.as_slice())
                    .expect("remove current reference");
            } else {
                let mut replay = write
                    .open_table(lifecycle::BLOB_REPLAY_FENCES)
                    .expect("current replay fences");
                let (key, mut value) = {
                    let (key, value) = replay
                        .iter()
                        .expect("replay rows")
                        .next()
                        .expect("one replay fence")
                        .expect("replay row");
                    (key.value().to_vec(), value.value().to_vec())
                };
                value.pop();
                replay
                    .insert(key.as_slice(), value.as_slice())
                    .expect("truncate replay fence");
            }
            write.commit().expect("commit current corruption");
        }
        let before = blob_lifecycle_digest(&root.database);
        assert!(Store::inspect_existing(&root.database).is_err());
        assert!(Store::open_for_mission(&root.database, services.authority).is_err());
        assert_eq!(blob_lifecycle_digest(&root.database), before);
    }
}
