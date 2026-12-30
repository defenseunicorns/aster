use super::*;

#[test]
fn blob_policy_invalidation_retires_live_publication_and_reopens() {
    // Break caught: omitting the policy-invalid retirement branch leaves
    // revoked source bytes readable and the operation bound to live state.
    let root = BlobTestRoot::new("policy-invalidation-retirement");
    let mut services = blob_services(0xe1);
    let plaintext = b"revoked durable Blob becomes semantically retired".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("policy retirement store");
    let (stored, operation, intent) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"policy-retirement-operation",
    );
    let policy = store.control_policy_snapshot().expect("retirement policy");

    let effect_id = ControlTransferId::new([0xe1; 32]);
    let write = store.database.begin_write().expect("revocation write");
    let encoded = encode_revocation_index(services.authority, 1, effect_id);
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("revocations")
        .insert(services.publisher.identity().as_slice(), encoded.as_slice())
        .expect("revoke publisher");
    write.commit().expect("commit revocation");

    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
    );
    store
        .run_blob_maintenance_turn_with_sample(
            maintenance_budget(128),
            Some(CustodySample {
                clock_id: [0xe2; 16],
                tick_ms: 100,
            }),
        )
        .expect("retire revoked publication");
    for _ in 0..3 {
        if matches!(
            store.get_blob(stored.transfer_id),
            Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
        ) {
            break;
        }
        set_maintenance_next_class(
            &store,
            lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
        );
        store
            .run_blob_maintenance_turn(maintenance_budget(128))
            .expect("retire revoked publication after policy synchronization");
    }

    assert!(matches!(
        store.get_blob(stored.transfer_id),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(matches!(
        store.blob_by_semantic_id(stored.semantic_id),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(matches!(
        store.prepare_blob_read_with_policy(&policy, &blob_topic(), &blob_scope(), stored.blob_id,),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(matches!(
        store.blob_for_operation_with_policy(
            &policy,
            &BlobOperationRequest::new(&operation, &intent),
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    let changed = BlobPublicationIntent::new(
        services.publisher.identity(),
        blob_topic(),
        blob_scope(),
        Priority::Routine,
        prepared.id(),
    )
    .expect("changed retired intent");
    assert!(matches!(
        store.blob_for_operation_with_policy(
            &policy,
            &BlobOperationRequest::new(&operation, &changed),
        ),
        Err(StoreError::Blob(BlobStoreError::OperationConflict))
    ));
    assert!(
        store
            .blob_inventory()
            .expect("retired inventory")
            .is_empty()
    );
    // Production mutation caught: decoding retired publication rows in
    // the exact live-source projection instead of withholding them.
    assert_eq!(
        store
            .blob_source_projection(stored.transfer_id)
            .expect("retired exact source projection"),
        None
    );
    let write = store
        .database
        .begin_write()
        .expect("remove synthetic revocation before reopen");
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("revocations")
        .remove(services.publisher.identity().as_slice())
        .expect("remove synthetic revocation");
    write.commit().expect("commit synthetic revocation removal");
    drop(store);

    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen retired publication");
    assert!(matches!(
        reopened.get_blob(stored.transfer_id),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(matches!(
        reopened.blob_by_semantic_id(BlobSemanticId::new([0xff; 32])),
        Ok(None)
    ));
}

#[test]
fn blob_scope_epoch_invalidation_retires_live_publication() {
    // Break caught: checking only publisher revocation leaves a publication
    // from an obsolete scope epoch live and application-readable.
    let root = BlobTestRoot::new("scope-epoch-retirement");
    let mut services = blob_services(0xe5);
    let plaintext = b"stale scope epoch retirement".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("scope epoch retirement store");
    let stored = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"scope-epoch-retirement-operation",
    )
    .0;

    let write = store.database.begin_write().expect("scope epoch write");
    let encoded = encode_scope_epoch_index(2, ControlTransferId::new([0xe5; 32]));
    write
        .open_table(CONTROL_SCOPE_EPOCHS)
        .expect("scope epochs")
        .insert(blob_scope().as_str(), encoded.as_slice())
        .expect("advance scope epoch");
    write.commit().expect("commit scope epoch advance");
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
    );
    store
        .run_blob_maintenance_turn(maintenance_budget(64))
        .expect("retire stale-epoch publication");

    assert!(matches!(
        store.get_blob(stored.transfer_id),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
}

#[test]
fn blob_future_epoch_contradiction_rolls_back_retirement_turn() {
    // Production mutation caught: treating every non-current epoch as
    // stale retires a future-epoch structural contradiction.
    let root = BlobTestRoot::new("future-epoch-retirement-rollback");
    let mut services = blob_services(0xe6);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("future epoch store");
    let registry = services
        .provisioner
        .export_rekey_registry()
        .expect("future epoch registry");
    let (control, _) = services
        .publisher
        .seal_chained_scope_rekey_control_from_registry(
            &registry,
            0,
            blob_scope(),
            2,
            vec![
                ScopeRekeyRecipient::member(services.publisher.identity(), vec![blob_topic()])
                    .expect("future epoch publisher recipient"),
                ScopeRekeyRecipient::member(services.reader.identity(), vec![blob_topic()])
                    .expect("future epoch reader recipient"),
            ],
            1,
            None,
        )
        .expect("future epoch control");
    let verified = services
        .reader
        .verify_control(&control)
        .expect("verify future epoch control");
    store
        .ingest_verified_control(&verified, &control)
        .expect("commit future epoch control");
    for provider in [&mut services.publisher, &mut services.reader] {
        let verified = provider
            .verify_control(&control)
            .expect("verify committed future epoch control");
        let ready = provider
            .prepare_committed_control_activation(&verified, &control)
            .expect("prepare future epoch control");
        provider
            .activate_committed_control(ready, false)
            .expect("activate future epoch control");
    }
    let plaintext = b"future epoch contradictions are never cleanup".to_vec();
    let prepared = prepared_blob(&plaintext);
    let stored = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        2,
        b"future-epoch-retirement-operation",
    )
    .0;

    let write = store
        .database
        .begin_write()
        .expect("rollback scope epoch write");
    let encoded = encode_scope_epoch_index(1, ControlTransferId::new([0xe7; 32]));
    write
        .open_table(CONTROL_SCOPE_EPOCHS)
        .expect("rollback scope epochs")
        .insert(blob_scope().as_str(), encoded.as_slice())
        .expect("install impossible lower scope epoch");
    write.commit().expect("commit impossible lower scope epoch");
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
    );
    let before = blob_complete_logical_digest(&store);
    let stats_before = store.blob_stats().expect("future epoch stats before");

    let error = store
        .run_blob_maintenance_turn(maintenance_budget(64))
        .expect_err("future epoch publication must fail maintenance closed");
    assert_blob_schema_invariant(&error);
    assert_eq!(blob_complete_logical_digest(&store), before);
    assert_eq!(
        store.blob_stats().expect("future epoch stats after"),
        stats_before
    );
    assert_eq!(
        store
            .get_blob(stored.transfer_id)
            .expect("future epoch publication remains live")
            .expect("future epoch publication remains present"),
        stored
    );
}

#[test]
fn blob_policy_retirement_preserves_shared_root_and_leases_gate_final_manifest() {
    // Break caught: removing the physical root unconditionally during
    // retirement deletes shared content or fences an active bounded read.
    let root = BlobTestRoot::new("policy-retirement-shared-root");
    let mut services = blob_services(0xe6);
    let access = ProvisioningAccess::member(blob_scope(), vec![1, 2, 3], vec![blob_topic()])
        .expect("second publisher access");
    let second_publisher = services
        .provisioner
        .issue_node(&[access])
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("second publisher");
    let plaintext = b"shared content survives one policy retirement".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("shared retirement store");
    let first_publisher = services.publisher.identity();
    let first = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"shared-retirement-first",
    )
    .0;
    let original_publisher = std::mem::replace(&mut services.publisher, second_publisher);
    let second = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"shared-retirement-second",
    )
    .0;
    let second_publisher = services.publisher.identity();
    services.publisher = original_publisher;
    assert_eq!(first.variant_id, second.variant_id);

    let retire_within_two_bounded_pages = |transfer: BlobTransferId, label: &str| {
        for _ in 0..2 {
            if matches!(
                store.get_blob(transfer),
                Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
            ) {
                return;
            }
            set_maintenance_next_class(
                &store,
                lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
            );
            store
                .run_blob_maintenance_turn(maintenance_budget(64))
                .unwrap_or_else(|error| panic!("retire {label}: {error:?}"));
        }
        assert!(matches!(
            store.get_blob(transfer),
            Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
        ));
    };

    let write = store
        .database
        .begin_write()
        .expect("first revocation write");
    let encoded =
        encode_revocation_index(services.authority, 1, ControlTransferId::new([0xe6; 32]));
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("revocations")
        .insert(first_publisher.as_slice(), encoded.as_slice())
        .expect("revoke first publisher");
    write.commit().expect("commit first revocation");
    retire_within_two_bounded_pages(first.transfer_id, "first shared publication");
    assert_eq!(
        store
            .get_blob(second.transfer_id)
            .expect("read surviving publication")
            .expect("surviving publication exists")
            .sealed,
        second.sealed
    );
    let read = store.database.begin_read().expect("shared manifest read");
    assert!(
        !deletion::variant_has_deletion_manifest_read(&read, first.variant_id)
            .expect("shared manifest state")
    );
    drop(read);

    let lease = store
        .test_acquire_blob_lease(first.variant_id, lease::BlobLeaseKind::ApplicationPageRead)
        .expect("active bounded application read lease");
    let write = store
        .database
        .begin_write()
        .expect("second revocation write");
    let encoded =
        encode_revocation_index(services.authority, 1, ControlTransferId::new([0xe7; 32]));
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("revocations")
        .insert(second_publisher.as_slice(), encoded.as_slice())
        .expect("revoke second publisher");
    write.commit().expect("commit second revocation");
    retire_within_two_bounded_pages(second.transfer_id, "final shared publication");

    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
    );
    let blocked = store
        .run_blob_maintenance_turn(maintenance_budget(64))
        .expect("lease-blocked manifest turn");
    assert!(blocked.awaiting_later_handler);
    let read = store.database.begin_read().expect("blocked manifest read");
    assert!(
        !deletion::variant_has_deletion_manifest_read(&read, first.variant_id)
            .expect("blocked manifest state")
    );
    drop(read);
    drop(lease);

    store
        .run_blob_maintenance_turn(maintenance_budget(64))
        .expect("admit final-root deletion manifest after lease release");
    deletion_manifest_for_test(&store, first.variant_id);
}

#[test]
fn blob_policy_retirement_byte_ceiling_explicitly_covers_durable_pressure_rows() {
    let transfer = BlobTransferId::new([0x41; 32]);
    let variant = BlobVariantId::from_bytes([0x42; 32]);
    let root = pressure::PressurePublicationRoot {
        variant_id: variant,
        semantic_id: BlobSemanticId::new([0x43; 32]),
        priority: Priority::Immediate,
        acceptance_order: u64::MAX,
        expiry: pressure::PressureExpiry::Durable,
        topic: Topic::new("t".repeat(aster_profile::MAX_TOPIC_BYTES))
            .expect("maximum pressure topic"),
        scope: Scope::new("s".repeat(aster_profile::MAX_SCOPE_BYTES))
            .expect("maximum pressure scope"),
        blob_id: BlobId::from_bytes([0x44; 32]),
    };
    let publication_key = pressure::encode_publication_key(pressure::PressurePublicationKey {
        priority: root.priority,
        expiry: root.expiry,
        acceptance_order: root.acceptance_order,
        transfer_id: transfer,
    });
    let content_key = pressure::encode_content_publication_key(&root, transfer)
        .expect("maximum pressure content key");
    let summary = pressure::PressureVariantSummary {
        effective_priority: root.priority,
        minimum_root_acceptance_order: root.acceptance_order,
        committed_progress: pressure::PressureFraction::ONE,
        finalized: true,
        publication_roots: 1,
        pending_roots: 0,
        final_reference_expiry: pressure::PressureExpiry::Durable,
        has_finite_roots: false,
    };
    let variant_key = pressure::encode_variant_index_key(summary, variant);
    let pressure_bytes = (40 + 186) // one maximum encoded chunk-state row
            + 32
            + pressure::encode_publication_root(&root)
                .expect("maximum pressure publication root")
                .len()
            + 2 * publication_key.len() // complete plus durable global indexes
            + 2 * content_key.len() // complete plus durable content indexes
            + 32
            + pressure::encode_variant_summary(summary).len()
            + 2 * variant_key.len(); // complete plus durable variant indexes
    let base_without_pressure = MAX_BLOB_POLICY_RETIREMENT_DISCOVERY_BYTES
        + 8
        + 32
        + 33
        + 57
        + MAX_BLOB_POLICY_RETIREMENT_ACCOUNTING_BYTES
        + MAX_BLOB_OWNED_OPERATION_BYTES
        + MAX_BLOB_OPERATIONS
            * ((64 + MAX_BLOB_OPERATION_STORAGE_KEY_BYTES as u64)
                + (33 + MAX_BLOB_OPERATION_STORAGE_KEY_BYTES as u64)
                + 57)
        + MAX_BLOB_POLICY_RETIREMENT_DELIVERIES_BYTES;
    assert_eq!(pressure_bytes, 1_741);
    assert_eq!(
        MAX_BLOB_POLICY_RETIREMENT_PRESSURE_BYTES,
        u64::try_from(pressure_bytes).expect("pressure bytes fit u64")
    );
    assert_eq!(
        MAX_BLOB_POLICY_RETIREMENT_BYTES,
        base_without_pressure + u64::try_from(pressure_bytes).expect("pressure bytes fit u64"),
        "the byte ceiling must name pressure authority rather than rely on unrelated slack"
    );
}

#[test]
fn blob_policy_retirement_maximum_delivery_fanout_is_atomic_and_bounded() {
    // Break caught: mutating delivery rows before the bounded publication
    // candidate is admitted allows a short turn to retire only part of the
    // maximum subscription fan-out.
    let root = BlobTestRoot::new("policy-retirement-maximum-fanout");
    let mut services = blob_services(0xe8);
    let plaintext = b"maximum bounded retirement delivery fanout".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("maximum fanout store");
    let stored = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"maximum-fanout-operation",
    )
    .0;
    let policy = store
        .control_policy_snapshot()
        .expect("maximum fanout policy");
    let spec = BlobSubscriptionSpec {
        topic: blob_topic(),
        scope: blob_scope(),
        include_descendant_scopes: false,
    };
    let mut deliveries = Vec::new();
    for index in 0..crate::blob_subscription::MAX_BLOB_SUBSCRIPTIONS {
        let subscription = store
            .create_blob_subscription_with_policy(
                &policy,
                &BlobSubscriptionKey::new(format!("fanout-{index}").into_bytes())
                    .expect("fanout key"),
                spec.clone(),
            )
            .expect("fanout subscription");
        let plan = store
            .prepare_blob_subscription_poll_with_policy(&policy, subscription.id, 1, 1)
            .expect("fanout poll plan");
        let page = store
            .commit_blob_subscription_poll_with_policy(
                &policy,
                &plan,
                &all_blob_subscription_candidates_deliverable(&plan),
            )
            .expect("fanout pending delivery");
        deliveries.push((subscription.id, page.deliveries[0].token));
    }
    let write = store
        .database
        .begin_write()
        .expect("fanout revocation write");
    let encoded =
        encode_revocation_index(services.authority, 1, ControlTransferId::new([0xe8; 32]));
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("revocations")
        .insert(services.publisher.identity().as_slice(), encoded.as_slice())
        .expect("revoke fanout publisher");
    write.commit().expect("commit fanout revocation");

    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
    );
    store
        .run_blob_maintenance_turn(
            lifecycle::BlobMaintenanceBudget::new(1, 1, 1)
                .expect("short nonzero maintenance budget"),
        )
        .expect("short fanout turn");
    assert!(
        store
            .get_blob(stored.transfer_id)
            .expect("short turn lookup")
            .is_some(),
        "short budget must not partially retire the publication"
    );

    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
    );
    let retired_at = CustodySample {
        clock_id: [0xe9; 16],
        tick_ms: 100,
    };
    {
        let write = store
            .database
            .begin_write()
            .expect("prime maximum-fanout custody checkpoint");
        deletion::checkpoint_blob_deletion_ages_write(&write, retired_at, u64::MAX, u64::MAX)
            .expect("prime maximum-fanout custody checkpoint");
        custody::observe_continuity_write(&write, retired_at)
            .expect("prime maximum-fanout continuity");
        synchronize_blob_policy_generation_write(&write)
            .expect("prime maximum-fanout policy generation");
        write
            .commit()
            .expect("commit maximum-fanout custody checkpoint");
    }
    loop {
        let write = store.database.begin_write().unwrap();
        if pressure::pressure_ready_write(&write).unwrap() {
            break;
        }
        let progress = apply_one_blob_policy_reanchor_write(
            &write,
            store.blob_lifecycle_limits,
            store.mission_authority,
            store.blob_depot_owner_binding,
            maintenance_budget(u64::MAX),
            Some(retired_at),
            lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
        )
        .unwrap()
        .expect("prime maximum-fanout reanchor turn");
        assert!(progress.2);
        write.commit().unwrap();
    }
    let (corrupt_delivery_key, corrupt_delivery) = {
        let write = store
            .database
            .begin_write()
            .expect("late-delivery corruption write");
        let delivery_key = lifecycle::delivery_owner_entries_for_owner(&write, stored.transfer_id)
            .expect("maximum-fanout delivery owners")
            .last()
            .expect("maximum-fanout late delivery owner")
            .1
            .clone();
        let delivery = write
            .open_table(crate::blob_subscription::BLOB_SUBSCRIPTION_PENDING)
            .expect("maximum-fanout pending deliveries")
            .remove(delivery_key.as_slice())
            .expect("remove late delivery")
            .expect("late delivery exists")
            .value()
            .to_vec();
        write.commit().expect("commit late-delivery corruption");
        (delivery_key, delivery)
    };
    let before_small = blob_complete_logical_digest(&store);
    let small = store
        .run_blob_maintenance_turn(
            lifecycle::BlobMaintenanceBudget::new(32, 1, 2 * 1024 * 1024)
                .expect("materially small delivery budget"),
        )
        .expect("small retirement does not reach late delivery corruption");
    assert!((1..=32).contains(&small.rows_examined));
    assert!(small.bytes_examined <= 2 * 1024 * 1024);
    assert_eq!(blob_complete_logical_digest(&store), before_small);
    {
        let write = store
            .database
            .begin_write()
            .expect("restore late delivery write");
        write
            .open_table(crate::blob_subscription::BLOB_SUBSCRIPTION_PENDING)
            .expect("maximum-fanout pending deliveries")
            .insert(corrupt_delivery_key.as_slice(), corrupt_delivery.as_slice())
            .expect("restore late delivery");
        write.commit().expect("commit restored late delivery");
    }
    let (exact_retirement_rows, exact_retirement_bytes) = {
        let write = store
            .database
            .begin_write()
            .expect("maximum-fanout retirement charge write");
        let page = bounded_composite_maintenance_page(
            &write,
            BLOB_PUBLICATIONS,
            MaintenanceRowKind::Publication,
            BLOB_PENDING_SOURCES,
            MaintenanceRowKind::Pending,
            None,
            lifecycle::BlobMaintenanceBudget::new(u64::MAX, 1, u64::MAX)
                .expect("unbounded test charge"),
        )
        .expect("maximum-fanout publication page");
        assert_eq!(page.rows.len(), 1, "fixture has one publication source row");
        let mut charge = MaintenanceCharge {
            budget: lifecycle::BlobMaintenanceBudget::new(u64::MAX, 1, u64::MAX)
                .expect("unbounded test charge"),
            rows: page.rows_examined,
            bytes: page.bytes,
            identities: page.identities.clone(),
        };
        assert!(
            lifecycle::charge_maintenance_cursor_write(
                &write,
                lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
                &mut charge,
            )
            .expect("charge maximum-fanout cursor")
        );
        assert!(
            invalidated_blob_publication_retirement_charge_write(
                &write,
                store.blob_lifecycle_limits,
                stored.transfer_id,
                Some(retired_at),
                &mut charge,
            )
            .expect("exact maximum-fanout retirement charge")
        );
        (charge.rows, charge.bytes)
    };
    assert_eq!(
        exact_retirement_rows,
        12 + 8 + 1 + 10 + 2 + 7 + 6 * crate::blob_subscription::MAX_BLOB_SUBSCRIPTIONS,
        "one-operation maximum-fanout retirement charges source, lifecycle, pressure, and delivery authority"
    );
    assert_eq!(
        MAX_BLOB_POLICY_RETIREMENT_ROWS,
        exact_retirement_rows + 4 * (MAX_BLOB_OPERATIONS - 1),
        "the runtime row ceiling combines maximum delivery and operation fan-out"
    );
    let before_short = blob_complete_logical_digest(&store);
    let short = store
        .run_blob_maintenance_turn(
            lifecycle::BlobMaintenanceBudget::new(
                exact_retirement_rows - 1,
                1,
                exact_retirement_bytes,
            )
            .expect("one-row-short retirement budget"),
        )
        .expect("one-row-short retirement is ordinary bounded progress");
    assert!(short.rows_examined < exact_retirement_rows);
    assert_eq!(
        blob_complete_logical_digest(&store),
        before_short,
        "one-row-short budget must not mutate any retirement authority"
    );
    let short = store
        .run_blob_maintenance_turn(
            lifecycle::BlobMaintenanceBudget::new(
                exact_retirement_rows,
                1,
                exact_retirement_bytes - 1,
            )
            .expect("one-byte-short retirement budget"),
        )
        .expect("one-byte-short retirement is ordinary bounded progress");
    assert!(short.bytes_examined < exact_retirement_bytes);
    assert_eq!(
        blob_complete_logical_digest(&store),
        before_short,
        "one-byte-short budget must not mutate any retirement authority"
    );

    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
    );
    let retired = store
        .run_blob_maintenance_turn(
            lifecycle::BlobMaintenanceBudget::new(exact_retirement_rows, 1, exact_retirement_bytes)
                .expect("exact maximum-fanout retirement budget"),
        )
        .expect("atomic maximum-fanout retirement");
    assert_eq!(retired.rows_examined, exact_retirement_rows);
    assert_eq!(retired.bytes_examined, exact_retirement_bytes);
    assert_eq!(
        crate::blob_subscription::lifecycle_delivery_owners_read(
            &store.database.begin_read().expect("fanout owner read")
        )
        .expect("retired fanout owners")
        .len(),
        0
    );
    assert_eq!(
        store
            .database
            .begin_read()
            .expect("retirement fanout owner read")
            .open_table(BLOB_RETIREMENT_DELIVERY_OWNERS)
            .expect("retirement fanout owners")
            .len()
            .expect("retirement fanout owner count"),
        crate::blob_subscription::MAX_BLOB_SUBSCRIPTIONS
    );
    let write = store
        .database
        .begin_write()
        .expect("remove maximum-fanout revocation");
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("maximum-fanout revocations")
        .remove(services.publisher.identity().as_slice())
        .expect("remove maximum-fanout revocation");
    write
        .commit()
        .expect("commit maximum-fanout revocation removal");
    let unrelated_plaintext = b"unrelated ledger rows must not be globally scanned".to_vec();
    let unrelated_prepared = prepared_blob(&unrelated_plaintext);
    let unrelated = publish_blob(
        &store,
        &mut services,
        &unrelated_prepared,
        &unrelated_plaintext,
        1,
        b"maximum-fanout-unrelated-operation",
    )
    .0;
    for (subscription, token) in deliveries.iter().copied() {
        assert!(matches!(
            store.acknowledge_blob_delivery_with_policy(
                &policy,
                subscription,
                stored.semantic_id,
                token,
            ),
            Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
        ));
        let retirement_plan = store
            .prepare_blob_retirement_poll_with_policy(&policy, subscription, 1)
            .expect("maximum-fanout retirement poll plan");
        let retirement = store
            .commit_blob_retirement_poll_with_policy(&policy, &retirement_plan)
            .expect("maximum-fanout retirement delivery")
            .deliveries
            .remove(0);
        assert_eq!(retirement.semantic_id, stored.semantic_id);
        assert_eq!(
            store
                .acknowledge_blob_retirement_with_policy(
                    &policy,
                    subscription,
                    stored.semantic_id,
                    retirement.token,
                )
                .expect("acknowledge maximum-fanout retirement"),
            BlobDeliveryAck::Acknowledged
        );
        let plan = store
            .prepare_blob_subscription_poll_with_policy(&policy, subscription, 1, 2)
            .expect("unrelated fanout poll plan");
        let delivery = store
            .commit_blob_subscription_poll_with_policy(
                &policy,
                &plan,
                &all_blob_subscription_candidates_deliverable(&plan),
            )
            .expect("unrelated fanout delivery")
            .deliveries
            .remove(0);
        assert_eq!(delivery.semantic_id, unrelated.semantic_id);
        assert_eq!(
            store
                .acknowledge_blob_delivery_with_policy(
                    &policy,
                    subscription,
                    unrelated.semantic_id,
                    delivery.token,
                )
                .expect("acknowledge unrelated fanout delivery"),
            BlobDeliveryAck::Acknowledged
        );
    }
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords,
    );
    let maximum_expiry_rows = 6 + 3 * crate::blob_subscription::MAX_BLOB_SUBSCRIPTIONS;
    let expired = store
        .run_blob_maintenance_turn_with_sample(
            lifecycle::BlobMaintenanceBudget::new(maximum_expiry_rows, 1, 2 * 1024 * 1024)
                .expect("maximum-fanout expiry budget"),
            Some(CustodySample {
                clock_id: retired_at.clock_id,
                tick_ms: retired_at.tick_ms + 3_888_000_000,
            }),
        )
        .expect("expire maximum bounded delivery fanout atomically");
    assert_eq!(
        expired.rows_examined, maximum_expiry_rows,
        "maximum expiry charges six core rows plus each bounded subscription examination and its retirement receipt/owner rows"
    );
    assert_eq!(
        store
            .blob_gc_status(Some(CustodySample {
                clock_id: retired_at.clock_id,
                tick_ms: retired_at.tick_ms + 3_888_000_000,
            }))
            .expect("maximum-fanout expiry status")
            .retained_publication_records,
        0
    );
    let unrelated_ledger = store
        .blob_subscription_stats()
        .expect("unrelated fanout ledger status");
    assert_eq!(
        unrelated_ledger.acknowledged_deliveries,
        crate::blob_subscription::MAX_BLOB_SUBSCRIPTIONS
    );
    assert_eq!(
        unrelated_ledger.delivery_cursors,
        crate::blob_subscription::MAX_BLOB_SUBSCRIPTIONS
    );
}

#[test]
fn blob_policy_retirement_maximum_operation_aliases_is_atomic_and_bounded() {
    // One publication may own every globally bounded operation alias. A
    // one-row-short turn must leave that entire retirement unit unchanged.
    let root = BlobTestRoot::new("policy-retirement-maximum-operation-aliases");
    let mut services = blob_services(0xea);
    let plaintext = b"maximum bounded retirement operation aliases".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("maximum operation-alias store");
    let operation_key = |index: u16| {
        let mut key = vec![0xea; 59];
        key.extend_from_slice(&index.to_be_bytes());
        key
    };
    let (stored, _, intent) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        &operation_key(0),
    );
    let write = store
        .database
        .begin_write()
        .expect("seed maximum operation aliases");
    for index in 1..MAX_BLOB_OPERATIONS {
        let key = blob_operation_owner_key(&BlobOperationOwner::new(
            services.publisher.identity(),
            BlobOperationKey::new(operation_key(
                u16::try_from(index).expect("operation bound fits canonical fixture key"),
            ))
            .expect("maximum operation alias key"),
        ))
        .expect("maximum operation alias owner key");
        let encoded = lifecycle::active_operation_record(
            &write,
            &encode_blob_operation_record(BlobOperationRecord {
                transfer_id: stored.transfer_id,
                intent_digest: intent.digest(),
            }),
        )
        .expect("encode maximum operation alias");
        write
            .open_table(BLOB_OPERATIONS)
            .expect("maximum operation table")
            .insert(key.as_slice(), encoded.as_slice())
            .expect("insert maximum operation alias");
        lifecycle::insert_operation_owner(&write, stored.transfer_id, key.as_slice())
            .expect("index maximum operation alias");
    }
    let operation_bytes = write
        .open_table(BLOB_OPERATIONS)
        .expect("maximum operation table")
        .iter()
        .expect("maximum operation rows")
        .map(|row| {
            row.map(|(key, value)| {
                u64::try_from(key.value().len() + value.value().len())
                    .expect("operation bytes fit u64")
            })
        })
        .collect::<Result<Vec<_>, _>>()
        .expect("maximum operation row bytes")
        .into_iter()
        .sum::<u64>();
    assert_eq!(
        operation_bytes, MAX_BLOB_OWNED_OPERATION_BYTES,
        "fixture exactly fills the unchanged active-admission byte cap"
    );
    {
        let mut metadata = write
            .open_table(METADATA)
            .expect("maximum operation metadata");
        metadata
            .insert(BLOB_OPERATION_COUNT, MAX_BLOB_OPERATIONS)
            .expect("maximum operation count");
        metadata
            .insert(BLOB_OPERATION_TOTAL_BYTES, operation_bytes)
            .expect("maximum operation bytes");
    }
    write.commit().expect("commit maximum operation aliases");

    let revocation = services
        .publisher
        .seal_chained_revocation_control(services.publisher.identity(), 1, 1, None)
        .expect("seal maximum-operation revocation");
    let verified_revocation = services
        .reader
        .verify_control(&revocation)
        .expect("verify maximum-operation revocation");
    store
        .ingest_verified_control(&verified_revocation, &revocation)
        .expect("apply maximum-operation revocation");

    let (tight_limits, active_effective_usage, source_bytes) = {
        let read = store
            .database
            .begin_read()
            .expect("maximum-operation capacity read");
        let metadata = read
            .open_table(METADATA)
            .expect("maximum-operation capacity metadata");
        let physical = aggregate_usage_from_metadata(&metadata)
            .expect("maximum-operation physical aggregate usage");
        let control = CustodyUsage {
            items: metadata
                .get(CONTROL_ITEM_COUNT)
                .expect("maximum-operation control item count")
                .map_or(0, |value| value.value()),
            bytes: metadata
                .get(CONTROL_TOTAL_BYTES)
                .expect("maximum-operation control bytes")
                .map_or(0, |value| value.value())
                .checked_add(
                    metadata
                        .get(CONTROL_PUBLICATION_INTENT_TOTAL_BYTES)
                        .expect("maximum-operation control intent bytes")
                        .map_or(0, |value| value.value()),
                )
                .expect("maximum-operation control usage fits u64"),
        };
        assert!(control.items > 0 && control.bytes > 0);
        let active_reserve = MAX_BLOB_OPERATIONS
            .checked_mul(MAX_BLOB_OPERATION_RETIREMENT_GROWTH_BYTES)
            .expect("bounded active-operation reserve");
        let effective = CustodyUsage {
            items: physical.items,
            bytes: physical
                .bytes
                .checked_add(active_reserve)
                .expect("maximum-operation effective usage fits u64"),
        };
        let (reserved_items, reserved_bytes) =
            custody::custody_emergency_reserve(StoreLimits::default());
        assert!(control.items <= reserved_items && control.bytes <= reserved_bytes);
        let ordinary_items = effective
            .items
            .checked_sub(control.items)
            .expect("control items are included in total usage");
        let ordinary_bytes = effective
            .bytes
            .checked_sub(control.bytes)
            .expect("control bytes are included in total usage");
        let limits = StoreLimits::new(
            ordinary_items
                .checked_add(reserved_items)
                .expect("tight item limit fits u64"),
            ordinary_bytes
                .checked_add(reserved_bytes)
                .expect("tight byte limit fits u64"),
        )
        .expect("maximum-operation tight aggregate limits");
        let source_bytes = metadata
            .get(BLOB_TOTAL_BYTES)
            .expect("maximum-operation source byte lookup")
            .expect("maximum-operation source bytes")
            .value();
        (limits, effective, source_bytes)
    };
    drop(store);
    let store =
        Store::open_with_limits_for_mission(&root.database, tight_limits, services.authority)
            .expect("maximum-operation tight-capacity reopen");
    let retired_at = CustodySample {
        clock_id: [0xeb; 16],
        tick_ms: 100,
    };
    {
        let write = store
            .database
            .begin_write()
            .expect("prime maximum-operation custody checkpoint");
        deletion::checkpoint_blob_deletion_ages_write(&write, retired_at, u64::MAX, u64::MAX)
            .expect("prime maximum-operation custody checkpoint");
        custody::observe_continuity_write(&write, retired_at)
            .expect("prime maximum-operation continuity");
        synchronize_blob_policy_generation_write(&write)
            .expect("prime maximum-operation policy generation");
        write
            .commit()
            .expect("commit maximum-operation custody checkpoint");
    }
    loop {
        let write = store.database.begin_write().unwrap();
        if pressure::pressure_ready_write(&write).unwrap() {
            break;
        }
        let progress = apply_one_blob_policy_reanchor_write(
            &write,
            store.blob_lifecycle_limits,
            store.mission_authority,
            store.blob_depot_owner_binding,
            maintenance_budget(u64::MAX),
            Some(retired_at),
            lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
        )
        .unwrap()
        .expect("prime maximum-operation reanchor turn");
        assert!(progress.2);
        write.commit().unwrap();
    }
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
    );
    let acceptance_marker = store
        .database
        .begin_read()
        .expect("maximum-operation acceptance-marker read")
        .open_table(BLOB_ACCEPTANCE_MARKERS)
        .expect("maximum-operation acceptance markers")
        .get(stored.transfer_id.as_bytes().as_slice())
        .expect("maximum-operation acceptance-marker lookup")
        .expect("maximum-operation acceptance marker")
        .value();
    let missing_acceptance_order = {
        let write = store
            .database
            .begin_write()
            .expect("remove maximum-operation acceptance order");
        let value = write
            .open_table(crate::blob_subscription::BLOB_ACCEPTANCE_ORDER)
            .expect("maximum-operation acceptance order")
            .remove(acceptance_marker)
            .expect("remove maximum-operation acceptance order")
            .expect("maximum-operation acceptance order exists")
            .value()
            .to_vec();
        write
            .commit()
            .expect("commit missing maximum-operation acceptance order");
        value
    };
    let discovery = {
        let write = store
            .database
            .begin_write()
            .expect("maximum-operation discovery charge write");
        bounded_composite_maintenance_page_with_source_limit(
            &write,
            BLOB_PUBLICATIONS,
            MaintenanceRowKind::Publication,
            BLOB_PENDING_SOURCES,
            MaintenanceRowKind::Pending,
            None,
            lifecycle::BlobMaintenanceBudget::new(u64::MAX, 1, u64::MAX)
                .expect("maximum-operation discovery charge budget"),
            1,
        )
        .expect("maximum-operation discovery charge page")
    };
    let content_key = blob_content_key(
        &stored.header.topic,
        &stored.header.scope,
        stored.blob_id,
        stored.semantic_id,
    )
    .expect("maximum-operation content key");
    let dot_key = accepted_dot_key(stored.header.stamp.dot);
    let frontier_key = causal_frontier_key(
        &stored.header.topic,
        &stored.header.scope,
        stored.header.stamp.dot.publisher,
    )
    .expect("maximum-operation frontier key");
    let expected_discovery_identities = [
        MaintenanceRowIdentity::new(BLOB_PUBLICATIONS.name(), stored.transfer_id.as_bytes()),
        MaintenanceRowIdentity::new(BLOB_IMPORTS.name(), stored.variant_id.as_bytes()),
        MaintenanceRowIdentity::new(
            lifecycle::BLOB_LINEAGE_FENCES.name(),
            stored.variant_id.as_bytes(),
        ),
        MaintenanceRowIdentity::new(
            lifecycle::BLOB_VARIANT_REFERENCES.name(),
            variant_reference_key(
                stored.variant_id,
                lifecycle::VariantReferenceOwner::Publication,
                stored.transfer_id,
            ),
        ),
        MaintenanceRowIdentity::new(BLOB_BYTES.name(), stored.transfer_id.as_bytes()),
        MaintenanceRowIdentity::new(
            BLOB_ACCEPTANCE_MARKERS.name(),
            stored.transfer_id.as_bytes(),
        ),
        MaintenanceRowIdentity::new(BLOB_SEMANTIC_ITEMS.name(), stored.semantic_id.as_bytes()),
        MaintenanceRowIdentity::new(BLOB_CONTENT_INDEX.name(), content_key),
        MaintenanceRowIdentity::new(lifecycle::BLOB_REPLAY_FENCES.name(), dot_key),
        MaintenanceRowIdentity::new(ACCEPTED_DOTS.name(), dot_key),
        MaintenanceRowIdentity::new(
            PUBLISHER_HIGH_WATER.name(),
            stored.header.stamp.dot.publisher.as_slice(),
        ),
        MaintenanceRowIdentity::new(CAUSAL_FRONTIER.name(), frontier_key),
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    assert_eq!(discovery.rows_examined, 12);
    assert_eq!(
        discovery
            .identities
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>(),
        expected_discovery_identities,
        "the acceptance-order boundary starts from the independently enumerated publication page"
    );
    let discovery_rows = discovery.rows_examined;
    let discovery_bytes = discovery.bytes;
    let discovery_identities = discovery.identities;
    let acceptance_order_identity = MaintenanceRowIdentity::new(
        crate::blob_subscription::BLOB_ACCEPTANCE_ORDER.name(),
        acceptance_marker.to_be_bytes(),
    );
    let exact_acceptance_rows = {
        let write = store
            .database
            .begin_write()
            .expect("enumerate acceptance-order preflight identities");
        let mut charge = MaintenanceCharge {
            budget: lifecycle::BlobMaintenanceBudget::new(u64::MAX, 1, u64::MAX)
                .expect("unbounded test-only identity enumeration"),
            rows: discovery_rows,
            bytes: discovery_bytes,
            identities: discovery_identities.clone(),
        };
        assert!(matches!(
            invalidated_blob_publication_retirement_charge_write(
                &write,
                store.blob_lifecycle_limits,
                stored.transfer_id,
                Some(retired_at),
                &mut charge,
            ),
            Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
                "Blob retirement candidate is missing its acceptance-order row"
            )))
        ));
        let added = charge
            .identities
            .keys()
            .filter(|identity| !discovery_identities.contains_key(*identity))
            .cloned()
            .collect::<BTreeSet<_>>();
        assert_eq!(
            added
                .iter()
                .map(|identity| identity.table.as_str())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([
                "aster.blob-chunks.v1",
                "aster.blob-lifecycle-metadata.v1",
                "aster.blob-pressure-content-publications.v1",
                "aster.blob-pressure-durable-content-publications.v1",
                "aster.blob-pressure-durable-publications.v1",
                "aster.blob-pressure-durable-variants.v1",
                "aster.blob-pressure-publication-roots.v1",
                "aster.blob-pressure-publications.v1",
                "aster.blob-pressure-variant-summaries.v1",
                "aster.blob-pressure-variants.v1",
                "aster.semantic-blob-acceptance-order.v1",
            ]),
            "the explicit pre-acceptance plan stages each contribute one unique row"
        );
        assert_eq!(added.len(), 11);
        assert!(added.contains(&acceptance_order_identity));
        charge.rows
    };
    let before_acceptance_short = blob_complete_logical_digest(&store);
    {
        let write = store
            .database
            .begin_write()
            .expect("byte-short acceptance-order charge write");
        let mut charge = MaintenanceCharge {
            budget: lifecycle::BlobMaintenanceBudget::new(exact_acceptance_rows - 1, 1, u64::MAX)
                .expect("byte-short acceptance-order budget"),
            rows: discovery_rows,
            bytes: discovery_bytes,
            identities: discovery_identities.clone(),
        };
        assert!(
            !invalidated_blob_publication_retirement_charge_write(
                &write,
                store.blob_lifecycle_limits,
                stored.transfer_id,
                Some(retired_at),
                &mut charge,
            )
            .expect("byte-short budget must not inspect acceptance order")
        );
        assert_eq!(charge.rows, exact_acceptance_rows - 1);
        assert!(!charge.identities.contains_key(&acceptance_order_identity));
    }
    assert_eq!(
        blob_complete_logical_digest(&store),
        before_acceptance_short,
        "discovery-only retirement preflight must not mutate state"
    );
    {
        let write = store
            .database
            .begin_write()
            .expect("acceptance-order-admitting charge write");
        let mut charge = MaintenanceCharge {
            budget: lifecycle::BlobMaintenanceBudget::new(exact_acceptance_rows, 1, u64::MAX)
                .expect("acceptance-order-admitting budget"),
            rows: discovery_rows,
            bytes: discovery_bytes,
            identities: discovery_identities,
        };
        assert!(matches!(
            invalidated_blob_publication_retirement_charge_write(
                &write,
                store.blob_lifecycle_limits,
                stored.transfer_id,
                Some(retired_at),
                &mut charge,
            ),
            Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
                "Blob retirement candidate is missing its acceptance-order row"
            )))
        ));
    }
    {
        let write = store
            .database
            .begin_write()
            .expect("restore maximum-operation acceptance order");
        write
            .open_table(crate::blob_subscription::BLOB_ACCEPTANCE_ORDER)
            .expect("maximum-operation acceptance order")
            .insert(acceptance_marker, missing_acceptance_order.as_slice())
            .expect("restore maximum-operation acceptance order");
        write
            .commit()
            .expect("commit restored maximum-operation acceptance order");
    }
    assert_eq!(
        store
            .aggregate_usage()
            .expect("maximum-operation public aggregate usage")
            .payload_bytes,
        active_effective_usage.bytes,
        "active Blob operations reserve their deterministic retirement growth"
    );
    let (corrupt_operation_key, corrupt_operation) = {
        let write = store
            .database
            .begin_write()
            .expect("late-operation corruption write");
        let operation_key =
            lifecycle::operation_owner_entries_for_owner(&write, stored.transfer_id)
                .expect("maximum operation owners")
                .last()
                .expect("maximum late operation owner")
                .1
                .clone();
        let operation = write
            .open_table(BLOB_OPERATIONS)
            .expect("maximum operation table")
            .remove(operation_key.as_slice())
            .expect("remove late operation")
            .expect("late operation exists")
            .value()
            .to_vec();
        write.commit().expect("commit late-operation corruption");
        (operation_key, operation)
    };
    let before_small = blob_complete_logical_digest(&store);
    let small = store
        .run_blob_maintenance_turn_with_sample(
            lifecycle::BlobMaintenanceBudget::new(32, 1, 2 * 1024 * 1024)
                .expect("materially small operation budget"),
            Some(retired_at),
        )
        .expect("small retirement does not reach late operation corruption");
    assert_eq!(small.rows_examined, 32);
    assert!(small.bytes_examined <= 2 * 1024 * 1024);
    assert_eq!(blob_complete_logical_digest(&store), before_small);
    {
        let write = store
            .database
            .begin_write()
            .expect("restore late operation write");
        write
            .open_table(BLOB_OPERATIONS)
            .expect("maximum operation table")
            .insert(
                corrupt_operation_key.as_slice(),
                corrupt_operation.as_slice(),
            )
            .expect("restore late operation");
        write.commit().expect("commit restored late operation");
    }
    let (exact_rows, exact_bytes) = {
        let write = store
            .database
            .begin_write()
            .expect("maximum-operation charge write");
        let page = bounded_composite_maintenance_page_with_source_limit(
            &write,
            BLOB_PUBLICATIONS,
            MaintenanceRowKind::Publication,
            BLOB_PENDING_SOURCES,
            MaintenanceRowKind::Pending,
            None,
            lifecycle::BlobMaintenanceBudget::new(u64::MAX, 1, u64::MAX)
                .expect("unbounded test charge"),
            1,
        )
        .expect("maximum-operation publication page");
        let mut charge = MaintenanceCharge {
            budget: lifecycle::BlobMaintenanceBudget::new(u64::MAX, 1, u64::MAX)
                .expect("unbounded test charge"),
            rows: page.rows_examined,
            bytes: page.bytes,
            identities: page.identities,
        };
        assert!(
            lifecycle::charge_maintenance_cursor_write(
                &write,
                lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
                &mut charge,
            )
            .expect("charge maximum-operation maintenance cursor")
        );
        assert!(
            invalidated_blob_publication_retirement_charge_write(
                &write,
                store.blob_lifecycle_limits,
                stored.transfer_id,
                Some(retired_at),
                &mut charge,
            )
            .expect("exact maximum-operation retirement charge")
        );
        (charge.rows, charge.bytes)
    };
    assert_eq!(
        exact_rows,
        12 + 2 + 1 + 10 + 2 + 9 + 4 * MAX_BLOB_OPERATIONS,
        "maximum aliases charge both maintenance cursors, source bytes, nine distinct pressure rows, and each operation, owner, resolver, and deadline"
    );
    assert_eq!(
        MAX_BLOB_POLICY_RETIREMENT_ROWS,
        exact_rows + MAX_BLOB_POLICY_RETIREMENT_DELIVERY_ROWS,
        "the runtime row ceiling combines maximum operation and delivery fan-out"
    );
    assert!(
        MAX_BLOB_POLICY_RETIREMENT_BYTES
            >= exact_bytes + MAX_BLOB_POLICY_RETIREMENT_DELIVERIES_BYTES,
        "the runtime byte ceiling combines maximum operation and delivery fan-out: ceiling={}, required={}",
        MAX_BLOB_POLICY_RETIREMENT_BYTES,
        exact_bytes + MAX_BLOB_POLICY_RETIREMENT_DELIVERIES_BYTES,
    );
    let before = blob_complete_logical_digest(&store);
    let before_usage = store
        .aggregate_usage()
        .expect("maximum-operation pre-short aggregate usage");
    let short = store
        .run_blob_maintenance_turn_with_sample(
            lifecycle::BlobMaintenanceBudget::new(exact_rows - 1, 1, exact_bytes)
                .expect("one-row-short maximum-operation budget"),
            Some(retired_at),
        )
        .expect("one-row-short maximum-operation progress");
    assert!(short.rows_examined < exact_rows);
    assert_eq!(blob_complete_logical_digest(&store), before);
    assert_eq!(
        store
            .aggregate_usage()
            .expect("maximum-operation post-short aggregate usage"),
        before_usage,
        "rolled-back short retirement preserves physical usage and active reserve"
    );
    let short = store
        .run_blob_maintenance_turn_with_sample(
            lifecycle::BlobMaintenanceBudget::new(exact_rows, 1, exact_bytes - 1)
                .expect("one-byte-short maximum-operation budget"),
            Some(retired_at),
        )
        .expect("one-byte-short maximum-operation progress");
    assert!(short.bytes_examined < exact_bytes);
    assert_eq!(blob_complete_logical_digest(&store), before);

    let retired = store
        .run_blob_maintenance_turn_with_sample(
            lifecycle::BlobMaintenanceBudget::new(exact_rows, 1, exact_bytes)
                .expect("exact maximum-operation budget"),
            Some(retired_at),
        )
        .expect("retire maximum operation aliases");
    assert_eq!(retired.rows_examined, exact_rows);
    assert_eq!(retired.bytes_examined, exact_bytes);
    assert_eq!(
        store
            .aggregate_usage()
            .expect("retired maximum-operation aggregate usage")
            .payload_bytes,
        active_effective_usage
            .bytes
            .checked_sub(source_bytes)
            .expect("retirement removes only the live source charge"),
        "retirement swaps active reserve into physical retained bytes"
    );
    let read = store
        .database
        .begin_read()
        .expect("maximum-operation retirement read");
    assert_eq!(
        read.open_table(BLOB_OPERATIONS)
            .expect("retired maximum operation table")
            .iter()
            .expect("retired maximum operation rows")
            .filter(|row| {
                row.as_ref().is_ok_and(|(_, value)| {
                    matches!(
                        lifecycle::operation_record_is_retired(value.value()),
                        Ok(true)
                    )
                })
            })
            .count(),
        usize::try_from(MAX_BLOB_OPERATIONS).expect("operation bound fits usize")
    );
    assert_eq!(
        read.open_table(METADATA)
            .expect("retired maximum operation metadata")
            .get(BLOB_OPERATION_TOTAL_BYTES)
            .expect("retired maximum operation byte lookup")
            .expect("retired maximum operation bytes")
            .value(),
        MAX_BLOB_OWNED_OPERATION_BYTES + 51 * MAX_BLOB_OPERATIONS,
        "retirement growth is bounded independently from active admission"
    );
    drop(read);
    drop(store);
    let inspected = Store::inspect_existing(&root.database)
        .expect("read-only audit accepts proven retained-operation headroom");
    assert_eq!(
        inspected.blob_stats.operation_bytes,
        MAX_BLOB_DURABLE_OPERATION_BYTES
    );
    let reopened =
        Store::open_with_limits_for_mission(&root.database, tight_limits, services.authority)
            .expect("writable reopen accepts proven retained-operation headroom");
    assert_eq!(
        reopened
            .blob_stats()
            .expect("reopened retained-operation stats")
            .operation_bytes,
        MAX_BLOB_DURABLE_OPERATION_BYTES
    );
    let retained_usage = reopened
        .aggregate_usage()
        .expect("retained maximum-operation aggregate usage");
    let retained_operation_count = reopened
        .blob_stats()
        .expect("retained maximum-operation stats")
        .operations;
    for _ in 0..2 {
        set_maintenance_next_class(
            &reopened,
            lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords,
        );
        reopened
            .run_blob_maintenance_turn_with_sample(
                maintenance_budget(64),
                Some(CustodySample {
                    clock_id: retired_at.clock_id,
                    tick_ms: retired_at.tick_ms + 3_888_000_000,
                }),
            )
            .expect("expire a bounded maximum-operation retirement row");
    }
    let after_expiry = reopened
        .aggregate_usage()
        .expect("post-expiry maximum-operation aggregate usage");
    let after_expiry_operations = reopened
        .blob_stats()
        .expect("post-expiry maximum-operation stats")
        .operations;
    let expired_operations = retained_operation_count
        .checked_sub(after_expiry_operations)
        .expect("expiry cannot add operations");
    assert_eq!(expired_operations, 1);
    assert_eq!(
        retained_usage
            .payload_bytes
            .checked_sub(after_expiry.payload_bytes)
            .expect("expiry releases aggregate bytes"),
        expired_operations
            * (u64::try_from(BLOB_OPERATION_OWNER_KEY_PREFIX_BYTES + operation_key(0).len(),)
                .expect("owned operation key length fits u64")
                + BLOB_RETIRED_OPERATION_RECORD_BYTES),
        "retained-operation expiry releases its exact physical aggregate charge"
    );
}
