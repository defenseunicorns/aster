use super::*;

#[test]
fn blob_retirement_maintenance_expires_records_at_the_exact_lower_bound_deadline() {
    // Production mutation caught: treating a retained operation as an
    // ordinary active row, or deleting it before its conservative deadline,
    // leaves the retirement fence unusable or erases it too early.
    let root = BlobTestRoot::new("retirement-expiry-exact-lower-bound");
    let mut services = blob_services(0xe2);
    let plaintext = b"retained Blob expiry keeps the lower-bound fence".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("retirement expiry store");
    let (stored, operation, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"retirement-expiry-operation",
    );

    let write = store
        .database
        .begin_write()
        .expect("retirement revocation write");
    let encoded =
        encode_revocation_index(services.authority, 1, ControlTransferId::new([0xe2; 32]));
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("retirement revocations")
        .insert(services.publisher.identity().as_slice(), encoded.as_slice())
        .expect("revoke retirement publisher");
    write.commit().expect("commit retirement revocation");

    let clock_id = [0xe3; 16];
    let retired_at = CustodySample {
        clock_id,
        tick_ms: 100,
    };
    drive_maintenance_class_until(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
        Some(retired_at),
        |store| retired_publication_age_for_test(store, stored.transfer_id).is_some(),
    )
    .expect("retire revoked publication");

    let retain_for_ms = 3_888_000_000;
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords,
    );
    store
        .run_blob_maintenance_turn_with_sample(
            maintenance_budget(64),
            Some(CustodySample {
                clock_id,
                tick_ms: retired_at.tick_ms + retain_for_ms - 1,
            }),
        )
        .expect("retirement remains before its exact deadline");
    assert!(matches!(
        store.get_blob(stored.transfer_id),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(matches!(
        store.blob_for_operation(&operation),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));

    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords,
    );
    store
        .run_blob_maintenance_turn_with_sample(
            maintenance_budget(64),
            Some(CustodySample {
                clock_id,
                tick_ms: retired_at.tick_ms + retain_for_ms,
            }),
        )
        .expect("expire retirement records at their exact deadline");
    assert_eq!(
        store
            .get_blob(stored.transfer_id)
            .expect("expired source lookup"),
        None
    );
    assert_eq!(
        store
            .blob_by_semantic_id(stored.semantic_id)
            .expect("expired semantic lookup"),
        None
    );
    assert!(matches!(
        store.blob_for_operation(&operation),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords,
    );
    store
        .run_blob_maintenance_turn_with_sample(
            maintenance_budget(64),
            Some(CustodySample {
                clock_id,
                tick_ms: retired_at.tick_ms + retain_for_ms,
            }),
        )
        .expect("expire the independent operation record");
    assert_eq!(
        store
            .blob_for_operation(&operation)
            .expect("expired operation lookup"),
        None
    );
}

#[test]
fn blob_retirement_expiry_preflights_one_operation_unit_before_mutating() {
    // Production mutation caught: a short maintenance budget used to
    // remove an operation and only then report that the unit did not fit.
    // The in-transaction assertion proves that no caller can observe a
    // partial expiry unit even before the outer transaction is dropped.
    let root = BlobTestRoot::new("retirement-expiry-budget-preflight");
    let mut services = blob_services(0xe3);
    let fixture = seed_retired_store_fixture(&root, &mut services);
    let database = Database::open(&root.database).expect("budget preflight database");
    let write = database.begin_write().expect("budget preflight write");
    lifecycle::remove_retention_deadline(
        &write,
        fixture.publication_deadline,
        lifecycle::RetentionDeadlineOwner::Publication(fixture.transfer),
    )
    .expect("hide publication deadline while isolating operation unit");
    let padding_record = lifecycle::active_operation_record(
        &write,
        &encode_blob_operation_record(BlobOperationRecord {
            transfer_id: fixture.transfer,
            intent_digest: [0x55; 32],
        }),
    )
    .expect("active operation padding record");
    let padding_rows = MAX_BLOB_OPERATIONS - 1;
    let mut padding_bytes = 0u64;
    {
        let mut operations = write
            .open_table(BLOB_OPERATIONS)
            .expect("operation padding table");
        for index in 0..padding_rows {
            let key = blob_operation_owner_key(&BlobOperationOwner::new(
                services.publisher.identity(),
                BlobOperationKey::new(format!("operation-expiry-padding-{index:04}").into_bytes())
                    .expect("operation padding key"),
            ))
            .expect("operation padding owner key");
            padding_bytes = padding_bytes
                .checked_add(maintenance_entry_bytes(&key, &padding_record).expect("padding bytes"))
                .expect("padding byte total");
            operations
                .insert(key.as_slice(), padding_record.as_slice())
                .expect("operation padding row");
        }
    }
    {
        let mut metadata = write
            .open_table(METADATA)
            .expect("operation padding metadata");
        let count = metadata
            .get(BLOB_OPERATION_COUNT)
            .expect("operation count")
            .expect("operation count metadata")
            .value();
        let bytes = metadata
            .get(BLOB_OPERATION_TOTAL_BYTES)
            .expect("operation bytes")
            .expect("operation byte metadata")
            .value();
        metadata
            .insert(BLOB_OPERATION_COUNT, count + padding_rows)
            .expect("padded operation count");
        metadata
            .insert(BLOB_OPERATION_TOTAL_BYTES, bytes + padding_bytes)
            .expect("padded operation bytes");
    }
    let cursor = lifecycle::BlobMaintenanceCursor {
        class: lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords,
        position: None,
    };
    let before = write
        .open_table(BLOB_OPERATIONS)
        .expect("operations before short budget")
        .get(fixture.operation_storage_key.as_slice())
        .expect("operation before short budget")
        .map(|value| value.value().to_vec());
    let exact_bytes = u64::try_from(
        fixture.operation_storage_key.len()
            + before.as_ref().expect("retired operation bytes").len()
            + 57
            + 33
            + fixture.operation_storage_key.len(),
    )
    .expect("operation expiry charge fits u64");
    reset_blob_operation_expiry_rows_visited_for_test();
    assert!(matches!(
        expire_one_retirement_record_write(
            &write,
            &cursor,
            lifecycle::BlobMaintenanceBudget::new(3, 1, exact_bytes - 1)
                .expect("short byte budget"),
            fixture.operation_deadline,
        ),
        Err(StoreError::Blob(BlobStoreError::InvalidMaintenanceBudget))
    ));
    assert_eq!(
        blob_operation_expiry_rows_visited_for_test(),
        1,
        "the audited digest resolver must point-read the worst-placed operation"
    );
    assert_eq!(
        write
            .open_table(BLOB_OPERATIONS)
            .expect("operations after short byte budget")
            .get(fixture.operation_storage_key.as_slice())
            .expect("operation after short byte budget")
            .map(|value| value.value().to_vec()),
        before,
        "short byte budget must not partially remove the expiry unit"
    );
    assert!(matches!(
        expire_one_retirement_record_write(
            &write,
            &cursor,
            lifecycle::BlobMaintenanceBudget::new(2, 1, u64::MAX).expect("short row budget"),
            fixture.operation_deadline,
        ),
        Err(StoreError::Blob(BlobStoreError::InvalidMaintenanceBudget))
    ));
    assert_eq!(
        write
            .open_table(BLOB_OPERATIONS)
            .expect("operations after short budget")
            .get(fixture.operation_storage_key.as_slice())
            .expect("operation after short budget")
            .map(|value| value.value().to_vec()),
        before,
        "short budget must not partially remove the expiry unit"
    );

    assert!(
        expire_one_retirement_record_write(
            &write,
            &cursor,
            lifecycle::BlobMaintenanceBudget::new(3, 1, exact_bytes)
                .expect("exact row-and-byte budget"),
            fixture.operation_deadline,
        )
        .expect("exact budget expiry")
        .is_some(),
        "an exact row budget commits the complete operation unit"
    );
    assert!(
        write
            .open_table(BLOB_OPERATIONS)
            .expect("operations after exact budget")
            .get(fixture.operation_storage_key.as_slice())
            .expect("operation after exact budget")
            .is_none()
    );
}

#[test]
fn blob_gc_status_reports_sanitized_retained_expiry_counts_and_oldest_age() {
    // Production mutation caught: retained lifecycle rows were invisible
    // to the existing local-only status snapshot, leaving no safe signal
    // for overdue expiry work after a reopen.
    let root = BlobTestRoot::new("retirement-expiry-sanitized-status");
    let mut services = blob_services(0xe4);
    let fixture = seed_retired_store_fixture(&root, &mut services);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen retained status fixture");
    let status = store
        .blob_gc_status(Some(fixture.publication_deadline))
        .expect("retained lifecycle status");
    assert_eq!(status.retained_publication_records, 1);
    assert_eq!(status.retained_operation_records, 1);
    assert_eq!(status.oldest_retirement_age_ms, Some(3_888_000_000));
    assert!(!status.oldest_retirement_age_is_lower_bound);
}

#[test]
fn blob_capacity_gc_expires_one_due_retirement_without_advancing_routine_cursors() {
    // Capacity recovery may make exactly one due expiry unit available to
    // the immediate retry, but its fast path must not borrow fairness
    // state from the normal maintenance scheduler.
    let root = BlobTestRoot::new("retirement-capacity-cursor-neutral");
    let mut services = blob_services(0xe5);
    let fixture = seed_retired_store_fixture(&root, &mut services);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen capacity expiry fixture");
    let cursors = blob_maintenance_cursor_rows(&store);
    let first = store
        .run_blob_capacity_gc(maintenance_budget(64), Some(fixture.publication_deadline))
        .expect("first cursor-neutral expiry pass");
    assert!(first.rows_examined > 0);
    assert_eq!(
        first.files_examined, 1,
        "retirement expiry must not intercept the remaining bounded physical-capacity pass"
    );
    assert_eq!(blob_maintenance_cursor_rows(&store), cursors);
    let after_first = store
        .blob_gc_status(Some(fixture.publication_deadline))
        .expect("status after first capacity pass");
    assert_eq!(
        after_first.retained_publication_records + after_first.retained_operation_records,
        1,
        "one capacity retry pass expires exactly one independent record"
    );
    drop(store);

    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen capacity expiry fixture");
    assert_eq!(blob_maintenance_cursor_rows(&reopened), cursors);
    reopened
        .run_blob_capacity_gc(maintenance_budget(64), Some(fixture.operation_deadline))
        .expect("second independent expiry pass");
    let after_second = reopened
        .blob_gc_status(Some(fixture.operation_deadline))
        .expect("status after second capacity pass");
    assert_eq!(after_second.retained_publication_records, 0);
    assert_eq!(after_second.retained_operation_records, 0);
    assert_eq!(blob_maintenance_cursor_rows(&reopened), cursors);
}

#[test]
fn blob_capacity_gc_targets_the_due_record_that_releases_the_failed_resource() {
    // Break caught: publication sorts before operation at an equal
    // deadline. Operation pressure must not spend its sole lifecycle pass
    // on that unrelated publication and waste the caller's single retry.
    let root = BlobTestRoot::new("retirement-capacity-resource-target");
    let mut services = blob_services(0xea);
    let fixture = seed_retired_store_fixture(&root, &mut services);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen targeted capacity fixture");

    store
        .run_blob_capacity_gc_for(
            BlobCapacityGcTarget::Operation,
            maintenance_budget(64),
            Some(fixture.operation_deadline),
        )
        .expect("targeted operation-capacity expiry");

    let status = store
        .blob_gc_status(Some(fixture.operation_deadline))
        .expect("targeted capacity status");
    assert_eq!(status.retained_publication_records, 1);
    assert_eq!(status.retained_operation_records, 0);
    assert!(
        store
            .database
            .begin_read()
            .expect("targeted capacity read")
            .open_table(BLOB_PUBLICATIONS)
            .expect("targeted capacity publications")
            .get(fixture.transfer.as_bytes().as_slice())
            .expect("retained publication row")
            .is_some(),
        "operation pressure must retain unrelated publication evidence"
    );

    store
        .run_blob_capacity_gc_for(
            BlobCapacityGcTarget::Depot,
            maintenance_budget(64),
            Some(fixture.publication_deadline),
        )
        .expect("depot-targeted physical recovery");
    let after_depot = store
        .blob_gc_status(Some(fixture.publication_deadline))
        .expect("post-depot-target status");
    assert_eq!(
        after_depot.retained_publication_records, 1,
        "depot pressure must not spend its sole retry on unrelated lifecycle expiry"
    );
}

#[test]
fn blob_retirement_expiry_reanchors_a_changed_clock_and_accumulates_after_reopen() {
    // A restart in a different monotonic-clock domain adds no age, but it
    // must durably install the new zero-delta anchor so later measurable
    // time in that domain can satisfy the original retained-record TTL.
    let root = BlobTestRoot::new("retirement-expiry-clock-reanchor");
    let mut services = blob_services(0xe6);
    let fixture = seed_retired_store_fixture(&root, &mut services);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen changed-clock retirement fixture");
    let changed = CustodySample {
        clock_id: [0xe7; 16],
        tick_ms: 500,
    };
    let reanchored = drive_maintenance_class_until(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords,
        Some(changed),
        |store| {
            retired_publication_age_for_test(store, fixture.transfer)
                .and_then(lifecycle::RetirementAge::checkpoint_sample)
                == Some(changed)
        },
    )
    .expect("durably reanchor one retirement record");
    assert_eq!(
        reanchored.class,
        lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords
    );
    assert!(reanchored.rows_examined > 0);
    assert_eq!(
        store
            .blob_gc_status(Some(changed))
            .expect("changed-clock retained status")
            .retained_publication_records,
        1,
        "clock changes never age or expire the record immediately"
    );
    drop(store);

    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen durably reanchored retirement fixture");
    let elapsed = CustodySample {
        clock_id: changed.clock_id,
        tick_ms: changed.tick_ms + 3_888_000_000,
    };
    drive_maintenance_class_until(
        &reopened,
        lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords,
        Some(elapsed),
        |store| {
            store
                .blob_gc_status(Some(elapsed))
                .expect("reanchored expiry progress status")
                .retained_publication_records
                == 0
        },
    )
    .expect("expire reanchored publication after a full new-domain interval");
    assert_eq!(
        reopened
            .blob_gc_status(Some(elapsed))
            .expect("post-reanchor expiry status")
            .retained_publication_records,
        0
    );
    assert!(matches!(reopened.get_blob(fixture.transfer), Ok(None)));
}

#[test]
fn blob_retirement_without_initial_clock_reanchors_after_reopen_and_expires_conservatively() {
    // A missing retirement sample must remain discoverable.  The first
    // later valid clock only installs a zero-age anchor; a complete
    // retained interval in that clock is still required before expiry.
    let root = BlobTestRoot::new("retirement-expiry-unknown-clock");
    let mut services = blob_services(0xe8);
    let plaintext = b"unknown retirement clock remains discoverable".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("unknown-clock retirement store");
    let (stored, operation, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"unknown-clock-retirement-operation",
    );
    let write = store
        .database
        .begin_write()
        .expect("unknown-clock revocation write");
    let encoded =
        encode_revocation_index(services.authority, 1, ControlTransferId::new([0xe8; 32]));
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("unknown-clock revocations")
        .insert(services.publisher.identity().as_slice(), encoded.as_slice())
        .expect("revoke unknown-clock publisher");
    write.commit().expect("commit unknown-clock revocation");
    drive_maintenance_class_until(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
        None,
        |store| retired_publication_age_for_test(store, stored.transfer_id).is_some(),
    )
    .expect("retire publication without a clock sample");
    let write = store
        .database
        .begin_write()
        .expect("remove unknown-clock revocation before reopen");
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("unknown-clock revocations")
        .remove(services.publisher.identity().as_slice())
        .expect("remove unknown-clock revocation");
    write
        .commit()
        .expect("commit unknown-clock revocation removal");
    drop(store);

    // Recreate the exact schema-v2 predecessor to prove read-only audit is
    // non-mutating and writable migration builds resolver authority for
    // already-retired records, including records with no initial clock.
    downgrade_blob_lifecycle_to_v2_for_test(&root.database);
    let before_inspection = blob_database_digest(&root.database);
    Store::inspect_existing(&root.database).expect("inspect lifecycle-v2 predecessor");
    assert_eq!(
        blob_database_digest(&root.database),
        before_inspection,
        "read-only lifecycle-v2 inspection must not migrate"
    );

    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen unknown-clock retirement store");
    let anchor = CustodySample {
        clock_id: [0xe9; 16],
        tick_ms: 700,
    };
    drive_maintenance_class_until(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords,
        Some(anchor),
        |store| {
            retired_publication_age_for_test(store, stored.transfer_id)
                .and_then(lifecycle::RetirementAge::checkpoint_sample)
                == Some(anchor)
                && retired_operation_age_for_test(store, services.publisher.identity(), &operation)
                    .and_then(lifecycle::RetirementAge::checkpoint_sample)
                    == Some(anchor)
        },
    )
    .expect("anchor unknown-clock retirement records");
    assert_eq!(
        store
            .blob_gc_status(Some(anchor))
            .expect("anchored unknown-clock status")
            .retained_publication_records,
        1,
        "the first valid sample cannot immediately expire an unknown-age record"
    );
    drop(store);

    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen anchored unknown-clock retirement store");
    let elapsed = CustodySample {
        clock_id: anchor.clock_id,
        tick_ms: anchor.tick_ms + 3_888_000_000,
    };
    drive_maintenance_class_until(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords,
        Some(elapsed),
        |store| {
            let status = store
                .blob_gc_status(Some(elapsed))
                .expect("unknown-clock expiry progress status");
            status.retained_publication_records == 0 && status.retained_operation_records == 0
        },
    )
    .expect("expire anchored retirement records");
    let status = store
        .blob_gc_status(Some(elapsed))
        .expect("expired unknown-clock status");
    assert_eq!(status.retained_publication_records, 0);
    assert_eq!(status.retained_operation_records, 0);
    assert_eq!(
        store.get_blob(stored.transfer_id).expect("expired lookup"),
        None
    );
    assert_eq!(
        store
            .blob_for_operation(&operation)
            .expect("expired operation lookup"),
        None
    );
}

#[test]
fn blob_operation_key_reuse_after_retirement_expiry_allocates_a_new_publication() {
    // Production mutation caught: operation expiry must release only the
    // bounded operation mapping; it must not retire permanent replay
    // authority or reuse its publisher-dot/publication identity.
    let root = BlobTestRoot::new("retired-operation-reuse-new-identity");
    let mut services = blob_services(0xe3);
    let plaintext = b"operation reuse retains the old replay fence".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("operation reuse store");
    let original = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 1);
    let (first_outcome, operation, intent) =
        commit_blob_proof(&store, &services, &original, b"reusable-retired-operation");
    let first = first_outcome.blob().clone();

    let write = store
        .database
        .begin_write()
        .expect("operation reuse revocation write");
    let encoded =
        encode_revocation_index(services.authority, 1, ControlTransferId::new([0xe3; 32]));
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("operation reuse revocations")
        .insert(services.publisher.identity().as_slice(), encoded.as_slice())
        .expect("revoke reusable publisher");
    write.commit().expect("commit operation reuse revocation");

    let clock_id = [0xe4; 16];
    let retired_at = CustodySample {
        clock_id,
        tick_ms: 100,
    };
    let retention_deadline = retired_at.tick_ms + 3_888_000_000;
    drive_maintenance_class_until(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
        Some(retired_at),
        |store| retired_publication_age_for_test(store, first.transfer_id).is_some(),
    )
    .expect("retire reusable publication");
    let retired_policy = store
        .control_policy_snapshot()
        .expect("retired operation policy");
    assert_eq!(
        store
            .blob_operation_retry_with_policy(
                &retired_policy,
                &BlobOperationRequest::new(&operation, &intent),
            )
            .expect("typed retired operation retry"),
        BlobOperationRetry::Retired(lifecycle::RetirementReason::Invalidated)
    );
    let lifetime_conflict = BlobPublicationIntent::new_with_ttl(
        intent.publisher(),
        intent.topic().clone(),
        intent.scope().clone(),
        intent.priority(),
        intent.blob_id(),
        Some(1),
    )
    .expect("lifetime-conflicting intent");
    assert!(matches!(
        store.blob_operation_retry_with_policy(
            &retired_policy,
            &BlobOperationRequest::new(&operation, &lifetime_conflict),
        ),
        Err(StoreError::Blob(BlobStoreError::OperationConflict))
    ));
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords,
    );
    store
        .run_blob_maintenance_turn_with_sample(
            maintenance_budget(64),
            Some(CustodySample {
                clock_id,
                tick_ms: retention_deadline,
            }),
        )
        .expect("expire reusable publication");
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords,
    );
    store
        .run_blob_maintenance_turn_with_sample(
            maintenance_budget(64),
            Some(CustodySample {
                clock_id,
                tick_ms: retention_deadline,
            }),
        )
        .expect("expire reusable operation");
    let write = store
        .database
        .begin_write()
        .expect("restore reusable publisher write");
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("operation reuse revocations")
        .remove(services.publisher.identity().as_slice())
        .expect("restore reusable publisher");
    write.commit().expect("commit publisher restoration");

    assert_eq!(
        store
            .blob_for_operation_with_policy(
                &store.control_policy_snapshot().expect("restored policy"),
                &BlobOperationRequest::new(&operation, &intent),
            )
            .expect("expired operation is reusable"),
        None
    );

    let replacement = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 1);
    let replacement_request = BlobOperationRequest::new(&operation, &intent);
    let replacement_outcome = store
        .commit_reserved_blob_once_with_policy(
            &replacement.policy,
            &replacement_request,
            &replacement.reservation,
            &replacement.blob,
            &replacement.sealed,
            &replacement.completion,
        )
        .expect("reuse operation after retirement expiry");
    let replacement_blob = replacement_outcome.blob();
    assert!(replacement_outcome.inserted());
    assert!(replacement_blob.header.stamp.dot.counter > first.header.stamp.dot.counter);
    assert_ne!(replacement_blob.semantic_id, first.semantic_id);
    assert_ne!(replacement_blob.transfer_id, first.transfer_id);

    let old_plan = original
        .blob
        .transfer_plan(&original.manifest_bytes)
        .expect("old transfer plan");
    assert_eq!(
        store
            .stage_verified_blob_source_with_policy(
                &replacement.policy,
                &original.blob,
                &original.sealed,
                &old_plan,
            )
            .expect("old exact source remains a duplicate"),
        BlobSourceStageOutcome::Duplicate
    );
}

fn retired_operation_age_for_test(
    store: &Store,
    publisher: NodeId,
    operation: &BlobOperationKey,
) -> Option<lifecycle::RetirementAge> {
    let operation_storage_key =
        blob_operation_owner_key(&BlobOperationOwner::new(publisher, operation.clone()))
            .expect("operation owner key");
    let read = store.database.begin_read().expect("retired operation read");
    let encoded = read
        .open_table(BLOB_OPERATIONS)
        .expect("retired operations")
        .get(operation_storage_key.as_slice())
        .expect("retired operation lookup")?
        .value()
        .to_vec();
    lifecycle::operation_retirement(&encoded)
        .expect("decode retired operation")
        .map(|(_, _, _, _, age)| age)
}
