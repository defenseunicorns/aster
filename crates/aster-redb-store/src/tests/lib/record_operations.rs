use super::*;

#[test]
fn record_operation_is_restart_idempotent_publisher_bound_and_policy_checked_before_replay() {
    let file = TestFile::new("Record operation restart");
    let mut services = state_services(0xc1);
    let store = Store::open_for_mission(&file.0, services.authority).expect("Record store");
    let policy = store.control_policy_snapshot().expect("Record policy");
    let operation = RecordOperationKey::new(b"record/op/1".to_vec()).expect("operation");
    let reservation = store
        .reserve_record_with_policy(
            &policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reserve Record");
    let (record, sealed, intent) = reserved_record(
        &mut services.first,
        &mut services.reader,
        &reservation,
        b"asset/record",
        b"alpha",
        false,
        1,
    );
    let request = RecordOperationRequest::new(&operation, &intent, b"alpha").expect("request");
    let inserted = store
        .commit_reserved_record_once_with_policy(&policy, &request, &reservation, &record, &sealed)
        .expect("commit Record");
    assert!(matches!(inserted, RecordOnceOutcome::Inserted { .. }));
    let expected = inserted.record().clone();
    drop(store);

    let reopened =
        Store::open_for_mission(&file.0, services.authority).expect("reopen Record store");
    let retry_policy = reopened.control_policy_snapshot().expect("retry policy");
    let retry_reservation = reopened
        .reserve_record_with_policy(
            &retry_policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reserve retry");
    let (retry_record, retry_sealed, retry_intent) = reserved_record(
        &mut services.first,
        &mut services.reader,
        &retry_reservation,
        b"asset/record",
        b"alpha",
        false,
        1,
    );
    let retry_request =
        RecordOperationRequest::new(&operation, &retry_intent, b"alpha").expect("retry request");
    let existing = reopened
        .commit_reserved_record_once_with_policy(
            &retry_policy,
            &retry_request,
            &retry_reservation,
            &retry_record,
            &retry_sealed,
        )
        .expect("exact retry");
    assert!(matches!(existing, RecordOnceOutcome::Existing { .. }));
    assert_eq!(existing.record(), &expected);

    let future_reservation = reopened
        .reserve_record_with_policy(
            &retry_policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("future reservation");
    let (future, future_sealed, future_intent) = reserved_record(
        &mut services.first,
        &mut services.reader,
        &future_reservation,
        b"asset/record",
        b"alpha",
        false,
        2,
    );
    let future_request =
        RecordOperationRequest::new(&operation, &future_intent, b"alpha").expect("future request");
    assert!(matches!(
        reopened.commit_reserved_record_once_with_policy(
            &retry_policy,
            &future_request,
            &future_reservation,
            &future,
            &future_sealed,
        ),
        Err(StoreError::RecordKeyEpochNotActive {
            current: 1,
            received: 2
        })
    ));

    let other_reservation = reopened
        .reserve_record_with_policy(
            &retry_policy,
            services.second.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("other publisher reservation");
    let (other, other_sealed, other_intent) = reserved_record(
        &mut services.second,
        &mut services.reader,
        &other_reservation,
        b"asset/record",
        b"alpha",
        false,
        1,
    );
    let other_request =
        RecordOperationRequest::new(&operation, &other_intent, b"alpha").expect("other request");
    assert!(matches!(
        reopened.commit_reserved_record_once_with_policy(
            &retry_policy,
            &other_request,
            &other_reservation,
            &other,
            &other_sealed,
        ),
        Err(StoreError::RecordOperationConflict)
    ));
    assert_eq!(
        reopened.record_stats().expect("Record stats"),
        RecordStoreStats {
            records: 1,
            acceptance_markers: 1,
            total_sealed_bytes: expected.sealed.len() as u64,
            last_acceptance_marker: 1,
            operations: 1,
            operation_bytes: (operation.as_bytes().len() + 65) as u64,
        }
    );
    drop(reopened);
    let inspection = Store::inspect_existing(&file.0).expect("strict Record inspection");
    assert_eq!(inspection.record_stats.records, 1);
    assert_eq!(inspection.record_stats.operations, 1);
}

#[test]
fn record_aggregate_and_dedicated_operation_caps_roll_back_atomically() {
    let file = TestFile::new("Record quota rollback");
    let mut services = state_services(0xc4);
    let store = Store::open_with_limits_for_mission(
        &file.0,
        StoreLimits::new(
            MAX_CONTROL_ITEMS + CUSTODY_EMERGENCY_ITEM_RESERVE + 1,
            DEFAULT_MAX_TOTAL_PAYLOAD_BYTES,
        )
        .expect("limits"),
        services.authority,
    )
    .expect("limited Record store");
    let policy = store.control_policy_snapshot().expect("policy");
    let reservation = store
        .reserve_record_with_policy(
            &policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reservation");
    let (record, sealed, intent) = reserved_record(
        &mut services.first,
        &mut services.reader,
        &reservation,
        b"record/quota",
        b"value",
        false,
        1,
    );
    let operation = RecordOperationKey::new(b"record/quota/op".to_vec()).expect("operation");
    let request = RecordOperationRequest::new(&operation, &intent, b"value").expect("request");
    assert!(matches!(
        store.commit_reserved_record_once_with_policy(
            &policy,
            &request,
            &reservation,
            &record,
            &sealed,
        ),
        Err(StoreError::ItemLimitExceeded { .. })
    ));
    assert_eq!(
        store.record_stats().expect("rolled-back stats"),
        RecordStoreStats::default()
    );
    store
        .commit_reserved_record_with_policy(&policy, &reservation, &record, &sealed)
        .expect("record alone fits quota");

    let write = store
        .database
        .begin_write()
        .expect("dedicated cap transaction");
    write
        .open_table(METADATA)
        .expect("metadata")
        .insert(RECORD_OPERATION_COUNT, MAX_RECORD_OPERATIONS)
        .expect("set operation cap");
    let cap_operation = RecordOperationKey::new(b"record/cap".to_vec()).expect("cap key");
    assert!(matches!(
        admit_record_operation(&write, store.limits, &cap_operation, 65),
        Err(StoreError::RecordOperationLimitExceeded {
            current: MAX_RECORD_OPERATIONS,
            limit: MAX_RECORD_OPERATIONS
        })
    ));
    drop(write);
    assert_eq!(store.record_stats().expect("cap rollback").operations, 0);
}
