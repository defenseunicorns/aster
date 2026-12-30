use super::*;

#[test]
fn state_operation_intent_is_restart_idempotent_epoch_independent_and_publisher_bound() {
    let file = TestFile::new("State operation intent");
    let mut services = state_services(0xb1);
    let store = Store::open_for_mission(&file.0, services.authority).expect("open store");
    let policy = store.control_policy_snapshot().expect("settled policy");
    let operation = StateOperationKey::new(b"state/op/1".to_vec()).expect("operation key");

    let reservation = store
        .reserve_state_with_policy(
            &policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reserve first State");
    let (future, future_sealed, future_intent) = reserved_state(
        &mut services.first,
        &mut services.reader,
        &reservation,
        b"asset/7",
        b"alpha",
        false,
        2,
    );
    let future_request = StateOperationRequest::new(&operation, &future_intent, b"alpha")
        .expect("future operation request");
    assert!(matches!(
        store.commit_reserved_state_once_with_policy(
            &policy,
            &future_request,
            &reservation,
            &future,
            &future_sealed,
        ),
        Err(StoreError::StateKeyEpochNotActive {
            current: 1,
            received: 2
        })
    ));
    assert_eq!(
        store.state_stats().expect("empty State stats"),
        StateStoreStats::default()
    );
    assert_eq!(
        store
            .state_for_operation(&operation)
            .expect("absent future operation"),
        None
    );
    let (state, sealed, intent) = reserved_state(
        &mut services.first,
        &mut services.reader,
        &reservation,
        b"asset/7",
        b"alpha",
        false,
        1,
    );
    let request =
        StateOperationRequest::new(&operation, &intent, b"alpha").expect("operation request");
    let inserted = store
        .commit_reserved_state_once_with_policy(&policy, &request, &reservation, &state, &sealed)
        .expect("commit State operation");
    assert!(matches!(inserted, StateOnceOutcome::Inserted { .. }));
    let original = inserted.state().clone();

    let activate_epoch = store.database.begin_write().expect("raw epoch activation");
    activate_epoch
        .open_table(CONTROL_SCOPE_EPOCHS)
        .expect("scope epochs")
        .insert(
            state_scope().as_str(),
            encode_scope_epoch_index(2, ControlTransferId::new([0x22; 32])).as_slice(),
        )
        .expect("activate epoch two for retry test");
    activate_epoch.commit().expect("commit epoch activation");

    let retry_reservation = store
        .reserve_state_with_policy(
            &policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reserve retry State");
    let (retry, retry_sealed, retry_intent) = reserved_state(
        &mut services.first,
        &mut services.reader,
        &retry_reservation,
        b"asset/7",
        b"alpha",
        false,
        2,
    );
    let retry_request = StateOperationRequest::new(&operation, &retry_intent, b"alpha")
        .expect("retry operation request");
    let existing = store
        .commit_reserved_state_once_with_policy(
            &policy,
            &retry_request,
            &retry_reservation,
            &retry,
            &retry_sealed,
        )
        .expect("exact retry after epoch change");
    assert!(matches!(existing, StateOnceOutcome::Existing { .. }));
    assert_eq!(existing.state(), &original);

    let (changed, changed_sealed, changed_intent) = reserved_state(
        &mut services.first,
        &mut services.reader,
        &retry_reservation,
        b"asset/7",
        b"bravo",
        false,
        2,
    );
    let changed_request = StateOperationRequest::new(&operation, &changed_intent, b"bravo")
        .expect("changed operation request");
    assert!(matches!(
        store.commit_reserved_state_once_with_policy(
            &policy,
            &changed_request,
            &retry_reservation,
            &changed,
            &changed_sealed,
        ),
        Err(StoreError::StateOperationConflict)
    ));

    let other_reservation = store
        .reserve_state_with_policy(
            &policy,
            services.second.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reserve other publisher");
    let (other, other_sealed, other_intent) = reserved_state(
        &mut services.second,
        &mut services.reader,
        &other_reservation,
        b"asset/7",
        b"alpha",
        false,
        2,
    );
    let other_request = StateOperationRequest::new(&operation, &other_intent, b"alpha")
        .expect("other-publisher operation request");
    assert!(matches!(
        store.commit_reserved_state_once_with_policy(
            &policy,
            &other_request,
            &other_reservation,
            &other,
            &other_sealed,
        ),
        Err(StoreError::StateOperationConflict)
    ));
    let cleanup_epoch = store.database.begin_write().expect("raw epoch cleanup");
    cleanup_epoch
        .open_table(CONTROL_SCOPE_EPOCHS)
        .expect("scope epochs")
        .remove(state_scope().as_str())
        .expect("remove synthetic epoch activation");
    cleanup_epoch.commit().expect("commit epoch cleanup");
    drop(store);

    let reopened = Store::open_for_mission(&file.0, services.authority).expect("reopen store");
    let reopened_retry = reopened
        .commit_reserved_state_once_with_policy(&policy, &request, &reservation, &state, &sealed)
        .expect("post-reopen exact operation retry");
    assert!(matches!(reopened_retry, StateOnceOutcome::Existing { .. }));
    assert_eq!(reopened_retry.state(), &original);

    let revoke = reopened
        .database
        .begin_write()
        .expect("raw publisher revocation");
    revoke
        .open_table(CONTROL_REVOCATIONS)
        .expect("revocation table")
        .insert(
            services.first.identity().as_slice(),
            encode_revocation_index(services.authority, 1, ControlTransferId::new([0x77; 32]))
                .as_slice(),
        )
        .expect("insert synthetic revocation");
    revoke.commit().expect("commit synthetic revocation");
    assert!(matches!(
        reopened.commit_reserved_state_once_with_policy(
            &policy,
            &request,
            &reservation,
            &state,
            &sealed,
        ),
        Err(StoreError::StatePublisherRevoked(publisher))
            if publisher == services.first.identity()
    ));
    let restore = reopened
        .database
        .begin_write()
        .expect("raw revocation cleanup");
    restore
        .open_table(CONTROL_REVOCATIONS)
        .expect("revocation table")
        .remove(services.first.identity().as_slice())
        .expect("remove synthetic revocation");
    restore.commit().expect("commit revocation cleanup");
    assert_eq!(
        reopened
            .state_for_operation(&operation)
            .expect("operation lookup"),
        Some(original)
    );
    assert_eq!(
        reopened.state_stats().expect("State stats"),
        StateStoreStats {
            states: 1,
            acceptance_markers: 1,
            total_sealed_bytes: u64::try_from(sealed.len()).expect("sealed length"),
            last_acceptance_marker: 1,
            operations: 1,
            operation_bytes: u64::try_from(operation.as_bytes().len() + 65)
                .expect("operation bytes"),
        }
    );
}

#[test]
fn state_operation_caps_and_aggregate_quota_fail_atomically_on_existing_state_binding() {
    let aggregate_file = TestFile::new("State operation aggregate quota");
    let mut aggregate_services = state_services(0xb7);
    let aggregate_limits = StoreLimits::new(
        MAX_CONTROL_ITEMS + CUSTODY_EMERGENCY_ITEM_RESERVE + 2,
        DEFAULT_MAX_TOTAL_PAYLOAD_BYTES,
    )
    .expect("aggregate limits");
    let aggregate_store = Store::open_with_limits_for_mission(
        &aggregate_file.0,
        aggregate_limits,
        aggregate_services.authority,
    )
    .expect("open aggregate-limited store");
    let aggregate_policy = aggregate_store
        .control_policy_snapshot()
        .expect("aggregate policy");
    let aggregate_reservation = aggregate_store
        .reserve_state_with_policy(
            &aggregate_policy,
            aggregate_services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reserve aggregate State");
    let (aggregate_state, aggregate_sealed, aggregate_intent) = reserved_state(
        &mut aggregate_services.first,
        &mut aggregate_services.reader,
        &aggregate_reservation,
        b"aggregate/key",
        b"value",
        false,
        1,
    );
    let first_operation =
        StateOperationKey::new(b"aggregate/first".to_vec()).expect("first operation");
    let first_request = StateOperationRequest::new(&first_operation, &aggregate_intent, b"value")
        .expect("first request");
    aggregate_store
        .commit_reserved_state_once_with_policy(
            &aggregate_policy,
            &first_request,
            &aggregate_reservation,
            &aggregate_state,
            &aggregate_sealed,
        )
        .expect("fill aggregate item quota");
    let overflow_operation =
        StateOperationKey::new(b"aggregate/overflow".to_vec()).expect("overflow operation");
    let overflow_request =
        StateOperationRequest::new(&overflow_operation, &aggregate_intent, b"value")
            .expect("overflow request");
    assert!(matches!(
        aggregate_store.commit_reserved_state_once_with_policy(
            &aggregate_policy,
            &overflow_request,
            &aggregate_reservation,
            &aggregate_state,
            &aggregate_sealed,
        ),
        Err(StoreError::ItemLimitExceeded {
            current: 2,
            limit: 2
        })
    ));
    assert_eq!(
        aggregate_store
            .state_for_operation(&overflow_operation)
            .expect("aggregate overflow lookup"),
        None
    );
    assert_eq!(
        aggregate_store
            .state_stats()
            .expect("aggregate rollback stats")
            .operations,
        1
    );
    drop(aggregate_store);
    let aggregate_reopened = Store::open_with_limits_for_mission(
        &aggregate_file.0,
        aggregate_limits,
        aggregate_services.authority,
    )
    .expect("reopen aggregate-limited store");
    assert_eq!(
        aggregate_reopened
            .state_stats()
            .expect("reopened aggregate stats")
            .operations,
        1
    );
    assert_eq!(
        aggregate_reopened
            .state_for_operation(&overflow_operation)
            .expect("reopened overflow lookup"),
        None
    );
    drop(aggregate_reopened);

    let cap_file = TestFile::new("State operation dedicated caps");
    let mut cap_services = state_services(0xb8);
    let cap_store =
        Store::open_for_mission(&cap_file.0, cap_services.authority).expect("open cap store");
    let cap_policy = cap_store.control_policy_snapshot().expect("cap policy");
    let cap_reservation = cap_store
        .reserve_state_with_policy(
            &cap_policy,
            cap_services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reserve cap State");
    let (cap_state, cap_sealed, cap_intent) = reserved_state(
        &mut cap_services.first,
        &mut cap_services.reader,
        &cap_reservation,
        b"cap/key",
        b"value",
        false,
        1,
    );
    cap_store
        .commit_reserved_state_with_policy(&cap_policy, &cap_reservation, &cap_state, &cap_sealed)
        .expect("commit unbound State");
    let transfer_id = StateTransferId::new(cap_state.envelope_id());
    let encoded_record = encode_state_operation_record(StateOperationRecord {
        transfer_id,
        intent_digest: cap_intent.digest(),
    });
    assert_eq!(encoded_record.len(), 65);

    let row_fill = cap_store
        .database
        .begin_write()
        .expect("row-cap fill write");
    let mut row_bytes = 0u64;
    {
        let mut operations = row_fill
            .open_table(STATE_OPERATIONS)
            .expect("State operations");
        for index in 0..MAX_STATE_OPERATIONS {
            let mut key = vec![b'r'];
            key.extend_from_slice(&index.to_be_bytes());
            assert_eq!(key.len(), 9);
            operations
                .insert(key.as_slice(), encoded_record.as_slice())
                .expect("insert row-cap operation");
            row_bytes = row_bytes
                .checked_add(
                    u64::try_from(key.len() + encoded_record.len()).expect("row-cap byte length"),
                )
                .expect("row-cap byte sum");
        }
    }
    {
        let mut metadata = row_fill.open_table(METADATA).expect("metadata");
        metadata
            .insert(STATE_OPERATION_COUNT, MAX_STATE_OPERATIONS)
            .expect("row-cap count");
        metadata
            .insert(STATE_OPERATION_TOTAL_BYTES, row_bytes)
            .expect("row-cap bytes");
    }
    row_fill.commit().expect("commit row-cap fill");
    assert!(row_bytes < MAX_STATE_OPERATION_BYTES);

    let row_overflow =
        StateOperationKey::new(b"row-cap/overflow".to_vec()).expect("row overflow key");
    let row_overflow_request = StateOperationRequest::new(&row_overflow, &cap_intent, b"value")
        .expect("row overflow request");
    assert!(matches!(
        cap_store.commit_reserved_state_once_with_policy(
            &cap_policy,
            &row_overflow_request,
            &cap_reservation,
            &cap_state,
            &cap_sealed,
        ),
        Err(StoreError::StateOperationLimitExceeded {
            current: MAX_STATE_OPERATIONS,
            limit: MAX_STATE_OPERATIONS
        })
    ));
    assert_eq!(
        cap_store
            .state_for_operation(&row_overflow)
            .expect("row overflow lookup"),
        None
    );
    assert_eq!(
        cap_store.state_stats().expect("row-cap stats").operations,
        MAX_STATE_OPERATIONS
    );
    drop(cap_store);
    assert_eq!(
        Store::inspect_existing(&cap_file.0)
            .expect("inspect row cap")
            .state_stats
            .operations,
        MAX_STATE_OPERATIONS
    );
    let cap_store =
        Store::open_for_mission(&cap_file.0, cap_services.authority).expect("reopen row cap");

    let byte_fill = cap_store
        .database
        .begin_write()
        .expect("byte-cap fill write");
    {
        let mut operations = byte_fill
            .open_table(STATE_OPERATIONS)
            .expect("State operations");
        let keys = operations
            .iter()
            .expect("iterate row-cap operations")
            .map(|row| row.map(|(key, _)| key.value().to_vec()))
            .collect::<Result<Vec<_>, _>>()
            .expect("collect row-cap operation keys");
        for key in keys {
            operations
                .remove(key.as_slice())
                .expect("remove row-cap operation");
        }
    }
    let per_byte_row = u64::try_from(MAX_STATE_OPERATION_KEY_BYTES + encoded_record.len())
        .expect("byte row length");
    let byte_rows = MAX_STATE_OPERATION_BYTES / per_byte_row;
    assert!(byte_rows < MAX_STATE_OPERATIONS);
    let mut byte_total = 0u64;
    {
        let mut operations = byte_fill
            .open_table(STATE_OPERATIONS)
            .expect("State operations");
        for index in 0..byte_rows {
            let mut key = vec![0x5a; MAX_STATE_OPERATION_KEY_BYTES];
            key[0] = b'b';
            key[1..9].copy_from_slice(&index.to_be_bytes());
            operations
                .insert(key.as_slice(), encoded_record.as_slice())
                .expect("insert byte-cap operation");
            byte_total = byte_total
                .checked_add(per_byte_row)
                .expect("byte-cap byte sum");
        }
    }
    {
        let mut metadata = byte_fill.open_table(METADATA).expect("metadata");
        metadata
            .insert(STATE_OPERATION_COUNT, byte_rows)
            .expect("byte-cap count");
        metadata
            .insert(STATE_OPERATION_TOTAL_BYTES, byte_total)
            .expect("byte-cap bytes");
    }
    byte_fill.commit().expect("commit byte-cap fill");
    assert_eq!(MAX_STATE_OPERATION_BYTES - byte_total, 95);

    let byte_overflow = StateOperationKey::new(vec![b'o'; 31]).expect("byte overflow operation");
    let byte_overflow_request = StateOperationRequest::new(&byte_overflow, &cap_intent, b"value")
        .expect("byte overflow request");
    assert!(matches!(
        cap_store.commit_reserved_state_once_with_policy(
            &cap_policy,
            &byte_overflow_request,
            &cap_reservation,
            &cap_state,
            &cap_sealed,
        ),
        Err(StoreError::StateOperationByteLimitExceeded {
            current,
            incoming: 96,
            limit: MAX_STATE_OPERATION_BYTES
        }) if current == byte_total
    ));
    assert_eq!(
        cap_store
            .state_for_operation(&byte_overflow)
            .expect("byte overflow lookup"),
        None
    );
    assert_eq!(
        cap_store
            .state_stats()
            .expect("byte-cap rollback stats")
            .operation_bytes,
        byte_total
    );
    drop(cap_store);
    let inspection = Store::inspect_existing(&cap_file.0).expect("inspect byte cap");
    assert_eq!(inspection.state_stats.operations, byte_rows);
    assert_eq!(inspection.state_stats.operation_bytes, byte_total);
    let reopened =
        Store::open_for_mission(&cap_file.0, cap_services.authority).expect("reopen byte cap");
    assert_eq!(
        reopened
            .state_for_operation(&byte_overflow)
            .expect("reopened byte overflow lookup"),
        None
    );
}
