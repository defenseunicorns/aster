use super::*;

fn reserved_event(
    store: &Store,
    services: &mut BlobServices,
    policy: &ControlPolicySnapshot,
    payload: &[u8],
) -> (
    EventReservation,
    aster_mesh::ContentVerifiedEventEnvelope,
    Vec<u8>,
) {
    let reservation = store
        .reserve_event_with_policy(
            policy,
            services.publisher.identity(),
            &blob_topic(),
            &blob_scope(),
        )
        .expect("Event reservation after Blob");
    let header = reservation
        .header(
            Priority::Immediate,
            b"after/blob".to_vec(),
            None,
            u64::try_from(payload.len()).expect("Event length"),
            false,
            1,
        )
        .expect("Event header");
    let sealed = services
        .publisher
        .seal_event(&header, payload)
        .expect("seal Event");
    let route = services
        .reader
        .verify_event(&sealed.bytes)
        .expect("verify Event route");
    let event = match services
        .reader
        .verify_event_content(route, &sealed.bytes)
        .expect("verify Event content")
    {
        EventContentVerification::ContentVerified { event, .. } => event,
        EventContentVerification::RouteOnly(_) => panic!("member unexpectedly route-only"),
    };
    (reservation, event, sealed.bytes)
}

#[test]
fn blob_and_event_share_causal_ledgers_and_strict_corruption_authority() {
    let root = BlobTestRoot::new("shared-causal");
    let mut services = blob_services(0x78);
    let plaintext = vec![0x78; 1_337];
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority).expect("store");
    let (stored, _, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"causal-blob",
    );
    let policy = store.control_policy_snapshot().expect("policy");
    let (reservation, event, sealed) =
        reserved_event(&store, &mut services, &policy, b"observes Blob");
    assert_eq!(reservation.counter(), 2);
    assert_eq!(
        reservation
            .context()
            .counter(&services.publisher.identity()),
        1
    );
    store
        .commit_reserved_event_with_policy(&policy, &reservation, &event, &sealed)
        .expect("commit Event after Blob");
    assert_eq!(store.event_stats().expect("Event stats").events, 1);
    assert_eq!(store.blob_stats().expect("Blob stats").publications, 1);
    drop(store);
    let inspection = Store::inspect_existing(&root.database).expect("shared inspection");
    assert_eq!(inspection.event_stats.events, 1);
    assert_eq!(inspection.blob_stats.publications, 1);

    let database = Database::open(&root.database).expect("raw corruption database");
    let write = database.begin_write().expect("raw corruption write");
    write
        .open_table(ACCEPTED_DOTS)
        .expect("accepted dots")
        .remove(accepted_dot_key(stored.header.stamp.dot).as_slice())
        .expect("remove Blob dot");
    write.commit().expect("commit Blob dot corruption");
    drop(database);
    assert!(matches!(
        Store::inspect_existing(&root.database),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "Blob publication is missing its accepted-dot row"
        )))
    ));
    assert!(matches!(
        Store::open_for_mission(&root.database, services.authority),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "Blob publication is missing its accepted-dot row"
        )))
    ));
}

#[test]
fn blob_usage_counts_toward_cross_class_aggregate_quota_after_reopen() {
    let root = BlobTestRoot::new("aggregate-quota");
    let mut services = blob_services(0x79);
    let limits = StoreLimits::new(
        MAX_CONTROL_ITEMS + CUSTODY_EMERGENCY_ITEM_RESERVE + 2,
        u64::MAX,
    )
    .expect("aggregate limits");
    let plaintext = vec![0x79; 2_049];
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_with_limits_for_mission(&root.database, limits, services.authority)
        .expect("quota store");
    let (stored, _, intent) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"quota-blob",
    );
    lifecycle::reset_lifecycle_schema_enumerations_for_test();
    let expected_usage = store.aggregate_usage().expect("aggregate usage");
    for _ in 0..3 {
        assert_eq!(
            store.aggregate_usage().expect("aggregate usage"),
            expected_usage
        );
    }
    let policy = store.control_policy_snapshot().expect("quota policy");
    let (reservation, event, sealed) =
        reserved_event(&store, &mut services, &policy, b"must roll back");
    let rejected = store.commit_reserved_event_with_policy(&policy, &reservation, &event, &sealed);
    assert!(
        matches!(
            rejected,
            Err(StoreError::ItemLimitExceeded {
                current: 2,
                limit: 2,
            })
        ),
        "unexpected aggregate result: {rejected:?}"
    );
    assert_eq!(
        store.event_stats().expect("rolled-back Event stats").events,
        0
    );
    assert_eq!(
        store.blob_inventory().expect("Blob inventory"),
        vec![stored.transfer_id]
    );
    assert_eq!(
        lifecycle::take_lifecycle_schema_enumerations_for_test(),
        0,
        "aggregate usage and ordinary non-Blob admission must not enumerate the schema"
    );
    drop(store);

    let reopened = Store::open_with_limits_for_mission(&root.database, limits, services.authority)
        .expect("quota reopen");
    let reopened_rejected =
        reopened.commit_reserved_event_with_policy(&policy, &reservation, &event, &sealed);
    assert!(
        matches!(
            reopened_rejected,
            Err(StoreError::ItemLimitExceeded {
                current: 2,
                limit: 2,
            })
        ),
        "unexpected reopened aggregate result: {reopened_rejected:?}"
    );
    assert_eq!(
        reopened.event_stats().expect("reopened Event stats").events,
        0
    );
    assert_eq!(
        reopened
            .blob_stats()
            .expect("reopened Blob stats")
            .publications,
        1
    );
    let usage_before_operation = reopened
        .aggregate_usage()
        .expect("aggregate usage before reserved operation admission");
    let physical_operation_bytes =
        BLOB_OPERATION_OWNER_KEY_PREFIX_BYTES as u64 + 1 + BLOB_ACTIVE_OPERATION_RECORD_BYTES;
    let effective_operation_bytes = physical_operation_bytes
        .checked_add(MAX_BLOB_OPERATION_RETIREMENT_GROWTH_BYTES)
        .expect("bounded effective operation bytes");
    let (_, byte_reserve) = custody::custody_emergency_reserve(StoreLimits::default());
    drop(reopened);

    let operation = BlobOperationKey::new(vec![0x7a]).expect("reserved operation key");
    let request = BlobOperationRequest::new(&operation, &intent);
    let ordinary_one_short_limit = usage_before_operation
        .payload_bytes
        .checked_add(effective_operation_bytes)
        .and_then(|value| value.checked_sub(1))
        .expect("one-short ordinary limit fits u64");
    let one_short_limit = ordinary_one_short_limit
        .checked_add(byte_reserve)
        .expect("one-short aggregate limit fits u64");
    let one_short_limits =
        StoreLimits::new(u64::MAX, one_short_limit).expect("one-short operation aggregate limits");
    let one_short =
        Store::open_with_limits_for_mission(&root.database, one_short_limits, services.authority)
            .expect("one-short operation aggregate reopen");
    let write = one_short
        .database
        .begin_write()
        .expect("one-short operation write");
    let one_short_result =
        insert_blob_operation(&write, one_short.limits, &request, stored.transfer_id);
    assert!(
        matches!(
            one_short_result,
            Err(StoreError::PayloadByteLimitExceeded {
                current,
                incoming,
                limit,
            }) if current == usage_before_operation.payload_bytes
                && incoming == effective_operation_bytes
                && limit == ordinary_one_short_limit
        ),
        "unexpected one-short operation result: {one_short_result:?}"
    );
    drop(write);
    drop(one_short);

    let exact_limits = StoreLimits::new(
        u64::MAX,
        one_short_limit
            .checked_add(1)
            .expect("exact aggregate limit fits u64"),
    )
    .expect("exact operation aggregate limits");
    let exact =
        Store::open_with_limits_for_mission(&root.database, exact_limits, services.authority)
            .expect("exact operation aggregate reopen");
    let physical_before = exact
        .blob_stats()
        .expect("physical stats before exact operation");
    lifecycle::reset_lifecycle_schema_enumerations_for_test();
    let write = exact.database.begin_write().expect("exact operation write");
    insert_blob_operation(&write, exact.limits, &request, stored.transfer_id)
        .expect("exact aggregate operation admission");
    write.commit().expect("commit exact operation admission");
    assert_eq!(
        exact
            .aggregate_usage()
            .expect("aggregate usage after exact operation")
            .payload_bytes,
        usage_before_operation.payload_bytes + effective_operation_bytes
    );
    assert_eq!(
        lifecycle::take_lifecycle_schema_enumerations_for_test(),
        0,
        "Blob capacity admission and aggregate status must not enumerate the schema"
    );
    assert_eq!(
        exact
            .blob_stats()
            .expect("physical stats after exact operation")
            .operation_bytes,
        physical_before.operation_bytes + physical_operation_bytes,
        "BlobStats remains physical while aggregate usage includes retirement reserve"
    );
}

#[test]
fn cross_class_transfer_collision_is_rejected_on_inspection_and_reopen() {
    let root = BlobTestRoot::new("cross-class-collision");
    let mut services = blob_services(0x7a);
    let plaintext = vec![0x7a; 777];
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority).expect("store");
    let (stored, _, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"collision-blob",
    );
    drop(store);
    let database = Database::open(&root.database).expect("collision database");
    let write = database.begin_write().expect("collision write");
    write
        .open_table(EVENTS)
        .expect("Events")
        .insert(
            stored.transfer_id.as_bytes().as_slice(),
            b"opaque collision".as_slice(),
        )
        .expect("insert transfer collision");
    write.commit().expect("commit transfer collision");
    drop(database);
    assert!(matches!(
        Store::inspect_existing(&root.database),
        Err(StoreError::TransferNamespaceCollision { transfer_id })
            if transfer_id == *stored.transfer_id.as_bytes()
    ));
    assert!(matches!(
        Store::open_for_mission(&root.database, services.authority),
        Err(StoreError::TransferNamespaceCollision { transfer_id })
            if transfer_id == *stored.transfer_id.as_bytes()
    ));

    let database = Database::open(&root.database).expect("semantic collision database");
    let write = database.begin_write().expect("semantic collision write");
    write
        .open_table(EVENTS)
        .expect("Events")
        .remove(stored.transfer_id.as_bytes().as_slice())
        .expect("remove transfer collision");
    write
        .open_table(SEMANTIC_ITEMS)
        .expect("Event semantic items")
        .insert(
            stored.semantic_id.as_bytes().as_slice(),
            stored.transfer_id.as_bytes().as_slice(),
        )
        .expect("insert semantic collision");
    write.commit().expect("commit semantic collision");
    drop(database);
    assert!(matches!(
        Store::inspect_existing(&root.database),
        Err(StoreError::SemanticNamespaceCollision { semantic_id })
            if semantic_id == *stored.semantic_id.as_bytes()
    ));
    assert!(matches!(
        Store::open_for_mission(&root.database, services.authority),
        Err(StoreError::SemanticNamespaceCollision { semantic_id })
            if semantic_id == *stored.semantic_id.as_bytes()
    ));
}
