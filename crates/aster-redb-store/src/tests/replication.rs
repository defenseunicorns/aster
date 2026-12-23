use super::*;

#[test]
fn replication_snapshot_checks_full_projection_and_generation_corruption() {
    let file = TestFile::new("event-selector-projection-corruption");
    let services = event_services(0x5b);
    let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
    let policy = store.control_policy_snapshot().expect("settled policy");
    let created = store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &EventSubscriptionKey::new(b"projection/carry".to_vec()).expect("key"),
            subscription_spec(EventSubscriptionMode::Carry),
        )
        .expect("create selector");
    let snapshot = store
        .event_replication_policy_snapshot()
        .expect("original projection");
    {
        let write = store
            .database
            .begin_write()
            .expect("begin projection mutation");
        let mut subscriptions = write
            .open_table(EVENT_SUBSCRIPTIONS)
            .expect("subscription table");
        let encoded = subscriptions
            .get(created.id.as_bytes().as_slice())
            .expect("read subscription")
            .expect("subscription row")
            .value()
            .to_vec();
        let mut record = decode_event_subscription_record(&encoded).expect("decode row");
        record.spec.include_descendant_scopes = true;
        let changed = encode_event_subscription_record(&record).expect("encode changed row");
        subscriptions
            .insert(created.id.as_bytes().as_slice(), changed.as_slice())
            .expect("mutate projection without generation");
        drop(subscriptions);
        write.commit().expect("commit projection mutation");
    }
    assert!(matches!(
        store.require_event_replication_policy(&snapshot),
        Err(StoreError::EventSelectorRevisionChanged)
    ));
    {
        let write = store
            .database
            .begin_write()
            .expect("begin generation corruption");
        write
            .open_table(METADATA)
            .expect("metadata")
            .insert(EVENT_SELECTOR_REVISION, 2)
            .expect("write impossible generation parity");
        write.commit().expect("commit generation corruption");
    }
    assert!(matches!(
        store.event_subscription_stats(),
        Err(StoreError::SemanticInvariant(
            "Event selector mutation generation is inconsistent with the live subscription count"
        ))
    ));
    drop(store);
    for result in [
        Store::inspect_existing(&file.0).map(|_| ()),
        Store::open_for_mission(&file.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::SemanticInvariant(
                "Event selector mutation generation is inconsistent with the live subscription count"
            ))
        ));
    }
}

#[test]
fn replication_snapshot_atomically_guards_route_cache_admission() {
    let file = TestFile::new("replication-route-admission");
    let mut services = event_services(0x4c);
    let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
    let policy = store.control_policy_snapshot().expect("settled policy");
    let receive_none = store
        .event_replication_policy_snapshot()
        .expect("empty receive intent");

    let first_payload = b"Carry-selected route representation";
    let first_header = event_header(
        services.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"route-first",
        first_payload,
        None,
    );
    let first = services
        .publisher
        .seal_event(&first_header, first_payload)
        .expect("seal first route Event");
    let first_route = services
        .relay
        .verify_event(&first.bytes)
        .expect("verify first route Event");
    assert!(matches!(
        store.cache_route_verified_event_with_replication_policy(
            &receive_none,
            &first_route,
            &first.bytes,
        ),
        Err(StoreError::EventReplicationNotSelected)
    ));
    assert_eq!(
        store.event_stats().expect("receive-none stats"),
        EventStoreStats::default()
    );

    store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &EventSubscriptionKey::new(b"relay/carry-atomic".to_vec()).expect("Carry key"),
            subscription_spec(EventSubscriptionMode::Carry),
        )
        .expect("create Carry selector");
    let stale_carry = store
        .event_replication_policy_snapshot()
        .expect("Carry snapshot");
    assert!(matches!(
        store.cache_route_verified_event_with_replication_policy(
            &stale_carry,
            &first_route,
            &first.bytes,
        ),
        Ok(RouteCacheOutcome::Inserted { .. })
    ));

    store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &EventSubscriptionKey::new(b"application/consume-atomic".to_vec())
                .expect("Consume key"),
            subscription_spec(EventSubscriptionMode::Consume),
        )
        .expect("insert overlapping Consume selector");
    let before_stale_attempt = store.event_stats().expect("pre-attempt stats");

    let second_payload = b"must not enter cache under stale mode";
    let second_header = event_header(
        services.publisher.identity(),
        2,
        2,
        VersionVector::default(),
        b"route-second",
        second_payload,
        None,
    );
    let second = services
        .publisher
        .seal_event(&second_header, second_payload)
        .expect("seal second route Event");
    let second_route = services
        .relay
        .verify_event(&second.bytes)
        .expect("verify second route Event");
    let second_transfer = EventTransferId::new(second_route.envelope_id());
    assert!(matches!(
        store.cache_route_verified_event_with_replication_policy(
            &stale_carry,
            &second_route,
            &second.bytes,
        ),
        Err(StoreError::EventSelectorRevisionChanged)
    ));
    assert_eq!(
        store.event_stats().expect("post-attempt stats"),
        before_stale_attempt,
        "a stale replication snapshot cannot mutate route-cache accounting"
    );
    assert!(
        store
            .get_route_cached_event(second_transfer)
            .expect("read rejected transfer")
            .is_none(),
        "a stale replication snapshot cannot insert route bytes or claims"
    );

    let current = store
        .event_replication_policy_snapshot()
        .expect("current Consume snapshot");
    assert!(matches!(
        store.cache_route_verified_event_with_replication_policy(
            &current,
            &second_route,
            &second.bytes,
        ),
        Ok(RouteCacheOutcome::Inserted { .. })
    ));
}

#[test]
fn replication_snapshot_atomically_guards_semantic_event_admission() {
    let file = TestFile::new("replication-semantic-admission");
    let mut services = event_services(0x4d);
    let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
    let policy = store.control_policy_snapshot().expect("settled policy");
    let receive_none = store
        .event_replication_policy_snapshot()
        .expect("empty receive intent");
    let payload = b"Consume-only semantic admission";
    let header = event_header(
        services.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"semantic-atomic",
        payload,
        None,
    );
    let sealed = services
        .publisher
        .seal_event(&header, payload)
        .expect("seal semantic Event");
    let event = content_event(&mut services.reader, &sealed.bytes);
    let transfer_id = EventTransferId::new(event.envelope_id());

    assert!(matches!(
        store.apply_verified_event_with_replication_policy(&receive_none, &event, &sealed.bytes,),
        Err(StoreError::EventReplicationNotSelected)
    ));
    store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &EventSubscriptionKey::new(b"relay/carry-semantic".to_vec()).expect("Carry key"),
            subscription_spec(EventSubscriptionMode::Carry),
        )
        .expect("create Carry selector");
    let stale_carry = store
        .event_replication_policy_snapshot()
        .expect("Carry snapshot");
    assert!(matches!(
        store.apply_verified_event_with_replication_policy(&stale_carry, &event, &sealed.bytes,),
        Err(StoreError::EventReplicationNotConsumable)
    ));
    assert_eq!(
        store.event_stats().expect("pre-stale stats"),
        EventStoreStats::default()
    );

    store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &EventSubscriptionKey::new(b"application/consume-semantic".to_vec())
                .expect("Consume key"),
            subscription_spec(EventSubscriptionMode::Consume),
        )
        .expect("insert overlapping Consume selector");
    let before_stale_attempt = store.event_stats().expect("pre-attempt stats");
    assert!(matches!(
        store.apply_verified_event_with_replication_policy(&stale_carry, &event, &sealed.bytes,),
        Err(StoreError::EventSelectorRevisionChanged)
    ));
    assert_eq!(
        store.event_stats().expect("post-attempt stats"),
        before_stale_attempt,
        "a stale replication snapshot cannot mutate semantic accounting"
    );
    assert!(
        store
            .get_event(transfer_id)
            .expect("read rejected semantic Event")
            .is_none(),
        "a stale replication snapshot cannot insert semantic bytes or indexes"
    );

    let current = store
        .event_replication_policy_snapshot()
        .expect("current Consume snapshot");
    assert!(matches!(
        store.apply_verified_event_with_replication_policy(&current, &event, &sealed.bytes),
        Ok(ApplyOutcome::Inserted { .. })
    ));
}

#[test]
fn replication_batch_commits_valid_events_in_order() {
    let file = TestFile::new("replication-semantic-batch");
    let mut services = event_services(0x8d);
    let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
    let policy = store.control_policy_snapshot().expect("settled policy");
    store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &EventSubscriptionKey::new(b"application/consume-batch".to_vec()).expect("Consume key"),
            subscription_spec(EventSubscriptionMode::Consume),
        )
        .expect("create Consume selector");
    let replication = store
        .event_replication_policy_snapshot()
        .expect("Consume snapshot");

    let first_payload = b"first batch Event";
    let first_header = event_header(
        services.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"batch-first",
        first_payload,
        None,
    );
    let first = services
        .publisher
        .seal_event(&first_header, first_payload)
        .expect("seal first Event");
    let first_event = content_event(&mut services.reader, &first.bytes);

    let second_payload = b"second batch Event";
    let second_header = event_header(
        services.publisher.identity(),
        2,
        2,
        VersionVector::default(),
        b"batch-second",
        second_payload,
        None,
    );
    let second = services
        .publisher
        .seal_event(&second_header, second_payload)
        .expect("seal second Event");
    let second_event = content_event(&mut services.reader, &second.bytes);

    let outcomes = store
        .apply_verified_event_batch_with_replication_policy(
            &replication,
            &[
                (&first_event, first.bytes.as_slice()),
                (&second_event, second.bytes.as_slice()),
            ],
        )
        .expect("commit verified Event batch");

    assert_eq!(
        outcomes,
        vec![
            ApplyOutcome::Inserted {
                acceptance_marker: 1,
            },
            ApplyOutcome::Inserted {
                acceptance_marker: 2,
            },
        ]
    );
    assert_eq!(store.event_count().expect("batch Event count"), 2);
}

#[test]
fn replication_batch_rolls_back_when_a_later_event_conflicts() {
    let file = TestFile::new("replication-semantic-batch-rollback");
    let mut services = event_services(0x8e);
    let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
    let policy = store.control_policy_snapshot().expect("settled policy");
    store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &EventSubscriptionKey::new(b"application/consume-batch-rollback".to_vec())
                .expect("Consume key"),
            subscription_spec(EventSubscriptionMode::Consume),
        )
        .expect("create Consume selector");
    let replication = store
        .event_replication_policy_snapshot()
        .expect("Consume snapshot");

    let first_payload = b"first representation";
    let first_header = event_header(
        services.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"batch-first",
        first_payload,
        None,
    );
    let first = services
        .publisher
        .seal_event(&first_header, first_payload)
        .expect("seal first Event");
    let first_event = content_event(&mut services.reader, &first.bytes);
    let first_id = EventTransferId::new(first_event.envelope_id());

    let conflicting_payload = b"conflicting representation";
    let conflicting_header = event_header(
        services.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"batch-conflict",
        conflicting_payload,
        None,
    );
    let conflicting = services
        .publisher
        .seal_event(&conflicting_header, conflicting_payload)
        .expect("seal conflicting Event");
    let conflicting_event = content_event(&mut services.reader, &conflicting.bytes);

    assert!(matches!(
        store.apply_verified_event_batch_with_replication_policy(
            &replication,
            &[
                (&first_event, first.bytes.as_slice()),
                (&conflicting_event, conflicting.bytes.as_slice()),
            ],
        ),
        Err(StoreError::CausalEquivocation { .. })
    ));
    assert_eq!(
        store.event_count().expect("rolled-back batch Event count"),
        0
    );
    assert!(
        store
            .get_event(first_id)
            .expect("read rolled-back first Event")
            .is_none()
    );
}

#[test]
fn cross_store_same_revision_snapshot_cannot_admit_route_cache() {
    let source_file = TestFile::new("cross-store-route-source");
    let target_file = TestFile::new("cross-store-route-target");
    let mut services = event_services(0x4e);
    let source = Store::open_for_mission(&source_file.0, services.authority).expect("source store");
    let target = Store::open_for_mission(&target_file.0, services.authority).expect("target store");
    let source_policy = source.control_policy_snapshot().expect("source policy");
    let target_policy = target.control_policy_snapshot().expect("target policy");
    source
        .create_event_subscription_with_policy(
            &source
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &source_policy,
            &EventSubscriptionKey::new(b"source/carry".to_vec()).expect("source key"),
            subscription_spec(EventSubscriptionMode::Carry),
        )
        .expect("source selector");
    let mut unrelated = subscription_spec(EventSubscriptionMode::Carry);
    unrelated.topic = reaction_topic();
    target
        .create_event_subscription_with_policy(
            &target
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &target_policy,
            &EventSubscriptionKey::new(b"target/carry".to_vec()).expect("target key"),
            unrelated,
        )
        .expect("target unrelated selector");
    let cross_wired = source
        .event_replication_policy_snapshot()
        .expect("source snapshot");
    let target_snapshot = target
        .event_replication_policy_snapshot()
        .expect("target snapshot");
    assert_eq!(cross_wired.selector_revision(), 1);
    assert_eq!(target_snapshot.selector_revision(), 1);
    assert_eq!(
        cross_wired.effective_mode(&event_topic(), &event_scope()),
        Some(EventSubscriptionMode::Carry)
    );
    assert_eq!(
        target_snapshot.effective_mode(&event_topic(), &event_scope()),
        None
    );

    let payload = b"cross-wired route snapshot";
    let header = event_header(
        services.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"cross-route",
        payload,
        None,
    );
    let sealed = services
        .publisher
        .seal_event(&header, payload)
        .expect("seal route Event");
    let route = services
        .relay
        .verify_event(&sealed.bytes)
        .expect("verify route Event");
    let transfer_id = EventTransferId::new(route.envelope_id());
    let before = target.event_stats().expect("target stats before");
    assert!(matches!(
        target.cache_route_verified_event_with_replication_policy(
            &cross_wired,
            &route,
            &sealed.bytes,
        ),
        Err(StoreError::EventSelectorRevisionChanged)
    ));
    assert_eq!(target.event_stats().expect("target stats after"), before);
    assert!(
        target
            .get_route_cached_event(transfer_id)
            .expect("read rejected route Event")
            .is_none(),
        "same numeric revision cannot cross-wire route authority between stores"
    );
}

#[test]
fn cross_store_same_revision_snapshot_cannot_admit_semantic_event() {
    let source_file = TestFile::new("cross-store-semantic-source");
    let target_file = TestFile::new("cross-store-semantic-target");
    let mut services = event_services(0x4f);
    let source = Store::open_for_mission(&source_file.0, services.authority).expect("source store");
    let target = Store::open_for_mission(&target_file.0, services.authority).expect("target store");
    let source_policy = source.control_policy_snapshot().expect("source policy");
    let target_policy = target.control_policy_snapshot().expect("target policy");
    source
        .create_event_subscription_with_policy(
            &source
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &source_policy,
            &EventSubscriptionKey::new(b"source/consume".to_vec()).expect("source key"),
            subscription_spec(EventSubscriptionMode::Consume),
        )
        .expect("source Consume selector");
    target
        .create_event_subscription_with_policy(
            &target
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &target_policy,
            &EventSubscriptionKey::new(b"target/carry".to_vec()).expect("target key"),
            subscription_spec(EventSubscriptionMode::Carry),
        )
        .expect("target Carry selector");
    let cross_wired = source
        .event_replication_policy_snapshot()
        .expect("source snapshot");
    let target_snapshot = target
        .event_replication_policy_snapshot()
        .expect("target snapshot");
    assert_eq!(cross_wired.selector_revision(), 1);
    assert_eq!(target_snapshot.selector_revision(), 1);
    assert_eq!(
        cross_wired.effective_mode(&event_topic(), &event_scope()),
        Some(EventSubscriptionMode::Consume)
    );
    assert_eq!(
        target_snapshot.effective_mode(&event_topic(), &event_scope()),
        Some(EventSubscriptionMode::Carry)
    );

    let payload = b"cross-wired semantic snapshot";
    let header = event_header(
        services.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"cross-semantic",
        payload,
        None,
    );
    let sealed = services
        .publisher
        .seal_event(&header, payload)
        .expect("seal semantic Event");
    let event = content_event(&mut services.reader, &sealed.bytes);
    let transfer_id = EventTransferId::new(event.envelope_id());
    let before = target.event_stats().expect("target stats before");
    assert!(matches!(
        target.apply_verified_event_with_replication_policy(&cross_wired, &event, &sealed.bytes,),
        Err(StoreError::EventSelectorRevisionChanged)
    ));
    assert_eq!(target.event_stats().expect("target stats after"), before);
    assert!(
        target
            .get_event(transfer_id)
            .expect("read rejected semantic Event")
            .is_none(),
        "same numeric revision cannot cross-wire content authority between stores"
    );
    assert!(matches!(
        target.apply_verified_event_with_replication_policy(
            &target_snapshot,
            &event,
            &sealed.bytes,
        ),
        Err(StoreError::EventReplicationNotConsumable)
    ));
}
