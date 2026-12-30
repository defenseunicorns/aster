use super::*;

#[test]
fn event_subscription_identity_snapshot_modes_and_quota_are_stable() {
    let vector_key = EventSubscriptionKey::new(b"app/feed".to_vec()).expect("vector key");
    assert_eq!(
        event_subscription_id(
            [0x11; 32],
            &EventClientId::new(b"test.subscription-owner".to_vec()).unwrap(),
            &vector_key
        )
        .as_bytes(),
        &[
            0x04, 0x9f, 0xd2, 0x0a, 0x39, 0x04, 0x4e, 0x07, 0x2c, 0x45, 0xeb, 0xf4, 0xa5, 0x6d,
            0xba, 0x0c, 0x95, 0xad, 0x3a, 0x79, 0x5f, 0x0a, 0x19, 0xda, 0xc3, 0x22, 0xb7, 0xb0,
            0x10, 0x4c, 0xbe, 0x87
        ],
        "domain-separated subscription identity is a frozen durable vector"
    );
    assert!(matches!(
        EventSubscriptionKey::new(Vec::new()),
        Err(StoreError::InvalidEventSubscriptionKey { length: 0 })
    ));
    assert!(matches!(
        EventSubscriptionKey::new(vec![0; MAX_EVENT_SUBSCRIPTION_KEY_BYTES + 1]),
        Err(StoreError::InvalidEventSubscriptionKey { .. })
    ));
    assert_eq!(
        next_event_acknowledgement_count(MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS - 1)
            .expect("last bounded acknowledgement receipt"),
        MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS
    );
    assert!(matches!(
        next_event_acknowledgement_count(MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS),
        Err(StoreError::EventAcknowledgementReceiptLimitExceeded {
            current: MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS,
            limit: MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS,
        })
    ));

    let file = TestFile::new("event-subscription-snapshot");
    let services = event_services(0x45);
    let store = Store::open_for_mission(&file.0, services.authority).expect("subscription store");
    let policy = store.control_policy_snapshot().expect("settled policy");
    let empty = store
        .event_replication_policy_snapshot()
        .expect("empty receive intent");
    assert!(empty.selectors().is_empty(), "empty means receive-none");
    assert_eq!(empty.selector_revision(), 0);

    let carry_key = EventSubscriptionKey::new(b"relay/carry".to_vec()).expect("carry key");
    let carry = subscription_spec(EventSubscriptionMode::Carry);
    let carry_created = store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &carry_key,
            carry.clone(),
        )
        .expect("create Carry selector");
    assert!(carry_created.inserted);
    assert_eq!(
        store
            .create_event_subscription_with_policy(
                &store
                    .test_event_client_context()
                    .expect("recovered subscription fixture"),
                &policy,
                &carry_key,
                carry.clone()
            )
            .expect("exact retry"),
        EventSubscriptionCreateOutcome {
            id: carry_created.id,
            inserted: false,
        }
    );
    assert!(matches!(
        store.create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &carry_key,
            subscription_spec(EventSubscriptionMode::Consume),
        ),
        Err(StoreError::EventSubscriptionConflict)
    ));
    assert!(matches!(
        store.prepare_event_subscription_poll_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            carry_created.id,
            1,
            1
        ),
        Err(StoreError::EventSubscriptionNotConsumable)
    ));
    let carry_snapshot = store
        .event_replication_policy_snapshot()
        .expect("Carry projection");
    assert_eq!(carry_snapshot.selector_revision(), 1);
    assert_eq!(
        carry_snapshot.selectors()[0].mode(),
        EventSubscriptionMode::Carry
    );
    assert_eq!(
        carry_snapshot.effective_mode(&event_topic(), &event_scope()),
        Some(EventSubscriptionMode::Carry)
    );

    let consume_key =
        EventSubscriptionKey::new(b"application/consume".to_vec()).expect("consume key");
    let consume_created = store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &consume_key,
            subscription_spec(EventSubscriptionMode::Consume),
        )
        .expect("same projected selector in Consume mode");
    let snapshot = store
        .event_replication_policy_snapshot()
        .expect("canonical projection");
    assert!(matches!(
        store.require_event_replication_policy(&carry_snapshot),
        Err(StoreError::EventSelectorRevisionChanged)
    ));
    assert_eq!(snapshot.selectors().len(), 1);
    assert_eq!(
        snapshot.selectors()[0].mode(),
        EventSubscriptionMode::Consume
    );
    assert_eq!(snapshot.selector_revision(), 2);
    assert_eq!(
        snapshot.effective_mode(&event_topic(), &event_scope()),
        Some(EventSubscriptionMode::Consume),
        "Consume dominates an identical Carry projection"
    );
    assert_eq!(
        store.event_subscription_stats().expect("audited stats"),
        EventSubscriptionStats {
            subscriptions: 2,
            pending_deliveries: 0,
            acknowledged_deliveries: 0,
            selector_revision: 2,
        }
    );

    let mut child_carry = subscription_spec(EventSubscriptionMode::Carry);
    child_carry.scope = child_event_scope();
    store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &EventSubscriptionKey::new(b"relay/child".to_vec()).expect("child key"),
            child_carry,
        )
        .expect("child Carry selector");
    let mut descendant_consume = subscription_spec(EventSubscriptionMode::Consume);
    descendant_consume.include_descendant_scopes = true;
    store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &EventSubscriptionKey::new(b"application/descendants".to_vec())
                .expect("descendant key"),
            descendant_consume,
        )
        .expect("descendant Consume selector");
    let overlapping = store
        .event_replication_policy_snapshot()
        .expect("overlapping effective modes");
    assert_eq!(overlapping.selector_revision(), 4);
    assert_eq!(overlapping.selectors().len(), 3);
    assert_eq!(
        overlapping.effective_mode(&event_topic(), &child_event_scope()),
        Some(EventSubscriptionMode::Consume),
        "Consume dominates a distinct overlapping Carry selector"
    );
    assert_eq!(
        overlapping.effective_mode(&reaction_topic(), &child_event_scope()),
        None,
        "unselected topics remain receive-none"
    );
    for requested in [0, MAX_EVENT_POLL_DELIVERIES + 1] {
        assert!(matches!(
            store.prepare_event_subscription_poll_with_policy(
                &store
                    .test_event_client_context()
                    .expect("recovered subscription fixture"),
                &policy,
                consume_created.id,
                requested,
                1,
            ),
            Err(StoreError::EventSubscriptionPollLimitExceeded { .. })
        ));
    }

    for index in 4..MAX_EVENT_SUBSCRIPTIONS {
        let key = EventSubscriptionKey::new(format!("duplicate/{index}").into_bytes())
            .expect("bounded quota key");
        store
            .create_event_subscription_with_policy(
                &store
                    .test_event_client_context()
                    .expect("recovered subscription fixture"),
                &policy,
                &key,
                carry.clone(),
            )
            .expect("fill subscription quota");
    }
    let overflow_key = EventSubscriptionKey::new(b"quota/overflow".to_vec()).expect("overflow key");
    assert!(matches!(
        store.create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &overflow_key,
            carry
        ),
        Err(StoreError::EventSubscriptionLimitExceeded {
            current: MAX_EVENT_SUBSCRIPTIONS,
            limit: MAX_EVENT_SUBSCRIPTIONS,
        })
    ));
    let bounded = store
        .event_replication_policy_snapshot()
        .expect("bounded projection");
    assert_eq!(bounded.selectors().len(), 3);
    assert_eq!(bounded.selector_revision(), MAX_EVENT_SUBSCRIPTIONS);
}

#[test]
fn event_unsubscribe_purges_delivery_state_and_preserves_mutation_generation() {
    let file = TestFile::new("event-subscription-remove");
    let mut services = event_services(0x5a);
    let carry_key = EventSubscriptionKey::new(b"relay/remove-carry".to_vec()).expect("key");
    let consume_key =
        EventSubscriptionKey::new(b"application/remove-consume".to_vec()).expect("key");
    let consume_id;
    let carry_id;
    {
        let store =
            Store::open_for_mission(&file.0, services.authority).expect("bound remove store");
        let policy = store.control_policy_snapshot().expect("remove policy");
        carry_id = store
            .create_event_subscription_with_policy(
                &store
                    .test_event_client_context()
                    .expect("recovered subscription fixture"),
                &policy,
                &carry_key,
                subscription_spec(EventSubscriptionMode::Carry),
            )
            .expect("create overlapping Carry")
            .id;
        consume_id = store
            .create_event_subscription_with_policy(
                &store
                    .test_event_client_context()
                    .expect("recovered subscription fixture"),
                &policy,
                &consume_key,
                subscription_spec(EventSubscriptionMode::Consume),
            )
            .expect("create overlapping Consume")
            .id;
        let publisher = services.publisher.identity();
        let mut accepted = Vec::new();
        for sequence in 1..=2 {
            let payload = format!("unsubscribe delivery {sequence}").into_bytes();
            accepted.push(accept_event(
                &store,
                &mut services,
                event_header(
                    publisher,
                    sequence,
                    sequence,
                    VersionVector::default(),
                    &[sequence as u8],
                    &payload,
                    None,
                ),
                &payload,
            ));
        }
        let plan = store
            .prepare_event_subscription_poll_with_policy(
                &store
                    .test_event_client_context()
                    .expect("recovered subscription fixture"),
                &policy,
                consume_id,
                2,
                2,
            )
            .expect("prepare two deliveries");
        let selection = verify_subscription_plan(&mut services.reader, &plan);
        store
            .commit_event_subscription_poll_with_policy(&policy, &plan, &selection)
            .expect("commit two pending deliveries");
        assert_eq!(
            store
                .acknowledge_event_delivery_with_policy(
                    &store
                        .test_event_client_context()
                        .expect("recovered subscription fixture"),
                    &policy,
                    consume_id,
                    accepted[0].semantic_id,
                )
                .expect("acknowledge first delivery"),
            EventDeliveryAck::Acknowledged
        );
        assert_eq!(
            store.event_subscription_stats().expect("before remove"),
            EventSubscriptionStats {
                subscriptions: 2,
                pending_deliveries: 1,
                acknowledged_deliveries: 1,
                selector_revision: 2,
            }
        );
        let consume_snapshot = store
            .event_replication_policy_snapshot()
            .expect("overlapping Consume snapshot");
        assert_eq!(consume_snapshot.selector_generation(), 2);
        assert_eq!(
            store
                .remove_event_subscription_with_policy(
                    &store
                        .test_event_client_context()
                        .expect("recovered subscription fixture"),
                    &policy,
                    consume_id
                )
                .expect("remove Consume selector"),
            EventSubscriptionRemoveOutcome {
                id: consume_id,
                removed: true,
            }
        );
        assert!(matches!(
            store.require_event_replication_policy(&consume_snapshot),
            Err(StoreError::EventSelectorRevisionChanged)
        ));
        let carry_snapshot = store
            .event_replication_policy_snapshot()
            .expect("Carry revealed after removal");
        assert_eq!(carry_snapshot.selector_generation(), 3);
        assert_eq!(carry_snapshot.selectors().len(), 1);
        assert_eq!(
            carry_snapshot.effective_mode(&event_topic(), &event_scope()),
            Some(EventSubscriptionMode::Carry),
            "removing overlapping Consume must reveal surviving Carry intent"
        );
        assert_eq!(
            store.event_subscription_stats().expect("purged ledgers"),
            EventSubscriptionStats {
                subscriptions: 1,
                pending_deliveries: 0,
                acknowledged_deliveries: 0,
                selector_revision: 3,
            }
        );
    }

    let store = Store::open_for_mission(&file.0, services.authority)
        .expect("non-count selector generation audits after reopen");
    let policy = store.control_policy_snapshot().expect("reopen policy");
    assert_eq!(
        store
            .remove_event_subscription_with_policy(
                &store
                    .test_event_client_context()
                    .expect("recovered subscription fixture"),
                &policy,
                consume_id
            )
            .expect("idempotent remove retry"),
        EventSubscriptionRemoveOutcome {
            id: consume_id,
            removed: false,
        }
    );
    assert_eq!(
        store
            .event_replication_policy_snapshot()
            .expect("retry snapshot")
            .selector_generation(),
        3,
        "an idempotent missing retry must not advance generation"
    );
    let recreated = store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &consume_key,
            subscription_spec(EventSubscriptionMode::Consume),
        )
        .expect("recreate exact subscription identity");
    assert_eq!(recreated.id, consume_id);
    assert!(recreated.inserted);
    assert_eq!(
        store
            .event_replication_policy_snapshot()
            .expect("recreated snapshot")
            .selector_generation(),
        4
    );
    store
        .remove_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            carry_id,
        )
        .expect("remove overlapping Carry");
    let last_consume = store
        .event_replication_policy_snapshot()
        .expect("only Consume remains");
    assert_eq!(last_consume.selector_generation(), 5);
    assert_eq!(last_consume.selectors().len(), 1);
    store
        .remove_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            consume_id,
        )
        .expect("remove final selector");
    let receive_none = store
        .event_replication_policy_snapshot()
        .expect("last removal becomes receive-none");
    assert_eq!(receive_none.selector_generation(), 6);
    assert!(receive_none.selectors().is_empty());
    assert_eq!(
        receive_none.effective_mode(&event_topic(), &event_scope()),
        None
    );
    assert!(matches!(
        store.require_event_replication_policy(&last_consume),
        Err(StoreError::EventSelectorRevisionChanged)
    ));
    assert_eq!(
        store
            .event_subscription_stats()
            .expect("final remove stats"),
        EventSubscriptionStats {
            subscriptions: 0,
            pending_deliveries: 0,
            acknowledged_deliveries: 0,
            selector_revision: 6,
        }
    );
}

#[test]
fn event_subscription_poll_restarts_retries_acks_and_closes_filter_gaps() {
    let file = TestFile::new("event-subscription-delivery");
    let mut services = event_services(0x46);
    let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
    let policy = store.control_policy_snapshot().expect("poll policy");
    let key = EventSubscriptionKey::new(b"application/events".to_vec()).expect("key");
    let subscription = store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &key,
            subscription_spec(EventSubscriptionMode::Consume),
        )
        .expect("create Consume")
        .id;
    let publisher = services.publisher.identity();
    let first_payload = b"first delivery";
    let first = accept_event(
        &store,
        &mut services,
        event_header(
            publisher,
            1,
            1,
            VersionVector::default(),
            b"first",
            first_payload,
            None,
        ),
        first_payload,
    );
    let skipped_payload = b"different topic creates a filter gap";
    let mut skipped_header = event_header(
        publisher,
        2,
        1,
        VersionVector::default(),
        b"skip",
        skipped_payload,
        None,
    );
    skipped_header.topic = reaction_topic();
    let skipped = accept_event(&store, &mut services, skipped_header, skipped_payload);
    let third_payload = b"delivery after the filter gap";
    let third = accept_event(
        &store,
        &mut services,
        event_header(
            publisher,
            3,
            2,
            VersionVector::default(),
            b"third",
            third_payload,
            None,
        ),
        third_payload,
    );
    assert_eq!(
        (
            first.acceptance_marker,
            skipped.acceptance_marker,
            third.acceptance_marker
        ),
        (1, 2, 3)
    );
    assert!(matches!(
        store.acknowledge_event_delivery_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            subscription,
            EventSemanticId::new([0xff; 32]),
        ),
        Err(StoreError::EventDeliveryNotFound)
    ));
    assert!(matches!(
        store.acknowledge_event_delivery_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            subscription,
            first.semantic_id,
        ),
        Err(StoreError::EventDeliveryNotFound)
    ));

    let plan = store
        .prepare_event_subscription_poll_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            subscription,
            1,
            1,
        )
        .expect("first bounded plan");
    assert_eq!(plan.discovered_through(), 0);
    assert_eq!(plan.scanned_candidates(), std::slice::from_ref(&first));
    let stale_plan = plan.clone();
    let selection = verify_subscription_plan(&mut services.reader, &plan);
    let first_attempt = store
        .commit_event_subscription_poll_with_policy(&policy, &plan, &selection)
        .expect("commit attempt one");
    assert_eq!(first_attempt.deliveries[0].attempt, 1);
    event_subscription_listing::assert_listing_does_not_mutate_delivery(&store);
    assert_eq!(first_attempt.scanned_through, 1);
    assert!(first_attempt.has_more);
    assert!(matches!(
        store.commit_event_subscription_poll_with_policy(&policy, &stale_plan, &selection),
        Err(StoreError::EventSubscriptionPlanChanged)
    ));
    drop(store);

    let store = Store::open_for_mission(&file.0, services.authority).expect("restart store");
    let policy = store.control_policy_snapshot().expect("restart policy");
    let retry_plan = store
        .prepare_event_subscription_poll_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            subscription,
            1,
            4,
        )
        .expect("pending retry plan");
    assert!(retry_plan.scanned_candidates().is_empty());
    assert_eq!(retry_plan.pending_candidates().len(), 1);
    assert_eq!(retry_plan.pending_candidates()[0].previous_attempt, 1);
    let retry_selection = verify_subscription_plan(&mut services.reader, &retry_plan);
    let retry = store
        .commit_event_subscription_poll_with_policy(&policy, &retry_plan, &retry_selection)
        .expect("durably commit retry");
    assert_eq!(retry.deliveries[0].attempt, 2);
    assert_eq!(retry.deliveries[0].event, first);
    assert_eq!(
        store
            .acknowledge_event_delivery_with_policy(
                &store
                    .test_event_client_context()
                    .expect("recovered subscription fixture"),
                &policy,
                subscription,
                first.semantic_id
            )
            .expect("ack first"),
        EventDeliveryAck::Acknowledged
    );
    drop(store);
    let mut store = Store::open_for_mission(&file.0, services.authority)
        .expect("acknowledgement receipt restart");
    let policy = store
        .control_policy_snapshot()
        .expect("acknowledgement retry policy");
    assert_eq!(
        store
            .acknowledge_event_delivery_with_policy(
                &store
                    .test_event_client_context()
                    .expect("recovered subscription fixture"),
                &policy,
                subscription,
                first.semantic_id
            )
            .expect("durable idempotent ack retry"),
        EventDeliveryAck::AlreadyAcknowledged
    );

    event_subscription_listing::assert_listing_does_not_mutate_delivery(&store);
    let gap_plan = store
        .prepare_event_subscription_poll_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            subscription,
            4,
            1,
        )
        .expect("bounded unfiltered gap plan");
    assert_eq!(
        gap_plan.scanned_candidates(),
        std::slice::from_ref(&skipped)
    );
    let gap_selection = verify_subscription_plan(&mut services.reader, &gap_plan);
    assert!(gap_selection.deliveries.is_empty());
    let gap_page = store
        .commit_event_subscription_poll_with_policy(&policy, &gap_plan, &gap_selection)
        .expect("advance over verified nonmatch");
    assert_eq!(gap_page.scanned_through, 2);
    assert!(gap_page.deliveries.is_empty());
    assert!(gap_page.has_more);
    assert!(matches!(
        store.acknowledge_event_delivery_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            subscription,
            skipped.semantic_id,
        ),
        Err(StoreError::EventDeliveryNotFound)
    ));

    let final_plan = store
        .prepare_event_subscription_poll_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            subscription,
            4,
            4,
        )
        .expect("post-gap plan");
    assert_eq!(
        final_plan.scanned_candidates(),
        std::slice::from_ref(&third)
    );
    let final_selection = verify_subscription_plan(&mut services.reader, &final_plan);
    let appended_payload = b"accepted after prepare before commit";
    let appended = accept_event(
        &store,
        &mut services,
        event_header(
            publisher,
            4,
            3,
            VersionVector::default(),
            b"appended",
            appended_payload,
            None,
        ),
        appended_payload,
    );
    let final_page = store
        .commit_event_subscription_poll_with_policy(&policy, &final_plan, &final_selection)
        .expect("post-gap delivery");
    assert_eq!(final_page.deliveries[0].attempt, 1);
    assert_eq!(final_page.deliveries[0].event, third);
    assert!(
        final_page.has_more,
        "commit must observe Events accepted after bounded preparation"
    );
    assert_eq!(
        store
            .acknowledge_event_delivery_with_policy(
                &store
                    .test_event_client_context()
                    .expect("recovered subscription fixture"),
                &policy,
                subscription,
                third.semantic_id
            )
            .expect("ack post-gap delivery"),
        EventDeliveryAck::Acknowledged
    );
    let appended_plan = store
        .prepare_event_subscription_poll_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            subscription,
            1,
            1,
        )
        .expect("appended Event plan");
    assert_eq!(
        appended_plan.scanned_candidates(),
        std::slice::from_ref(&appended)
    );
    let appended_selection = verify_subscription_plan(&mut services.reader, &appended_plan);
    let appended_page = store
        .commit_event_subscription_poll_with_policy(&policy, &appended_plan, &appended_selection)
        .expect("appended Event delivery");
    assert!(!appended_page.has_more);
    assert_eq!(appended_page.deliveries[0].event, appended);
    assert_eq!(
        store
            .acknowledge_event_delivery_with_policy(
                &store
                    .test_event_client_context()
                    .expect("recovered subscription fixture"),
                &policy,
                subscription,
                appended.semantic_id,
            )
            .expect("ack appended delivery"),
        EventDeliveryAck::Acknowledged
    );
    assert_eq!(
        store.event_subscription_stats().expect("empty ledger"),
        EventSubscriptionStats {
            subscriptions: 1,
            pending_deliveries: 0,
            acknowledged_deliveries: 3,
            selector_revision: 1,
        }
    );

    let intent = ZeroizationIntent::new(
        b"v1:mission:/subscription-test".to_vec(),
        b"v1:identity:/subscription-test".to_vec(),
    )
    .expect("terminal intent");
    store
        .begin_zeroization(&intent)
        .expect("enter terminal state");
    assert!(matches!(
        store.prepare_event_subscription_poll_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            subscription,
            1,
            1
        ),
        Err(StoreError::StoreZeroized(
            StoreZeroizationState::CleanupPending
        ))
    ));
}

#[test]
fn event_subscription_retires_verified_inactive_pending_without_starvation() {
    let file = TestFile::new("event-subscription-inactive");
    let mut services = control_services(0x47);
    let store =
        Store::open_for_mission(&file.0, services.authority_id).expect("control-bound store");
    let initial_policy = store.control_policy_snapshot().expect("initial policy");
    let key = EventSubscriptionKey::new(b"application/inactive".to_vec()).expect("key");
    let subscription = store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &initial_policy,
            &key,
            subscription_spec(EventSubscriptionMode::Consume),
        )
        .expect("create Consume")
        .id;
    let payload = b"delivery revoked after first attempt";
    let header = event_header(
        services.verifier.identity(),
        1,
        1,
        VersionVector::default(),
        b"inactive",
        payload,
        None,
    );
    let sealed = services
        .verifier
        .seal_event(&header, payload)
        .expect("seal pre-revocation Event");
    let event = content_event(&mut services.authority, &sealed.bytes);
    store
        .apply_verified_event_with_policy(&initial_policy, &event, &sealed.bytes)
        .expect("accept pre-revocation Event");
    let stored = store
        .event_by_semantic_id(EventSemanticId::new(event.item_id()))
        .expect("read Event")
        .expect("stored Event");
    let never_delivered_payload = b"inactive before first bounded scan";
    let never_delivered_header = event_header(
        services.verifier.identity(),
        2,
        2,
        VersionVector::default(),
        b"inactive-first-scan",
        never_delivered_payload,
        None,
    );
    let never_delivered_sealed = services
        .verifier
        .seal_event(&never_delivered_header, never_delivered_payload)
        .expect("seal undiscovered pre-revocation Event");
    let never_delivered_event =
        content_event(&mut services.authority, &never_delivered_sealed.bytes);
    store
        .apply_verified_event_with_policy(
            &initial_policy,
            &never_delivered_event,
            &never_delivered_sealed.bytes,
        )
        .expect("accept undiscovered pre-revocation Event");
    let never_delivered = store
        .event_by_semantic_id(EventSemanticId::new(never_delivered_event.item_id()))
        .expect("read undiscovered Event")
        .expect("undiscovered Event row");
    let first_plan = store
        .prepare_event_subscription_poll_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &initial_policy,
            subscription,
            1,
            1,
        )
        .expect("initial plan");
    let first_selection = verify_subscription_plan(&mut services.authority, &first_plan);
    store
        .commit_event_subscription_poll_with_policy(&initial_policy, &first_plan, &first_selection)
        .expect("first attempt");

    let revoked = services.verifier.identity();
    let control = services
        .authority
        .seal_chained_revocation_control(revoked, 1, 1, None)
        .expect("seal revocation");
    let verified = verify_control(&mut services.verifier, &control);
    store
        .ingest_verified_control(&verified, &control)
        .expect("apply revocation");
    let current_policy = store.control_policy_snapshot().expect("current policy");
    assert!(matches!(
        store.prepare_event_subscription_poll_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &initial_policy,
            subscription,
            1,
            1,
        ),
        Err(StoreError::ControlPolicyChanged)
    ));
    let inactive_plan = store
        .prepare_event_subscription_poll_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &current_policy,
            subscription,
            1,
            1,
        )
        .expect("inactive pending plan");
    assert_eq!(inactive_plan.pending_candidates().len(), 1);
    content_event(
        &mut services.authority,
        &inactive_plan.pending_candidates()[0].event.sealed,
    );
    let selection = EventSubscriptionPollSelection {
        deliveries: Vec::new(),
        inactive_pending: vec![stored.semantic_id],
    };
    let retired = store
        .commit_event_subscription_poll_with_policy(&current_policy, &inactive_plan, &selection)
        .expect("retire inactive pending row");
    assert!(retired.deliveries.is_empty());
    assert_eq!(
        store
            .event_subscription_stats()
            .expect("retired pending stats")
            .pending_deliveries,
        0
    );
    let first_inactive_scan = store
        .prepare_event_subscription_poll_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &current_policy,
            subscription,
            1,
            1,
        )
        .expect("first scan of already-inactive Event");
    assert!(first_inactive_scan.pending_candidates().is_empty());
    assert_eq!(
        first_inactive_scan.scanned_candidates(),
        std::slice::from_ref(&never_delivered)
    );
    content_event(
        &mut services.authority,
        &first_inactive_scan.scanned_candidates()[0].sealed,
    );
    let inactive_scan_page = store
        .commit_event_subscription_poll_with_policy(
            &current_policy,
            &first_inactive_scan,
            &EventSubscriptionPollSelection::default(),
        )
        .expect("advance over first-scan inactive Event");
    assert!(inactive_scan_page.deliveries.is_empty());
    assert_eq!(
        inactive_scan_page.scanned_through,
        never_delivered.acceptance_marker
    );
    assert!(matches!(
        store.acknowledge_event_delivery_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &current_policy,
            subscription,
            stored.semantic_id,
        ),
        Err(StoreError::EventDeliveryNotFound)
    ));
    assert!(matches!(
        store.acknowledge_event_delivery_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &current_policy,
            subscription,
            never_delivered.semantic_id,
        ),
        Err(StoreError::EventDeliveryNotFound)
    ));
    assert_eq!(
        store
            .event_subscription_stats()
            .expect("inactive retirement has no false receipt")
            .acknowledged_deliveries,
        0
    );
    let empty = store
        .prepare_event_subscription_poll_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &current_policy,
            subscription,
            1,
            1,
        )
        .expect("no starvation after inactive first scan");
    assert!(empty.pending_candidates().is_empty());
    assert!(empty.scanned_candidates().is_empty());
}

#[test]
fn event_acknowledgement_receipt_corruption_and_accounting_fail_closed() {
    let file = TestFile::new("event-acknowledgement-corruption");
    let mut services = event_services(0x4a);
    let subscription;
    let stored;
    {
        let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
        let policy = store.control_policy_snapshot().expect("settled policy");
        subscription = store
            .create_event_subscription_with_policy(
                &store
                    .test_event_client_context()
                    .expect("recovered subscription fixture"),
                &policy,
                &EventSubscriptionKey::new(b"application/receipt-audit".to_vec())
                    .expect("subscription key"),
                subscription_spec(EventSubscriptionMode::Consume),
            )
            .expect("create Consume")
            .id;
        let payload = b"acknowledgement receipt audit";
        let publisher = services.publisher.identity();
        stored = accept_event(
            &store,
            &mut services,
            event_header(
                publisher,
                1,
                1,
                VersionVector::default(),
                b"receipt-audit",
                payload,
                None,
            ),
            payload,
        );
        let plan = store
            .prepare_event_subscription_poll_with_policy(
                &store
                    .test_event_client_context()
                    .expect("recovered subscription fixture"),
                &policy,
                subscription,
                1,
                1,
            )
            .expect("receipt poll plan");
        let selection = verify_subscription_plan(&mut services.reader, &plan);
        store
            .commit_event_subscription_poll_with_policy(&policy, &plan, &selection)
            .expect("durable delivery attempt");
        assert_eq!(
            store
                .acknowledge_event_delivery_with_policy(
                    &store
                        .test_event_client_context()
                        .expect("recovered subscription fixture"),
                    &policy,
                    subscription,
                    stored.semantic_id,
                )
                .expect("first acknowledgement"),
            EventDeliveryAck::Acknowledged
        );
        assert_eq!(
            store
                .event_subscription_stats()
                .expect("receipt stats")
                .acknowledged_deliveries,
            1
        );
    }

    let acknowledgement_key = event_acknowledgement_key(subscription, stored.semantic_id);
    {
        let database = Database::open(&file.0).expect("open receipt corruption");
        let write = database.begin_write().expect("begin receipt corruption");
        let corrupt = encode_event_acknowledgement_record(EventAcknowledgementRecord {
            acceptance_marker: stored.acceptance_marker,
            attempts: 0,
        });
        write
            .open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)
            .expect("acknowledgement table")
            .insert(acknowledgement_key.as_slice(), corrupt.as_slice())
            .expect("stage corrupt receipt");
        write.commit().expect("commit corrupt receipt");
    }
    for result in [
        Store::inspect_existing(&file.0).map(|_| ()),
        Store::open_for_mission(&file.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::SemanticInvariant(
                "Event acknowledgement contains a zero attempt count"
            ))
        ));
    }

    {
        let database = Database::open(&file.0).expect("open receipt accounting corruption");
        let write = database
            .begin_write()
            .expect("begin receipt accounting corruption");
        let valid = encode_event_acknowledgement_record(EventAcknowledgementRecord {
            acceptance_marker: stored.acceptance_marker,
            attempts: 1,
        });
        write
            .open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)
            .expect("acknowledgement table")
            .insert(acknowledgement_key.as_slice(), valid.as_slice())
            .expect("restore canonical receipt");
        write
            .open_table(METADATA)
            .expect("metadata")
            .insert(EVENT_ACKNOWLEDGEMENT_COUNT, 0)
            .expect("corrupt receipt accounting");
        write
            .commit()
            .expect("commit receipt accounting corruption");
    }
    for result in [
        Store::inspect_existing(&file.0).map(|_| ()),
        Store::open_for_mission(&file.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::AccountingMismatch {
                field: EVENT_ACKNOWLEDGEMENT_COUNT,
                durable: 0,
                reconstructed: 1,
            })
        ));
    }
}

#[test]
fn event_acknowledgement_cap_preserves_the_pending_delivery() {
    let file = TestFile::new("event-acknowledgement-cap");
    let mut services = event_services(0x4b);
    let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
    let policy = store.control_policy_snapshot().expect("settled policy");
    let subscription = store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &EventSubscriptionKey::new(b"application/receipt-cap".to_vec())
                .expect("subscription key"),
            subscription_spec(EventSubscriptionMode::Consume),
        )
        .expect("create Consume")
        .id;
    let payload = b"pending at acknowledgement cap";
    let publisher = services.publisher.identity();
    let stored = accept_event(
        &store,
        &mut services,
        event_header(
            publisher,
            1,
            1,
            VersionVector::default(),
            b"receipt-cap",
            payload,
            None,
        ),
        payload,
    );
    let plan = store
        .prepare_event_subscription_poll_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            subscription,
            1,
            1,
        )
        .expect("cap poll plan");
    let selection = verify_subscription_plan(&mut services.reader, &plan);
    store
        .commit_event_subscription_poll_with_policy(&policy, &plan, &selection)
        .expect("pending delivery");

    {
        let write = store.database.begin_write().expect("begin cap fixture");
        let dummy_subscription = EventSubscriptionId::from_bytes([0xa5; 32]);
        let encoded = encode_event_acknowledgement_record(EventAcknowledgementRecord {
            acceptance_marker: 1,
            attempts: 1,
        });
        {
            let mut acknowledgements = write
                .open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)
                .expect("acknowledgement table");
            for index in 0..MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS {
                let mut semantic = [0x5a; 32];
                semantic[24..].copy_from_slice(&index.to_be_bytes());
                let key =
                    event_acknowledgement_key(dummy_subscription, EventSemanticId::new(semantic));
                acknowledgements
                    .insert(key.as_slice(), encoded.as_slice())
                    .expect("fill bounded receipt fixture");
            }
        }
        write
            .open_table(METADATA)
            .expect("metadata")
            .insert(
                EVENT_ACKNOWLEDGEMENT_COUNT,
                MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS,
            )
            .expect("set bounded receipt accounting");
        write.commit().expect("commit full receipt fixture");
    }

    assert!(matches!(
        store.acknowledge_event_delivery_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            subscription,
            stored.semantic_id,
        ),
        Err(StoreError::EventAcknowledgementReceiptLimitExceeded {
            current: MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS,
            limit: MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS,
        })
    ));
    let read = store.database.begin_read().expect("read cap rollback");
    let pending_key = event_pending_delivery_key(subscription, stored.acceptance_marker);
    assert!(
        read.open_table(EVENT_SUBSCRIPTION_PENDING)
            .expect("pending table")
            .get(pending_key.as_slice())
            .expect("read pending")
            .is_some(),
        "failed acknowledgement must retain the pending delivery"
    );
    let acknowledgement_key = event_acknowledgement_key(subscription, stored.semantic_id);
    assert!(
        read.open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)
            .expect("acknowledgement table")
            .get(acknowledgement_key.as_slice())
            .expect("read target acknowledgement")
            .is_none(),
        "failed acknowledgement must not create a target receipt"
    );
}

#[test]
fn event_subscription_schema_migrates_absent_and_exact_legacy_groups_only() {
    let file = TestFile::new("event-subscription-migration");
    let services = event_services(0x48);
    {
        let store = Store::open_for_mission(&file.0, services.authority).expect("initialize store");
        assert_eq!(
            store.event_subscription_stats().expect("initial stats"),
            EventSubscriptionStats::default()
        );
    }
    {
        let database = Database::open(&file.0).expect("open legacy simulation");
        let write = database.begin_write().expect("begin legacy simulation");
        write
            .delete_table(EVENT_SUBSCRIPTIONS)
            .expect("remove selector table");
        write
            .delete_table(EVENT_SUBSCRIPTION_PENDING)
            .expect("remove pending table");
        write
            .delete_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)
            .expect("remove acknowledgement table");
        {
            let mut metadata = write.open_table(METADATA).expect("metadata");
            metadata
                .remove(EVENT_SUBSCRIPTION_COUNT)
                .expect("remove selector counter");
            metadata
                .remove(EVENT_PENDING_DELIVERY_COUNT)
                .expect("remove pending counter");
            metadata
                .remove(EVENT_SELECTOR_REVISION)
                .expect("remove selector revision");
            metadata
                .remove(EVENT_ACKNOWLEDGEMENT_COUNT)
                .expect("remove acknowledgement counter");
        }
        write.commit().expect("commit wholly absent legacy group");
    }
    assert_eq!(
        Store::inspect_existing(&file.0)
            .expect("legacy read-only inspection")
            .event_subscription_stats,
        EventSubscriptionStats::default()
    );
    {
        let migrated = Store::open_for_mission(&file.0, services.authority)
            .expect("all-absent group migrates");
        assert_eq!(
            migrated.event_subscription_stats().expect("migrated stats"),
            EventSubscriptionStats::default()
        );
        let policy = migrated
            .control_policy_snapshot()
            .expect("legacy setup policy");
        for (key, mode) in [
            (b"legacy/carry".as_slice(), EventSubscriptionMode::Carry),
            (b"legacy/consume".as_slice(), EventSubscriptionMode::Consume),
        ] {
            migrated
                .create_event_subscription_with_policy(
                    &migrated
                        .test_event_client_context()
                        .expect("recovered subscription fixture"),
                    &policy,
                    &EventSubscriptionKey::new(key.to_vec()).expect("legacy key"),
                    subscription_spec(mode),
                )
                .expect("legacy duplicate projection");
        }
    }
    {
        let database = Database::open(&file.0).expect("open exact legacy group");
        let write = database.begin_write().expect("begin exact legacy group");
        write
            .delete_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)
            .expect("remove new receipt table");
        {
            let mut metadata = write.open_table(METADATA).expect("legacy metadata");
            metadata
                .remove(EVENT_ACKNOWLEDGEMENT_COUNT)
                .expect("remove new receipt counter");
            metadata
                .insert(EVENT_SELECTOR_REVISION, 1)
                .expect("restore projection-count legacy revision");
        }
        write.commit().expect("commit exact legacy group");
    }
    assert_eq!(
        Store::inspect_existing(&file.0)
            .expect("exact legacy group remains read-only inspectable")
            .event_subscription_stats,
        EventSubscriptionStats {
            subscriptions: 2,
            pending_deliveries: 0,
            acknowledged_deliveries: 0,
            selector_revision: 1,
        }
    );
    {
        let migrated = Store::open_for_mission(&file.0, services.authority)
            .expect("exact legacy group migrates atomically");
        assert_eq!(
            migrated
                .event_subscription_stats()
                .expect("current grouped stats"),
            EventSubscriptionStats {
                subscriptions: 2,
                pending_deliveries: 0,
                acknowledged_deliveries: 0,
                selector_revision: 2,
            }
        );
    }
    {
        let database = Database::open(&file.0).expect("open partial simulation");
        let write = database.begin_write().expect("begin partial simulation");
        write
            .delete_table(EVENT_SUBSCRIPTION_PENDING)
            .expect("remove one grouped table");
        write.commit().expect("commit partial schema");
    }
    assert!(matches!(
        Store::inspect_existing(&file.0),
        Err(StoreError::SemanticInvariant(
            "Event subscription schema group is incomplete"
        ))
    ));
    assert!(matches!(
        Store::open_for_mission(&file.0, services.authority),
        Err(StoreError::SemanticInvariant(
            "Event subscription schema group is incomplete"
        ))
    ));
    let database = Database::open(&file.0).expect("inspect failed migration");
    let read = database.begin_read().expect("read failed migration");
    assert!(
        !read
            .list_tables()
            .expect("list tables")
            .any(|table| table.name() == EVENT_SUBSCRIPTION_PENDING.name()),
        "partial schema must never be repaired"
    );

    let wrong_kind = TestFile::new("event-subscription-wrong-kind");
    {
        let store = Store::open_for_mission(&wrong_kind.0, services.authority)
            .expect("initialize wrong-kind store");
        drop(store);
        let database = Database::open(&wrong_kind.0).expect("open wrong-kind store");
        let write = database.begin_write().expect("begin wrong-kind write");
        write
            .delete_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)
            .expect("remove regular acknowledgement table");
        let definition = redb::MultimapTableDefinition::<&[u8], &[u8]>::new(
            EVENT_DELIVERY_ACKNOWLEDGEMENTS.name(),
        );
        write
            .open_multimap_table(definition)
            .expect("wrong-kind acknowledgement table")
            .insert(b"bad-key".as_slice(), b"bad-value".as_slice())
            .expect("wrong-kind row");
        write.commit().expect("commit wrong-kind schema");
    }
    for result in [
        Store::inspect_existing(&wrong_kind.0).map(|_| ()),
        Store::open_for_mission(&wrong_kind.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::SemanticInvariant(
                "Event subscription schema has the wrong table kind"
            ))
        ));
    }
}

#[test]
fn event_subscription_attempt_overflow_and_pending_corruption_fail_closed() {
    let file = TestFile::new("event-subscription-attempt-terminal");
    let mut services = event_services(0x49);
    let subscription;
    let stored;
    {
        let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
        let policy = store.control_policy_snapshot().expect("policy");
        subscription = store
            .create_event_subscription_with_policy(
                &store
                    .test_event_client_context()
                    .expect("recovered subscription fixture"),
                &policy,
                &EventSubscriptionKey::new(b"application/overflow".to_vec()).expect("key"),
                subscription_spec(EventSubscriptionMode::Consume),
            )
            .expect("create Consume")
            .id;
        let payload = b"attempt overflow candidate";
        let publisher = services.publisher.identity();
        stored = accept_event(
            &store,
            &mut services,
            event_header(
                publisher,
                1,
                1,
                VersionVector::default(),
                b"overflow",
                payload,
                None,
            ),
            payload,
        );
        let plan = store
            .prepare_event_subscription_poll_with_policy(
                &store
                    .test_event_client_context()
                    .expect("recovered subscription fixture"),
                &policy,
                subscription,
                1,
                1,
            )
            .expect("first plan");
        let selection = verify_subscription_plan(&mut services.reader, &plan);
        store
            .commit_event_subscription_poll_with_policy(&policy, &plan, &selection)
            .expect("first attempt");
    }
    let pending_key = event_pending_delivery_key(subscription, stored.acceptance_marker);
    {
        let database = Database::open(&file.0).expect("open attempt simulation");
        let write = database.begin_write().expect("begin attempt simulation");
        let encoded = encode_event_pending_delivery_record(EventPendingDeliveryRecord {
            semantic_id: stored.semantic_id,
            attempts: u64::MAX,
        });
        write
            .open_table(EVENT_SUBSCRIPTION_PENDING)
            .expect("pending table")
            .insert(pending_key.as_slice(), encoded.as_slice())
            .expect("stage terminal attempt");
        write.commit().expect("commit terminal attempt");
    }
    {
        let store = Store::open_for_mission(&file.0, services.authority)
            .expect("maximum nonzero attempt audits");
        let policy = store.control_policy_snapshot().expect("reopen policy");
        let plan = store
            .prepare_event_subscription_poll_with_policy(
                &store
                    .test_event_client_context()
                    .expect("recovered subscription fixture"),
                &policy,
                subscription,
                1,
                1,
            )
            .expect("terminal attempt plan");
        assert_eq!(plan.pending_candidates()[0].previous_attempt, u64::MAX);
        let selection = verify_subscription_plan(&mut services.reader, &plan);
        assert!(matches!(
            store.commit_event_subscription_poll_with_policy(&policy, &plan, &selection),
            Err(StoreError::EventDeliveryAttemptExhausted)
        ));
        assert_eq!(
            store
                .event_subscription_stats()
                .expect("overflow rollback stats")
                .pending_deliveries,
            1
        );
    }
    {
        let database = Database::open(&file.0).expect("open corruption simulation");
        let write = database.begin_write().expect("begin corruption simulation");
        let mut invalid = Vec::with_capacity(41);
        invalid.push(EVENT_PENDING_DELIVERY_VERSION);
        invalid.extend_from_slice(stored.semantic_id.as_bytes());
        invalid.extend_from_slice(&0u64.to_be_bytes());
        write
            .open_table(EVENT_SUBSCRIPTION_PENDING)
            .expect("pending table")
            .insert(pending_key.as_slice(), invalid.as_slice())
            .expect("stage zero attempt corruption");
        write.commit().expect("commit zero attempt corruption");
    }
    assert!(matches!(
        Store::inspect_existing(&file.0),
        Err(StoreError::SemanticInvariant(
            "Event pending-delivery attempt count is zero"
        ))
    ));
    assert!(matches!(
        Store::open_for_mission(&file.0, services.authority),
        Err(StoreError::SemanticInvariant(
            "Event pending-delivery attempt count is zero"
        ))
    ));
}
