use super::*;

#[test]
fn state_subscription_replay_conflict_and_selector_race_fail_closed() {
    assert!(matches!(
        StateSubscriptionKey::new(Vec::new()),
        Err(StoreError::InvalidStateSubscriptionKey { length: 0 })
    ));
    assert!(matches!(
        StateSubscriptionKey::new(vec![0; MAX_STATE_SUBSCRIPTION_KEY_BYTES + 1]),
        Err(StoreError::InvalidStateSubscriptionKey { .. })
    ));

    let file = TestFile::new("State subscription replay and race");
    let mut services = state_services(0xba);
    let store = Store::open_for_mission(&file.0, services.authority).expect("open store");
    let policy = store.control_policy_snapshot().expect("settled policy");
    let key = StateSubscriptionKey::new(b"application/state".to_vec()).expect("key");
    let spec = StateSubscriptionSpec {
        topic: state_topic(),
        scope: state_scope(),
        include_descendant_scopes: false,
    };
    let created = store
        .create_state_subscription_with_policy(&policy, &key, spec.clone())
        .expect("create State subscription");
    assert!(created.inserted);
    assert_eq!(
        store
            .create_state_subscription_with_policy(&policy, &key, spec.clone())
            .expect("exact create retry"),
        StateSubscriptionCreateOutcome {
            id: created.id,
            inserted: false,
        }
    );
    let mut conflicting = spec.clone();
    conflicting.include_descendant_scopes = true;
    assert!(matches!(
        store.create_state_subscription_with_policy(&policy, &key, conflicting),
        Err(StoreError::StateSubscriptionConflict)
    ));

    let reservation = store
        .reserve_state_with_policy(
            &policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reserve State");
    let (state, sealed, _) = reserved_state(
        &mut services.first,
        &mut services.reader,
        &reservation,
        b"asset/race",
        b"one",
        false,
        1,
    );
    store
        .commit_reserved_state(&reservation, &state, &sealed)
        .expect("commit State");
    let plan = store
        .prepare_state_subscription_poll_with_policy(&policy, created.id, 1, 8)
        .expect("prepare full snapshot");
    let semantic_id = StateSemanticId::from_bytes(state.item_id());
    let selection = StateSubscriptionPollSelection {
        current: vec![semantic_id],
        noncurrent: Vec::new(),
        inactive: Vec::new(),
    };

    let second_key =
        StateSubscriptionKey::new(b"application/state/race".to_vec()).expect("second key");
    let second = store
        .create_state_subscription_with_policy(&policy, &second_key, spec)
        .expect("mutate selector generation");
    assert!(matches!(
        store.commit_state_subscription_poll_with_policy(&policy, &plan, &selection),
        Err(StoreError::StateSelectorGenerationChanged)
    ));
    store
        .remove_state_subscription_with_policy(&policy, second.id)
        .expect("remove racing selector");
    assert_eq!(
        store.state_subscription_stats().expect("selector stats"),
        StateSubscriptionStats {
            subscriptions: 1,
            pending_deliveries: 0,
            acknowledged_deliveries: 0,
            delivery_cursors: 0,
            selector_generation: 3,
        }
    );
}

#[test]
fn state_subscription_retries_current_heads_suppresses_ancestors_and_purges_ledgers() {
    let file = TestFile::new("State subscription durable delivery");
    let mut services = state_services(0xbb);
    let store = Store::open_for_mission(&file.0, services.authority).expect("open store");
    let policy = store.control_policy_snapshot().expect("settled policy");
    let key = StateSubscriptionKey::new(b"application/current-state".to_vec()).expect("key");
    let spec = StateSubscriptionSpec {
        topic: state_topic(),
        scope: state_scope(),
        include_descendant_scopes: false,
    };
    let subscription = store
        .create_state_subscription_with_policy(&policy, &key, spec.clone())
        .expect("create subscription")
        .id;

    let first_reservation = store
        .reserve_state_with_policy(
            &policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reserve ancestor");
    let (first, first_sealed, _) = reserved_state(
        &mut services.first,
        &mut services.reader,
        &first_reservation,
        b"asset/lineage",
        b"ancestor",
        false,
        1,
    );
    store
        .commit_reserved_state(&first_reservation, &first, &first_sealed)
        .expect("commit ancestor");
    let first_id = StateSemanticId::from_bytes(first.item_id());
    let first_plan = store
        .prepare_state_subscription_poll_with_policy(&policy, subscription, 1, 8)
        .expect("prepare ancestor");
    assert_eq!(first_plan.candidates().len(), 1);
    assert_eq!(first_plan.candidates()[0].pending_attempt(), None);
    let first_selection = StateSubscriptionPollSelection {
        current: vec![first_id],
        noncurrent: Vec::new(),
        inactive: Vec::new(),
    };
    let stale_first_plan = first_plan.clone();
    let first_page = store
        .commit_state_subscription_poll_with_policy(&policy, &first_plan, &first_selection)
        .expect("commit ancestor attempt");
    assert_eq!(first_page.deliveries[0].attempt, 1);
    let old_a_attempt_one = first_page.deliveries[0].token;
    assert!(matches!(
        store.commit_state_subscription_poll_with_policy(
            &policy,
            &stale_first_plan,
            &first_selection,
        ),
        Err(StoreError::StateSubscriptionPlanChanged)
    ));
    drop(store);

    let store = Store::open_for_mission(&file.0, services.authority).expect("reopen retry");
    let policy = store.control_policy_snapshot().expect("reopen policy");
    let retry_plan = store
        .prepare_state_subscription_poll_with_policy(&policy, subscription, 1, 8)
        .expect("prepare durable retry");
    assert_eq!(retry_plan.candidates()[0].pending_attempt(), Some(1));
    let retry_page = store
        .commit_state_subscription_poll_with_policy(&policy, &retry_plan, &first_selection)
        .expect("commit durable retry");
    assert_eq!(retry_page.deliveries[0].attempt, 2);
    assert_eq!(
        store
            .acknowledge_state_delivery_with_policy(
                &policy,
                subscription,
                first_id,
                old_a_attempt_one,
            )
            .expect("ack ancestor"),
        StateDeliveryAck::Acknowledged
    );

    let successor_reservation = store
        .reserve_state_with_policy(
            &policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reserve successor");
    assert!(successor_reservation.context().observes(first.dot()));
    let (successor, successor_sealed, _) = reserved_state(
        &mut services.first,
        &mut services.reader,
        &successor_reservation,
        b"asset/lineage",
        b"successor",
        false,
        1,
    );
    store
        .commit_reserved_state(&successor_reservation, &successor, &successor_sealed)
        .expect("commit successor");
    let successor_id = StateSemanticId::from_bytes(successor.item_id());
    let successor_plan = store
        .prepare_state_subscription_poll_with_policy(&policy, subscription, 1, 8)
        .expect("prepare successor snapshot");
    assert_eq!(successor_plan.candidates().len(), 2);
    assert_eq!(
        successor_plan.candidates()[0].acknowledged_attempt(),
        Some(2)
    );
    let successor_selection = StateSubscriptionPollSelection {
        current: vec![successor_id],
        noncurrent: vec![first_id],
        inactive: Vec::new(),
    };
    let successor_page = store
        .commit_state_subscription_poll_with_policy(&policy, &successor_plan, &successor_selection)
        .expect("deliver only successor");
    assert_eq!(successor_page.deliveries.len(), 1);
    assert_eq!(successor_page.deliveries[0].state.semantic_id, successor_id);
    assert_eq!(successor_page.deliveries[0].attempt, 1);
    assert_eq!(
        old_a_attempt_one.incarnation(),
        successor_page.deliveries[0].token.incarnation()
    );
    assert_eq!(
        old_a_attempt_one.tenure(),
        successor_page.deliveries[0].token.tenure()
    );
    assert_eq!(
        old_a_attempt_one.attempt(),
        successor_page.deliveries[0].token.attempt()
    );
    assert!(matches!(
        store.acknowledge_state_delivery_with_policy(
            &policy,
            subscription,
            successor_id,
            old_a_attempt_one,
        ),
        Err(StoreError::StateDeliveryTokenBindingMismatch)
    ));
    assert_eq!(
        store
            .state_subscription_stats()
            .expect("cross-State token swap leaves successor pending"),
        StateSubscriptionStats {
            subscriptions: 1,
            pending_deliveries: 1,
            acknowledged_deliveries: 0,
            delivery_cursors: 2,
            selector_generation: 1,
        }
    );
    assert!(matches!(
        store.prepare_state_subscription_poll_with_policy(&policy, subscription, 1, 1),
        Err(StoreError::StateSubscriptionPollLimitExceeded {
            requested: 2,
            maximum: 1,
        })
    ));
    let old_incarnation_attempt_one = successor_page.deliveries[0].token;
    drop(store);

    let store = Store::open_for_mission(&file.0, services.authority).expect("reopen successor");
    let policy = store
        .control_policy_snapshot()
        .expect("successor retry policy");
    let successor_retry_plan = store
        .prepare_state_subscription_poll_with_policy(&policy, subscription, 1, 8)
        .expect("prepare successor retry");
    assert_eq!(
        successor_retry_plan
            .candidates()
            .iter()
            .find(|candidate| candidate.state().semantic_id == successor_id)
            .expect("successor candidate")
            .pending_attempt(),
        Some(1)
    );
    let successor_retry = store
        .commit_state_subscription_poll_with_policy(
            &policy,
            &successor_retry_plan,
            &successor_selection,
        )
        .expect("commit successor retry");
    assert_eq!(successor_retry.deliveries[0].attempt, 2);
    assert_eq!(
        store
            .acknowledge_state_delivery_with_policy(
                &policy,
                subscription,
                successor_id,
                successor_retry.deliveries[0].token,
            )
            .expect("ack successor"),
        StateDeliveryAck::Acknowledged
    );
    assert_eq!(
        store
            .acknowledge_state_delivery_with_policy(
                &policy,
                subscription,
                successor_id,
                successor_retry.deliveries[0].token,
            )
            .expect("idempotent successor ack"),
        StateDeliveryAck::AlreadyAcknowledged
    );
    let settled_plan = store
        .prepare_state_subscription_poll_with_policy(&policy, subscription, 1, 8)
        .expect("prepare fully acknowledged snapshot");
    let settled = store
        .commit_state_subscription_poll_with_policy(&policy, &settled_plan, &successor_selection)
        .expect("commit ancestor-suppressed snapshot");
    assert!(settled.deliveries.is_empty());
    assert!(!settled.has_more);
    assert_eq!(
        store
            .state_subscription_stats()
            .expect("acknowledged stats"),
        StateSubscriptionStats {
            subscriptions: 1,
            pending_deliveries: 0,
            acknowledged_deliveries: 1,
            delivery_cursors: 2,
            selector_generation: 1,
        }
    );

    let reactivate_ancestor_selection = StateSubscriptionPollSelection {
        current: vec![first_id],
        noncurrent: Vec::new(),
        inactive: vec![successor_id],
    };
    let reactivate_ancestor_plan = store
        .prepare_state_subscription_poll_with_policy(&policy, subscription, 1, 8)
        .expect("prepare acknowledged ancestor reactivation");
    let reactivate_ancestor = store
        .commit_state_subscription_poll_with_policy(
            &policy,
            &reactivate_ancestor_plan,
            &reactivate_ancestor_selection,
        )
        .expect("reactivate acknowledged ancestor");
    assert_eq!(reactivate_ancestor.deliveries.len(), 1);
    assert_eq!(
        reactivate_ancestor.deliveries[0].state.semantic_id,
        first_id
    );
    assert_eq!(reactivate_ancestor.deliveries[0].attempt, 1);
    assert_eq!(
        reactivate_ancestor.deliveries[0].token.tenure(),
        old_a_attempt_one.tenure() + 1
    );
    assert_eq!(
        store
            .acknowledge_state_delivery_with_policy(
                &policy,
                subscription,
                first_id,
                old_a_attempt_one,
            )
            .expect("late acknowledged-tenure token is idempotent"),
        StateDeliveryAck::AlreadyAcknowledged
    );
    assert_eq!(
        store
            .state_subscription_stats()
            .expect("reactivated ancestor remains pending"),
        StateSubscriptionStats {
            subscriptions: 1,
            pending_deliveries: 1,
            acknowledged_deliveries: 0,
            delivery_cursors: 2,
            selector_generation: 1,
        }
    );
    let unacknowledged_ancestor_tenure = reactivate_ancestor.deliveries[0].token;

    let reactivate_successor_plan = store
        .prepare_state_subscription_poll_with_policy(&policy, subscription, 1, 8)
        .expect("prepare successor reactivation");
    let reactivate_successor = store
        .commit_state_subscription_poll_with_policy(
            &policy,
            &reactivate_successor_plan,
            &successor_selection,
        )
        .expect("retire unacknowledged ancestor tenure");
    assert_eq!(reactivate_successor.deliveries.len(), 1);
    assert_eq!(
        reactivate_successor.deliveries[0].state.semantic_id,
        successor_id
    );
    assert_eq!(reactivate_successor.deliveries[0].attempt, 1);

    let reactivate_ancestor_again_plan = store
        .prepare_state_subscription_poll_with_policy(&policy, subscription, 1, 8)
        .expect("prepare second ancestor reactivation");
    let reactivate_ancestor_again = store
        .commit_state_subscription_poll_with_policy(
            &policy,
            &reactivate_ancestor_again_plan,
            &reactivate_ancestor_selection,
        )
        .expect("reactivate ancestor in a fresh tenure");
    assert_eq!(reactivate_ancestor_again.deliveries.len(), 1);
    assert_eq!(
        reactivate_ancestor_again.deliveries[0].state.semantic_id,
        first_id
    );
    assert_eq!(reactivate_ancestor_again.deliveries[0].attempt, 1);
    assert_eq!(
        reactivate_ancestor_again.deliveries[0].token.tenure(),
        unacknowledged_ancestor_tenure.tenure() + 1
    );
    assert!(matches!(
        store.acknowledge_state_delivery_with_policy(
            &policy,
            subscription,
            first_id,
            unacknowledged_ancestor_tenure,
        ),
        Err(StoreError::StateDeliveryTenureChanged {
            current,
            received,
        }) if current == reactivate_ancestor_again.deliveries[0].token.tenure()
            && received == unacknowledged_ancestor_tenure.tenure()
    ));
    assert_eq!(
        store
            .state_subscription_stats()
            .expect("stale unacknowledged tenure leaves fresh tenure pending"),
        StateSubscriptionStats {
            subscriptions: 1,
            pending_deliveries: 1,
            acknowledged_deliveries: 0,
            delivery_cursors: 2,
            selector_generation: 1,
        }
    );
    assert_eq!(
        store
            .acknowledge_state_delivery_with_policy(
                &policy,
                subscription,
                first_id,
                reactivate_ancestor_again.deliveries[0].token,
            )
            .expect("acknowledge fresh ancestor tenure"),
        StateDeliveryAck::Acknowledged
    );
    assert_eq!(
        store
            .state_subscription_stats()
            .expect("fresh ancestor tenure acknowledged"),
        StateSubscriptionStats {
            subscriptions: 1,
            pending_deliveries: 0,
            acknowledged_deliveries: 1,
            delivery_cursors: 2,
            selector_generation: 1,
        }
    );

    assert!(
        store
            .remove_state_subscription_with_policy(&policy, subscription)
            .expect("purge subscription")
            .removed
    );
    assert_eq!(
        store.state_subscription_stats().expect("purged stats"),
        StateSubscriptionStats {
            subscriptions: 0,
            pending_deliveries: 0,
            acknowledged_deliveries: 0,
            delivery_cursors: 0,
            selector_generation: 2,
        }
    );
    let recreated = store
        .create_state_subscription_with_policy(&policy, &key, spec)
        .expect("recreate same stable identity");
    assert_eq!(recreated.id, subscription);
    let replay_plan = store
        .prepare_state_subscription_poll_with_policy(&policy, subscription, 1, 8)
        .expect("prepare after receipt purge");
    assert!(
        replay_plan
            .candidates()
            .iter()
            .all(|candidate| candidate.acknowledged_attempt().is_none())
    );
    let replay = store
        .commit_state_subscription_poll_with_policy(&policy, &replay_plan, &successor_selection)
        .expect("redeliver current after recreate");
    assert_eq!(replay.deliveries[0].attempt, 1);
    assert_eq!(old_incarnation_attempt_one.attempt(), 1);
    assert_eq!(replay.deliveries[0].token.attempt(), 1);
    assert_ne!(
        old_incarnation_attempt_one.incarnation(),
        replay.deliveries[0].token.incarnation()
    );
    assert!(matches!(
        store.acknowledge_state_delivery_with_policy(
            &policy,
            subscription,
            successor_id,
            old_incarnation_attempt_one,
        ),
        Err(StoreError::StateSubscriptionIncarnationChanged { .. })
    ));
    assert_eq!(
        store
            .state_subscription_stats()
            .expect("stale ABA ack stats"),
        StateSubscriptionStats {
            subscriptions: 1,
            pending_deliveries: 1,
            acknowledged_deliveries: 0,
            delivery_cursors: 1,
            selector_generation: 3,
        }
    );
    let successor_marker = replay.deliveries[0].state.acceptance_marker;
    drop(store);

    {
        let database = Database::open(&file.0).expect("open corrupt ledger");
        let write = database.begin_write().expect("corrupt ledger write");
        let mut key_bytes = [0u8; 40];
        key_bytes[..32].copy_from_slice(subscription.as_bytes());
        key_bytes[32..].copy_from_slice(&successor_marker.to_be_bytes());
        let mut malformed = Vec::with_capacity(49);
        malformed.push(1);
        malformed.extend_from_slice(successor_id.as_bytes());
        malformed.extend_from_slice(&1u64.to_be_bytes());
        malformed.extend_from_slice(&0u64.to_be_bytes());
        write
            .open_table(state_subscription::STATE_SUBSCRIPTION_PENDING)
            .expect("pending table")
            .insert(key_bytes.as_slice(), malformed.as_slice())
            .expect("corrupt pending attempt");
        write.commit().expect("commit ledger corruption");
    }
    for result in [
        Store::inspect_existing(&file.0).map(|_| ()),
        Store::open_for_mission(&file.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::StateInvariant(
                "State pending-delivery tenure or attempt count is zero"
            ))
        ));
    }
}
