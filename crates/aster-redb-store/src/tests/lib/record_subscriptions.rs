use super::*;

fn record_subscription_selection(
    plan: &RecordSubscriptionPollPlan,
) -> RecordSubscriptionPollSelection {
    let (deliverable, inactive) = plan
        .candidates()
        .iter()
        .map(|candidate| (candidate.projection_id(), candidate.plan().heads().count()))
        .partition::<Vec<_>, _>(|(_, heads)| *heads != 0);
    RecordSubscriptionPollSelection {
        deliverable: deliverable
            .into_iter()
            .map(|(projection, _)| projection)
            .collect(),
        inactive: inactive
            .into_iter()
            .map(|(projection, _)| projection)
            .collect(),
    }
}

#[test]
fn record_subscription_retries_whole_projections_and_accepts_earlier_attempt_tokens() {
    assert!(matches!(
        RecordSubscriptionKey::new(Vec::new()),
        Err(StoreError::InvalidRecordSubscriptionKey { length: 0 })
    ));
    assert!(matches!(
        RecordSubscriptionKey::new(vec![0; MAX_RECORD_SUBSCRIPTION_KEY_BYTES + 1]),
        Err(StoreError::InvalidRecordSubscriptionKey { .. })
    ));

    let file = TestFile::new("Record projection subscription retry");
    let mut services = state_services(0xce);
    let store = Store::open_for_mission(&file.0, services.authority).expect("Record store");
    let policy = store.control_policy_snapshot().expect("settled policy");
    let spec = RecordSubscriptionSpec {
        topic: state_topic(),
        scope: state_scope(),
        include_descendant_scopes: false,
    };
    let key = RecordSubscriptionKey::new(b"application/records".to_vec()).expect("key");
    let subscription = store
        .create_record_subscription_with_policy(&policy, &key, spec.clone())
        .expect("create Record subscription")
        .id;
    assert_eq!(
        store
            .create_record_subscription_with_policy(&policy, &key, spec.clone())
            .expect("idempotent create"),
        RecordSubscriptionCreateOutcome {
            id: subscription,
            inserted: false,
        }
    );
    let mut conflicting_spec = spec.clone();
    conflicting_spec.include_descendant_scopes = true;
    assert!(matches!(
        store.create_record_subscription_with_policy(&policy, &key, conflicting_spec),
        Err(StoreError::RecordSubscriptionConflict)
    ));

    let (first, first_sealed) = verified_record_for_remote_apply(
        &mut services.first,
        &mut services.reader,
        1,
        VersionVector::default(),
        b"record/subscription/one",
        b"one",
    );
    let (second, second_sealed) = verified_record_for_remote_apply(
        &mut services.second,
        &mut services.reader,
        1,
        VersionVector::default(),
        b"record/subscription/two",
        b"two",
    );
    store
        .apply_verified_record_with_policy(&policy, &first, &first_sealed)
        .expect("apply first Record");
    store
        .apply_verified_record_with_policy(&policy, &second, &second_sealed)
        .expect("apply second Record");
    assert!(matches!(
        store.prepare_record_subscription_poll_with_policy(&policy, subscription, 0, 8),
        Err(StoreError::RecordSubscriptionPollLimitExceeded {
            requested: 0,
            maximum: MAX_RECORD_POLL_DELIVERIES,
        })
    ));
    assert!(matches!(
        store.prepare_record_subscription_poll_with_policy(
            &policy,
            subscription,
            MAX_RECORD_POLL_DELIVERIES + 1,
            8,
        ),
        Err(StoreError::RecordSubscriptionPollLimitExceeded {
            requested,
            maximum: MAX_RECORD_POLL_DELIVERIES,
        }) if requested == MAX_RECORD_POLL_DELIVERIES + 1
    ));
    assert!(matches!(
        store.prepare_record_subscription_poll_with_policy(&policy, subscription, 1, 0),
        Err(StoreError::RecordSubscriptionPollLimitExceeded {
            requested: 0,
            maximum: MAX_RECORD_SUBSCRIPTION_SCAN,
        })
    ));
    assert!(matches!(
        store.prepare_record_subscription_poll_with_policy(
            &policy,
            subscription,
            1,
            MAX_RECORD_SUBSCRIPTION_SCAN + 1,
        ),
        Err(StoreError::RecordSubscriptionPollLimitExceeded {
            requested,
            maximum: MAX_RECORD_SUBSCRIPTION_SCAN,
        }) if requested == MAX_RECORD_SUBSCRIPTION_SCAN + 1
    ));
    assert!(matches!(
        store.prepare_record_subscription_poll_with_policy(&policy, subscription, 1, 1),
        Err(StoreError::RecordSubscriptionPollLimitExceeded {
            requested: 2,
            maximum: 1,
        })
    ));

    let first_plan = store
        .prepare_record_subscription_poll_with_policy(&policy, subscription, 1, 8)
        .expect("prepare whole projections");
    assert_eq!(first_plan.candidates().len(), 2);
    assert!(
        first_plan
            .candidates()
            .iter()
            .all(|candidate| candidate.plan().heads().count() == 1)
    );
    let first_selection = record_subscription_selection(&first_plan);
    let stale_plan = first_plan.clone();
    let first_page = store
        .commit_record_subscription_poll_with_policy(&policy, &first_plan, &first_selection)
        .expect("commit first bounded projection");
    assert_eq!(first_page.deliveries.len(), 1);
    assert!(first_page.has_more);
    assert_eq!(first_page.deliveries[0].attempt, 1);
    assert_eq!(first_page.deliveries[0].plan.heads().count(), 1);
    let first_projection = first_page.deliveries[0].projection_id;
    let attempt_one = first_page.deliveries[0].token;
    assert!(matches!(
        store.commit_record_subscription_poll_with_policy(&policy, &stale_plan, &first_selection,),
        Err(StoreError::RecordSubscriptionPlanChanged)
    ));

    let retry_plan = store
        .prepare_record_subscription_poll_with_policy(&policy, subscription, 2, 8)
        .expect("prepare pending-first retry");
    assert_eq!(
        retry_plan
            .candidates()
            .iter()
            .find(|candidate| candidate.projection_id() == first_projection)
            .expect("pending projection")
            .pending_attempt(),
        Some(1)
    );
    let retry_selection = record_subscription_selection(&retry_plan);
    let retry_page = store
        .commit_record_subscription_poll_with_policy(&policy, &retry_plan, &retry_selection)
        .expect("commit pending-first retry");
    assert_eq!(retry_page.deliveries.len(), 2);
    assert_eq!(retry_page.deliveries[0].projection_id, first_projection);
    assert_eq!(retry_page.deliveries[0].attempt, 2);
    let second_projection = retry_page.deliveries[1].projection_id;
    let second_attempt_one = retry_page.deliveries[1].token;
    assert_ne!(second_projection, first_projection);
    assert_eq!(retry_page.deliveries[1].attempt, 1);
    assert!(!retry_page.has_more);

    let fair_retry_plan = store
        .prepare_record_subscription_poll_with_policy(&policy, subscription, 1, 8)
        .expect("prepare lowered-limit fair retry");
    let fair_retry_page = store
        .commit_record_subscription_poll_with_policy(
            &policy,
            &fair_retry_plan,
            &record_subscription_selection(&fair_retry_plan),
        )
        .expect("least-attempt pending projection wins lowered limit");
    assert_eq!(fair_retry_page.deliveries.len(), 1);
    assert_eq!(
        fair_retry_page.deliveries[0].projection_id,
        second_projection
    );
    assert_eq!(fair_retry_page.deliveries[0].attempt, 2);
    assert!(fair_retry_page.has_more);
    assert_eq!(
        store
            .acknowledge_record_delivery_with_policy(
                &policy,
                subscription,
                first_projection,
                attempt_one,
            )
            .expect("earlier issued attempt remains valid"),
        RecordDeliveryAck::Acknowledged
    );
    assert_eq!(
        store
            .acknowledge_record_delivery_with_policy(
                &policy,
                subscription,
                first_projection,
                attempt_one,
            )
            .expect("idempotent reack"),
        RecordDeliveryAck::AlreadyAcknowledged
    );
    assert_eq!(
        store
            .acknowledge_record_delivery_with_policy(
                &policy,
                subscription,
                second_projection,
                second_attempt_one,
            )
            .expect("earlier attempt acknowledges the fair retry"),
        RecordDeliveryAck::Acknowledged
    );

    let wrong_projection = RecordProjectionId::from_bytes([0x55; 32]);
    assert!(matches!(
        store.acknowledge_record_delivery_with_policy(
            &policy,
            subscription,
            wrong_projection,
            attempt_one,
        ),
        Err(StoreError::RecordDeliveryTokenBindingMismatch)
    ));
    let other_subscription = store
        .create_record_subscription_with_policy(
            &policy,
            &RecordSubscriptionKey::new(b"application/records/other".to_vec()).expect("other key"),
            spec,
        )
        .expect("other subscription")
        .id;
    assert!(matches!(
        store.acknowledge_record_delivery_with_policy(
            &policy,
            other_subscription,
            first_projection,
            attempt_one,
        ),
        Err(StoreError::RecordDeliveryTokenBindingMismatch)
    ));
    let mut malformed = *attempt_one.as_bytes();
    malformed[0] = 0xff;
    assert!(matches!(
        RecordDeliveryToken::from_bytes(malformed),
        Err(StoreError::InvalidRecordDeliveryToken)
    ));
    let mut forged = *attempt_one.as_bytes();
    *forged.last_mut().expect("digest byte") ^= 1;
    let forged = RecordDeliveryToken::from_bytes(forged).expect("structural token");
    assert!(matches!(
        store.acknowledge_record_delivery_with_policy(
            &policy,
            subscription,
            first_projection,
            forged,
        ),
        Err(StoreError::RecordDeliveryTokenBindingMismatch)
    ));
    assert_eq!(
        store.record_subscription_stats().expect("durable stats"),
        RecordSubscriptionStats {
            subscriptions: 2,
            pending_deliveries: 0,
            acknowledged_deliveries: 2,
            delivery_cursors: 2,
            selector_generation: 2,
        }
    );
}

#[test]
fn record_subscription_head_set_and_selector_aba_open_fresh_tenures() {
    let file = TestFile::new("Record projection and selector ABA");
    let mut services = state_services(0xcf);
    let store = Store::open_for_mission(&file.0, services.authority).expect("Record store");
    let initial_policy = store.control_policy_snapshot().expect("settled policy");
    let spec = RecordSubscriptionSpec {
        topic: state_topic(),
        scope: state_scope(),
        include_descendant_scopes: false,
    };
    let operation_key =
        RecordSubscriptionKey::new(b"application/record-aba".to_vec()).expect("key");
    let subscription = store
        .create_record_subscription_with_policy(&initial_policy, &operation_key, spec.clone())
        .expect("create subscription")
        .id;

    let (left, left_sealed) = verified_record_for_remote_apply(
        &mut services.first,
        &mut services.reader,
        1,
        VersionVector::default(),
        b"record/subscription/aba",
        b"left",
    );
    store
        .apply_verified_record_with_policy(&initial_policy, &left, &left_sealed)
        .expect("apply left head");
    let left_plan = store
        .prepare_record_subscription_poll_with_policy(&initial_policy, subscription, 1, 8)
        .expect("prepare left head");
    assert_eq!(left_plan.candidates().len(), 1);
    assert_eq!(left_plan.candidates()[0].plan().heads().count(), 1);
    let left_projection = left_plan.candidates()[0].projection_id();
    let left_page = store
        .commit_record_subscription_poll_with_policy(
            &initial_policy,
            &left_plan,
            &record_subscription_selection(&left_plan),
        )
        .expect("deliver left head");
    let old_left_token = left_page.deliveries[0].token;
    store
        .acknowledge_record_delivery_with_policy(
            &initial_policy,
            subscription,
            left_projection,
            old_left_token,
        )
        .expect("ack left head");
    let hidden_plan = store
        .prepare_record_subscription_poll_with_policy(&initial_policy, subscription, 1, 8)
        .expect("prepare unchanged route-hidden projection");
    let hidden = store
        .commit_record_subscription_poll_with_policy(
            &initial_policy,
            &hidden_plan,
            &RecordSubscriptionPollSelection {
                deliverable: Vec::new(),
                inactive: vec![left_projection],
            },
        )
        .expect("hide unchanged projection");
    assert!(hidden.deliveries.is_empty());
    let visible_again_plan = store
        .prepare_record_subscription_poll_with_policy(&initial_policy, subscription, 1, 8)
        .expect("prepare unchanged route-visible projection");
    let visible_again = store
        .commit_record_subscription_poll_with_policy(
            &initial_policy,
            &visible_again_plan,
            &record_subscription_selection(&visible_again_plan),
        )
        .expect("unchanged projection remains acknowledged");
    assert!(visible_again.deliveries.is_empty());

    let (right, right_sealed) = verified_record_for_remote_apply(
        &mut services.second,
        &mut services.reader,
        1,
        VersionVector::default(),
        b"record/subscription/aba",
        b"right",
    );
    store
        .apply_verified_record_with_policy(&initial_policy, &right, &right_sealed)
        .expect("apply concurrent right head");
    assert_eq!(
        store
            .acknowledge_record_delivery_with_policy(
                &initial_policy,
                subscription,
                left_projection,
                old_left_token,
            )
            .expect("exact reack survives uncommitted head-set change"),
        RecordDeliveryAck::AlreadyAcknowledged
    );
    let conflict_plan = store
        .prepare_record_subscription_poll_with_policy(&initial_policy, subscription, 1, 8)
        .expect("prepare complete conflict");
    assert_eq!(conflict_plan.candidates().len(), 1);
    assert_eq!(conflict_plan.candidates()[0].plan().heads().count(), 2);
    let conflict_projection = conflict_plan.candidates()[0].projection_id();
    assert_ne!(conflict_projection, left_projection);
    let conflict_page = store
        .commit_record_subscription_poll_with_policy(
            &initial_policy,
            &conflict_plan,
            &record_subscription_selection(&conflict_plan),
        )
        .expect("deliver conflict as one projection");
    assert_eq!(conflict_page.deliveries.len(), 1);
    assert_eq!(conflict_page.deliveries[0].plan.heads().count(), 2);
    let conflict_token = conflict_page.deliveries[0].token;
    let conflict_retry = store
        .prepare_record_subscription_poll_with_policy(&initial_policy, subscription, 1, 8)
        .expect("inspect conflict tenure");
    assert_eq!(conflict_retry.candidates()[0].delivery_tenure(), Some(2));

    let revoke_right = services
        .authority_signer
        .seal_chained_revocation_control(services.second.identity(), 1, 1, None)
        .expect("seal right-publisher revocation");
    let verified_revoke_right = services
        .reader
        .verify_control(&revoke_right)
        .expect("verify right-publisher revocation");
    store
        .ingest_verified_control(&verified_revoke_right, &revoke_right)
        .expect("apply right-publisher revocation");
    let left_again_policy = store
        .control_policy_snapshot()
        .expect("post-revocation policy");
    assert!(matches!(
        store.acknowledge_record_delivery_with_policy(
            &left_again_policy,
            subscription,
            conflict_projection,
            conflict_token,
        ),
        Err(StoreError::RecordSubscriptionPlanChanged)
    ));
    let left_again_plan = store
        .prepare_record_subscription_poll_with_policy(&left_again_policy, subscription, 1, 8)
        .expect("prepare ABA left head");
    assert_eq!(left_again_plan.candidates()[0].plan().heads().count(), 1);
    assert_eq!(
        left_again_plan.candidates()[0].projection_id(),
        left_projection
    );
    let left_again_page = store
        .commit_record_subscription_poll_with_policy(
            &left_again_policy,
            &left_again_plan,
            &record_subscription_selection(&left_again_plan),
        )
        .expect("deliver ABA left head in fresh tenure");
    assert_eq!(left_again_page.deliveries[0].attempt, 1);
    let fresh_left_token = left_again_page.deliveries[0].token;
    let fresh_left_plan = store
        .prepare_record_subscription_poll_with_policy(&left_again_policy, subscription, 1, 8)
        .expect("inspect fresh left tenure");
    assert_eq!(fresh_left_plan.candidates()[0].delivery_tenure(), Some(3));
    assert!(matches!(
        store.acknowledge_record_delivery_with_policy(
            &left_again_policy,
            subscription,
            left_projection,
            old_left_token,
        ),
        Err(StoreError::RecordDeliveryTenureChanged {
            current: 3,
            received: 1,
        })
    ));
    assert!(matches!(
        store.acknowledge_record_delivery_with_policy(
            &left_again_policy,
            subscription,
            conflict_projection,
            conflict_token,
        ),
        Err(StoreError::RecordDeliveryTenureChanged {
            current: 3,
            received: 2,
        })
    ));
    assert_eq!(
        store
            .acknowledge_record_delivery_with_policy(
                &left_again_policy,
                subscription,
                left_projection,
                fresh_left_token,
            )
            .expect("ack fresh left tenure"),
        RecordDeliveryAck::Acknowledged
    );

    assert!(
        store
            .remove_record_subscription_with_policy(&left_again_policy, subscription)
            .expect("remove subscription")
            .removed
    );
    let recreated = store
        .create_record_subscription_with_policy(&left_again_policy, &operation_key, spec)
        .expect("recreate same stable subscription");
    assert_eq!(recreated.id, subscription);
    let recreated_plan = store
        .prepare_record_subscription_poll_with_policy(&left_again_policy, subscription, 1, 8)
        .expect("prepare recreated subscription");
    let recreated_page = store
        .commit_record_subscription_poll_with_policy(
            &left_again_policy,
            &recreated_plan,
            &record_subscription_selection(&recreated_plan),
        )
        .expect("deliver recreated subscription");
    assert_eq!(recreated_page.deliveries[0].attempt, 1);
    assert!(matches!(
        store.acknowledge_record_delivery_with_policy(
            &left_again_policy,
            subscription,
            left_projection,
            fresh_left_token,
        ),
        Err(StoreError::RecordSubscriptionIncarnationChanged { .. })
    ));
    store
        .acknowledge_record_delivery_with_policy(
            &left_again_policy,
            subscription,
            left_projection,
            recreated_page.deliveries[0].token,
        )
        .expect("ack recreated subscription");

    let revoke_left = services
        .authority_signer
        .seal_chained_revocation_control(
            services.first.identity(),
            1,
            2,
            Some(verified_revoke_right.envelope_id()),
        )
        .expect("seal left-publisher revocation");
    let verified_revoke_left = services
        .reader
        .verify_control(&revoke_left)
        .expect("verify left-publisher revocation");
    store
        .ingest_verified_control(&verified_revoke_left, &revoke_left)
        .expect("apply left-publisher revocation");
    let empty_policy = store.control_policy_snapshot().expect("empty-head policy");
    let empty_plan = store
        .prepare_record_subscription_poll_with_policy(&empty_policy, subscription, 1, 8)
        .expect("prepare empty head set");
    assert_eq!(empty_plan.candidates().len(), 1);
    assert_eq!(empty_plan.candidates()[0].plan().heads().count(), 0);
    let empty_projection = empty_plan.candidates()[0].projection_id();
    assert!(matches!(
        store.commit_record_subscription_poll_with_policy(
            &empty_policy,
            &empty_plan,
            &RecordSubscriptionPollSelection {
                deliverable: vec![empty_projection],
                inactive: Vec::new(),
            },
        ),
        Err(StoreError::RecordSubscriptionPlanChanged)
    ));
    let empty_plan = store
        .prepare_record_subscription_poll_with_policy(&empty_policy, subscription, 1, 8)
        .expect("reprepare empty head set");
    let empty_page = store
        .commit_record_subscription_poll_with_policy(
            &empty_policy,
            &empty_plan,
            &record_subscription_selection(&empty_plan),
        )
        .expect("retire delivery evidence for empty head set");
    assert!(empty_page.deliveries.is_empty());
    assert_eq!(
        store.record_subscription_stats().expect("empty-head stats"),
        RecordSubscriptionStats {
            subscriptions: 1,
            pending_deliveries: 0,
            acknowledged_deliveries: 0,
            delivery_cursors: 1,
            selector_generation: 3,
        }
    );
}
