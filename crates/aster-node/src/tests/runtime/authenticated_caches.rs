use super::*;

#[tokio::test]
async fn authenticated_route_cache_warms_once_and_reuses_two_lane_claims() {
    let state = root("authenticated-route-cache");
    fs::create_dir_all(&state).expect("cache state");
    let services = control_test_services([0x82; 32]);
    let store = Store::open_for_mission(
        state.join(STORE_FILE),
        services.other.mission_authority_id(),
    )
    .expect("cache store");
    seed_test_event_subscription(
        &store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"cache-consume",
    );
    let clock_id = [0x83; 16];
    let clock = NodeCustodyClock::injected(clock_id, 0, 0);
    let mut verifier = open_test_sealer(&services.other);
    let mut published = Vec::new();
    for (operation, payload) in [
        (b"cache/one".as_slice(), b"one".as_slice()),
        (b"cache/two".as_slice(), b"two".as_slice()),
    ] {
        published.push(publish_test_custody_event(
            &store,
            &mut verifier,
            TestCustodyPublication {
                operation,
                topic: &services.topic,
                scope: &services.scope,
                priority: Priority::Routine,
                ttl_ms: None,
                sample: CustodySample {
                    clock_id,
                    tick_ms: 0,
                },
                payload,
                tombstone: false,
            },
        ));
    }
    let policy = store.control_policy_snapshot().expect("cache policy");
    let cache = prewarm_authenticated_event_route_cache(
        &store,
        &policy,
        &mut verifier,
        Some(clock.sample().expect("cache warm sample")),
    )
    .expect("cache prewarm");
    assert_eq!(cache.source_verifications(), 2);

    let replication = store
        .event_replication_policy_snapshot()
        .expect("cache replication policy");
    let interest = exact_event_interest(&services.topic, &services.scope);
    let live = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
    let guard = ContactEmissionGuard {
        captured: live.snapshot().expect("cache emission snapshot"),
        live,
        custody_clock: clock.clone(),
    };
    let third = CONTACT_EVENT_ROUTE_CACHE
        .scope(
            cache.clone(),
            CONTACT_EMISSION_GUARD.scope(guard, async {
                for _ in 0..2 {
                    let _sender = transfer_inventory_for_peer(
                        &store,
                        &policy,
                        &mut verifier,
                        services.member.identity(),
                        &[],
                        &interest,
                        true,
                    )
                    .expect("cached sender lane");
                    assert_eq!(
                        transfer_inventory_for_receiver(
                            &store,
                            &replication,
                            &mut verifier,
                            &interest,
                            true,
                        )
                        .expect("cached receiver lane")
                        .len(),
                        2
                    );
                }
                assert_eq!(cache.source_verifications(), 2);

                let third = publish_test_custody_event(
                    &store,
                    &mut verifier,
                    TestCustodyPublication {
                        operation: b"cache/three",
                        topic: &services.topic,
                        scope: &services.scope,
                        priority: Priority::Routine,
                        ttl_ms: None,
                        sample: CustodySample {
                            clock_id,
                            tick_ms: 0,
                        },
                        payload: b"three",
                        tombstone: false,
                    },
                );
                assert_eq!(
                    transfer_inventory_for_receiver(
                        &store,
                        &replication,
                        &mut verifier,
                        &interest,
                        true,
                    )
                    .expect("one cache miss is repaired")
                    .len(),
                    3
                );
                assert_eq!(cache.source_verifications(), 3);
                let _ = transfer_inventory_for_peer(
                    &store,
                    &policy,
                    &mut verifier,
                    services.member.identity(),
                    &[],
                    &interest,
                    true,
                )
                .expect("repaired cache is reused");
                assert_eq!(cache.source_verifications(), 3);
                third
            }),
        )
        .await;

    let verified = verifier
        .verify_event(&third.sealed)
        .expect("promotion source verification");
    verify_stored_claim(
        &verified,
        third.transfer_id,
        third.semantic_id,
        &third.header,
    )
    .expect("promotion stored claim");
    let route = AuthenticatedEventRouteClaim::from_verified(
        &verified,
        EventTransferState::RouteCached,
        third.sealed.len(),
    )
    .expect("route claim");
    let accepted = route
        .clone()
        .with_object(CustodyObjectKey::event(third.transfer_id));
    let promotion_cache = AuthenticatedEventRouteCache::empty(&verifier);
    promotion_cache
        .insert(&verifier, route.clone())
        .expect("cache route claim");
    promotion_cache
        .insert(&verifier, accepted)
        .expect("cache route promotion");
    promotion_cache
        .insert(&verifier, route)
        .expect("delayed route insert is a monotonic no-op");
    assert_eq!(
        promotion_cache
            .get(&verifier, third.transfer_id)
            .expect("promoted claim lookup")
            .expect("promoted claim")
            .object,
        CustodyObjectKey::event(third.transfer_id)
    );

    let first = &published[0];
    let first_verified = verifier
        .verify_event(&first.sealed)
        .expect("capacity source verification");
    let preserved = AuthenticatedEventRouteClaim::from_verified(
        &first_verified,
        EventTransferState::Accepted,
        first.sealed.len(),
    )
    .expect("preserved capacity claim");
    let omitted = promotion_cache
        .get(&verifier, third.transfer_id)
        .expect("promoted cache read")
        .expect("promoted capacity claim");
    let capacity_cache = AuthenticatedEventRouteCache::empty_with_capacity(&verifier, 1);
    capacity_cache
        .insert(&verifier, preserved.clone())
        .expect("fill small cache");
    capacity_cache
        .insert(&verifier, omitted)
        .expect("full cache insertion remains nonfatal");
    assert_eq!(
        capacity_cache
            .get(&verifier, first.transfer_id)
            .expect("preserved cache read"),
        Some(preserved),
        "a full cache must preserve an irreplaceable historical proof"
    );
    assert!(
        capacity_cache
            .get(&verifier, third.transfer_id)
            .expect("omitted cache read")
            .is_none(),
        "the current-lineage admission may be repaired after projection pruning"
    );

    drop(store);
    fs::remove_dir_all(state).expect("cache cleanup");
}

#[tokio::test]
async fn authenticated_mutable_cache_reuses_noop_claims_and_verifies_only_new_rows() {
    let state = root("authenticated-mutable-route-cache");
    fs::create_dir_all(&state).expect("mutable cache state");
    let services = control_test_services([0x8a; 32]);
    let store = Store::open_for_mission(
        state.join(STORE_FILE),
        services.other.mission_authority_id(),
    )
    .expect("mutable cache store");
    let mut publisher = open_test_sealer(&services.other);
    let first_state = publish_test_state(
        &store,
        &mut publisher,
        &services.topic,
        &services.scope,
        b"cache/state/one",
        b"one",
    );
    let first_record = publish_test_record(
        &store,
        &mut publisher,
        &services.topic,
        &services.scope,
        b"cache/record/one",
        b"one",
    );
    drop(publisher);

    let StartupEventVerification {
        mut verifier,
        historical_verifier,
        cache,
        policy,
    } = open_startup_event_verifier_and_cache(&store, &services.other)
        .expect("startup mutable cache proof");
    drop(historical_verifier);
    assert_eq!(cache.mutable_source_verifications(), 2);

    CONTACT_EVENT_ROUTE_CACHE
        .scope(cache.clone(), async {
            for _ in 0..2 {
                let states = cached_mutable_sender_snapshot(
                    &store,
                    &policy,
                    &mut verifier,
                    MutableClass::State,
                )
                .expect("cached State sender snapshot");
                assert_eq!(
                    states
                        .claim(MutableTransferId::State(first_state))
                        .map(|claim| claim.transfer_id),
                    Some(MutableTransferId::State(first_state))
                );
                let records = cached_mutable_sender_snapshot(
                    &store,
                    &policy,
                    &mut verifier,
                    MutableClass::Record,
                )
                .expect("cached Record sender snapshot");
                assert_eq!(
                    records
                        .claim(MutableTransferId::Record(first_record))
                        .map(|claim| claim.transfer_id),
                    Some(MutableTransferId::Record(first_record))
                );
            }
            assert_eq!(cache.mutable_source_verifications(), 2);

            let second_state = publish_test_state(
                &store,
                &mut verifier,
                &services.topic,
                &services.scope,
                b"cache/state/two",
                b"two",
            );
            let changed =
                cached_mutable_sender_snapshot(&store, &policy, &mut verifier, MutableClass::State)
                    .expect("one new State cache miss is repaired");
            assert!(
                changed
                    .claim(MutableTransferId::State(second_state))
                    .is_some()
            );
            assert_eq!(cache.mutable_source_verifications(), 3);
            let repeated =
                cached_mutable_sender_snapshot(&store, &policy, &mut verifier, MutableClass::State)
                    .expect("repaired mutable cache is reused");
            assert!(
                repeated
                    .claim(MutableTransferId::State(second_state))
                    .is_some()
            );
            assert_eq!(cache.mutable_source_verifications(), 3);
        })
        .await;

    drop(store);
    fs::remove_dir_all(state).expect("mutable cache cleanup");
}

#[tokio::test]
async fn post_startup_mutable_admission_survives_same_epoch_rekey_and_restart() {
    let source_state = root("post-startup-mutable-admission-source");
    let receiver_state = root("post-startup-mutable-admission-receiver");
    fs::create_dir_all(&source_state).expect("mutable admission source state");
    fs::create_dir_all(&receiver_state).expect("mutable admission receiver state");
    let services = control_test_services([0x8b; 32]);
    let source_store = Store::open_for_mission(
        source_state.join(STORE_FILE),
        services.member.mission_authority_id(),
    )
    .expect("mutable admission source store");
    let mut source = open_test_sealer(&services.member);
    let historical_state = publish_test_state(
        &source_store,
        &mut source,
        &services.topic,
        &services.scope,
        b"admission/state/historical",
        b"historical State",
    );
    let historical_record = publish_test_record(
        &source_store,
        &mut source,
        &services.topic,
        &services.scope,
        b"admission/record/historical",
        b"historical Record",
    );
    let historical_state_source = source_store
        .get_state(historical_state)
        .expect("read historical State")
        .expect("historical State source");
    let historical_record_source = source_store
        .get_record(historical_record)
        .expect("read historical Record")
        .expect("historical Record source");
    drop(source);
    drop(source_store);

    let receiver_path = receiver_state.join(STORE_FILE);
    let receiver_store =
        Store::open_for_mission(&receiver_path, services.other.mission_authority_id())
            .expect("mutable admission receiver store");
    let StartupEventVerification {
        mut verifier,
        historical_verifier,
        cache,
        policy: _,
    } = open_startup_event_verifier_and_cache(&receiver_store, &services.other)
        .expect("empty startup mutable proof");
    drop(historical_verifier);
    assert_eq!(cache.mutable_source_verifications(), 0);

    // Complete the provider handshake in memory so the admission seam
    // receives the exact peer identity and opaque route commitments it
    // requires in production.
    let (initiator, client_hello) = ReferenceSessionInitiator::start(
        services
            .member
            .fresh_bundle()
            .expect("source session bundle"),
    )
    .expect("start source session");
    let responder = ReferenceSessionResponder::open(
        services
            .other
            .fresh_bundle()
            .expect("receiver session bundle"),
    )
    .expect("open receiver session");
    let (responder, server_hello) = responder
        .receive_client(&client_hello)
        .expect("receiver authenticates source hello");
    let (initiator, client_auth) = initiator
        .receive_server(&server_hello)
        .expect("source authenticates receiver hello");
    let (peer_session, server_finished) = responder
        .receive_client_auth(&client_auth)
        .expect("receiver authenticates source session");
    let _source_session = initiator
        .receive_finished(&server_finished)
        .expect("source authenticates receiver finish");
    let authenticated_peer = peer_session.peer_identity();
    let peer_route_commitments = peer_session.peer_route_grant_commitments().to_vec();
    assert_eq!(authenticated_peer, services.member.identity());
    let receive_interest = exact_event_interest(&services.topic, &services.scope);

    let policy_lock = Arc::new(RwLock::new(()));
    let event_lease = policy_lock.clone().read_owned().await;
    let lane_guard = EventLaneGuard::capture(
        event_lease,
        &receiver_store,
        verifier.identity(),
        authenticated_peer,
        0,
    )
    .expect("post-startup mutable admission guard");

    CONTACT_EVENT_ROUTE_CACHE
        .scope(cache.clone(), async {
            assert_eq!(
                accept_received_mutable(
                    &receiver_store,
                    &lane_guard,
                    &mut verifier,
                    MutablePeerAdmission {
                        peer: authenticated_peer,
                        commitments: &peer_route_commitments,
                        interest: MutableReceiveInterest::StateOrRecord(&receive_interest),
                    },
                    MutableTransferId::State(historical_state),
                    &historical_state_source.sealed,
                )
                .expect("accept post-startup historical State"),
                MutableApplyDisposition::Inserted
            );

            // An exact peer retry takes the Duplicate path and must leave
            // the same admission-time proof installed.
            assert_eq!(
                accept_received_mutable(
                    &receiver_store,
                    &lane_guard,
                    &mut verifier,
                    MutablePeerAdmission {
                        peer: authenticated_peer,
                        commitments: &peer_route_commitments,
                        interest: MutableReceiveInterest::StateOrRecord(&receive_interest),
                    },
                    MutableTransferId::State(historical_state),
                    &historical_state_source.sealed,
                )
                .expect("accept duplicate historical State"),
                MutableApplyDisposition::Duplicate
            );

            assert_eq!(
                accept_received_mutable(
                    &receiver_store,
                    &lane_guard,
                    &mut verifier,
                    MutablePeerAdmission {
                        peer: authenticated_peer,
                        commitments: &peer_route_commitments,
                        interest: MutableReceiveInterest::StateOrRecord(&receive_interest),
                    },
                    MutableTransferId::Record(historical_record),
                    &historical_record_source.sealed,
                )
                .expect("accept post-startup historical Record"),
                MutableApplyDisposition::Inserted
            );
        })
        .await;
    assert_eq!(cache.mutable_source_verifications(), 3);
    let historical_state_claim = cache
        .get_mutable(&verifier, MutableTransferId::State(historical_state))
        .expect("read admitted historical State claim")
        .expect("admitted historical State claim");
    assert!(
        cache
            .get_mutable(&verifier, MutableTransferId::Record(historical_record))
            .expect("read admitted historical Record claim")
            .is_some()
    );
    let mut conflicting = historical_state_claim.clone();
    conflicting.metadata_fingerprint[0] ^= 1;
    assert!(matches!(
        cache.insert_mutable(&verifier, conflicting),
        Err(NodeError::Protocol(message))
            if message == "authenticated mutable route cache has conflicting exact claims"
    ));

    // Control activation cannot race the synchronous commit/cache section:
    // release the exact Event-lane read lease only after both claims exist.
    drop(lane_guard);
    let recipients = vec![
        ScopeRekeyRecipient::member(services.authority.identity(), vec![services.topic.clone()])
            .expect("authority rekey recipient"),
        ScopeRekeyRecipient::member(services.member.identity(), vec![services.topic.clone()])
            .expect("source rekey recipient"),
        ScopeRekeyRecipient::member(services.other.identity(), vec![services.topic.clone()])
            .expect("receiver rekey recipient"),
    ];
    let mut authority = open_test_sealer(&services.authority);
    let (sealed_rekey, _) = authority
        .seal_chained_scope_rekey_control_from_registry(
            &services.registry,
            0,
            services.scope.clone(),
            1,
            recipients,
            1,
            None,
        )
        .expect("seal first same-epoch mutable rekey");
    let verified_rekey = verifier
        .verify_control(&sealed_rekey)
        .expect("verify first same-epoch mutable rekey");
    let rekey_outcome = receiver_store
        .ingest_verified_control(&verified_rekey, &sealed_rekey)
        .expect("commit first same-epoch mutable rekey");
    activate_committed_controls(
        &receiver_store,
        &mut verifier,
        rekey_outcome.activated(),
        None,
    )
    .expect("activate first same-epoch mutable rekey");
    assert!(!verifier.is_current_source_route_lineage(
        &historical_state_claim.scope,
        historical_state_claim.key_epoch,
        historical_state_claim.route_lineage,
    ));

    // Current-lineage rows prove the first post-rekey snapshot continues;
    // the historical rows must be withheld without trying to decrypt them.
    let current_state = publish_test_state(
        &receiver_store,
        &mut verifier,
        &services.topic,
        &services.scope,
        b"admission/state/current",
        b"current State",
    );
    let current_record = publish_test_record(
        &receiver_store,
        &mut verifier,
        &services.topic,
        &services.scope,
        b"admission/record/current",
        b"current Record",
    );
    let rekey_policy = receiver_store
        .control_policy_snapshot()
        .expect("same-epoch mutable policy");
    CONTACT_EVENT_ROUTE_CACHE
        .scope(cache.clone(), async {
            let states = cached_mutable_sender_snapshot(
                &receiver_store,
                &rekey_policy,
                &mut verifier,
                MutableClass::State,
            )
            .expect("first post-rekey State snapshot continues");
            assert!(
                states
                    .claim(MutableTransferId::State(historical_state))
                    .is_none()
            );
            assert!(
                states
                    .claim(MutableTransferId::State(current_state))
                    .is_some()
            );
            let records = cached_mutable_sender_snapshot(
                &receiver_store,
                &rekey_policy,
                &mut verifier,
                MutableClass::Record,
            )
            .expect("first post-rekey Record snapshot continues");
            assert!(
                records
                    .claim(MutableTransferId::Record(historical_record))
                    .is_none()
            );
            assert!(
                records
                    .claim(MutableTransferId::Record(current_record))
                    .is_some()
            );
        })
        .await;
    assert!(
        cache
            .get_mutable(&verifier, MutableTransferId::State(historical_state))
            .expect("historical State cache survives stale sender snapshot")
            .is_some()
    );
    assert!(
        cache
            .get_mutable(&verifier, MutableTransferId::Record(historical_record))
            .expect("historical Record cache survives stale sender snapshot")
            .is_some()
    );

    drop(verifier);
    drop(cache);
    drop(receiver_store);
    let reopened = Store::open_for_mission(&receiver_path, services.other.mission_authority_id())
        .expect("reopen same-epoch mutable receiver");
    let StartupEventVerification {
        mut verifier,
        historical_verifier,
        cache,
        policy,
    } = open_startup_event_verifier_and_cache(&reopened, &services.other)
        .expect("rebuild same-epoch mutable lineage union");
    drop(historical_verifier);
    CONTACT_EVENT_ROUTE_CACHE
        .scope(cache, async {
            let states = cached_mutable_sender_snapshot(
                &reopened,
                &policy,
                &mut verifier,
                MutableClass::State,
            )
            .expect("reopened State snapshot");
            assert!(
                states
                    .claim(MutableTransferId::State(historical_state))
                    .is_none()
            );
            assert!(
                states
                    .claim(MutableTransferId::State(current_state))
                    .is_some()
            );
            let records = cached_mutable_sender_snapshot(
                &reopened,
                &policy,
                &mut verifier,
                MutableClass::Record,
            )
            .expect("reopened Record snapshot");
            assert!(
                records
                    .claim(MutableTransferId::Record(historical_record))
                    .is_none()
            );
            assert!(
                records
                    .claim(MutableTransferId::Record(current_record))
                    .is_some()
            );
        })
        .await;

    drop(reopened);
    fs::remove_dir_all(source_state).expect("mutable admission source cleanup");
    fs::remove_dir_all(receiver_state).expect("mutable admission receiver cleanup");
}

#[tokio::test]
async fn same_epoch_rekey_restart_withholds_historical_lineage_and_contact_continues() {
    const HISTORICAL_OPERATION: &[u8] = b"same-epoch/historical";
    let services = control_test_services([0x84; 32]);
    let source_state = root("same-epoch-lineage-source");
    let receiver_state = root("same-epoch-lineage-receiver");
    fs::create_dir_all(&source_state).expect("source state");
    fs::create_dir_all(&receiver_state).expect("receiver state");
    let source_path = source_state.join(STORE_FILE);
    let receiver_path = receiver_state.join(STORE_FILE);
    let source_store =
        Store::open_for_mission(&source_path, services.member.mission_authority_id())
            .expect("source store");
    let receiver_store =
        Store::open_for_mission(&receiver_path, services.other.mission_authority_id())
            .expect("receiver store");
    let clock_id = [0x85; 16];
    let mut source_verifier = open_test_sealer(&services.member);
    let historical = publish_test_custody_event(
        &source_store,
        &mut source_verifier,
        TestCustodyPublication {
            operation: HISTORICAL_OPERATION,
            topic: &services.topic,
            scope: &services.scope,
            priority: Priority::Flash,
            ttl_ms: None,
            sample: CustodySample {
                clock_id,
                tick_ms: 0,
            },
            payload: b"old-provisioning-lineage",
            tombstone: false,
        },
    );
    drop(source_verifier);
    drop(source_store);

    let source_store =
        Store::open_for_mission(&source_path, services.member.mission_authority_id())
            .expect("reopen source before rekey");
    let mut source_verifier = open_test_sealer(&services.member);

    let recipients = vec![
        ScopeRekeyRecipient::member(services.authority.identity(), vec![services.topic.clone()])
            .expect("authority recipient"),
        ScopeRekeyRecipient::member(services.member.identity(), vec![services.topic.clone()])
            .expect("source recipient"),
        ScopeRekeyRecipient::member(services.other.identity(), vec![services.topic.clone()])
            .expect("receiver recipient"),
    ];
    let mut authority = open_test_sealer(&services.authority);
    let (sealed_rekey, _) = authority
        .seal_chained_scope_rekey_control_from_registry(
            &services.registry,
            0,
            services.scope.clone(),
            1,
            recipients,
            1,
            None,
        )
        .expect("seal first same-epoch replacement");
    let source_control = source_verifier
        .verify_control(&sealed_rekey)
        .expect("source verifies replacement");
    let source_outcome = source_store
        .ingest_verified_control(&source_control, &sealed_rekey)
        .expect("source retains replacement");
    activate_committed_controls(
        &source_store,
        &mut source_verifier,
        source_outcome.activated(),
        None,
    )
    .expect("source activates replacement");

    let mut receiver_verifier = open_test_sealer(&services.other);
    let receiver_control = receiver_verifier
        .verify_control(&sealed_rekey)
        .expect("receiver verifies replacement");
    let receiver_outcome = receiver_store
        .ingest_verified_control(&receiver_control, &sealed_rekey)
        .expect("receiver retains replacement");
    activate_committed_controls(
        &receiver_store,
        &mut receiver_verifier,
        receiver_outcome.activated(),
        None,
    )
    .expect("receiver activates replacement");
    seed_test_event_subscription(
        &receiver_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"same-epoch-consume",
    );

    let current = publish_test_custody_event(
        &source_store,
        &mut source_verifier,
        TestCustodyPublication {
            operation: b"same-epoch/current",
            topic: &services.topic,
            scope: &services.scope,
            priority: Priority::Routine,
            ttl_ms: None,
            sample: CustodySample {
                clock_id,
                tick_ms: 1,
            },
            payload: b"current-replacement-lineage",
            tombstone: false,
        },
    );
    drop(source_verifier);
    drop(receiver_verifier);
    drop(source_store);
    drop(receiver_store);

    let source_store = Arc::new(
        Store::open_for_mission(&source_path, services.member.mission_authority_id())
            .expect("reopen source"),
    );
    let receiver_store = Arc::new(
        Store::open_for_mission(&receiver_path, services.other.mission_authority_id())
            .expect("reopen receiver"),
    );
    let (source_receipt, receiver_receipt) = contact_test_pair(
        receiver_store.clone(),
        services.other.clone(),
        source_store.clone(),
        services.member.clone(),
    )
    .await;
    assert_eq!(source_receipt.offered, 1);
    assert_eq!(source_receipt.remaining, 0);
    assert_eq!(receiver_receipt.fetched, 1);
    assert_eq!(receiver_receipt.inserted, 1);
    assert!(
        source_store
            .event_operation_resolution(
                &EventOperationKey::new(HISTORICAL_OPERATION.to_vec()).expect("operation key"),
            )
            .expect("retained operation")
            .is_some()
    );
    assert!(
        receiver_store
            .get_event(current.transfer_id)
            .expect("current receiver lookup")
            .is_some()
    );
    assert!(
        receiver_store
            .get_event(historical.transfer_id)
            .expect("historical receiver lookup")
            .is_none(),
        "same-epoch historical ciphertext must remain withheld"
    );

    let (source_repeat, receiver_repeat) = contact_test_pair(
        receiver_store.clone(),
        services.other.clone(),
        source_store.clone(),
        services.member.clone(),
    )
    .await;
    assert_eq!(source_repeat.offered, 0);
    assert_eq!(receiver_repeat.fetched, 0);

    drop(source_store);
    drop(receiver_store);
    fs::remove_dir_all(source_state).expect("source cleanup");
    fs::remove_dir_all(receiver_state).expect("receiver cleanup");
}

#[test]
fn protected_emission_snapshot_rejects_zero_and_mid_contact_change() {
    let mut observed = None;
    assert!(observe_remote_emission_policy(&mut observed, FrameEmissionPolicy::Normal, 0).is_err());
    let captured = observe_remote_emission_policy(
        &mut observed,
        FrameEmissionPolicy::AtLeast(Priority::Immediate),
        7,
    )
    .expect("capture protected policy");
    assert_eq!(captured.revision, 7);
    assert!(
        observe_remote_emission_policy(
            &mut observed,
            FrameEmissionPolicy::AtLeast(Priority::Immediate),
            8,
        )
        .is_err()
    );

    let live = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
    let captured = live.snapshot().expect("local snapshot");
    let guard = ContactEmissionGuard {
        live: live.clone(),
        captured,
        custody_clock: NodeCustodyClock::injected([0x82; 16], 0, 0),
    };
    live.update(EventEmissionPolicy::ReceiveOnly)
        .expect("mid-contact update");
    assert!(matches!(
        guard.require_response(&Frame::ControlObject {
            id: ControlTransferId::new([0x83; 32]),
            bytes: vec![1],
        }),
        Err(NodeError::EmissionPolicyChanged)
    ));
    let receive_only = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::ReceiveOnly));
    let guard = ContactEmissionGuard {
        captured: receive_only.snapshot().expect("receive-only snapshot"),
        live: receive_only,
        custody_clock: NodeCustodyClock::injected([0x84; 16], 0, 0),
    };
    assert!(
        guard
            .require_response(&Frame::ControlObject {
                id: ControlTransferId::new([0x85; 32]),
                bytes: vec![1],
            })
            .is_err()
    );
}
