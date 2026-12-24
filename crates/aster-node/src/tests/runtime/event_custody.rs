use super::*;

fn legacy_event_offer() -> TransferProfileOfferV1 {
    TransferProfileOfferV1::from_lanes(vec![
        (LaneId::EventBridge, vec![TransferProfileId::LegacyV6]),
        (LaneId::Record, vec![TransferProfileId::LegacyV6]),
        (LaneId::State, vec![TransferProfileId::LegacyV6]),
        (LaneId::Event, vec![TransferProfileId::LegacyV6]),
    ])
}

async fn with_test_transfer_profile_offer<F>(offer: TransferProfileOfferV1, future: F) -> F::Output
where
    F: std::future::Future,
{
    TEST_TRANSFER_PROFILE_OFFER
        .scope(std::cell::RefCell::new(Some(offer)), future)
        .await
}

#[tokio::test]
async fn receive_only_v7_accepts_blind_pages_without_disclosing_local_objects() {
    let carry_scope = Scope::new("test/selected-control/carry").expect("Carry scope");
    let services =
        control_test_services_with_additional_scope([0xa7; 32], Some(carry_scope.clone()));
    let server_mission = services.member.clone();
    let client_mission = services.other.clone();
    let scope = services.scope.clone();
    let topic = services.topic.clone();
    let server_state = root("receive-only-v3-server");
    let client_state = root("receive-only-v3-client");
    fs::create_dir_all(&server_state).expect("server state");
    fs::create_dir_all(&client_state).expect("client state");
    let authority = server_mission.mission_authority_id();
    let server_store = Arc::new(
        Store::open_for_mission(server_state.join(STORE_FILE), authority).expect("server store"),
    );
    let client_store = Arc::new(
        Store::open_for_mission(client_state.join(STORE_FILE), authority).expect("client store"),
    );
    seed_test_event_subscription(
        &server_store,
        EventSubscriptionMode::Consume,
        &topic,
        &scope,
        b"receive-only-consume",
    );
    seed_test_event_subscription(
        &server_store,
        EventSubscriptionMode::Carry,
        &topic,
        &carry_scope,
        b"receive-only-carry",
    );
    seed_test_event_subscription(
        &client_store,
        EventSubscriptionMode::Consume,
        &topic,
        &scope,
        b"normal-consume",
    );
    let server_clock_id = [0xb1; 16];
    let client_clock_id = [0xb2; 16];
    let mut server_sealer = open_test_sealer(&server_mission);
    let mut authority_sealer = open_test_sealer(&services.authority);
    let local_control = authority_sealer
        .seal_chained_revocation_control(services.excluded.identity(), 1, 1, None)
        .expect("seal harmless local-only control");
    let local_control_id = ControlTransferId::new(
        authority_sealer
            .verify_control(&local_control)
            .expect("verify local-only control")
            .envelope_id(),
    );
    let accepted_control = accept_received_control(
        &server_store,
        &mut server_sealer,
        services.authority.identity(),
        local_control_id,
        &local_control,
    )
    .expect("accept local-only control");
    assert_eq!(accepted_control.activated, 1);
    let local_only = publish_test_custody_event(
        &server_store,
        &mut server_sealer,
        TestCustodyPublication {
            operation: b"server/local-only",
            topic: &topic,
            scope: &scope,
            priority: Priority::Flash,
            ttl_ms: None,
            sample: CustodySample {
                clock_id: server_clock_id,
                tick_ms: 0,
            },
            payload: b"must-not-be-disclosed",
            tombstone: false,
        },
    );
    let mut client_sealer = open_test_sealer(&client_mission);
    let routine = publish_test_custody_event(
        &client_store,
        &mut client_sealer,
        TestCustodyPublication {
            operation: b"client/routine",
            topic: &topic,
            scope: &scope,
            priority: Priority::Routine,
            ttl_ms: None,
            sample: CustodySample {
                clock_id: client_clock_id,
                tick_ms: 0,
            },
            payload: b"below-floor",
            tombstone: false,
        },
    );
    let priority = publish_test_custody_event(
        &client_store,
        &mut client_sealer,
        TestCustodyPublication {
            operation: b"client/priority",
            topic: &topic,
            scope: &scope,
            priority: Priority::Priority,
            ttl_ms: Some(10_000),
            sample: CustodySample {
                clock_id: client_clock_id,
                tick_ms: 0,
            },
            payload: b"priority-finite",
            tombstone: false,
        },
    );
    let immediate = publish_test_custody_event(
        &client_store,
        &mut client_sealer,
        TestCustodyPublication {
            operation: b"client/immediate",
            topic: &topic,
            scope: &scope,
            priority: Priority::Immediate,
            ttl_ms: Some(10_000),
            sample: CustodySample {
                clock_id: client_clock_id,
                tick_ms: 0,
            },
            payload: b"immediate-finite",
            tombstone: false,
        },
    );
    let carried = publish_test_custody_event(
        &client_store,
        &mut client_sealer,
        TestCustodyPublication {
            operation: b"client/carried",
            topic: &topic,
            scope: &carry_scope,
            priority: Priority::Flash,
            ttl_ms: Some(10_000),
            sample: CustodySample {
                clock_id: client_clock_id,
                tick_ms: 0,
            },
            payload: b"blind-finite-carry",
            tombstone: false,
        },
    );
    let server_policy = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::ReceiveOnly));
    let client_policy = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::at_least(
        Priority::Priority,
    )));
    let (client_receipt, server_receipt) = contact_test_pair_with_forwarding(
        TestForwardingNode {
            store: server_store.clone(),
            mission: server_mission.clone(),
            policy: server_policy.clone(),
            clock: NodeCustodyClock::injected(server_clock_id, 1, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
        TestForwardingNode {
            store: client_store.clone(),
            mission: client_mission.clone(),
            policy: client_policy.clone(),
            clock: NodeCustodyClock::injected(client_clock_id, 1, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
    )
    .await;

    assert_eq!(client_receipt.offered, 3, "only eligible priorities push");
    assert_eq!(server_receipt.fetched, 3);
    assert_eq!(server_receipt.inserted, 3);
    assert_eq!(server_receipt.offered, 0);
    assert_eq!(server_receipt.controls_offered, 0);
    assert_eq!(client_receipt.event_uni_turns_sent, 1);
    assert_eq!(client_receipt.event_pages_sent, 1);
    assert_eq!(client_receipt.event_page_entries_sent, 3);
    assert_eq!(client_receipt.receiptful_event_offers, 0);
    assert_eq!(server_receipt.event_uni_turns_received, 1);
    assert_eq!(server_receipt.event_pages_received, 1);
    assert_eq!(server_receipt.event_page_entries_received, 3);
    assert_eq!(server_receipt.event_page_inserts, 3);
    assert_eq!(server_receipt.event_page_duplicates, 0);
    assert_eq!(server_receipt.receiptful_event_offers, 0);
    assert_eq!(
        server_store
            .control_stats()
            .expect("server controls")
            .controls,
        1
    );
    assert_eq!(
        client_store
            .control_stats()
            .expect("client controls")
            .controls,
        0
    );
    assert!(
        client_store
            .get_event(local_only.transfer_id)
            .expect("client local-only lookup")
            .is_none(),
        "receive-only responder disclosed a local Event"
    );
    assert!(
        server_store
            .get_event(routine.transfer_id)
            .expect("below-floor lookup")
            .is_none(),
        "AtLeast transmitted a below-floor Event"
    );
    let received_immediate = server_store
        .get_event(immediate.transfer_id)
        .expect("immediate lookup")
        .expect("immediate received");
    let received_priority = server_store
        .get_event(priority.transfer_id)
        .expect("priority lookup")
        .expect("priority received");
    let server_control_policy = server_store
        .control_policy_snapshot()
        .expect("server policy for carried Event");
    assert!(matches!(
        server_store
            .get_transfer_with_policy(&server_control_policy, carried.transfer_id)
            .expect("blind Carry exact lookup"),
        Some(StoredEventTransfer::RouteCached(_))
    ));
    assert!(
        received_immediate.acceptance_marker < received_priority.acceptance_marker,
        "source-authenticated priority must override publication/FIFO order"
    );

    let (repeat_client, repeat_server) = contact_test_pair_with_forwarding(
        TestForwardingNode {
            store: server_store.clone(),
            mission: server_mission.clone(),
            policy: server_policy.clone(),
            clock: NodeCustodyClock::injected(server_clock_id, 2, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
        TestForwardingNode {
            store: client_store.clone(),
            mission: client_mission.clone(),
            policy: client_policy.clone(),
            clock: NodeCustodyClock::injected(client_clock_id, 2, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
    )
    .await;
    assert_eq!(
        repeat_client.offered, 3,
        "receipt-free blind scheduling must not retain peer receipt state"
    );
    assert_eq!(repeat_client.event_pages_sent, 1);
    assert_eq!(repeat_client.event_page_entries_sent, 3);
    assert_eq!(repeat_client.receiptful_event_offers, 0);
    assert_eq!(repeat_server.fetched, 3);
    assert_eq!(repeat_server.inserted, 0);
    assert_eq!(repeat_server.event_pages_received, 1);
    assert_eq!(repeat_server.event_page_inserts, 0);
    assert_eq!(repeat_server.event_page_duplicates, 3);
    assert_eq!(repeat_server.receiptful_event_offers, 0);

    // The selector contents stay mode-hidden when Carry becomes Consume,
    // but the protected opaque revision changes. Reopen both stores to
    // prove the blind route-only transfer can be promoted after the
    // protected selector revision changes. Receipt-free V7 intentionally
    // keeps no sender-side peer receipt, so later contacts remain
    // idempotent duplicate deliveries.
    drop(server_store);
    drop(client_store);
    let server_store = Arc::new(
        Store::open_for_mission(server_state.join(STORE_FILE), authority)
            .expect("reopen receive-only server"),
    );
    let client_store = Arc::new(
        Store::open_for_mission(client_state.join(STORE_FILE), authority)
            .expect("reopen normal client"),
    );
    let prior_selector_revision = server_store
        .event_replication_policy_snapshot()
        .expect("Carry selector policy")
        .selector_revision();
    seed_test_event_subscription(
        &server_store,
        EventSubscriptionMode::Consume,
        &topic,
        &carry_scope,
        b"receive-only-carry-to-consume",
    );
    let consume_selector_revision = server_store
        .event_replication_policy_snapshot()
        .expect("Consume selector policy")
        .selector_revision();
    assert_eq!(consume_selector_revision, prior_selector_revision + 1);
    client_policy
        .update(EventEmissionPolicy::at_least(Priority::Flash))
        .expect("narrow promotion contact to the carried transfer");

    let (promotion_client, promotion_server) = contact_test_pair_with_forwarding(
        TestForwardingNode {
            store: server_store.clone(),
            mission: server_mission.clone(),
            policy: server_policy.clone(),
            clock: NodeCustodyClock::injected(server_clock_id, 3, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
        TestForwardingNode {
            store: client_store.clone(),
            mission: client_mission.clone(),
            policy: client_policy.clone(),
            clock: NodeCustodyClock::injected(client_clock_id, 3, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
    )
    .await;
    assert_eq!(promotion_client.offered, 1);
    assert_eq!(promotion_server.fetched, 1);
    let promoted_policy = server_store
        .control_policy_snapshot()
        .expect("promoted server policy");
    assert!(matches!(
        server_store
            .get_transfer_with_policy(&promoted_policy, carried.transfer_id)
            .expect("promoted blind Carry lookup"),
        Some(StoredEventTransfer::Accepted(_))
    ));

    let (promoted_repeat_client, promoted_repeat_server) = contact_test_pair_with_forwarding(
        TestForwardingNode {
            store: server_store.clone(),
            mission: server_mission.clone(),
            policy: server_policy.clone(),
            clock: NodeCustodyClock::injected(server_clock_id, 4, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
        TestForwardingNode {
            store: client_store.clone(),
            mission: client_mission.clone(),
            policy: client_policy,
            clock: NodeCustodyClock::injected(client_clock_id, 4, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
    )
    .await;
    assert_eq!(promoted_repeat_client.offered, 1);
    assert_eq!(promoted_repeat_client.event_pages_sent, 1);
    assert_eq!(promoted_repeat_client.receiptful_event_offers, 0);
    assert_eq!(promoted_repeat_server.fetched, 1);
    assert_eq!(promoted_repeat_server.inserted, 0);
    assert_eq!(promoted_repeat_server.event_page_duplicates, 1);

    let (endpoint_owner, endpoint) = bind_owned_direct_test_endpoint().await;
    let snapshot = server_policy.snapshot().expect("receive-only snapshot");
    let attempted_clock = NodeCustodyClock::injected(server_clock_id, 2, 0);
    let event_route_cache = test_event_route_cache(&server_store, &server_mission);
    let error = sync_once_with_forwarding(
        &endpoint,
        OutboundContact {
            store: server_store.clone(),
            mission: server_mission,
            peer: expected_peer(0xcafe, 65_000).into(),
            #[cfg(feature = "nearby-discovery")]
            automatic_admission: None,
            policy_lock: Arc::new(RwLock::new(())),
            emission_policy: server_policy,
            emission_snapshot: snapshot,
            custody_clock: attempted_clock,
            event_route_cache,
            event_bridge: None,
            mutable_interests: MutableSourceInterests::default(),
            controlled_relay: None,
        },
    )
    .await
    .expect_err("receive-only node must not initiate contact");
    assert!(matches!(error, NodeError::Protocol(message) if message.contains("cannot initiate")));
    endpoint_owner
        .shutdown()
        .await
        .expect("endpoint owner shutdown");
    drop(server_store);
    drop(client_store);
    fs::remove_dir_all(server_state).expect("server cleanup");
    fs::remove_dir_all(client_state).expect("client cleanup");
}

#[tokio::test]
async fn receive_only_v7_blind_pages_cover_both_identity_orders_without_settlement_state() {
    let mut selected: [Option<ControlTestServices>; 2] = [None, None];
    for seed in 1u8..=u8::MAX {
        let services = control_test_services([seed; 32]);
        let order = usize::from(services.member.identity() > services.other.identity());
        if selected[order].is_none() {
            selected[order] = Some(services);
        }
        if selected.iter().all(Option::is_some) {
            break;
        }
    }
    let selected = selected.map(|services| services.expect("both mission identity orders"));

    for (order, services) in selected.into_iter().enumerate() {
        assert_eq!(
            usize::from(services.member.identity() > services.other.identity()),
            order
        );
        let server_state = root(&format!("receive-only-v7-order-{order}-server"));
        let client_state = root(&format!("receive-only-v7-order-{order}-client"));
        fs::create_dir_all(&server_state).expect("server state");
        fs::create_dir_all(&client_state).expect("client state");
        let authority = services.member.mission_authority_id();
        let server_store = Arc::new(
            Store::open_for_mission(server_state.join(STORE_FILE), authority)
                .expect("server store"),
        );
        let client_path = client_state.join(STORE_FILE);
        let client_store =
            Arc::new(Store::open_for_mission(&client_path, authority).expect("client store"));
        seed_test_event_subscription(
            &server_store,
            EventSubscriptionMode::Consume,
            &services.topic,
            &services.scope,
            format!("receive-only-order-{order}").as_bytes(),
        );
        let mut server_sealer = open_test_sealer(&services.member);
        let local_only = publish_test_epoch_one_event(
            &server_store,
            &mut server_sealer,
            &services.topic,
            &services.scope,
            format!("server-local-{order}").as_bytes(),
        );
        let client_clock_id = [0xc0 + order as u8; 16];
        let mut client_sealer = open_test_sealer(&services.other);
        let inbound = publish_test_custody_event(
            &client_store,
            &mut client_sealer,
            TestCustodyPublication {
                operation: format!("receive-only/order/{order}").as_bytes(),
                topic: &services.topic,
                scope: &services.scope,
                priority: Priority::Immediate,
                ttl_ms: Some(600_000),
                sample: CustodySample {
                    clock_id: client_clock_id,
                    tick_ms: 0,
                },
                payload: format!("blind-order-{order}").as_bytes(),
                tombstone: false,
            },
        );
        let server_policy = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::ReceiveOnly));
        let client_policy = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));

        for (contact, expected_inserts) in [(0, 1), (1, 0)] {
            let (client_receipt, server_receipt) = contact_test_pair_with_forwarding(
                TestForwardingNode {
                    store: server_store.clone(),
                    mission: services.member.clone(),
                    policy: server_policy.clone(),
                    clock: NodeCustodyClock::injected([0xd0 + order as u8; 16], contact, 0),
                    reconciliation_exchanges_before_defer: None,
                    preopen_custody_races: Vec::new(),
                },
                TestForwardingNode {
                    store: client_store.clone(),
                    mission: services.other.clone(),
                    policy: client_policy.clone(),
                    clock: NodeCustodyClock::injected(client_clock_id, contact, 0),
                    reconciliation_exchanges_before_defer: None,
                    preopen_custody_races: Vec::new(),
                },
            )
            .await;
            assert_eq!(client_receipt.event_pages_sent, 1, "order {order}");
            assert_eq!(client_receipt.event_page_entries_sent, 1, "order {order}");
            assert_eq!(client_receipt.receiptful_event_offers, 0, "order {order}");
            assert_eq!(server_receipt.event_pages_received, 1, "order {order}");
            assert_eq!(
                server_receipt.event_page_inserts, expected_inserts,
                "order {order}"
            );
            assert_eq!(
                server_receipt.event_page_duplicates,
                1 - expected_inserts,
                "order {order}"
            );
            assert_eq!(server_receipt.offered, 0, "order {order}");
        }
        assert!(
            server_store
                .get_event(inbound.transfer_id)
                .expect("blind inbound lookup")
                .is_some()
        );
        assert!(
            client_store
                .get_event(local_only)
                .expect("local disclosure lookup")
                .is_none()
        );

        drop(client_store);
        let sender_custody = Store::inspect_existing(&client_path)
            .expect("blind sender custody inspection")
            .custody_stats;
        assert_eq!(sender_custody.transfer_leases, 0, "order {order}");
        assert_eq!(sender_custody.peer_receipts, 0, "order {order}");
        assert_eq!(sender_custody.retries, 0, "order {order}");
        drop(server_store);
        fs::remove_dir_all(server_state).expect("server cleanup");
        fs::remove_dir_all(client_state).expect("client cleanup");
    }
}

#[tokio::test]
async fn v7_event_page_final_send_overrun_leaks_no_entry_to_the_peer() {
    let services = control_test_services([0x6f; 32]);
    let server_state = root("v7-final-send-overrun-server");
    let client_state = root("v7-final-send-overrun-client");
    fs::create_dir_all(&server_state).expect("server state");
    fs::create_dir_all(&client_state).expect("client state");
    let server_store = Arc::new(
        Store::open_for_mission(
            server_state.join(STORE_FILE),
            services.member.mission_authority_id(),
        )
        .expect("server store"),
    );
    let client_path = client_state.join(STORE_FILE);
    let client_store = Arc::new(
        Store::open_for_mission(&client_path, services.other.mission_authority_id())
            .expect("client store"),
    );
    seed_test_event_subscription(
        &server_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"overrun-consume",
    );
    let clock_id = [0x70; 16];
    let mut client_sealer = open_test_sealer(&services.other);
    let source = publish_test_custody_event(
        &client_store,
        &mut client_sealer,
        TestCustodyPublication {
            operation: b"overrun/source",
            topic: &services.topic,
            scope: &services.scope,
            priority: Priority::Immediate,
            ttl_ms: Some(10_000_000),
            sample: CustodySample {
                clock_id,
                tick_ms: 0,
            },
            payload: b"must-not-reach-peer",
            tombstone: false,
        },
    );
    let authorization_count = Arc::new(AtomicU64::new(0));
    let (client, server) = contact_test_pair_with_forwarding_results(
        TestForwardingNode {
            store: server_store.clone(),
            mission: services.member.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::ReceiveOnly)),
            clock: NodeCustodyClock::injected([0x71; 16], 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
        TestForwardingNode {
            store: client_store.clone(),
            mission: services.other.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected(clock_id, 0, MAX_CUSTODY_FINALIZATION_CHARGE_MS + 1),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: vec![TestCustodyPreopenRace::CountAuthorizations {
                transfer_id: source.transfer_id,
                count: authorization_count.clone(),
            }],
        },
    )
    .await;
    let client_error = client.expect_err("carrier-adjacent custody check must reject overrun");
    assert!(
        matches!(client_error, NodeError::Protocol(message) if message.contains(
            "finalization exceeded its authenticated age charge"
        ))
    );
    assert_eq!(
        authorization_count.load(Ordering::Relaxed),
        1,
        "one carrier-adjacent durable authorization must guard each offer"
    );
    if let Ok(completed) = server {
        assert_eq!(completed.receipt.inserted, 0);
        assert_eq!(completed.receipt.fetched, 0);
        assert_eq!(completed.receipt.event_page_entries_received, 0);
        assert_eq!(completed.receipt.receiptful_event_offers, 0);
    }
    assert!(
        server_store
            .get_event(source.transfer_id)
            .expect("peer Event lookup")
            .is_none(),
        "carrier-adjacent rejection must occur before any page entry reaches the peer"
    );
    drop(server_store);
    drop(client_store);
    let custody = Store::inspect_existing(&client_path)
        .expect("overrun source custody inspection")
        .custody_stats;
    assert_eq!(custody.transfer_leases, 0);
    assert_eq!(custody.peer_receipts, 0);
    assert_eq!(custody.retries, 0);
    fs::remove_dir_all(server_state).expect("server cleanup");
    fs::remove_dir_all(client_state).expect("client cleanup");
}

#[tokio::test]
async fn v3_final_send_rejects_committed_custody_policy_change_and_releases_lease() {
    let services = control_test_services([0x7c; 32]);
    let server_state = root("v3-final-custody-policy-server");
    let client_state = root("v3-final-custody-policy-client");
    fs::create_dir_all(&server_state).expect("server state");
    fs::create_dir_all(&client_state).expect("client state");
    let client_path = client_state.join(STORE_FILE);
    let server_store = Arc::new(
        Store::open_for_mission(
            server_state.join(STORE_FILE),
            services.member.mission_authority_id(),
        )
        .expect("server store"),
    );
    let client_store = Arc::new(
        Store::open_for_mission(&client_path, services.other.mission_authority_id())
            .expect("client store"),
    );
    seed_test_event_subscription(
        &server_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"final-custody-policy-consume",
    );
    let clock_id = [0x7d; 16];
    let mut client_sealer = open_test_sealer(&services.other);
    let source = publish_test_custody_event(
        &client_store,
        &mut client_sealer,
        TestCustodyPublication {
            operation: b"final-custody-policy/source",
            topic: &services.topic,
            scope: &services.scope,
            priority: Priority::Immediate,
            ttl_ms: Some(10_000_000),
            sample: CustodySample {
                clock_id,
                tick_ms: 0,
            },
            payload: b"custody-policy-change-must-not-reach-peer",
            tombstone: false,
        },
    );
    let policy_before = client_store
        .custody_policy_revision()
        .expect("custody policy before contact");
    let authorization_count = Arc::new(AtomicU64::new(0));
    let (client, server) = with_test_semantic_version(
        SEMANTIC_PROTOCOL_V8,
        Box::pin(with_test_transfer_profile_offer(
            legacy_event_offer(),
            contact_test_pair_with_forwarding_results(
                TestForwardingNode {
                    store: server_store.clone(),
                    mission: services.member.clone(),
                    policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::ReceiveOnly)),
                    clock: NodeCustodyClock::injected([0x7e; 16], 0, 0),
                    reconciliation_exchanges_before_defer: None,
                    preopen_custody_races: Vec::new(),
                },
                TestForwardingNode {
                    store: client_store.clone(),
                    mission: services.other.clone(),
                    policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
                    clock: NodeCustodyClock::injected(clock_id, 0, 0),
                    reconciliation_exchanges_before_defer: None,
                    preopen_custody_races: vec![
                        TestCustodyPreopenRace::FinalCustodyPolicyChange,
                        TestCustodyPreopenRace::CountAuthorizations {
                            transfer_id: source.transfer_id,
                            count: authorization_count.clone(),
                        },
                    ],
                },
            ),
        )),
    )
    .await;
    assert!(matches!(
        client.expect_err("final durable policy change must reject the send"),
        NodeError::Store(StoreError::Custody(CustodyStoreError::PolicyChanged))
    ));
    assert_eq!(authorization_count.load(Ordering::Relaxed), 1);
    assert!(
        client_store
            .custody_policy_revision()
            .expect("custody policy after contact")
            > policy_before,
        "the final-send hook must commit its policy change before authorization"
    );
    if let Ok(completed) = server {
        assert_eq!(completed.receipt.inserted, 0);
        assert_eq!(completed.receipt.fetched, 0);
    }
    assert!(
        server_store
            .get_event(source.transfer_id)
            .expect("peer Event lookup")
            .is_none(),
        "the committed policy race must reject before any OfferV3 byte reaches the peer"
    );
    drop(server_store);
    drop(client_store);
    assert_eq!(
        Store::inspect_existing(&client_path)
            .expect("inspect source after rejected final send")
            .custody_stats
            .transfer_leases,
        0,
        "the rejected final send must release its durable transfer lease"
    );
    fs::remove_dir_all(server_state).expect("server cleanup");
    fs::remove_dir_all(client_state).expect("client cleanup");
}

#[tokio::test]
async fn v3_offer_build_completes_while_unrelated_writer_is_held() {
    let services = control_test_services([0x6a; 32]);
    let server_state = root("v3-offer-build-writer-hold-server");
    let client_state = root("v3-offer-build-writer-hold-client");
    fs::create_dir_all(&server_state).expect("server state");
    fs::create_dir_all(&client_state).expect("client state");
    let server_store = Arc::new(
        Store::open_for_mission(
            server_state.join(STORE_FILE),
            services.member.mission_authority_id(),
        )
        .expect("server store"),
    );
    let client_store = Arc::new(
        Store::open_for_mission(
            client_state.join(STORE_FILE),
            services.other.mission_authority_id(),
        )
        .expect("client store"),
    );
    seed_test_event_subscription(
        &server_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"writer-hold-consume",
    );
    let clock_id = [0x6b; 16];
    let mut client_sealer = open_test_sealer(&services.other);
    let source = publish_test_custody_event(
        &client_store,
        &mut client_sealer,
        TestCustodyPublication {
            operation: b"writer-hold/source",
            topic: &services.topic,
            scope: &services.scope,
            priority: Priority::Immediate,
            ttl_ms: Some(10_000_000),
            sample: CustodySample {
                clock_id,
                tick_ms: 0,
            },
            payload: b"offer-build-does-not-need-a-store-writer",
            tombstone: false,
        },
    );
    let writer_hold = Arc::new(TestCustodyWriterHold::new());
    let authorization_count = Arc::new(AtomicU64::new(0));
    let (client, server) = with_test_semantic_version(
        SEMANTIC_PROTOCOL_V8,
        Box::pin(with_test_transfer_profile_offer(
            legacy_event_offer(),
            contact_test_pair_with_forwarding_results(
                TestForwardingNode {
                    store: server_store.clone(),
                    mission: services.member.clone(),
                    policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::ReceiveOnly)),
                    clock: NodeCustodyClock::injected([0x6c; 16], 0, 0),
                    reconciliation_exchanges_before_defer: None,
                    preopen_custody_races: Vec::new(),
                },
                TestForwardingNode {
                    store: client_store.clone(),
                    mission: services.other.clone(),
                    policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
                    clock: NodeCustodyClock::injected(clock_id, 0, 0),
                    reconciliation_exchanges_before_defer: None,
                    preopen_custody_races: vec![
                        TestCustodyPreopenRace::HoldWriterAfterLease {
                            transfer_id: source.transfer_id,
                            state: writer_hold.clone(),
                        },
                        TestCustodyPreopenRace::CountAuthorizations {
                            transfer_id: source.transfer_id,
                            count: authorization_count.clone(),
                        },
                    ],
                },
            ),
        )),
    )
    .await;
    let client = client.expect("client contact completes after releasing the writer");
    let server = server.expect("server contact receives the offer");
    assert_eq!(client.receipt.offered, 1);
    assert_eq!(server.receipt.fetched, 1);
    assert!(
        writer_hold.offer_built_while_held.load(Ordering::SeqCst),
        "the authenticated offer must be fully built without acquiring a second writer"
    );
    assert!(!writer_hold.writer_held.load(Ordering::SeqCst));
    assert_eq!(authorization_count.load(Ordering::Relaxed), 1);
    assert!(
        server_store
            .get_event(source.transfer_id)
            .expect("peer Event lookup")
            .is_some()
    );
    drop(server_store);
    drop(client_store);
    fs::remove_dir_all(server_state).expect("server cleanup");
    fs::remove_dir_all(client_state).expect("client cleanup");
}

#[tokio::test]
async fn v7_event_page_rejects_true_post_batch_overrun_for_every_custody_entry() {
    let services = control_test_services([0x6e; 32]);
    let receiver_state = root("v7-page-final-sample-receiver");
    let source_state = root("v7-page-final-sample-source");
    fs::create_dir_all(&receiver_state).expect("receiver state");
    fs::create_dir_all(&source_state).expect("source state");
    let receiver_store = Arc::new(
        Store::open_for_mission(
            receiver_state.join(STORE_FILE),
            services.member.mission_authority_id(),
        )
        .expect("receiver store"),
    );
    let source_path = source_state.join(STORE_FILE);
    let source_store = Arc::new(
        Store::open_for_mission(&source_path, services.other.mission_authority_id())
            .expect("source store"),
    );
    seed_test_event_subscription(
        &receiver_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"page-final-sample-consume",
    );
    let clock_id = [0x6d; 16];
    let mut source_sealer = open_test_sealer(&services.other);
    let short = publish_test_custody_event(
        &source_store,
        &mut source_sealer,
        TestCustodyPublication {
            operation: b"page-final-sample/short",
            topic: &services.topic,
            scope: &services.scope,
            priority: Priority::Immediate,
            ttl_ms: Some(10_000_000),
            sample: CustodySample {
                clock_id,
                tick_ms: 0,
            },
            payload: b"short",
            tombstone: false,
        },
    );
    let large_payload = vec![0x5a; 4 * 1_024];
    let large = publish_test_custody_event(
        &source_store,
        &mut source_sealer,
        TestCustodyPublication {
            operation: b"page-final-sample/large",
            topic: &services.topic,
            scope: &services.scope,
            priority: Priority::Immediate,
            ttl_ms: Some(10_000_000),
            sample: CustodySample {
                clock_id,
                tick_ms: 0,
            },
            payload: &large_payload,
            tombstone: false,
        },
    );
    let short_charge =
        custody_finalization_charge_ms(short.sealed.len() as u64).expect("short charge");
    let delay_ms = short_charge + 1;
    assert!(
        custody_finalization_charge_ms(large.sealed.len() as u64).expect("large charge") > delay_ms
    );

    let (source, receiver) = contact_test_pair_with_forwarding_results(
        TestForwardingNode {
            store: receiver_store.clone(),
            mission: services.member.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::ReceiveOnly)),
            clock: NodeCustodyClock::injected([0x6c; 16], 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
        TestForwardingNode {
            store: source_store.clone(),
            mission: services.other.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected(clock_id, 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: vec![TestCustodyPreopenRace::EventPageFinalPostBatchDelayMs(
                delay_ms,
            )],
        },
    )
    .await;
    let source_error = source.expect_err("page-wide final sample must reject the early entry");
    assert!(
        matches!(source_error, NodeError::Protocol(message) if message.contains(
            "finalization exceeded its authenticated age charge"
        ))
    );
    if let Ok(completed) = receiver {
        assert_eq!(completed.receipt.inserted, 0);
        assert_eq!(completed.receipt.event_page_entries_received, 0);
    }
    for transfer_id in [short.transfer_id, large.transfer_id] {
        assert!(
            receiver_store
                .get_event(transfer_id)
                .expect("receiver Event lookup")
                .is_none(),
            "the rejected page must not leak any entry"
        );
    }
    drop(receiver_store);
    drop(source_store);
    let custody = Store::inspect_existing(&source_path)
        .expect("source custody inspection")
        .custody_stats;
    assert_eq!(custody.transfer_leases, 0);
    assert_eq!(custody.peer_receipts, 0);
    assert_eq!(custody.retries, 0);
    fs::remove_dir_all(receiver_state).expect("receiver cleanup");
    fs::remove_dir_all(source_state).expect("source cleanup");
}

#[tokio::test]
async fn v3_final_send_rechecks_policy_after_durable_authorization() {
    let services = control_test_services([0x79; 32]);
    let server_state = root("v3-final-send-policy-server");
    let client_state = root("v3-final-send-policy-client");
    fs::create_dir_all(&server_state).expect("server state");
    fs::create_dir_all(&client_state).expect("client state");
    let server_store = Arc::new(
        Store::open_for_mission(
            server_state.join(STORE_FILE),
            services.member.mission_authority_id(),
        )
        .expect("server store"),
    );
    let client_store = Arc::new(
        Store::open_for_mission(
            client_state.join(STORE_FILE),
            services.other.mission_authority_id(),
        )
        .expect("client store"),
    );
    seed_test_event_subscription(
        &server_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"final-policy-consume",
    );
    let clock_id = [0x7a; 16];
    let mut client_sealer = open_test_sealer(&services.other);
    let source = publish_test_custody_event(
        &client_store,
        &mut client_sealer,
        TestCustodyPublication {
            operation: b"final-policy/source",
            topic: &services.topic,
            scope: &services.scope,
            priority: Priority::Immediate,
            ttl_ms: Some(10_000_000),
            sample: CustodySample {
                clock_id,
                tick_ms: 0,
            },
            payload: b"policy-change-must-not-reach-peer",
            tombstone: false,
        },
    );
    let client_policy = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
    let (client, server) = contact_test_pair_with_forwarding_results(
        TestForwardingNode {
            store: server_store.clone(),
            mission: services.member.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::ReceiveOnly)),
            clock: NodeCustodyClock::injected([0x7b; 16], 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
        TestForwardingNode {
            store: client_store.clone(),
            mission: services.other.clone(),
            policy: client_policy.clone(),
            clock: NodeCustodyClock::injected(clock_id, 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: vec![TestCustodyPreopenRace::FinalPolicyChange],
        },
    )
    .await;
    assert!(matches!(
        client.expect_err("final emission revision change must reject the send"),
        NodeError::EmissionPolicyChanged
    ));
    if let Ok(completed) = server {
        assert_eq!(completed.receipt.inserted, 0);
        assert_eq!(completed.receipt.fetched, 0);
    }
    assert_eq!(
        client_policy.snapshot().expect("changed policy").policy,
        EventEmissionPolicy::ReceiveOnly
    );
    assert!(
        server_store
            .get_event(source.transfer_id)
            .expect("peer Event lookup")
            .is_none(),
        "the final revision check must reject before any OfferV3 byte reaches the peer"
    );
    drop(server_store);
    drop(client_store);
    fs::remove_dir_all(server_state).expect("server cleanup");
    fs::remove_dir_all(client_state).expect("client cleanup");
}

#[tokio::test]
async fn v3_event_lane_defer_closes_inventory_reverse_and_second_lane_cleanly() {
    let services = control_test_services([0x72; 32]);
    let server_state = root("v3-lane-defer-server");
    let client_state = root("v3-lane-defer-client");
    fs::create_dir_all(&server_state).expect("server state");
    fs::create_dir_all(&client_state).expect("client state");
    let server_store = Arc::new(
        Store::open_for_mission(
            server_state.join(STORE_FILE),
            services.member.mission_authority_id(),
        )
        .expect("server store"),
    );
    let client_store = Arc::new(
        Store::open_for_mission(
            client_state.join(STORE_FILE),
            services.other.mission_authority_id(),
        )
        .expect("client store"),
    );
    seed_test_event_subscription(
        &server_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"defer-server",
    );
    seed_test_event_subscription(
        &client_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"defer-client",
    );
    let server_policy = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
    let client_policy = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
    let server_clock = NodeCustodyClock::injected([0x73; 16], 0, 0);
    let client_clock = NodeCustodyClock::injected([0x74; 16], 0, 0);

    for (server_defer, client_defer, phase) in [
        (None, Some(1), "inventory"),
        (Some(1), None, "reverse"),
        (None, Some(2), "second-lane"),
    ] {
        let (client, server) = contact_test_pair_with_forwarding_results(
            TestForwardingNode {
                store: server_store.clone(),
                mission: services.member.clone(),
                policy: server_policy.clone(),
                clock: server_clock.clone(),
                reconciliation_exchanges_before_defer: server_defer,
                preopen_custody_races: Vec::new(),
            },
            TestForwardingNode {
                store: client_store.clone(),
                mission: services.other.clone(),
                policy: client_policy.clone(),
                clock: client_clock.clone(),
                reconciliation_exchanges_before_defer: client_defer,
                preopen_custody_races: Vec::new(),
            },
        )
        .await;
        let client = client.unwrap_or_else(|error| panic!("{phase} client defer: {error}"));
        let server = server.unwrap_or_else(|error| panic!("{phase} server defer: {error}"));
        assert_eq!(client.receipt.deferred_event_lanes, 1, "{phase}");
        assert_eq!(server.receipt.deferred_event_lanes, 1, "{phase}");
        assert!(client.receipt.remaining >= 1, "{phase}");
        assert!(server.receipt.remaining >= 1, "{phase}");
        assert_eq!(contact_status(&client.receipt), "partial", "{phase}");
        assert_eq!(contact_status(&server.receipt), "partial", "{phase}");
    }

    drop(server_store);
    drop(client_store);
    fs::remove_dir_all(server_state).expect("server cleanup");
    fs::remove_dir_all(client_state).expect("client cleanup");
}

#[tokio::test]
async fn v3_preopen_stale_work_skips_and_later_durable_offer_stays_synchronized() {
    let services = control_test_services([0x75; 32]);
    let server_state = root("v3-preopen-skip-server");
    let client_state = root("v3-preopen-skip-client");
    fs::create_dir_all(&server_state).expect("server state");
    fs::create_dir_all(&client_state).expect("client state");
    let server_store = Arc::new(
        Store::open_for_mission(
            server_state.join(STORE_FILE),
            services.member.mission_authority_id(),
        )
        .expect("server store"),
    );
    let client_store = Arc::new(
        Store::open_for_mission(
            client_state.join(STORE_FILE),
            services.other.mission_authority_id(),
        )
        .expect("client store"),
    );
    seed_test_event_subscription(
        &server_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"skip-consume",
    );
    let clock_id = [0x76; 16];
    let mut sealer = open_test_sealer(&services.other);
    let expired = publish_test_custody_event(
        &client_store,
        &mut sealer,
        TestCustodyPublication {
            operation: b"skip/expired",
            topic: &services.topic,
            scope: &services.scope,
            priority: Priority::Flash,
            ttl_ms: Some(100),
            sample: CustodySample {
                clock_id,
                tick_ms: 0,
            },
            payload: b"expires-after-schedule",
            tombstone: false,
        },
    );
    let changed = publish_test_custody_event(
        &client_store,
        &mut sealer,
        TestCustodyPublication {
            operation: b"skip/item-changed",
            topic: &services.topic,
            scope: &services.scope,
            priority: Priority::Immediate,
            ttl_ms: None,
            sample: CustodySample {
                clock_id,
                tick_ms: 0,
            },
            payload: b"competing-lease",
            tombstone: false,
        },
    );
    let lease_limited = publish_test_custody_event(
        &client_store,
        &mut sealer,
        TestCustodyPublication {
            operation: b"skip/lease-limit",
            topic: &services.topic,
            scope: &services.scope,
            priority: Priority::Immediate,
            ttl_ms: None,
            sample: CustodySample {
                clock_id,
                tick_ms: 0,
            },
            payload: b"lease-limit",
            tombstone: false,
        },
    );
    let retry_limited = publish_test_custody_event(
        &client_store,
        &mut sealer,
        TestCustodyPublication {
            operation: b"skip/retry-limit",
            topic: &services.topic,
            scope: &services.scope,
            priority: Priority::Priority,
            ttl_ms: None,
            sample: CustodySample {
                clock_id,
                tick_ms: 0,
            },
            payload: b"retry-limit",
            tombstone: false,
        },
    );
    let retry = publish_test_custody_event(
        &client_store,
        &mut sealer,
        TestCustodyPublication {
            operation: b"skip/retry-not-due",
            topic: &services.topic,
            scope: &services.scope,
            priority: Priority::Priority,
            ttl_ms: None,
            sample: CustodySample {
                clock_id,
                tick_ms: 0,
            },
            payload: b"retry-not-due",
            tombstone: false,
        },
    );
    let durable = publish_test_custody_event(
        &client_store,
        &mut sealer,
        TestCustodyPublication {
            operation: b"skip/durable",
            topic: &services.topic,
            scope: &services.scope,
            priority: Priority::Routine,
            ttl_ms: None,
            sample: CustodySample {
                clock_id,
                tick_ms: 0,
            },
            payload: b"durable-success",
            tombstone: false,
        },
    );

    let (client, server) = with_test_semantic_version(
        SEMANTIC_PROTOCOL_V8,
        Box::pin(with_test_transfer_profile_offer(
            legacy_event_offer(),
            contact_test_pair_with_forwarding_results(
                TestForwardingNode {
                    store: server_store.clone(),
                    mission: services.member.clone(),
                    policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::ReceiveOnly)),
                    clock: NodeCustodyClock::injected([0x77; 16], 0, 0),
                    reconciliation_exchanges_before_defer: None,
                    preopen_custody_races: Vec::new(),
                },
                TestForwardingNode {
                    store: client_store.clone(),
                    mission: services.other.clone(),
                    policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
                    clock: NodeCustodyClock::injected(clock_id, 0, 0),
                    reconciliation_exchanges_before_defer: None,
                    preopen_custody_races: vec![
                        TestCustodyPreopenRace::Expire {
                            transfer_id: expired.transfer_id,
                            tick_ms: 100,
                        },
                        TestCustodyPreopenRace::ItemChanged(changed.transfer_id),
                        TestCustodyPreopenRace::LeaseLimitExceeded(lease_limited.transfer_id),
                        TestCustodyPreopenRace::RetryLimitExceeded(retry_limited.transfer_id),
                        TestCustodyPreopenRace::RetryNotDue(retry.transfer_id),
                    ],
                },
            ),
        )),
    )
    .await;
    let (client, server) = match (client, server) {
        (Ok(client), Ok(server)) => (client, server),
        (client, server) => {
            panic!("pre-open skip contact failed: client={client:?}, server={server:?}")
        }
    };
    assert_eq!(client.receipt.offered, 1);
    assert_eq!(client.receipt.remaining, 5);
    assert_eq!(server.receipt.fetched, 1);
    assert_eq!(server.receipt.inserted, 1);
    // The no-disclosure responder cannot enumerate skipped work itself;
    // semantic v3 binds the sender's lane-local report in FinishV3 and the
    // responder echoes it before recording the peer-reported remainder.
    assert_eq!(server.receipt.remaining, 5);
    assert!(
        server_store
            .get_event(durable.transfer_id)
            .expect("durable receiver lookup")
            .is_some()
    );
    for skipped in [
        expired.transfer_id,
        changed.transfer_id,
        lease_limited.transfer_id,
        retry_limited.transfer_id,
        retry.transfer_id,
    ] {
        assert!(
            server_store
                .get_event(skipped)
                .expect("skipped receiver lookup")
                .is_none()
        );
    }

    drop(server_store);
    drop(client_store);
    fs::remove_dir_all(server_state).expect("server cleanup");
    fs::remove_dir_all(client_state).expect("client cleanup");
}

#[tokio::test]
async fn v7_pages_transfer_pure_finite_then_mixed_events_without_receipt_state() {
    let services = control_test_services([0xf1; 32]);
    let source_state = root("v7-finite-mixed-source");
    let receiver_state = root("v7-finite-mixed-receiver");
    fs::create_dir_all(&source_state).expect("source state");
    fs::create_dir_all(&receiver_state).expect("receiver state");
    let authority = services.member.mission_authority_id();
    let source_store = Arc::new(
        Store::open_for_mission(source_state.join(STORE_FILE), authority).expect("source store"),
    );
    let receiver_store = Arc::new(
        Store::open_for_mission(receiver_state.join(STORE_FILE), authority)
            .expect("receiver store"),
    );
    seed_test_event_subscription(
        &receiver_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"v7-finite-mixed-consume",
    );
    let source_clock_id = [0xa1; 16];
    let mut source_sealer = open_test_sealer(&services.member);
    let finite_only = publish_test_custody_event(
        &source_store,
        &mut source_sealer,
        TestCustodyPublication {
            operation: b"v7/finite-only",
            topic: &services.topic,
            scope: &services.scope,
            priority: Priority::Routine,
            ttl_ms: Some(600_000),
            sample: CustodySample {
                clock_id: source_clock_id,
                tick_ms: 0,
            },
            payload: b"finite-only",
            tombstone: false,
        },
    );

    let (finite_receiver, finite_source) = contact_test_pair(
        source_store.clone(),
        services.member.clone(),
        receiver_store.clone(),
        services.other.clone(),
    )
    .await;
    assert_eq!(finite_source.semantic_version, SEMANTIC_PROTOCOL_V9);
    assert_eq!(finite_source.offered, 1);
    assert_eq!(finite_source.event_pages_sent, 1);
    assert_eq!(finite_source.event_page_entries_sent, 1);
    assert_eq!(finite_source.receiptful_event_offers, 0);
    assert_eq!(finite_receiver.fetched, 1);
    assert_eq!(finite_receiver.inserted, 1);
    assert_eq!(finite_receiver.event_pages_received, 1);
    assert_eq!(finite_receiver.event_page_inserts, 1);
    assert_eq!(finite_receiver.receiptful_event_offers, 0);
    assert!(
        receiver_store
            .get_event(finite_only.transfer_id)
            .expect("finite-only receiver lookup")
            .is_some()
    );
    let durable = publish_test_epoch_one_event(
        &source_store,
        &mut source_sealer,
        &services.topic,
        &services.scope,
        b"v7-mixed-durable",
    );
    let finite = publish_test_custody_event(
        &source_store,
        &mut source_sealer,
        TestCustodyPublication {
            operation: b"v7/mixed-finite",
            topic: &services.topic,
            scope: &services.scope,
            priority: Priority::Routine,
            ttl_ms: Some(600_000),
            sample: CustodySample {
                clock_id: source_clock_id,
                tick_ms: 0,
            },
            payload: b"mixed-finite",
            tombstone: false,
        },
    );

    let (mixed_receiver, mixed_source) = contact_test_pair(
        source_store.clone(),
        services.member.clone(),
        receiver_store.clone(),
        services.other.clone(),
    )
    .await;
    assert_eq!(mixed_source.offered, 2);
    assert_eq!(mixed_source.event_pages_sent, 1);
    assert_eq!(mixed_source.event_page_entries_sent, 2);
    assert_eq!(mixed_source.receiptful_event_offers, 0);
    assert_eq!(mixed_receiver.fetched, 2);
    assert_eq!(mixed_receiver.inserted, 2);
    assert_eq!(mixed_receiver.event_pages_received, 1);
    assert_eq!(mixed_receiver.event_page_entries_received, 2);
    assert_eq!(mixed_receiver.event_page_inserts, 2);
    assert_eq!(mixed_receiver.receiptful_event_offers, 0);
    for id in [durable, finite.transfer_id] {
        assert!(
            receiver_store
                .get_event(id)
                .expect("mixed receiver lookup")
                .is_some()
        );
    }
    assert_eq!(
        receiver_store.event_count().expect("receiver Event count"),
        3
    );
    drop(source_store);
    let source_custody = Store::inspect_existing(source_state.join(STORE_FILE))
        .expect("mixed source inspection")
        .custody_stats;
    assert_eq!(source_custody.transfer_leases, 0);
    assert_eq!(source_custody.peer_receipts, 0);
    assert_eq!(source_custody.retries, 0);
    drop(receiver_store);
    fs::remove_dir_all(source_state).expect("source cleanup");
    fs::remove_dir_all(receiver_state).expect("receiver cleanup");
}

#[tokio::test]
async fn v7_pages_authenticate_finite_sources_before_custody_finalization_window() {
    // One full finite page makes the injected source-preparation time exceed
    // each Event's finalization charge; the trailing Event proves that the
    // same ordering holds across a page boundary.
    const EVENT_COUNT: usize = FINITE_EVENT_PAGE_SENDER_TARGET_ENTRIES + 1;

    let services = control_test_services([0xf2; 32]);
    let source_state = root("v7-finite-page-scale-source");
    let receiver_state = root("v7-finite-page-scale-receiver");
    fs::create_dir_all(&source_state).expect("source state");
    fs::create_dir_all(&receiver_state).expect("receiver state");
    let authority = services.member.mission_authority_id();
    let source_store = Arc::new(
        Store::open_for_mission(source_state.join(STORE_FILE), authority).expect("source store"),
    );
    let receiver_store = Arc::new(
        Store::open_for_mission(receiver_state.join(STORE_FILE), authority)
            .expect("receiver store"),
    );
    seed_test_event_subscription(
        &receiver_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"v7-finite-page-scale-consume",
    );
    let source_clock_id = [0xa1; 16];
    let mut source_sealer = open_test_sealer(&services.member);
    for index in 0..EVENT_COUNT {
        let operation = format!("v7/finite-page-scale/{index}");
        publish_test_custody_event(
            &source_store,
            &mut source_sealer,
            TestCustodyPublication {
                operation: operation.as_bytes(),
                topic: &services.topic,
                scope: &services.scope,
                priority: Priority::Routine,
                ttl_ms: Some(600_000),
                sample: CustodySample {
                    clock_id: source_clock_id,
                    tick_ms: 0,
                },
                payload: operation.as_bytes(),
                tombstone: false,
            },
        );
    }

    let (receiver, source) = contact_test_pair_with_forwarding(
        TestForwardingNode {
            store: source_store.clone(),
            mission: services.member.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected(source_clock_id, 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: vec![TestCustodyPreopenRace::EventPageSourcePreparationDelayMs(
                8,
            )],
        },
        TestForwardingNode {
            store: receiver_store.clone(),
            mission: services.other.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected([0xa2; 16], 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
    )
    .await;
    assert_eq!(source.semantic_version, SEMANTIC_PROTOCOL_V9);
    assert_eq!(source.offered, EVENT_COUNT);
    assert_eq!(
        source.event_pages_sent,
        EVENT_COUNT.div_ceil(FINITE_EVENT_PAGE_SENDER_TARGET_ENTRIES)
    );
    assert_eq!(source.event_page_entries_sent, EVENT_COUNT);
    assert_eq!(source.receiptful_event_offers, 0);
    assert_eq!(receiver.fetched, EVENT_COUNT);
    assert_eq!(receiver.inserted, EVENT_COUNT);
    assert_eq!(
        receiver.event_pages_received,
        EVENT_COUNT.div_ceil(FINITE_EVENT_PAGE_SENDER_TARGET_ENTRIES)
    );
    assert_eq!(receiver.event_page_entries_received, EVENT_COUNT);
    assert_eq!(receiver.receiptful_event_offers, 0);
    assert_eq!(
        receiver_store.event_count().expect("receiver Event count"),
        EVENT_COUNT as u64
    );

    drop(source_store);
    drop(receiver_store);
    fs::remove_dir_all(source_state).expect("source cleanup");
    fs::remove_dir_all(receiver_state).expect("receiver cleanup");
}

#[tokio::test]
async fn finite_route_only_restart_forwards_age_and_rejects_expiry_and_clock_loss() {
    let scope = Scope::new("test/route-restart-forward").expect("route-forward scope");
    let topic = Topic::new("telemetry").expect("route-forward topic");
    let access = ProvisioningAccess::member(scope.clone(), vec![1], vec![topic.clone()])
        .expect("route-forward access");
    let mut provisioner =
        ReferenceProvisioner::from_seed([0xb1; 32]).expect("route-forward provisioner");
    let source_mission = UnprotectedReferenceMission::from_bytes(
        provisioner
            .issue_node(std::slice::from_ref(&access))
            .and_then(|bundle| bundle.to_bytes())
            .expect("source bundle"),
    )
    .expect("source mission");
    let relay_mission = UnprotectedReferenceMission::from_bytes(
        provisioner
            .issue_node(std::slice::from_ref(&access))
            .and_then(|bundle| bundle.to_bytes())
            .expect("relay bundle"),
    )
    .expect("relay mission");
    let consumer_mission = UnprotectedReferenceMission::from_bytes(
        provisioner
            .issue_node(&[access])
            .and_then(|bundle| bundle.to_bytes())
            .expect("consumer bundle"),
    )
    .expect("consumer mission");

    let source_state = root("route-restart-source");
    let relay_state = root("route-restart-relay");
    let consumer_state = root("route-restart-consumer");
    for state in [&source_state, &relay_state, &consumer_state] {
        fs::create_dir_all(state).expect("route-forward state");
    }
    let authority = source_mission.mission_authority_id();
    let source_store = Arc::new(
        Store::open_for_mission(source_state.join(STORE_FILE), authority).expect("source store"),
    );
    let relay_path = relay_state.join(STORE_FILE);
    let relay_store =
        Arc::new(Store::open_for_mission(&relay_path, authority).expect("relay store"));
    let consumer_store = Arc::new(
        Store::open_for_mission(consumer_state.join(STORE_FILE), authority)
            .expect("consumer store"),
    );
    seed_test_event_subscription(
        &relay_store,
        EventSubscriptionMode::Carry,
        &topic,
        &scope,
        b"route-forward-carry",
    );
    seed_test_event_subscription(
        &consumer_store,
        EventSubscriptionMode::Consume,
        &topic,
        &scope,
        b"route-forward-consume",
    );
    let source_clock_id = [0xb2; 16];
    let relay_clock_id = [0xb3; 16];
    let consumer_clock_id = [0xb4; 16];
    let mut source_sealer = open_test_sealer(&source_mission);
    let live = publish_test_custody_event(
        &source_store,
        &mut source_sealer,
        TestCustodyPublication {
            operation: b"route-forward/live",
            topic: &topic,
            scope: &scope,
            priority: Priority::Routine,
            ttl_ms: Some(10_000),
            sample: CustodySample {
                clock_id: source_clock_id,
                tick_ms: 0,
            },
            payload: b"route-forward-live",
            tombstone: false,
        },
    );

    let (relay_receipt, source_receipt) = contact_test_pair_with_forwarding(
        TestForwardingNode {
            store: source_store.clone(),
            mission: source_mission.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected(source_clock_id, 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
        TestForwardingNode {
            store: relay_store.clone(),
            mission: relay_mission.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected(relay_clock_id, 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
    )
    .await;
    assert_eq!(relay_receipt.event_page_entries_received, 1);
    assert_eq!(source_receipt.event_page_entries_sent, 1);
    assert_eq!(source_receipt.receiptful_event_offers, 0);
    assert_eq!(relay_store.event_count().expect("relay semantic Events"), 0);
    assert_eq!(
        relay_store.event_stats().expect("relay stats").route_cached,
        1
    );

    drop(relay_store);
    let relay_store =
        Arc::new(Store::open_for_mission(&relay_path, authority).expect("reopen relay store"));
    assert_eq!(
        relay_store
            .event_stats()
            .expect("reopened relay stats")
            .route_cached,
        1
    );
    let (consumer_receipt, relay_receipt) = contact_test_pair_with_forwarding(
        TestForwardingNode {
            store: relay_store.clone(),
            mission: relay_mission.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected(relay_clock_id, 100, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
        TestForwardingNode {
            store: consumer_store.clone(),
            mission: consumer_mission.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected(consumer_clock_id, 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
    )
    .await;
    assert_eq!(consumer_receipt.event_page_entries_received, 1);
    assert_eq!(consumer_receipt.event_page_inserts, 1);
    assert_eq!(consumer_receipt.receiptful_event_offers, 0);
    assert_eq!(relay_receipt.event_page_entries_sent, 1);
    assert_eq!(relay_receipt.receiptful_event_offers, 0);
    assert!(
        consumer_store
            .get_event(live.transfer_id)
            .expect("downstream Event lookup")
            .is_some()
    );

    let expiring = publish_test_custody_event(
        &source_store,
        &mut source_sealer,
        TestCustodyPublication {
            operation: b"route-forward/expiring",
            topic: &topic,
            scope: &scope,
            priority: Priority::Routine,
            ttl_ms: Some(150),
            sample: CustodySample {
                clock_id: source_clock_id,
                tick_ms: 200,
            },
            payload: b"route-forward-expiring",
            tombstone: false,
        },
    );
    let (relay_expiring, source_expiring) = contact_test_pair_with_forwarding(
        TestForwardingNode {
            store: source_store.clone(),
            mission: source_mission.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected(source_clock_id, 200, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
        TestForwardingNode {
            store: relay_store.clone(),
            mission: relay_mission.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected(relay_clock_id, 200, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
    )
    .await;
    assert_eq!(source_expiring.event_page_entries_sent, 1);
    assert_eq!(relay_expiring.event_page_entries_received, 1);
    drop(relay_store);
    let relay_store = Arc::new(
        Store::open_for_mission(&relay_path, authority).expect("reopen expiring relay store"),
    );
    let (consumer_expired, relay_expired) = contact_test_pair_with_forwarding(
        TestForwardingNode {
            store: relay_store.clone(),
            mission: relay_mission.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected(relay_clock_id, 400, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
        TestForwardingNode {
            store: consumer_store.clone(),
            mission: consumer_mission.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected(consumer_clock_id, 100, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
    )
    .await;
    assert_eq!(relay_expired.event_page_entries_sent, 0);
    assert_eq!(consumer_expired.event_page_entries_received, 0);
    assert!(
        consumer_store
            .get_event(expiring.transfer_id)
            .expect("expired downstream lookup")
            .is_none()
    );

    let continuity = publish_test_custody_event(
        &source_store,
        &mut source_sealer,
        TestCustodyPublication {
            operation: b"route-forward/continuity",
            topic: &topic,
            scope: &scope,
            priority: Priority::Routine,
            ttl_ms: Some(10_000),
            sample: CustodySample {
                clock_id: source_clock_id,
                tick_ms: 500,
            },
            payload: b"route-forward-continuity",
            tombstone: false,
        },
    );
    let (relay_continuity, source_continuity) = contact_test_pair_with_forwarding(
        TestForwardingNode {
            store: source_store.clone(),
            mission: source_mission,
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected(source_clock_id, 500, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
        TestForwardingNode {
            store: relay_store.clone(),
            mission: relay_mission.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected(relay_clock_id, 500, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
    )
    .await;
    assert_eq!(source_continuity.event_page_entries_sent, 1);
    assert_eq!(relay_continuity.event_page_entries_received, 1);
    drop(relay_store);
    let relay_store = Arc::new(
        Store::open_for_mission(&relay_path, authority).expect("reopen continuity relay store"),
    );
    let (consumer_discontinuous, relay_discontinuous) = contact_test_pair_with_forwarding(
        TestForwardingNode {
            store: relay_store.clone(),
            mission: relay_mission,
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected([0xbd; 16], 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
        TestForwardingNode {
            store: consumer_store.clone(),
            mission: consumer_mission,
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected(consumer_clock_id, 200, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
    )
    .await;
    assert_eq!(relay_discontinuous.event_page_entries_sent, 0);
    assert_eq!(consumer_discontinuous.event_page_entries_received, 0);
    assert!(
        consumer_store
            .get_event(continuity.transfer_id)
            .expect("continuity-loss downstream lookup")
            .is_none()
    );

    drop(relay_store);
    let custody = Store::inspect_existing(&relay_path)
        .expect("relay custody inspection")
        .custody_stats;
    assert_eq!(custody.transfer_leases, 0);
    assert_eq!(custody.peer_receipts, 0);
    assert_eq!(custody.retries, 0);

    drop(source_store);
    drop(consumer_store);
    for state in [source_state, relay_state, consumer_state] {
        fs::remove_dir_all(state).expect("route-forward cleanup");
    }
}

#[tokio::test]
async fn content_capable_carry_stays_route_only_until_consume_dominates() {
    let scope = Scope::new("test/effective-receive-mode").expect("mode scope");
    let topic = Topic::new("mode").expect("mode topic");
    let access = ProvisioningAccess::member(scope.clone(), vec![1], vec![topic.clone()])
        .expect("content-capable access");
    let mut provisioner = ReferenceProvisioner::from_seed([0x9a; 32]).expect("mode provisioner");
    let server_mission = UnprotectedReferenceMission::from_bytes(
        provisioner
            .issue_node(std::slice::from_ref(&access))
            .and_then(|bundle| bundle.to_bytes())
            .expect("mode server bundle"),
    )
    .expect("mode server mission");
    let receiver_mission = UnprotectedReferenceMission::from_bytes(
        provisioner
            .issue_node(&[access])
            .and_then(|bundle| bundle.to_bytes())
            .expect("mode receiver bundle"),
    )
    .expect("mode receiver mission");

    let server_state = root("effective-mode-server");
    let receiver_state = root("effective-mode-receiver");
    for state in [&server_state, &receiver_state] {
        fs::create_dir_all(state).expect("mode test state");
    }
    let mut server_sealer = open_test_sealer(&server_mission);
    let authority = server_sealer.mission_authority_id();
    let server_store = Arc::new(
        Store::open_for_mission(server_state.join(STORE_FILE), authority)
            .expect("mode server store"),
    );
    let receiver_store = Arc::new(
        Store::open_for_mission(receiver_state.join(STORE_FILE), authority)
            .expect("mode receiver store"),
    );
    seed_test_event_subscription(
        &receiver_store,
        EventSubscriptionMode::Carry,
        &topic,
        &scope,
        b"mode-carry",
    );
    let stale_guard = EventLaneGuard::capture(
        Arc::new(RwLock::new(())).read_owned().await,
        &receiver_store,
        receiver_mission.identity(),
        server_mission.identity(),
        0,
    )
    .expect("capture Carry lane guard");
    let stale_revision = stale_guard.replication_policy().selector_revision();
    assert_eq!(
        stale_guard
            .replication_policy()
            .effective_mode(&topic, &scope),
        Some(EventSubscriptionMode::Carry)
    );

    let carried_id = publish_test_epoch_one_event(
        &server_store,
        &mut server_sealer,
        &topic,
        &scope,
        b"content-capable-carry",
    );
    let (carry_receipt, _) = contact_test_pair(
        server_store.clone(),
        server_mission.clone(),
        receiver_store.clone(),
        receiver_mission.clone(),
    )
    .await;
    assert_eq!(carry_receipt.fetched, 1);
    assert_eq!(carry_receipt.inserted, 1);
    assert_eq!(receiver_store.event_count().expect("Carry Event count"), 0);
    let carry_stats = receiver_store.event_stats().expect("Carry Event stats");
    assert_eq!(carry_stats.events, 0);
    assert_eq!(carry_stats.route_cached, 1);
    let receiver_policy = receiver_store
        .control_policy_snapshot()
        .expect("Carry control policy");
    let carried = match receiver_store
        .get_transfer_with_policy(&receiver_policy, carried_id)
        .expect("Carry exact transfer")
    {
        Some(StoredEventTransfer::RouteCached(event)) => event,
        _ => panic!("content-capable Carry crossed semantic acceptance boundary"),
    };
    let mut receiver_verifier = open_test_sealer(&receiver_mission);
    let carried_route = receiver_verifier
        .verify_event(&carried.sealed)
        .expect("content-capable receiver verifies route");
    assert!(matches!(
        receiver_verifier
            .verify_event_content(carried_route, &carried.sealed)
            .expect("content-capable receiver opens Carry bytes"),
        EventContentVerification::ContentVerified { .. }
    ));
    let (carry_repeat, carry_repeat_server) = contact_test_pair(
        server_store.clone(),
        server_mission.clone(),
        receiver_store.clone(),
        receiver_mission.clone(),
    )
    .await;
    assert_eq!(carry_repeat.fetched, 0);
    assert_eq!(carry_repeat_server.offered, 0);
    stale_guard
        .check(&receiver_store)
        .expect("unchanged Carry guard remains current");

    seed_test_event_subscription(
        &receiver_store,
        EventSubscriptionMode::Consume,
        &topic,
        &scope,
        b"mode-overlapping-consume",
    );
    assert!(matches!(
        stale_guard.check(&receiver_store),
        Err(NodeError::Store(StoreError::EventSelectorRevisionChanged))
    ));
    let current_policy = receiver_store
        .event_replication_policy_snapshot()
        .expect("current Consume replication policy");
    assert_eq!(current_policy.selector_revision(), stale_revision + 1);
    assert_eq!(current_policy.selectors().len(), 1);
    assert_eq!(
        current_policy.selectors()[0].mode(),
        EventSubscriptionMode::Consume
    );
    assert_eq!(
        current_policy.effective_mode(&topic, &scope),
        Some(EventSubscriptionMode::Consume)
    );

    let consumed_id = publish_test_epoch_one_event(
        &server_store,
        &mut server_sealer,
        &topic,
        &scope,
        b"overlapping-consume",
    );
    let server_policy = server_store
        .control_policy_snapshot()
        .expect("server policy for stale admission evidence");
    let consumed_bytes = match server_store
        .get_transfer_with_policy(&server_policy, consumed_id)
        .expect("server exact Consume candidate")
    {
        Some(StoredEventTransfer::Accepted(event)) => event.sealed,
        _ => panic!("server lost the semantic Consume candidate"),
    };
    let consumed_route = receiver_verifier
        .verify_event(&consumed_bytes)
        .expect("receiver verifies stale admission candidate route");
    let EventContentVerification::ContentVerified {
        event: consumed_event,
        ..
    } = receiver_verifier
        .verify_event_content(consumed_route, &consumed_bytes)
        .expect("receiver opens stale admission candidate")
    else {
        panic!("content-capable receiver lost its content grant");
    };
    let stale_error = receiver_store
        .apply_verified_event_with_replication_policy(
            stale_guard.replication_policy(),
            &consumed_event,
            &consumed_bytes,
        )
        .expect_err("stale Carry snapshot must not admit after Consume mutation");
    assert!(matches!(
        stale_error,
        StoreError::EventSelectorRevisionChanged
    ));
    assert!(
        receiver_store
            .get_transfer_with_policy(current_policy.control_policy(), consumed_id)
            .expect("stale candidate absence")
            .is_none()
    );
    let (consume_receipt, _) = contact_test_pair(
        server_store.clone(),
        server_mission.clone(),
        receiver_store.clone(),
        receiver_mission.clone(),
    )
    .await;
    assert_eq!(consume_receipt.fetched, 2);
    assert_eq!(consume_receipt.inserted, 2);
    assert_eq!(
        receiver_store.event_count().expect("Consume Event count"),
        2
    );
    let consume_stats = receiver_store.event_stats().expect("Consume Event stats");
    assert_eq!(consume_stats.events, 2);
    assert_eq!(consume_stats.route_cached, 0);
    assert!(matches!(
        receiver_store
            .get_transfer_with_policy(current_policy.control_policy(), consumed_id)
            .expect("Consume exact transfer"),
        Some(StoredEventTransfer::Accepted(_))
    ));
    let (consume_repeat, consume_repeat_server) = contact_test_pair(
        server_store.clone(),
        server_mission,
        receiver_store.clone(),
        receiver_mission,
    )
    .await;
    assert_eq!(consume_repeat.fetched, 0);
    assert_eq!(consume_repeat_server.offered, 0);
    assert!(matches!(
        receiver_store
            .get_transfer_with_policy(current_policy.control_policy(), carried_id)
            .expect("promoted Carry exact transfer"),
        Some(StoredEventTransfer::Accepted(_))
    ));

    drop(server_store);
    drop(receiver_store);
    for state in [server_state, receiver_state] {
        fs::remove_dir_all(state).expect("cleanup mode test state");
    }
}

#[tokio::test]
async fn v3_pending_content_acceptance_retries_and_common_set_settles_after_reopen() {
    let scope = Scope::new("test/pending-content-acceptance").expect("pending scope");
    let topic = Topic::new("pending-content").expect("pending topic");
    let member_access = ProvisioningAccess::member(scope.clone(), vec![1], vec![topic.clone()])
        .expect("member access");
    let seed = [0x4d; 32];
    let mut provisioner = ReferenceProvisioner::from_seed(seed).expect("provisioner");
    let source_mission = UnprotectedReferenceMission::from_bytes(
        provisioner
            .issue_node(std::slice::from_ref(&member_access))
            .and_then(|bundle| bundle.to_bytes())
            .expect("source bundle"),
    )
    .expect("source mission");
    let receiver_mission = UnprotectedReferenceMission::from_bytes(
        provisioner
            .issue_node(&[member_access])
            .and_then(|bundle| bundle.to_bytes())
            .expect("receiver bundle"),
    )
    .expect("receiver mission");
    assert_eq!(
        source_mission.mission_authority_id(),
        receiver_mission.mission_authority_id()
    );

    let source_state = root("pending-content-source");
    let receiver_state = root("pending-content-receiver");
    for state in [&source_state, &receiver_state] {
        fs::create_dir_all(state).expect("pending-content state");
    }
    let source_path = source_state.join(STORE_FILE);
    let authority = source_mission.mission_authority_id();
    let source_store =
        Arc::new(Store::open_for_mission(&source_path, authority).expect("source store"));
    let receiver_store = Arc::new(
        Store::open_for_mission(receiver_state.join(STORE_FILE), authority)
            .expect("receiver store"),
    );
    seed_test_event_subscription(
        &receiver_store,
        EventSubscriptionMode::Consume,
        &topic,
        &scope,
        b"pending-consume",
    );
    let mut source_sealer = open_test_sealer(&source_mission);
    let common_id = publish_test_epoch_one_event(
        &source_store,
        &mut source_sealer,
        &topic,
        &scope,
        b"pending-common",
    );
    let due_id = publish_test_epoch_one_event(
        &source_store,
        &mut source_sealer,
        &topic,
        &scope,
        b"pending-due",
    );
    let source_clock_id = [0x4e; 16];
    let receiver_clock_id = [0x4f; 16];

    let (first_receiver, first_source) = with_test_semantic_version(
        SEMANTIC_PROTOCOL_V8,
        Box::pin(with_test_transfer_profile_offer(
            legacy_event_offer(),
            contact_test_pair_with_forwarding(
                TestForwardingNode {
                    store: source_store.clone(),
                    mission: source_mission.clone(),
                    policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
                    clock: NodeCustodyClock::injected(source_clock_id, 0, 0),
                    reconciliation_exchanges_before_defer: None,
                    preopen_custody_races: Vec::new(),
                },
                TestForwardingNode {
                    store: receiver_store.clone(),
                    mission: receiver_mission.clone(),
                    policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
                    clock: NodeCustodyClock::injected(receiver_clock_id, 0, 0),
                    reconciliation_exchanges_before_defer: None,
                    preopen_custody_races: vec![
                        TestCustodyPreopenRace::ForceRouteOnly(common_id),
                        TestCustodyPreopenRace::ForceRouteOnly(due_id),
                    ],
                },
            ),
        )),
    )
    .await;
    assert_eq!(first_receiver.fetched, 2);
    assert_eq!(first_receiver.inserted, 2);
    assert_eq!(first_source.offered, 2);
    drop(source_store);
    let first_stats = Store::inspect_existing(&source_path)
        .expect("source custody after pending replies")
        .custody_stats;
    assert_eq!(first_stats.peer_receipts, 0);
    assert_eq!(first_stats.retries, 2);
    let receiver_event_stats = receiver_store
        .event_stats()
        .expect("receiver route-only stats");
    assert_eq!(receiver_event_stats.events, 0);
    assert_eq!(receiver_event_stats.route_cached, 2);

    let source_store =
        Arc::new(Store::open_for_mission(&source_path, authority).expect("reopen pending source"));

    // One exact transfer becomes accepted independently. The following
    // normal reconciliation proves it common and settles only that legacy
    // retry. The unrelated durable missing Event is paged immediately; that
    // page must not mutate its pre-existing legacy custody row.
    let receiver_policy = receiver_store
        .event_replication_policy_snapshot()
        .expect("receiver Consume policy");
    let common_bytes = match receiver_store
        .get_transfer_with_policy(receiver_policy.control_policy(), common_id)
        .expect("common route transfer")
    {
        Some(StoredEventTransfer::RouteCached(event)) => event.sealed,
        _ => panic!("pending common Event is not route-cached"),
    };
    let mut receiver_member = open_test_sealer(&receiver_mission);
    let common_route = receiver_member
        .verify_event(&common_bytes)
        .expect("member verifies common route");
    let EventContentVerification::ContentVerified {
        event: common_event,
        ..
    } = receiver_member
        .verify_event_content(common_route, &common_bytes)
        .expect("member opens common content")
    else {
        panic!("content-key arrival did not open the common Event");
    };
    receiver_store
        .apply_verified_event_with_replication_policy(
            &receiver_policy,
            &common_event,
            &common_bytes,
        )
        .expect("independently promote common Event");

    let (immediate_receiver, immediate_source) = with_test_semantic_version(
        SEMANTIC_PROTOCOL_V8,
        Box::pin(contact_test_pair_with_forwarding(
            TestForwardingNode {
                store: source_store.clone(),
                mission: source_mission.clone(),
                policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
                clock: NodeCustodyClock::injected(source_clock_id, 0, 0),
                reconciliation_exchanges_before_defer: None,
                preopen_custody_races: Vec::new(),
            },
            TestForwardingNode {
                store: receiver_store.clone(),
                mission: receiver_mission.clone(),
                policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
                clock: NodeCustodyClock::injected(receiver_clock_id, 0, 0),
                reconciliation_exchanges_before_defer: None,
                preopen_custody_races: Vec::new(),
            },
        )),
    )
    .await;
    assert_eq!(immediate_receiver.fetched, 1);
    assert_eq!(immediate_receiver.event_pages_received, 1);
    assert_eq!(immediate_receiver.event_page_entries_received, 1);
    assert_eq!(immediate_source.offered, 1);
    assert_eq!(immediate_source.event_pages_sent, 1);
    assert_eq!(immediate_source.event_page_entries_sent, 1);
    assert_eq!(immediate_source.receiptful_event_offers, 0);
    drop(source_store);
    let common_stats = Store::inspect_existing(&source_path)
        .expect("source custody after common settlement")
        .custody_stats;
    assert_eq!(common_stats.peer_receipts, 1);
    assert_eq!(common_stats.retries, 1);
    let source_store = Arc::new(
        Store::open_for_mission(&source_path, authority)
            .expect("reopen source after common settlement"),
    );

    let (due_receiver, due_source) = with_test_semantic_version(
        SEMANTIC_PROTOCOL_V8,
        Box::pin(contact_test_pair_with_forwarding(
            TestForwardingNode {
                store: source_store.clone(),
                mission: source_mission.clone(),
                policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
                clock: NodeCustodyClock::injected(source_clock_id, 1_000, 0),
                reconciliation_exchanges_before_defer: None,
                preopen_custody_races: Vec::new(),
            },
            TestForwardingNode {
                store: receiver_store.clone(),
                mission: receiver_mission.clone(),
                policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
                clock: NodeCustodyClock::injected(receiver_clock_id, 1_000, 0),
                reconciliation_exchanges_before_defer: None,
                preopen_custody_races: Vec::new(),
            },
        )),
    )
    .await;
    assert_eq!(due_receiver.fetched, 0);
    assert_eq!(due_receiver.inserted, 0);
    assert_eq!(due_receiver.event_pages_received, 0);
    assert_eq!(due_source.offered, 0);
    assert_eq!(due_source.event_pages_sent, 0);
    assert_eq!(due_source.receiptful_event_offers, 0);
    assert!(matches!(
        receiver_store
            .get_transfer_with_policy(receiver_policy.control_policy(), due_id)
            .expect("due Event after content-key arrival"),
        Some(StoredEventTransfer::Accepted(_))
    ));
    drop(source_store);
    let due_stats = Store::inspect_existing(&source_path)
        .expect("source custody after due acceptance")
        .custody_stats;
    assert_eq!(due_stats.peer_receipts, 2);
    assert_eq!(due_stats.retries, 0);
    let source_store = Arc::new(
        Store::open_for_mission(&source_path, authority)
            .expect("reopen source after due acceptance"),
    );

    let (repeat_receiver, repeat_source) = with_test_semantic_version(
        SEMANTIC_PROTOCOL_V8,
        Box::pin(contact_test_pair_with_forwarding(
            TestForwardingNode {
                store: source_store.clone(),
                mission: source_mission,
                policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
                clock: NodeCustodyClock::injected(source_clock_id, 1_001, 0),
                reconciliation_exchanges_before_defer: None,
                preopen_custody_races: Vec::new(),
            },
            TestForwardingNode {
                store: receiver_store.clone(),
                mission: receiver_mission,
                policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
                clock: NodeCustodyClock::injected(receiver_clock_id, 1_001, 0),
                reconciliation_exchanges_before_defer: None,
                preopen_custody_races: Vec::new(),
            },
        )),
    )
    .await;
    assert_eq!(repeat_receiver.fetched, 0);
    assert_eq!(repeat_source.offered, 0);

    drop(source_store);
    drop(receiver_store);
    fs::remove_dir_all(source_state).expect("source cleanup");
    fs::remove_dir_all(receiver_state).expect("receiver cleanup");
}
