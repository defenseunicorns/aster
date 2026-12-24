use super::*;

#[allow(clippy::too_many_arguments)]
async fn blob_contact_test_pair_with_caches(
    server_store: Arc<Store>,
    server_mission: UnprotectedReferenceMission,
    server_interests: MutableSourceInterests,
    server_cache: Arc<AuthenticatedEventRouteCache>,
    client_store: Arc<Store>,
    client_mission: UnprotectedReferenceMission,
    client_interests: MutableSourceInterests,
    client_cache: Arc<AuthenticatedEventRouteCache>,
    server_bridge: Option<SelectedEventBridgeHandle>,
    client_bridge: Option<SelectedEventBridgeHandle>,
    server_reconciliation_exchanges_before_defer: Option<usize>,
    client_reconciliation_exchanges_before_defer: Option<usize>,
    preaccounted_contact_items: usize,
) -> (PeerReceipt, PeerReceipt) {
    let (client, server) = blob_contact_test_pair_with_caches_results(
        server_store,
        server_mission,
        server_interests,
        server_cache,
        client_store,
        client_mission,
        client_interests,
        client_cache,
        server_bridge,
        client_bridge,
        server_reconciliation_exchanges_before_defer,
        client_reconciliation_exchanges_before_defer,
        preaccounted_contact_items,
    )
    .await;
    match (client, server) {
        (Ok(client), Ok(server)) => (client.receipt, server.receipt),
        (client, server) => panic!(
            "Blob contact errors: client={:?}, server={:?}",
            client.err(),
            server.err()
        ),
    }
}

#[tokio::test]
async fn v7_saturated_events_preserve_all_later_lanes_and_bridge_deferral_progress() {
    let source_scope = Scope::new("test/v7-saturated/source").expect("source scope");
    let target_scope = Scope::new("test/v7-saturated/target").expect("target scope");
    let topic = Topic::new("telemetry").expect("telemetry topic");
    let source_route =
        ProvisioningAccess::relay(source_scope.clone(), vec![1]).expect("source route access");
    let target_route =
        ProvisioningAccess::relay(target_scope.clone(), vec![2]).expect("target route access");
    let source_member =
        ProvisioningAccess::member(source_scope.clone(), vec![1], vec![topic.clone()])
            .expect("source member access");
    let target_member =
        ProvisioningAccess::member(target_scope.clone(), vec![2], vec![topic.clone()])
            .expect("target member access");
    let receiver_source_member =
        ProvisioningAccess::member(source_scope.clone(), vec![1], vec![topic.clone()])
            .expect("receiver source member access");
    let mut provisioner = ReferenceProvisioner::from_seed([0xe8; 32]).expect("bridge provisioner");
    let mut authority = provisioner
        .issue_control_authority(&[source_route.clone(), target_route.clone()])
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("bridge authority");
    let source_mission = UnprotectedReferenceMission::from_bytes(
        provisioner
            .issue_node(&[source_member, target_route])
            .and_then(|bundle| bundle.to_bytes())
            .expect("source bridge bundle"),
    )
    .expect("source bridge mission");
    let receiver_mission = UnprotectedReferenceMission::from_bytes(
        provisioner
            .issue_node(&[target_member, receiver_source_member])
            .and_then(|bundle| bundle.to_bytes())
            .expect("receiver bundle"),
    )
    .expect("receiver mission");
    let source_provider = open_test_sealer(&source_mission);
    let enrollment = SelectedEventBridgeAdapter::create_enrollment(
        &source_provider,
        &source_scope,
        1,
        &target_scope,
        2,
    )
    .expect("bridge enrollment");
    let enrollment = SelectedEventBridgeAdapter::verify_enrollment(&authority, &enrollment)
        .expect("verified bridge enrollment");
    let authorization_policy =
        SelectedBridgeAuthorizationPolicy::new(vec![topic.clone()], vec![Priority::Immediate], 1)
            .expect("bridge authorization policy");
    let authorization = SelectedEventBridgeAdapter::issue_authorization(
        &mut authority,
        &enrollment,
        BridgeAuthorizationLink::new(1, None, 1).expect("bridge link"),
        &authorization_policy,
    )
    .expect("bridge authorization");
    let authorization_id = authorization.envelope_id();
    let authorization_chain = vec![authorization.exact_bytes().to_vec()];
    let source_config = SelectedEventBridgeConfig::new(
        authorization_chain.clone(),
        vec![SelectedEventBridgeEdge::new(
            authorization_id,
            SelectedBridgeNarrowingPolicy::new(vec![topic.clone()], vec![Priority::Immediate])
                .expect("bridge narrowing"),
        )],
        false,
    )
    .expect("source bridge config");
    let receiver_config = SelectedEventBridgeConfig::new(authorization_chain, Vec::new(), true)
        .expect("receiver bridge config");

    let source_state = root("v7-saturated-all-lanes-source");
    let receiver_state = root("v7-saturated-all-lanes-receiver");
    fs::create_dir_all(&source_state).expect("source state");
    fs::create_dir_all(&receiver_state).expect("receiver state");
    let mission_authority = source_mission.mission_authority_id();
    assert_eq!(receiver_mission.mission_authority_id(), mission_authority);
    let source_store = Arc::new(
        Store::open_for_mission(source_state.join(STORE_FILE), mission_authority)
            .expect("source store"),
    );
    let receiver_store = Arc::new(
        Store::open_for_mission(receiver_state.join(STORE_FILE), mission_authority)
            .expect("receiver store"),
    );
    let (source_bridge_runtime, source_initialization) = SelectedEventBridgeRuntime::initialize(
        source_store.clone(),
        &source_mission,
        source_config,
    )
    .expect("initialize source bridge");
    assert_eq!(source_initialization.carry_subscriptions_inserted, 1);
    let (receiver_bridge_runtime, receiver_initialization) =
        SelectedEventBridgeRuntime::initialize(
            receiver_store.clone(),
            &receiver_mission,
            receiver_config,
        )
        .expect("initialize receiver bridge");
    assert_eq!(receiver_initialization.carry_subscriptions_inserted, 0);
    let source_bridge = Arc::new(StdMutex::new(source_bridge_runtime));
    let receiver_bridge = Arc::new(StdMutex::new(receiver_bridge_runtime));
    seed_test_event_subscription(
        &receiver_store,
        EventSubscriptionMode::Consume,
        &topic,
        &source_scope,
        b"v7-saturated-consume",
    );

    let mut source_sealer = open_test_sealer(&source_mission);
    let large_payload = vec![0xa7; 64 * 1024];
    let mut bridge_sources = Vec::new();
    for index in 0..2 {
        let logical_key = format!("bridge/large/{index}");
        let transfer_id = publish_test_epoch_one_event_with_payload(
            &source_store,
            &mut source_sealer,
            &topic,
            &source_scope,
            logical_key.as_bytes(),
            &large_payload,
            Priority::Immediate,
        );
        let stored = source_store
            .get_event(transfer_id)
            .expect("load bridge source")
            .expect("bridge source exists");
        source_bridge
            .lock()
            .expect("source bridge lock")
            .materialize_first_hop(&stored.sealed, authorization_id, 0, false)
            .expect("materialize durable bridge route");
        bridge_sources.push(transfer_id);
    }
    assert_eq!(
        source_store
            .selected_bridge_stats()
            .expect("source bridge stats")
            .event_routes,
        2
    );

    const EVENT_PAGE_TEST_CAPACITY: usize = 2;
    let full_event_capacity =
        event_transfer_capacity(&PeerReceipt::default(), Some(SEMANTIC_PROTOCOL_V7))
            .expect("v7 Event capacity");
    assert_eq!(full_event_capacity, MAX_CONTACT_ITEMS - 6);
    let preaccounted_contact_items = full_event_capacity
        .checked_sub(EVENT_PAGE_TEST_CAPACITY)
        .expect("test Event capacity fits the production bound");
    for index in 0..1 {
        let logical_key = format!("telemetry/{index:04}");
        publish_test_epoch_one_event(
            &source_store,
            &mut source_sealer,
            &topic,
            &source_scope,
            logical_key.as_bytes(),
        );
    }
    let state_id = publish_test_state(
        &source_store,
        &mut source_sealer,
        &topic,
        &source_scope,
        b"telemetry/state",
        b"state-value",
    );
    let record_id = publish_test_record(
        &source_store,
        &mut source_sealer,
        &topic,
        &source_scope,
        b"telemetry/record",
        b"record-value",
    );
    let blob_id = publish_test_blob(
        &source_store,
        &mut source_sealer,
        &topic,
        &source_scope,
        1,
        &[0x5b; 4 * 1024],
    );
    let interests = || {
        let selector = || SourceInterestSelector::new(topic.clone(), source_scope.clone(), false);
        MutableSourceInterests::new(vec![selector()], vec![selector()])
    };
    store_blob_receive_fixture(&source_store, &topic, &source_scope);
    store_blob_receive_fixture(&receiver_store, &topic, &source_scope);
    let source_cache = test_event_route_cache(&source_store, &source_mission);
    let receiver_cache = test_event_route_cache(&receiver_store, &receiver_mission);
    let (receiver_receipt, source_receipt) = with_test_semantic_version(
        SEMANTIC_PROTOCOL_V8,
        blob_contact_test_pair_with_caches(
            source_store.clone(),
            source_mission.clone(),
            interests(),
            Arc::clone(&source_cache),
            receiver_store.clone(),
            receiver_mission.clone(),
            interests(),
            Arc::clone(&receiver_cache),
            Some(source_bridge.clone()),
            Some(receiver_bridge.clone()),
            None,
            None,
            preaccounted_contact_items,
        ),
    )
    .await;

    assert_eq!(source_receipt.semantic_version, SEMANTIC_PROTOCOL_V8);
    assert!(
        source_receipt.event_page_entries_sent > 0,
        "source receipt: {source_receipt:?}; receiver receipt: {receiver_receipt:?}"
    );
    assert_eq!(
        source_receipt.event_page_entries_sent,
        EVENT_PAGE_TEST_CAPACITY
    );
    assert!(source_receipt.event_page_unscheduled > 0);
    assert_eq!(source_receipt.receiptful_event_offers, 0);
    assert_eq!(
        source_receipt.event_page_entries_sent,
        receiver_receipt.event_page_entries_received
    );
    assert_eq!(source_receipt.bridge_offered, 1);
    assert!(source_receipt.bridge_remaining > 0);
    assert_eq!(receiver_receipt.bridge_applied, 1);
    assert_eq!(receiver_receipt.bridge_delivered, 1);
    assert_eq!(receiver_receipt.blob_ranges_fetched, 0);
    assert_eq!(receiver_receipt.blob_bytes_fetched, 0);
    assert!(
        receiver_store
            .get_event(bridge_sources[0])
            .expect("receiver Event lookup")
            .is_some()
    );
    assert!(
        receiver_store
            .get_state(state_id)
            .expect("receiver State lookup")
            .is_some()
    );
    assert!(
        receiver_store
            .get_record(record_id)
            .expect("receiver Record lookup")
            .is_some()
    );
    assert!(
        receiver_store
            .get_blob(blob_id)
            .expect("receiver Blob lookup")
            .is_none()
    );
    assert_eq!(
        receiver_store
            .blob_stats()
            .expect("receiver Blob stats")
            .publications,
        0
    );

    let (deferred_receiver, deferred_source) = blob_contact_test_pair_with_caches(
        source_store.clone(),
        source_mission.clone(),
        interests(),
        source_cache,
        receiver_store.clone(),
        receiver_mission.clone(),
        interests(),
        receiver_cache,
        Some(source_bridge),
        Some(receiver_bridge),
        None,
        Some(0),
        0,
    )
    .await;
    assert_eq!(deferred_source.deferred_event_lanes, 1);
    assert_eq!(deferred_receiver.deferred_event_lanes, 1);
    assert_eq!(deferred_source.bridge_offered, 1);
    assert_eq!(deferred_receiver.bridge_applied, 1);
    assert_eq!(deferred_receiver.bridge_delivered, 1);

    drop(source_store);
    drop(receiver_store);
    fs::remove_dir_all(source_state).expect("source cleanup");
    fs::remove_dir_all(receiver_state).expect("receiver cleanup");
}

#[tokio::test]
async fn maintenance_initiator_defers_both_event_directions_and_transfers_mutable_classes() {
    let services = control_test_services([0xd9; 32]);
    let source_state = root("coordinated-maintenance-source");
    let receiver_state = root("coordinated-maintenance-receiver");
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
        b"coordinated-maintenance",
    );
    seed_test_event_subscription(
        &source_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"coordinated-maintenance-reverse",
    );
    let mut source_sealer = open_test_sealer(&services.member);
    let event_id = publish_test_epoch_one_event(
        &source_store,
        &mut source_sealer,
        &services.topic,
        &services.scope,
        b"event-stays-selected",
    );
    let mut receiver_sealer = open_test_sealer(&services.other);
    let reverse_event_id = publish_test_epoch_one_event(
        &receiver_store,
        &mut receiver_sealer,
        &services.topic,
        &services.scope,
        b"reverse-event-stays-selected",
    );
    let state_id = publish_test_state(
        &source_store,
        &mut source_sealer,
        &services.topic,
        &services.scope,
        b"maintenance/state",
        b"state-value",
    );
    let record_id = publish_test_record(
        &source_store,
        &mut source_sealer,
        &services.topic,
        &services.scope,
        b"maintenance/record",
        b"record-value",
    );
    let blob_id = publish_test_blob(
        &source_store,
        &mut source_sealer,
        &services.topic,
        &services.scope,
        1,
        &[0x5a; 4 * 1024],
    );
    let interests = || {
        let selector =
            || SourceInterestSelector::new(services.topic.clone(), services.scope.clone(), false);
        MutableSourceInterests::new(vec![selector()], vec![selector()])
    };
    store_blob_receive_fixture(&source_store, &services.topic, &services.scope);
    store_blob_receive_fixture(&receiver_store, &services.topic, &services.scope);
    let source_cache = test_event_route_cache(&source_store, &services.member);
    let receiver_cache = test_event_route_cache(&receiver_store, &services.other);

    let (receiver_receipt, source_receipt) = COORDINATED_IROH_MAINTENANCE
        .scope(
            (),
            blob_contact_test_pair_with_caches(
                source_store.clone(),
                services.member.clone(),
                interests(),
                source_cache,
                receiver_store.clone(),
                services.other.clone(),
                interests(),
                receiver_cache,
                None,
                None,
                None,
                None,
                0,
            ),
        )
        .await;

    assert_eq!(source_receipt.deferred_event_lanes, 1);
    assert_eq!(receiver_receipt.deferred_event_lanes, 1);
    assert!(
        receiver_store
            .get_event(event_id)
            .expect("receiver Event lookup")
            .is_none()
    );
    assert!(
        source_store
            .get_event(reverse_event_id)
            .expect("source reverse Event lookup")
            .is_none()
    );
    assert!(
        receiver_store
            .get_state(state_id)
            .expect("receiver State lookup")
            .is_some()
    );
    assert!(
        receiver_store
            .get_record(record_id)
            .expect("receiver Record lookup")
            .is_some()
    );
    assert!(
        receiver_store
            .get_blob(blob_id)
            .expect("receiver Blob lookup")
            .is_none()
    );

    drop(source_store);
    drop(receiver_store);
    fs::remove_dir_all(source_state).expect("source cleanup");
    fs::remove_dir_all(receiver_state).expect("receiver cleanup");
}
