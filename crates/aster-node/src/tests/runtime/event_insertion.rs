use super::*;

#[tokio::test]
async fn event_insertion_tracker_records_only_first_event_and_route_event() {
    // Break caught: PeerReceipt::inserted aggregates all classes and is
    // unavailable when a contact fails after the durable write. The
    // private contact-local signal must be set by the real Event admission
    // boundary, including Carry/RouteEvent, but not by exact replay.
    let test_root = root("event-insertion-admission-tracker");
    let source_state = test_root.join("source");
    let consume_state = test_root.join("consume");
    let carry_state = test_root.join("carry");
    for state in [&source_state, &consume_state, &carry_state] {
        fs::create_dir_all(state).expect("Event insertion tracker state");
        #[cfg(unix)]
        fs::set_permissions(state, fs::Permissions::from_mode(0o700))
            .expect("owner-only Event insertion tracker state");
    }
    let mut missions = issue_missions(3);
    let source_mission = missions.remove(0);
    let consume_mission = missions.remove(0);
    let carry_mission = missions.remove(0);
    let authority = source_mission.credentials.mission_authority_id();
    let source_store = Arc::new(
        Store::open_for_mission(source_state.join(STORE_FILE), authority).expect("source store"),
    );
    let consume_store = Arc::new(
        Store::open_for_mission(consume_state.join(STORE_FILE), authority).expect("consume store"),
    );
    let carry_store = Arc::new(
        Store::open_for_mission(carry_state.join(STORE_FILE), authority).expect("carry store"),
    );
    let topic = Topic::new("opaque").expect("Event insertion tracker topic");
    let scope = Scope::new("test/runtime-contact").expect("Event insertion tracker scope");
    seed_test_event_subscription(
        &consume_store,
        EventSubscriptionMode::Consume,
        &topic,
        &scope,
        b"event-insertion-consume",
    );
    seed_test_event_subscription(
        &carry_store,
        EventSubscriptionMode::Carry,
        &topic,
        &scope,
        b"event-insertion-carry",
    );
    let mut source = open_test_sealer(&source_mission.credentials);
    let transfer_id = publish_test_epoch_one_event(
        &source_store,
        &mut source,
        &topic,
        &scope,
        b"event-insertion-source",
    );
    let (consume_receipt, _, consume_inserted, source_inserted) =
        contact_test_pair_with_event_insertion_trackers(
            source_store.clone(),
            source_mission.credentials.clone(),
            consume_store.clone(),
            consume_mission.credentials.clone(),
        )
        .await;
    assert_eq!(consume_receipt.inserted, 1);
    assert!(consume_inserted);
    assert!(!source_inserted);

    let (duplicate_receipt, _, duplicate_inserted, _) =
        contact_test_pair_with_event_insertion_trackers(
            source_store.clone(),
            source_mission.credentials.clone(),
            consume_store.clone(),
            consume_mission.credentials,
        )
        .await;
    assert_eq!(duplicate_receipt.inserted, 0);
    assert!(!duplicate_inserted);

    let (route_receipt, _, route_inserted, _) = contact_test_pair_with_event_insertion_trackers(
        source_store.clone(),
        source_mission.credentials,
        carry_store.clone(),
        carry_mission.credentials,
    )
    .await;
    assert_eq!(route_receipt.inserted, 1);
    assert!(route_inserted);
    assert_eq!(carry_store.event_count().expect("Carry Event count"), 0);
    assert_eq!(
        carry_store
            .event_stats()
            .expect("Carry Event stats")
            .route_cached,
        1
    );

    assert!(
        source_store
            .get_event(transfer_id)
            .expect("source Event")
            .is_some()
    );
    drop((source_store, consume_store, carry_store));
    fs::remove_dir_all(test_root).expect("Event insertion tracker cleanup");
}

#[tokio::test]
async fn event_insertion_tracker_records_route_only_real_contact_once() {
    // Break caught: Consume admission can fall back from content opening to
    // EventContentVerification::RouteOnly. Exercise that exact branch over
    // a real contact rather than inferring it from explicit Carry mode.
    let test_root = root("event-insertion-route-only-contact");
    let source_state = test_root.join("source");
    let receiver_state = test_root.join("receiver");
    for state in [&source_state, &receiver_state] {
        fs::create_dir_all(state).expect("RouteOnly tracker state");
        #[cfg(unix)]
        fs::set_permissions(state, fs::Permissions::from_mode(0o700))
            .expect("owner-only RouteOnly tracker state");
    }
    let mut missions = issue_missions(2);
    let source_mission = missions.remove(0);
    let receiver_mission = missions.remove(0);
    let authority = source_mission.credentials.mission_authority_id();
    let source_store = Arc::new(
        Store::open_for_mission(source_state.join(STORE_FILE), authority)
            .expect("RouteOnly source store"),
    );
    let receiver_store = Arc::new(
        Store::open_for_mission(receiver_state.join(STORE_FILE), authority)
            .expect("RouteOnly receiver store"),
    );
    let topic = Topic::new("opaque").expect("RouteOnly tracker topic");
    let scope = Scope::new("test/runtime-contact").expect("RouteOnly tracker scope");
    seed_test_event_subscription(
        &receiver_store,
        EventSubscriptionMode::Consume,
        &topic,
        &scope,
        b"event-insertion-route-only",
    );
    let mut source = open_test_sealer(&source_mission.credentials);
    let transfer_id = publish_test_epoch_one_event(
        &source_store,
        &mut source,
        &topic,
        &scope,
        b"event-insertion-route-only-source",
    );

    let (first, _, first_inserted, _) =
        contact_test_pair_with_event_insertion_trackers_and_client_races(
            source_store.clone(),
            source_mission.credentials.clone(),
            receiver_store.clone(),
            receiver_mission.credentials.clone(),
            vec![TestCustodyPreopenRace::ForceRouteOnly(transfer_id)],
        )
        .await;
    assert_eq!(first.inserted, 1);
    assert!(first_inserted);
    assert_eq!(
        receiver_store.event_count().expect("RouteOnly Event count"),
        0
    );
    assert_eq!(
        receiver_store
            .event_stats()
            .expect("RouteOnly Event stats")
            .route_cached,
        1
    );

    let (duplicate, _, duplicate_inserted, _) =
        contact_test_pair_with_event_insertion_trackers_and_client_races(
            source_store.clone(),
            source_mission.credentials,
            receiver_store.clone(),
            receiver_mission.credentials,
            vec![TestCustodyPreopenRace::ForceRouteOnly(transfer_id)],
        )
        .await;
    assert_eq!(duplicate.inserted, 0);
    assert!(!duplicate_inserted);

    drop((source_store, receiver_store));
    fs::remove_dir_all(test_root).expect("RouteOnly tracker cleanup");
}

#[tokio::test]
async fn event_insertion_tracker_ignores_mutable_only_contact() {
    let mut issued = issue_missions(2);
    let client_mission = issued.remove(0);
    let server_mission = issued.remove(0);
    let topic = Topic::new("opaque").expect("mutable-only tracker topic");
    let scope = Scope::new("test/runtime-contact").expect("mutable-only tracker scope");
    let interests = MutableSourceInterests::new(
        vec![SourceInterestSelector::new(
            topic.clone(),
            scope.clone(),
            false,
        )],
        Vec::new(),
    );
    let client_root = root("event-insertion-mutable-client");
    let server_root = root("event-insertion-mutable-server");
    fs::create_dir_all(&client_root).expect("mutable-only client root");
    fs::create_dir_all(&server_root).expect("mutable-only server root");
    let authority = client_mission.credentials.mission_authority_id();
    assert_eq!(authority, server_mission.credentials.mission_authority_id());
    let client_store = Arc::new(
        Store::open_for_mission(client_root.join(STORE_FILE), authority)
            .expect("mutable-only client store"),
    );
    let server_store = Arc::new(
        Store::open_for_mission(server_root.join(STORE_FILE), authority)
            .expect("mutable-only server store"),
    );
    let mut sealer = ReferenceEnvelopeSealer::open(
        client_mission
            .credentials
            .fresh_bundle()
            .expect("mutable-only client bundle"),
    )
    .expect("mutable-only client sealer");
    publish_test_state(
        &client_store,
        &mut sealer,
        &topic,
        &scope,
        b"asset/mutable-only-tracker",
        b"state",
    );
    drop(sealer);

    let (client_receipt, server_receipt, client_event_inserted, server_event_inserted) =
        run_test_mutable_contact_tracked(
            client_store.clone(),
            server_store.clone(),
            &client_mission,
            &server_mission,
            interests,
        )
        .await;
    assert!(
        client_receipt.inserted + server_receipt.inserted > 0,
        "the contact must actually commit mutable data"
    );
    assert!(!client_event_inserted);
    assert!(!server_event_inserted);

    drop((client_store, server_store));
    fs::remove_dir_all(client_root).expect("mutable-only client cleanup");
    fs::remove_dir_all(server_root).expect("mutable-only server cleanup");
}

async fn contact_test_pair_with_event_insertion_trackers(
    server_store: Arc<Store>,
    server_mission: UnprotectedReferenceMission,
    client_store: Arc<Store>,
    client_mission: UnprotectedReferenceMission,
) -> (PeerReceipt, PeerReceipt, bool, bool) {
    contact_test_pair_with_event_insertion_trackers_and_client_races(
        server_store,
        server_mission,
        client_store,
        client_mission,
        Vec::new(),
    )
    .await
}

async fn contact_test_pair_with_event_insertion_trackers_and_client_races(
    server_store: Arc<Store>,
    server_mission: UnprotectedReferenceMission,
    client_store: Arc<Store>,
    client_mission: UnprotectedReferenceMission,
    client_races: Vec<TestCustodyPreopenRace>,
) -> (PeerReceipt, PeerReceipt, bool, bool) {
    let (client, server, client_tracker, server_tracker) =
        contact_test_pair_with_forwarding_results_tracked(
            TestForwardingNode {
                store: server_store,
                mission: server_mission,
                policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
                clock: NodeCustodyClock::injected([0xb1; 16], 0, 0),
                reconciliation_exchanges_before_defer: None,
                preopen_custody_races: Vec::new(),
            },
            TestForwardingNode {
                store: client_store,
                mission: client_mission,
                policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
                clock: NodeCustodyClock::injected([0xb2; 16], 0, 0),
                reconciliation_exchanges_before_defer: None,
                preopen_custody_races: client_races,
            },
        )
        .await;
    (
        client.expect("client contact").receipt,
        server.expect("server contact").receipt,
        client_tracker.load(Ordering::Acquire),
        server_tracker.load(Ordering::Acquire),
    )
}
