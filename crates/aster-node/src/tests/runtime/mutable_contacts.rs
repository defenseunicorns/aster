use super::*;

async fn run_test_mutable_contact(
    client_store: Arc<Store>,
    server_store: Arc<Store>,
    client_mission: &IssuedMission,
    server_mission: &IssuedMission,
    interests: MutableSourceInterests,
) -> (PeerReceipt, PeerReceipt) {
    let (client_receipt, server_receipt, client_event_inserted, server_event_inserted) =
        run_test_mutable_contact_tracked(
            client_store,
            server_store,
            client_mission,
            server_mission,
            interests,
        )
        .await;
    assert!(
        !client_event_inserted && !server_event_inserted,
        "mutable-only reconciliation must not arm the private Event insertion tracker"
    );
    (client_receipt, server_receipt)
}

fn assert_mutable_convergence(
    store: &Store,
    policy: &ControlPolicySnapshot,
    topic: &Topic,
    scope: &Scope,
    expected_state: StateTransferId,
    expected_records: &[RecordTransferId],
    expected_record_current: RecordTransferId,
) {
    assert_eq!(
        store
            .state_inventory_with_policy(policy)
            .expect("converged State inventory")
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![expected_state]
    );
    let state_plan = store
        .prepare_state_projection_with_policy(policy, topic, scope, b"asset/network-state")
        .expect("converged State projection");
    assert_eq!(state_plan.candidates().len(), 1);
    assert_eq!(
        state_plan
            .current()
            .map(|candidate| candidate.state().transfer_id),
        Some(expected_state)
    );
    store
        .require_state_projection_plan_with_policy(policy, &state_plan)
        .expect("stable exact State projection");

    let mut expected_records = expected_records.to_vec();
    expected_records.sort_unstable();
    assert_eq!(
        store
            .record_inventory_with_policy(policy)
            .expect("converged Record inventory")
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        expected_records
    );
    let record_plan = store
        .prepare_record_projection_with_policy(policy, topic, scope, b"asset/network-record")
        .expect("converged Record projection");
    let mut candidate_ids = record_plan
        .candidates()
        .iter()
        .map(|candidate| candidate.record().transfer_id)
        .collect::<Vec<_>>();
    candidate_ids.sort_unstable();
    assert_eq!(candidate_ids, expected_records);
    let mut head_ids = record_plan
        .heads()
        .map(|candidate| candidate.record().transfer_id)
        .collect::<Vec<_>>();
    head_ids.sort_unstable();
    assert_eq!(head_ids, expected_records);
    assert_eq!(
        record_plan
            .current()
            .map(|candidate| candidate.record().transfer_id),
        Some(expected_record_current)
    );
    store
        .require_record_projection_plan_with_policy(policy, &record_plan)
        .expect("stable exact Record projection");
}

#[tokio::test]
async fn real_iroh_contact_converges_state_and_disconnected_record_siblings() {
    let mut issued = issue_missions(2);
    let client_mission = issued.remove(0);
    let server_mission = issued.remove(0);
    let topic = Topic::new("opaque").expect("mutable topic");
    let scope = Scope::new("test/runtime-contact").expect("mutable scope");
    let interests = MutableSourceInterests::new(
        vec![SourceInterestSelector::new(
            topic.clone(),
            scope.clone(),
            false,
        )],
        vec![SourceInterestSelector::new(
            topic.clone(),
            scope.clone(),
            false,
        )],
    );
    let client_root = root("mutable-network-client");
    let server_root = root("mutable-network-server");
    fs::create_dir_all(&client_root).expect("client root");
    fs::create_dir_all(&server_root).expect("server root");
    let authority = client_mission.credentials.mission_authority_id();
    assert_eq!(authority, server_mission.credentials.mission_authority_id());
    let client_store = Arc::new(
        Store::open_for_mission(client_root.join(STORE_FILE), authority).expect("client store"),
    );
    let server_store = Arc::new(
        Store::open_for_mission(server_root.join(STORE_FILE), authority).expect("server store"),
    );
    let client_policy = client_store
        .control_policy_snapshot()
        .expect("client policy");
    let server_policy = server_store
        .control_policy_snapshot()
        .expect("server policy");
    let mut client_sealer = ReferenceEnvelopeSealer::open(
        client_mission
            .credentials
            .fresh_bundle()
            .expect("client bundle"),
    )
    .expect("client sealer");
    let mut server_sealer = ReferenceEnvelopeSealer::open(
        server_mission
            .credentials
            .fresh_bundle()
            .expect("server bundle"),
    )
    .expect("server sealer");

    let state_reservation = client_store
        .reserve_state_with_policy(&client_policy, client_sealer.identity(), &topic, &scope)
        .expect("State reservation");
    let state_header = state_reservation
        .header(
            Priority::Immediate,
            b"asset/network-state".to_vec(),
            5,
            false,
            1,
        )
        .expect("State header");
    let sealed_state = client_sealer
        .seal_state(&state_header, b"ready")
        .expect("seal State")
        .bytes;
    let route = client_sealer
        .verify_state(&sealed_state)
        .expect("verify State route");
    let state = match client_sealer
        .verify_state_content(route, &sealed_state)
        .expect("verify State content")
    {
        StateContentVerification::ContentVerified { state, .. } => state,
        StateContentVerification::RouteOnly(_) => panic!("client has State content grant"),
    };
    let state_transfer_id = StateTransferId::new(state.envelope_id());
    client_store
        .commit_reserved_state_with_policy(
            &client_policy,
            &state_reservation,
            &state,
            &sealed_state,
        )
        .expect("commit State");

    let client_record_reservation = client_store
        .reserve_record_with_policy(&client_policy, client_sealer.identity(), &topic, &scope)
        .expect("client Record reservation");
    let client_record_header = client_record_reservation
        .header(
            Priority::Immediate,
            b"asset/network-record".to_vec(),
            5,
            false,
            1,
        )
        .expect("client Record header");
    let client_record_bytes = client_sealer
        .seal_record(&client_record_header, b"alpha")
        .expect("seal client Record")
        .bytes;
    let route = client_sealer
        .verify_record(&client_record_bytes)
        .expect("verify client Record route");
    let client_record = match client_sealer
        .verify_record_content(route, &client_record_bytes)
        .expect("verify client Record content")
    {
        RecordContentVerification::ContentVerified { record, .. } => record,
        RecordContentVerification::RouteOnly(_) => panic!("client has Record content grant"),
    };
    let client_record_transfer_id = RecordTransferId::new(client_record.envelope_id());
    let client_record_semantic_id = client_record.item_id();
    client_store
        .commit_reserved_record_with_policy(
            &client_policy,
            &client_record_reservation,
            &client_record,
            &client_record_bytes,
        )
        .expect("commit client Record");

    let server_record_reservation = server_store
        .reserve_record_with_policy(&server_policy, server_sealer.identity(), &topic, &scope)
        .expect("server Record reservation");
    let server_record_header = server_record_reservation
        .header(
            Priority::Immediate,
            b"asset/network-record".to_vec(),
            5,
            false,
            1,
        )
        .expect("server Record header");
    let server_record_bytes = server_sealer
        .seal_record(&server_record_header, b"bravo")
        .expect("seal server Record")
        .bytes;
    let route = server_sealer
        .verify_record(&server_record_bytes)
        .expect("verify server Record route");
    let server_record = match server_sealer
        .verify_record_content(route, &server_record_bytes)
        .expect("verify server Record content")
    {
        RecordContentVerification::ContentVerified { record, .. } => record,
        RecordContentVerification::RouteOnly(_) => panic!("server has Record content grant"),
    };
    let server_record_transfer_id = RecordTransferId::new(server_record.envelope_id());
    let server_record_semantic_id = server_record.item_id();
    server_store
        .commit_reserved_record_with_policy(
            &server_policy,
            &server_record_reservation,
            &server_record,
            &server_record_bytes,
        )
        .expect("commit server Record");

    let (server_owner, server) = bind_owned_direct_test_endpoint().await;
    let (client_owner, client) = bind_owned_direct_test_endpoint().await;
    let server_task = tokio::spawn({
        let server = server.clone();
        let store = server_store.clone();
        let credentials = server_mission.credentials.clone();
        let allowed = BTreeSet::from([client.id()]);
        let peer = MissionPeerBinding::new(client.id(), client_mission.identity);
        let interests = interests.clone();
        async move {
            let connection = server.accept(&allowed).await.expect("accept carrier");
            serve_connection(
                store,
                connection,
                credentials,
                peer,
                Arc::new(RwLock::new(())),
                interests,
            )
            .await
        }
    });
    let client_contact = sync_once_with_policy(
        client_store.clone(),
        &client,
        client_mission.credentials.clone(),
        MissionExpectedPeer {
            carrier: ExpectedPeer {
                id: server.id(),
                address: port_loopback(&server),
            },
            mission: server_mission.identity,
        },
        Arc::new(RwLock::new(())),
        interests,
    )
    .await
    .expect("real Iroh mutable contact");
    let server_contact = server_task
        .await
        .expect("server task")
        .expect("server mutable contact");
    assert_eq!(contact_status(&client_contact.receipt), "pass");
    assert_eq!(contact_status(&server_contact.receipt), "pass");
    let expected_records = [client_record_transfer_id, server_record_transfer_id];
    let expected_record_current = if client_record_semantic_id > server_record_semantic_id {
        client_record_transfer_id
    } else {
        server_record_transfer_id
    };
    for (store, policy) in [
        (&*client_store, &client_policy),
        (&*server_store, &server_policy),
    ] {
        assert_mutable_convergence(
            store,
            policy,
            &topic,
            &scope,
            state_transfer_id,
            &expected_records,
            expected_record_current,
        );
    }

    client_owner
        .shutdown()
        .await
        .expect("client owner shutdown");
    server_owner
        .shutdown()
        .await
        .expect("server owner shutdown");
    drop(client_store);
    drop(server_store);

    let client_store =
        Store::open_for_mission(client_root.join(STORE_FILE), authority).expect("reopen client");
    let server_store =
        Store::open_for_mission(server_root.join(STORE_FILE), authority).expect("reopen server");
    for store in [&client_store, &server_store] {
        let policy = store
            .control_policy_snapshot()
            .expect("reopened settled policy");
        assert_mutable_convergence(
            store,
            &policy,
            &topic,
            &scope,
            state_transfer_id,
            &expected_records,
            expected_record_current,
        );
    }
    drop(client_store);
    drop(server_store);
    fs::remove_dir_all(client_root).expect("remove client root");
    fs::remove_dir_all(server_root).expect("remove server root");
}

#[tokio::test]
async fn real_iroh_mutable_capacity_defers_both_directions_then_progresses_after_reopen() {
    let mut issued = issue_missions(2);
    let client_mission = issued.remove(0);
    let server_mission = issued.remove(0);
    let topic = Topic::new("opaque").expect("mutable topic");
    let scope = Scope::new("test/runtime-contact").expect("mutable scope");
    let interests = MutableSourceInterests::new(
        vec![SourceInterestSelector::new(
            topic.clone(),
            scope.clone(),
            false,
        )],
        vec![SourceInterestSelector::new(
            topic.clone(),
            scope.clone(),
            false,
        )],
    );
    let client_root = root("mutable-capacity-client");
    let server_root = root("mutable-capacity-server");
    fs::create_dir_all(&client_root).expect("client root");
    fs::create_dir_all(&server_root).expect("server root");
    let client_path = client_root.join(STORE_FILE);
    let server_path = server_root.join(STORE_FILE);
    let authority = client_mission.credentials.mission_authority_id();
    assert_eq!(authority, server_mission.credentials.mission_authority_id());
    let constrained_limits = StoreLimits::new(
        MAX_CONTROL_ITEMS + CUSTODY_EMERGENCY_ITEM_RESERVE + 1,
        DEFAULT_MAX_TOTAL_PAYLOAD_BYTES,
    )
    .expect("one ordinary-item store limits");
    let client_store = Arc::new(
        Store::open_with_limits_for_mission(&client_path, constrained_limits, authority)
            .expect("constrained client store"),
    );
    let server_store = Arc::new(
        Store::open_with_limits_for_mission(&server_path, constrained_limits, authority)
            .expect("constrained server store"),
    );
    let mut client_sealer = ReferenceEnvelopeSealer::open(
        client_mission
            .credentials
            .fresh_bundle()
            .expect("client bundle"),
    )
    .expect("client sealer");
    let mut server_sealer = ReferenceEnvelopeSealer::open(
        server_mission
            .credentials
            .fresh_bundle()
            .expect("server bundle"),
    )
    .expect("server sealer");
    let state_id = publish_test_state(
        &client_store,
        &mut client_sealer,
        &topic,
        &scope,
        b"asset/network-state",
        b"state",
    );
    let record_id = publish_test_record(
        &server_store,
        &mut server_sealer,
        &topic,
        &scope,
        b"asset/network-record",
        b"record",
    );
    drop((client_sealer, server_sealer));

    let (client_partial, server_partial) = run_test_mutable_contact(
        client_store.clone(),
        server_store.clone(),
        &client_mission,
        &server_mission,
        interests.clone(),
    )
    .await;
    assert_eq!(
        client_partial.mutable_remaining,
        server_partial.mutable_remaining
    );
    for receipt in [&client_partial, &server_partial] {
        assert_eq!(contact_status(receipt), "partial");
        assert_eq!(receipt.mutable_remaining, 2);
        assert_eq!(receipt.deferred_mutable_lanes, 0);
        assert_eq!(receipt.inserted, 0);
        assert_eq!(receipt.duplicates, 0);
        assert_eq!(receipt.offered, 1);
        assert_eq!(receipt.fetched, 1);
    }
    let client_policy = client_store
        .control_policy_snapshot()
        .expect("client constrained policy");
    let server_policy = server_store
        .control_policy_snapshot()
        .expect("server constrained policy");
    assert!(
        client_store
            .record_inventory_with_policy(&client_policy)
            .expect("client deferred Record inventory")
            .is_empty()
    );
    assert!(
        server_store
            .state_inventory_with_policy(&server_policy)
            .expect("server deferred State inventory")
            .is_empty()
    );
    drop((client_store, server_store));

    // The capacity rejection committed no partial mutable or causal state.
    for path in [&client_path, &server_path] {
        let reopened = Store::open_with_limits_for_mission(path, constrained_limits, authority)
            .expect("stable constrained reopen after deferral");
        assert_eq!(
            reopened.state_stats().expect("reopened State stats").states
                + reopened
                    .record_stats()
                    .expect("reopened Record stats")
                    .records,
            1
        );
    }

    // A later contact with available capacity must schedule the exact same
    // authenticated differences and converge without duplicate accounting.
    let client_store =
        Arc::new(Store::open_for_mission(&client_path, authority).expect("expanded client reopen"));
    let server_store =
        Arc::new(Store::open_for_mission(&server_path, authority).expect("expanded server reopen"));
    let (client_complete, server_complete) = run_test_mutable_contact(
        client_store.clone(),
        server_store.clone(),
        &client_mission,
        &server_mission,
        interests,
    )
    .await;
    for receipt in [&client_complete, &server_complete] {
        assert_eq!(contact_status(receipt), "pass");
        assert_eq!(receipt.mutable_remaining, 0);
        assert_eq!(receipt.deferred_mutable_lanes, 0);
        assert_eq!(receipt.inserted, 1);
        assert_eq!(receipt.duplicates, 0);
    }
    for store in [&*client_store, &*server_store] {
        let policy = store
            .control_policy_snapshot()
            .expect("converged mutable policy");
        assert_mutable_convergence(
            store,
            &policy,
            &topic,
            &scope,
            state_id,
            &[record_id],
            record_id,
        );
    }
    drop((client_store, server_store));

    for path in [&client_path, &server_path] {
        let reopened =
            Store::open_for_mission(path, authority).expect("stable converged mutable reopen");
        let policy = reopened
            .control_policy_snapshot()
            .expect("reopened converged policy");
        assert_mutable_convergence(
            &reopened,
            &policy,
            &topic,
            &scope,
            state_id,
            &[record_id],
            record_id,
        );
    }
    fs::remove_dir_all(client_root).expect("remove client root");
    fs::remove_dir_all(server_root).expect("remove server root");
}

#[tokio::test]
async fn real_iroh_mutable_cursors_prevent_offer_and_fetch_starvation_across_reopen() {
    let mut issued = issue_missions(2);
    let client_mission = issued.remove(0);
    let server_mission = issued.remove(0);
    let topic = Topic::new("opaque").expect("mutable topic");
    let scope = Scope::new("test/runtime-contact").expect("mutable scope");
    let interests = MutableSourceInterests::new(
        vec![SourceInterestSelector::new(
            topic.clone(),
            scope.clone(),
            false,
        )],
        Vec::new(),
    );
    let client_root = root("mutable-cursor-starvation-client");
    let server_root = root("mutable-cursor-starvation-server");
    fs::create_dir_all(&client_root).expect("client root");
    fs::create_dir_all(&server_root).expect("server root");
    let client_path = client_root.join(STORE_FILE);
    let server_path = server_root.join(STORE_FILE);
    let authority = client_mission.credentials.mission_authority_id();
    assert_eq!(authority, server_mission.credentials.mission_authority_id());

    let client_seed = Store::open_for_mission(&client_path, authority).expect("client seed");
    let server_seed = Store::open_for_mission(&server_path, authority).expect("server seed");
    let mut client_sealer = ReferenceEnvelopeSealer::open(
        client_mission
            .credentials
            .fresh_bundle()
            .expect("client bundle"),
    )
    .expect("client sealer");
    let mut server_sealer = ReferenceEnvelopeSealer::open(
        server_mission
            .credentials
            .fresh_bundle()
            .expect("server bundle"),
    )
    .expect("server sealer");
    let (client_poison, client_small) = publish_ordered_starvation_states(
        &client_seed,
        &mut client_sealer,
        &topic,
        &scope,
        "client",
    );
    let (server_poison, server_small) = publish_ordered_starvation_states(
        &server_seed,
        &mut server_sealer,
        &topic,
        &scope,
        "server",
    );
    assert!(client_poison < client_small);
    assert!(server_poison < server_small);
    let client_local_bytes = client_seed
        .state_stats()
        .expect("client seed stats")
        .total_sealed_bytes;
    let server_local_bytes = server_seed
        .state_stats()
        .expect("server seed stats")
        .total_sealed_bytes;
    let client_small_bytes = u64::try_from(
        client_seed
            .get_state(client_small)
            .expect("client small lookup")
            .expect("client small State")
            .sealed
            .len(),
    )
    .expect("client small sealed length");
    let server_small_bytes = u64::try_from(
        server_seed
            .get_state(server_small)
            .expect("server small lookup")
            .expect("server small State")
            .sealed
            .len(),
    )
    .expect("server small sealed length");
    drop((client_seed, server_seed, client_sealer, server_sealer));

    let ordinary_items = 3;
    let client_limits = StoreLimits::new(
        MAX_CONTROL_ITEMS + CUSTODY_EMERGENCY_ITEM_RESERVE + ordinary_items,
        MAX_CONTROL_BYTES
            + CUSTODY_EMERGENCY_BYTE_RESERVE
            + client_local_bytes
            + server_small_bytes,
    )
    .expect("client starvation limits");
    let server_limits = StoreLimits::new(
        MAX_CONTROL_ITEMS + CUSTODY_EMERGENCY_ITEM_RESERVE + ordinary_items,
        MAX_CONTROL_BYTES
            + CUSTODY_EMERGENCY_BYTE_RESERVE
            + server_local_bytes
            + client_small_bytes,
    )
    .expect("server starvation limits");

    let client_store = Arc::new(
        Store::open_with_limits_for_mission(&client_path, client_limits, authority)
            .expect("constrained client reopen"),
    );
    let server_store = Arc::new(
        Store::open_with_limits_for_mission(&server_path, server_limits, authority)
            .expect("constrained server reopen"),
    );
    let (client_first, server_first) = run_test_mutable_contact(
        client_store.clone(),
        server_store.clone(),
        &client_mission,
        &server_mission,
        interests.clone(),
    )
    .await;
    assert_eq!(
        client_first.mutable_remaining,
        server_first.mutable_remaining
    );
    for receipt in [&client_first, &server_first] {
        assert_eq!(contact_status(receipt), "partial");
        assert_eq!(receipt.mutable_remaining, 4);
        assert_eq!(receipt.inserted, 0);
        assert_eq!(receipt.offered, 1);
        assert_eq!(receipt.fetched, 1);
    }
    assert!(
        client_store
            .get_state(server_small)
            .expect("client first lookup")
            .is_none()
    );
    assert!(
        server_store
            .get_state(client_small)
            .expect("server first lookup")
            .is_none()
    );
    assert_eq!(
        client_store
            .mutable_transfer_cursor(
                server_mission.identity,
                MutableTransferCursorClass::State,
                MutableTransferCursorMode::OfferToPeer,
            )
            .expect("first offer cursor"),
        Some(*client_poison.as_bytes())
    );
    assert_eq!(
        client_store
            .mutable_transfer_cursor(
                server_mission.identity,
                MutableTransferCursorClass::State,
                MutableTransferCursorMode::FetchFromPeer,
            )
            .expect("first fetch cursor"),
        Some(*server_poison.as_bytes())
    );
    drop((client_store, server_store));

    let client_store = Arc::new(
        Store::open_with_limits_for_mission(&client_path, client_limits, authority)
            .expect("client cursor reopen"),
    );
    let server_store = Arc::new(
        Store::open_with_limits_for_mission(&server_path, server_limits, authority)
            .expect("server cursor reopen"),
    );
    let (client_second, server_second) = run_test_mutable_contact(
        client_store.clone(),
        server_store.clone(),
        &client_mission,
        &server_mission,
        interests.clone(),
    )
    .await;
    assert_eq!(
        client_second.mutable_remaining,
        server_second.mutable_remaining
    );
    for receipt in [&client_second, &server_second] {
        assert_eq!(contact_status(receipt), "partial");
        assert_eq!(receipt.mutable_remaining, 2);
        assert_eq!(receipt.inserted, 1);
        assert_eq!(receipt.duplicates, 0);
    }
    assert!(
        client_store
            .get_state(server_small)
            .expect("client successor lookup")
            .is_some()
    );
    assert!(
        server_store
            .get_state(client_small)
            .expect("server successor lookup")
            .is_some()
    );
    assert_eq!(
        client_store
            .mutable_transfer_cursor(
                server_mission.identity,
                MutableTransferCursorClass::State,
                MutableTransferCursorMode::OfferToPeer,
            )
            .expect("successor offer cursor"),
        Some(*client_small.as_bytes())
    );
    assert_eq!(
        client_store
            .mutable_transfer_cursor(
                server_mission.identity,
                MutableTransferCursorClass::State,
                MutableTransferCursorMode::FetchFromPeer,
            )
            .expect("successor fetch cursor"),
        Some(*server_small.as_bytes())
    );
    drop((client_store, server_store));

    let client_store = Arc::new(
        Store::open_with_limits_for_mission(&client_path, client_limits, authority)
            .expect("client wrap reopen"),
    );
    let server_store = Arc::new(
        Store::open_with_limits_for_mission(&server_path, server_limits, authority)
            .expect("server wrap reopen"),
    );
    let (client_third, server_third) = run_test_mutable_contact(
        client_store.clone(),
        server_store.clone(),
        &client_mission,
        &server_mission,
        interests,
    )
    .await;
    assert_eq!(
        client_third.mutable_remaining,
        server_third.mutable_remaining
    );
    for receipt in [&client_third, &server_third] {
        assert_eq!(contact_status(receipt), "partial");
        assert_eq!(receipt.mutable_remaining, 2);
        assert_eq!(receipt.inserted, 0);
    }
    assert!(
        client_store
            .get_state(server_poison)
            .expect("client wrapped poison lookup")
            .is_none()
    );
    assert!(
        server_store
            .get_state(client_poison)
            .expect("server wrapped poison lookup")
            .is_none()
    );
    assert_eq!(
        client_store
            .mutable_transfer_cursor(
                server_mission.identity,
                MutableTransferCursorClass::State,
                MutableTransferCursorMode::OfferToPeer,
            )
            .expect("wrapped offer cursor"),
        Some(*client_poison.as_bytes())
    );
    assert_eq!(
        client_store
            .mutable_transfer_cursor(
                server_mission.identity,
                MutableTransferCursorClass::State,
                MutableTransferCursorMode::FetchFromPeer,
            )
            .expect("wrapped fetch cursor"),
        Some(*server_poison.as_bytes())
    );
    drop((client_store, server_store));

    fs::remove_dir_all(client_root).expect("remove client root");
    fs::remove_dir_all(server_root).expect("remove server root");
}

fn publish_ordered_starvation_states(
    store: &Store,
    sealer: &mut ReferenceEnvelopeSealer,
    topic: &Topic,
    scope: &Scope,
    label: &str,
) -> (StateTransferId, StateTransferId) {
    let policy = store
        .control_policy_snapshot()
        .expect("settled starvation policy");
    let poison_payload = vec![0xa5; 4 * 1024];
    let poison = (0..4_096u32)
        .find_map(|attempt| {
            let reservation = store
                .reserve_state_with_policy(&policy, sealer.identity(), topic, scope)
                .expect("poison State reservation");
            let logical_key = format!("cursor/{label}/poison/{attempt}").into_bytes();
            let header = reservation
                .header(
                    Priority::Routine,
                    logical_key,
                    u64::try_from(poison_payload.len()).expect("poison payload length"),
                    false,
                    1,
                )
                .expect("poison State header");
            let sealed = sealer
                .seal_state(&header, &poison_payload)
                .expect("seal poison State")
                .bytes;
            let route = sealer
                .verify_state(&sealed)
                .expect("verify poison State route");
            let state = match sealer
                .verify_state_content(route, &sealed)
                .expect("verify poison State content")
            {
                StateContentVerification::ContentVerified { state, .. } => state,
                StateContentVerification::RouteOnly(_) => {
                    panic!("test poison State lacks content grant")
                }
            };
            let id = StateTransferId::new(state.envelope_id());
            if id.as_bytes()[0] > 0x40 {
                return None;
            }
            store
                .commit_reserved_state_with_policy(&policy, &reservation, &state, &sealed)
                .expect("commit poison State");
            Some(id)
        })
        .expect("bounded poison search finds a low transfer ID");

    let small_payload = [0x5a];
    let small = (0..4_096u32)
        .find_map(|attempt| {
            let reservation = store
                .reserve_state_with_policy(&policy, sealer.identity(), topic, scope)
                .expect("small State reservation");
            let logical_key = format!("cursor/{label}/small/{attempt}").into_bytes();
            let header = reservation
                .header(
                    Priority::Routine,
                    logical_key,
                    u64::try_from(small_payload.len()).expect("small payload length"),
                    false,
                    1,
                )
                .expect("small State header");
            let sealed = sealer
                .seal_state(&header, &small_payload)
                .expect("seal small State")
                .bytes;
            let route = sealer
                .verify_state(&sealed)
                .expect("verify small State route");
            let state = match sealer
                .verify_state_content(route, &sealed)
                .expect("verify small State content")
            {
                StateContentVerification::ContentVerified { state, .. } => state,
                StateContentVerification::RouteOnly(_) => {
                    panic!("test small State lacks content grant")
                }
            };
            let id = StateTransferId::new(state.envelope_id());
            if id <= poison {
                return None;
            }
            store
                .commit_reserved_state_with_policy(&policy, &reservation, &state, &sealed)
                .expect("commit small State");
            Some(id)
        })
        .expect("bounded small search finds a successor transfer ID");
    (poison, small)
}
