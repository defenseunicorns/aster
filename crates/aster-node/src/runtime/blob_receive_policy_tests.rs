#[tokio::test]
async fn live_blob_receive_policy_replaces_retries_clears_and_restarts() {
    let mut missions = issue_missions(1);
    let mission = missions.pop().unwrap();
    let state = root("live-blob-receive-policy");
    let config = TransportNeutralNodeConfig {
        state: state.clone(),
        mission: mission.credentials,
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    };
    let start = |config| {
        start_externally_supervised_local_node(
            config,
            SelectedForwardingConfig::default(),
            NodeOperatorOutputPolicy::default(),
        )
    };
    let node = start(config.clone()).await.unwrap();
    let blobs = node.selected_blobs();
    assert!(blobs.blob_receive_interests().await.unwrap().is_empty());
    let interests = vec![aster_redb_store::BlobReceiveInterest::new(
        Topic::new("opaque").unwrap(),
        Scope::new("test/runtime-contact").unwrap(),
    )];
    blobs
        .replace_blob_receive_interests(interests.clone())
        .await
        .unwrap();
    blobs
        .replace_blob_receive_interests(interests.clone())
        .await
        .unwrap();
    assert_eq!(blobs.blob_receive_interests().await.unwrap(), interests);
    assert!(
        blobs
            .replace_blob_receive_interests(vec![interests[0].clone(), interests[0].clone()])
            .await
            .is_err()
    );
    assert_eq!(blobs.blob_receive_interests().await.unwrap(), interests);
    node.shutdown().await.unwrap();
    let node = start(config.clone()).await.unwrap();
    assert_eq!(
        node.selected_blobs()
            .blob_receive_interests()
            .await
            .unwrap(),
        interests
    );
    node.selected_blobs()
        .replace_blob_receive_interests(Vec::new())
        .await
        .unwrap();
    node.shutdown().await.unwrap();
    let node = start(config).await.unwrap();
    assert!(
        node.selected_blobs()
            .blob_receive_interests()
            .await
            .unwrap()
            .is_empty()
    );
    node.shutdown().await.unwrap();
    fs::remove_dir_all(state).unwrap();
}

#[tokio::test]
async fn blob_receive_policy_flood_preserves_ordinary_application_progress() {
    let services = control_test_services([0x97; 32]);
    let state = root("blob-policy-ingress-fairness");
    let (application_sender, application_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let (policy_sender, policy_receiver) = mpsc::channel(BLOB_WORKER_CAPACITY);
    let admission = Arc::new(AtomicBool::new(true));
    let (_controls, control_receiver) = mpsc::channel(CONTROL_COMMAND_CAPACITY);
    let (_contacts, contact_receiver) = mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY);
    let (shutdown, shutdown_receiver) = mpsc::channel(1);
    let (ready, ready_receiver) = oneshot::channel();
    let mut channels = NodeActorChannels::new(
        application_receiver,
        admission,
        Arc::new(TransportAdmission::open()),
        control_receiver,
        contact_receiver,
        shutdown_receiver,
        ready,
    );
    channels.handle_sigint = false;
    channels.iroh_transport_enabled = false;
    channels.blob_policy_receiver = policy_receiver;
    for _ in 0..BLOB_WORKER_CAPACITY {
        let (response, _received) = oneshot::channel();
        policy_sender
            .try_send(SelectedBlobCommand::GetInterests { response })
            .unwrap();
    }
    let flood = tokio::spawn(async move {
        loop {
            let (response, _received) = oneshot::channel();
            if policy_sender
                .send(SelectedBlobCommand::GetInterests { response })
                .await
                .is_err()
            {
                break;
            }
        }
    });
    let actor = tokio::spawn(run_node_actor_inner(
        NodeConfig {
            state: state.clone(),
            bind: "127.0.0.1:0".parse().unwrap(),
            mission: services.member,
            peers: Vec::new(),
            mutable_interests: Default::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        SelectedForwardingConfig::default(),
        Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
        channels,
    ));
    timeout(Duration::from_secs(10), ready_receiver)
        .await
        .unwrap()
        .unwrap();
    let (response, received) = oneshot::channel();
    application_sender
        .send(SelectedApplicationCommand::Event(
            SelectedEventCommand::Status { response },
        ))
        .await
        .unwrap();
    let status = timeout(Duration::from_secs(3), received).await;
    shutdown.send(()).await.unwrap();
    timeout(Duration::from_secs(10), actor)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    flood.await.unwrap();
    fs::remove_dir_all(state).unwrap();
    status
        .expect("ordinary status must progress during a saturated policy ingress")
        .unwrap()
        .unwrap();
}

macro_rules! blob_policy_profile_test {
    ($name:ident, $version:expr, $server:expr, $terminal:expr) => {
        #[tokio::test]
        async fn $name() {
            blob_policy_range_cancellation($version, $server, $terminal).await;
        }
    };
}

blob_policy_profile_test!(
    blob_receive_policy_profiles_v7_server_data,
    SEMANTIC_PROTOCOL_V7,
    true,
    false
);
blob_policy_profile_test!(
    blob_receive_policy_profiles_v7_server_terminal,
    SEMANTIC_PROTOCOL_V7,
    true,
    true
);
blob_policy_profile_test!(
    blob_receive_policy_profiles_v7_client_data,
    SEMANTIC_PROTOCOL_V7,
    false,
    false
);
blob_policy_profile_test!(
    blob_receive_policy_profiles_v7_client_terminal,
    SEMANTIC_PROTOCOL_V7,
    false,
    true
);
blob_policy_profile_test!(
    blob_receive_policy_profiles_v8_server_data,
    SEMANTIC_PROTOCOL_V8,
    true,
    false
);
blob_policy_profile_test!(
    blob_receive_policy_profiles_v8_server_terminal,
    SEMANTIC_PROTOCOL_V8,
    true,
    true
);
blob_policy_profile_test!(
    blob_receive_policy_profiles_v8_client_data,
    SEMANTIC_PROTOCOL_V8,
    false,
    false
);
blob_policy_profile_test!(
    blob_receive_policy_profiles_v8_client_terminal,
    SEMANTIC_PROTOCOL_V8,
    false,
    true
);
blob_policy_profile_test!(
    blob_receive_policy_profiles_v9_server_data,
    SEMANTIC_PROTOCOL_V9,
    true,
    false
);
blob_policy_profile_test!(
    blob_receive_policy_profiles_v9_server_terminal,
    SEMANTIC_PROTOCOL_V9,
    true,
    true
);
blob_policy_profile_test!(
    blob_receive_policy_profiles_v9_client_data,
    SEMANTIC_PROTOCOL_V9,
    false,
    false
);
blob_policy_profile_test!(
    blob_receive_policy_profiles_v9_client_terminal,
    SEMANTIC_PROTOCOL_V9,
    false,
    true
);

async fn blob_policy_range_cancellation(version: u16, receiver_is_server: bool, terminal: bool) {
    let services = control_test_services([0x92; 32]);
    let case = format!("v{version}-server-{receiver_is_server}-terminal-{terminal}");
    let source_root = root(&format!("policy-range-source-{case}"));
    let receiver_root = root(&format!("policy-range-receiver-{case}"));
    fs::create_dir_all(&source_root).unwrap();
    fs::create_dir_all(&receiver_root).unwrap();
    let authority = services.member.mission_authority_id();
    let source =
        Arc::new(Store::open_for_mission(source_root.join(STORE_FILE), authority).unwrap());
    let receiver =
        Arc::new(Store::open_for_mission(receiver_root.join(STORE_FILE), authority).unwrap());
    let interests = vec![aster_redb_store::BlobReceiveInterest::new(
        services.topic.clone(),
        services.scope.clone(),
    )];
    for store in [&source, &receiver] {
        store.replace_blob_receive_interests(&interests).unwrap();
    }
    let publish = |store: &Store,
                   verifier: &mut ReferenceEnvelopeSealer,
                   topic: &Topic,
                   scope: &Scope,
                   counter,
                   bytes: &[u8]| {
        if version == SEMANTIC_PROTOCOL_V9 {
            publish_test_profile5_pack(store, verifier, topic, scope, counter, bytes, None)
        } else {
            publish_test_blob(store, verifier, topic, scope, counter, bytes)
        }
    };
    let incoming = publish(
        &source,
        &mut open_test_sealer(&services.member),
        &services.topic,
        &services.scope,
        1,
        &[0x36; 192 * 1024],
    );
    let outgoing = publish(
        &receiver,
        &mut open_test_sealer(&services.other),
        &services.topic,
        &services.scope,
        1,
        &[0x47; 8 * 1024],
    );
    // Profile 5 selects one publication per contact in cursor order. Anchor
    // that cursor past the reverse publication so receiving it during this
    // contact cannot replace the cancelled publication on the next retry.
    let source_direction = if receiver_is_server {
        EventDirection::ToSessionResponder
    } else {
        EventDirection::ToSessionInitiator
    };
    if version == SEMANTIC_PROTOCOL_V9 {
        assert!(
            source
                .compare_and_advance_mutable_transfer_cursor(
                    services.other.identity(),
                    MutableTransferCursorClass::BlobStream,
                    mutable_transfer_cursor_mode(source_direction),
                    None,
                    *outgoing.as_bytes(),
                )
                .unwrap()
        );
    }
    let source_cache = test_event_route_cache(&source, &services.member);
    let receiver_cache = test_event_route_cache(&receiver, &services.other);
    let fault = blob_ranges_stream_test::install_boundary(
        &source,
        &receiver,
        false,
        match (version == SEMANTIC_PROTOCOL_V9, terminal) {
            (true, false) => StreamBoundary::NativeReceivePolicy,
            (true, true) => StreamBoundary::NativeReceiveTerminal,
            (false, false) => StreamBoundary::SenderLifecycle,
            (false, true) => StreamBoundary::ReceiveTerminal,
        },
    );
    let contact = |source: Arc<Store>,
                   receiver: Arc<Store>,
                   source_cache: Arc<AuthenticatedEventRouteCache>,
                   receiver_cache: Arc<AuthenticatedEventRouteCache>| {
        let (
            server_store,
            server_mission,
            server_cache,
            client_store,
            client_mission,
            client_cache,
        ) = if receiver_is_server {
            (
                receiver,
                services.other.clone(),
                receiver_cache,
                source,
                services.member.clone(),
                source_cache,
            )
        } else {
            (
                source,
                services.member.clone(),
                source_cache,
                receiver,
                services.other.clone(),
                receiver_cache,
            )
        };
        with_test_semantic_version(
            version,
            blob_contact_test_pair_with_caches_results(
                server_store,
                server_mission,
                MutableSourceInterests::default(),
                server_cache,
                client_store,
                client_mission,
                MutableSourceInterests::default(),
                client_cache,
                None,
                None,
                None,
                None,
                0,
            ),
        )
    };
    let running = tokio::spawn(contact(
        source.clone(),
        receiver.clone(),
        source_cache.clone(),
        receiver_cache.clone(),
    ));
    timeout(Duration::from_secs(20), async {
        if !terminal {
            fault.sender_paused.notified().await;
        }
        if terminal || version != SEMANTIC_PROTOCOL_V9 {
            fault.receiver_paused.notified().await;
        }
    })
    .await
    .unwrap();
    timeout(
        Duration::from_secs(3),
        receiver_cache
            .blob_receive_policy
            .replace(receiver.clone(), Vec::new()),
    )
    .await
    .expect("cancel must not wait for blocked peer")
    .unwrap();
    assert!(receiver.get_blob(incoming).unwrap().is_none());
    if version != SEMANTIC_PROTOCOL_V9 {
        assert!(receiver.pending_blob_source(incoming).unwrap().is_some());
    }
    assert!(receiver.get_blob(outgoing).unwrap().is_some());
    fault.release_sender.notify_one();
    fault.release_receiver.notify_one();
    let (client_result, server_result) = timeout(Duration::from_secs(20), running)
        .await
        .unwrap()
        .unwrap();
    assert!(client_result.is_ok(), "client: {:?}", client_result.err());
    assert!(server_result.is_ok(), "server: {:?}", server_result.err());
    assert!(
        source.get_blob(outgoing).unwrap().is_some(),
        "removal must preserve serving and reverse receive"
    );
    assert!(
        receiver.get_blob(incoming).unwrap().is_none(),
        "no stale promotion after setter success"
    );
    if version == SEMANTIC_PROTOCOL_V9 {
        assert_eq!(
            source
                .mutable_transfer_cursor(
                    services.other.identity(),
                    MutableTransferCursorClass::BlobStream,
                    mutable_transfer_cursor_mode(source_direction),
                )
                .unwrap(),
            Some(*outgoing.as_bytes()),
            "cancellation must not settle the send cursor"
        );
    }
    blob_ranges_stream_test::remove(&source);
    blob_ranges_stream_test::remove(&receiver);
    receiver_cache
        .blob_receive_policy
        .replace(receiver.clone(), interests)
        .await
        .unwrap();
    let (client, server) = contact(
        source.clone(),
        receiver.clone(),
        source_cache,
        receiver_cache,
    )
    .await;
    assert!(client.is_ok(), "retry client: {:?}", client.err());
    assert!(server.is_ok(), "retry server: {:?}", server.err());
    assert!(receiver.get_blob(incoming).unwrap().is_some());
    drop(source);
    drop(receiver);
    fs::remove_dir_all(source_root).unwrap();
    fs::remove_dir_all(receiver_root).unwrap();
}

#[tokio::test]
async fn blob_receive_policy_rejects_stale_source_and_retains_pending_progress() {
    let services = control_test_services([0x95; 32]);
    let source_root = root("policy-admission-source");
    let target_root = root("policy-admission-target");
    for path in [&source_root, &target_root] {
        fs::create_dir_all(path).unwrap();
    }
    let authority = services.member.mission_authority_id();
    let source = Store::open_for_mission(source_root.join(STORE_FILE), authority).unwrap();
    let target =
        Arc::new(Store::open_for_mission(target_root.join(STORE_FILE), authority).unwrap());
    let transfer = publish_test_blob(
        &source,
        &mut open_test_sealer(&services.member),
        &services.topic,
        &services.scope,
        1,
        &[9; 4096],
    );
    let sealed = source.get_blob(transfer).unwrap().unwrap().sealed;
    let mut verifier = open_test_sealer(&services.other);
    let cache = test_event_route_cache(&target, &services.other);
    let interests = vec![aster_redb_store::BlobReceiveInterest::new(
        services.topic.clone(),
        services.scope.clone(),
    )];
    cache
        .blob_receive_policy
        .replace(target.clone(), interests.clone())
        .await
        .unwrap();
    let advertised =
        protected_blob_interest(&target, &verifier, &MutableSourceInterests::default(), true)
            .unwrap();
    let (_, session, _) = blob_stream::tests::mission_pair_from_bundles(
        &services.member.fresh_bundle().unwrap().to_bytes().unwrap(),
        &services.other.fresh_bundle().unwrap().to_bytes().unwrap(),
    );
    let peer = session.peer_observation().mission_id();
    let commitments = session.peer_route_grant_commitments().to_vec();
    let guard = EventLaneGuard::capture(
        Arc::new(RwLock::new(())).read_owned().await,
        &target,
        verifier.identity(),
        peer,
        0,
    )
    .unwrap();
    cache
        .blob_receive_policy
        .replace(target.clone(), Vec::new())
        .await
        .unwrap();
    CONTACT_EVENT_ROUTE_CACHE
        .scope(cache.clone(), async {
            let admission = MutablePeerAdmission {
                peer,
                commitments: &commitments,
                interest: MutableReceiveInterest::Blob(&advertised),
            };
            assert_eq!(
                accept_received_mutable(
                    &target,
                    &guard,
                    &mut verifier,
                    admission,
                    MutableTransferId::Blob(transfer),
                    &sealed,
                    None
                )
                .unwrap()
                .0,
                MutableApplyDisposition::DeferredCapacity
            );
            assert!(target.pending_blob_source(transfer).unwrap().is_none());
            cache
                .blob_receive_policy
                .replace(target.clone(), interests)
                .await
                .unwrap();
            assert_eq!(
                accept_received_mutable(
                    &target,
                    &guard,
                    &mut verifier,
                    admission,
                    MutableTransferId::Blob(transfer),
                    &sealed,
                    None
                )
                .unwrap()
                .0,
                MutableApplyDisposition::Inserted
            );
            let retained = target.pending_blob_source(transfer).unwrap().unwrap();
            cache
                .blob_receive_policy
                .replace(target.clone(), Vec::new())
                .await
                .unwrap();
            assert!(
                selected_pending_blob_contact_work(
                    &target,
                    &guard,
                    &mut verifier,
                    &advertised,
                    None,
                    BlobContactMode::DurableOnly
                )
                .unwrap()
                .is_none()
            );
            assert_eq!(
                target.pending_blob_source(transfer).unwrap().unwrap(),
                retained
            );
        })
        .await;
    drop(target);
    drop(source);
    fs::remove_dir_all(source_root).unwrap();
    fs::remove_dir_all(target_root).unwrap();
}
