#[test]
fn blob_interest_uses_static_epoch_one_exact_proof_and_receive_only_discloses_none() {
    let mut issued = issue_missions(1);
    let mission = issued.pop().expect("issued Blob-interest mission");
    let state = root("blob-interest-proof");
    fs::create_dir_all(&state).expect("Blob-interest state");
    let store = Store::open_for_mission(
        state.join(STORE_FILE),
        mission.credentials.mission_authority_id(),
    )
    .expect("Blob-interest store");
    let sealer = open_test_sealer(&mission.credentials);
    let scope = Scope::new("test/runtime-contact").expect("Blob scope");
    let topic = Topic::new("opaque").expect("Blob topic");
    assert_eq!(store.active_scope_epoch(&scope).expect("scope epoch"), None);
    store_blob_receive_fixture(&store, &topic, &scope);
    let interest = protected_blob_interest(&store, &sealer, true).expect("protected Blob interest");
    assert_eq!(interest.len(), 1);
    let selector = interest.selector(&topic, &scope).expect("exact selector");
    assert_eq!(selector.epoch(), 1);
    assert_eq!(
        selector.content_proof(),
        sealer
            .mint_blob_peer_content_proof(&scope, &topic, 1)
            .expect("epoch-one proof")
            .as_wire_bytes()
    );
    assert!(
        protected_blob_interest(&store, &sealer, false)
            .expect("ReceiveOnly Blob interest")
            .is_empty()
    );
    store.replace_blob_receive_interests(&[]).unwrap();
    assert!(
        protected_blob_interest(&store, &sealer, true)
            .unwrap()
            .is_empty()
    );
    assert!(store.blob_receive_interests().unwrap().is_empty());
    store_blob_receive_fixture(&store, &Topic::new("not-granted").unwrap(), &scope);
    assert!(
        protected_blob_interest(&store, &sealer, true)
            .expect("unauthorized selector is omitted")
            .is_empty()
    );
    drop(store);
    fs::remove_dir_all(state).expect("Blob-interest cleanup");
}

fn store_blob_receive_fixture_at(
    state: &Path,
    mission: &UnprotectedReferenceMission,
    topic: &Topic,
    scope: &Scope,
) {
    fs::create_dir_all(state).unwrap();
    let store =
        Store::open_for_mission(state.join(STORE_FILE), mission.mission_authority_id()).unwrap();
    store_blob_receive_fixture(&store, topic, scope);
}

fn store_blob_receive_fixture(store: &Store, topic: &Topic, scope: &Scope) {
    store
        .replace_blob_receive_interests(&[aster_redb_store::BlobReceiveInterest::new(
            topic.clone(),
            scope.clone(),
        )])
        .unwrap();
}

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
            .try_send(BlobReceivePolicyCommand::GetInterests { response })
            .unwrap();
    }
    let flood = tokio::spawn(async move {
        loop {
            let (response, _received) = oneshot::channel();
            if policy_sender
                .send(BlobReceivePolicyCommand::GetInterests { response })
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
    ($name:ident, $server:expr) => {
        #[tokio::test]
        async fn $name() {
            blob_policy_admitted_transfer_finishes($server).await;
        }
    };
}

blob_policy_profile_test!(blob_receive_policy_admitted_server_finishes, true);
blob_policy_profile_test!(blob_receive_policy_admitted_client_finishes, false);

async fn blob_policy_admitted_transfer_finishes(receiver_is_server: bool) {
    let services = control_test_services([0x92; 32]);
    let case = format!("v9-server-{receiver_is_server}");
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
        publish_test_profile5_pack(store, verifier, topic, scope, counter, bytes, None)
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
    // contact cannot replace the incoming publication on the next retry.
    let source_direction = if receiver_is_server {
        EventDirection::ToSessionResponder
    } else {
        EventDirection::ToSessionInitiator
    };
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
    // Select the distinct outgoing publication on the reverse turn even after
    // the incoming publication has completed locally.
    let reverse_direction = if receiver_is_server {
        EventDirection::ToSessionInitiator
    } else {
        EventDirection::ToSessionResponder
    };
    receiver
        .compare_and_advance_mutable_transfer_cursor(
            services.member.identity(),
            MutableTransferCursorClass::BlobStream,
            mutable_transfer_cursor_mode(reverse_direction),
            None,
            *incoming.as_bytes(),
        )
        .unwrap();
    let source_cache = test_event_route_cache(&source, &services.member);
    let receiver_cache = test_event_route_cache(&receiver, &services.other);
    let fault = blob_receive_policy_test_hooks::pause_sender(&source);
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
            SEMANTIC_PROTOCOL_V9,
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
    timeout(Duration::from_secs(20), fault.paused.notified())
        .await
        .unwrap();
    timeout(
        Duration::from_secs(3),
        receiver_cache
            .blob_receive_policy
            .replace(receiver.clone(), Vec::new()),
    )
    .await
    .expect("clear must not wait for blocked peer")
    .unwrap();
    assert!(receiver.get_blob(incoming).unwrap().is_none());
    assert!(receiver.get_blob(outgoing).unwrap().is_some());
    if receiver_is_server {
        // Both peers already exchanged interests on this connection. The
        // reverse transfer has not been admitted yet and must recheck policy.
        source_cache
            .blob_receive_policy
            .replace(source.clone(), Vec::new())
            .await
            .unwrap();
    }
    fault.release.notify_one();
    let (client_result, server_result) = timeout(Duration::from_secs(20), running)
        .await
        .unwrap()
        .unwrap();
    assert!(client_result.is_ok(), "client: {:?}", client_result.err());
    assert!(server_result.is_ok(), "server: {:?}", server_result.err());
    assert_eq!(
        source.get_blob(outgoing).unwrap().is_some(),
        !receiver_is_server,
        "new reverse admission must use live policy on the existing connection"
    );
    assert!(
        receiver.get_blob(incoming).unwrap().is_some(),
        "already admitted transfer must finish after setter success"
    );
    assert_eq!(
        source
            .mutable_transfer_cursor(
                services.other.identity(),
                MutableTransferCursorClass::BlobStream,
                mutable_transfer_cursor_mode(source_direction),
            )
            .unwrap(),
        Some(*incoming.as_bytes()),
        "completed transfer settles the send cursor"
    );
    drop(fault);
    source_cache
        .blob_receive_policy
        .replace(source.clone(), interests.clone())
        .await
        .unwrap();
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
    assert!(source.get_blob(outgoing).unwrap().is_some());
    drop(source);
    drop(receiver);
    fs::remove_dir_all(source_root).unwrap();
    fs::remove_dir_all(receiver_root).unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blob_receive_policy_bypasses_queued_subscription_and_contact_lease() {
    use crate::application::{
        EventClientContext, EventClientId, EventPublicationSession, EventSubscriptionRequest,
    };
    let state = root("blob-policy-behind-subscription");
    fs::create_dir_all(&state).expect("policy-lease state");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700))
        .expect("owner-only policy-lease state");
    let services = control_test_services([0xd1; 32]);
    let policy_lock = Arc::new(RwLock::new(()));
    let blocking_lease = policy_lock.clone().read_owned().await;
    let (application_sender, application_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let application_admission = Arc::new(AtomicBool::new(true));
    let (blob_policy_sender, blob_policy_receiver) = mpsc::channel(BLOB_WORKER_CAPACITY);
    let blobs = SelectedBlobHandle::new(
        application_sender.clone(),
        blob_policy_sender,
        application_admission.clone(),
        services.authority.identity(),
        services.authority.mission_authority_id(),
    );
    let (_control_sender, control_receiver) = mpsc::channel(CONTROL_COMMAND_CAPACITY);
    let (_contact_sender, ordered_event_contact_receiver) =
        mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY);
    let (shutdown_sender, shutdown_receiver) = mpsc::channel(1);
    let (ready_sender, ready_receiver) = oneshot::channel();
    let (before_loop_ready, before_loop_reached) = oneshot::channel();
    let (before_loop_release, release_loop) = oneshot::channel();
    let (zeroization_queued, _zeroization_observer) = oneshot::channel();
    let (application_polled, mut application_poll_observer) = mpsc::unbounded_channel();
    let (lease_observations, mut lease_observer) = mpsc::unbounded_channel();
    let mut actor = tokio::spawn(run_node_actor_inner(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: services.authority.clone(),
            peers: Vec::new(),
            mutable_interests: Default::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        SelectedForwardingConfig::default(),
        Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
        NodeActorChannels {
            handle_sigint: false,
            iroh_transport_enabled: false,
            prepared_iroh_port: None,
            deferred_iroh_port: None,
            prebind_ready: None,
            automatic_event_transports: None,
            embedded_zeroization: None,
            automatic_iroh_event_peer: None,
            automatic_iroh_event_registration: None,
            application_receiver,
            peer_changes: None,
            blob_policy_receiver,
            application_admission,
            transport_admission: Arc::new(TransportAdmission::open()),
            control_receiver,
            ordered_event_contact_receiver,
            shutdown_receiver,
            ready: ready_sender,
            contact_activity: Arc::new(ContactActivityProbe::default()),
            test_control: Some(RunNodeActorTestControl {
                allow_legacy_publication_fixture: false,
                policy_lease: Some(PolicyLeaseTestControl {
                    lock: policy_lock,
                    application_polled,
                    observations: lease_observations,
                }),
                event_operation_audit: None,
                before_loop_ready,
                before_loop_release: release_loop,
                zeroization_queued,
                blob_worker_fatal_on_shutdown: false,
                blob_maintenance_gate: None,
                blob_final_read_gate: None,
                event_group_execution_gate: None,
                outbound_contact: None,
                contact_lifecycle: None,
                initial_peer_contact_activity: Vec::new(),
            }),
        },
    ));
    match timeout(Duration::from_secs(10), ready_receiver).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => panic!(
            "policy-lease actor readiness channel failed ({error}); actor={:?}",
            (&mut actor).await
        ),
        Err(error) => panic!(
            "policy-lease actor readiness timed out ({error}); actor={:?}",
            (&mut actor).await
        ),
    }
    timeout(Duration::from_secs(10), before_loop_reached)
        .await
        .expect("policy-lease loop gate deadline")
        .expect("policy-lease loop gate");

    let command = {
        let (response, _received) = oneshot::channel();
        SelectedApplicationCommand::Event(SelectedEventCommand::Subscribe {
            request: EventSubscriptionRequest {
                client: EventClientContext {
                    client_id: EventClientId::new(b"policy-lease-test".to_vec())
                        .expect("bounded client id"),
                    session: EventPublicationSession::new(1).expect("nonzero session"),
                },
                operation_key: b"policy-lease-test".to_vec(),
                topic: services.topic.clone(),
                scope: services.scope.clone(),
                include_descendant_scopes: false,
            },
            response,
        })
    };
    application_sender
        .send(command)
        .await
        .expect("queue application command");
    let policy_without_actor =
        timeout(Duration::from_secs(3), blobs.blob_receive_interests()).await;
    before_loop_release.send(()).unwrap();
    assert!(policy_without_actor.unwrap().unwrap().is_empty());
    timeout(Duration::from_secs(10), application_poll_observer.recv())
        .await
        .expect("application lease poll deadline")
        .expect("application lease polled");

    {
        let interests = vec![aster_redb_store::BlobReceiveInterest::new(
            services.topic.clone(),
            services.scope.clone(),
        )];
        timeout(
            Duration::from_secs(3),
            blobs.replace_blob_receive_interests(interests.clone()),
        )
        .await
        .expect("Blob policy must bypass the queued subscription and active contact lease")
        .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), blobs.blob_receive_interests())
                .await
                .unwrap()
                .unwrap(),
            interests
        );
        assert!(
            lease_observer.try_recv().is_err(),
            "ordinary subscription must remain blocked"
        );
    }

    drop(blocking_lease);
    assert_eq!(
        timeout(Duration::from_secs(5), lease_observer.recv())
            .await
            .unwrap()
            .unwrap(),
        PolicyLeaseObservation::Application
    );
    shutdown_sender.send(()).await.unwrap();
    timeout(Duration::from_secs(10), actor)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(blobs.blob_receive_interests().await.is_err());
    fs::remove_dir_all(state).unwrap();
}
