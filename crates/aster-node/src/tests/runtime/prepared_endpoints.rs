use super::*;

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prepared_iroh_port_requires_exact_bind_policy() {
    // Break caught: prepared startup must not describe one relay/direct
    // policy while the already-bound endpoint enforces another.
    async fn bind_case(
        name: &str,
        startup: IrohEndpointStartupConfig,
    ) -> (
        PathBuf,
        NodeConfig,
        aster_iroh::IrohEndpointOwner,
        IrohNodePort,
    ) {
        let state = root(name);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&state)
            .expect("prepared policy state");
        let identity = NodeIdentity::load_or_create(&state).expect("prepared policy identity");
        let (owner, port) = bind_owned(identity.secret().expect("prepared policy secret"), startup)
            .await
            .expect("prepared policy endpoint");
        let bind = port
            .bound_sockets()
            .into_iter()
            .find(SocketAddr::is_ipv4)
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
        (
            state.clone(),
            NodeConfig {
                state,
                bind,
                mission: test_mission(),
                peers: Vec::new(),
                mutable_interests: MutableSourceInterests::default(),
                sync_interval: Duration::from_millis(20),
                run_for: None,
                application: NodeApplication::Relay,
            },
            owner,
            port,
        )
    }

    async fn assert_match(
        name: &str,
        startup: IrohEndpointStartupConfig,
        forwarding: SelectedForwardingConfig,
    ) {
        let (state, config, owner, port) = bind_case(name, startup).await;
        let running = start_supervised_node_with_prepared_iroh_port(
            config,
            forwarding,
            NodeOperatorOutputPolicy::default(),
            port,
        )
        .await
        .expect("matching prepared bind policy");
        running.shutdown().await.expect("matching node shutdown");
        owner.shutdown().await.expect("matching owner shutdown");
        fs::remove_dir_all(state).expect("matching policy cleanup");
    }

    async fn assert_mismatch(
        name: &str,
        startup: IrohEndpointStartupConfig,
        forwarding: SelectedForwardingConfig,
        expected: aster_iroh::IrohBindPolicy,
    ) {
        let actual = startup.bind_policy().expect("actual bind policy");
        let (state, config, owner, port) = bind_case(name, startup).await;
        let error = match start_supervised_node_with_prepared_iroh_port(
            config,
            forwarding,
            NodeOperatorOutputPolicy::default(),
            port,
        )
        .await
        {
            Ok(running) => {
                running
                    .shutdown()
                    .await
                    .expect("unexpected matching node shutdown");
                panic!("mismatched prepared bind policy reached readiness")
            }
            Err(error) => error,
        };
        assert!(matches!(
            error,
            NodeError::IrohBindPolicyMismatch {
                expected: observed_expected,
                actual: observed_actual,
            } if observed_expected == expected && observed_actual == actual
        ));
        owner.shutdown().await.expect("mismatch owner shutdown");
        fs::remove_dir_all(state).expect("mismatch policy cleanup");
    }

    let relay = aster_iroh::test_utils::RelayFixture::spawn()
        .await
        .expect("first policy relay");
    let other_relay = aster_iroh::test_utils::RelayFixture::spawn()
        .await
        .expect("second policy relay");
    let endpoint = || EndpointConfig::direct(SocketAddr::from(([127, 0, 0, 1], 0)));
    let direct = || IrohEndpointStartupConfig {
        endpoint: endpoint(),
        pinned_relay: None,
        relay_only: false,
    };
    let relay_enabled = |pin: PinnedRelay| IrohEndpointStartupConfig {
        endpoint: endpoint(),
        pinned_relay: Some(pin),
        relay_only: false,
    };
    let relay_only = |pin: PinnedRelay| IrohEndpointStartupConfig {
        endpoint: endpoint(),
        pinned_relay: Some(pin),
        relay_only: true,
    };

    assert_match(
        "prepared-policy-direct-match",
        direct(),
        SelectedForwardingConfig::default(),
    )
    .await;
    assert_match(
        "prepared-policy-relay-match",
        relay_enabled(relay.pinned_relay()),
        SelectedForwardingConfig::default().with_controlled_relay(relay.pinned_relay()),
    )
    .await;
    assert_match(
        "prepared-policy-relay-only-match",
        relay_only(relay.pinned_relay()),
        SelectedForwardingConfig::default().with_controlled_relay_only(relay.pinned_relay()),
    )
    .await;

    let expected_relay = relay_enabled(relay.pinned_relay())
        .bind_policy()
        .expect("relay expected policy");
    assert_mismatch(
        "prepared-policy-direct-mismatch",
        direct(),
        SelectedForwardingConfig::default().with_controlled_relay(relay.pinned_relay()),
        expected_relay.clone(),
    )
    .await;
    let expected_direct = direct().bind_policy().expect("direct expected policy");
    assert_mismatch(
        "prepared-policy-relay-mismatch",
        relay_enabled(relay.pinned_relay()),
        SelectedForwardingConfig::default(),
        expected_direct,
    )
    .await;
    assert_mismatch(
        "prepared-policy-relay-only-mismatch",
        relay_only(relay.pinned_relay()),
        SelectedForwardingConfig::default().with_controlled_relay(relay.pinned_relay()),
        expected_relay,
    )
    .await;

    let other_expected = relay_enabled(other_relay.pinned_relay())
        .bind_policy()
        .expect("other URL expected policy");
    assert_mismatch(
        "prepared-policy-wrong-relay-url",
        relay_enabled(relay.pinned_relay()),
        SelectedForwardingConfig::default().with_controlled_relay(other_relay.pinned_relay()),
        other_expected,
    )
    .await;
    let same_url_other_roots = PinnedRelay::with_ca_roots(
        relay.relay_url().clone(),
        other_relay.ca_roots_der().to_vec(),
    )
    .expect("same URL with other trust roots");
    let other_roots_expected = relay_enabled(same_url_other_roots.clone())
        .bind_policy()
        .expect("other roots expected policy");
    assert_mismatch(
        "prepared-policy-wrong-relay-roots",
        relay_enabled(relay.pinned_relay()),
        SelectedForwardingConfig::default().with_controlled_relay(same_url_other_roots),
        other_roots_expected,
    )
    .await;

    relay.shutdown().await.expect("first relay shutdown");
    other_relay.shutdown().await.expect("second relay shutdown");
}

#[cfg(unix)]
async fn assert_dead_prepared_iroh_port_rejected_before_ready(name: &str, explicit_shutdown: bool) {
    let state = root(name);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&state)
        .expect("dead prepared-port state");
    let identity = NodeIdentity::load_or_create(&state).expect("dead prepared-port identity");
    let (owner, port) = bind_owned(
        identity.secret().expect("dead prepared-port secret"),
        IrohEndpointStartupConfig {
            endpoint: EndpointConfig::direct(SocketAddr::from(([127, 0, 0, 1], 0))),
            pinned_relay: None,
            relay_only: false,
        },
    )
    .await
    .expect("dead prepared endpoint");
    let bind = port
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv4)
        .expect("dead prepared-port socket");
    drop(identity);
    if explicit_shutdown {
        owner.shutdown().await.expect("pre-start owner shutdown");
    } else {
        drop(owner);
    }

    let (output, captured) = captured_node_output(NodeOperatorOutputPolicy::Legacy);
    let outcome = start_node_with_shutdown_ownership_and_prepared_iroh_port(
        NodeConfig {
            state: state.clone(),
            bind,
            mission: test_mission(),
            peers: Vec::new(),
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_millis(20),
            run_for: None,
            application: NodeApplication::Relay,
        },
        SelectedForwardingConfig::default(),
        output,
        true,
        false,
        InitialTransportAdmission::SupervisedClosed,
        None,
        Some(port),
    )
    .await;
    let error = match outcome {
        Ok(running) => {
            running
                .shutdown()
                .await
                .expect("unexpected dead-port node shutdown");
            None
        }
        Err(error) => Some(error),
    };
    let emitted_ready = captured
        .records()
        .into_iter()
        .any(|(stream, record)| stream == NodeOutputStream::Stdout && record.starts_with("READY "));
    fs::remove_dir_all(state).expect("dead prepared-port cleanup");

    assert!(!emitted_ready, "dead prepared port emitted READY");
    assert!(matches!(
        error,
        Some(NodeError::Carrier(CarrierError::EndpointClosed))
    ));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_owner_prevents_prepared_port_readiness() {
    // Break caught: cached port identity/policy/socket metadata must not
    // let an already-dropped endpoint cross the READY handoff.
    assert_dead_prepared_iroh_port_rejected_before_ready(
        "prepared-port-owner-dropped-before-start",
        false,
    )
    .await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explicitly_shutdown_owner_prevents_prepared_port_readiness() {
    // Break caught: a prepared direct port invalidated by orderly owner
    // shutdown must fail with the same typed pre-readiness result.
    assert_dead_prepared_iroh_port_rejected_before_ready(
        "prepared-port-owner-shutdown-before-start",
        true,
    )
    .await;
}

#[tokio::test]
async fn iroh_bind_policy_mismatch_diagnostics_are_bounded_and_redacted() {
    // Break caught: normal error/debug formatting must not disclose relay
    // topology or expand raw certificate bytes into an oversized record.
    let relay = aster_iroh::test_utils::RelayFixture::spawn()
        .await
        .expect("diagnostic relay fixture");
    let pinned = relay.pinned_relay();
    let relay_host = pinned
        .url()
        .host_str()
        .expect("diagnostic relay host")
        .to_owned();
    let raw_root_prefix = format!("{:?}", &pinned.ca_roots_der()[0][..16]);
    let expected = IrohEndpointStartupConfig {
        endpoint: EndpointConfig::direct(SocketAddr::from(([127, 0, 0, 1], 0))),
        pinned_relay: None,
        relay_only: false,
    }
    .bind_policy()
    .expect("direct diagnostic policy");
    let actual = IrohEndpointStartupConfig {
        endpoint: EndpointConfig::direct(SocketAddr::from(([127, 0, 0, 1], 0))),
        pinned_relay: Some(pinned),
        relay_only: false,
    }
    .bind_policy()
    .expect("relay diagnostic policy");
    let error = NodeError::IrohBindPolicyMismatch { expected, actual };
    for rendered in [format!("{error}"), format!("{error:?}")] {
        assert!(rendered.len() < 1_024, "oversized policy diagnostic");
        assert!(!rendered.contains(&relay_host), "relay host disclosed");
        assert!(
            !rendered.contains(&raw_root_prefix),
            "raw CA root bytes disclosed"
        );
    }
    relay.shutdown().await.expect("diagnostic relay shutdown");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn external_iroh_owner_shutdown_stops_accept_worker_once() {
    // Break caught: endpoint closure is terminal, not a retryable inbound
    // error that may consume CPU and flood operator output.
    let state = root("prepared-owner-first-shutdown");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&state)
        .expect("owner-first state");
    let identity = NodeIdentity::load_or_create(&state).expect("owner-first identity");
    let local_id = identity.id();
    let (owner, port) = bind_owned(
        identity.secret().expect("owner-first secret"),
        IrohEndpointStartupConfig {
            endpoint: EndpointConfig::direct(SocketAddr::from(([127, 0, 0, 1], 0))),
            pinned_relay: None,
            relay_only: false,
        },
    )
    .await
    .expect("owner-first endpoint");
    drop(identity);
    let peer_secret = (0u64..)
        .find_map(|counter| {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&counter.to_be_bytes());
            let secret = aster_iroh::SecretKey::from_bytes(&bytes);
            (secret.public() < local_id).then_some(secret)
        })
        .expect("lower carrier identity");
    let peer_mission = issue_missions(1).remove(0);
    let bind = port
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv4)
        .expect("owner-first socket");
    let (output, captured) = captured_node_output(NodeOperatorOutputPolicy::Legacy);
    let running = start_node_with_shutdown_ownership_and_prepared_iroh_port(
        NodeConfig {
            state: state.clone(),
            bind,
            mission: test_mission(),
            peers: vec![MissionExpectedPeer {
                carrier: ExpectedPeer {
                    id: peer_secret.public(),
                    address: SocketAddr::from(([127, 0, 0, 1], 9)),
                },
                mission: peer_mission.identity,
            }],
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        SelectedForwardingConfig::default(),
        output,
        true,
        false,
        InitialTransportAdmission::SupervisedClosed,
        None,
        Some(port),
    )
    .await
    .expect("owner-first prepared readiness");
    assert!(running.open_transport_admission());
    sleep(Duration::from_millis(50)).await;
    timeout(Duration::from_secs(2), owner.shutdown())
        .await
        .expect("external owner shutdown deadline")
        .expect("external owner shutdown");
    for _ in 0..3 {
        running
            .selected_events()
            .status()
            .await
            .expect("node remains responsive after endpoint closure");
        sleep(Duration::from_millis(25)).await;
    }
    let receipt = timeout(Duration::from_secs(2), running.shutdown())
        .await
        .expect("owner-first node shutdown deadline")
        .expect("owner-first node shutdown");
    assert_eq!(receipt.contact_errors, 1);
    let inbound_error_records = captured
        .records()
        .into_iter()
        .filter(|(stream, record)| {
            *stream == NodeOutputStream::Stderr
                && record.starts_with("CONTACT direction=in status=error ")
        })
        .count();
    assert_eq!(inbound_error_records, 1);
    fs::remove_dir_all(state).expect("owner-first cleanup");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prepared_iroh_port_preserves_event_state_record_and_blob_sessions() {
    // Break caught: the prepared-port path must use the already-bound
    // endpoint for every selected semantic lane, begin with admission
    // closed, and leave endpoint shutdown with the external owner.
    use crate::application::{
        BlobReadPageRequest, BlobReadRequest, EventPollRequest, EventPublishRequest,
        EventSubscriptionRequest, RecordPublishRequest, RecordQuery, StatePublishRequest,
        StateQuery,
    };

    let test_root = root("prepared-iroh-port-all-classes");
    let source_state = test_root.join("source");
    let receiver_state = test_root.join("receiver");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&source_state)
        .expect("source state");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&receiver_state)
        .expect("receiver state");
    let blob_path = test_root.join("prepared-port-blob.bin");
    let blob_bytes = b"prepared Iroh port carries selected Blob bytes".to_vec();
    fs::write(&blob_path, &blob_bytes).expect("prepared-port Blob source");

    let source_identity = NodeIdentity::load_or_create(&source_state).expect("source identity");
    let receiver_identity =
        NodeIdentity::load_or_create(&receiver_state).expect("receiver identity");
    let source_id = source_identity.id();
    let receiver_id = receiver_identity.id();
    let endpoint_config = || aster_iroh::IrohEndpointStartupConfig {
        endpoint: EndpointConfig::direct(SocketAddr::from(([127, 0, 0, 1], 0))),
        pinned_relay: None,
        relay_only: false,
    };
    let (source_owner, source_port) = aster_iroh::bind_owned(
        source_identity.secret().expect("source secret"),
        endpoint_config(),
    )
    .await
    .expect("source owner and port");
    let (receiver_owner, receiver_port) = aster_iroh::bind_owned(
        receiver_identity.secret().expect("receiver secret"),
        endpoint_config(),
    )
    .await
    .expect("receiver owner and port");
    drop((source_identity, receiver_identity));
    let source_address = source_port
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv4)
        .expect("source IPv4 socket");
    let receiver_address = receiver_port
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv4)
        .expect("receiver IPv4 socket");

    let mut missions = issue_missions(2);
    let source_mission = missions.remove(0);
    let receiver_mission = missions.remove(0);
    let topic = Topic::new("opaque").expect("topic");
    let scope = Scope::new("test/runtime-contact").expect("scope");
    let selector = SourceInterestSelector::new(topic.clone(), scope.clone(), false);
    let receiver_interests = MutableSourceInterests::new(vec![selector.clone()], vec![selector]);
    store_blob_receive_fixture_at(
        &receiver_state,
        &receiver_mission.credentials,
        &topic,
        &scope,
    );
    let source_config = NodeConfig {
        state: source_state,
        bind: source_address,
        mission: source_mission.credentials,
        peers: vec![MissionExpectedPeer {
            carrier: ExpectedPeer {
                id: receiver_id,
                address: receiver_address,
            },
            mission: receiver_mission.identity,
        }],
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_millis(20),
        run_for: None,
        application: NodeApplication::Relay,
    };
    let receiver_config = NodeConfig {
        state: receiver_state,
        bind: receiver_address,
        mission: receiver_mission.credentials,
        peers: vec![MissionExpectedPeer {
            carrier: ExpectedPeer {
                id: source_id,
                address: source_address,
            },
            mission: source_mission.identity,
        }],
        mutable_interests: receiver_interests,
        sync_interval: Duration::from_millis(20),
        run_for: None,
        application: NodeApplication::Relay,
    };
    let source = with_test_semantic_version(
        SEMANTIC_PROTOCOL_V9,
        Box::pin(start_supervised_node_with_prepared_iroh_port(
            source_config,
            SelectedForwardingConfig::default(),
            NodeOperatorOutputPolicy::default(),
            source_port.clone(),
        )),
    )
    .await
    .expect("source prepared-port readiness");
    let receiver = with_test_semantic_version(
        SEMANTIC_PROTOCOL_V9,
        Box::pin(start_supervised_node_with_prepared_iroh_port(
            receiver_config,
            SelectedForwardingConfig::default(),
            NodeOperatorOutputPolicy::default(),
            receiver_port.clone(),
        )),
    )
    .await
    .expect("receiver prepared-port readiness");
    sleep(Duration::from_millis(100)).await;
    assert_eq!(
        source
            .selected_events()
            .status()
            .await
            .expect("source closed-admission status")
            .authenticated_contacts,
        0
    );
    assert_eq!(
        receiver
            .selected_events()
            .status()
            .await
            .expect("receiver closed-admission status")
            .authenticated_contacts,
        0
    );

    let receiver_events = receiver.selected_events();
    let event_client = subscription_fixture_client(&receiver_events).await;
    let event_subscription = receiver_events
        .subscribe(EventSubscriptionRequest {
            client: event_client.clone(),
            operation_key: b"prepared-port-event-subscription".to_vec(),
            topic: topic.clone(),
            scope: scope.clone(),
            include_descendant_scopes: false,
        })
        .await
        .expect("Event subscription before admission");
    let published_event = source
        .selected_events()
        .publish(EventPublishRequest {
            operation_key: b"prepared-port-event".to_vec(),
            predecessor: None,
            topic: topic.clone(),
            scope: scope.clone(),
            priority: Priority::Priority,
            logical_key: b"prepared-event".to_vec(),
            payload: b"prepared Event payload".to_vec(),
            tombstone: false,
        })
        .await
        .expect("publish Event before admission");
    let published_state = source
        .selected_state()
        .publish(StatePublishRequest {
            operation_key: b"prepared-port-state".to_vec(),
            topic: topic.clone(),
            scope: scope.clone(),
            priority: Priority::Priority,
            logical_key: b"prepared-state".to_vec(),
            payload: b"prepared State payload".to_vec(),
            tombstone: false,
        })
        .await
        .expect("publish State before admission");
    let published_record = source
        .selected_records()
        .publish(RecordPublishRequest {
            operation_key: b"prepared-port-record".to_vec(),
            topic: topic.clone(),
            scope: scope.clone(),
            priority: Priority::Priority,
            logical_key: b"prepared-record".to_vec(),
            payload: b"prepared Record payload".to_vec(),
            tombstone: false,
        })
        .await
        .expect("publish Record before admission");
    let published_blob = source
        .selected_blobs()
        .publish(
            live_blob_request(b"prepared-port-blob", &topic, &scope),
            File::open(&blob_path).expect("open prepared-port Blob"),
        )
        .await
        .expect("publish Blob before admission");

    assert!(source.open_transport_admission());
    assert!(receiver.open_transport_admission());
    let receiver_state_handle = receiver.selected_state();
    let receiver_records = receiver.selected_records();
    let receiver_blobs = receiver.selected_blobs();
    let state_query = StateQuery {
        topic: topic.clone(),
        scope: scope.clone(),
        logical_key: b"prepared-state".to_vec(),
        include_recoverable_versions: false,
    };
    let record_query = RecordQuery {
        topic: topic.clone(),
        scope: scope.clone(),
        logical_key: b"prepared-record".to_vec(),
        include_superseded_versions: false,
    };
    let blob_read = BlobReadRequest {
        id: published_blob.id,
        topic: topic.clone(),
        scope: scope.clone(),
    };
    timeout(Duration::from_secs(5), async {
        loop {
            let event_ready = receiver_events
                .poll(EventPollRequest {
                    client: event_client.clone(),
                    subscription: event_subscription.id,
                    delivery_limit: 8,
                    scan_limit: 8,
                })
                .await
                .is_ok_and(|page| {
                    page.deliveries
                        .iter()
                        .any(|delivery| delivery.event.id == published_event.id)
                });
            let state_ready = receiver_state_handle
                .query(state_query.clone())
                .await
                .ok()
                .and_then(|projection| projection.current)
                .is_some_and(|state| state.id == published_state.id);
            let record_ready = receiver_records
                .query(record_query.clone())
                .await
                .ok()
                .and_then(|projection| projection.current)
                .is_some_and(|record| record.id == published_record.id);
            let blob_ready = receiver_blobs
                .read_page(BlobReadPageRequest {
                    blob: blob_read.clone(),
                    offset: 0,
                    max_bytes: 1,
                })
                .await
                .is_ok_and(|page| page.as_bytes() == &blob_bytes[..1]);
            if event_ready && state_ready && record_ready && blob_ready {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("prepared-port all-class convergence deadline");
    assert_eq!(
        read_live_blob_pages(&receiver_blobs, blob_read).await,
        blob_bytes
    );

    // Delivery can finish before both nodes record the completed contact.
    wait_for_authenticated_contacts(&source.selected_events(), 1, "prepared-port source").await;
    wait_for_authenticated_contacts(&receiver_events, 1, "prepared-port receiver").await;

    let (source_receipt, receiver_receipt) = tokio::join!(source.shutdown(), receiver.shutdown());
    let source_receipt = source_receipt.expect("prepared-port source shutdown");
    let receiver_receipt = receiver_receipt.expect("prepared-port receiver shutdown");
    for (label, receipt) in [
        ("prepared-port source", &source_receipt),
        ("prepared-port receiver", &receiver_receipt),
    ] {
        assert!(receipt.contacts > 0, "{label} observed no contacts");
        assert_eq!(
            receipt.direct_contacts, receipt.contacts,
            "{label} did not use only direct transport"
        );
        assert_eq!(receipt.relay_contacts, 0, "{label} used relay transport");
        assert_eq!(
            receipt.unknown_path_contacts, 0,
            "{label} recorded an unknown transport path"
        );
    }

    // Node shutdown can leave an already-aborted periodic dial in the
    // externally owned endpoint's incoming QUIC queue. One-shot `accept`
    // intentionally reports that attempt, so it is not a clean liveness
    // probe. State-backed validation proves the actual ownership contract;
    // fresh-endpoint port accept/connect behavior is covered in aster-iroh.
    source_port
        .validate_live()
        .expect("source owner remains live after node shutdown");
    receiver_port
        .validate_live()
        .expect("receiver owner remains live after node shutdown");
    source_owner
        .shutdown()
        .await
        .expect("source owner shutdown");
    receiver_owner
        .shutdown()
        .await
        .expect("receiver owner shutdown");
    fs::remove_dir_all(test_root).expect("prepared-port test cleanup");
}
