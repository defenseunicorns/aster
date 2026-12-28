use super::*;

#[tokio::test]
async fn published_event_wakes_coordinated_iroh_before_periodic_tick() {
    use crate::application::EventSubscriptionRequest;

    let test_root = root("automatic-iroh-event-peer");
    let mut local_state = test_root.join("local");
    let mut peer_state = test_root.join("peer");
    for state in [&local_state, &peer_state] {
        fs::create_dir_all(state).expect("automatic Iroh state");
        #[cfg(unix)]
        fs::set_permissions(state, fs::Permissions::from_mode(0o700))
            .expect("owner-only automatic Iroh state");
    }
    let mut local_carrier = NodeIdentity::load_or_create(&local_state)
        .expect("automatic Iroh local carrier")
        .id();
    let mut peer_carrier = NodeIdentity::load_or_create(&peer_state)
        .expect("automatic Iroh peer carrier")
        .id();
    // The lower carrier initiates the ordinary startup contact.
    if peer_carrier < local_carrier {
        std::mem::swap(&mut local_state, &mut peer_state);
        std::mem::swap(&mut local_carrier, &mut peer_carrier);
    }
    let placeholder = SocketAddr::from(([127, 0, 0, 1], 9));
    let mut issued = issue_missions(2);
    let local = issued.remove(0);
    let peer = issued.remove(0);
    let peer_identity = peer.identity;
    let peer_node = start_supervised_node_with_forwarding_and_output_policy(
        NodeConfig {
            state: peer_state,
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: peer.credentials,
            peers: vec![MissionExpectedPeer {
                carrier: ExpectedPeer {
                    id: local_carrier,
                    address: placeholder,
                },
                mission: local.identity,
            }],
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        SelectedForwardingConfig::default().with_emission_policy(EventEmissionPolicy::ReceiveOnly),
        NodeOperatorOutputPolicy::default(),
    )
    .await
    .expect("start automatic Iroh peer node");
    let peer_address = peer_node
        .bound_sockets
        .iter()
        .copied()
        .find(SocketAddr::is_ipv4)
        .expect("automatic Iroh peer IPv4 socket");
    let node = start_supervised_node_with_automatic_iroh_event_peer(
        NodeConfig {
            state: local_state,
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: local.credentials,
            peers: vec![MissionExpectedPeer {
                carrier: ExpectedPeer {
                    id: peer_carrier,
                    address: peer_address,
                },
                mission: peer.identity,
            }],
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::default(),
        peer_identity,
    )
    .await
    .expect("start automatic Iroh node");

    assert_eq!(node.automatic_iroh_event_peer(), Some(peer_identity));
    assert!(
        node.automatic_event_transports()
            .register(EventAdapterSnapshot::new(
                EventTransportKind::IROH_QUIC_V1,
                1,
                EventAdapterState::Available,
                true,
                DEFAULT_IROH_EVENT_PRIORITY,
            ))
            .is_none(),
        "the node actor owns the sole Iroh selector registration"
    );
    let automatic = node.automatic_event_transports();
    let (_btle_control, _btle_attempts) = automatic
        .register(EventAdapterSnapshot::new(
            EventTransportKind::BLE_L2CAP_V1,
            1,
            EventAdapterState::Unavailable,
            true,
            DEFAULT_IROH_EVENT_PRIORITY + 1,
        ))
        .expect("register unavailable BTLE adapter");
    let held_automatic_admission = node
        .contact_activity
        .automatic_event_admission_gate()
        .try_acquire_owned()
        .expect("hold automatic Iroh before shared Event admission");
    assert_eq!(
        automatic.replace_eligibility(vec![
            EventPeerEligibility::provisioned_exact_peer(
                node.selected_events().mission_authority(),
                peer_identity,
                EventTransportKind::IROH_QUIC_V1,
                true,
                1,
                0,
                None,
            ),
            EventPeerEligibility::provisioned_exact_peer(
                node.selected_events().mission_authority(),
                peer_identity,
                EventTransportKind::BLE_L2CAP_V1,
                true,
                1,
                0,
                None,
            ),
        ]),
        Some(AutomaticEventRosterStatus::Scheduled)
    );
    let events = node.selected_events();
    let client = subscription_fixture_client(&events).await;
    let peer_events = peer_node.selected_events();
    peer_events
        .subscribe(EventSubscriptionRequest {
            client: subscription_fixture_client(&peer_events).await,
            operation_key: b"automatic-iroh-peer-subscription".to_vec(),
            topic: Topic::new("opaque").expect("automatic Iroh peer topic"),
            scope: Scope::new("test/runtime-contact").expect("automatic Iroh peer scope"),
            include_descendant_scopes: false,
        })
        .await
        .expect("subscribe peer before coordinated Iroh contact");
    // Consume the immediate interval tick with admission closed, then let
    // the ordinary contact triggered by opening admission finish.
    timeout(Duration::from_secs(2), async {
        while node.contact_activity_snapshot().transport_blocked == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("startup interval tick reaches the closed transport gate");
    assert!(peer_node.open_transport_admission());
    assert!(node.open_transport_admission());
    wait_for_authenticated_contacts(&events, 1, "startup Iroh local").await;
    wait_for_authenticated_contacts(&peer_events, 1, "startup Iroh peer").await;
    assert_eq!(
        node.contact_activity_snapshot()
            .automatic_event_attempts_parked,
        0,
        "transport admission without durable Event work must not select Iroh"
    );

    events
        .publish_numbered(
            NumberedEventPublishRequest {
                client_id: client.client_id,
                session: client.session,
                sequence: aster_redb_store::EventOperationSequence::new(1).unwrap(),
                predecessor: None,
                topic: Topic::new("opaque").expect("automatic Iroh Event topic"),
                scope: Scope::new("test/runtime-contact").expect("automatic Iroh Event scope"),
                priority: Priority::Priority,
                logical_key: b"automatic-iroh-publish-wake".to_vec(),
                payload: b"wake coordinated Iroh before the periodic tick".to_vec(),
                tombstone: false,
            },
            EventPublishOptions::durable(),
        )
        .await
        .expect("publish durable Event for coordinated Iroh");
    timeout(Duration::from_secs(2), async {
        while node
            .contact_activity_snapshot()
            .automatic_event_attempts_parked
            == 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("published Event must select Iroh before the 60-second periodic tick");
    timeout(Duration::from_secs(5), async {
        while node
            .contact_activity_snapshot()
            .automatic_event_admission_entries
            == 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("automatic Iroh attempt opens its carrier");
    let held_event_session = node
        .ordered_event_contacts
        .session_permit
        .clone()
        .try_acquire_owned()
        .expect("hold shared Event session permit");
    drop(held_automatic_admission);
    timeout(Duration::from_secs(2), async {
        while node.contact_activity_snapshot().event_admission_waits == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("automatic Iroh attempt reaches Event admission");
    assert_eq!(
        peer_events
            .status()
            .await
            .expect("peer contact status")
            .authenticated_contacts,
        1,
        "only the startup contact can authenticate before shared Event admission"
    );

    drop(held_event_session);
    let later = node
        .ordered_event_contacts
        .try_reserve_native_iroh()
        .expect_err("the queued automatic reservation owns released Event capacity");
    assert_eq!(later.reason(), ContactReason::AdmissionBusy);
    wait_for_authenticated_contacts(&events, 2, "automatic Iroh local").await;
    wait_for_authenticated_contacts(&peer_events, 2, "automatic Iroh peer").await;
    assert_eq!(
        node.contact_activity_snapshot()
            .automatic_event_admission_entries,
        1,
        "capacity contention must retain one automatic Event attempt"
    );

    let (node_receipt, peer_receipt) = tokio::join!(node.shutdown(), peer_node.shutdown());
    node_receipt.expect("automatic Iroh shutdown");
    assert_eq!(
        peer_receipt.expect("automatic Iroh peer shutdown").events,
        1,
        "the selected Iroh attempt transfers the durable Event"
    );
    fs::remove_dir_all(test_root).expect("automatic Iroh cleanup");
}

async fn assert_uncoordinated_iroh_contact_completes(semantic_version: u16, version_label: &str) {
    let test_root = root(&format!("uncoordinated-iroh-{version_label}"));
    let left_state = test_root.join("left");
    let right_state = test_root.join("right");
    for state in [&left_state, &right_state] {
        fs::create_dir_all(state).expect("uncoordinated Iroh state");
        #[cfg(unix)]
        fs::set_permissions(state, fs::Permissions::from_mode(0o700))
            .expect("owner-only uncoordinated Iroh state");
    }
    let left_carrier = NodeIdentity::load_or_create(&left_state)
        .expect("uncoordinated Iroh left carrier")
        .id();
    let right_carrier = NodeIdentity::load_or_create(&right_state)
        .expect("uncoordinated Iroh right carrier")
        .id();
    let mut issued = issue_missions(2);
    let left = issued.remove(0);
    let right = issued.remove(0);
    let placeholder = SocketAddr::from(([127, 0, 0, 1], 0));
    let left_config = NodeConfig {
        state: left_state,
        bind: placeholder,
        mission: left.credentials,
        peers: vec![MissionExpectedPeer {
            carrier: ExpectedPeer {
                id: right_carrier,
                address: placeholder,
            },
            mission: right.identity,
        }],
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_millis(20),
        run_for: None,
        application: NodeApplication::Relay,
    };
    let right_config = NodeConfig {
        state: right_state,
        bind: placeholder,
        mission: right.credentials,
        peers: vec![MissionExpectedPeer {
            carrier: ExpectedPeer {
                id: left_carrier,
                address: placeholder,
            },
            mission: left.identity,
        }],
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_millis(20),
        run_for: None,
        application: NodeApplication::Relay,
    };

    let (left_node, right_node) = with_test_semantic_version(
        semantic_version,
        start_test_pair(left_config, right_config, left_carrier, right_carrier),
    )
    .await;
    wait_for_authenticated_contacts(&left_node.selected_events(), 1, "Iroh left").await;
    wait_for_authenticated_contacts(&right_node.selected_events(), 1, "Iroh right").await;

    let (left_receipt, right_receipt) = tokio::join!(left_node.shutdown(), right_node.shutdown());
    assert_direct_contact_receipt(left_receipt, "uncoordinated Iroh left");
    assert_direct_contact_receipt(right_receipt, "uncoordinated Iroh right");
    fs::remove_dir_all(test_root).expect("uncoordinated Iroh cleanup");
}

#[tokio::test]
async fn uncoordinated_iroh_v7_contact_completes() {
    assert_uncoordinated_iroh_contact_completes(SEMANTIC_PROTOCOL_V7, "v7").await;
}

#[tokio::test]
async fn uncoordinated_iroh_v8_contact_completes() {
    assert_uncoordinated_iroh_contact_completes(SEMANTIC_PROTOCOL_V8, "v8").await;
}

#[tokio::test]
async fn coordinated_iroh_v8_is_rejected_by_the_actor_contact_path() {
    let local_state = root("coordinated-iroh-v8-local");
    let peer_state = root("coordinated-iroh-v8-peer");
    let local_cleanup = local_state.clone();
    let peer_cleanup = peer_state.clone();
    for state in [&local_state, &peer_state] {
        fs::create_dir_all(state).expect("coordinated v8 state");
        #[cfg(unix)]
        fs::set_permissions(state, fs::Permissions::from_mode(0o700))
            .expect("owner-only coordinated v8 state");
    }
    let local_carrier = NodeIdentity::load_or_create(&local_state)
        .expect("coordinated v8 local carrier")
        .id();
    let peer_carrier = NodeIdentity::load_or_create(&peer_state)
        .expect("coordinated v8 peer carrier")
        .id();
    let mut issued = issue_missions(2);
    let local = issued.remove(0);
    let peer = issued.remove(0);
    let local_identity = local.identity;
    let peer_identity = peer.identity;

    let (peer_node, local_node) = with_test_semantic_version(SEMANTIC_PROTOCOL_V8, async move {
        let peer_node = start_supervised_node_with_forwarding_and_output_policy(
            NodeConfig {
                state: peer_state,
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                mission: peer.credentials,
                peers: vec![MissionExpectedPeer {
                    carrier: ExpectedPeer {
                        id: local_carrier,
                        address: SocketAddr::from(([127, 0, 0, 1], 9)),
                    },
                    mission: local_identity,
                }],
                mutable_interests: MutableSourceInterests::default(),
                sync_interval: Duration::from_secs(60),
                run_for: None,
                application: NodeApplication::Relay,
            },
            SelectedForwardingConfig::default()
                .with_emission_policy(EventEmissionPolicy::ReceiveOnly),
            NodeOperatorOutputPolicy::default(),
        )
        .await
        .expect("start coordinated v8 peer");
        let peer_address = peer_node
            .bound_sockets
            .iter()
            .copied()
            .find(SocketAddr::is_ipv4)
            .expect("coordinated v8 peer IPv4 socket");
        let local_node = start_supervised_node_with_automatic_iroh_event_peer(
            NodeConfig {
                state: local_state,
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                mission: local.credentials,
                peers: vec![MissionExpectedPeer {
                    carrier: ExpectedPeer {
                        id: peer_carrier,
                        address: peer_address,
                    },
                    mission: peer_identity,
                }],
                mutable_interests: MutableSourceInterests::default(),
                sync_interval: Duration::from_secs(60),
                run_for: None,
                application: NodeApplication::Relay,
            },
            SelectedForwardingConfig::default(),
            NodeOperatorOutputPolicy::default(),
            peer_identity,
        )
        .await
        .expect("start coordinated v8 local node");
        (peer_node, local_node)
    })
    .await;

    assert!(peer_node.open_transport_admission());
    let automatic = local_node.automatic_event_transports();
    let (_btle_control, _btle_attempts) = automatic
        .register(EventAdapterSnapshot::new(
            EventTransportKind::BLE_L2CAP_V1,
            1,
            EventAdapterState::Unavailable,
            true,
            DEFAULT_IROH_EVENT_PRIORITY + 1,
        ))
        .expect("register unavailable coordinated v8 BTLE adapter");
    assert_eq!(
        automatic.replace_eligibility(vec![
            EventPeerEligibility::provisioned_exact_peer(
                local_node.selected_events().mission_authority(),
                peer_identity,
                EventTransportKind::IROH_QUIC_V1,
                true,
                1,
                0,
                None,
            ),
            EventPeerEligibility::provisioned_exact_peer(
                local_node.selected_events().mission_authority(),
                peer_identity,
                EventTransportKind::BLE_L2CAP_V1,
                true,
                1,
                0,
                None,
            ),
        ]),
        Some(AutomaticEventRosterStatus::Scheduled)
    );
    assert!(local_node.open_transport_admission());

    let outcome = timeout(
        Duration::from_secs(5),
        automatic.run_peer_attempt(peer_identity),
    )
    .await
    .expect("coordinated v8 actor contact deadline");
    let AutomaticEventAttemptOutcome::Completed(Err(outcome)) = outcome else {
        panic!("coordinated v8 must fail through the production actor path: {outcome:?}")
    };
    assert_eq!(outcome.stage(), ContactStage::AuthenticatedSession);
    assert_eq!(
        outcome.provenance(),
        ContactProvenance::AuthenticatedMission
    );
    assert_eq!(outcome.disposition(), ContactDisposition::Suppress);
    assert_eq!(outcome.reason(), ContactReason::ProtocolViolation);

    local_node
        .shutdown()
        .await
        .expect("coordinated v8 local shutdown");
    peer_node
        .shutdown()
        .await
        .expect("coordinated v8 peer shutdown");
    fs::remove_dir_all(local_cleanup).expect("coordinated v8 local cleanup");
    fs::remove_dir_all(peer_cleanup).expect("coordinated v8 peer cleanup");
}
