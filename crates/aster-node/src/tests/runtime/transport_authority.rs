use super::*;

#[tokio::test]
async fn authorized_event_transport_capabilities_are_node_peer_transport_and_epoch_bound() {
    let test_root = root("authorized-event-route-capability-binding");
    let left_root = test_root.join("left");
    let right_root = test_root.join("right");
    fs::create_dir_all(&left_root).expect("left route-authority state");
    fs::create_dir_all(&right_root).expect("right route-authority state");
    #[cfg(unix)]
    for state in [&left_root, &right_root] {
        fs::set_permissions(state, fs::Permissions::from_mode(0o700))
            .expect("owner-only route-authority state");
    }
    let mut issued = issue_missions(2);
    let left = issued.remove(0);
    let right = issued.remove(0);
    let left_node = start_supervised_node_with_forwarding_and_output_policy(
        TransportNeutralNodeConfig {
            state: left_root,
            mission: left.credentials,
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        }
        .into_node_config(),
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .await
    .expect("start left route-authority node");
    let right_node = start_supervised_node_with_forwarding_and_output_policy(
        TransportNeutralNodeConfig {
            state: right_root,
            mission: right.credentials,
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        }
        .into_node_config(),
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .await
    .expect("start right route-authority node");

    let peer = [0x71; 32];
    let carrier = StableCarrierId::new([0x81; 32]);
    let roster = AuthorizedEventRoster::try_new([AuthorizedEventRoute {
        peer,
        transport: EventTransportKind::IROH_QUIC_V1,
        carrier: EventCarrierConstraint::Authenticated(carrier),
        emission: EventEmissionPolicy::Normal,
    }])
    .expect("valid left route roster");
    let capability = left_node
        .authorize_event_routes(roster)
        .expect("left route authorization")
        .pop()
        .expect("left route capability");
    let port = left_node
        .attach_event_route(
            capability,
            CarrierPeerEvidence::AuthenticatedCarrier {
                stable_carrier_id: carrier,
                channel_binding: ChannelBindingCapability::Derivable,
            },
        )
        .expect("attach left route");
    assert_eq!(port.transport_kind(), EventTransportKind::IROH_QUIC_V1);
    assert_eq!(port.mission_peer_expectation().mission_id(), peer);
    assert_eq!(port.emission_policy(), EventEmissionPolicy::Normal);

    let wrong_carrier = left_node
        .authorize_event_routes(
            AuthorizedEventRoster::try_new(Vec::<AuthorizedEventRoute>::new())
                .expect("empty replacement roster is structurally valid"),
        )
        .err()
        .expect("one startup cannot reuse route authorization");
    assert_eq!(
        wrong_carrier,
        EventRouteAuthorizationError::RoutesAlreadyAuthorized
    );

    let right_capability = right_node
        .authorize_event_routes(
            AuthorizedEventRoster::try_new([AuthorizedEventRoute {
                peer,
                transport: EventTransportKind::IROH_QUIC_V1,
                carrier: EventCarrierConstraint::Authenticated(carrier),
                emission: EventEmissionPolicy::Normal,
            }])
            .expect("valid right route roster"),
        )
        .expect("right route authorization")
        .pop()
        .expect("right route capability");
    assert!(matches!(
        left_node.attach_event_route(
            right_capability,
            CarrierPeerEvidence::AuthenticatedCarrier {
                stable_carrier_id: carrier,
                channel_binding: ChannelBindingCapability::Derivable,
            },
        ),
        Err(EventRouteAuthorizationError::NodeMismatch)
    ));

    left_node.close_transport_admission();
    drop(port);
    left_node
        .shutdown()
        .await
        .expect("left route-authority shutdown");
    right_node
        .shutdown()
        .await
        .expect("right route-authority shutdown");
    fs::remove_dir_all(test_root).expect("route-authority cleanup");
}

#[tokio::test]
async fn authorized_event_transport_rejects_wrong_carrier_and_post_terminal_attachment() {
    let test_root = root("authorized-event-route-carrier-and-terminal");
    fs::create_dir_all(&test_root).expect("route carrier state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only route carrier state");
    let local = issue_missions(1).remove(0);
    let node = start_supervised_node_with_forwarding_and_output_policy(
        TransportNeutralNodeConfig {
            state: test_root.clone(),
            mission: local.credentials,
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        }
        .into_node_config(),
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .await
    .expect("start route carrier node");
    let expected_carrier = StableCarrierId::new([0x82; 32]);
    let mut capabilities = node
        .authorize_event_routes(
            AuthorizedEventRoster::try_new([
                AuthorizedEventRoute {
                    peer: [0x72; 32],
                    transport: EventTransportKind::IROH_QUIC_V1,
                    carrier: EventCarrierConstraint::Authenticated(expected_carrier),
                    emission: EventEmissionPolicy::Normal,
                },
                AuthorizedEventRoute {
                    peer: [0x73; 32],
                    transport: EventTransportKind::BLE_L2CAP_V1,
                    carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
                    emission: EventEmissionPolicy::Normal,
                },
                AuthorizedEventRoute {
                    peer: [0x75; 32],
                    transport: EventTransportKind::BLE_L2CAP_V1,
                    carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
                    emission: EventEmissionPolicy::Normal,
                },
            ])
            .expect("valid carrier route roster"),
        )
        .expect("carrier route authorization");
    let terminal_capability = capabilities.pop().expect("terminal route capability");
    let transport_capability = capabilities.pop().expect("transport route capability");
    let carrier_capability = capabilities.pop().expect("carrier route capability");

    assert!(matches!(
        node.attach_event_route(
            carrier_capability,
            CarrierPeerEvidence::AuthenticatedCarrier {
                stable_carrier_id: StableCarrierId::new([0x83; 32]),
                channel_binding: ChannelBindingCapability::Derivable,
            },
        ),
        Err(EventRouteAuthorizationError::CarrierEvidenceMismatch)
    ));
    assert!(matches!(
        node.attach_event_route(
            transport_capability,
            CarrierPeerEvidence::AuthenticatedCarrier {
                stable_carrier_id: expected_carrier,
                channel_binding: ChannelBindingCapability::Derivable,
            },
        ),
        Err(EventRouteAuthorizationError::CarrierEvidenceMismatch)
    ));

    node.close_transport_admission();
    assert!(matches!(
        node.attach_event_route(
            terminal_capability,
            CarrierPeerEvidence::UnauthenticatedLocator {
                transient_locator: TransientLocator::new(vec![0x44])
                    .expect("bounded transient locator"),
            },
        ),
        Err(EventRouteAuthorizationError::AdmissionClosed)
    ));

    node.shutdown().await.expect("route carrier shutdown");
    fs::remove_dir_all(test_root).expect("route carrier cleanup");
}

#[tokio::test]
async fn secure_event_route_composition_closes_when_admission_opens() {
    let test_root = root("secure-event-route-open-admission");
    fs::create_dir_all(&test_root).expect("route composition state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only route composition state");
    let mut issued = issue_missions(2);
    let first = start_supervised_node_with_forwarding_and_output_policy(
        TransportNeutralNodeConfig {
            state: test_root.join("first"),
            mission: issued.remove(0).credentials,
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        }
        .into_node_config(),
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .await
    .expect("start first composition node");
    assert!(first.open_transport_admission());
    let route = |peer| {
        AuthorizedEventRoster::try_new([AuthorizedEventRoute {
            peer,
            transport: EventTransportKind::BLE_L2CAP_V1,
            carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
            emission: EventEmissionPolicy::Normal,
        }])
        .expect("valid route roster")
    };
    assert!(matches!(
        first.authorize_event_routes(route([0x91; 32])),
        Err(EventRouteAuthorizationError::AdmissionClosed)
    ));

    let second = start_supervised_node_with_forwarding_and_output_policy(
        TransportNeutralNodeConfig {
            state: test_root.join("second"),
            mission: issued.remove(0).credentials,
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        }
        .into_node_config(),
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .await
    .expect("start second composition node");
    let mut capabilities = second
        .authorize_event_routes(
            AuthorizedEventRoster::try_new([
                AuthorizedEventRoute {
                    peer: [0x92; 32],
                    transport: EventTransportKind::BLE_L2CAP_V1,
                    carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
                    emission: EventEmissionPolicy::Normal,
                },
                AuthorizedEventRoute {
                    peer: [0x93; 32],
                    transport: EventTransportKind::BLE_L2CAP_V1,
                    carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
                    emission: EventEmissionPolicy::Normal,
                },
            ])
            .expect("valid two-route roster"),
        )
        .expect("authorize second-node routes");
    let late_capability = capabilities.pop().expect("late route capability");
    let active_port = second
        .attach_event_route(
            capabilities.pop().expect("active route capability"),
            CarrierPeerEvidence::UnauthenticatedLocator {
                transient_locator: TransientLocator::new(vec![0x92])
                    .expect("bounded route locator"),
            },
        )
        .expect("attach active route");
    assert!(second.open_transport_admission());
    assert!(matches!(
        second.attach_event_route(
            late_capability,
            CarrierPeerEvidence::UnauthenticatedLocator {
                transient_locator: TransientLocator::new(vec![0x93])
                    .expect("bounded late route locator"),
            },
        ),
        Err(EventRouteAuthorizationError::AdmissionClosed)
    ));
    assert!(matches!(
        active_port.register_paired(EventAdapterSnapshot::new(
            EventTransportKind::BLE_L2CAP_V1,
            1,
            EventAdapterState::Available,
            true,
            10,
        )),
        Err(EventRouteAuthorizationError::AdmissionClosed)
    ));

    first.shutdown().await.expect("first composition shutdown");
    second
        .shutdown()
        .await
        .expect("second composition shutdown");
    fs::remove_dir_all(test_root).expect("route composition cleanup");
}

#[tokio::test]
async fn authorized_event_transport_routes_share_one_peer_admission_and_policy() {
    let test_root = root("authorized-event-route-shared-peer-admission");
    fs::create_dir_all(&test_root).expect("shared route state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only shared route state");
    let local = issue_missions(1).remove(0);
    let node = start_supervised_node_with_forwarding_and_output_policy(
        TransportNeutralNodeConfig {
            state: test_root.clone(),
            mission: local.credentials,
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        }
        .into_node_config(),
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .await
    .expect("start shared route node");
    let peer = [0x74; 32];
    let carrier = StableCarrierId::new([0x84; 32]);
    let automatic = node.automatic_event_transports();
    let mut capabilities = node
        .authorize_event_routes(
            AuthorizedEventRoster::try_new([
                AuthorizedEventRoute {
                    peer,
                    transport: EventTransportKind::IROH_QUIC_V1,
                    carrier: EventCarrierConstraint::Authenticated(carrier),
                    emission: EventEmissionPolicy::Normal,
                },
                AuthorizedEventRoute {
                    peer,
                    transport: EventTransportKind::BLE_L2CAP_V1,
                    carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
                    emission: EventEmissionPolicy::Normal,
                },
            ])
            .expect("same-policy multi-transport roster"),
        )
        .expect("shared peer route authorization");
    assert_eq!(capabilities.len(), 2);
    let ble_port = node
        .attach_event_route(
            capabilities.pop().expect("BLE route capability"),
            CarrierPeerEvidence::UnauthenticatedLocator {
                transient_locator: TransientLocator::new(vec![0x85]).expect("bounded BLE locator"),
            },
        )
        .expect("attach BLE route");
    let iroh_port = node
        .attach_event_route(
            capabilities.pop().expect("Iroh route capability"),
            CarrierPeerEvidence::AuthenticatedCarrier {
                stable_carrier_id: carrier,
                channel_binding: ChannelBindingCapability::Derivable,
            },
        )
        .expect("attach Iroh route");
    assert_eq!(ble_port.mission_peer_expectation().mission_id(), peer);
    assert_eq!(iroh_port.mission_peer_expectation().mission_id(), peer);
    assert_eq!(ble_port.emission_policy(), EventEmissionPolicy::Normal);
    assert_eq!(iroh_port.emission_policy(), EventEmissionPolicy::Normal);
    let iroh = iroh_port
        .register_paired(EventAdapterSnapshot::new(
            EventTransportKind::IROH_QUIC_V1,
            1,
            EventAdapterState::Available,
            true,
            20,
        ))
        .expect("register authorized Iroh route adapter");
    let ble = ble_port
        .register_paired(EventAdapterSnapshot::new(
            EventTransportKind::BLE_L2CAP_V1,
            1,
            EventAdapterState::Available,
            true,
            10,
        ))
        .expect("register authorized BLE route adapter");
    let (_iroh_snapshot, _iroh_control, mut iroh_attempts) = iroh.into_parts();
    let (_ble_snapshot, _ble_control, mut ble_attempts) = ble.into_parts();
    automatic.note_durable_work();
    assert!(node.open_transport_admission());

    let attempt = timeout(Duration::from_secs(1), iroh_attempts.recv())
        .await
        .expect("shared peer attempt deadline")
        .expect("higher-priority shared peer attempt");
    assert_eq!(attempt.peer(), peer);
    assert_eq!(attempt.transport_kind(), EventTransportKind::IROH_QUIC_V1);
    assert!(
        timeout(Duration::from_millis(20), ble_attempts.recv())
            .await
            .is_err(),
        "one semantic peer admission must select only one authorized transport"
    );

    drop((attempt, iroh_port, ble_port));
    node.shutdown().await.expect("shared route shutdown");
    fs::remove_dir_all(test_root).expect("shared route cleanup");
}

#[tokio::test]
async fn authorized_event_transport_secure_roster_rejects_legacy_authority_and_contact_ingress() {
    let test_root = root("authorized-event-route-legacy-ingress");
    fs::create_dir_all(&test_root).expect("legacy-ingress state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only legacy-ingress state");
    let local = issue_missions(1).remove(0);
    let node = start_supervised_node_with_forwarding_and_output_policy(
        TransportNeutralNodeConfig {
            state: test_root.clone(),
            mission: local.credentials,
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        }
        .into_node_config(),
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .await
    .expect("start legacy-ingress node");
    let automatic = node.automatic_event_transports();
    let ordered = node.ordered_event_contacts();
    let peer = [0x76; 32];
    node.authorize_event_routes(
        AuthorizedEventRoster::try_new([AuthorizedEventRoute {
            peer,
            transport: EventTransportKind::BLE_L2CAP_V1,
            carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
            emission: EventEmissionPolicy::Normal,
        }])
        .expect("legacy-ingress roster"),
    )
    .expect("authorize legacy-ingress roster");

    assert!(
        automatic
            .replace_eligibility(vec![EventPeerEligibility::provisioned_exact_peer(
                automatic.mission,
                [0x77; 32],
                EventTransportKind::BLE_L2CAP_V1,
                true,
                99,
                0,
                None,
            )])
            .is_none(),
        "legacy eligibility replacement must close after secure roster installation"
    );
    assert!(
        automatic
            .register_paired(EventAdapterSnapshot::new(
                EventTransportKind::BLE_L2CAP_V1,
                1,
                EventAdapterState::Available,
                true,
                1,
            ))
            .is_none(),
        "legacy adapter registration must not enter secure-roster mode"
    );
    assert_eq!(
        automatic.run_peer_attempt(peer).await,
        AutomaticEventAttemptOutcome::SecureRosterRequired
    );

    let contact = Arc::new(StalledOrderedContact::default());
    let error = ordered
        .run(
            OrderedEventContactRole::Initiator,
            contact.clone(),
            MissionPeerExpectation::new(contact.peer_evidence(), [0x78; 32]),
        )
        .await
        .expect_err("legacy ordered ingress must close in secure-roster mode");
    assert_eq!(error.reason(), ContactReason::AuthorityChanged);
    assert_eq!(contact.operations(), 0);

    node.shutdown().await.expect("legacy-ingress shutdown");
    fs::remove_dir_all(test_root).expect("legacy-ingress cleanup");
}

#[tokio::test]
async fn authorized_event_transport_rejects_preexisting_legacy_adapter_lease() {
    let test_root = root("authorized-event-route-preexisting-legacy-adapter");
    fs::create_dir_all(&test_root).expect("preexisting-adapter state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only preexisting-adapter state");
    let local = issue_missions(1).remove(0);
    let node = start_supervised_node_with_forwarding_and_output_policy(
        TransportNeutralNodeConfig {
            state: test_root.clone(),
            mission: local.credentials,
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        }
        .into_node_config(),
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .await
    .expect("start preexisting-adapter node");
    let automatic = node.automatic_event_transports();
    let legacy = automatic
        .register_paired(EventAdapterSnapshot::new(
            EventTransportKind::BLE_L2CAP_V1,
            1,
            EventAdapterState::Available,
            true,
            1,
        ))
        .expect("legacy adapter before secure roster");
    let peer = [0x7c; 32];
    let roster = || {
        AuthorizedEventRoster::try_new([AuthorizedEventRoute {
            peer,
            transport: EventTransportKind::BLE_L2CAP_V1,
            carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
            emission: EventEmissionPolicy::Normal,
        }])
        .expect("preexisting-adapter roster")
    };
    assert!(matches!(
        node.authorize_event_routes(roster()),
        Err(EventRouteAuthorizationError::AdapterRegistrationRejected)
    ));
    drop(legacy);
    assert_eq!(
        node.authorize_event_routes(roster())
            .expect("authorization succeeds after legacy lease drops")
            .len(),
        1
    );

    node.shutdown().await.expect("preexisting-adapter shutdown");
    fs::remove_dir_all(test_root).expect("preexisting-adapter cleanup");
}

#[tokio::test]
async fn authorized_event_transport_rejects_native_selected_stack_without_selector_mutation() {
    let test_root = root("authorized-event-route-native-selected-stack");
    fs::create_dir_all(&test_root).expect("native selected-stack state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only native selected-stack state");
    let mut issued = issue_missions(2);
    let local = issued.remove(0);
    let configured_peer = issued.remove(0);
    let mission = local.credentials.mission_authority_id();
    let peer_carrier = aster_iroh::SecretKey::generate().public();
    let node = start_supervised_node_with_forwarding_and_output_policy(
        NodeConfig {
            state: test_root.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: local.credentials,
            peers: vec![MissionExpectedPeer {
                carrier: ExpectedPeer {
                    id: peer_carrier,
                    address: SocketAddr::from(([127, 0, 0, 1], 9)),
                },
                mission: configured_peer.identity,
            }],
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .await
    .expect("start native selected-stack node");
    let automatic = node.automatic_event_transports();
    let legacy_peer = [0x7d; 32];
    assert_eq!(
        automatic.replace_eligibility(vec![EventPeerEligibility::provisioned_exact_peer(
            mission,
            legacy_peer,
            EventTransportKind::BLE_L2CAP_V1,
            true,
            41,
            0,
            None,
        ),]),
        Some(AutomaticEventRosterStatus::Scheduled)
    );

    assert!(matches!(
        node.authorize_event_routes(
            AuthorizedEventRoster::try_new([AuthorizedEventRoute {
                peer: [0x7e; 32],
                transport: EventTransportKind::BLE_L2CAP_V1,
                carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
                emission: EventEmissionPolicy::Normal,
            }])
            .expect("native selected-stack secure roster"),
        ),
        Err(EventRouteAuthorizationError::LegacyIngressActive)
    ));

    let registration = automatic
        .register_paired(EventAdapterSnapshot::new(
            EventTransportKind::BLE_L2CAP_V1,
            1,
            EventAdapterState::Available,
            true,
            1,
        ))
        .expect("legacy registration remains available after rejected transition");
    let (_snapshot, _control, mut attempts) = registration.into_parts();
    assert!(node.open_transport_admission());
    let observing_automatic = automatic.clone();
    let observed =
        tokio::spawn(async move { observing_automatic.run_peer_attempt(legacy_peer).await });
    let attempt = timeout(Duration::from_secs(1), attempts.recv())
        .await
        .expect("preserved legacy selector deadline")
        .expect("preserved legacy selector attempt");
    assert_eq!(attempt.peer(), legacy_peer);
    let outcome = attempt.cancel_carrier_open();
    assert_eq!(
        timeout(Duration::from_secs(1), observed)
            .await
            .expect("legacy attempt observation deadline")
            .expect("join legacy attempt observation"),
        AutomaticEventAttemptOutcome::Completed(Err(outcome))
    );
    node.shutdown()
        .await
        .expect("native selected-stack shutdown");
    fs::remove_dir_all(test_root).expect("native selected-stack cleanup");
}

#[tokio::test]
async fn authorized_event_transport_port_controls_registration_and_real_contact_execution() {
    let test_root = root("authorized-event-route-operational-port");
    fs::create_dir_all(&test_root).expect("operational-port state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only operational-port state");
    let local = issue_missions(1).remove(0);
    let node = start_supervised_node_with_forwarding_and_output_policy(
        TransportNeutralNodeConfig {
            state: test_root.clone(),
            mission: local.credentials,
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        }
        .into_node_config(),
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .await
    .expect("start operational-port node");
    let peer = [0x79; 32];
    let capability = node
        .authorize_event_routes(
            AuthorizedEventRoster::try_new([AuthorizedEventRoute {
                peer,
                transport: EventTransportKind::BLE_L2CAP_V1,
                carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
                emission: EventEmissionPolicy::Normal,
            }])
            .expect("operational-port roster"),
        )
        .expect("authorize operational-port roster")
        .pop()
        .expect("operational-port capability");
    assert!(
        node.automatic_event_transports()
            .register_paired(EventAdapterSnapshot::new(
                EventTransportKind::BLE_L2CAP_V1,
                1,
                EventAdapterState::Available,
                true,
                5,
            ))
            .is_none(),
        "an unattached legacy adapter cannot register"
    );
    let port = node
        .attach_event_route(
            capability,
            CarrierPeerEvidence::UnauthenticatedLocator {
                transient_locator: TransientLocator::new(vec![0x51])
                    .expect("operational-port locator"),
            },
        )
        .expect("attach operational port");
    assert!(matches!(
        port.register_paired(EventAdapterSnapshot::new(
            EventTransportKind::IROH_QUIC_V1,
            1,
            EventAdapterState::Available,
            true,
            5,
        )),
        Err(EventRouteAuthorizationError::TransportMismatch)
    ));
    let registration = port
        .register_paired(EventAdapterSnapshot::new(
            EventTransportKind::BLE_L2CAP_V1,
            1,
            EventAdapterState::Available,
            true,
            5,
        ))
        .expect("authorized adapter registration");
    let (_snapshot, _control, mut attempts) = registration.into_parts();
    assert!(node.open_transport_admission());

    let direct = Arc::new(TypedFailingOrderedContact::new(ContactErrorKind::Transport));
    let direct_error = port
        .run_contact(OrderedEventContactRole::Responder, direct.clone())
        .await
        .expect_err("synthetic authorized direct contact fails after entering mission path");
    assert_eq!(direct_error.reason(), ContactReason::TransportInterrupted);
    assert_eq!(direct.operations.load(Ordering::SeqCst), 1);

    node.automatic_event_transports().note_durable_work();
    let attempt = timeout(Duration::from_secs(1), attempts.recv())
        .await
        .expect("authorized attempt deadline")
        .expect("authorized attempt");
    assert_eq!(attempt.peer(), peer);
    assert_eq!(attempt.transport_kind(), EventTransportKind::BLE_L2CAP_V1);
    let automatic = Arc::new(TypedFailingOrderedContact::new(ContactErrorKind::Transport));
    let automatic_error = attempt
        .run(automatic.clone())
        .await
        .expect_err("synthetic authorized automatic contact fails after mission admission");
    assert_eq!(
        automatic_error.reason(),
        ContactReason::TransportInterrupted
    );
    assert_eq!(automatic.operations.load(Ordering::SeqCst), 1);

    drop(port);
    node.shutdown().await.expect("operational-port shutdown");
    fs::remove_dir_all(test_root).expect("operational-port cleanup");
}

#[tokio::test]
async fn authorized_event_transport_close_race_has_one_atomic_authority_result() {
    let test_root = root("authorized-event-route-close-race");
    fs::create_dir_all(&test_root).expect("close-race state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only close-race state");
    let local = issue_missions(1).remove(0);
    let node = start_supervised_node_with_forwarding_and_output_policy(
        TransportNeutralNodeConfig {
            state: test_root.clone(),
            mission: local.credentials,
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        }
        .into_node_config(),
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .await
    .expect("start close-race node");
    let peer = [0x7a; 32];
    let roster = AuthorizedEventRoster::try_new([AuthorizedEventRoute {
        peer,
        transport: EventTransportKind::BLE_L2CAP_V1,
        carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
        emission: EventEmissionPolicy::Normal,
    }])
    .expect("close-race roster");
    let started = Arc::new(Barrier::new(2));
    let authorization = std::thread::scope(|scope| {
        let started_in_authorization = Arc::clone(&started);
        let authorizing_node = &node;
        let authorize = scope.spawn(move || {
            started_in_authorization.wait();
            authorizing_node.authorize_event_routes(roster)
        });
        let closing_node = &node;
        let started_in_close = Arc::clone(&started);
        let close = scope.spawn(move || {
            started_in_close.wait();
            closing_node.close_transport_admission();
        });
        let authorization = authorize.join().expect("join authorization race");
        close.join().expect("join close race");
        authorization
    });
    match authorization {
        Ok(mut capabilities) => {
            let capability = capabilities.pop().expect("authorized race capability");
            assert!(matches!(
                node.attach_event_route(
                    capability,
                    CarrierPeerEvidence::UnauthenticatedLocator {
                        transient_locator: TransientLocator::new(vec![0x53])
                            .expect("close-race locator"),
                    },
                ),
                Err(EventRouteAuthorizationError::AdmissionClosed)
            ));
            assert_eq!(
                node.automatic_event_transports()
                    .run_peer_attempt(peer)
                    .await,
                AutomaticEventAttemptOutcome::SecureRosterRequired,
                "successful authorization linearizes before close"
            );
        }
        Err(EventRouteAuthorizationError::AdmissionClosed) => {
            assert_eq!(
                node.automatic_event_transports()
                    .run_peer_attempt(peer)
                    .await,
                AutomaticEventAttemptOutcome::AdmissionClosed,
                "terminal close linearizes before an uncommitted authorization"
            );
        }
        Err(error) => panic!("unexpected close-race authorization result: {error}"),
    }

    node.shutdown().await.expect("close-race shutdown");
    fs::remove_dir_all(test_root).expect("close-race cleanup");
}

#[tokio::test]
async fn authorized_event_transport_freezes_live_policy_for_ports() {
    let test_root = root("authorized-event-route-policy-freeze");
    fs::create_dir_all(&test_root).expect("policy-freeze state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only policy-freeze state");
    let local = issue_missions(1).remove(0);
    let node = start_supervised_node_with_forwarding_and_output_policy(
        TransportNeutralNodeConfig {
            state: test_root.clone(),
            mission: local.credentials,
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        }
        .into_node_config(),
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .await
    .expect("start policy-freeze node");
    let capability = node
        .authorize_event_routes(
            AuthorizedEventRoster::try_new([AuthorizedEventRoute {
                peer: [0x7b; 32],
                transport: EventTransportKind::BLE_L2CAP_V1,
                carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
                emission: EventEmissionPolicy::Normal,
            }])
            .expect("policy-freeze roster"),
        )
        .expect("authorize policy-freeze roster")
        .pop()
        .expect("policy-freeze capability");
    let port = node
        .attach_event_route(
            capability,
            CarrierPeerEvidence::UnauthenticatedLocator {
                transient_locator: TransientLocator::new(vec![0x52])
                    .expect("policy-freeze locator"),
            },
        )
        .expect("attach policy-freeze port");
    assert_eq!(port.emission_policy(), EventEmissionPolicy::Normal);
    assert!(matches!(
        node.set_event_emission_policy(EventEmissionPolicy::ReceiveOnly),
        Err(NodeError::EmissionPolicyRestartRequired)
    ));
    assert_eq!(
        node.event_emission_policy()
            .expect("current frozen policy")
            .0,
        EventEmissionPolicy::Normal
    );
    assert_eq!(port.emission_policy(), EventEmissionPolicy::Normal);

    drop(port);
    node.shutdown().await.expect("policy-freeze shutdown");
    fs::remove_dir_all(test_root).expect("policy-freeze cleanup");
}

#[tokio::test]
async fn supervised_node_opens_initial_transport_admission_once() {
    // Break caught: supervised startup must not let Iroh or an in-process
    // adapter become selectable before the embedding has composed every
    // authorized transport and published its initial availability. A
    // terminal close must never be reversible by a late startup action.
    let test_root = root("supervised-initial-transport-admission");
    fs::create_dir_all(&test_root).expect("supervised admission state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only supervised admission state");
    let local = issue_missions(1).remove(0);
    let mission = local.credentials.mission_authority_id();
    let node = start_supervised_node_with_forwarding_and_output_policy(
        TransportNeutralNodeConfig {
            state: test_root.clone(),
            mission: local.credentials,
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        }
        .into_node_config(),
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::default(),
    )
    .await
    .expect("start supervised node");
    let automatic = node.automatic_event_transports();
    let available = || {
        EventAdapterSnapshot::new(
            crate::EventTransportKind::BLE_L2CAP_V1,
            1,
            crate::EventAdapterState::Available,
            true,
            1,
        )
    };
    let peer = [0x72; 32];
    let eligibility = || {
        EventPeerEligibility::provisioned_exact_peer(
            mission,
            peer,
            crate::EventTransportKind::BLE_L2CAP_V1,
            true,
            1,
            0,
            None,
        )
    };

    let registration = automatic
        .register_paired(available())
        .expect("startup admission permits authorized adapter composition");
    automatic.note_durable_work();
    assert_eq!(
        automatic.replace_eligibility(vec![eligibility()]),
        Some(AutomaticEventRosterStatus::Scheduled),
        "complete authority is installed while supervised admission remains closed"
    );
    let (_, _adapter, mut attempts) = registration.into_parts();
    tokio::select! {
        _attempt = attempts.recv() => panic!("startup-closed admission selected an adapter"),
        () = tokio::task::yield_now() => {}
    }
    node.selected_events()
        .status()
        .await
        .expect("startup transport gate preserves application admission");

    assert!(node.open_transport_admission());
    assert_eq!(
        timeout(Duration::from_secs(1), attempts.recv())
            .await
            .expect("startup durable attempt deadline")
            .expect("opened transport attempt")
            .peer(),
        peer
    );

    node.close_transport_admission();
    assert!(
        !node.open_transport_admission(),
        "terminal transport closure cannot be reopened"
    );
    assert!(automatic.register_paired(available()).is_none());

    node.shutdown()
        .await
        .expect("supervised admission shutdown");
    fs::remove_dir_all(test_root).expect("supervised admission cleanup");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn supervised_transport_admission_gates_built_in_iroh_contacts() {
    // Break caught: gating only the adapter facade still lets the built-in
    // Iroh actor initiate contact before transport composition completes.
    let test_root = root("supervised-iroh-transport-admission");
    fs::create_dir_all(&test_root).expect("supervised Iroh state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only supervised Iroh state");
    let local_carrier = NodeIdentity::load_or_create(&test_root)
        .expect("local carrier identity")
        .id();
    let peer_carrier = (0..1_024)
        .find_map(|_| {
            let candidate = aster_iroh::SecretKey::generate().public();
            (candidate > local_carrier).then_some(candidate)
        })
        .expect("generate higher peer carrier identity");
    let mut issued = issue_missions(2);
    let local = issued.remove(0);
    let peer = issued.remove(0);
    let node = start_supervised_node_with_forwarding_and_output_policy(
        NodeConfig {
            state: test_root.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: local.credentials,
            peers: vec![MissionExpectedPeer {
                carrier: ExpectedPeer {
                    id: peer_carrier,
                    address: SocketAddr::from(([127, 0, 0, 1], 9)),
                },
                mission: peer.identity,
            }],
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_millis(20),
            run_for: None,
            application: NodeApplication::Relay,
        },
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::default(),
    )
    .await
    .expect("start supervised Iroh node");

    timeout(Duration::from_secs(2), async {
        while node.contact_activity_snapshot().transport_blocked == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("closed startup gate observes an Iroh contact opportunity");
    assert_eq!(
        node.contact_activity_snapshot().launched,
        0,
        "Iroh remains quiescent while startup transport admission is closed"
    );

    assert!(node.open_transport_admission());
    timeout(Duration::from_secs(2), async {
        while node.contact_activity_snapshot().launched == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("Iroh contact begins when transport admission opens");

    node.shutdown().await.expect("supervised Iroh shutdown");
    fs::remove_dir_all(test_root).expect("supervised Iroh cleanup");
}
