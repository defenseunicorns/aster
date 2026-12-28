use super::*;

#[cfg(feature = "nearby-discovery")]
fn nearby_peer(seed: u64) -> MissionNearbyPeer {
    let direct = expected_peer(seed, 20_000);
    MissionNearbyPeer {
        carrier: direct.carrier.id,
        mission: direct.mission,
    }
}

#[cfg(feature = "nearby-discovery")]
fn nearby_node_config(name: &str, peers: Vec<MissionExpectedPeer>) -> NodeConfig {
    NodeConfig {
        state: root(name),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: test_mission(),
        peers,
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_millis(1),
        run_for: Some(Duration::from_millis(1)),
        application: NodeApplication::Relay,
    }
}

#[cfg(feature = "nearby-discovery")]
fn configured_nearby_peers(
    config: &NodeConfig,
    forwarding: &SelectedForwardingConfig,
) -> Result<(BTreeMap<EndpointId, NodeId>, Vec<ConfiguredPeer>), NodeError> {
    let direct = validate_node_config(config)?;
    configured_runtime_peers(config, forwarding, direct)
}

#[cfg(feature = "nearby-discovery")]
fn nearby_forwarding(peers: Vec<MissionNearbyPeer>) -> SelectedForwardingConfig {
    SelectedForwardingConfig::default()
        .with_nearby_discovery(peers, Duration::from_secs(1))
        .expect("valid nearby test forwarding")
}

#[cfg(feature = "nearby-discovery")]
#[test]
fn nearby_peer_parser_round_trips_only_the_identity_pair() {
    let peer = nearby_peer(800);
    let encoded = peer.to_string();
    assert_eq!(
        encoded.parse::<MissionNearbyPeer>().expect("round trip"),
        peer
    );
    assert!(
        !encoded.contains('@'),
        "nearby syntax must not contain a socket"
    );

    let mission = format_node_id(peer.mission);
    for malformed in [
        String::new(),
        peer.carrier.to_string(),
        format!("{}={mission}=extra", peer.carrier),
        format!("not-an-endpoint={mission}"),
        format!("{}=abcd", peer.carrier),
    ] {
        assert!(
            malformed.parse::<MissionNearbyPeer>().is_err(),
            "accepted malformed nearby peer: {malformed}"
        );
    }
}

#[cfg(feature = "nearby-discovery")]
#[test]
fn nearby_window_and_roster_bounds_fail_closed() {
    let peer = nearby_peer(801);
    assert!(
        SelectedForwardingConfig::default()
            .with_nearby_discovery(vec![peer], Duration::ZERO)
            .is_err()
    );
    assert!(
        SelectedForwardingConfig::default()
            .with_nearby_discovery(vec![peer], Duration::from_nanos(1))
            .is_err(),
        "sub-second windows must not be truncated to a disabled receipt"
    );
    assert!(
        SelectedForwardingConfig::default()
            .with_nearby_discovery(vec![peer], Duration::from_millis(1_500))
            .is_err(),
        "fractional-second windows must not be truncated in readiness receipts"
    );
    assert!(
        SelectedForwardingConfig::default()
            .with_nearby_discovery(Vec::new(), Duration::from_secs(1))
            .is_err()
    );
    assert!(
        SelectedForwardingConfig::default()
            .with_nearby_discovery(vec![peer], MAX_NEARBY_DISCOVERY_WINDOW)
            .is_ok(),
        "the exact documented maximum is valid"
    );
    assert!(
        SelectedForwardingConfig::default()
            .with_nearby_discovery(
                vec![peer],
                MAX_NEARBY_DISCOVERY_WINDOW + Duration::from_nanos(1),
            )
            .is_err()
    );
}

#[cfg(feature = "nearby-discovery")]
#[test]
fn automatic_nearby_is_rosterless_bounded_and_exclusive() {
    for invalid in [
        Duration::ZERO,
        Duration::from_millis(1_500),
        MAX_NEARBY_DISCOVERY_WINDOW + Duration::from_secs(1),
    ] {
        assert!(
            SelectedForwardingConfig::default()
                .with_automatic_nearby_discovery(invalid)
                .is_err()
        );
    }
    let forwarding = SelectedForwardingConfig::default()
        .with_automatic_nearby_discovery(MAX_NEARBY_DISCOVERY_WINDOW)
        .expect("automatic nearby maximum window");
    assert!(forwarding.automatic_nearby_discovery());
    assert_eq!(
        forwarding.nearby_discovery_window(),
        Some(MAX_NEARBY_DISCOVERY_WINDOW)
    );
    assert!(forwarding.nearby_discovery_ipv4_interfaces().is_empty());

    let multihomed = SelectedForwardingConfig::default()
        .with_automatic_nearby_discovery_on_ipv4_interfaces(
            MAX_NEARBY_DISCOVERY_WINDOW,
            vec![
                Ipv4Addr::new(10, 0, 0, 2),
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(10, 0, 0, 2),
            ],
        )
        .expect("explicit multi-interface automatic discovery");
    assert_eq!(
        multihomed.nearby_discovery_ipv4_interfaces(),
        [Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)]
    );
    for invalid in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::BROADCAST,
    ] {
        assert!(
            SelectedForwardingConfig::default()
                .with_automatic_nearby_discovery_on_ipv4_interfaces(
                    Duration::from_secs(1),
                    vec![invalid],
                )
                .is_err(),
            "accepted invalid discovery interface {invalid}"
        );
    }
    let too_many_interfaces = (1..=MAX_NEARBY_DISCOVERY_IPV4_INTERFACES + 1)
        .map(|suffix| {
            Ipv4Addr::new(
                10,
                1,
                0,
                u8::try_from(suffix).expect("test interface range"),
            )
        })
        .collect();
    assert!(
        SelectedForwardingConfig::default()
            .with_automatic_nearby_discovery_on_ipv4_interfaces(
                Duration::from_secs(1),
                too_many_interfaces,
            )
            .is_err()
    );

    let config = nearby_node_config("nearby-auto-rosterless", Vec::new());
    let (allowed, configured) =
        configured_nearby_peers(&config, &forwarding).expect("rosterless configuration");
    assert!(allowed.is_empty());
    assert!(configured.is_empty());

    let manual = nearby_node_config(
        "nearby-auto-manual-rejected",
        vec![expected_peer(8_101, 28_101)],
    );
    let error = configured_nearby_peers(&manual, &forwarding)
        .expect_err("automatic discovery must not accept direct peers");
    assert!(error.to_string().contains("direct peer routes"));
}

#[cfg(feature = "nearby-discovery")]
#[test]
fn automatic_nearby_admission_bounds_missions_without_trusting_carrier_pairing() {
    let local = [0xa1; 32];
    let admission = AutomaticNearbyAdmission::new(local);
    let first_mission = [1; 32];
    admission
        .admit(MissionPeerBinding::new(
            aster_iroh::SecretKey::generate().public(),
            first_mission,
        ))
        .expect("first mission admission");
    admission
        .admit(MissionPeerBinding::new(
            aster_iroh::SecretKey::generate().public(),
            first_mission,
        ))
        .expect("same authenticated mission behind another carrier remains one member");

    for index in 2..=MAX_AUTOMATIC_NEARBY_CANDIDATES {
        let mut mission = [0u8; 32];
        mission[..8].copy_from_slice(&(index as u64).to_be_bytes());
        admission
            .admit(MissionPeerBinding::new(
                aster_iroh::SecretKey::generate().public(),
                mission,
            ))
            .expect("bounded authenticated mission admission");
    }
    let error = admission
        .admit(MissionPeerBinding::new(
            aster_iroh::SecretKey::generate().public(),
            [0xfe; 32],
        ))
        .expect_err("mission capacity must fail before inventory");
    assert!(
        error
            .to_string()
            .contains("capacity reached before inventory")
    );

    let local_error = AutomaticNearbyAdmission::new(local)
        .admit(MissionPeerBinding::new(
            aster_iroh::SecretKey::generate().public(),
            local,
        ))
        .expect_err("local mission identity must not become a peer");
    assert!(local_error.to_string().contains("local mission identity"));
}

#[cfg(feature = "nearby-discovery")]
#[test]
fn automatic_nearby_reopen_backoff_is_bounded_and_nonzero() {
    let expected = [250, 500, 1_000, 2_000, 4_000, 4_000, 4_000];
    for (failures, expected_millis) in (1_u32..).zip(expected) {
        assert_eq!(
            automatic_nearby_reopen_backoff(failures),
            Duration::from_millis(expected_millis)
        );
    }
    assert_eq!(
        automatic_nearby_reopen_backoff(u32::MAX),
        AUTOMATIC_NEARBY_REOPEN_MAX_BACKOFF
    );
}

#[cfg(feature = "nearby-discovery")]
#[test]
fn revoked_automatic_nearby_identity_does_not_consume_admission_capacity() {
    let state = root("nearby-revoked-admission");
    fs::create_dir_all(&state).expect("admission state root");
    let services = control_test_services([0xa3; 32]);
    let store = Store::open_for_mission(
        state.join(STORE_FILE),
        services.authority.mission_authority_id(),
    )
    .expect("admission store");
    let revoked = services.member.identity();
    publish_revocation_control_in_store(&store, &services.authority, revoked, 1)
        .expect("publish admission revocation");

    let local = services.other.identity();
    let admission = AutomaticNearbyAdmission::new(local);
    let revoked_binding =
        MissionPeerBinding::new(aster_iroh::SecretKey::generate().public(), revoked);
    let error = authorize_contact_before_inventory(
        &store,
        local,
        revoked,
        Some(revoked_binding),
        Some(&admission),
    )
    .expect_err("revoked authenticated identity must fail before slot commitment");
    assert!(matches!(error, NodeError::Revoked(subject) if subject == revoked));
    assert_eq!(admission.authenticated_mission_count(), 0);
    let active = services.authority.identity();
    let active_binding =
        MissionPeerBinding::new(aster_iroh::SecretKey::generate().public(), active);
    authorize_contact_before_inventory(
        &store,
        local,
        active,
        Some(active_binding),
        Some(&admission),
    )
    .expect("active authenticated identity consumes one slot");
    assert_eq!(admission.authenticated_mission_count(), 1);

    drop(store);
    fs::remove_dir_all(state).expect("cleanup admission state");
}

#[cfg(feature = "nearby-discovery")]
#[tokio::test]
async fn stopped_nearby_control_rejects_prepared_provider_installation() {
    let endpoint = Endpoint::bind(
        aster_iroh::SecretKey::generate(),
        EndpointConfig::direct(SocketAddr::from(([127, 0, 0, 1], 0))),
    )
    .await
    .expect("bind prepared-provider endpoint");
    let prepared = endpoint
        .prepare_nearby_browser(Duration::from_secs(1))
        .await
        .expect("prepare non-installed browser");
    let control = NearbyDiscoveryControl::new();
    control.stop();
    assert!(
        control.install_prepared(prepared).is_none(),
        "permanent stop must reject a prepared provider"
    );
    assert!(!control.is_active());

    // Releasing a rejected preparation must leave no installed provider or
    // stranded endpoint reservation.
    let browser = endpoint
        .start_nearby_browser(Duration::from_secs(1))
        .await
        .expect("rejected preparation released endpoint ownership");
    browser.stop();
    endpoint.close().await;
}

#[cfg(feature = "nearby-discovery")]
#[test]
fn nearby_feature_leaves_default_manual_routing_unchanged() {
    let peer = expected_peer(802, 20_802);
    let config = nearby_node_config("nearby-default-manual", vec![peer]);
    let forwarding = SelectedForwardingConfig::default();
    let (allowed, configured) =
        configured_nearby_peers(&config, &forwarding).expect("manual configuration");

    assert_eq!(forwarding.nearby_discovery_window(), None);
    assert!(forwarding.nearby_discovery_ipv4_interfaces().is_empty());
    assert_eq!(allowed, BTreeMap::from([(peer.carrier.id, peer.mission)]));
    assert_eq!(configured, vec![ConfiguredPeer::from(peer)]);
    assert_eq!(
        configured[0].locator,
        PeerLocator::Direct(peer.carrier.address)
    );
}

#[cfg(feature = "nearby-discovery")]
#[test]
fn nearby_roster_rejects_duplicate_and_self_identities() {
    let config = nearby_node_config("nearby-roster-rejections", Vec::new());
    let first = nearby_peer(803);
    let second = nearby_peer(804);

    let duplicate_carrier = MissionNearbyPeer {
        carrier: first.carrier,
        mission: second.mission,
    };
    let error =
        configured_nearby_peers(&config, &nearby_forwarding(vec![first, duplicate_carrier]))
            .expect_err("duplicate nearby carrier must fail");
    assert!(
        error
            .to_string()
            .contains("endpoint identities must be unique")
    );

    let duplicate_mission = MissionNearbyPeer {
        carrier: second.carrier,
        mission: first.mission,
    };
    let error =
        configured_nearby_peers(&config, &nearby_forwarding(vec![first, duplicate_mission]))
            .expect_err("duplicate nearby mission must fail");
    assert!(
        error
            .to_string()
            .contains("mission identities must be unique")
    );

    let self_mission = MissionNearbyPeer {
        carrier: second.carrier,
        mission: config.mission.identity(),
    };
    let error = configured_nearby_peers(&config, &nearby_forwarding(vec![self_mission]))
        .expect_err("self mission identity must fail");
    assert!(error.to_string().contains("own mission identity"));
}

#[cfg(feature = "nearby-discovery")]
#[test]
fn nearby_routing_rejects_manual_relay_and_non_normal_combinations() {
    let nearby = nearby_peer(805);
    let manual = expected_peer(806, 20_806);

    let mixed_config = nearby_node_config("nearby-mixed-routing", vec![manual]);
    let error = configured_nearby_peers(&mixed_config, &nearby_forwarding(vec![nearby]))
        .expect_err("manual and nearby routes must not mix");
    assert!(error.to_string().contains("direct peer routes"));

    let config = nearby_node_config("nearby-exclusive-routing", Vec::new());
    let relay = PinnedRelay::new("https://relay.example.invalid".parse().expect("relay URL"))
        .expect("pinned relay");
    let forwarding = SelectedForwardingConfig::default()
        .with_controlled_relay(relay)
        .with_nearby_discovery(vec![nearby], Duration::from_secs(1))
        .expect("bounded nearby selection");
    let error = configured_nearby_peers(&config, &forwarding)
        .expect_err("relay and nearby routes must not mix");
    assert!(error.to_string().contains("controlled relay"));

    for policy in [
        EventEmissionPolicy::at_least(Priority::Routine),
        EventEmissionPolicy::ReceiveOnly,
    ] {
        let forwarding = SelectedForwardingConfig::new(policy, StoreLimits::default())
            .with_nearby_discovery(vec![nearby], Duration::from_secs(1))
            .expect("bounded nearby selection");
        let error = configured_nearby_peers(&config, &forwarding)
            .expect_err("non-Normal nearby routing must fail");
        assert!(error.to_string().contains("Normal emission policy"));
    }
}

#[cfg(feature = "nearby-discovery")]
#[tokio::test]
async fn nearby_routing_rejects_the_local_carrier_identity_before_discovery() {
    let state = root("nearby-self-carrier");
    fs::create_dir_all(&state).expect("state root");
    let local = NodeIdentity::load_or_create(&state).expect("local carrier identity");
    let local_id = local.id();
    drop(local);
    let config = NodeConfig {
        state: state.clone(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: test_mission(),
        peers: Vec::new(),
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_millis(1),
        run_for: Some(Duration::from_millis(1)),
        application: NodeApplication::Relay,
    };
    let forwarding = nearby_forwarding(vec![MissionNearbyPeer {
        carrier: local_id,
        mission: nearby_peer(807).mission,
    }]);

    let error = run_node_with_forwarding(config, forwarding)
        .await
        .expect_err("self carrier identity must fail");
    assert!(
        error.to_string().contains("own endpoint identity"),
        "unexpected rejection: {error}"
    );
    fs::remove_dir_all(state).expect("cleanup self-carrier state");
}

#[cfg(feature = "nearby-discovery")]
#[tokio::test]
async fn live_non_normal_policy_synchronously_and_permanently_stops_nearby_discovery() {
    let state = root("nearby-live-policy-stop");
    fs::create_dir_all(&state).expect("state root");
    #[cfg(unix)]
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("owner-only state root");
    let config = NodeConfig {
        state: state.clone(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: test_mission(),
        peers: Vec::new(),
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    };
    let forwarding = SelectedForwardingConfig::default()
        .with_nearby_discovery(vec![nearby_peer(808)], MAX_NEARBY_DISCOVERY_WINDOW)
        .expect("bounded nearby forwarding");
    let running = start_node_with_forwarding(config, forwarding)
        .await
        .expect("start nearby node");
    let stop = running
        .nearby_discovery_stop
        .as_ref()
        .expect("nearby stop handle")
        .clone();
    assert!(stop.is_active(), "provider is active at readiness");

    running
        .set_event_emission_policy(EventEmissionPolicy::ReceiveOnly)
        .expect("move away from Normal");
    assert!(
        !stop.is_active(),
        "public policy mutation must synchronously stop the provider"
    );
    running
        .set_event_emission_policy(EventEmissionPolicy::Normal)
        .expect("return to Normal");
    assert!(
        !stop.is_active(),
        "returning to Normal must not reopen the one-shot window"
    );

    running.shutdown().await.expect("shutdown nearby node");
    fs::remove_dir_all(state).expect("cleanup nearby policy state");
}
