use super::*;

async fn assert_config_rejected_without_state(
    name: &str,
    peers: Vec<MissionExpectedPeer>,
    sync_interval: Duration,
    expected_message: &str,
) {
    let state = root(name);
    let error = run_node(NodeConfig {
        state: state.clone(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: test_mission(),
        peers,
        mutable_interests: Default::default(),
        sync_interval,
        run_for: Some(Duration::from_millis(1)),
        application: NodeApplication::Relay,
    })
    .await
    .expect_err("invalid configuration must fail");
    assert!(
        error.to_string().contains(expected_message),
        "unexpected error: {error}"
    );
    assert!(
        !state.exists(),
        "invalid configuration created state at {}",
        state.display()
    );
}

#[test]
fn inspection_of_absent_state_does_not_create_it() {
    let state = root("inspect-absent");
    assert!(inspect_store(&state).is_err());
    assert!(!state.exists());
}

#[tokio::test]
async fn startup_replaces_exact_scope_custody_quota_configuration() {
    let state = root("custody-quota-replacement");
    let mission = test_mission();
    let scoped = CustodyQuota::for_scope(Scope::new("test/runtime").expect("scope"), 8, 8 * 1024)
        .expect("scope quota");
    let configured = SelectedForwardingConfig::default()
        .with_scope_quota(scoped)
        .expect("configured quota");
    run_node_with_forwarding(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: mission.clone(),
            peers: Vec::new(),
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_millis(1),
            run_for: Some(Duration::from_millis(5)),
            application: NodeApplication::Relay,
        },
        configured,
    )
    .await
    .expect("run with exact scope quota");
    assert_eq!(
        Store::inspect_existing(state.join(STORE_FILE))
            .expect("inspect configured quotas")
            .custody_stats
            .quotas,
        2,
        "global plus one exact scope quota must be durable"
    );

    run_node_with_forwarding(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission,
            peers: Vec::new(),
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_millis(1),
            run_for: Some(Duration::from_millis(5)),
            application: NodeApplication::Relay,
        },
        SelectedForwardingConfig::default(),
    )
    .await
    .expect("restart with empty exact scope quota list");
    assert_eq!(
        Store::inspect_existing(state.join(STORE_FILE))
            .expect("inspect replaced quotas")
            .custody_stats
            .quotas,
        1,
        "empty config must clear stale scope overrides"
    );
    fs::remove_dir_all(state).expect("cleanup quota replacement state");
}

#[tokio::test]
async fn pure_peer_configuration_is_rejected_before_any_state_is_created() {
    assert_config_rejected_without_state(
        "invalid-zero-interval",
        Vec::new(),
        Duration::ZERO,
        "sync interval must be nonzero",
    )
    .await;

    let too_many = (0..=MAX_CONFIGURED_PEERS)
        .map(|index| expected_peer(index as u64 + 1, 20_000 + index as u16))
        .collect();
    assert_config_rejected_without_state(
        "invalid-too-many-peers",
        too_many,
        Duration::from_millis(1),
        "peer count",
    )
    .await;

    let duplicate_id = expected_peer(300, 21_000);
    assert_config_rejected_without_state(
        "invalid-duplicate-id",
        vec![
            duplicate_id,
            MissionExpectedPeer {
                carrier: ExpectedPeer {
                    address: SocketAddr::from(([127, 0, 0, 1], 21_001)),
                    ..duplicate_id.carrier
                },
                mission: [0x81; 32],
            },
        ],
        Duration::from_millis(1),
        "endpoint identities must be unique",
    )
    .await;

    let first = expected_peer(301, 21_002);
    let second = expected_peer(302, 21_003);
    assert_config_rejected_without_state(
        "invalid-duplicate-address",
        vec![
            first,
            MissionExpectedPeer {
                carrier: ExpectedPeer {
                    address: first.carrier.address,
                    ..second.carrier
                },
                mission: second.mission,
            },
        ],
        Duration::from_millis(1),
        "socket addresses must be unique",
    )
    .await;
}

#[tokio::test]
async fn wrong_mission_authority_fails_before_carrier_identity_or_socket() {
    let state = root("wrong-store-authority");
    fs::create_dir_all(&state).expect("state root");
    let bound_mission = test_mission();
    let bound_authority =
        ReferenceEnvelopeSealer::open(bound_mission.fresh_bundle().expect("bound bundle"))
            .expect("bound sealer")
            .mission_authority_id();
    drop(
        Store::open_for_mission(state.join(STORE_FILE), bound_authority)
            .expect("bind semantic store"),
    );

    let access = ProvisioningAccess::member(
        Scope::new("test/runtime").expect("scope"),
        vec![1],
        vec![Topic::new("opaque").expect("topic")],
    )
    .expect("access");
    let mut other_authority =
        ReferenceProvisioner::from_seed([0x74; 32]).expect("other provisioner");
    let other_mission = UnprotectedReferenceMission::from_bytes(
        other_authority
            .issue_node(&[access])
            .and_then(|bundle| bundle.to_bytes())
            .expect("other bundle"),
    )
    .expect("other mission");
    let error = run_node(NodeConfig {
        state: state.clone(),
        bind: "127.0.0.1:0".parse().expect("bind address"),
        mission: other_mission,
        peers: Vec::new(),
        mutable_interests: Default::default(),
        sync_interval: Duration::from_millis(1),
        run_for: Some(Duration::from_millis(1)),
        application: NodeApplication::Relay,
    })
    .await
    .expect_err("another mission authority must fail before startup");
    assert!(matches!(
        error,
        NodeError::Store(StoreError::MissionAuthorityMismatch { .. })
    ));
    assert!(
        !state.join("identity.key").exists(),
        "mismatched mission created a carrier identity"
    );
    fs::remove_dir_all(state).expect("cleanup");
}
