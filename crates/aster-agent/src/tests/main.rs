use super::*;

#[test]
fn state_and_record_name_diagnostics_remain_unchanged() {
    let state_error = parse_source_interest("invalid topic@mission/alpha", "State")
        .expect_err("invalid State topic must fail");
    assert_eq!(
        state_error.to_string(),
        "name contains a non-canonical character"
    );

    let record_error = parse_source_interest("audit@mission//alpha", "Record")
        .expect_err("invalid Record scope must fail");
    assert_eq!(
        record_error.to_string(),
        "scope must contain canonical non-empty path segments"
    );
}

#[test]
fn default_config_and_explicit_path_overrides() {
    assert!(Invocation::parse(Arguments::new(std::iter::empty())).is_err());
    let parsed = Invocation::parse(Arguments::new(
        ["--mission-bundle", "/fixture/bundle"]
            .into_iter()
            .map(str::to_owned),
    ))
    .unwrap();
    let Invocation::FileConfig { config: path, .. } = parsed else {
        panic!("configuration mode");
    };
    assert_eq!(path, Paths::default().config_file().unwrap());
    let parsed = Invocation::parse(Arguments::new(
        [
            "--mission-bundle",
            "/fixture/bundle",
            "--system",
            "--config",
            "/fixture/agent.json",
            "--state",
            "/fixture/node",
            "--identity-key-file",
            "/fixture/key",
            "--client-token-file",
            "/fixture/token",
        ]
        .into_iter()
        .map(str::to_owned),
    ))
    .unwrap();
    let Invocation::FileConfig {
        config: path,
        paths,
        overrides,
        ..
    } = parsed
    else {
        panic!("configuration mode");
    };
    assert_eq!(path, PathBuf::from("/fixture/agent.json"));
    assert_eq!(
        paths.node_directory().unwrap(),
        PathBuf::from("/var/lib/aster/node")
    );
    assert_eq!(overrides.state.unwrap(), PathBuf::from("/fixture/node"));
    assert_eq!(
        overrides.identity_key_file.unwrap(),
        PathBuf::from("/fixture/key")
    );
    assert_eq!(
        overrides.client_token_file.unwrap(),
        PathBuf::from("/fixture/token")
    );
}

#[test]
fn forced_customer_shutdown_has_a_distinct_non_success_exit_code() {
    assert_eq!(agent_exit_code(aster_agent::runtime::AgentExit::Clean), 0);
    assert_eq!(
        agent_exit_code(aster_agent::runtime::AgentExit::Failed(
            aster_agent::lifecycle::FailureReason::Runtime,
        )),
        1
    );
    assert_eq!(agent_exit_code(aster_agent::runtime::AgentExit::Forced), 2);
}

#[cfg(feature = "nearby-discovery")]
#[test]
fn discover_lan_switch_and_conflicts_fail_closed() {
    let mut arguments = Arguments::new(["--discover-lan"].into_iter().map(str::to_owned));
    assert!(arguments.switch("--discover-lan").expect("single switch"));
    arguments.finish().expect("all arguments consumed");

    let mut duplicate = Arguments::new(
        ["--discover-lan", "--discover-lan"]
            .into_iter()
            .map(str::to_owned),
    );
    assert!(duplicate.switch("--discover-lan").is_err());
    assert!(validate_discover_lan_conflicts(true, 1, 0).is_err());
    assert!(validate_discover_lan_conflicts(true, 0, 1).is_err());
    validate_discover_lan_conflicts(true, 0, 0).expect("identity-free discovery");
}

#[cfg(feature = "nearby-discovery")]
#[test]
fn discover_lan_uses_default_window_and_runtime_bounds() {
    let (defaulted, enabled) = apply_nearby_cli(
        SelectedForwardingConfig::default(),
        0,
        Vec::new(),
        true,
        None,
    )
    .expect("default automatic discovery");
    assert!(enabled);
    assert!(defaulted.automatic_nearby_discovery());
    assert_eq!(
        defaulted.nearby_discovery_window(),
        Some(Duration::from_secs(10))
    );

    for seconds in [0, 31] {
        assert!(
            apply_nearby_cli(
                SelectedForwardingConfig::default(),
                0,
                Vec::new(),
                true,
                Some(seconds),
            )
            .is_err(),
            "accepted invalid automatic discovery window {seconds}"
        );
    }
}
