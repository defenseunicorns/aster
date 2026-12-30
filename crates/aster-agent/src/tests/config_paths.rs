use super::*;

#[test]
fn system_layout_does_not_require_home_or_xdg() {
    const CHILD: &str = "ASTER_SYSTEM_LAYOUT_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "config::path_tests::system_layout_does_not_require_home_or_xdg",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env_remove("HOME")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_STATE_HOME")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let raw = r#"{"schema_version":1,"application":{"listen":"127.0.0.1:8181"},"health":{"listen":"127.0.0.1:8182"},"mesh":{"bind":"127.0.0.1:0","sync_interval_ms":500,"emission_policy":"normal"},"credentials":{"mission_secret_ref_file":"/fixture/mission-ref","mission_load_id":"1111111111111111111111111111111111111111111111111111111111111111"},"storage":{"max_items":10000,"max_payload_bytes":67108864,"operations":{"max_records":1000000,"max_logical_bytes":201326592,"emergency_reserve":10000}}}"#;
    let path =
        std::env::temp_dir().join(format!("aster-system-layout-{}.json", std::process::id()));
    std::fs::write(&path, raw).unwrap();
    let result = load_and_validate_config_with_paths(
        &path,
        crate::paths::Paths::new(true),
        ConfigPathOverrides::default(),
    );
    std::fs::remove_file(&path).unwrap();
    let config = result.unwrap();
    assert_eq!(config.peers_directory(), Path::new("/etc/aster/peers.d"));
    assert_eq!(config.state(), Path::new("/var/lib/aster/node"));
}

#[test]
fn absent_paths_use_one_layout_and_explicit_paths_win() {
    let raw = r#"{"schema_version":1,"application":{"listen":"127.0.0.1:8181"},"health":{"listen":"127.0.0.1:8182"},"mesh":{"bind":"127.0.0.1:0","sync_interval_ms":500,"emission_policy":"normal"},"credentials":{"mission_secret_ref_file":"/fixture/mission-ref","mission_load_id":"1111111111111111111111111111111111111111111111111111111111111111"},"storage":{"max_items":10000,"max_payload_bytes":67108864,"operations":{"max_records":1000000,"max_logical_bytes":201326592,"emergency_reserve":10000}}}"#;
    let path = std::env::temp_dir().join(format!("aster-mr1-config-{}.json", std::process::id()));
    std::fs::write(&path, raw).unwrap();
    let result = load_and_validate_config(&path);

    let config = result.unwrap();
    assert_eq!(
        config.state(),
        crate::paths::Paths::new(false).node_directory().unwrap()
    );
    assert_eq!(
        config.credential_paths().client_token_file(),
        crate::paths::Paths::new(false).token_file().unwrap()
    );

    assert_eq!(
        config.forwarding().identity_file().unwrap(),
        crate::paths::Paths::default().identity_file().unwrap()
    );
    let system = load_and_validate_config_with_paths(
        &path,
        crate::paths::Paths::new(true),
        ConfigPathOverrides::default(),
    )
    .unwrap();
    assert_eq!(system.state(), Path::new("/var/lib/aster/node"));
    assert_eq!(
        system.forwarding().identity_file().unwrap(),
        Path::new("/var/lib/aster/keys/identity.key")
    );
    let mut explicit: serde_json::Value = serde_json::from_str(raw).unwrap();
    explicit["state"] =
        serde_json::json!({"directory":"/chosen/data", "identity_key_file":"/chosen/identity"});
    explicit["credentials"]["client_token_file"] = serde_json::json!("/chosen/token");
    std::fs::write(&path, serde_json::to_vec(&explicit).unwrap()).unwrap();
    let configured = load_and_validate_config_with_paths(
        &path,
        crate::paths::Paths::new(true),
        ConfigPathOverrides::default(),
    )
    .unwrap();
    assert_eq!(configured.state(), Path::new("/chosen/data"));
    assert_eq!(
        configured.peers_directory(),
        Path::new("/etc/aster/peers.d")
    );
    assert_eq!(
        configured.forwarding().identity_file().unwrap(),
        Path::new("/chosen/identity")
    );
    assert_eq!(
        configured.credential_paths().client_token_file(),
        Path::new("/chosen/token")
    );
    let overrides = ConfigPathOverrides {
        state: Some("/flags/data".into()),
        identity_key_file: Some("/flags/key".into()),
        client_token_file: Some("/flags/token".into()),
    };
    let configured =
        load_and_validate_config_with_paths(&path, crate::paths::Paths::new(true), overrides)
            .unwrap();
    assert_eq!(configured.state(), Path::new("/flags/data"));
    assert_eq!(
        configured.forwarding().identity_file().unwrap(),
        Path::new("/flags/key")
    );
    assert_eq!(
        configured.credential_paths().client_token_file(),
        Path::new("/flags/token")
    );
    std::fs::remove_file(path).unwrap();
}
