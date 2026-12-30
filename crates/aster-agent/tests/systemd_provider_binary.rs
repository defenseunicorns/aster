#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

use aster_agent::config::{ValidatedSystemdAgentConfig, load_and_validate_config};
use aster_mesh::ProvisioningSecretRef;
static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

#[test]
fn customer_binary_fails_closed_without_systemd_credentials_directory() {
    // Break caught: bypassing common systemd credential construction could
    // allow startup to reach state or listener creation without credentials.
    let fixture = BinaryFixture::new();
    let output = Command::new(env!("CARGO_BIN_EXE_aster-agent"))
        .arg("--config")
        .arg(&fixture.config)
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .expect("run customer binary");

    assert!(!output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("UTF-8 stderr");
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    assert_eq!(stderr, "ERROR agent credential validation failed\n");
    assert!(
        fs::read_dir(&fixture.state)
            .expect("inspect state directory")
            .next()
            .is_none(),
        "provider construction failure must not create durable state"
    );
}

#[test]
fn customer_binary_accepts_shared_iroh_btle_peer_configuration() {
    // Keep an Iroh peer configured alongside BTLE. Iroh mission membership is
    // authenticated at connection time, not stored in peers.d.
    let fixture = BinaryFixture::new();
    let carrier = aster_iroh::SecretKey::from_bytes(&[11; 32]).public();
    let peers_path = fixture.root.join("aster/peers.d");
    fs::create_dir_all(&peers_path).expect("create peer directory");
    let iroh_peer = aster_agent::peers::Peer {
        name: "shared-peer".to_owned(),
        public_key: carrier.to_string(),
        endpoint: "127.0.0.1:9001".parse().expect("peer endpoint"),
    };
    fs::write(
        peers_path.join("shared-peer.json"),
        serde_json::to_vec(&iroh_peer).expect("encode peer"),
    )
    .expect("write Iroh peer");
    let directory = aster_agent::peers::PeerDirectory::load(peers_path)
        .expect("load Iroh peer alongside BTLE configuration");
    assert_eq!(directory.list(), vec![iroh_peer]);
    assert_eq!(directory.transport_peers()[0].id, carrier);
    let mut config: serde_json::Value =
        serde_json::from_slice(&fs::read(&fixture.config).expect("read systemd config"))
            .expect("parse systemd config");
    config["btle"] = serde_json::json!({
        "enabled": true,
        "peer": "aa".repeat(32),
        "deployment_scope_id": "42".repeat(32),
        "policy": "rostered",
        "emission_policy": "normal",
        "priority": 100,
        "credential": "aster-btle-roster"
    });
    fs::write(&fixture.config, config.to_string()).expect("write overlapping roster");
    let validated = load_and_validate_config(&fixture.config).expect("validate both transports");
    assert_eq!(
        validated.btle_policy().expect("BTLE peer").peer(),
        [0xaa; 32]
    );

    let output = Command::new(env!("CARGO_BIN_EXE_aster-agent"))
        .env("XDG_CONFIG_HOME", &fixture.root)
        .arg("--check-config")
        .arg(&fixture.config)
        .output()
        .expect("check packaged customer configuration");

    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    assert!(
        fs::read_dir(&fixture.state)
            .expect("inspect state directory")
            .next()
            .is_none(),
        "configuration validation must not create durable state"
    );
}

#[test]
fn systemd_binary_accepts_only_schema_v1_and_has_no_compose_contract() {
    // Break caught: admitting schema v2 or linking the Compose provider would
    // turn provider choice into a runtime/configuration property.
    let fixture = BinaryFixture::new();
    let v2 = fixture.root.join("agent-v2.json");
    fs::write(&v2, fixture.compose_config()).expect("write schema-v2 config");
    let output = Command::new(env!("CARGO_BIN_EXE_aster-agent"))
        .arg("--check-config")
        .arg(&v2)
        .output()
        .expect("run systemd binary with schema v2");
    assert!(!output.status.success());
    assert!(
        !String::from_utf8(output.stderr)
            .expect("UTF-8 stderr")
            .is_empty()
    );

    let validated = load_and_validate_config(&fixture.config).expect("schema-v1 config");
    fn assert_systemd_config(_: &ValidatedSystemdAgentConfig) {}
    assert_systemd_config(&validated);
    let _ = validated.runtime();
}

#[test]
fn systemd_binary_has_no_runtime_provider_selector() {
    // Break caught: a CLI or environment selector could switch the packaged
    // binary away from its statically linked provider.
    let fixture = BinaryFixture::new();
    let output = Command::new(env!("CARGO_BIN_EXE_aster-agent"))
        .args(["--provider", "compose", "--config"])
        .arg(&fixture.config)
        .output()
        .expect("run forbidden provider selector");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).expect("UTF-8 stderr"),
        "ERROR unexpected arguments: --provider compose\n"
    );

    let output = Command::new(env!("CARGO_BIN_EXE_aster-agent"))
        .arg("--config")
        .arg(&fixture.config)
        .env("ASTER_CREDENTIAL_PROVIDER", "compose")
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .expect("run with ignored provider environment");
    assert!(!output.status.success());
    assert_eq!(
        String::from_utf8(output.stderr).expect("UTF-8 stderr"),
        "ERROR agent credential validation failed\n"
    );
}

struct BinaryFixture {
    root: PathBuf,
    config: PathBuf,
    state: PathBuf,
}

impl BinaryFixture {
    fn new() -> Self {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "aster-systemd-binary-test-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&root).expect("create fixture root");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
            .expect("protect fixture root");
        let state = root.join("state");
        fs::create_dir(&state).expect("create state directory");
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700))
            .expect("protect state directory");
        let token = root.join("client-token");
        fs::write(&token, b"0123456789abcdef0123456789abcdef\n").expect("write token");
        fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).expect("protect token");
        let reference = root.join("mission-reference");
        let encoded_ref = ProvisioningSecretRef::from_opaque(b"provider-reference".to_vec())
            .expect("bounded reference")
            .to_bytes();
        fs::write(&reference, encoded_ref).expect("write reference");
        fs::set_permissions(&reference, fs::Permissions::from_mode(0o600))
            .expect("protect reference");
        let config = root.join("agent.json");
        fs::write(
            &config,
            format!(
                r#"{{"schema_version":1,"state":{{"directory":"{}"}},"application":{{"listen":"127.0.0.1:41831"}},"health":{{"listen":"127.0.0.1:41832"}},"mesh":{{"bind":"127.0.0.1:0","sync_interval_ms":500,"emission_policy":"normal"}},"credentials":{{"client_token_file":"{}","mission_secret_ref_file":"{}","mission_load_id":"{}"}},"storage":{{"max_items":10000,"max_payload_bytes":67108864,"operations":{{"max_records":1000000,"max_logical_bytes":201326592,"emergency_reserve":10000}}}}}}"#,
                state.display(),
                token.display(),
                reference.display(),
                "11".repeat(32),
            ),
        )
        .expect("write config");
        Self {
            root,
            config,
            state,
        }
    }

    fn compose_config(&self) -> String {
        format!(
            r#"{{"schema_version":2,"state":{{"directory":"{}"}},"application":{{"listen":"127.0.0.1:41831"}},"health":{{"listen":"127.0.0.1:41832"}},"mesh":{{"bind":"127.0.0.1:0","sync_interval_ms":500,"emission_policy":"normal"}},"credentials":{{"client_token_file":"/run/secrets/aster-client-token","mission_activation_file":"/run/secrets/aster-mission-activation"}},"storage":{{"max_items":10000,"max_payload_bytes":67108864,"operations":{{"max_records":1000000,"max_logical_bytes":201326592,"emergency_reserve":10000}}}}}}"#,
            self.state.display(),
        )
    }
}

impl Drop for BinaryFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
