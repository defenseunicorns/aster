#![cfg(unix)]

use std::{
    fs,
    io::{Read as _, Write as _},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::{PermissionsExt as _, symlink},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use aster_agent::{
    config::{ConfigPathOverrides, load_and_validate_config_with_paths},
    file_credentials::FileMissionLoader,
    paths::Paths,
};
use aster_mesh::{ProvisioningLoadId, ProvisioningSecretLoader as _, ProvisioningSecretRef};

static NEXT: AtomicU64 = AtomicU64::new(0);
const BUNDLE: &[u8] =
    include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle");

struct Fixture {
    root: PathBuf,
    health: SocketAddr,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "aster-file-credentials-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(root.join("keys")).unwrap();
        fs::set_permissions(root.join("keys"), fs::Permissions::from_mode(0o700)).unwrap();
        aster_node::NodeIdentity::load_or_create_file(root.join("keys/identity.key")).unwrap();
        let health_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let application_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let health = health_listener.local_addr().unwrap();
        let application = application_listener.local_addr().unwrap();
        let fixture = Self { root, health };
        fixture.write("keys/api-token", b"file-mode-test-token-0123456789abcdef");
        fixture.write("keys/mission.bundle", BUNDLE);
        let config = serde_json::json!({
            "schema_version": 1,
            "application": {"listen": application},
            "health": {"listen": health},
            "mesh": {"bind": "127.0.0.1:0", "sync_interval_ms": 500,
                "emission_policy": "normal", "peers": []},
            "storage": {"max_items": 10000, "max_payload_bytes": 67108864,
                "operations": {"max_records": 1000000,
                    "max_logical_bytes": 201326592, "emergency_reserve": 10000}},
        });
        fs::write(
            fixture.root.join("agent.json"),
            serde_json::to_vec(&config).unwrap(),
        )
        .unwrap();
        fixture
    }

    fn write(&self, path: &str, bytes: &[u8]) {
        let path = self.root.join(path);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn command(&self, check: bool) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_aster-agent"));
        command
            .arg(if check { "--check-config" } else { "--config" })
            .arg(self.root.join("agent.json"))
            .arg("--mission-bundle")
            .arg(self.root.join("keys/mission.bundle"))
            .arg("--state")
            .arg(self.root.join("node"))
            .arg("--identity-key-file")
            .arg(self.root.join("keys/identity.key"))
            .arg("--client-token-file")
            .arg(self.root.join("keys/api-token"))
            .env_remove("CREDENTIALS_DIRECTORY")
            .env_remove("HOME")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME");
        command
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn file_config_applies_paths_without_systemd_or_xdg_inputs() {
    let fixture = Fixture::new();
    let (config, token) = load_and_validate_config_with_paths(
        &fixture.root.join("agent.json"),
        Paths::default(),
        ConfigPathOverrides {
            state: Some(fixture.root.join("node")),
            identity_key_file: Some(fixture.root.join("keys/identity.key")),
            client_token_file: Some(fixture.root.join("keys/api-token")),
        },
    )
    .unwrap()
    .into_parts();
    assert_eq!(config.state(), fixture.root.join("node"));
    assert_eq!(token, fixture.root.join("keys/api-token"));
    let output = fixture.command(true).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!fixture.root.join("node").exists());
}

#[test]
fn file_config_rejects_unsupported_schema_without_creating_state() {
    let fixture = Fixture::new();
    let path = fixture.root.join("agent.json");
    let mut config: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    config["schema_version"] = 2.into();
    fs::write(path, serde_json::to_vec(&config).unwrap()).unwrap();
    assert!(!fixture.command(true).output().unwrap().status.success());
    assert!(!fixture.root.join("node").exists());
}

#[test]
fn file_loader_binds_the_reference_and_rejects_invalid_replacements() {
    let fixture = Fixture::new();
    let path = fixture.root.join("keys/mission.bundle");
    let mut loader = FileMissionLoader::new(path.clone());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    let credentials = loader
        .credentials(&fixture.root.join("keys/api-token"))
        .unwrap();
    assert!(
        loader
            .load(credentials.mission_load(), credentials.mission_reference())
            .is_ok()
    );
    let wrong = ProvisioningSecretRef::from_opaque(b"other-file".to_vec()).unwrap();
    assert!(
        loader
            .load(ProvisioningLoadId::new([2; 32]), &wrong)
            .is_err()
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fixture.write("keys/mission.bundle", b"invalid-bundle");
    assert!(
        loader
            .load(credentials.mission_load(), credentials.mission_reference())
            .is_err()
    );
    fixture.write("keys/mission.bundle", BUNDLE);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        loader
            .load(credentials.mission_load(), credentials.mission_reference())
            .is_err()
    );
    fs::remove_file(&path).unwrap();
    symlink(fixture.root.join("keys/api-token"), &path).unwrap();
    assert!(
        loader
            .load(credentials.mission_load(), credentials.mission_reference())
            .is_err()
    );
}

#[test]
fn file_cli_rejects_bad_bundle_without_creating_node_state() {
    let fixture = Fixture::new();
    fixture.write("keys/mission.bundle", b"invalid-bundle");
    assert!(!fixture.command(false).output().unwrap().status.success());
    assert!(!fixture.root.join("node").exists());
}

struct AgentChild(Child);

impl Drop for AgentChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn ready(address: SocketAddr) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&address, Duration::from_millis(100)) else {
        return false;
    };
    stream
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    if stream
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut response = Vec::new();
    stream.take(4096).read_to_end(&mut response).is_ok()
        && response.starts_with(b"HTTP/1.1 200 OK\r\n")
}

#[test]
fn shared_agent_starts_and_restarts_with_plain_files() {
    let fixture = Fixture::new();
    let identity = fs::read(fixture.root.join("keys/identity.key")).unwrap();
    for path in ["keys/api-token", "keys/mission.bundle"] {
        fs::set_permissions(fixture.root.join(path), fs::Permissions::from_mode(0o400)).unwrap();
    }
    for _ in 0..2 {
        let mut child = AgentChild(
            fixture
                .command(false)
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(15);
        while !ready(fixture.health) {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "agent exited before readiness"
            );
            assert!(Instant::now() < deadline, "agent readiness timed out");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            Command::new("kill")
                .args(["-TERM", &child.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(Instant::now() < deadline, "agent shutdown timed out");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    assert!(fixture.root.join("node").is_dir());
    assert!(fs::read(fixture.root.join("keys/identity.key")).unwrap() == identity);
    assert!(!fixture.root.join("node/identity.key").exists());
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
#[test]
fn file_roster_loads_once_and_rejects_unsafe_or_oversized_files() {
    use aster_agent::file_credentials::FileBtleRosterLoader;
    use aster_host::{
        DiscoveryCredentialArtifactProvider as _, MAX_DISCOVERY_CREDENTIAL_ARTIFACT_BYTES,
    };
    let fixture = Fixture::new();
    let path = fixture.root.join("roster");
    // The runtime validates the roster format after this bounded file read.
    fixture.write("roster", b"candidate-roster");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    let mut loader = FileBtleRosterLoader::new(path.clone());
    assert!(loader.load_bounded_artifact().is_ok());
    assert!(loader.load_bounded_artifact().is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fixture.write("roster", &[0; MAX_DISCOVERY_CREDENTIAL_ARTIFACT_BYTES + 1]);
    assert!(
        FileBtleRosterLoader::new(path.clone())
            .load_bounded_artifact()
            .is_err()
    );
    fixture.write("roster", b"candidate-roster");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        FileBtleRosterLoader::new(path.clone())
            .load_bounded_artifact()
            .is_err()
    );
    fs::remove_file(&path).unwrap();
    symlink(fixture.root.join("keys/api-token"), &path).unwrap();
    assert!(
        FileBtleRosterLoader::new(path)
            .load_bounded_artifact()
            .is_err()
    );
}

#[test]
fn file_config_accepts_shared_iroh_btle_peer_without_opening_credentials() {
    let fixture = Fixture::new();
    let carrier = aster_iroh::SecretKey::from_bytes(&[11; 32]).public();
    let path = fixture.root.join("agent.json");
    let mut config: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    config["mesh"]["peers"] =
        serde_json::json!([format!("{carrier}@127.0.0.1:9001={}", "aa".repeat(32))]);
    config["btle"] = serde_json::json!({
        "peer": "aa".repeat(32),
        "deployment_scope_id": "42".repeat(32),
        "policy": "rostered",
        "emission_policy": "normal",
        "priority": 100
    });
    fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_aster-agent"))
        .arg("--check-config")
        .arg(&path)
        .arg("--system")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(!fixture.root.join("node").exists());

    // Supplying the bundle checks the matching roster file before startup.
    assert!(!fixture.command(true).output().unwrap().status.success());
    fixture.write("roster", b"candidate-roster");
    fs::set_permissions(
        fixture.root.join("roster"),
        fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    let checked = fixture
        .command(true)
        .arg("--btle-roster")
        .arg(fixture.root.join("roster"))
        .output()
        .unwrap();
    assert_eq!(
        checked.status.success(),
        cfg!(all(feature = "linux-btle", target_os = "linux"))
    );
    assert!(!fixture.root.join("node").exists());
}
