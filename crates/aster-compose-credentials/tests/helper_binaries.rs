#![cfg(unix)]

use std::process::Command;

#[cfg(target_os = "linux")]
use std::{
    fs,
    io::{Read as _, Write as _},
    net::TcpListener,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    thread,
};

#[cfg(target_os = "linux")]
use serde_json::Value;

#[cfg(target_os = "linux")]
static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

#[cfg(target_os = "linux")]
#[test]
fn healthcheck_accepts_only_a_bounded_ready_response() {
    // Break caught: using the old fixed 8182 endpoint ignores a deployment's
    // reviewed health.listen value; accepting a non-200 still fails closed.
    let fixture = Fixture::new();
    let ready = OneShotHttp::start("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let config = fixture.write_health_config("127.0.0.1:41831", &ready.address);
    let output = Command::new(env!("CARGO_BIN_EXE_aster-compose-healthcheck"))
        .args(["--config", config.to_str().unwrap()])
        .output()
        .expect("run healthcheck");
    assert!(output.status.success());
    assert_eq!(utf8(output.stdout), "HEALTH status=ready\n");
    assert_eq!(utf8(output.stderr), "");
    ready.join();

    let unavailable =
        OneShotHttp::start("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n");
    let config = fixture.write_health_config("127.0.0.1:41831", &unavailable.address);
    let output = Command::new(env!("CARGO_BIN_EXE_aster-compose-healthcheck"))
        .args(["--config", config.to_str().unwrap()])
        .output()
        .expect("run healthcheck");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(utf8(output.stdout), "");
    assert_eq!(utf8(output.stderr), "ERROR health status is not ready\n");
    unavailable.join();
}

#[cfg(all(target_os = "linux", feature = "compose-btle"))]
#[test]
fn healthcheck_accepts_the_compose_btle_policy() {
    let fixture = Fixture::new();
    let ready = OneShotHttp::start("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let config = fixture.write_btle_config("127.0.0.1:41831", &ready.address);
    let output = Command::new(env!("CARGO_BIN_EXE_aster-compose-healthcheck"))
        .args(["--config", config.to_str().unwrap()])
        .output()
        .expect("run healthcheck");

    assert!(output.status.success(), "{}", utf8(output.stderr));
    assert_eq!(utf8(output.stdout), "HEALTH status=ready\n");
    ready.join();
}

#[test]
fn verifier_fails_closed_without_its_fixed_token_and_manifest_mounts() {
    // Break caught: verifier fallback to environment/arguments could bypass
    // the exact token-plus-manifest grant in the Compose model.
    let output = Command::new(env!("CARGO_BIN_EXE_aster-compose-verify"))
        .env_remove("ASTER_CLIENT_TOKEN")
        .env_remove("ASTER_CREDENTIAL_GENERATION")
        .output()
        .expect("run verifier");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(utf8(output.stdout), "");
    assert_eq!(
        utf8(output.stderr),
        "ERROR verification input is unavailable\n"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn rendered_compose_model_enforces_the_hardened_service_boundaries() {
    // Break caught: a Compose edit could grant an extra secret/state/network,
    // weaken runtime hardening, or restore a privileged initializer.
    let model = render_compose_model("aster-task5-a");
    assert!(model.get("volumes").is_none());

    let services = model["services"].as_object().expect("services object");
    assert_eq!(
        services.keys().map(String::as_str).collect::<Vec<_>>(),
        ["aster-agent", "asterctl", "preflight", "verify"]
    );

    let runtime = &services["aster-agent"];
    assert_eq!(
        runtime["image"],
        "registry.example/aster-agent@sha256:1111111111111111111111111111111111111111111111111111111111111111"
    );
    assert_eq!(runtime["user"], "10001:10001");
    assert_eq!(runtime["read_only"], true);
    assert_eq!(runtime["cap_drop"], serde_json::json!(["ALL"]));
    assert_eq!(
        runtime["security_opt"],
        serde_json::json!(["no-new-privileges:true"])
    );
    assert_eq!(runtime["restart"], "on-failure:3");
    assert_eq!(
        runtime["environment"]["ASTER_AGENT_CONFIG_SHA256"],
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(runtime["stop_signal"], "SIGTERM");
    assert_eq!(runtime["stop_grace_period"], "40s");
    assert!(runtime.get("ports").is_none());
    assert!(runtime.to_string().find("docker.sock").is_none());
    assert_eq!(
        secret_targets(runtime),
        [
            "/run/secrets/aster-client-token",
            "/run/secrets/aster-mission-activation",
            "/run/secrets/aster-provisioning-bundle",
            "/run/secrets/aster-credential-policy",
        ]
    );
    assert_eq!(runtime["volumes"].as_array().unwrap().len(), 1);
    assert_eq!(runtime["volumes"][0]["type"], "bind");
    assert_eq!(runtime["volumes"][0]["source"], "/srv/aster/state-test");
    assert_eq!(runtime["volumes"][0]["target"], "/var/lib/aster");
    assert_eq!(runtime["tmpfs"].as_array().unwrap().len(), 1);
    assert_eq!(runtime["logging"]["driver"], "json-file");
    assert_eq!(runtime["logging"]["options"]["max-file"], "3");
    assert_eq!(runtime["logging"]["options"]["max-size"], "5m");

    for service in services.values() {
        assert_ne!(service["user"], "0:0");
        assert!(service.get("cap_add").is_none());
    }

    let preflight = &services["preflight"];
    assert_eq!(preflight["network_mode"], "none");
    assert_eq!(
        preflight["environment"]["ASTER_AGENT_CONFIG_SHA256"],
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert!(preflight.get("volumes").is_none());
    assert_eq!(
        secret_targets(preflight),
        [
            "/run/secrets/aster-client-token",
            "/run/secrets/aster-mission-activation",
            "/run/secrets/aster-provisioning-bundle",
            "/run/secrets/aster-credential-policy",
        ]
    );

    let verify = &services["verify"];
    assert_eq!(
        verify["command"],
        serde_json::json!(["/usr/local/bin/aster-compose-verify"])
    );
    assert_eq!(verify["network_mode"], "service:aster-agent");
    assert_eq!(verify["volumes"].as_array().unwrap().len(), 1);
    assert_eq!(
        verify["volumes"][0]["target"],
        "/run/aster-generation/manifest.json"
    );
    assert_eq!(secret_targets(verify), ["/run/secrets/aster-client-token"]);
    assert_eq!(verify["configs"][0]["target"], "/etc/aster/agent.json");

    let asterctl = &services["asterctl"];
    assert_eq!(
        asterctl["image"],
        "registry.example/aster-admin@sha256:2222222222222222222222222222222222222222222222222222222222222222"
    );
    assert_eq!(asterctl["network_mode"], "service:aster-agent");
    assert_eq!(
        asterctl["entrypoint"],
        serde_json::json!([
            "/usr/local/bin/asterctl",
            "--token-file",
            "/run/secrets/aster-client-token"
        ])
    );
    assert_eq!(asterctl["command"], serde_json::json!(["status"]));
    assert_eq!(
        asterctl["depends_on"]["aster-agent"]["condition"],
        "service_healthy"
    );
    assert!(asterctl.get("configs").is_none());
    assert_eq!(asterctl["secrets"].as_array().unwrap().len(), 1);
    assert_eq!(
        asterctl["secrets"][0]["source"],
        "aster-operator-client-token"
    );
    assert_eq!(
        asterctl["secrets"][0]["target"],
        "/run/secrets/aster-client-token"
    );
    assert_eq!(asterctl["volumes"].as_array().unwrap().len(), 1);
    assert_eq!(asterctl["volumes"][0]["type"], "bind");
    assert_eq!(asterctl["volumes"][0]["source"], "/srv/aster/transfer-test");
    assert_eq!(asterctl["volumes"][0]["target"], "/transfer");
    assert!(asterctl["volumes"][0].get("read_only").is_none());

    let secrets = model["secrets"].as_object().expect("top-level secrets");
    assert_eq!(secrets.len(), 5);
    for (name, file) in [
        ("aster-client-token", "aster-client-token"),
        ("aster-mission-activation", "aster-mission-activation"),
        ("aster-provisioning-bundle", "aster-provisioning-bundle"),
    ] {
        assert_eq!(
            secrets[name]["file"],
            format!("/srv/aster/generation-test/{file}")
        );
        assert!(secrets[name].get("environment").is_none());
    }
    assert_eq!(
        secrets["aster-operator-client-token"]["file"],
        "/srv/aster/client-token-input"
    );
    assert_eq!(
        secrets["aster-credential-policy"]["file"],
        "/srv/aster/credential-policy.json"
    );
    assert!(
        secrets["aster-operator-client-token"]
            .get("environment")
            .is_none()
    );
}

#[cfg(all(target_os = "linux", feature = "compose-btle"))]
#[test]
fn rendered_btle_compose_model_adds_only_the_approved_host_access() {
    let model = render_btle_compose_model("aster-compose-btle-test");
    let services = model["services"].as_object().expect("services object");
    let runtime = &services["aster-agent"];

    assert_eq!(runtime["network_mode"], "host");
    assert_eq!(runtime["read_only"], true);
    assert_eq!(runtime["cap_drop"], serde_json::json!(["ALL"]));
    assert_eq!(
        runtime["security_opt"],
        serde_json::json!(["no-new-privileges:true", "apparmor=aster-compose-btle"])
    );
    assert_eq!(
        secret_targets(runtime),
        [
            "/run/secrets/aster-client-token",
            "/run/secrets/aster-mission-activation",
            "/run/secrets/aster-provisioning-bundle",
            "/run/secrets/aster-credential-policy",
            "/run/secrets/aster-btle-roster",
        ]
    );
    assert_eq!(
        runtime["volumes"],
        serde_json::json!([
            {
                "type": "bind",
                "source": "/srv/aster/state-test",
                "target": "/var/lib/aster"
            },
            {
                "type": "bind",
                "source": "/run/dbus/system_bus_socket",
                "target": "/run/dbus/system_bus_socket",
                "read_only": true
            },
            {
                "type": "bind",
                "source": "/run/aster-agent/btle-authority.lock",
                "target": "/run/aster-agent/btle-authority.lock",
                "read_only": true
            }
        ])
    );

    let preflight = &services["preflight"];
    assert_eq!(preflight["network_mode"], "none");
    assert!(preflight.get("volumes").is_none());
    assert_eq!(
        secret_targets(preflight),
        [
            "/run/secrets/aster-client-token",
            "/run/secrets/aster-mission-activation",
            "/run/secrets/aster-provisioning-bundle",
            "/run/secrets/aster-credential-policy",
            "/run/secrets/aster-btle-roster",
        ]
    );
    assert_eq!(services["verify"]["network_mode"], "service:aster-agent");
    assert_eq!(
        services["verify"]["command"],
        serde_json::json!(["/usr/local/bin/aster-compose-verify", "--btle"])
    );
    assert_eq!(services["asterctl"]["network_mode"], "service:aster-agent");
}

#[cfg(target_os = "linux")]
#[test]
fn apparmor_limits_bluez_control_to_unique_owner_traffic() {
    let policy = fs::read_to_string(
        workspace_root().join("docker/compose-agent/aster-compose-btle.apparmor"),
    )
    .expect("read BTLE AppArmor policy");
    let release_rule = concat!(
        "  dbus receive\n",
        "       bus=system\n",
        "       path=/org/bluez/bluer/advertising/**\n",
        "       interface=org.bluez.LEAdvertisement1\n",
        "       member=Release\n",
        "       peer=(name=\":[0-9]*.[0-9]*\", label=unconfined),",
    );

    assert!(policy.contains(release_rule));
    assert_eq!(
        policy
            .matches("peer=(name=\":[0-9]*.[0-9]*\", label=unconfined),")
            .count(),
        8
    );
    assert!(!policy.contains("peer=(label=unconfined),"));
    assert!(!policy.contains("peer=(name=org.bluez"));
    assert!(!policy.contains("member={GetAll,Set}"));
    assert!(!policy.contains(
        "path=/org/bluez/bluer/advertising/**\n       interface=org.freedesktop.DBus.ObjectManager"
    ));
    assert_eq!(
        policy
            .matches("interface=org.bluez.LEAdvertisement1")
            .count(),
        1
    );
    assert!(policy.contains("member={RegisterAdvertisement,UnregisterAdvertisement}"));
    assert!(policy.contains("member={SetDiscoveryFilter,StartDiscovery,StopDiscovery}"));
}

#[cfg(target_os = "linux")]
fn render_compose_model(project: &str) -> Value {
    render_compose_model_files(project, false)
}

#[cfg(all(target_os = "linux", feature = "compose-btle"))]
fn render_btle_compose_model(project: &str) -> Value {
    render_compose_model_files(project, true)
}

#[cfg(target_os = "linux")]
fn render_compose_model_files(project: &str, btle: bool) -> Value {
    let compose = workspace_root().join("docker/compose-agent/compose.yaml");
    let btle_compose = workspace_root().join("docker/compose-agent/compose.btle.yaml");
    let mut command = Command::new("docker");
    command
        .args(["compose", "--project-name", project, "-f"])
        .arg(&compose);
    if btle {
        command.arg("-f").arg(&btle_compose);
    }
    let output = command
        .args(["config", "--format", "json"])
        .env("ASTER_CREDENTIAL_GENERATION_DIR", "/srv/aster/generation-test")
        .env(
            "ASTER_AGENT_CONFIG_FILE",
            workspace_root().join("docker/compose-agent/agent.example.json"),
        )
        .env(
            "ASTER_AGENT_CONFIG_SHA256",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .env("ASTER_UID", "10001")
        .env("ASTER_GID", "10001")
        .env("ASTER_STATE_DIR", "/srv/aster/state-test")
        .env("ASTER_TRANSFER_DIR", "/srv/aster/transfer-test")
        .env("ASTER_TOKEN_INPUT", "/srv/aster/client-token-input")
        .env(
            "ASTER_CREDENTIAL_POLICY_FILE",
            "/srv/aster/credential-policy.json",
        )
        .env(
            "ASTER_AGENT_IMAGE_DIGEST",
            "registry.example/aster-agent@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        )
        .env(
            "ASTER_ADMIN_IMAGE_DIGEST",
            "registry.example/aster-admin@sha256:2222222222222222222222222222222222222222222222222222222222222222",
        )
        .env("ASTER_BTLE_ROSTER_FILE", "/srv/aster/btle-roster")
        .output()
        .expect("render Compose model");
    assert!(
        output.status.success(),
        "Compose render failed: {}",
        utf8(output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("Compose JSON")
}

#[cfg(target_os = "linux")]
fn secret_targets(service: &Value) -> Vec<&str> {
    service["secrets"]
        .as_array()
        .expect("service secrets")
        .iter()
        .map(|secret| secret["target"].as_str().expect("secret target"))
        .collect()
}

#[cfg(target_os = "linux")]
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn utf8(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).expect("UTF-8 output")
}

#[cfg(target_os = "linux")]
struct Fixture {
    root: PathBuf,
}

#[cfg(target_os = "linux")]
impl Fixture {
    fn new() -> Self {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "aster-compose-helper-test-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&root).expect("create fixture root");
        Self { root }
    }

    fn write_config(&self, application: &str, health: &str) -> PathBuf {
        let path = self.root.join("agent.json");
        fs::write(
            &path,
            format!(
                r#"{{"schema_version":2,"state":{{"directory":"/var/lib/aster"}},"application":{{"listen":"{application}"}},"health":{{"listen":"{health}"}},"mesh":{{"bind":"127.0.0.1:41833","sync_interval_ms":500,"emission_policy":"normal","peers":[]}},"credentials":{{"client_token_file":"/run/secrets/aster-client-token","mission_activation_file":"/run/secrets/aster-mission-activation"}},"storage":{{"max_items":10000,"max_payload_bytes":67108864,"operations":{{"max_records":1000000,"max_logical_bytes":201326592,"emergency_reserve":10000}}}}}}"#
            ),
        )
        .expect("write config");
        path
    }

    fn write_health_config(&self, application: &str, health: &str) -> PathBuf {
        #[cfg(not(feature = "compose-btle"))]
        return self.write_config(application, health);
        #[cfg(feature = "compose-btle")]
        self.write_btle_config(application, health)
    }

    #[cfg(feature = "compose-btle")]
    fn write_btle_config(&self, application: &str, health: &str) -> PathBuf {
        let path = self.write_config(application, health);
        let mut config: Value =
            serde_json::from_slice(&fs::read(&path).expect("read config")).expect("parse config");
        config["btle"] = serde_json::json!({
            "enabled": true,
            "peer": "aa".repeat(32),
            "deployment_scope_id": "42".repeat(32),
            "policy": "rostered",
            "emission_policy": "normal",
            "priority": 100,
            "credential": "aster-btle-roster"
        });
        fs::write(&path, serde_json::to_vec(&config).expect("encode config"))
            .expect("write BTLE config");
        path
    }
}

#[cfg(target_os = "linux")]
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[cfg(target_os = "linux")]
struct OneShotHttp {
    address: String,
    thread: Option<thread::JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
impl OneShotHttp {
    fn start(response: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock health server");
        let address = listener.local_addr().unwrap().to_string();
        let thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept healthcheck");
            let mut request = [0_u8; 1024];
            let read = stream.read(&mut request).expect("read request");
            assert!(request[..read].starts_with(b"GET /readyz HTTP/1.1\r\n"));
            stream
                .write_all(response.as_bytes())
                .expect("write response");
        });
        Self {
            address,
            thread: Some(thread),
        }
    }

    fn join(mut self) {
        self.thread.take().unwrap().join().unwrap();
    }
}
