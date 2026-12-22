#![cfg(unix)]

use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Fixture {
    root: PathBuf,
    child: Option<Child>,
    address: std::net::SocketAddr,
    token: String,
}
impl Fixture {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("aster-directory-process-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(root.join("missions")).unwrap();
        let token = root.join("token");
        fs::write(&token, b"0123456789abcdef0123456789abcdef").unwrap();
        fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let config = serde_json::json!({
            "schema_version":1, "state":{"directory":root.join("state")},
            "application":{"listen":address.to_string()}, "health":{"listen":"127.0.0.1:0"},
            "mesh":{"bind":"127.0.0.1:0","sync_interval_ms":500,"emission_policy":"normal","peers":[]},
            "credentials":{"client_token_file":token},
            "storage":{"max_items":10000,"max_payload_bytes":67108864,"operations":{"max_records":1000000,"max_logical_bytes":201326592,"emergency_reserve":10000}}
        });
        fs::write(root.join("agent.json"), config.to_string()).unwrap();
        drop(socket);
        Self {
            root,
            child: None,
            address,
            token: "0123456789abcdef0123456789abcdef".into(),
        }
    }
    fn start(&mut self) {
        self.child = Some(
            Command::new(env!("CARGO_BIN_EXE_aster-agent"))
                .arg("--config")
                .arg(self.root.join("agent.json"))
                .arg("--mission-dir")
                .arg(self.root.join("missions"))
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
    }
    fn expect_failure(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(exit) = self.child.as_mut().unwrap().try_wait().unwrap() {
                assert!(!exit.success());
                return;
            }
            assert!(
                Instant::now() < deadline,
                "invalid source did not fail startup"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    fn status(&self) -> Option<serde_json::Value> {
        let mut stream =
            TcpStream::connect_timeout(&self.address, Duration::from_millis(100)).ok()?;
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        write!(stream, "POST /aster.application.v1alpha1.AsterApplicationService/GetStatus HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}", self.token).ok()?;
        let mut response = String::new();
        stream.read_to_string(&mut response).ok()?;
        let (headers, body) = response.split_once("\r\n\r\n")?;
        let decoded;
        let body = if headers
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            let mut remaining = body;
            decoded = {
                let mut decoded = String::new();
                loop {
                    let (size, rest) = remaining.split_once("\r\n")?;
                    let size = usize::from_str_radix(size, 16).ok()?;
                    if size == 0 {
                        break;
                    }
                    decoded.push_str(rest.get(..size)?);
                    remaining = rest.get(size + 2..)?;
                }
                decoded
            };
            &decoded
        } else {
            body
        };
        serde_json::from_str(body).ok()
    }
    fn reload(&mut self, loaded: bool) -> serde_json::Value {
        // Token rotation acknowledges completion of the same SIGHUP refresh.
        self.token = if self.token.starts_with('0') {
            "a".repeat(32)
        } else {
            "0123456789abcdef0123456789abcdef".into()
        };
        fs::write(self.root.join("token"), self.token.as_bytes()).unwrap();
        assert!(
            Command::new("kill")
                .args(["-HUP", &self.child.as_ref().unwrap().id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        self.wait_identity(loaded)
    }
    fn wait_identity(&mut self, loaded: bool) -> serde_json::Value {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            assert!(
                self.child.as_mut().unwrap().try_wait().unwrap().is_none(),
                "agent exited before response"
            );
            if let Some(status) = self.status() {
                if status.get("code").is_none()
                    && status
                        .get("identity")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| !s.is_empty())
                        == loaded
                {
                    return status;
                }
            }
            assert!(
                Instant::now() < deadline,
                "agent did not reach expected mission state"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn single_mission_directory_reconciles_and_preserves_state() {
    let mut fixture = Fixture::new();
    fs::remove_dir(fixture.root.join("missions")).unwrap();
    fixture.start();
    fixture.expect_failure();
    fs::create_dir(fixture.root.join("missions")).unwrap();
    #[cfg(feature = "systemd-provider")]
    {
        let mut config: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture.root.join("agent.json")).unwrap()).unwrap();
        config["credentials"]["mission_secret_ref_file"] =
            fixture.root.join("reference").to_str().unwrap().into();
        config["credentials"]["mission_load_id"] = "00".repeat(32).into();
        fs::write(
            fixture.root.join("systemd.json"),
            serde_json::to_vec(&config).unwrap(),
        )
        .unwrap();
        fixture.child = Some(
            Command::new(env!("CARGO_BIN_EXE_aster-agent"))
                .arg("--config")
                .arg(fixture.root.join("systemd.json"))
                .arg("--mission-dir")
                .arg(fixture.root.join("missions"))
                .args(["--mission-provider", "systemd-creds"])
                .env("CREDENTIALS_DIRECTORY", fixture.root.join("missions"))
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        fixture.expect_failure();
    }
    let legacy_state = fixture.root.join("state");
    fs::create_dir(&legacy_state).unwrap();
    fs::write(
        legacy_state.join("mesh.redb"),
        b"public legacy-state sentinel",
    )
    .unwrap();
    let initial_bundle = fixture.root.join("missions/member.bundle");
    fs::write(
        &initial_bundle,
        include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle"),
    )
    .unwrap();
    fs::set_permissions(&initial_bundle, fs::Permissions::from_mode(0o600)).unwrap();
    fixture.start();
    fixture.expect_failure();
    assert_eq!(
        fs::read(legacy_state.join("mesh.redb")).unwrap(),
        b"public legacy-state sentinel"
    );
    fs::remove_file(initial_bundle).unwrap();
    fs::remove_dir_all(legacy_state).unwrap();
    fixture.start();
    fixture.wait_identity(false);
    assert!(!fixture.root.join("state").exists());
    let bundle = fixture.root.join("missions/member.bundle");
    fs::write(
        &bundle,
        include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle"),
    )
    .unwrap();
    fs::set_permissions(&bundle, fs::Permissions::from_mode(0o600)).unwrap();
    let first = fixture.reload(true);
    assert_eq!(fixture.reload(true)["identity"], first["identity"]);
    let sibling = fixture.root.join("missions/extra.bundle");
    fs::copy(&bundle, &sibling).unwrap();
    assert_eq!(fixture.reload(true)["identity"], first["identity"]);
    fs::remove_file(&sibling).unwrap();
    fs::write(&bundle, b"not a bundle").unwrap();
    assert_eq!(fixture.reload(true)["identity"], first["identity"]);
    fs::write(
        &bundle,
        include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle"),
    )
    .unwrap();
    fs::set_permissions(&bundle, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(fixture.reload(true)["identity"], first["identity"]);
    fs::set_permissions(&bundle, fs::Permissions::from_mode(0o600)).unwrap();
    let missions = fixture.root.join("missions");
    let moved = fixture.root.join("unavailable");
    fs::rename(&missions, &moved).unwrap();
    assert_eq!(fixture.reload(true)["identity"], first["identity"]);
    fs::rename(&moved, &missions).unwrap();
    fs::set_permissions(&missions, fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(fixture.reload(true)["identity"], first["identity"]);
    fs::set_permissions(&missions, fs::Permissions::from_mode(0o700)).unwrap();
    let mut issuer = aster_mesh::ReferenceProvisioner::from_seed([0x91; 32]).unwrap();
    let access = aster_mesh::ProvisioningAccess::member(
        aster_mesh::Scope::new("mission/test").unwrap(),
        vec![0],
        vec![aster_mesh::Topic::new("test.events").unwrap()],
    )
    .unwrap();
    let replacement = issuer.issue_node(1, &[access]).unwrap().to_bytes().unwrap();
    fs::write(&bundle, &replacement).unwrap();
    assert_eq!(fixture.reload(true)["identity"], first["identity"]);
    fs::remove_file(&bundle).unwrap();
    fixture.reload(false);
    let states: Vec<_> = fs::read_dir(fixture.root.join("state/missions"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(states.len(), 1);
    let old_files: Vec<_> = fs::read_dir(&states[0])
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert!(!old_files.is_empty());
    fs::write(&bundle, &replacement).unwrap();
    fs::set_permissions(&bundle, fs::Permissions::from_mode(0o600)).unwrap();
    let second = fixture.reload(true);
    assert_ne!(second["missionAuthority"], first["missionAuthority"]);
    assert!(old_files.iter().all(|path| path.exists()));
    assert_eq!(
        fs::read_dir(fixture.root.join("state/missions"))
            .unwrap()
            .count(),
        2
    );
    assert!(
        Command::new("kill")
            .args(["-TERM", &fixture.child.as_ref().unwrap().id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(exit) = fixture.child.as_mut().unwrap().try_wait().unwrap() {
            assert!(exit.success());
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    fixture.start();
    assert_eq!(fixture.wait_identity(true)["identity"], second["identity"]);
}
