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
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "aster-directory-process-{}-{sequence}",
            std::process::id()
        ));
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
            if let Some(status) = self.status()
                && status.get("code").is_none()
                && status
                    .get("identity")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.is_empty())
                    == loaded
            {
                return status;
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

#[cfg(feature = "client")]
#[tokio::test]
async fn sigterm_closes_live_event_stream_before_http_drain() {
    use aster_agent::proto::aster::application::v1alpha1 as api;
    use connectrpc::client::{ClientConfig, HttpClient};

    let mut fixture = Fixture::new();
    let config_path = fixture.root.join("agent.json");
    let mut config: serde_json::Value =
        serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
    config["limits"] = serde_json::json!({"shutdown_grace_ms": 5000});
    fs::write(config_path, serde_json::to_vec(&config).unwrap()).unwrap();
    let bundle = fixture.root.join("missions/member.bundle");
    fs::write(
        &bundle,
        include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle"),
    )
    .unwrap();
    fs::set_permissions(bundle, fs::Permissions::from_mode(0o600)).unwrap();
    fixture.start();
    fixture.wait_identity(true);
    let client = api::AsterApplicationServiceClient::new(
        HttpClient::plaintext(),
        ClientConfig::new(format!("http://{}", fixture.address).parse().unwrap())
            .with_default_header("authorization", format!("Bearer {}", fixture.token)),
    );
    let session = client
        .begin_event_publication_session(api::BeginEventPublicationSessionRequest {
            client_id: b"shutdown-test".to_vec(),
            claim_nonce: vec![1; 32],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_owned();
    client
        .complete_event_publication_recovery(api::CompleteEventPublicationRecoveryRequest {
            client_id: b"shutdown-test".to_vec(),
            session: session.session,
            snapshot_revision: session.snapshot_revision,
            ..Default::default()
        })
        .await
        .unwrap();
    let context = api::EventClientContext {
        client_id: b"shutdown-test".to_vec(),
        session: session.session,
        ..Default::default()
    };
    let subscription = client
        .create_event_subscription(api::CreateEventSubscriptionRequest {
            client: context.clone().into(),
            operation_key: b"stream".to_vec(),
            topic: "chat.events".into(),
            scope: "mission/team/alpha".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_owned();
    client
        .publish_numbered_event(api::PublishNumberedEventRequest {
            client_id: context.client_id.clone(),
            session: session.session,
            operation_sequence: 1,
            topic: "chat.events".into(),
            scope: "mission/team/alpha".into(),
            priority: api::Priority::Routine.into(),
            logical_key: b"shutdown".to_vec(),
            payload: b"stream is live".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut stream = client
        .stream_events(api::StreamEventsRequest {
            client: context.clone().into(),
            subscription_id: subscription.subscription_id.clone(),
            delivery_limit: 1,
            scan_limit: 32,
            poll_backoff_ms: 250,
            ..Default::default()
        })
        .await
        .unwrap();
    let delivery = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .to_owned_message();
    client
        .acknowledge_event(api::AcknowledgeEventRequest {
            client: context.into(),
            subscription_id: subscription.subscription_id,
            event_id: delivery.event.as_option().unwrap().id.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        Command::new("kill")
            .args(["-TERM", &fixture.child.as_ref().unwrap().id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(exit) = fixture.child.as_mut().unwrap().try_wait().unwrap() {
            assert!(exit.success(), "live stream forced shutdown: {exit}");
            break;
        }
        assert!(Instant::now() < deadline, "live stream blocked shutdown");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        tokio::time::timeout(Duration::from_secs(1), stream.message())
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
}

#[cfg(all(feature = "client", feature = "sdk-test-support"))]
mod recovery {
    use super::*;
    use aster_agent::{
        mission_directory::{MissionDirectory, run_with_runtime_observer},
        proto::aster::application::v1alpha1 as api,
        runtime::{AgentExit, AgentSignal},
    };
    use connectrpc::client::{ClientConfig, HttpClient};

    struct Running {
        fixture: Fixture,
        signals: tokio::sync::mpsc::Sender<AgentSignal>,
        generations:
            tokio::sync::mpsc::UnboundedReceiver<aster_transport_startup::RuntimeTestControl>,
        task: tokio::task::JoinHandle<Result<AgentExit, Box<dyn std::error::Error + Send + Sync>>>,
    }
    impl Running {
        fn start() -> Self {
            let fixture = Fixture::new();
            let bundle = fixture.root.join("missions/member.bundle");
            fs::write(
                &bundle,
                include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle"),
            )
            .unwrap();
            fs::set_permissions(bundle, fs::Permissions::from_mode(0o600)).unwrap();
            let (config, token) = aster_agent::config::load_and_validate_directory_config(
                &fixture.root.join("agent.json"),
            )
            .unwrap();
            let source = MissionDirectory::plain(fixture.root.join("missions"));
            let (signals, receiver) = tokio::sync::mpsc::channel(4);
            let (started, generations) = tokio::sync::mpsc::unbounded_channel();
            let task = tokio::spawn(run_with_runtime_observer(
                config, token, source, receiver, started,
            ));
            Self {
                fixture,
                signals,
                generations,
                task,
            }
        }
        async fn next(&mut self) -> aster_transport_startup::RuntimeTestControl {
            tokio::time::timeout(Duration::from_secs(5), self.generations.recv())
                .await
                .expect("replacement deadline")
                .expect("agent stopped instead of reconstructing")
        }
        async fn join(&mut self) -> AgentExit {
            tokio::time::timeout(Duration::from_secs(5), &mut self.task)
                .await
                .unwrap()
                .unwrap()
                .unwrap()
        }
        fn client(&self) -> api::AsterApplicationServiceClient<HttpClient> {
            api::AsterApplicationServiceClient::new(
                HttpClient::plaintext(),
                ClientConfig::new(format!("http://{}", self.fixture.address).parse().unwrap())
                    .with_default_header("authorization", format!("Bearer {}", self.fixture.token)),
            )
        }
    }
    impl Drop for Running {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pending_termination_prevents_reconstruction() {
        let mut running = Running::start();
        let first = running.next().await;
        running.signals.send(AgentSignal::Terminate).await.unwrap();
        first.inject_software_fault();
        assert_eq!(running.join().await, AgentExit::Clean);
        assert!(running.generations.try_recv().is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unconfirmed_retirement_stops_without_replacement() {
        let mut running = Running::start();
        let first = running.next().await;
        first.force_unconfirmed_retirement();
        first.inject_software_fault();
        assert_eq!(
            running.join().await,
            AgentExit::Failed(aster_agent::lifecycle::FailureReason::Runtime)
        );
        assert!(running.generations.try_recv().is_err());
    }

    async fn wait_unavailable(running: &Running) {
        let client = running.client();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                assert!(!running.task.is_finished(), "agent exited during recovery");
                if let Err(error) = client.get_status(api::GetStatusRequest::default()).await
                    && error.code == connectrpc::ErrorCode::Unavailable
                    && !error.response_headers().is_empty()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("recovery must make the API unavailable");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn recovery_retries_credentials_and_accepts_termination() {
        let mut running = Running::start();
        let first = running.next().await;
        fs::write(running.fixture.root.join("token"), b"invalid").unwrap();
        first.inject_software_fault();
        wait_unavailable(&running).await;
        assert!(running.generations.try_recv().is_err());
        fs::write(
            running.fixture.root.join("token"),
            running.fixture.token.as_bytes(),
        )
        .unwrap();
        let replacement = running.next().await;
        running
            .client()
            .get_status(api::GetStatusRequest::default())
            .await
            .unwrap();

        fs::remove_file(running.fixture.root.join("missions/member.bundle")).unwrap();
        replacement.inject_software_fault();
        wait_unavailable(&running).await;
        running.signals.send(AgentSignal::Hangup).await.unwrap();
        running.signals.send(AgentSignal::Terminate).await.unwrap();
        assert_eq!(running.join().await, AgentExit::Clean);
        assert!(running.generations.try_recv().is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hangup_unloads_during_recovery_and_allows_loading_again() {
        let mut running = Running::start();
        let first = running.next().await;
        let client = running.client();
        let before = client
            .get_status(api::GetStatusRequest::default())
            .await
            .unwrap()
            .into_owned();
        let bundle = running.fixture.root.join("missions/member.bundle");
        fs::write(running.fixture.root.join("token"), b"invalid").unwrap();
        first.inject_software_fault();
        wait_unavailable(&running).await;
        fs::remove_file(&bundle).unwrap();
        running.signals.send(AgentSignal::Hangup).await.unwrap();
        let empty = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                assert!(
                    !running.task.is_finished(),
                    "unload must keep the agent running"
                );
                if let Ok(status) = client.get_status(api::GetStatusRequest::default()).await {
                    break status.into_owned();
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("explicit unload must restore API readiness");
        assert!(empty.identity.is_empty());
        assert!(running.generations.try_recv().is_err());

        fs::write(
            running.fixture.root.join("token"),
            running.fixture.token.as_bytes(),
        )
        .unwrap();
        fs::write(
            &bundle,
            include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle"),
        )
        .unwrap();
        fs::set_permissions(bundle, fs::Permissions::from_mode(0o600)).unwrap();
        running.signals.send(AgentSignal::Hangup).await.unwrap();
        let _replacement = running.next().await;
        let after = client
            .get_status(api::GetStatusRequest::default())
            .await
            .unwrap()
            .into_owned();
        assert_eq!(before.identity, after.identity);
        running.signals.send(AgentSignal::Terminate).await.unwrap();
        assert_eq!(running.join().await, AgentExit::Clean);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn confirmed_fault_reconstructs_and_keeps_subscriptions() {
        let mut running = Running::start();
        let first = running.next().await;
        let client = running.client();
        let before = client
            .get_status(api::GetStatusRequest::default())
            .await
            .unwrap()
            .into_owned();
        let session = client
            .begin_event_publication_session(api::BeginEventPublicationSessionRequest {
                client_id: b"recovery-test".to_vec(),
                claim_nonce: vec![1; 32],
                ..Default::default()
            })
            .await
            .unwrap()
            .into_owned();
        client
            .complete_event_publication_recovery(api::CompleteEventPublicationRecoveryRequest {
                client_id: b"recovery-test".to_vec(),
                session: session.session,
                snapshot_revision: session.snapshot_revision,
                ..Default::default()
            })
            .await
            .unwrap();
        let subscription = client
            .create_event_subscription(api::CreateEventSubscriptionRequest {
                client: api::EventClientContext {
                    client_id: b"recovery-test".to_vec(),
                    session: session.session,
                    ..Default::default()
                }
                .into(),
                operation_key: b"retained".to_vec(),
                topic: "chat.events".into(),
                scope: "mission/team/alpha".into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_owned();
        first.inject_software_fault();
        let _replacement = running.next().await;
        let after = client
            .get_status(api::GetStatusRequest::default())
            .await
            .unwrap()
            .into_owned();
        assert_eq!(before.identity, after.identity);
        let subscriptions = client
            .list_event_subscriptions(api::ListEventSubscriptionsRequest::default())
            .await
            .unwrap()
            .into_owned();
        assert_eq!(subscriptions.subscriptions.len(), 1);
        assert_eq!(
            subscriptions.subscriptions[0].subscription_id,
            subscription.subscription_id
        );
        running.signals.send(AgentSignal::Terminate).await.unwrap();
        assert_eq!(running.join().await, AgentExit::Clean);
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
