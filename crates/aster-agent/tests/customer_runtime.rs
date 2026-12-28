#![cfg(all(unix, feature = "sdk-test-support"))]

use std::{
    fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

#[cfg(target_os = "linux")]
use aster_agent::runtime::{
    run_customer_agent_with_credentials_and_btle_factory,
    run_customer_agent_with_credentials_and_btle_provider_factory,
};
use aster_agent::{
    config::load_and_validate_config,
    credentials::{CredentialReason, load_startup_credentials},
    lifecycle::FailureReason,
    runtime::{
        AgentExit, AgentRuntimeError, AgentSignal, TokenReloadPolicy, run_customer_agent,
        run_customer_agent_with_credentials_and_reload_observer,
        run_customer_agent_with_runtime_observer,
        run_customer_agent_with_runtime_observer_and_replacement_gate,
        run_customer_agent_with_runtime_observer_and_replacement_server_gate,
    },
};
#[cfg(target_os = "linux")]
use aster_host::{
    BoundedDiscoveryCredentialArtifact, DiscoveryCredentialArtifactProvider,
    DiscoveryCredentialError,
};
use aster_mesh::{
    ProvisioningLoadId, ProvisioningLoadReceipt, ProvisioningSecretLoader, ProvisioningSecretRef,
    ProvisioningSecretStoreError, UnprotectedProvisioning,
};
use buffa::Message as _;

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "client")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mission_controls_survive_customer_generation_replacement() {
    use aster_agent::proto::aster::application::v1alpha1 as api;
    use aster_mesh::{ProvisioningAccess, ReferenceProvisioner, Scope, Topic};
    use connectrpc::client::{ClientConfig, HttpClient};

    struct Loader(Vec<u8>);
    impl ProvisioningSecretLoader for Loader {
        fn load(
            &mut self,
            operation: ProvisioningLoadId,
            reference: &ProvisioningSecretRef,
        ) -> Result<ProvisioningLoadReceipt, ProvisioningSecretStoreError> {
            Ok(ProvisioningLoadReceipt::new(
                operation,
                reference.clone(),
                UnprotectedProvisioning::new(self.0.clone()).unwrap(),
            ))
        }
    }
    let fixture = CustomerFixture::new();
    let mut issuer = ReferenceProvisioner::from_seed([0x74; 32]).unwrap();
    let access = ProvisioningAccess::member(
        Scope::new("mission/team").unwrap(),
        vec![1],
        vec![Topic::new("reports").unwrap()],
    )
    .unwrap();
    let bundle = issuer
        .issue_control_authority(&[access])
        .unwrap()
        .to_bytes()
        .unwrap();
    let identity = aster_node::mission::UnprotectedReferenceMission::from_bytes(bundle.clone())
        .unwrap()
        .identity();
    let rekey = api::PublishScopeRekeyRequest {
        signed_public_registry: issuer.export_rekey_registry().unwrap(),
        minimum_registry_generation: 1,
        scope: "mission/team".into(),
        epoch: 2,
        recipients: vec![api::ScopeRekeyRecipient {
            node: identity.to_vec(),
            route_access: true,
            readable_topics: vec!["reports".into()],
            ..Default::default()
        }],
        ..Default::default()
    };
    let revoke = api::PublishRevocationRequest {
        subject: vec![0x75; 32],
        generation: 1,
        ..Default::default()
    };
    let config = load_and_validate_config(fixture.config_path()).unwrap();
    let (signals, receiver) = tokio::sync::mpsc::channel(4);
    let (started, mut generations) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        run_customer_agent_with_runtime_observer(
            config,
            move || Ok(Loader(bundle.clone())),
            receiver,
            started,
        )
        .await
    });
    let mut first_generation = None;
    let mut ids = None;
    for generation in 0..2 {
        let control = tokio::time::timeout(Duration::from_secs(10), generations.recv())
            .await
            .unwrap()
            .unwrap();
        wait_for_health_status(fixture.health(), "/readyz", 200).await;
        let client = api::AsterApplicationServiceClient::new(
            HttpClient::plaintext(),
            ClientConfig::new(format!("http://{}", fixture.application()).parse().unwrap())
                .with_default_header(
                    http::header::AUTHORIZATION,
                    http::HeaderValue::from_static("Bearer 0123456789abcdef0123456789abcdef"),
                )
                .with_default_timeout(Duration::from_secs(5)),
        );
        let revoked = client
            .publish_revocation(revoke.clone())
            .await
            .unwrap()
            .into_owned();
        let rekeyed = client
            .publish_scope_rekey(rekey.clone())
            .await
            .unwrap()
            .into_owned();
        assert_eq!(revoked.emitted, generation == 0);
        assert_eq!(rekeyed.emitted, generation == 0);
        let current = (revoked.transfer_id, rekeyed.transfer_id);
        if let Some(ids) = &ids {
            assert_eq!(&current, ids);
        } else {
            ids = Some(current);
        }
        if generation == 0 {
            control.inject_software_fault();
            first_generation = Some(control);
        }
    }
    drop(first_generation);
    signals.send(AgentSignal::Terminate).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        AgentExit::Clean
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_validates_credentials_before_binding_any_listener() {
    let fixture = CustomerFixture::new();
    fixture.write_token(b"invalid");
    let config = load_and_validate_config(fixture.config_path()).expect("validated config");
    let (_signals, receiver) = tokio::sync::mpsc::channel(4);
    let loader = RecordingLoader::default();
    let observed_loader = loader.clone();

    assert_eq!(
        run_customer_agent(config, move || Ok(loader.clone()), receiver).await,
        Err(AgentRuntimeError::Credential(
            CredentialReason::InvalidToken
        ))
    );
    assert_eq!(observed_loader.calls(), 0);
    std::net::TcpListener::bind(fixture.application()).expect("application remains unbound");
    std::net::TcpListener::bind(fixture.health()).expect("health remains unbound");
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enabled_btle_requires_the_systemd_roster_credential_before_startup() {
    const CHILD_ENVIRONMENT: &str = "ASTER_TEST_MISSING_BTLE_ROSTER_SOURCE";
    if std::env::var_os(CHILD_ENVIRONMENT).is_none() {
        let mut child = std::process::Command::new(
            std::env::current_exe().expect("current customer runtime test binary"),
        )
        .args([
            "--exact",
            "enabled_btle_requires_the_systemd_roster_credential_before_startup",
            "--nocapture",
        ])
        .env(CHILD_ENVIRONMENT, "1")
        .env_remove("CREDENTIALS_DIRECTORY")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("run isolated BTLE roster source test");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while child
            .try_wait()
            .expect("poll isolated BTLE roster source test")
            .is_none()
        {
            if std::time::Instant::now() >= deadline {
                child
                    .kill()
                    .expect("stop timed-out BTLE roster source test");
                let output = child
                    .wait_with_output()
                    .expect("collect timed-out BTLE roster source test");
                panic!(
                    "isolated BTLE roster source test timed out:\nstdout:\n{}\nstderr:\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr),
                );
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let output = child
            .wait_with_output()
            .expect("collect isolated BTLE roster source test");
        assert!(
            output.status.success(),
            "isolated BTLE roster source test failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }

    assert!(
        std::env::var_os("CREDENTIALS_DIRECTORY").is_none(),
        "child test must not inherit a systemd credential directory"
    );
    let fixture = CustomerFixture::new();
    fixture.enable_btle_policy();
    let config = load_and_validate_config(fixture.config_path()).expect("validated BTLE config");
    let (_signals, receiver) = tokio::sync::mpsc::channel(4);

    assert_eq!(
        run_customer_agent(config, || Ok(RecordingLoader::default()), receiver).await,
        Err(AgentRuntimeError::Credential(CredentialReason::FileAccess))
    );
    std::net::TcpListener::bind(fixture.application()).expect("application remains unbound");
    std::net::TcpListener::bind(fixture.health()).expect("health remains unbound");
    assert!(
        fs::read_dir(fixture.root.join("state"))
            .expect("inspect state directory")
            .next()
            .is_none(),
        "missing BTLE roster credential must not create state"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn btle_runtime_uses_the_supplied_roster_provider() {
    let fixture = CustomerFixture::new();
    fixture.enable_btle_policy();
    let config = load_and_validate_config(fixture.config_path()).expect("validated BTLE config");
    let credential_paths = config.credential_paths().clone();
    let (runtime, _) = config.into_parts();
    let (_signals, receiver) = tokio::sync::mpsc::channel(4);
    let calls = Arc::new(AtomicUsize::new(0));
    let observed_calls = Arc::clone(&calls);

    assert_eq!(
        run_customer_agent_with_credentials_and_btle_provider_factory(
            runtime,
            move || {
                let credentials = load_startup_credentials(&credential_paths)
                    .map_err(|error| AgentRuntimeError::Credential(error.reason()))?;
                Ok((credentials, RecordingLoader::default()))
            },
            receiver,
            move || {
                observed_calls.fetch_add(1, Ordering::SeqCst);
                Ok(UnavailableBtleRoster)
            },
        )
        .await,
        Err(AgentRuntimeError::Credential(CredentialReason::FileAccess))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[cfg(target_os = "linux")]
struct UnavailableBtleRoster;

#[cfg(target_os = "linux")]
impl DiscoveryCredentialArtifactProvider for UnavailableBtleRoster {
    fn load_bounded_artifact(
        &mut self,
    ) -> Result<BoundedDiscoveryCredentialArtifact, DiscoveryCredentialError> {
        Err(DiscoveryCredentialError::ArtifactUnavailable)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protected_bootstrap_finishes_before_binding_any_listener() {
    let fixture = CustomerFixture::new();
    let config = load_and_validate_config(fixture.config_path()).expect("validated config");
    let (entered, mut load_started) = tokio::sync::mpsc::unbounded_channel();
    let (release, released) = std::sync::mpsc::channel();
    let (signals, receiver) = tokio::sync::mpsc::channel(4);
    let task = tokio::spawn(async move {
        let mut released = Some(released);
        run_customer_agent(
            config,
            move || {
                Ok(BlockingLoader {
                    entered: entered.clone(),
                    release: released.take().expect("one bootstrap generation"),
                })
            },
            receiver,
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(2), load_started.recv())
        .await
        .expect("credential load deadline")
        .expect("credential load starts");
    let application =
        std::net::TcpListener::bind(fixture.application()).expect("application remains unbound");
    let health = std::net::TcpListener::bind(fixture.health()).expect("health remains unbound");
    drop((application, health));
    release.send(()).expect("release credential load");
    wait_for_health_status(fixture.health(), "/readyz", 200).await;
    signals
        .send(AgentSignal::Terminate)
        .await
        .expect("request clean stop");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("clean stop deadline")
            .expect("runtime task joins")
            .expect("runtime result"),
        AgentExit::Clean
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_protected_bootstrap_leaves_no_listener_or_state_side_effect() {
    let fixture = CustomerFixture::new();
    let config = load_and_validate_config(fixture.config_path()).expect("validated config");
    let (_signals, receiver) = tokio::sync::mpsc::channel(4);

    assert_eq!(
        run_customer_agent(config, || Ok(RejectingLoader), receiver).await,
        Err(AgentRuntimeError::Bootstrap(
            aster_node::NodeBootstrapErrorKind::Rejected
        ))
    );
    std::net::TcpListener::bind(fixture.application()).expect("application was never bound");
    std::net::TcpListener::bind(fixture.health()).expect("health was never bound");
    assert!(
        fs::read_dir(fixture.root.join("state"))
            .expect("inspect state directory")
            .next()
            .is_none(),
        "rejected bootstrap must not create state"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receive_only_starts_ready_and_accepts_local_publication() {
    let fixture = CustomerFixture::new();
    fixture.set_emission_policy("receive_only");
    let running = RunningFixture::start(&fixture).await;
    let session = begin_publication(&fixture).await;

    assert_eq!(publish_event(&fixture, session, 1, "AQ==").await, 200);
    assert_eq!(health_status(fixture.health(), "/readyz").await, 200);
    assert_eq!(running.stop().await, AgentExit::Clean);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_transport_generation_reaches_ready_and_stops_cleanly() {
    let fixture = CustomerFixture::new();
    let running = RunningFixture::start(&fixture).await;

    assert_eq!(health_status(fixture.health(), "/livez").await, 200);
    assert_eq!(health_status(fixture.health(), "/readyz").await, 200);
    assert_eq!(application_status(&fixture).await, 200);
    assert_eq!(running.stop().await, AgentExit::Clean);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hangup_reloads_only_the_client_token() {
    let fixture = CustomerFixture::new();
    let old_token = fixture.token_bytes().to_vec();
    let replacement = b"replacement-client-token-00000001";
    let running = RunningFixture::start(&fixture).await;
    fixture.write_token(replacement);
    running
        .signals
        .send(AgentSignal::Hangup)
        .await
        .expect("request token reload");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while application_status_with_token(&fixture, replacement).await != 200 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "token reload deadline"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        application_status_with_token(&fixture, &old_token).await,
        401
    );
    assert_eq!(running.stop().await, AgentExit::Clean);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_hangup_keeps_the_old_token_and_readiness() {
    let fixture = CustomerFixture::new();
    let (running, mut reloads) = RunningFixture::start_with_reload_observer(
        &fixture,
        TokenReloadPolicy::ReloadFrom(fixture.token.clone()),
    )
    .await;
    fixture.write_token(b"invalid");

    running
        .signals
        .send(AgentSignal::Hangup)
        .await
        .expect("request failed reload");
    reloads.recv().await.expect("failed reload handled");
    assert_eq!(
        application_status_with_token(&fixture, fixture.token_bytes()).await,
        200
    );
    assert_eq!(health_status(fixture.health(), "/readyz").await, 200);
    assert_eq!(running.stop().await, AgentExit::Clean);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabled_hangup_retains_the_current_token() {
    let fixture = CustomerFixture::new();
    let old_token = fixture.token_bytes().to_vec();
    let (running, mut reloads) =
        RunningFixture::start_with_reload_observer(&fixture, TokenReloadPolicy::Disabled).await;
    let replacement = b"replacement-client-token-00000002";
    fixture.write_token(replacement);

    running
        .signals
        .send(AgentSignal::Hangup)
        .await
        .expect("send hangup");
    reloads.recv().await.expect("disabled reload handled");
    assert_eq!(
        application_status_with_token(&fixture, &old_token).await,
        200
    );
    assert_eq!(
        application_status_with_token(&fixture, replacement).await,
        401
    );
    assert_eq!(health_status(fixture.health(), "/readyz").await, 200);
    assert_eq!(running.stop().await, AgentExit::Clean);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn iroh_only_generation_reaches_ready_and_stops_cleanly() {
    let fixture = CustomerFixture::new();
    fixture.add_iroh_peer();
    let running = RunningFixture::start(&fixture).await;

    assert_eq!(health_status(fixture.health(), "/readyz").await, 200);
    assert_eq!(application_status(&fixture).await, 200);
    assert_eq!(running.stop().await, AgentExit::Clean);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn btle_hardware_unavailable_is_still_a_ready_running_generation() {
    let fixture = CustomerFixture::new();
    fixture.enable_btle_policy();
    let running = start_with_test_btle(&fixture).await;

    assert_eq!(health_status(fixture.health(), "/readyz").await, 200);
    assert_eq!(application_status(&fixture).await, 200);
    assert_eq!(running.stop().await, AgentExit::Clean);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn combined_iroh_and_btle_generation_reaches_ready() {
    let fixture = CustomerFixture::new();
    fixture.add_iroh_peer();
    fixture.enable_btle_policy();
    let running = start_with_test_btle(&fixture).await;

    assert_eq!(health_status(fixture.health(), "/readyz").await, 200);
    assert_eq!(application_status(&fixture).await, 200);
    assert_eq!(running.stop().await, AgentExit::Clean);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_termination_forces_a_blocked_graceful_drain() {
    use tokio::io::AsyncWriteExt as _;

    let fixture = CustomerFixture::new();
    let running = RunningFixture::start(&fixture).await;
    let mut stalled = tokio::net::TcpStream::connect(fixture.application())
        .await
        .expect("open incomplete application connection");
    stalled
        .write_all(b"G")
        .await
        .expect("start incomplete application request");
    tokio::time::sleep(Duration::from_millis(25)).await;

    running
        .signals
        .send(AgentSignal::Terminate)
        .await
        .expect("begin graceful drain");
    wait_for_health_status(fixture.health(), "/readyz", 503).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!running.task.is_finished(), "first termination must drain");

    running
        .signals
        .send(AgentSignal::Terminate)
        .await
        .expect("force blocked drain");
    assert_eq!(running.finish().await, AgentExit::Forced);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grace_expiry_forces_a_blocked_graceful_drain() {
    use tokio::io::AsyncWriteExt as _;

    let fixture = CustomerFixture::with_shutdown_grace(50);
    let running = RunningFixture::start(&fixture).await;
    let mut stalled = tokio::net::TcpStream::connect(fixture.application())
        .await
        .expect("open incomplete application connection");
    stalled
        .write_all(b"G")
        .await
        .expect("start incomplete application request");
    tokio::time::sleep(Duration::from_millis(25)).await;

    running
        .signals
        .send(AgentSignal::Terminate)
        .await
        .expect("begin graceful drain");
    assert_eq!(running.finish().await, AgentExit::Forced);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admitted_publication_finishes_before_node_shutdown() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let fixture = CustomerFixture::with_shutdown_grace(2_000);
    fixture.set_max_in_flight_requests(1);
    let running = RunningFixture::start(&fixture).await;
    let session = begin_publication(&fixture).await;
    let request = aster_agent::proto::aster::application::v1alpha1::PublishNumberedEventRequest {
        client_id: b"o".to_vec(),
        session,
        operation_sequence: 1,
        topic: "chat.events".to_owned(),
        scope: "mission/team/alpha".to_owned(),
        priority: aster_agent::proto::aster::application::v1alpha1::Priority::Immediate.into(),
        logical_key: b"drain-message".to_vec(),
        payload: b"accepted before shutdown".to_vec(),
        ..Default::default()
    };
    let body = request.encode_to_vec();
    let mut connection = tokio::net::TcpStream::connect(fixture.application())
        .await
        .expect("connect publication");
    connection
        .write_all(
            format!(
                "POST /aster.application.v1alpha1.AsterApplicationService/PublishNumberedEvent HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/proto\r\nConnect-Protocol-Version: 1\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
                String::from_utf8_lossy(fixture.token_bytes()),
                body.len(),
            )
            .as_bytes(),
        )
        .await
        .expect("write publication headers");
    let mut interim = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !interim.ends_with(b"\r\n\r\n") {
            interim.push(connection.read_u8().await.expect("continue response byte"));
            assert!(interim.len() <= 1_024);
        }
    })
    .await
    .expect("continue response deadline");
    assert!(interim.starts_with(b"HTTP/1.1 100"));
    assert_eq!(application_status(&fixture).await, 429);

    running
        .signals
        .send(AgentSignal::Terminate)
        .await
        .expect("begin graceful drain");
    wait_for_health_status(fixture.health(), "/readyz", 503).await;
    connection
        .write_all(&body)
        .await
        .expect("finish publication body");
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        connection.read_to_end(&mut response),
    )
    .await
    .expect("publication response deadline")
    .expect("read publication response");
    assert_eq!(http_response_status(&response), 200);
    assert_eq!(running.finish().await, AgentExit::Clean);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_signal_channel_returns_a_bounded_runtime_failure() {
    let fixture = CustomerFixture::new();
    let running = RunningFixture::start(&fixture).await;
    let RunningFixture { signals, task } = running;
    drop(signals);

    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("runtime completion deadline")
            .expect("runtime task joins")
            .expect("runtime result"),
        AgentExit::Failed(FailureReason::Runtime)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_operation_record_limit_rejects_the_next_publication() {
    let fixture = CustomerFixture::new();
    fixture.set_operation_limits(8, 2_000, 2);
    let running = RunningFixture::start(&fixture).await;
    let session = begin_publication(&fixture).await;
    let status = rpc_response(&fixture, "GetStatus", "{}").await;
    let status: serde_json::Value = serde_json::from_slice(&status.1).expect("status response");
    assert_eq!(status["publishOperationCapacity"]["rowHardLimit"], "8");

    for (sequence, logical_key) in ["AQ==", "Ag==", "Aw==", "BA==", "BQ=="]
        .into_iter()
        .enumerate()
    {
        let sequence = sequence as u64 + 1;
        assert_eq!(
            publish_event(&fixture, session, sequence, logical_key).await,
            200,
            "publication {sequence}"
        );
    }
    assert_eq!(publish_event(&fixture, session, 6, "Bg==").await, 429);
    assert_eq!(health_status(fixture.health(), "/readyz").await, 200);
    assert_eq!(running.stop().await, AgentExit::Clean);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn application_bind_preflight_failure_leaves_all_listeners_available() {
    let fixture = CustomerFixture::new();
    fixture.add_iroh_peer();
    let application_guard =
        std::net::TcpListener::bind(fixture.application()).expect("reserve application listener");
    let config = load_and_validate_config(fixture.config_path()).expect("validated config");
    let (_signals, receiver) = tokio::sync::mpsc::channel(4);
    assert_eq!(
        run_customer_agent(config, || Ok(RecordingLoader::default()), receiver).await,
        Err(AgentRuntimeError::Listener(FailureReason::Startup))
    );
    drop(application_guard);
    std::net::TcpListener::bind(fixture.application()).expect("application released");
    std::net::TcpListener::bind(fixture.health()).expect("health released");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simultaneous_fault_and_termination_does_not_start_a_replacement() {
    let fixture = CustomerFixture::new();
    let mut running = ObservedFixture::start(&fixture).await;
    let first = running.next_generation().await;
    wait_for_health_status(fixture.health(), "/readyz", 200).await;

    first.inject_software_fault();
    running
        .signals
        .send(AgentSignal::Terminate)
        .await
        .expect("queue termination with software fault");

    assert_eq!(running.join().await, AgentExit::Clean);
    assert_eq!(running.credential_reads(), 1);
    assert!(running.generations.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirmed_fault_reconstructs_in_process_and_retains_durable_event_work() {
    let fixture = CustomerFixture::new();
    let mut running = ObservedFixture::start(&fixture).await;
    let first = running.next_generation().await;
    wait_for_health_status(fixture.health(), "/readyz", 200).await;
    let session = begin_publication(&fixture).await;
    assert_eq!(publish_event(&fixture, session, 1, "AQ==").await, 200);

    fixture.write_token(b"invalid");
    first.inject_software_fault();
    wait_for_health_status(fixture.health(), "/readyz", 503).await;
    assert_eq!(health_status(fixture.health(), "/livez").await, 200);
    fixture.write_valid_token();

    let _replacement = running.next_generation().await;
    wait_for_health_status(fixture.health(), "/readyz", 200).await;
    assert_eq!(publish_event(&fixture, session, 2, "Ag==").await, 200);
    assert_eq!(running.stop().await, AgentExit::Clean);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn termination_during_reconstruction_retry_stops_without_a_competing_generation() {
    let fixture = CustomerFixture::new();
    let mut running = ObservedFixture::start(&fixture).await;
    let first = running.next_generation().await;
    wait_for_health_status(fixture.health(), "/readyz", 200).await;

    fixture.write_token(b"invalid");
    first.inject_software_fault();
    wait_for_health_status(fixture.health(), "/readyz", 503).await;
    running
        .signals
        .send(AgentSignal::Terminate)
        .await
        .expect("request stop during retry");

    assert_eq!(running.join().await, AgentExit::Clean);
    assert!(running.generations.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unconfirmed_retirement_fails_closed_without_starting_a_replacement() {
    let fixture = CustomerFixture::new();
    let mut running = ObservedFixture::start(&fixture).await;
    let first = running.next_generation().await;
    wait_for_health_status(fixture.health(), "/readyz", 200).await;

    first.force_unconfirmed_retirement();
    first.inject_software_fault();

    assert_eq!(
        running.join().await,
        AgentExit::Failed(FailureReason::Runtime)
    );
    assert_eq!(running.credential_reads(), 1);
    assert!(running.generations.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn termination_during_credential_construction_prevents_replacement_acquisition() {
    let fixture = CustomerFixture::new();
    let config = load_and_validate_config(fixture.config_path()).expect("validated config");
    let (signals, receiver) = tokio::sync::mpsc::channel(4);
    let (started, mut generations) = tokio::sync::mpsc::unbounded_channel();
    let (entered_send, mut entered_receive) = tokio::sync::mpsc::unbounded_channel();
    let (release_send, release_receive) = std::sync::mpsc::channel();
    let mut calls = 0_u8;
    let task = tokio::spawn(async move {
        run_customer_agent_with_runtime_observer(
            config,
            move || {
                if calls > 0 {
                    entered_send.send(()).expect("announce credential read");
                    release_receive.recv().expect("release credential read");
                }
                calls = calls.saturating_add(1);
                Ok(OneShotLoader::default())
            },
            receiver,
            started,
        )
        .await
    });
    let first = generations.recv().await.expect("initial generation");
    first.inject_software_fault();
    entered_receive
        .recv()
        .await
        .expect("replacement credential read started");
    signals
        .send(AgentSignal::Terminate)
        .await
        .expect("queue termination during credential read");
    release_send.send(()).expect("release credential read");

    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("termination deadline")
            .expect("runtime task joins")
            .expect("runtime result"),
        AgentExit::Clean
    );
    assert!(generations.try_recv().is_err());
    std::net::TcpListener::bind(fixture.application())
        .expect("replacement did not acquire application listener");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn termination_during_completed_replacement_startup_propagates_unconfirmed_retirement() {
    // Break caught: a signal at the pre-Ready boundary must not discard an
    // unconfirmed replacement retirement and report a clean stop.
    let fixture = CustomerFixture::new();
    let config = load_and_validate_config(fixture.config_path()).expect("validated config");
    let (signals, receiver) = tokio::sync::mpsc::channel(4);
    let (started, mut generations) = tokio::sync::mpsc::unbounded_channel();
    let (at_commit, mut commit_boundary) = tokio::sync::mpsc::unbounded_channel();
    let (release_commit, commit_release) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        run_customer_agent_with_runtime_observer_and_replacement_gate(
            config,
            || Ok(OneShotLoader::default()),
            receiver,
            started,
            at_commit,
            commit_release,
        )
        .await
    });
    let first = generations.recv().await.expect("initial generation");
    first.inject_software_fault();
    let replacement = commit_boundary
        .recv()
        .await
        .expect("replacement reached pre-Ready boundary");
    replacement.force_unconfirmed_retirement();
    signals
        .send(AgentSignal::Terminate)
        .await
        .expect("terminate replacement construction");
    release_commit
        .send(())
        .expect("release replacement boundary");

    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("termination deadline")
            .expect("runtime task joins")
            .expect("runtime result"),
        AgentExit::Failed(FailureReason::Runtime)
    );
    assert!(
        generations.try_recv().is_err(),
        "replacement must not become a Ready generation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn termination_at_replacement_server_boundary_prevents_server_spawn() {
    let fixture = CustomerFixture::new();
    let config = load_and_validate_config(fixture.config_path()).expect("validated config");
    let (signals, receiver) = tokio::sync::mpsc::channel(4);
    let (started, mut generations) = tokio::sync::mpsc::unbounded_channel();
    let (at_server, mut server_boundary) = tokio::sync::mpsc::unbounded_channel();
    let (release_server, server_release) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        run_customer_agent_with_runtime_observer_and_replacement_server_gate(
            config,
            || Ok(OneShotLoader::default()),
            receiver,
            started,
            at_server,
            server_release,
        )
        .await
    });
    let first = generations.recv().await.expect("initial generation");
    first.inject_software_fault();
    server_boundary
        .recv()
        .await
        .expect("replacement reached pre-server boundary");
    signals
        .send(AgentSignal::Terminate)
        .await
        .expect("terminate replacement construction");
    release_server
        .send(())
        .expect("release replacement boundary");

    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("termination deadline")
            .expect("runtime task joins")
            .expect("runtime result"),
        AgentExit::Clean
    );
    assert!(generations.try_recv().is_err());
    std::net::TcpListener::bind(fixture.application()).expect("replacement server was not spawned");
}

struct RunningFixture {
    signals: tokio::sync::mpsc::Sender<AgentSignal>,
    task: tokio::task::JoinHandle<Result<AgentExit, AgentRuntimeError>>,
}

impl RunningFixture {
    async fn start(fixture: &CustomerFixture) -> Self {
        let config = load_and_validate_config(fixture.config_path()).expect("validated config");
        let (signals, receiver) = tokio::sync::mpsc::channel(4);
        let task = tokio::spawn(async move {
            run_customer_agent(config, || Ok(RecordingLoader::default()), receiver).await
        });
        wait_for_health_status(fixture.health(), "/readyz", 200).await;
        Self { signals, task }
    }

    async fn start_with_reload_observer(
        fixture: &CustomerFixture,
        reload: TokenReloadPolicy,
    ) -> (Self, tokio::sync::mpsc::UnboundedReceiver<()>) {
        let config = load_and_validate_config(fixture.config_path()).expect("validated config");
        let credential_paths = config.credential_paths().clone();
        let (runtime, _) = config.into_parts();
        let (signals, receiver) = tokio::sync::mpsc::channel(4);
        let (handled, reloads) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            run_customer_agent_with_credentials_and_reload_observer(
                runtime,
                move || {
                    let credentials = load_startup_credentials(&credential_paths)
                        .map_err(|error| AgentRuntimeError::Credential(error.reason()))?;
                    Ok((credentials, RecordingLoader::default()))
                },
                receiver,
                reload,
                handled,
            )
            .await
        });
        wait_for_health_status(fixture.health(), "/readyz", 200).await;
        (Self { signals, task }, reloads)
    }

    async fn stop(self) -> AgentExit {
        self.signals
            .send(AgentSignal::Terminate)
            .await
            .expect("request clean stop");
        tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .expect("clean stop deadline")
            .expect("runtime task joins")
            .expect("runtime result")
    }

    async fn finish(self) -> AgentExit {
        tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .expect("runtime completion deadline")
            .expect("runtime task joins")
            .expect("runtime result")
    }
}

#[cfg(target_os = "linux")]
async fn start_with_test_btle(fixture: &CustomerFixture) -> RunningFixture {
    let config = load_and_validate_config(fixture.config_path()).expect("validated BTLE config");
    let credential_paths = config.credential_paths().clone();
    let (runtime, _) = config.into_parts();
    let (signals, receiver) = tokio::sync::mpsc::channel(4);
    let task = tokio::spawn(async move {
        run_customer_agent_with_credentials_and_btle_factory(
            runtime,
            move || {
                let credentials = load_startup_credentials(&credential_paths)
                    .map_err(|error| AgentRuntimeError::Credential(error.reason()))?;
                Ok((credentials, RecordingLoader::default()))
            },
            receiver,
            test_btle_startup,
        )
        .await
    });
    wait_for_health_status(fixture.health(), "/readyz", 200).await;
    RunningFixture { signals, task }
}

#[cfg(target_os = "linux")]
fn test_btle_startup(
    node: &aster_node::TransportNeutralNodeConfig,
    policy: aster_agent::config::ValidatedBtlePolicy,
) -> Result<aster_transport_startup::btle::LinuxBtleStartup, AgentRuntimeError> {
    use std::time::Instant;

    use aster_ble_linux::{
        AutomaticRosteredSupervisorConfig, ContactLimits, ControllerAdmissionPolicy,
        ControllerProbeLimits, DiscoveryCredential, DiscoveryGeneration, DiscoverySecret,
        LeasedDiscoveryCredentialSet, RING1_MAXIMUM_DEADLINE, RING1_MAXIMUM_EXCHANGE_BYTES,
        RING1_MAXIMUM_FRAME_BYTES, RosteredDiscoveryConfig,
    };
    use aster_transport_startup::btle::{BtleAttemptSchedule, LinuxBtleStartup};

    let credentials = LeasedDiscoveryCredentialSet::new(
        DiscoveryCredential::new(
            DiscoveryGeneration::new(1).expect("discovery generation"),
            DiscoverySecret::new([0x42; 32]).expect("discovery secret"),
        ),
        None,
        Instant::now() + Duration::from_secs(60),
    )
    .expect("leased discovery credentials");
    let carrier = AutomaticRosteredSupervisorConfig {
        controller_policy: ControllerAdmissionPolicy::default(),
        controller_probe_limits: ControllerProbeLimits::new(
            Duration::from_millis(50),
            Duration::from_millis(100),
            Duration::from_millis(250),
        ),
        discovery: RosteredDiscoveryConfig { credentials },
        local_mission_id: node.mission.identity(),
        local_mission_authority_id: node.mission.mission_authority_id(),
        peer_mission_id: policy.peer(),
        contact_cadence: Duration::from_secs(60),
        contact_limits: ContactLimits {
            maximum_frame_bytes: RING1_MAXIMUM_FRAME_BYTES,
            maximum_exchange_bytes: RING1_MAXIMUM_EXCHANGE_BYTES,
            open_timeout: Duration::from_secs(1),
            operation_timeout: RING1_MAXIMUM_DEADLINE,
        },
    }
    .validate()
    .map_err(|_| AgentRuntimeError::Lifecycle(FailureReason::Startup))?;
    Ok(LinuxBtleStartup::new(
        carrier,
        BtleAttemptSchedule::new(Duration::from_secs(60))
            .map_err(|_| AgentRuntimeError::Lifecycle(FailureReason::Startup))?,
        policy.configured_priority(),
    ))
}

struct ObservedFixture {
    signals: tokio::sync::mpsc::Sender<AgentSignal>,
    task: tokio::task::JoinHandle<Result<AgentExit, AgentRuntimeError>>,
    generations: tokio::sync::mpsc::UnboundedReceiver<aster_transport_startup::RuntimeTestControl>,
    credential_reads: Arc<AtomicUsize>,
}

impl ObservedFixture {
    async fn start(fixture: &CustomerFixture) -> Self {
        let config = load_and_validate_config(fixture.config_path()).expect("validated config");
        let (signals, receiver) = tokio::sync::mpsc::channel(4);
        let (started, generations) = tokio::sync::mpsc::unbounded_channel();
        let credential_reads = Arc::new(AtomicUsize::new(0));
        let observed_reads = credential_reads.clone();
        let task = tokio::spawn(async move {
            run_customer_agent_with_runtime_observer(
                config,
                move || {
                    observed_reads.fetch_add(1, Ordering::Relaxed);
                    Ok(OneShotLoader::default())
                },
                receiver,
                started,
            )
            .await
        });
        Self {
            signals,
            task,
            generations,
            credential_reads,
        }
    }

    async fn next_generation(&mut self) -> aster_transport_startup::RuntimeTestControl {
        tokio::time::timeout(Duration::from_secs(5), self.generations.recv())
            .await
            .expect("generation start deadline")
            .expect("generation observer remains open")
    }

    fn credential_reads(&self) -> usize {
        self.credential_reads.load(Ordering::Relaxed)
    }

    async fn stop(mut self) -> AgentExit {
        self.signals
            .send(AgentSignal::Terminate)
            .await
            .expect("request clean stop");
        self.join().await
    }

    async fn join(&mut self) -> AgentExit {
        tokio::time::timeout(Duration::from_secs(10), &mut self.task)
            .await
            .expect("runtime completion deadline")
            .expect("runtime task joins")
            .expect("runtime result")
    }
}

struct CustomerFixture {
    root: PathBuf,
    config: PathBuf,
    token: PathBuf,
    application: SocketAddr,
    health: SocketAddr,
}

impl CustomerFixture {
    fn new() -> Self {
        Self::with_shutdown_grace(5_000)
    }

    fn with_shutdown_grace(shutdown_grace_ms: u64) -> Self {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "aster-agent-generation-{}-{sequence}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).expect("create fixture root");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("protect root");
        let state = root.join("state");
        fs::create_dir(&state).expect("create state");
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("protect state");
        let token = root.join("client-token");
        let mission_reference = root.join("mission-reference");
        let reference = ProvisioningSecretRef::from_opaque(b"customer-generation".to_vec())
            .expect("valid reference");
        fs::write(&mission_reference, reference.to_bytes()).expect("write mission reference");
        fs::set_permissions(&mission_reference, fs::Permissions::from_mode(0o600))
            .expect("protect mission reference");
        let application = unused_address();
        let health = unused_address();
        let config = root.join("agent.json");
        let fixture = Self {
            root,
            config,
            token,
            application,
            health,
        };
        fixture.write_valid_token();
        fs::write(
            &fixture.config,
            serde_json::to_vec(&serde_json::json!({
                "schema_version": 1,
                "state": {"directory": state},
                "application": {"listen": application},
                "health": {"listen": health},
                "mesh": {
                    "bind": "127.0.0.1:0",
                    "sync_interval_ms": 500,
                    "emission_policy": "normal",
                    "peers": []
                },
                "credentials": {
                    "client_token_file": fixture.token,
                    "mission_secret_ref_file": mission_reference,
                    "mission_load_id": "11".repeat(32)
                },
                "storage": {
                    "max_items": 10000,
                    "max_payload_bytes": 67108864,
                    "operations": {
                        "max_records": 1000000,
                        "max_logical_bytes": 201326592,
                        "emergency_reserve": 10000
                    }
                },
                "limits": {
                    "max_in_flight_requests": 4,
                    "shutdown_grace_ms": shutdown_grace_ms
                }
            }))
            .expect("encode config"),
        )
        .expect("write config");
        fixture
    }

    fn config_path(&self) -> &Path {
        &self.config
    }

    fn application(&self) -> SocketAddr {
        self.application
    }

    fn health(&self) -> SocketAddr {
        self.health
    }

    fn write_token(&self, value: &[u8]) {
        fs::write(&self.token, value).expect("write token");
        fs::set_permissions(&self.token, fs::Permissions::from_mode(0o600)).expect("protect token");
    }

    fn write_valid_token(&self) {
        self.write_token(b"0123456789abcdef0123456789abcdef\n");
    }

    fn set_emission_policy(&self, policy: &str) {
        self.update_config(|config| config["mesh"]["emission_policy"] = policy.into());
    }

    fn set_operation_limits(&self, records: u64, bytes: u64, reserve: u64) {
        self.update_config(|config| {
            config["storage"]["operations"] = serde_json::json!({
                "max_records": records,
                "max_logical_bytes": bytes,
                "emergency_reserve": reserve
            });
        });
    }

    fn set_max_in_flight_requests(&self, maximum: u64) {
        self.update_config(|config| config["limits"]["max_in_flight_requests"] = maximum.into());
    }

    fn update_config(&self, update: impl FnOnce(&mut serde_json::Value)) {
        let mut config: serde_json::Value =
            serde_json::from_slice(&fs::read(&self.config).expect("read config"))
                .expect("parse config");
        update(&mut config);
        fs::write(
            &self.config,
            serde_json::to_vec(&config).expect("encode config"),
        )
        .expect("write config");
    }

    fn add_iroh_peer(&self) {
        let carrier = aster_iroh::SecretKey::generate().public();
        self.update_config(|config| {
            config["mesh"]["peers"] =
                serde_json::json!([format!("{carrier}@127.0.0.1:9={}", "aa".repeat(32))]);
        });
    }

    #[cfg(target_os = "linux")]
    fn enable_btle_policy(&self) {
        self.update_config(|config| {
            config["btle"] = serde_json::json!({
                "peer": "bb".repeat(32),
                "deployment_scope_id": "42".repeat(32),
                "policy": "rostered",
                "emission_policy": "normal",
                "priority": 100,
                "credential": "aster-btle-roster"
            });
        });
    }

    fn token_bytes(&self) -> &[u8] {
        b"0123456789abcdef0123456789abcdef"
    }
}

impl Drop for CustomerFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[derive(Clone, Default)]
struct RecordingLoader {
    calls: Arc<AtomicUsize>,
}

impl RecordingLoader {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
struct OneShotLoader {
    consumed: bool,
}

impl ProvisioningSecretLoader for OneShotLoader {
    fn load(
        &mut self,
        operation: ProvisioningLoadId,
        reference: &ProvisioningSecretRef,
    ) -> Result<ProvisioningLoadReceipt, ProvisioningSecretStoreError> {
        if std::mem::replace(&mut self.consumed, true) {
            return Err(ProvisioningSecretStoreError::OperationConflict);
        }
        test_load_receipt(operation, reference)
    }
}

impl ProvisioningSecretLoader for RecordingLoader {
    fn load(
        &mut self,
        operation: ProvisioningLoadId,
        reference: &ProvisioningSecretRef,
    ) -> Result<ProvisioningLoadReceipt, ProvisioningSecretStoreError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        test_load_receipt(operation, reference)
    }
}

struct BlockingLoader {
    entered: tokio::sync::mpsc::UnboundedSender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

impl ProvisioningSecretLoader for BlockingLoader {
    fn load(
        &mut self,
        operation: ProvisioningLoadId,
        reference: &ProvisioningSecretRef,
    ) -> Result<ProvisioningLoadReceipt, ProvisioningSecretStoreError> {
        self.entered.send(()).expect("announce credential load");
        self.release.recv().expect("release credential load");
        test_load_receipt(operation, reference)
    }
}

struct RejectingLoader;

impl ProvisioningSecretLoader for RejectingLoader {
    fn load(
        &mut self,
        _operation: ProvisioningLoadId,
        _reference: &ProvisioningSecretRef,
    ) -> Result<ProvisioningLoadReceipt, ProvisioningSecretStoreError> {
        Err(ProvisioningSecretStoreError::Rejected)
    }
}

fn test_load_receipt(
    operation: ProvisioningLoadId,
    reference: &ProvisioningSecretRef,
) -> Result<ProvisioningLoadReceipt, ProvisioningSecretStoreError> {
    let bundle = include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle");
    Ok(ProvisioningLoadReceipt::new(
        operation,
        reference.clone(),
        UnprotectedProvisioning::new(bundle.to_vec()).expect("bounded public test provisioning"),
    ))
}

fn unused_address() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("reserve test address")
        .local_addr()
        .expect("test address")
}

async fn wait_for_health_status(address: SocketAddr, path: &str, expected: u16) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if health_status(address, path).await == expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "health endpoint did not reach expected state"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn health_status(address: SocketAddr, path: &str) -> u16 {
    http_status(
        address,
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
}

async fn application_status(fixture: &CustomerFixture) -> u16 {
    rpc_status(fixture, "GetStatus", b"{}").await
}

async fn application_status_with_token(fixture: &CustomerFixture, token: &[u8]) -> u16 {
    let body = "{}";
    let response = http_response(
        fixture.application(),
        format!(
            "POST /aster.application.v1alpha1.AsterApplicationService/GetStatus HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            String::from_utf8_lossy(token),
            body.len(),
        )
        .as_bytes(),
    )
    .await;
    if response.is_empty() {
        0
    } else {
        http_response_status(&response)
    }
}

async fn begin_publication(fixture: &CustomerFixture) -> u64 {
    let begin = serde_json::json!({
        "clientId": "bw==",
        "expectedSession": "0",
        "claimNonce": "aW5pdGlhbC1jbGFpbQ=="
    });
    let response = rpc_response(fixture, "BeginEventPublicationSession", &begin.to_string()).await;
    assert_eq!(response.0, 200);
    let body: serde_json::Value = serde_json::from_slice(&response.1).expect("begin response");
    let session: u64 = body["session"]
        .as_str()
        .expect("session")
        .parse()
        .expect("numeric session");
    let complete = serde_json::json!({
        "clientId": "bw==",
        "session": session.to_string(),
        "snapshotRevision": body["snapshotRevision"]
    });
    assert_eq!(
        rpc_response(
            fixture,
            "CompleteEventPublicationRecovery",
            &complete.to_string()
        )
        .await
        .0,
        200
    );
    session
}

async fn publish_event(
    fixture: &CustomerFixture,
    session: u64,
    sequence: u64,
    logical_key: &str,
) -> u16 {
    let request = serde_json::json!({
        "clientId": "bw==",
        "session": session.to_string(),
        "operationSequence": sequence.to_string(),
        "topic": "chat.events",
        "scope": "mission/team/alpha",
        "priority": "PRIORITY_IMMEDIATE",
        "logicalKey": logical_key,
        "payload": "ZHVyYWJsZQ=="
    });
    rpc_response(fixture, "PublishNumberedEvent", &request.to_string())
        .await
        .0
}

async fn rpc_status(fixture: &CustomerFixture, method: &str, body: &[u8]) -> u16 {
    let body = String::from_utf8_lossy(body);
    rpc_response(fixture, method, &body).await.0
}

async fn rpc_response(fixture: &CustomerFixture, method: &str, body: &str) -> (u16, Vec<u8>) {
    let response = http_response(
        fixture.application(),
        format!(
            "POST /aster.application.v1alpha1.AsterApplicationService/{method} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            String::from_utf8_lossy(fixture.token_bytes()),
            body.len(),
        )
        .as_bytes(),
    )
    .await;
    if response.is_empty() {
        return (0, Vec::new());
    }
    let status = http_response_status(&response);
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response headers")
        + 4;
    let body = if String::from_utf8_lossy(&response[..header_end])
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked(&response[header_end..])
    } else {
        response[header_end..].to_vec()
    };
    (status, body)
}

async fn http_status(address: SocketAddr, request: &[u8]) -> u16 {
    let response = http_response(address, request).await;
    if response.is_empty() {
        0
    } else {
        http_response_status(&response)
    }
}

async fn http_response(address: SocketAddr, request: &[u8]) -> Vec<u8> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let Ok(mut stream) = tokio::net::TcpStream::connect(address).await else {
        return Vec::new();
    };
    stream.write_all(request).await.expect("write request");
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
        .await
        .expect("response deadline")
        .expect("read response");
    response
}

fn http_response_status(response: &[u8]) -> u16 {
    String::from_utf8_lossy(response)
        .split_whitespace()
        .nth(1)
        .expect("HTTP status")
        .parse()
        .expect("numeric status")
}

fn decode_chunked(mut encoded: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::new();
    loop {
        let size_end = encoded
            .windows(2)
            .position(|window| window == b"\r\n")
            .expect("chunk size");
        let size = usize::from_str_radix(
            std::str::from_utf8(&encoded[..size_end]).expect("ASCII chunk size"),
            16,
        )
        .expect("hex chunk size");
        encoded = &encoded[size_end + 2..];
        if size == 0 {
            break;
        }
        decoded.extend_from_slice(&encoded[..size]);
        encoded = &encoded[size + 2..];
    }
    decoded
}
