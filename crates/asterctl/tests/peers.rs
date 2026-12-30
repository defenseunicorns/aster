#![cfg(unix)]
use aster_agent::{
    BoundAgent, ClientToken,
    config::load_and_validate_config,
    runtime::{AgentExit, AgentSignal, run_customer_agent},
};
use aster_mesh::{
    ProvisioningAccess, ProvisioningLoadId, ProvisioningLoadReceipt, ProvisioningSecretLoader,
    ProvisioningSecretRef, ProvisioningSecretStoreError, ReferenceProvisioner, Scope, Topic,
    UnprotectedProvisioning,
};
use aster_node::{
    NodeApplication, NodeConfig, NodeIdentity, SelectedForwardingConfig, start_node_with_forwarding,
};
use aster_node::{application::EventQuery, mission::UnprotectedReferenceMission};
use std::{
    fs,
    net::{SocketAddr, TcpListener, UdpSocket},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{Duration, Instant},
};

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn peer_cli_controls_authenticated_contacts_and_survives_restart() {
    if let Some(root) = std::env::var_os("ASTER_PEER_TEST_ROOT") {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(exercise(Path::new(&root)));
        return;
    }
    let mut nonce = [0; 8];
    getrandom::fill(&mut nonce).unwrap();
    let fixture = Fixture(
        std::env::temp_dir().join(format!("aster-peer-cli-{:016x}", u64::from_le_bytes(nonce))),
    );
    fs::create_dir(&fixture.0).unwrap();
    fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o700)).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "peer_cli_controls_authenticated_contacts_and_survives_restart",
            "--nocapture",
        ])
        .env("ASTER_PEER_TEST_ROOT", &fixture.0)
        .env("XDG_CONFIG_HOME", fixture.0.join("config"))
        .env("XDG_DATA_HOME", fixture.0.join("data"))
        .stdout(fs::File::create(fixture.0.join("child.log")).unwrap())
        .stderr(fs::File::create(fixture.0.join("child.err")).unwrap())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(110);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(
                status.success(),
                "peer CLI fixture failed:\n{}\n{}",
                fs::read_to_string(fixture.0.join("child.log")).unwrap(),
                fs::read_to_string(fixture.0.join("child.err")).unwrap()
            );
            break;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("peer CLI fixture timed out");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[derive(Clone)]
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
fn tcp() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}
fn udp() -> SocketAddr {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}
fn protected(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
fn cli(root: &Path, address: SocketAddr, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_asterctl"))
        .arg("--port")
        .arg(address.port().to_string())
        .arg("--token-file")
        .arg(root.join("token"))
        .args(args)
        .output()
        .unwrap()
}
fn success(root: &Path, address: SocketAddr, args: &[&str]) -> Output {
    let output = cli(root, address, args);
    assert!(
        output.status.success(),
        "CLI {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}
fn list(root: &Path, address: SocketAddr) -> serde_json::Value {
    serde_json::from_slice(&success(root, address, &["--json", "peer", "list"]).stdout).unwrap()
}
async fn ready(root: &Path, address: SocketAddr) {
    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            if cli(root, address, &["status"]).status.success() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
}
fn start(
    config: &Path,
    loader: Loader,
) -> (
    tokio::sync::mpsc::Sender<AgentSignal>,
    tokio::task::JoinHandle<()>,
) {
    let config = load_and_validate_config(config).unwrap();
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    let task = tokio::spawn(async move {
        assert_eq!(
            run_customer_agent(config, move || Ok(loader.clone()), receiver)
                .await
                .unwrap(),
            AgentExit::Clean
        );
    });
    (sender, task)
}
async fn stop(sender: tokio::sync::mpsc::Sender<AgentSignal>, task: tokio::task::JoinHandle<()>) {
    sender.send(AgentSignal::Terminate).await.unwrap();
    tokio::time::timeout(Duration::from_secs(12), task)
        .await
        .unwrap()
        .unwrap();
}
async fn received(node: &aster_node::RunningNode, count: usize) {
    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            if node
                .selected_events()
                .query(EventQuery::default())
                .await
                .unwrap()
                .items
                .len()
                == count
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("authenticated payload did not arrive");
}
async fn exercise(root: &Path) {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).unwrap();
    let mut provisioner = ReferenceProvisioner::from_seed(seed).unwrap();
    let access = ProvisioningAccess::member(
        Scope::new("test/peers").unwrap(),
        vec![1],
        vec![Topic::new("messages").unwrap()],
    )
    .unwrap();
    let a_bundle = provisioner
        .issue_node(std::slice::from_ref(&access))
        .unwrap()
        .to_bytes()
        .unwrap();
    let b_bundle = provisioner
        .issue_node(std::slice::from_ref(&access))
        .unwrap()
        .to_bytes()
        .unwrap();
    let identity_file = root.join("keys/identity.key");
    let a_key = NodeIdentity::load_or_create_file(&identity_file)
        .unwrap()
        .id();
    let b_state = root.join("b");
    let b_key = NodeIdentity::load_or_create(&b_state).unwrap().id();
    let a_bind = udp();
    let b_bind = udp();
    let address = tcp();
    let reference = ProvisioningSecretRef::from_opaque(b"generated-peer-test".to_vec()).unwrap();
    protected(&root.join("reference"), &reference.to_bytes());
    protected(
        &root.join("token"),
        b"generated-peer-test-token-0123456789abcdef",
    );
    let config_path = root.join("agent.json");
    fs::write(&config_path, serde_json::to_vec(&serde_json::json!({
        "schema_version":1, "state":{"directory":root.join("a"),"identity_key_file":identity_file},
        "application":{"listen":address},"health":{"listen":tcp()},
        "mesh":{"bind":a_bind,"sync_interval_ms":50,"emission_policy":"normal"},
        "credentials":{"client_token_file":root.join("token"),"mission_secret_ref_file":root.join("reference"),"mission_load_id":"11".repeat(32)},
        "storage":{"max_items":10000,"max_payload_bytes":67108864,"operations":{"max_records":1000000,"max_logical_bytes":201326592,"emergency_reserve":10000}}
    })).unwrap()).unwrap();
    let b = start_node_with_forwarding(
        NodeConfig {
            state: b_state,
            bind: b_bind,
            mission: UnprotectedReferenceMission::from_bytes(b_bundle).unwrap(),
            peers: Vec::new(),
            mutable_interests: Default::default(),
            sync_interval: Duration::from_millis(50),
            run_for: None,
            application: NodeApplication::Relay,
        },
        SelectedForwardingConfig::default().with_pinned_peers(vec![aster_iroh::ExpectedPeer {
            id: a_key,
            address: a_bind,
        }]),
    )
    .await
    .unwrap();
    let b_peers = b.peer_configuration();
    let b_server = BoundAgent::bind(tcp()).await.unwrap();
    let b_address = b_server.local_addr().unwrap();
    let (b_stop, b_receiver) = tokio::sync::watch::channel(false);
    let b_task = tokio::spawn(b_server.serve(
        b.selected_events(),
        ClientToken::load(root.join("token")).unwrap(),
        b_receiver,
    ));
    let a_mission = UnprotectedReferenceMission::from_bytes(a_bundle.clone())
        .unwrap()
        .identity();
    let loader = Loader(a_bundle);
    let (signal, task) = start(&config_path, loader.clone());
    ready(root, address).await;
    assert_eq!(list(root, address), serde_json::json!([]));
    success(
        root,
        b_address,
        &[
            "subscribe",
            "--scope",
            "test/peers",
            "--operation-key",
            "receiver",
            "messages",
        ],
    );
    success(
        root,
        address,
        &[
            "peer",
            "add",
            "receiver",
            "--public-key",
            &b_key.to_string(),
            "--endpoint",
            &b_bind.to_string(),
        ],
    );
    success(
        root,
        address,
        &[
            "publish",
            "--topic",
            "messages",
            "--scope",
            "test/peers",
            "first payload",
        ],
    );
    received(&b, 1).await;
    assert_eq!(
        b.selected_events()
            .query(EventQuery::default())
            .await
            .unwrap()
            .items[0]
            .payload,
        b"first payload"
    );
    let peers = root.join("config/aster/peers.d");
    let generated = peers.join(format!("{b_key}.json"));
    let arbitrary = peers.join("deployment.json");
    fs::rename(&generated, &arbitrary).unwrap();
    success(root, address, &["peer", "reload"]);
    success(
        root,
        address,
        &[
            "peer",
            "update",
            "receiver",
            "--name",
            "renamed",
            "--endpoint",
            &b_bind.to_string(),
        ],
    );
    assert!(arbitrary.exists());
    assert!(!generated.exists());
    assert_eq!(list(root, address)[0]["name"], "renamed");
    let changed_endpoint = udp().to_string();
    success(
        root,
        address,
        &["peer", "update", "renamed", "--endpoint", &changed_endpoint],
    );
    assert_eq!(list(root, address)[0]["endpoint"], changed_endpoint);
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(&arbitrary).unwrap()).unwrap();
    assert_eq!(saved["endpoint"], changed_endpoint);
    success(
        root,
        address,
        &[
            "peer",
            "update",
            "renamed",
            "--endpoint",
            &b_bind.to_string(),
        ],
    );
    let before = fs::read(&arbitrary).unwrap();
    fs::set_permissions(&peers, fs::Permissions::from_mode(0o555)).unwrap();
    let rejected = cli(root, address, &["peer", "remove", "renamed"]);
    fs::set_permissions(&peers, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!rejected.status.success());
    assert_eq!(fs::read(&arbitrary).unwrap(), before);
    assert_eq!(list(root, address)[0]["name"], "renamed");
    let duplicate = [
        "peer",
        "add",
        "duplicate",
        "--public-key",
        &b_key.to_string(),
        "--endpoint",
        &b_bind.to_string(),
    ];
    assert!(!cli(root, address, &duplicate).status.success());
    fs::write(peers.join("invalid.json"), b"{").unwrap();
    assert!(!cli(root, address, &["peer", "reload"]).status.success());
    assert_eq!(list(root, address)[0]["name"], "renamed");
    fs::remove_file(peers.join("invalid.json")).unwrap();
    stop(signal, task).await;
    let (signal, task) = start(&config_path, loader.clone());
    ready(root, address).await;
    assert_eq!(list(root, address)[0]["public_key"], b_key.to_string());
    assert_eq!(list(root, address)[0]["endpoint"], b_bind.to_string());
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if b.selected_events()
                .status()
                .await
                .unwrap()
                .peers
                .iter()
                .any(|peer| peer.peer == a_mission)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("configured key did not authenticate after restart");
    success(root, address, &["peer", "remove", "renamed"]);
    assert!(!arbitrary.exists());
    assert_eq!(list(root, address), serde_json::json!([]));
    success(
        root,
        address,
        &[
            "publish",
            "--topic",
            "messages",
            "--scope",
            "test/peers",
            "after removal",
        ],
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        b.selected_events()
            .query(EventQuery::default())
            .await
            .unwrap()
            .items
            .len(),
        1
    );
    let status: serde_json::Value =
        serde_json::from_slice(&success(root, address, &["--json", "status"]).stdout).unwrap();
    assert_eq!(status["peers"].as_array().unwrap().len(), 0);
    stop(signal, task).await;
    let (signal, task) = start(&config_path, loader);
    ready(root, address).await;
    assert_eq!(list(root, address), serde_json::json!([]));
    fs::write(
        &arbitrary,
        serde_json::to_vec(
            &serde_json::json!({"name":"manual", "public_key":b_key.to_string(),"endpoint":b_bind}),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(list(root, address), serde_json::json!([]));
    success(root, address, &["peer", "reload"]);
    received(&b, 2).await;
    b_peers.replace(Vec::new()).await.unwrap();
    assert!(b.selected_events().status().await.unwrap().peers.is_empty());
    stop(signal, task).await;
    b_stop.send(true).unwrap();
    b_task.await.unwrap().unwrap();
    b.shutdown().await.unwrap();
}
