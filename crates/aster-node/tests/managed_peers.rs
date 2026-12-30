use aster_iroh::ExpectedPeer;
use aster_mesh::{ProvisioningAccess, ReferenceProvisioner, Scope, Topic};
use aster_node::mission::UnprotectedReferenceMission;
use aster_node::{
    NodeApplication, NodeConfig, NodeIdentity, SelectedForwardingConfig, start_node_with_forwarding,
};
use std::{fs, net::UdpSocket, path::PathBuf, time::Duration};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!(
            "aster-managed-peers-{:016x}",
            u64::from_le_bytes(nonce)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pinned_transport_keys_authenticate_without_a_mission_identity_roster() {
    let fixture = Fixture::new();
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).unwrap();
    let mut authority = ReferenceProvisioner::from_seed(seed).unwrap();
    let access = ProvisioningAccess::member(
        Scope::new("test/peers").unwrap(),
        vec![1],
        vec![Topic::new("messages").unwrap()],
    )
    .unwrap();
    let mut configs = Vec::new();
    let mut carriers = Vec::new();
    for name in ["a", "b"] {
        let state = fixture.0.join(name);
        let id = NodeIdentity::load_or_create(&state).unwrap().id();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let bind = socket.local_addr().unwrap();
        carriers.push(ExpectedPeer { id, address: bind });
        configs.push(NodeConfig {
            state,
            bind,
            mission: UnprotectedReferenceMission::from_bytes(
                authority
                    .issue_node(std::slice::from_ref(&access))
                    .unwrap()
                    .to_bytes()
                    .unwrap(),
            )
            .unwrap(),
            peers: Vec::new(),
            mutable_interests: Default::default(),
            sync_interval: Duration::from_millis(50),
            run_for: None,
            application: NodeApplication::Relay,
        });
    }
    let b = start_node_with_forwarding(
        configs.pop().unwrap(),
        SelectedForwardingConfig::default().with_pinned_peers(vec![carriers[0]]),
    )
    .await
    .unwrap();
    let a = start_node_with_forwarding(
        configs.pop().unwrap(),
        SelectedForwardingConfig::default().with_pinned_peers(vec![carriers[1]]),
    )
    .await
    .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let status = a.selected_events().status().await.unwrap();
            if status
                .peers
                .iter()
                .any(|peer| peer.peer == b.selected_events().identity())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        result.is_ok(),
        "configured keys never completed a mission-authenticated contact"
    );
    let removal = a.peer_configuration().replace(Vec::new()).await;
    let remaining = a.selected_events().status().await.unwrap().peers;
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
    assert!(removal.is_ok(), "live removal failed: {removal:?}");
    assert!(remaining.is_empty(), "removed peer remains active");
}
