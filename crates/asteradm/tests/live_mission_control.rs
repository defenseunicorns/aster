use aster_agent::{BoundAgent, ClientToken};
use aster_mesh::{ProvisioningAccess, ReferenceProvisioner, Scope, Topic};
use aster_node::{
    MutableSourceInterests, NodeApplication, NodeConfig, mission::UnprotectedReferenceMission,
    start_node,
};
use std::{path::PathBuf, process::Command, time::Duration};

struct State(PathBuf);
impl Drop for State {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mission_commands_publish_retry_and_reject_ordinary_node() {
    let state =
        State(std::env::temp_dir().join(format!("asteradm-live-control-{}", std::process::id())));
    std::fs::create_dir(&state.0).unwrap();
    let token = b"asteradm-live-control-token-00001";
    let token_path = state.0.join("api-token");
    std::fs::write(&token_path, token).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let access = ProvisioningAccess::member(
        Scope::new("mission/team").unwrap(),
        vec![1],
        vec![Topic::new("reports").unwrap()],
    )
    .unwrap();
    let mut issuer = ReferenceProvisioner::from_seed([0x71; 32]).unwrap();
    let authority = issuer
        .issue_control_authority(std::slice::from_ref(&access))
        .unwrap()
        .to_bytes()
        .unwrap();
    let ordinary = issuer.issue_node(&[access]).unwrap().to_bytes().unwrap();
    let victim = UnprotectedReferenceMission::from_bytes(ordinary.clone())
        .unwrap()
        .identity();
    let subject = aster_node::format_node_id(victim);
    let relay = issuer
        .issue_node(&[
            ProvisioningAccess::relay(Scope::new("mission/team").unwrap(), vec![1]).unwrap(),
        ])
        .unwrap();
    let relay = aster_node::format_node_id(
        UnprotectedReferenceMission::from_bytes(relay.to_bytes().unwrap())
            .unwrap()
            .identity(),
    );
    let reader = issuer
        .issue_node(&[ProvisioningAccess::content_only(
            Scope::new("mission/team").unwrap(),
            vec![1],
            vec![Topic::new("reports").unwrap()],
        )
        .unwrap()])
        .unwrap();
    let reader = format!(
        "{}=reports",
        aster_node::format_node_id(
            UnprotectedReferenceMission::from_bytes(reader.to_bytes().unwrap())
                .unwrap()
                .identity()
        )
    );
    let registry_path = state.0.join("registry");
    std::fs::write(&registry_path, issuer.export_rekey_registry().unwrap()).unwrap();
    for (index, bundle) in [authority, ordinary].into_iter().enumerate() {
        let mission = UnprotectedReferenceMission::from_bytes(bundle).unwrap();
        let recipient = format!("{}=reports", aster_node::format_node_id(mission.identity()));
        let node = start_node(NodeConfig {
            state: state.0.join(format!("node-{index}")),
            bind: "127.0.0.1:0".parse().unwrap(),
            mission,
            peers: Vec::new(),
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        })
        .await
        .unwrap();
        let agent = BoundAgent::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let address = agent.local_addr().unwrap().to_string();
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let server = tokio::spawn(agent.with_controls(node.selected_controls()).serve(
            node.selected_events(),
            ClientToken::from_bytes(token.to_vec()).unwrap(),
            stopped,
        ));
        for action in ["revoke", "rekey"] {
            let mut first = None;
            for retry in [false, true] {
                let mut command = Command::new(env!("CARGO_BIN_EXE_asteradm"));
                command
                    .args([
                        "--json",
                        "mission",
                        action,
                        "--address",
                        &address,
                        "--token-file",
                    ])
                    .arg(&token_path);
                if action == "revoke" {
                    command.args(["--subject", &subject, "--generation", "1"]);
                } else {
                    command
                        .arg("--signed-public-registry")
                        .arg(&registry_path)
                        .args([
                            "--minimum-registry-generation",
                            "1",
                            "--scope",
                            "mission/team",
                            "--epoch",
                            "2",
                            "--member-recipient",
                            &recipient,
                            "--route-recipient",
                            &relay,
                            "--content-recipient",
                            &reader,
                        ]);
                }
                let output = tokio::task::spawn_blocking(move || command.output().unwrap())
                    .await
                    .unwrap();
                if index == 0 {
                    assert!(
                        output.status.success(),
                        "{}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                    assert_eq!(result["emitted"], !retry);
                    let id = result["transfer_id"].as_str().unwrap();
                    assert_eq!(id.len(), 64);
                    if let Some(first) = &first {
                        assert_eq!(id, first);
                    } else {
                        first = Some(id.to_owned());
                    }
                } else {
                    assert!(!output.status.success());
                }
            }
        }
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let receipt = node.shutdown().await.unwrap();
        assert_eq!(receipt.controls, if index == 0 { 2 } else { 0 });
    }
}
