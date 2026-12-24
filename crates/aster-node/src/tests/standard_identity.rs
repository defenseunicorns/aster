use super::*;
use std::os::unix::fs::PermissionsExt;

#[tokio::test]
async fn configured_identity_is_shared_across_missions_and_zeroized_live() {
    let root = std::env::temp_dir().join(format!("aster-mr1-identity-{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let key = root.join("keys/identity.key");
    let identity = NodeIdentity::load_or_create_file(&key).unwrap();
    let expected = identity.id();
    drop(identity);
    for index in 0..2 {
        let state = root.join(format!("node-{index}"));
        let mission_path = root.join(format!("mission-{index}.bundle"));
        let mut provisioner = ReferenceProvisioner::from_seed([10 + index; 32]).unwrap();
        let access = ProvisioningAccess::relay(Scope::new("team").unwrap(), vec![1]).unwrap();
        fs::write(
            &mission_path,
            provisioner
                .issue_node(&[access])
                .unwrap()
                .to_bytes()
                .unwrap(),
        )
        .unwrap();
        fs::set_permissions(&mission_path, fs::Permissions::from_mode(0o600)).unwrap();
        let config = NodeConfig::new(
            &state,
            "127.0.0.1:0".parse().unwrap(),
            UnprotectedReferenceMission::load(&mission_path).unwrap(),
        );
        let running = tokio::time::timeout(
            Duration::from_secs(10),
            start_node_with_forwarding(
                config,
                SelectedForwardingConfig::default().with_identity_file(&key),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!state.join("identity.key").exists());
        assert!(
            NodeIdentity::load_existing_file(&key).is_err(),
            "runtime holds the configured key"
        );
        if index == 0 {
            tokio::time::timeout(Duration::from_secs(10), running.shutdown())
                .await
                .unwrap()
                .unwrap();
            let identity = NodeIdentity::load_existing_file(&key).unwrap();
            assert_eq!(identity.id(), expected);
        } else {
            let result = tokio::time::timeout(
                Duration::from_secs(10),
                zeroize_node(&state, &mission_path, &key, Duration::from_secs(5)),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(result.live_request);
            assert_eq!(result.state, SoftwareZeroizationState::Complete);
            tokio::time::timeout(Duration::from_secs(10), running.wait())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(fs::metadata(&key).unwrap().len(), 0);
            let replay = zeroize_node(&state, &mission_path, &key, Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(replay.state, SoftwareZeroizationState::Complete);
        }
    }
    fs::remove_dir_all(root).unwrap();
}
