use std::os::unix::fs::PermissionsExt;

use super::*;

#[tokio::test]
async fn live_zeroization_rejects_wrong_identity_without_changes() {
    rejected_live_identity_preserves_node(true).await;
}

#[tokio::test]
async fn live_zeroization_rejects_missing_identity_without_changes() {
    rejected_live_identity_preserves_node(false).await;
}

async fn rejected_live_identity_preserves_node(existing: bool) {
    let root = std::env::temp_dir().join(format!(
        "aster-rejected-identity-{}-{existing}",
        std::process::id()
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let key = root.join("keys/identity.key");
    drop(NodeIdentity::load_or_create_file(&key).unwrap());
    let supplied = root.join("other/identity.key");
    if existing {
        drop(NodeIdentity::load_or_create_file(&supplied).unwrap());
    }
    let original_key = fs::read(&key).unwrap();
    let original_supplied = fs::read(&supplied).ok();
    let state = root.join("state");
    let mission_path = root.join("mission.bundle");
    let mut provisioner = ReferenceProvisioner::from_seed([51; 32]).unwrap();
    let access = ProvisioningAccess::relay(Scope::new("team").unwrap(), vec![1]).unwrap();
    let bundle = provisioner
        .issue_node(&[access])
        .unwrap()
        .to_bytes()
        .unwrap();
    fs::write(&mission_path, &bundle).unwrap();
    fs::set_permissions(&mission_path, fs::Permissions::from_mode(0o600)).unwrap();
    let running = start_node_with_forwarding(
        NodeConfig::new(
            &state,
            "127.0.0.1:0".parse().unwrap(),
            UnprotectedReferenceMission::load(&mission_path).unwrap(),
        ),
        SelectedForwardingConfig::default().with_identity_file(&key),
    )
    .await
    .unwrap();
    let result = zeroize_node(&state, &mission_path, &supplied, Duration::from_secs(5)).await;
    assert!(result.is_err());
    assert!(fs::read(&key).unwrap() == original_key, "live key changed");
    assert!(
        fs::read(&mission_path).unwrap() == bundle,
        "mission changed"
    );
    assert!(fs::read(&supplied).ok() == original_supplied);
    assert!(running.application_admission.load(Ordering::Acquire));
    assert!(running.transport_admission.is_open());
    assert!(!running.task.as_ref().unwrap().is_finished());

    // The rejected request must leave the same live node able to zeroize.
    let receipt = zeroize_node(&state, &mission_path, &key, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(receipt.live_request);
    assert_eq!(receipt.state, SoftwareZeroizationState::Complete);
    tokio::time::timeout(Duration::from_secs(10), running.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fs::metadata(&key).unwrap().len(), 0);
    assert_eq!(fs::metadata(&mission_path).unwrap().len(), 0);
    assert!(fs::read(&supplied).ok() == original_supplied);
    fs::remove_dir_all(root).unwrap();
}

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
