#[cfg(target_os = "linux")]
#[tokio::test]
async fn blob_interests_rpc_replaces_validates_clears_and_reopens() {
    let fixture = StagingTestRoot::new();
    let access = ProvisioningAccess::member(
        Scope::new("mission").unwrap(),
        vec![1],
        vec![Topic::new("images").unwrap()],
    )
    .unwrap();
    let mut provisioner = ReferenceProvisioner::from_seed([0xc9; 32]).unwrap();
    let mission = UnprotectedReferenceMission::from_bytes(
        provisioner
            .issue_node(&[access])
            .unwrap()
            .to_bytes()
            .unwrap(),
    )
    .unwrap();
    let config = aster_node::TransportNeutralNodeConfig {
        state: fixture.0.join("state"),
        mission,
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: std::time::Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    };
    let start = |config| {
        aster_node::start_externally_supervised_local_node(
            config,
            aster_node::SelectedForwardingConfig::default(),
            aster_node::NodeOperatorOutputPolicy::default(),
        )
    };
    let node = start(config.clone()).await.unwrap();
    let service = BlobConnectService::new(node.selected_blobs(), &fixture.0).unwrap();
    assert!(
        service
            .get_interests()
            .await
            .unwrap()
            .body
            .interests
            .is_empty()
    );
    let interest = api::BlobReceiveInterest {
        topic: "images".into(),
        scope: "mission/team".into(),
        ..Default::default()
    };
    let replace = |interests| api::SetBlobInterestsRequest {
        interests,
        ..Default::default()
    };
    service
        .set_interests(replace(vec![interest.clone()]))
        .await
        .unwrap();
    service
        .set_interests(replace(vec![interest.clone()]))
        .await
        .unwrap();
    for invalid in [
        vec![interest.clone(), interest.clone()],
        vec![api::BlobReceiveInterest {
            topic: "bad/topic".into(),
            ..interest.clone()
        }],
        vec![api::BlobReceiveInterest {
            scope: "mission/*".into(),
            ..interest.clone()
        }],
        vec![interest.clone(); 257],
    ] {
        assert_eq!(
            service
                .set_interests(replace(invalid))
                .await
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
    }
    assert_eq!(
        service.get_interests().await.unwrap().body.interests,
        vec![interest.clone()]
    );
    #[cfg(feature = "client")]
    for protocol in [
        connectrpc::Protocol::Connect,
        connectrpc::Protocol::Grpc,
        connectrpc::Protocol::GrpcWeb,
    ] {
        let (_shutdown, stop) = tokio::sync::watch::channel(false);
        let router = crate::event_service::application_service_with_blobs_and_progress(
            node.selected_events(),
            node.selected_blobs(),
            fixture.0.clone(),
            aster_node::EventEmissionPolicy::Normal,
            None,
            stop,
            None,
            None,
        )
        .unwrap();
        let client = api::AsterApplicationServiceClient::new(
            connectrpc::client::ServiceTransport::new(router),
            connectrpc::client::ClientConfig::new("http://localhost".parse().unwrap())
                .with_protocol(protocol),
        );
        client
            .set_blob_interests(replace(vec![interest.clone()]))
            .await
            .unwrap();
        let listed = client
            .get_blob_interests(api::GetBlobInterestsRequest::default())
            .await
            .unwrap()
            .into_owned();
        assert_eq!(listed.interests, vec![interest.clone()]);
        let error = client
            .set_blob_interests(replace(vec![interest.clone(), interest.clone()]))
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidArgument);
    }
    drop(service);
    node.shutdown().await.unwrap();
    let node = start(config).await.unwrap();
    let service = BlobConnectService::new(node.selected_blobs(), &fixture.0).unwrap();
    assert_eq!(
        service.get_interests().await.unwrap().body.interests,
        vec![interest]
    );
    service.set_interests(replace(vec![])).await.unwrap();
    assert!(
        service
            .get_interests()
            .await
            .unwrap()
            .body
            .interests
            .is_empty()
    );
    drop(service);
    node.shutdown().await.unwrap();
}
