use super::*;

fn authenticated_peer_route_commitments(
    source: &UnprotectedReferenceMission,
    peer: &UnprotectedReferenceMission,
) -> Vec<[u8; 32]> {
    let (initiator, client_hello) =
        ReferenceSessionInitiator::start(peer.fresh_bundle().expect("peer test session bundle"))
            .expect("start peer test session");
    let responder =
        ReferenceSessionResponder::open(source.fresh_bundle().expect("source test session bundle"))
            .expect("open source test session");
    let (responder, server_hello) = responder
        .receive_client(&client_hello)
        .expect("source authenticates peer hello");
    let (initiator, client_auth) = initiator
        .receive_server(&server_hello)
        .expect("peer authenticates source hello");
    let (source_session, server_finished) = responder
        .receive_client_auth(&client_auth)
        .expect("source authenticates peer session");
    let _peer_session = initiator
        .receive_finished(&server_finished)
        .expect("peer authenticates source session");
    source_session.peer_route_grant_commitments().to_vec()
}

#[test]
fn blob_selection_requires_semantic_v9_and_profile5() {
    for semantic_version in [5, 6] {
        assert_eq!(
            BlobTransferMode::from_authenticated_profiles(semantic_version, None).unwrap(),
            BlobTransferMode::Absent,
        );
    }
    for semantic_version in [
        SEMANTIC_PROTOCOL_V7,
        SEMANTIC_PROTOCOL_V8,
        SEMANTIC_PROTOCOL_V9,
    ] {
        let offer = TransferProfileOfferV1::for_semantic_version(semantic_version).unwrap();
        let negotiated =
            negotiate_transfer_profiles_for_semantic_version(semantic_version, &offer, &offer)
                .unwrap();
        let profiles = V7TransferProfiles {
            negotiated,
            digest: [0; 32],
        };
        assert_eq!(
            BlobTransferMode::from_authenticated_profiles(semantic_version, Some(&profiles))
                .unwrap(),
            if semantic_version == SEMANTIC_PROTOCOL_V9 {
                BlobTransferMode::StreamV1
            } else {
                BlobTransferMode::Absent
            },
        );
        assert!(BlobTransferMode::from_authenticated_profiles(semantic_version, None).is_err());
    }
}

#[test]
fn public_blob_publish_is_native_profile5_sender_eligible() {
    // Mutation caught: routing the public Rust API through the removed
    // two-pass chunk depot creates a canonical publication with no native
    // pack, which the semantic-v9 sender must reject.
    let services = control_test_services([0xa4; 32]);
    let state = root("canonical-profile5-inventory");
    fs::create_dir_all(&state).expect("canonical inventory state");
    let store = Arc::new(
        Store::open_for_mission(
            state.join(STORE_FILE),
            services.member.mission_authority_id(),
        )
        .expect("canonical inventory store"),
    );
    let verifier = open_test_sealer(&services.member);
    let cache = Arc::new(AuthenticatedEventRouteCache::empty(&verifier));
    let mut node = SelectedBlobNode::from_runtime(
        services.member.clone(),
        Arc::clone(&store),
        verifier,
        store.control_head().expect("canonical control head"),
        cache,
        NodeCustodyClock::injected([0xd1; 16], 10, 0),
    )
    .expect("open public Blob publisher");
    let result = node
        .publish(
            crate::application::BlobPublishRequest {
                operation_key: b"runtime/native-public-publish".to_vec(),
                topic: services.topic.clone(),
                scope: services.scope.clone(),
                priority: Priority::Routine,
                media_type: Some("application/octet-stream".into()),
                schema_id: Vec::new(),
            },
            &mut std::io::Cursor::new(b"ordinary native profile-5 Blob".to_vec()),
        )
        .expect("publish through public native API");
    assert!(result.publication_id.is_some());
    drop(node);
    let mut verifier = open_test_sealer(&services.member);
    let policy = store.control_policy_snapshot().expect("canonical policy");
    let mut retained = Vec::new();
    store
        .visit_retained_blob_sources(Some(&policy), |source| retained.push(source.clone()))
        .expect("enumerate public native publication");
    assert_eq!(retained.len(), 1);
    assert!(matches!(
        retained[0].retention,
        BlobSourceRetention::Completed { .. }
    ));
    assert!(blob_projection_fits_profile5_bound(&retained[0].source));
    assert_eq!(retained[0].source.blob_id.as_bytes(), result.id.as_bytes());
    let publication = retained[0].source.transfer_id;
    store_blob_receive_fixture(&store, &services.topic, &services.scope);
    let peer_verifier = open_test_sealer(&services.other);
    let peer_interest = protected_blob_interest(store.as_ref(), &peer_verifier, true)
        .expect("canonical peer interest");
    let commitments = authenticated_peer_route_commitments(&services.member, &services.other);

    let selected = next_canonical_blob_publication(
        store.as_ref(),
        &policy,
        &mut verifier,
        services.other.identity(),
        &commitments,
        &peer_interest,
        EventDirection::ToSessionResponder,
    )
    .expect("canonical profile-5 inventory")
    .expect("canonical publication selected");
    assert_eq!(selected.source.publication(), publication);

    drop(store);
    fs::remove_dir_all(state).expect("canonical inventory cleanup");
}

#[test]
fn profile5_plan_local_interest_mismatch_declines_before_source() {
    // Mutation caught: acknowledging every structurally valid offer would
    // let an uninterested peer solicit the complete sealed SOURCE.
    let topic = Topic::new("imagery").unwrap();
    let scope = Scope::new("mission/interested").unwrap();
    let interest = BlobInterest::new(vec![BlobInterestSelector::new(
        topic.clone(),
        scope.clone(),
        7,
        [0x44; crate::frame::BLOB_CONTENT_PROOF_BYTES],
    )])
    .unwrap();
    let outside = BlobStreamSourceOfferV1 {
        transfer_id: [0x61; 32],
        topic,
        scope: Scope::new("mission/outside").unwrap(),
        key_epoch: 7,
        content_proof: [0x63; crate::frame::BLOB_CONTENT_PROOF_BYTES],
        source_len: 128,
        source_digest: [0x62; 32],
        finite: false,
    };

    assert!(!profile5_plan_matches_local_interest(&interest, &outside));
}

#[test]
fn profile5_sender_interest_and_route_denial_preserve_cursor() {
    // Mutation caught: selecting from durable inventory without the peer's
    // exact protected interest or route/content commitment discloses SOURCE
    // and can settle past work that peer never requested.
    let services = control_test_services([0xb8; 32]);
    let state = root("profile5-peer-denial");
    fs::create_dir_all(&state).expect("peer denial state");
    let store = Store::open_for_mission(
        state.join(STORE_FILE),
        services.member.mission_authority_id(),
    )
    .expect("peer denial store");
    let mut verifier = open_test_sealer(&services.member);
    let publication = publish_test_blob(
        &store,
        &mut verifier,
        &services.topic,
        &services.scope,
        1,
        b"withhold from uninterested or unauthorized peer",
    );
    let policy = store.control_policy_snapshot().unwrap();
    let mode = mutable_transfer_cursor_mode(EventDirection::ToSessionResponder);
    assert_eq!(
        store
            .mutable_transfer_cursor(
                services.other.identity(),
                MutableTransferCursorClass::BlobStream,
                mode,
            )
            .unwrap(),
        None
    );

    let uninterested = next_canonical_blob_publication(
        &store,
        &policy,
        &mut verifier,
        services.other.identity(),
        &[],
        &BlobInterest::empty(),
        EventDirection::ToSessionResponder,
    )
    .unwrap();
    assert!(uninterested.is_none());

    store_blob_receive_fixture(&store, &services.topic, &services.scope);
    let peer_verifier = open_test_sealer(&services.other);
    let interested = protected_blob_interest(&store, &peer_verifier, true).unwrap();
    let unauthorized = next_canonical_blob_publication(
        &store,
        &policy,
        &mut verifier,
        services.other.identity(),
        &[],
        &interested,
        EventDirection::ToSessionResponder,
    )
    .unwrap();
    assert!(unauthorized.is_none());
    assert!(store.get_blob(publication).unwrap().is_some());
    assert_eq!(
        store
            .mutable_transfer_cursor(
                services.other.identity(),
                MutableTransferCursorClass::BlobStream,
                mode,
            )
            .unwrap(),
        None
    );

    drop(store);
    fs::remove_dir_all(state).unwrap();
}

#[test]
fn cancelled_native_checkpoint_retains_writer_until_projection_finishes() {
    let services = control_test_services([0xb7; 32]);
    let state = root("native-checkpoint-cancel-ownership");
    fs::create_dir_all(&state).unwrap();
    let store = Arc::new(
        Store::open_for_mission(
            state.join(STORE_FILE),
            services.member.mission_authority_id(),
        )
        .unwrap(),
    );
    let policy = store.control_policy_snapshot().unwrap();
    let request = aster_redb_store::BlobUploadRequest {
        owner: aster_redb_store::BlobOperationOwner::new(
            services.member.identity(),
            aster_redb_store::BlobOperationKey::new(b"checkpoint/cancel".to_vec()).unwrap(),
        ),
        topic: services.topic.clone(),
        scope: services.scope.clone(),
        priority: Priority::Routine,
        ttl_ms: None,
        media_type: None,
        schema_id: Vec::new(),
        total_len: 1,
    };
    let (reservation, checkpoint) = store
        .reserve_blob_upload_with_policy(&policy, &request)
        .unwrap();
    let mut writer = store
        .open_blob_upload_writer(&reservation, &checkpoint)
        .unwrap();
    let durable = writer.checkpoint().unwrap();
    let sink = Arc::new(std::sync::Mutex::new((
        writer,
        Box::new(checkpoint.clone()),
        0,
    )));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        // Occupy the only blocking worker so projection is deterministically queued.
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        started_rx.await.unwrap();
        let (queued_tx, queued_rx) = tokio::sync::oneshot::channel();
        let task_store = Arc::clone(&store);
        let task_reservation = reservation.clone();
        let task_checkpoint = checkpoint.clone();
        let task_durable = durable.clone();
        let receiver = tokio::spawn(async move {
            let commit = blob_stream::spawn_native_profile5_checkpoint(
                sink,
                task_store,
                policy,
                task_reservation,
                Box::new(task_checkpoint),
                task_durable,
            );
            queued_tx.send(()).unwrap();
            commit.await
        });
        queued_rx.await.unwrap();
        receiver.abort();
        assert!(receiver.await.unwrap_err().is_cancelled());
        let duplicate = store.open_blob_upload_writer(&reservation, &checkpoint);
        // Always release the blocked worker, including on a failing assertion.
        let duplicate_rejected = duplicate.is_err();
        drop(duplicate);
        release_tx.send(()).unwrap();
        blocker.await.unwrap();
        tokio::task::spawn_blocking(|| ()).await.unwrap();
        assert!(
            duplicate_rejected,
            "cancelled receiver released the writer before its queued checkpoint"
        );
        let (_, restored) = store.resume_blob_upload(&request.owner).unwrap().unwrap();
        assert_eq!(restored.durable_pack_checkpoint(), Some(&durable));
        assert!(
            store
                .open_blob_upload_writer(&reservation, &restored)
                .is_ok()
        );
    });
    drop(store);
    fs::remove_dir_all(state).unwrap();
}

#[test]
fn finite_profile5_source_is_inventory_eligible_with_v9_custody_authority() {
    let services = control_test_services([0xa7; 32]);
    let state = root("canonical-profile5-finite-inventory");
    fs::create_dir_all(&state).expect("finite canonical inventory state");
    let store = Store::open_for_mission(
        state.join(STORE_FILE),
        services.member.mission_authority_id(),
    )
    .expect("finite canonical inventory store");
    let mut verifier = open_test_sealer(&services.member);
    let publication = publish_test_profile5_pack(
        &store,
        &mut verifier,
        &services.topic,
        &services.scope,
        1,
        b"finite canonical Blob awaiting profile-5 custody",
        Some(600_000),
    );
    assert!(store.get_blob(publication).unwrap().is_some());
    let policy = store.control_policy_snapshot().expect("finite policy");
    store_blob_receive_fixture(&store, &services.topic, &services.scope);
    let peer_verifier = open_test_sealer(&services.other);
    let peer_interest =
        protected_blob_interest(&store, &peer_verifier, true).expect("finite peer interest");
    let commitments = authenticated_peer_route_commitments(&services.member, &services.other);

    let selected = next_canonical_blob_publication(
        &store,
        &policy,
        &mut verifier,
        services.other.identity(),
        &commitments,
        &peer_interest,
        EventDirection::ToSessionResponder,
    )
    .expect("finite profile-5 inventory");
    let selected = selected.expect("finite source is profile-5 eligible");
    assert!(selected.source.is_finite());

    drop(store);
    fs::remove_dir_all(state).expect("finite canonical inventory cleanup");
}
