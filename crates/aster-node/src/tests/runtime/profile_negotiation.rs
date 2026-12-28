use super::*;

#[tokio::test]
async fn blob_stream_rejects_authenticated_legacy_offer_before_inventory() {
    let mut issued = issue_missions(2);
    let client_mission = issued.remove(0);
    let server_mission = issued.remove(0);
    let server = Endpoint::bind(
        aster_iroh::SecretKey::generate(),
        EndpointConfig::direct("127.0.0.1:0".parse().expect("server address")),
    )
    .await
    .expect("server endpoint");
    let client = Endpoint::bind(
        aster_iroh::SecretKey::generate(),
        EndpointConfig::direct("127.0.0.1:0".parse().expect("client address")),
    )
    .await
    .expect("client endpoint");
    let client_id = client.id();
    let expected_client = MissionPeerBinding::new(client_id, client_mission.identity);
    let expected_server = MissionPeerBinding::new(server.id(), server_mission.identity);

    let server_task = tokio::spawn({
        let server = server.clone();
        let credentials = server_mission.credentials.clone();
        async move {
            let connection = server
                .accept(&BTreeSet::from([client_id]))
                .await
                .expect("accept carrier");
            let (mut mission, handshake) = respond_over_iroh_metered(
                &connection,
                credentials.fresh_bundle().expect("server bundle"),
                expected_client,
            )
            .await
            .expect("server handshake");
            let mut receipt = authenticated_receipt(
                &SelectedContact::from_iroh(connection.clone()),
                &mission,
                handshake,
            )
            .expect("server receipt");
            let _error = serve_transfer_profiles(&connection, &mut mission, &mut receipt)
                .await
                .expect_err("legacy Blob offer must fail");
            assert_eq!(
                receipt.offered + receipt.fetched + receipt.blob_ranges_fetched,
                0
            );
            connection.close();
        }
    });

    let connection = client
        .connect(ExpectedPeer {
            id: server.id(),
            address: loopback(&server),
        })
        .await
        .expect("connect carrier");
    let (mut mission, handshake) = initiate_over_iroh_metered(
        &connection,
        client_mission
            .credentials
            .fresh_bundle()
            .expect("client bundle"),
        expected_server,
    )
    .await
    .expect("client handshake");
    let mut receipt = authenticated_receipt(
        &SelectedContact::from_iroh(connection.clone()),
        &mission,
        handshake,
    )
    .expect("client receipt");
    assert_eq!(receipt.protected_frames, 0);
    // Historical offer is readable, but cannot select a Blob data path.
    let legacy = TransferProfileOfferV1::decode(&[
        1, 5, 0, 5, 1, 0, 1, 0, 4, 1, 0, 1, 0, 3, 1, 0, 1, 0, 2, 1, 0, 1, 0, 1, 1, 0, 1,
    ])
    .unwrap();
    if let Ok(response) = request_mission_frame(
        &connection,
        &mut mission,
        Frame::TransferProfileOffer(legacy.clone()),
        &mut receipt,
    )
    .await
    {
        let Frame::TransferProfileOffer(peer) = response else {
            panic!("profile exchange returned another grammar");
        };
        assert!(
            negotiate_transfer_profiles_for_semantic_version(SEMANTIC_PROTOCOL_V9, &legacy, &peer,)
                .is_err()
        );
    }
    server_task.await.unwrap();
    assert_eq!(
        receipt.offered + receipt.fetched + receipt.blob_ranges_fetched,
        0
    );
    client.close().await;
    server.close().await;
}

#[tokio::test]
async fn v7_profile_offer_is_first_protected_exchange_after_four_flight_handshake() {
    let mut issued = issue_missions(2);
    let client_mission = issued.remove(0);
    let server_mission = issued.remove(0);
    let server = Endpoint::bind(
        aster_iroh::SecretKey::generate(),
        EndpointConfig::direct("127.0.0.1:0".parse().expect("server address")),
    )
    .await
    .expect("server endpoint");
    let client = Endpoint::bind(
        aster_iroh::SecretKey::generate(),
        EndpointConfig::direct("127.0.0.1:0".parse().expect("client address")),
    )
    .await
    .expect("client endpoint");
    let client_id = client.id();
    let expected_client = MissionPeerBinding::new(client_id, client_mission.identity);
    let expected_server = MissionPeerBinding::new(server.id(), server_mission.identity);

    let server_task = tokio::spawn({
        let server = server.clone();
        let credentials = server_mission.credentials.clone();
        async move {
            let connection = server
                .accept(&BTreeSet::from([client_id]))
                .await
                .expect("accept carrier");
            let (mut mission, handshake) = respond_over_iroh_metered(
                &connection,
                credentials.fresh_bundle().expect("server bundle"),
                expected_client,
            )
            .await
            .expect("server handshake");
            let mut receipt = authenticated_receipt(
                &SelectedContact::from_iroh(connection.clone()),
                &mission,
                handshake,
            )
            .expect("server receipt");
            let profiles = serve_transfer_profiles(&connection, &mut mission, &mut receipt)
                .await
                .expect("serve profiles")
                .expect("semantic v7 profiles");
            let response_plan = EventTurnPlanV1::Empty {
                direction: EventDirection::ToSessionInitiator,
                transfer_profile_digest: profiles.digest,
                selected_profile: TransferProfileId::EventPagesV1,
                set_commitment: empty_set_commitment(),
            };
            let request_plan = serve_event_turn_plans(
                &connection,
                &mut mission,
                &profiles,
                response_plan.clone(),
                &mut receipt,
            )
            .await
            .expect("serve plans");
            (profiles, receipt, request_plan, response_plan)
        }
    });

    let connection = client
        .connect(ExpectedPeer {
            id: server.id(),
            address: loopback(&server),
        })
        .await
        .expect("connect carrier");
    let (mut mission, handshake) = initiate_over_iroh_metered(
        &connection,
        client_mission
            .credentials
            .fresh_bundle()
            .expect("client bundle"),
        expected_server,
    )
    .await
    .expect("client handshake");
    let mut receipt = authenticated_receipt(
        &SelectedContact::from_iroh(connection.clone()),
        &mission,
        handshake,
    )
    .expect("client receipt");
    assert_eq!(receipt.protected_frames, 0);
    let client_profiles = sync_transfer_profiles(&connection, &mut mission, &mut receipt)
        .await
        .expect("sync profiles")
        .expect("semantic v7 profiles");
    let request_plan = EventTurnPlanV1::Empty {
        direction: EventDirection::ToSessionResponder,
        transfer_profile_digest: client_profiles.digest,
        selected_profile: TransferProfileId::EventPagesV1,
        set_commitment: empty_set_commitment(),
    };
    let response_plan = sync_event_turn_plans(
        &connection,
        &mut mission,
        &client_profiles,
        request_plan.clone(),
        &mut receipt,
    )
    .await
    .expect("sync plans");
    let (server_profiles, server_receipt, server_request_plan, server_response_plan) =
        server_task.await.expect("server task");

    assert_eq!(client_profiles, server_profiles);
    assert_eq!(server_request_plan, request_plan);
    assert_eq!(response_plan, server_response_plan);
    assert_eq!(receipt.protected_frames, 4);
    assert_eq!(server_receipt.protected_frames, 4);
    assert_eq!(mission.semantic_version(), SEMANTIC_PROTOCOL_V9);
    client.close().await;
    server.close().await;
}

#[tokio::test]
async fn v9_profile_and_event_plan_are_identical_over_locator_contact() {
    // Break caught: the selected profile/Event control path reaches for an
    // Iroh-only API after the carrier-neutral mission handshake succeeds.
    let mut issued = issue_missions(2);
    let initiator = issued.remove(0);
    let responder = issued.remove(0);
    let initiator_id = initiator.identity;
    let responder_id = responder.identity;
    let initiator_bundle = initiator.credentials.fresh_bundle().unwrap();
    let responder_bundle = responder.credentials.fresh_bundle().unwrap();
    let (left_stream, right_stream) = duplex(113);
    let left = BleL2capContact::new(
        left_stream,
        TransientLocator::new(b"left-observed".to_vec()).unwrap(),
        2 * 1024 * 1024,
        Duration::from_secs(2),
    )
    .unwrap();
    let right = BleL2capContact::new(
        right_stream,
        TransientLocator::new(b"right-observed".to_vec()).unwrap(),
        2 * 1024 * 1024,
        Duration::from_secs(2),
    )
    .unwrap();
    let expected = |label: &[u8], mission_id| {
        crate::mission::MissionPeerExpectation::new(
            CarrierPeerEvidence::UnauthenticatedLocator {
                transient_locator: TransientLocator::new(label.to_vec()).unwrap(),
            },
            mission_id,
        )
    };

    let responder_task = tokio::spawn(async move {
        let (mut mission, handshake) = crate::mission::respond_over_contact_metered(
            &right,
            responder_bundle,
            expected(b"configured-initiator", initiator_id),
        )
        .await
        .unwrap();
        let mut receipt = PeerReceipt {
            mission_peer: Some(initiator_id),
            semantic_version: mission.semantic_version(),
            handshake_frames: handshake.frames,
            handshake_bytes: handshake.bytes,
            ..PeerReceipt::default()
        };
        let profiles = serve_transfer_profiles(&right, &mut mission, &mut receipt)
            .await
            .unwrap()
            .unwrap();
        let response_plan = EventTurnPlanV1::Empty {
            direction: EventDirection::ToSessionInitiator,
            transfer_profile_digest: profiles.digest,
            selected_profile: TransferProfileId::EventPagesV1,
            set_commitment: empty_set_commitment(),
        };
        let request_plan =
            serve_event_turn_plans(&right, &mut mission, &profiles, response_plan, &mut receipt)
                .await
                .unwrap();
        let wire_budget = exchange_wire_budget(&receipt).unwrap();
        let (complete, request_bytes, response_bytes) = respond_mission_frame(
            &right,
            &mut mission,
            wire_budget,
            |frame, _, _| match frame {
                Frame::EventInterest(interest) => Ok((Frame::EventInterestReply(interest), false)),
                _ => Err(NodeError::Protocol(
                    "locator Event exchange received another frame".into(),
                )),
            },
        )
        .await
        .unwrap();
        assert!(!complete);
        account(&mut receipt, request_bytes, response_bytes).unwrap();
        (profiles, request_plan, receipt)
    });

    let (mut mission, handshake) = crate::mission::initiate_over_contact_metered(
        &left,
        initiator_bundle,
        expected(b"configured-responder", responder_id),
    )
    .await
    .unwrap();
    let mut receipt = PeerReceipt {
        mission_peer: Some(responder_id),
        semantic_version: mission.semantic_version(),
        handshake_frames: handshake.frames,
        handshake_bytes: handshake.bytes,
        ..PeerReceipt::default()
    };
    let profiles = sync_transfer_profiles(&left, &mut mission, &mut receipt)
        .await
        .unwrap()
        .unwrap();
    let request_plan = EventTurnPlanV1::Empty {
        direction: EventDirection::ToSessionResponder,
        transfer_profile_digest: profiles.digest,
        selected_profile: TransferProfileId::EventPagesV1,
        set_commitment: empty_set_commitment(),
    };
    let response_plan = sync_event_turn_plans(
        &left,
        &mut mission,
        &profiles,
        request_plan.clone(),
        &mut receipt,
    )
    .await
    .unwrap();
    let event_interest = EventInterest::empty();
    let response = request_mission_frame(
        &left,
        &mut mission,
        Frame::EventInterest(event_interest.clone()),
        &mut receipt,
    )
    .await
    .unwrap();
    assert_eq!(response, Frame::EventInterestReply(event_interest));
    let (server_profiles, server_request_plan, server_receipt) = responder_task.await.unwrap();

    assert_eq!(profiles, server_profiles);
    assert_eq!(server_request_plan, request_plan);
    assert_eq!(
        response_plan,
        EventTurnPlanV1::Empty {
            direction: EventDirection::ToSessionInitiator,
            transfer_profile_digest: profiles.digest,
            selected_profile: TransferProfileId::EventPagesV1,
            set_commitment: empty_set_commitment(),
        }
    );
    assert_eq!(receipt.protected_frames, 6);
    assert_eq!(server_receipt.protected_frames, 6);
    assert_eq!(mission.semantic_version(), SEMANTIC_PROTOCOL_V9);
}

#[tokio::test]
async fn event_turn_adapter_preserves_frames_over_locator_contact() {
    // Break caught: EventPages negotiated successfully over an ordered
    // locator contact but the first page still reached for an Iroh-only
    // unidirectional stream.
    let mut issued = issue_missions(2);
    let initiator = issued.remove(0);
    let responder = issued.remove(0);
    let initiator_id = initiator.identity;
    let responder_id = responder.identity;
    let initiator_bundle = initiator.credentials.fresh_bundle().unwrap();
    let responder_bundle = responder.credentials.fresh_bundle().unwrap();
    let (left_stream, right_stream) = duplex(113);
    let left = SelectedContact::from_ordered(Arc::new(
        BleL2capContact::new(
            left_stream,
            TransientLocator::new(b"left-event-turn".to_vec()).unwrap(),
            16 * 1024,
            Duration::from_secs(2),
        )
        .unwrap(),
    ));
    let right = SelectedContact::from_ordered(Arc::new(
        BleL2capContact::new(
            right_stream,
            TransientLocator::new(b"right-event-turn".to_vec()).unwrap(),
            16 * 1024,
            Duration::from_secs(2),
        )
        .unwrap(),
    ));
    let expected = |label: &[u8], mission_id| {
        crate::mission::MissionPeerExpectation::new(
            CarrierPeerEvidence::UnauthenticatedLocator {
                transient_locator: TransientLocator::new(label.to_vec()).unwrap(),
            },
            mission_id,
        )
    };
    let direction = EventDirection::ToSessionResponder;
    let profile_digest = [0x44; 32];
    let scheduled = (0u8..128)
        .map(|byte| EventTransferId::new([byte; 32]))
        .collect::<Vec<_>>();
    let schedule_digest = schedule_digest(&scheduled);
    let frames = vec![
        Frame::ChangeTurnHeader(ChangeTurnHeaderV1 {
            direction,
            transfer_profile_digest: profile_digest,
            set_commitment: [0x55; 32],
            scheduled,
            schedule_digest,
        }),
        Frame::ChangeTurnFinished(ChangeTurnFinishedV1 {
            direction,
            transfer_profile_digest: profile_digest,
            set_commitment: [0x55; 32],
            schedule_digest,
            final_page_count: 0,
        }),
    ];
    let expected_plaintext = frames
        .iter()
        .map(|frame| {
            frame
                .encode_for_semantic_version(SEMANTIC_PROTOCOL_V9)
                .unwrap()
        })
        .collect::<Vec<_>>();

    let receiver = tokio::spawn(async move {
        let (mut mission, _) = crate::mission::respond_over_contact_metered(
            &right,
            responder_bundle,
            expected(b"configured-initiator", initiator_id),
        )
        .await
        .unwrap();
        let mut turn = open_selected_event_receive_turn(&right, 16 * 1024)
            .await
            .unwrap();
        let mut received = Vec::new();
        for _ in 0..2 {
            let protected = turn.read_frame().await.unwrap().unwrap();
            let plaintext = mission
                .open_profiled_application_frame(
                    profile_digest,
                    LaneId::Event,
                    TransferProfileId::EventPagesV1,
                    direction,
                    &protected,
                )
                .unwrap();
            Frame::decode_for_semantic_version(&plaintext, mission.semantic_version()).unwrap();
            received.push(plaintext);
        }
        turn.require_terminal_end().await.unwrap();
        received
    });

    let (mut mission, handshake) = crate::mission::initiate_over_contact_metered(
        &left,
        initiator_bundle,
        expected(b"configured-responder", responder_id),
    )
    .await
    .unwrap();
    let receipt = authenticated_receipt(&left, &mission, handshake).unwrap();
    assert_eq!(receipt.peer, None);
    assert_eq!(receipt.mission_peer, Some(responder_id));
    assert_eq!(receipt.carrier_path, None);
    assert_eq!(receipt.handshake_frames, 4);
    assert_eq!(receipt.semantic_version, SEMANTIC_PROTOCOL_V9);
    let completed = complete_peer_contact(
        &left,
        receipt.clone(),
        ContactEventPolicy {
            control_head: None,
            selector_generation: 0,
        },
    );
    assert_eq!(completed.carrier_path, None);
    assert_eq!(completed.carrier_path_transitions, 0);
    assert_eq!(selected_event_max_frame_bytes(&left), 16 * 1024);
    let mut turn = open_selected_event_send_turn(&left, 16 * 1024)
        .await
        .unwrap();
    for frame in &frames {
        let plaintext = frame
            .encode_for_semantic_version(mission.semantic_version())
            .unwrap();
        let protected = mission
            .seal_profiled_application_frame(
                profile_digest,
                LaneId::Event,
                TransferProfileId::EventPagesV1,
                direction,
                &plaintext,
            )
            .unwrap();
        turn.write_frame_checked(&protected, || Ok(()))
            .await
            .unwrap();
    }
    turn.finish().await.unwrap();

    assert_eq!(receiver.await.unwrap(), expected_plaintext);
}
