use super::*;

async fn finish_equal_difference(
    connection: &aster_iroh::Connection,
    mission: &mut HybridMissionSession,
    inventory: aster_profile::InventorySnapshot,
    interest: EventInterest,
) -> PeerReceipt {
    let limits = ReconciliationLimits::default();
    let mut receipt = PeerReceipt {
        peer: Some(connection.remote_id()),
        mission_peer: Some(mission.peer_observation().mission_id()),
        semantic_version: mission.semantic_version(),
        ..PeerReceipt::default()
    };
    let transfer_profiles = sync_transfer_profiles(connection, mission, &mut receipt)
        .await
        .expect("transfer-profile exchange");
    let control_inventory = InventorySnapshot::default();
    let semantic_v3 = mission.semantic_version() >= MIN_CUSTODY_SEMANTIC_VERSION;
    let mut remote_emission = None;
    let mut control_initiator =
        Initiator::new(&control_inventory, limits).expect("control initiator");
    let mut control_query = control_initiator.initiate().expect("control query");
    loop {
        let response_frame = request_mission_frame(
            connection,
            mission,
            Frame::ControlInventoryQuery(control_query),
            &mut receipt,
        )
        .await
        .expect("control inventory response");
        let response = match response_frame {
            Frame::ControlInventoryReplyV3 {
                bytes,
                policy,
                policy_revision,
            } if semantic_v3 => {
                observe_remote_emission_policy(&mut remote_emission, policy, policy_revision)
                    .expect("protected remote emission policy");
                bytes
            }
            Frame::ControlInventoryReply(bytes) if !semantic_v3 => bytes,
            _ => panic!("expected control inventory response for the negotiated semantic version"),
        };
        match control_initiator
            .reconcile_response(&response)
            .expect("control reconcile response")
        {
            InitiatorStep::Continue(next) => control_query = next,
            InitiatorStep::Complete(difference) => {
                assert!(difference.is_empty());
                break;
            }
        }
    }
    assert_eq!(
        request_mission_frame(
            connection,
            mission,
            Frame::ControlInventoryComplete,
            &mut receipt,
        )
        .await
        .expect("control inventory complete"),
        Frame::ControlInventoryCompleteAck
    );
    let mut control_reverse =
        Responder::new(&control_inventory, limits).expect("control reverse responder");
    loop {
        let wire_budget = exchange_wire_budget(&receipt).expect("control wire budget");
        let (complete, request_bytes, response_bytes) = respond_mission_frame(
            connection,
            mission,
            wire_budget,
            |frame, _, _mission| match frame {
                Frame::ControlDifferenceQuery(query) => Ok((
                    Frame::ControlDifferenceReply(control_reverse.reconcile_query(&query)?),
                    false,
                )),
                Frame::ControlDifferenceBound if control_reverse.rounds() > 0 => {
                    Ok((Frame::ControlDifferenceBoundAck, true))
                }
                _ => Err(NodeError::Protocol(
                    "test control reverse phase differs".into(),
                )),
            },
        )
        .await
        .expect("control reverse response");
        account(&mut receipt, request_bytes, response_bytes).expect("account control reverse");
        if complete {
            break;
        }
    }
    assert_eq!(
        request_mission_frame(connection, mission, Frame::ControlFinish, &mut receipt)
            .await
            .expect("control finish"),
        Frame::ControlFinished
    );

    if (MIN_EVENT_BRIDGE_SEMANTIC_VERSION..SEMANTIC_PROTOCOL_V7)
        .contains(&mission.semantic_version())
    {
        assert_eq!(
            request_mission_frame(
                connection,
                mission,
                Frame::BridgeHello { enabled: false },
                &mut receipt,
            )
            .await
            .expect("disabled bridge hello"),
            Frame::BridgeHelloAck { enabled: false }
        );
    }

    let interest_request = if semantic_v3 {
        let selector_revision = u64::try_from(interest.len()).expect("selector revision");
        Frame::EventInterestV3 {
            interest,
            selector_revision,
            policy: FrameEmissionPolicy::Normal,
            policy_revision: 1,
        }
    } else {
        Frame::EventInterest(interest)
    };
    let interest_response =
        request_mission_frame(connection, mission, interest_request, &mut receipt)
            .await
            .expect("protected interest response");
    match interest_response {
        Frame::EventInterestReplyV3 {
            interest,
            selector_revision,
            policy,
            policy_revision,
        } if semantic_v3 => {
            let mut observed = remote_emission;
            observe_remote_emission_policy(&mut observed, policy, policy_revision)
                .expect("stable remote emission policy");
            assert!(selector_revision >= u64::try_from(interest.len()).expect("selector count"));
            assert!(interest.is_empty());
        }
        Frame::EventInterestReply(interest) if !semantic_v3 => assert!(interest.is_empty()),
        _ => panic!("expected protected interest response for the negotiated semantic version"),
    }

    let direction = EventDirection::ToSessionResponder;
    let event_limits = selected_reconciliation_limits().expect("selected Event limits");
    let mut initiator = Initiator::new(&inventory, event_limits).expect("initiator");
    let mut query = initiator.initiate().expect("initial query");
    loop {
        let Frame::InventoryReply {
            direction: response_direction,
            bytes: response,
        } = request_mission_frame(
            connection,
            mission,
            Frame::InventoryQuery {
                direction,
                bytes: query,
            },
            &mut receipt,
        )
        .await
        .expect("inventory response")
        else {
            panic!("inventory response frame differs");
        };
        assert_eq!(response_direction, direction);
        match initiator
            .reconcile_response(&response)
            .expect("reconcile response")
        {
            InitiatorStep::Continue(next) => query = next,
            InitiatorStep::Complete(difference) => {
                assert!(difference.is_empty());
                break;
            }
        }
    }
    assert_eq!(
        request_mission_frame(
            connection,
            mission,
            Frame::InventoryComplete { direction },
            &mut receipt,
        )
        .await
        .expect("inventory complete"),
        Frame::InventoryCompleteAck { direction }
    );
    let mut reverse = Responder::new(&inventory, event_limits).expect("reverse responder");
    loop {
        let wire_budget = exchange_wire_budget(&receipt).expect("wire budget");
        let (complete, request_bytes, response_bytes) = respond_mission_frame(
            connection,
            mission,
            wire_budget,
            |frame, _, _mission| match frame {
                Frame::DifferenceQuery {
                    direction: request_direction,
                    bytes: query,
                } if request_direction == direction => Ok((
                    Frame::DifferenceReply {
                        direction,
                        bytes: reverse.reconcile_query(&query)?,
                    },
                    false,
                )),
                Frame::DifferenceBound {
                    direction: request_direction,
                } if request_direction == direction && reverse.rounds() > 0 => {
                    Ok((Frame::DifferenceBoundAck { direction }, true))
                }
                _ => Err(NodeError::Protocol("test reverse phase differs".into())),
            },
        )
        .await
        .expect("reverse response");
        account(&mut receipt, request_bytes, response_bytes).expect("account reverse");
        if complete {
            break;
        }
    }
    if let Some(profiles) = transfer_profiles {
        reconcile_equal_event_lane(
            connection,
            mission,
            inventory,
            EventDirection::ToSessionInitiator,
            &mut receipt,
        )
        .await;
        let local_plan = EventTurnPlanV1::Empty {
            direction: EventDirection::ToSessionResponder,
            transfer_profile_digest: profiles.digest,
            selected_profile: TransferProfileId::EventPagesV1,
            set_commitment: empty_set_commitment(),
        };
        let remote_plan =
            sync_event_turn_plans(connection, mission, &profiles, local_plan, &mut receipt)
                .await
                .expect("empty v7 Event plan exchange");
        assert_eq!(
            remote_plan,
            EventTurnPlanV1::Empty {
                direction: EventDirection::ToSessionInitiator,
                transfer_profile_digest: profiles.digest,
                selected_profile: TransferProfileId::EventPagesV1,
                set_commitment: empty_set_commitment(),
            }
        );
        connection
            .skip_uni_turn()
            .expect("skip empty outbound v7 turn");
        connection
            .skip_uni_turn()
            .expect("skip empty inbound v7 turn");
    }
    receipt
}

async fn reconcile_equal_event_lane(
    connection: &aster_iroh::Connection,
    mission: &mut HybridMissionSession,
    inventory: InventorySnapshot,
    direction: EventDirection,
    receipt: &mut PeerReceipt,
) {
    let limits = selected_reconciliation_limits().expect("selected Event limits");
    let mut initiator = Initiator::new(&inventory, limits).expect("lane initiator");
    let mut query = initiator.initiate().expect("lane initial query");
    loop {
        let Frame::InventoryReply {
            direction: response_direction,
            bytes: response,
        } = request_mission_frame(
            connection,
            mission,
            Frame::InventoryQuery {
                direction,
                bytes: query,
            },
            receipt,
        )
        .await
        .expect("lane inventory response")
        else {
            panic!("lane inventory response frame differs");
        };
        assert_eq!(response_direction, direction);
        match initiator
            .reconcile_response(&response)
            .expect("lane reconcile response")
        {
            InitiatorStep::Continue(next) => query = next,
            InitiatorStep::Complete(difference) => {
                assert!(
                    difference.is_empty(),
                    "directional reconciliation disclosed an unauthorized difference"
                );
                break;
            }
        }
    }
    assert_eq!(
        request_mission_frame(
            connection,
            mission,
            Frame::InventoryComplete { direction },
            receipt,
        )
        .await
        .expect("lane inventory complete"),
        Frame::InventoryCompleteAck { direction }
    );
    let mut reverse = Responder::new(&inventory, limits).expect("lane reverse responder");
    loop {
        let wire_budget = exchange_wire_budget(receipt).expect("lane wire budget");
        let (complete, request_bytes, response_bytes) = respond_mission_frame(
            connection,
            mission,
            wire_budget,
            |frame, _, _mission| match frame {
                Frame::DifferenceQuery {
                    direction: request_direction,
                    bytes: query,
                } if request_direction == direction => Ok((
                    Frame::DifferenceReply {
                        direction,
                        bytes: reverse.reconcile_query(&query)?,
                    },
                    false,
                )),
                Frame::DifferenceBound {
                    direction: request_direction,
                } if request_direction == direction && reverse.rounds() > 0 => {
                    Ok((Frame::DifferenceBoundAck { direction }, true))
                }
                _ => Err(NodeError::Protocol(
                    "test directional reverse phase differs".into(),
                )),
            },
        )
        .await
        .expect("lane reverse response");
        account(receipt, request_bytes, response_bytes).expect("account lane reverse");
        if complete {
            break;
        }
    }
}

async fn defer_empty_mutable_classes(
    _credentials: &UnprotectedReferenceMission,
    connection: &aster_iroh::Connection,
    mission: &mut HybridMissionSession,
    receipt: &mut PeerReceipt,
) {
    for &class in mutable_classes_for_semantic(mission.semantic_version()) {
        let request = Frame::MutableInterest {
            class,
            interest: EventInterest::empty(),
        };
        let expected = Frame::MutableInterestReply {
            class,
            interest: EventInterest::empty(),
        };
        assert_eq!(
            request_mission_frame(connection, mission, request, receipt)
                .await
                .expect("empty mutable interest exchange"),
            expected,
        );
        for direction in [
            EventDirection::ToSessionResponder,
            EventDirection::ToSessionInitiator,
        ] {
            assert_eq!(
                request_mission_frame(
                    connection,
                    mission,
                    Frame::MutableLaneDeferred { class, direction },
                    receipt,
                )
                .await
                .expect("empty mutable lane deferral"),
                Frame::MutableLaneDeferredAck { class, direction }
            );
        }
    }
    if mission.semantic_version() >= SEMANTIC_PROTOCOL_V9 {
        assert_eq!(
            request_mission_frame(
                connection,
                mission,
                Frame::BlobInterest(BlobInterest::empty()),
                receipt,
            )
            .await
            .expect("profile-5 Blob interest exchange"),
            Frame::BlobInterestReply(BlobInterest::empty()),
        );
        assert_eq!(
            request_mission_frame(
                connection,
                mission,
                Frame::BlobStreamPlan {
                    direction: EventDirection::ToSessionResponder,
                    attempt_nonce: None,
                    source: None,
                },
                receipt,
            )
            .await
            .expect("empty Blob stream plan exchange"),
            Frame::BlobStreamPlanAck {
                direction: EventDirection::ToSessionResponder,
                attempt_nonce: None,
            }
        );
        let wire_budget = exchange_wire_budget(receipt).expect("Blob stream wire budget");
        let (complete, request_bytes, response_bytes) = respond_mission_frame(
            connection,
            mission,
            wire_budget,
            |frame, _, _mission| match frame {
                Frame::BlobStreamPlan {
                    direction: EventDirection::ToSessionInitiator,
                    attempt_nonce: None,
                    source: None,
                } => Ok((
                    Frame::BlobStreamPlanAck {
                        direction: EventDirection::ToSessionInitiator,
                        attempt_nonce: None,
                    },
                    true,
                )),
                _ => Err(NodeError::Protocol(
                    "test empty Blob stream plan differs".into(),
                )),
            },
        )
        .await
        .expect("empty reverse Blob stream plan exchange");
        assert!(complete);
        account(receipt, request_bytes, response_bytes).expect("account empty Blob stream plan");
    }
}

async fn reject_hostile_transfer(frame: Frame, label: &str) {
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
    let server_root = root(&format!("hostile-{label}-server"));
    fs::create_dir_all(&server_root).expect("server root");
    let server_authority = ReferenceEnvelopeSealer::open(
        server_mission
            .credentials
            .fresh_bundle()
            .expect("server bundle"),
    )
    .expect("server sealer")
    .mission_authority_id();
    let server_store = Arc::new(
        Store::open_for_mission(server_root.join(STORE_FILE), server_authority)
            .expect("server store"),
    );
    let server_task = tokio::spawn({
        let server = server.clone();
        let server_store = server_store.clone();
        let credentials = server_mission.credentials.clone();
        let allowed = BTreeSet::from([client.id()]);
        let peer = MissionPeerBinding::new(client.id(), client_mission.identity);
        async move {
            let connection = server.accept(&allowed).await.expect("accept carrier");
            serve_connection(
                server_store,
                connection,
                credentials,
                peer,
                Arc::new(RwLock::new(())),
                MutableSourceInterests::default(),
            )
            .await
        }
    });

    let connection = client
        .connect(ExpectedPeer {
            id: server.id(),
            address: loopback(&server),
        })
        .await
        .expect("connect carrier");
    let mut mission = initiate_over_iroh(
        &connection,
        client_mission.credentials.fresh_bundle().expect("bundle"),
        MissionPeerBinding::new(server.id(), server_mission.identity),
    )
    .await
    .expect("mission handshake");
    let mut receipt = finish_equal_difference(
        &connection,
        &mut mission,
        aster_profile::InventorySnapshot::default(),
        EventInterest::empty(),
    )
    .await;
    let client_error = request_mission_frame(&connection, &mut mission, frame, &mut receipt)
        .await
        .expect_err("out-of-difference transfer must fail");
    assert!(
        matches!(client_error, NodeError::Carrier(_) | NodeError::Mission(_)),
        "unexpected client rejection: {client_error}"
    );
    let server_error = server_task
        .await
        .expect("server task")
        .expect_err("server must reject transfer");
    assert!(
        server_error
            .to_string()
            .contains("outside this authenticated contact's negotiated difference")
            || server_error
                .to_string()
                .contains("transfer crossed Event lanes")
            || server_error
                .to_string()
                .contains("mutable reconciliation preceded its class interest exchange"),
        "unexpected server rejection: {server_error}"
    );
    let stats = server_store.stats().expect("server stats");
    assert_eq!(stats.items, 0);
    assert_eq!(stats.acceptance_markers, 0);
    assert_eq!(server_store.event_count().expect("Event count"), 0);
    client.close().await;
    server.close().await;
    fs::remove_dir_all(server_root).expect("cleanup");
}

#[tokio::test]
async fn valid_mission_session_rejects_arbitrary_fetch_and_offer_after_reconciliation() {
    let shared = EventTransferId::new([0xe0; 32]);
    reject_hostile_transfer(
        Frame::Fetch {
            direction: EventDirection::ToSessionResponder,
            id: shared,
        },
        "fetch",
    )
    .await;
    reject_hostile_transfer(
        Frame::Offer {
            direction: EventDirection::ToSessionResponder,
            id: shared,
            bytes: b"shared".to_vec(),
        },
        "offer",
    )
    .await;
}

#[tokio::test]
async fn protected_interest_selects_only_beta_and_empty_means_receive_none() {
    let scope = Scope::new("test/interest-filter").expect("interest scope");
    let alpha = Topic::new("alpha").expect("alpha topic");
    let beta = Topic::new("beta").expect("beta topic");
    let access =
        ProvisioningAccess::member(scope.clone(), vec![1], vec![alpha.clone(), beta.clone()])
            .expect("two-topic access");
    let mut provisioner =
        ReferenceProvisioner::from_seed([0x94; 32]).expect("interest provisioner");
    let server_mission = UnprotectedReferenceMission::from_bytes(
        provisioner
            .issue_node(std::slice::from_ref(&access))
            .and_then(|bundle| bundle.to_bytes())
            .expect("server bundle"),
    )
    .expect("server mission");
    let beta_mission = UnprotectedReferenceMission::from_bytes(
        provisioner
            .issue_node(std::slice::from_ref(&access))
            .and_then(|bundle| bundle.to_bytes())
            .expect("beta receiver bundle"),
    )
    .expect("beta receiver mission");
    let empty_mission = UnprotectedReferenceMission::from_bytes(
        provisioner
            .issue_node(&[access])
            .and_then(|bundle| bundle.to_bytes())
            .expect("empty receiver bundle"),
    )
    .expect("empty receiver mission");
    let beta_peer = beta_mission.identity();
    let empty_peer = empty_mission.identity();
    let default_emission_generation = LiveEmissionPolicy::new(EventEmissionPolicy::Normal)
        .snapshot()
        .expect("default emission snapshot")
        .revision;

    let server_state = root("interest-filter-server");
    let beta_state = root("interest-filter-beta");
    let empty_state = root("interest-filter-empty");
    for state in [&server_state, &beta_state, &empty_state] {
        fs::create_dir_all(state).expect("interest test state");
    }
    let mut server_sealer = open_test_sealer(&server_mission);
    let authority = server_sealer.mission_authority_id();
    let server_store = Arc::new(
        Store::open_for_mission(server_state.join(STORE_FILE), authority).expect("server store"),
    );
    let beta_store = Arc::new(
        Store::open_for_mission(beta_state.join(STORE_FILE), authority)
            .expect("beta receiver store"),
    );
    let empty_store = Arc::new(
        Store::open_for_mission(empty_state.join(STORE_FILE), authority)
            .expect("empty receiver store"),
    );
    seed_test_event_subscription(
        &server_store,
        EventSubscriptionMode::Consume,
        &beta,
        &scope,
        b"server-receive-beta-baseline",
    );
    seed_test_event_subscription(
        &beta_store,
        EventSubscriptionMode::Consume,
        &beta,
        &scope,
        b"receive-beta-only",
    );

    let alpha_id = publish_test_epoch_one_event(
        &server_store,
        &mut server_sealer,
        &alpha,
        &scope,
        b"alpha-event",
    );
    let beta_id = publish_test_epoch_one_event(
        &server_store,
        &mut server_sealer,
        &beta,
        &scope,
        b"beta-event-1",
    );
    let beta_id_2 = publish_test_epoch_one_event(
        &server_store,
        &mut server_sealer,
        &beta,
        &scope,
        b"beta-event-2",
    );
    let beta_id_3 = publish_test_epoch_one_event(
        &server_store,
        &mut server_sealer,
        &beta,
        &scope,
        b"beta-event-3",
    );
    let server_policy = server_store
        .event_replication_policy_snapshot()
        .expect("server replication policy");
    let beta_interest = exact_event_interest(&beta, &scope);
    assert_eq!(
        transfer_inventory_for_receiver(
            &server_store,
            &server_policy,
            &mut server_sealer,
            &beta_interest,
            true,
        )
        .expect("beta-filtered inventory"),
        InventorySnapshot::new(
            [beta_id, beta_id_2, beta_id_3]
                .into_iter()
                .map(|id| id.reconciliation_item_id()),
        ),
    );
    assert!(
        transfer_inventory_for_receiver(
            &server_store,
            &server_policy,
            &mut server_sealer,
            &EventInterest::empty(),
            true,
        )
        .expect("empty inventory")
        .is_empty(),
        "empty interest must be receive-none rather than a wildcard"
    );

    let (beta_receipt, beta_server_receipt) = with_test_semantic_version(
        SEMANTIC_PROTOCOL_V8,
        Box::pin(contact_test_pair(
            server_store.clone(),
            server_mission.clone(),
            beta_store.clone(),
            beta_mission,
        )),
    )
    .await;
    assert_eq!(beta_receipt.fetched, 3);
    assert_eq!(beta_receipt.inserted, 3);
    assert_eq!(beta_server_receipt.offered, 3);
    assert_eq!(beta_server_receipt.event_uni_turns_sent, 1);
    assert_eq!(beta_server_receipt.event_pages_sent, 1);
    assert_eq!(beta_server_receipt.event_page_entries_sent, 3);
    assert_eq!(beta_server_receipt.receiptful_event_offers, 0);
    assert_eq!(beta_receipt.event_uni_turns_received, 1);
    assert_eq!(beta_receipt.event_pages_received, 1);
    assert_eq!(beta_receipt.event_page_entries_received, 3);
    assert_eq!(beta_receipt.event_page_inserts, 3);
    assert_eq!(beta_receipt.event_page_duplicates, 0);
    assert_eq!(beta_receipt.receiptful_event_offers, 0);
    assert_eq!(
        beta_server_receipt.event_page_bytes_sent,
        beta_receipt.event_page_bytes_received
    );
    assert!(beta_receipt.event_page_bytes_received > 0);
    let expected_last = beta_id_3;
    let attempt = server_store
        .event_page_attempt_cursor(beta_peer, Priority::Routine)
        .expect("sender Event attempt cursor")
        .expect("sender cursor advanced before header");
    assert_eq!(attempt.last_attempted(), *expected_last.as_bytes());
    assert_eq!(
        attempt.selector_generation(),
        beta_store
            .event_replication_policy_snapshot()
            .expect("beta selector generation")
            .selector_revision()
    );
    assert_eq!(attempt.emission_generation(), default_emission_generation);
    let selected_profiles = Some([
        TransferProfileId::EventPagesV1 as u16,
        TransferProfileId::LegacyV6 as u16,
        TransferProfileId::LegacyV6 as u16,
        0,
        TransferProfileId::LegacyV6 as u16,
    ]);
    assert_eq!(
        beta_server_receipt.negotiated_transfer_profiles,
        selected_profiles
    );
    assert_eq!(beta_receipt.negotiated_transfer_profiles, selected_profiles);
    assert_eq!(
        beta_server_receipt.transfer_profile_digest,
        beta_receipt.transfer_profile_digest
    );
    assert!(beta_receipt.transfer_profile_digest.is_some());
    for beta_id in [beta_id, beta_id_2, beta_id_3] {
        assert!(
            beta_store
                .get_event(beta_id)
                .expect("beta lookup")
                .is_some()
        );
    }
    assert!(
        beta_store
            .get_event(alpha_id)
            .expect("alpha exclusion lookup")
            .is_none(),
        "authorized but unsubscribed alpha crossed the beta receive lane"
    );
    assert_eq!(beta_store.event_count().expect("beta Event count"), 3);

    let (empty_receipt, empty_server_receipt) = with_test_semantic_version(
        SEMANTIC_PROTOCOL_V8,
        Box::pin(contact_test_pair(
            server_store.clone(),
            server_mission,
            empty_store.clone(),
            empty_mission,
        )),
    )
    .await;
    assert_eq!(empty_receipt.fetched, 0);
    assert_eq!(empty_receipt.inserted, 0);
    assert_eq!(empty_server_receipt.offered, 0);
    assert_eq!(empty_server_receipt.event_uni_turns_sent, 0);
    assert_eq!(empty_server_receipt.event_pages_sent, 0);
    assert_eq!(empty_receipt.event_uni_turns_received, 0);
    assert_eq!(empty_receipt.event_pages_received, 0);
    assert_eq!(empty_server_receipt.receiptful_event_offers, 0);
    assert_eq!(empty_receipt.receiptful_event_offers, 0);
    assert_eq!(
        server_store
            .event_page_attempt_cursor(empty_peer, Priority::Routine)
            .expect("empty peer attempt cursor"),
        None,
        "an empty schedule must not create attempt state"
    );
    assert_eq!(empty_store.event_count().expect("empty Event count"), 0);
    assert_eq!(
        empty_store
            .event_subscription_stats()
            .expect("empty subscription stats")
            .subscriptions,
        0
    );

    drop(server_store);
    drop(beta_store);
    drop(empty_store);
    for state in [server_state, beta_state, empty_state] {
        fs::remove_dir_all(state).expect("cleanup interest test state");
    }
}

#[tokio::test]
async fn authenticated_peer_without_scope_grant_learns_no_event_id_and_cannot_fetch() {
    let allowed_scope = Scope::new("test/route-acl/allowed").expect("allowed scope");
    let unrelated_scope = Scope::new("test/route-acl/unrelated").expect("unrelated scope");
    let topic = Topic::new("classified-event").expect("topic");
    let server_access =
        ProvisioningAccess::member(allowed_scope.clone(), vec![1], vec![topic.clone()])
            .expect("server access");
    let client_access = ProvisioningAccess::member(unrelated_scope, vec![1], vec![topic.clone()])
        .expect("client access");
    let mut provisioner =
        ReferenceProvisioner::from_seed([0x93; 32]).expect("route ACL provisioner");
    let server_mission = UnprotectedReferenceMission::from_bytes(
        provisioner
            .issue_node(&[server_access])
            .and_then(|bundle| bundle.to_bytes())
            .expect("server bundle"),
    )
    .expect("server mission");
    let client_mission = UnprotectedReferenceMission::from_bytes(
        provisioner
            .issue_node(&[client_access])
            .and_then(|bundle| bundle.to_bytes())
            .expect("client bundle"),
    )
    .expect("client mission");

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
    let server_root = root("route-acl-server");
    fs::create_dir_all(&server_root).expect("server root");
    let mut server_sealer =
        ReferenceEnvelopeSealer::open(server_mission.fresh_bundle().expect("fresh server bundle"))
            .expect("server sealer");
    let server_store = Arc::new(
        Store::open_for_mission(
            server_root.join(STORE_FILE),
            server_sealer.mission_authority_id(),
        )
        .expect("server store"),
    );
    let reservation = server_store
        .reserve_event(server_sealer.identity(), &topic, &allowed_scope)
        .expect("reserve hidden Event");
    let payload = b"hidden";
    let header = reservation
        .header(
            Priority::Routine,
            b"hidden".to_vec(),
            None,
            payload.len() as u64,
            false,
            1,
        )
        .expect("hidden header");
    let sealed = server_sealer
        .seal_event(&header, payload)
        .expect("seal hidden Event");
    let route = server_sealer
        .verify_event(&sealed.bytes)
        .expect("verify hidden route");
    let EventContentVerification::ContentVerified { event, .. } = server_sealer
        .verify_event_content(route, &sealed.bytes)
        .expect("verify hidden content")
    else {
        panic!("server member must open its hidden Event");
    };
    server_store
        .commit_reserved_event(&reservation, &event, &sealed.bytes)
        .expect("commit hidden Event");
    let hidden_id = EventTransferId::new(event.envelope_id());
    let matching_interest = exact_event_interest(&topic, &allowed_scope);

    let mut server_task = Some(tokio::spawn({
        let server = server.clone();
        let store = server_store.clone();
        let credentials = server_mission.clone();
        let allowed = BTreeSet::from([client.id()]);
        let peer = MissionPeerBinding::new(client.id(), client_mission.identity());
        async move {
            let connection = server.accept(&allowed).await.expect("accept carrier");
            serve_connection(
                store,
                connection,
                credentials,
                peer,
                Arc::new(RwLock::new(())),
                MutableSourceInterests::default(),
            )
            .await
        }
    }));

    let connection = client
        .connect(ExpectedPeer {
            id: server.id(),
            address: loopback(&server),
        })
        .await
        .expect("connect carrier");
    let mut mission = initiate_over_iroh(
        &connection,
        client_mission.fresh_bundle().expect("fresh client bundle"),
        MissionPeerBinding::new(server.id(), server_mission.identity()),
    )
    .await
    .expect("valid mission handshake");
    let mut receipt = finish_equal_difference(
        &connection,
        &mut mission,
        InventorySnapshot::default(),
        matching_interest.clone(),
    )
    .await;
    if mission.semantic_version() >= SEMANTIC_PROTOCOL_V7 {
        defer_empty_mutable_classes(&client_mission, &connection, &mut mission, &mut receipt).await;
        assert_eq!(
            request_mission_frame(
                &connection,
                &mut mission,
                Frame::BridgeHello { enabled: false },
                &mut receipt,
            )
            .await
            .expect("disabled v7 bridge hello"),
            Frame::BridgeHelloAck { enabled: false }
        );
        connection
            .finish_as_initiator()
            .await
            .expect("finish low-level profiled initiator");
        server_task
            .take()
            .expect("unconsumed server task")
            .await
            .expect("server task")
            .expect("profiled contact must finish without disclosing the hidden ID");
    } else if mission.semantic_version() >= MIN_CUSTODY_SEMANTIC_VERSION {
        finish_v3_event_lane(
            &connection,
            &mut mission,
            EventDirection::ToSessionResponder,
            0,
            &mut receipt,
        )
        .await
        .expect("finish empty responder receive lane");
    } else {
        assert_eq!(
            request_mission_frame(
                &connection,
                &mut mission,
                Frame::Finish {
                    direction: EventDirection::ToSessionResponder,
                },
                &mut receipt,
            )
            .await
            .expect("finish empty responder receive lane"),
            Frame::Finished {
                direction: EventDirection::ToSessionResponder,
            }
        );
    }
    if mission.semantic_version() < SEMANTIC_PROTOCOL_V7 {
        reconcile_equal_event_lane(
            &connection,
            &mut mission,
            InventorySnapshot::default(),
            EventDirection::ToSessionInitiator,
            &mut receipt,
        )
        .await;
        if mission.semantic_version() >= MIN_CUSTODY_SEMANTIC_VERSION {
            let wire_budget = exchange_wire_budget(&receipt).expect("v3 finish wire budget");
            let (complete, request_bytes, response_bytes) = respond_mission_frame(
                &connection,
                &mut mission,
                wire_budget,
                |frame, _, _mission| match frame {
                    Frame::FinishV3 {
                        direction: EventDirection::ToSessionInitiator,
                        remaining: 0,
                    } => Ok((
                        Frame::FinishedV3 {
                            direction: EventDirection::ToSessionInitiator,
                            remaining: 0,
                        },
                        true,
                    )),
                    other => Err(NodeError::Protocol(format!(
                        "out-of-scope v3 sender emitted an object-bearing frame: {other:?}"
                    ))),
                },
            )
            .await
            .expect("complete source-push lane without disclosure");
            assert!(complete);
            account(&mut receipt, request_bytes, response_bytes).expect("account v3 finish");
            defer_empty_mutable_classes(&client_mission, &connection, &mut mission, &mut receipt)
                .await;
            // This low-level client drives the protocol without
            // `sync_authenticated_session`, so it must perform the initiator's
            // completion handshake after consuming the final response.
            connection
                .finish_as_initiator()
                .await
                .expect("finish low-level initiator");
            server_task
                .take()
                .expect("unconsumed server task")
                .await
                .expect("server task")
                .expect("source-push contact must finish without disclosing the hidden ID");
        } else {
            let client_error = request_mission_frame(
                &connection,
                &mut mission,
                Frame::Fetch {
                    direction: EventDirection::ToSessionInitiator,
                    id: hidden_id,
                },
                &mut receipt,
            )
            .await
            .expect_err("out-of-scope hidden Event must not be fetchable");
            assert!(matches!(
                client_error,
                NodeError::Carrier(_) | NodeError::Mission(_)
            ));
            let server_error = server_task
                .take()
                .expect("unconsumed server task")
                .await
                .expect("server task")
                .expect_err("server must reject hidden fetch");
            assert!(
                server_error
                    .to_string()
                    .contains("outside this authenticated contact's negotiated difference"),
                "unexpected server rejection: {server_error}"
            );
        }
    }
    assert_eq!(server_store.event_count().expect("server Event count"), 1);
    client.close().await;
    server.close().await;
    seed_test_event_subscription(
        &server_store,
        EventSubscriptionMode::Consume,
        &topic,
        &allowed_scope,
        b"local-receiver-baseline",
    );
    let server_policy = server_store
        .event_replication_policy_snapshot()
        .expect("server replication policy");
    assert_eq!(
        transfer_inventory_for_receiver(
            &server_store,
            &server_policy,
            &mut server_sealer,
            &matching_interest,
            true,
        )
        .expect("local receiver baseline"),
        InventorySnapshot::new(vec![hidden_id.reconciliation_item_id()]),
        "receiver baseline must use the local current route grant, not the unrelated peer grant"
    );
    fs::remove_dir_all(server_root).expect("cleanup");
}

#[tokio::test]
async fn right_carrier_with_wrong_expected_mission_fails_before_inventory() {
    let mut issued = issue_missions(3);
    let client_mission = issued.remove(0);
    let server_mission = issued.remove(0);
    let wrong_expected_client = issued.remove(0);
    let (server_owner, server) = bind_owned_direct_test_endpoint().await;
    let (client_owner, client) = bind_owned_direct_test_endpoint().await;
    let server_root = root("wrong-mission-server");
    let client_root = root("wrong-mission-client");
    fs::create_dir_all(&server_root).expect("server root");
    fs::create_dir_all(&client_root).expect("client root");
    let server_authority = ReferenceEnvelopeSealer::open(
        server_mission
            .credentials
            .fresh_bundle()
            .expect("server bundle"),
    )
    .expect("server sealer")
    .mission_authority_id();
    let client_authority = ReferenceEnvelopeSealer::open(
        client_mission
            .credentials
            .fresh_bundle()
            .expect("client bundle"),
    )
    .expect("client sealer")
    .mission_authority_id();
    let server_store = Arc::new(
        Store::open_for_mission(server_root.join(STORE_FILE), server_authority)
            .expect("server store"),
    );
    let client_store = Arc::new(
        Store::open_for_mission(client_root.join(STORE_FILE), client_authority)
            .expect("client store"),
    );
    let server_task = tokio::spawn({
        let server = server.clone();
        let server_store = server_store.clone();
        let credentials = server_mission.credentials.clone();
        let allowed = BTreeSet::from([client.id()]);
        let wrong_binding = MissionPeerBinding::new(client.id(), wrong_expected_client.identity);
        async move {
            let connection = server.accept(&allowed).await.expect("accept carrier");
            serve_connection(
                server_store,
                connection,
                credentials,
                wrong_binding,
                Arc::new(RwLock::new(())),
                MutableSourceInterests::default(),
            )
            .await
        }
    });
    let client_error = sync_once(
        client_store.clone(),
        &client,
        client_mission.credentials,
        MissionExpectedPeer {
            carrier: ExpectedPeer {
                id: server.id(),
                address: port_loopback(&server),
            },
            mission: server_mission.identity,
        },
    )
    .await
    .expect_err("wrong expected mission must fail");
    assert!(
        matches!(client_error, NodeError::Carrier(_) | NodeError::Mission(_)),
        "unexpected client rejection: {client_error}"
    );
    let server_error = server_task
        .await
        .expect("server task")
        .expect_err("server must reject wrong mission identity");
    assert!(
        matches!(
            server_error,
            NodeError::Mission(MissionSessionError::MissionIdentityMismatch { .. })
        ),
        "unexpected server rejection: {server_error}"
    );
    assert_eq!(server_store.stats().expect("server stats").items, 0);
    assert_eq!(client_store.stats().expect("client stats").items, 0);
    client_owner
        .shutdown()
        .await
        .expect("client owner shutdown");
    server_owner
        .shutdown()
        .await
        .expect("server owner shutdown");
    fs::remove_dir_all(server_root).expect("server cleanup");
    fs::remove_dir_all(client_root).expect("client cleanup");
}
