use super::*;

#[tokio::test]
async fn live_selected_event_actor_is_peerless_durable_and_closes_admission() {
    use crate::application::{
        ApplicationErrorKind, EventAcknowledgement, EventGapQuery, EventPollRequest,
        EventPublishOptions, EventQuery, EventSubscriptionRequest, EventSyncStatus,
        EventUnsubscribe, NumberedEventPublishRequest,
    };

    let state = root("live-selected-event-actor");
    let scope = Scope::new("test/runtime").expect("scope");
    let topic = Topic::new("opaque").expect("topic");
    let running = start_node(NodeConfig {
        state: state.clone(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: test_mission(),
        peers: Vec::new(),
        mutable_interests: Default::default(),
        sync_interval: Duration::from_millis(10),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start live selected Event actor");
    let selected = running.selected_events();
    assert_eq!(
        selected.status().await.expect("peerless status").sync,
        EventSyncStatus::Offline
    );

    let subscription = selected
        .subscribe(EventSubscriptionRequest {
            client: subscription_fixture_client(&selected).await,
            operation_key: b"runtime-live-subscription".to_vec(),
            topic: topic.clone(),
            scope: scope.clone(),
            include_descendant_scopes: false,
        })
        .await
        .expect("subscribe while live");
    let published = selected
        .publish_numbered(
            NumberedEventPublishRequest {
                client_id: subscription_fixture_client(&selected).await.client_id,
                session: subscription_fixture_client(&selected).await.session,
                sequence: aster_redb_store::EventOperationSequence::new(1).unwrap(),
                predecessor: None,
                topic: topic.clone(),
                scope: scope.clone(),
                priority: Priority::Priority,
                logical_key: b"runtime-live-key".to_vec(),
                payload: b"published while peerless".to_vec(),
                tombstone: false,
            },
            EventPublishOptions::durable(),
        )
        .await
        .expect("publish while live");
    let published = published.result.receipt;
    let published_id = crate::application::EventId::from_bytes(*published.semantic_id.as_bytes());
    let queried = selected
        .query(EventQuery {
            after_acceptance_marker: 0,
            limit: 8,
            topic: Some(topic.clone()),
            scope: Some(scope.clone()),
            ..EventQuery::default()
        })
        .await
        .expect("query while live");
    assert_eq!(queried.items.len(), 1);
    assert_eq!(queried.items[0].id, published_id);

    let delivered = selected
        .poll(EventPollRequest {
            client: subscription_fixture_client(&selected).await,
            subscription: subscription.id,
            delivery_limit: 8,
            scan_limit: 8,
        })
        .await
        .expect("poll while live");
    assert_eq!(delivered.deliveries.len(), 1);
    assert_eq!(delivered.deliveries[0].event.id, published_id);
    assert_eq!(delivered.deliveries[0].attempt, 1);
    assert_eq!(
        selected
            .acknowledge(
                subscription_fixture_client(&selected).await,
                subscription.id,
                published_id
            )
            .await
            .expect("acknowledge while live"),
        EventAcknowledgement::Acknowledged
    );
    assert!(
        selected
            .poll(EventPollRequest {
                client: subscription_fixture_client(&selected).await,
                subscription: subscription.id,
                delivery_limit: 8,
                scan_limit: 8,
            })
            .await
            .expect("poll after acknowledgement")
            .deliveries
            .is_empty()
    );

    let gaps = selected
        .gaps(EventGapQuery {
            publisher: selected.identity(),
            topic: topic.clone(),
            scope: scope.clone(),
            after_sequence: 0,
            scan_limit: 8,
        })
        .await
        .expect("authenticated gap projection");
    assert!(gaps.gaps.is_empty());
    assert_eq!(gaps.scanned_through_sequence, 1);
    assert!(!gaps.has_more);
    let beyond_high_water = selected
        .gaps(EventGapQuery {
            publisher: selected.identity(),
            topic,
            scope,
            after_sequence: 1 + 10,
            scan_limit: 8,
        })
        .await
        .expect("empty gap scan beyond high-water");
    assert!(beyond_high_water.gaps.is_empty());
    assert_eq!(beyond_high_water.scanned_through_sequence, 1 + 10);
    assert_eq!(
        selected
            .unsubscribe(
                subscription_fixture_client(&selected).await,
                subscription.id
            )
            .await
            .expect("unsubscribe while live"),
        EventUnsubscribe::Removed
    );
    assert_eq!(
        selected
            .unsubscribe(
                subscription_fixture_client(&selected).await,
                subscription.id
            )
            .await
            .expect("idempotent unsubscribe while live"),
        EventUnsubscribe::AlreadyAbsent
    );

    let retained = selected.clone();
    let receipt = running.shutdown().await.expect("graceful shutdown");
    assert_eq!(receipt.events, 1);
    assert_eq!(
        retained
            .status()
            .await
            .expect_err("closed actor rejects retained handle")
            .kind(),
        ApplicationErrorKind::StateUnavailable
    );
    fs::remove_dir_all(state).expect("cleanup live actor state");
}

#[tokio::test]
async fn higher_normal_peer_delivers_to_lower_receive_only_peer() {
    use crate::application::{EventPollRequest, EventPublishRequest, EventSubscriptionRequest};

    let test_root = root("higher-normal-to-lower-receive-only");
    let first_state = test_root.join("first");
    let second_state = test_root.join("second");
    fs::create_dir_all(&test_root).expect("contact-election test root");
    let first_carrier = {
        let identity = NodeIdentity::load_or_create(&first_state).expect("first carrier identity");
        let id = identity.id();
        drop(identity);
        id
    };
    let second_carrier = {
        let identity =
            NodeIdentity::load_or_create(&second_state).expect("second carrier identity");
        let id = identity.id();
        drop(identity);
        id
    };
    #[cfg(unix)]
    for state in [&first_state, &second_state] {
        fs::set_permissions(state, fs::Permissions::from_mode(0o700))
            .expect("owner-only contact-election state");
    }
    let mut missions = issue_missions(2);
    let first_mission = missions.remove(0);
    let second_mission = missions.remove(0);
    let (lower_state, lower_carrier, lower_mission, higher_state, higher_carrier, higher_mission) =
        if first_carrier < second_carrier {
            (
                first_state,
                first_carrier,
                first_mission,
                second_state,
                second_carrier,
                second_mission,
            )
        } else {
            (
                second_state,
                second_carrier,
                second_mission,
                first_state,
                first_carrier,
                first_mission,
            )
        };
    let lower_config = NodeConfig {
        state: lower_state,
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: lower_mission.credentials.clone(),
        peers: vec![MissionExpectedPeer {
            carrier: ExpectedPeer {
                id: higher_carrier,
                address: SocketAddr::from(([127, 0, 0, 1], 9)),
            },
            mission: higher_mission.identity,
        }],
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_millis(20),
        run_for: None,
        application: NodeApplication::Relay,
    };
    let receive_only =
        SelectedForwardingConfig::default().with_emission_policy(EventEmissionPolicy::ReceiveOnly);
    let lower = start_node_with_forwarding(lower_config, receive_only)
        .await
        .expect("start lower ReceiveOnly peer");
    let higher_config = NodeConfig {
        state: higher_state,
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: higher_mission.credentials,
        peers: vec![MissionExpectedPeer {
            carrier: ExpectedPeer {
                id: lower_carrier,
                address: running_ipv4(&lower),
            },
            mission: lower_mission.identity,
        }],
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_millis(20),
        run_for: None,
        application: NodeApplication::Relay,
    };
    let lower_events = lower.selected_events();
    let topic = Topic::new("opaque").expect("topic");
    let scope = Scope::new("test/runtime-contact").expect("scope");
    let subscription = lower_events
        .subscribe(EventSubscriptionRequest {
            client: subscription_fixture_client(&lower_events).await,
            operation_key: b"higher-normal-to-lower-receive-only".to_vec(),
            topic: topic.clone(),
            scope: scope.clone(),
            include_descendant_scopes: false,
        })
        .await
        .expect("subscribe lower ReceiveOnly peer");
    let higher = start_node(higher_config)
        .await
        .expect("start higher normal peer");
    let higher_events = higher.selected_events();
    let published = higher_events
        .publish(EventPublishRequest {
            operation_key: b"higher-normal-publication".to_vec(),
            predecessor: None,
            topic,
            scope,
            priority: Priority::Priority,
            logical_key: b"contact-election".to_vec(),
            payload: b"higher normal peer must fall back to initiation".to_vec(),
            tombstone: false,
        })
        .await
        .expect("publish on higher normal peer");

    timeout(Duration::from_secs(5), async {
        loop {
            let page = lower_events
                .poll(EventPollRequest {
                    client: subscription_fixture_client(&lower_events).await,
                    subscription: subscription.id,
                    delivery_limit: 8,
                    scan_limit: 8,
                })
                .await
                .expect("poll lower ReceiveOnly peer");
            if page
                .deliveries
                .iter()
                .any(|delivery| delivery.event.id == published.id)
            {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("higher normal peer must initiate after the preferred peer stays silent");
    timeout(Duration::from_secs(5), async {
        loop {
            let lower_status = lower_events.status().await.expect("lower contact status");
            let higher_status = higher_events.status().await.expect("higher contact status");
            if lower_status.authenticated_contacts > 0 && higher_status.authenticated_contacts > 0 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("fallback contact must complete on both peers");

    let (lower_receipt, higher_receipt) = tokio::join!(lower.shutdown(), higher.shutdown());
    assert!(lower_receipt.expect("lower shutdown").contacts > 0);
    assert!(higher_receipt.expect("higher shutdown").contacts > 0);
    fs::remove_dir_all(test_root).expect("contact-election cleanup");
}
