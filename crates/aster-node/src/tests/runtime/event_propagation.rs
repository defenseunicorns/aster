use super::*;

async fn seed_peerless_consume_subscription(
    state: PathBuf,
    mission: UnprotectedReferenceMission,
    topic: Topic,
    scope: Scope,
    operation_key: &[u8],
) -> crate::application::EventSubscriptionId {
    let node = start_node(NodeConfig {
        state,
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission,
        peers: Vec::new(),
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start peerless subscription node");
    let subscription = node
        .selected_events()
        .subscribe(crate::application::EventSubscriptionRequest {
            client: subscription_fixture_client(&node.selected_events()).await,
            operation_key: operation_key.to_vec(),
            topic,
            scope,
            include_descendant_scopes: false,
        })
        .await
        .expect("seed peerless subscription");
    node.shutdown()
        .await
        .expect("shutdown peerless subscription node");
    subscription.id
}

async fn wait_for_event_delivery(
    events: &crate::application::SelectedEventHandle,
    subscription: crate::application::EventSubscriptionId,
    event: crate::application::EventId,
    label: &str,
) {
    timeout(Duration::from_secs(5), async {
        loop {
            let page = events
                .poll(crate::application::EventPollRequest {
                    client: subscription_fixture_client(events).await,
                    subscription,
                    delivery_limit: 8,
                    scan_limit: 8,
                })
                .await
                .expect("poll propagated Event");
            if page
                .deliveries
                .iter()
                .any(|delivery| delivery.event.id == event)
            {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{label} propagation deadline"));
}

async fn assert_contact_activity_quiesces(nodes: &[&RunningNode], label: &str) {
    timeout(Duration::from_secs(5), async {
        loop {
            if nodes
                .iter()
                .all(|node| node.contact_activity_snapshot().active == 0)
            {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{label} retained an active contact after convergence"));
    let before = nodes
        .iter()
        .map(|node| node.contact_activity_snapshot())
        .collect::<Vec<_>>();
    assert!(
        before.iter().all(|snapshot| snapshot.launched > 0),
        "{label} did not observe each actor launch a contact"
    );
    assert!(
        before
            .iter()
            .all(|snapshot| snapshot.completed == snapshot.launched),
        "{label} reached apparent quiescence without every launched contact terminating"
    );
    assert!(
        before
            .iter()
            .all(|snapshot| snapshot.failed <= snapshot.completed),
        "{label} observed more failed contacts than terminal contacts"
    );
    sleep(MIN_NON_PREFERRED_CONTACT_FALLBACK_DELAY + Duration::from_millis(250)).await;
    let after = nodes
        .iter()
        .map(|node| node.contact_activity_snapshot())
        .collect::<Vec<_>>();
    assert_eq!(
        after, before,
        "{label} launched or failed a duplicate contact"
    );
    assert!(
        after.iter().all(|snapshot| snapshot.active == 0),
        "{label} left an in-flight contact for shutdown to mask"
    );
}

async fn assert_newly_published_event_wakes_idle_peer_sync(source_is_higher: bool) {
    use crate::application::{EventPollRequest, EventPublishRequest, EventSubscriptionRequest};

    let test_root = root(if source_is_higher {
        "new-event-wakes-idle-peer-sync-higher"
    } else {
        "new-event-wakes-idle-peer-sync-lower"
    });
    let first_state = test_root.join("first");
    let second_state = test_root.join("second");
    fs::create_dir_all(&test_root).expect("event wake test root");
    let first_carrier = {
        let identity =
            NodeIdentity::load_or_create(&first_state).expect("first event wake carrier identity");
        let id = identity.id();
        drop(identity);
        id
    };
    let second_carrier = {
        let identity = NodeIdentity::load_or_create(&second_state)
            .expect("second event wake carrier identity");
        let id = identity.id();
        drop(identity);
        id
    };
    #[cfg(unix)]
    for state in [&first_state, &second_state] {
        fs::set_permissions(state, fs::Permissions::from_mode(0o700))
            .expect("owner-only event wake state");
    }
    let mut missions = issue_missions(2);
    let first_mission = missions.remove(0);
    let second_mission = missions.remove(0);
    let (
        source_state,
        source_carrier,
        source_mission,
        receiver_state,
        receiver_carrier,
        receiver_mission,
    ) = if (first_carrier > second_carrier) == source_is_higher {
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
    let topic = Topic::new("opaque").expect("event wake topic");
    let scope = Scope::new("test/runtime-contact").expect("event wake scope");

    let receiver_offline = start_node(NodeConfig {
        state: receiver_state.clone(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: receiver_mission.credentials.clone(),
        peers: Vec::new(),
        mutable_interests: Default::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start offline event wake receiver");
    let subscription = receiver_offline
        .selected_events()
        .subscribe(EventSubscriptionRequest {
            client: subscription_fixture_client(&receiver_offline.selected_events()).await,
            operation_key: b"event-wake-subscription".to_vec(),
            topic: topic.clone(),
            scope: scope.clone(),
            include_descendant_scopes: false,
        })
        .await
        .expect("create event wake subscription");
    receiver_offline
        .shutdown()
        .await
        .expect("stop offline event wake receiver");

    let source_config = NodeConfig {
        state: source_state,
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: source_mission.credentials,
        peers: vec![MissionExpectedPeer {
            carrier: ExpectedPeer {
                id: receiver_carrier,
                address: SocketAddr::from(([127, 0, 0, 1], 9)),
            },
            mission: receiver_mission.identity,
        }],
        mutable_interests: Default::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    };
    let receiver_config = NodeConfig {
        state: receiver_state,
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: receiver_mission.credentials,
        peers: vec![MissionExpectedPeer {
            carrier: ExpectedPeer {
                id: source_carrier,
                address: SocketAddr::from(([127, 0, 0, 1], 9)),
            },
            mission: source_mission.identity,
        }],
        mutable_interests: Default::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    };
    let (source, receiver) = start_test_pair(
        source_config,
        receiver_config,
        source_carrier,
        receiver_carrier,
    )
    .await;
    let source_events = source.selected_events();
    let receiver_events = receiver.selected_events();

    timeout(Duration::from_secs(5), async {
        loop {
            let source_status = source_events.status().await.expect("source status");
            let receiver_status = receiver_events.status().await.expect("receiver status");
            if source_status.authenticated_contacts > 0
                && receiver_status.authenticated_contacts > 0
            {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("initial empty event contact");

    let published = source_events
        .publish(EventPublishRequest {
            operation_key: b"event-wake-publication".to_vec(),
            predecessor: None,
            topic,
            scope,
            priority: Priority::Priority,
            logical_key: b"event-wake-key".to_vec(),
            payload: b"wake idle peer synchronization".to_vec(),
            tombstone: false,
        })
        .await
        .expect("publish event after empty contact");
    assert!(published.inserted);

    timeout(Duration::from_secs(5), async {
        loop {
            let page = receiver_events
                .poll(EventPollRequest {
                    client: subscription_fixture_client(&receiver_events).await,
                    subscription: subscription.id,
                    delivery_limit: 8,
                    scan_limit: 8,
                })
                .await
                .expect("poll event wake receiver");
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
    .expect("new Event must sync before the next periodic tick");

    let (source_receipt, receiver_receipt) = tokio::join!(source.shutdown(), receiver.shutdown());
    assert!(source_receipt.expect("source shutdown").contacts > 0);
    assert_eq!(receiver_receipt.expect("receiver shutdown").events, 1);
    fs::remove_dir_all(test_root).expect("event wake test cleanup");
}

#[tokio::test]
async fn newly_published_event_on_lower_identity_wakes_idle_peer_sync() {
    assert_newly_published_event_wakes_idle_peer_sync(false).await;
}

#[tokio::test]
async fn newly_published_event_on_higher_identity_wakes_idle_peer_sync() {
    assert_newly_published_event_wakes_idle_peer_sync(true).await;
}

#[tokio::test]
async fn newly_published_event_propagates_inbound_at_middle_node() {
    // Break caught: B receives A's Event on an inbound contact after its
    // empty B→C contact has quiesced. Without a task-local insertion signal
    // carried through inbound terminal handling, C waits for the 60-second
    // periodic tick instead of receiving within five seconds.
    let test_root = root("new-event-three-node-inbound-middle");
    fs::create_dir_all(&test_root).expect("three-node inbound root");
    let mut carriers = (0..3)
        .map(|index| {
            let state = test_root.join(format!("carrier-{index}"));
            let id = NodeIdentity::load_or_create(&state)
                .expect("three-node inbound carrier")
                .id();
            #[cfg(unix)]
            fs::set_permissions(&state, fs::Permissions::from_mode(0o700))
                .expect("owner-only three-node inbound state");
            (id, state)
        })
        .collect::<Vec<_>>();
    carriers.sort_by_key(|(id, _)| *id);
    let (a_carrier, a_state) = carriers.remove(0);
    let (b_carrier, b_state) = carriers.remove(0);
    let (c_carrier, c_state) = carriers.remove(0);
    assert!(a_carrier < b_carrier && b_carrier < c_carrier);
    let mut missions = issue_missions(3);
    let a_mission = missions.remove(0);
    let b_mission = missions.remove(0);
    let c_mission = missions.remove(0);
    let topic = Topic::new("opaque").expect("three-node inbound topic");
    let scope = Scope::new("test/runtime-contact").expect("three-node inbound scope");
    let _b_subscription = seed_peerless_consume_subscription(
        b_state.clone(),
        b_mission.credentials.clone(),
        topic.clone(),
        scope.clone(),
        b"three-node-inbound-b",
    )
    .await;
    let c_subscription = seed_peerless_consume_subscription(
        c_state.clone(),
        c_mission.credentials.clone(),
        topic.clone(),
        scope.clone(),
        b"three-node-inbound-c",
    )
    .await;

    let c = start_node(NodeConfig {
        state: c_state,
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: c_mission.credentials,
        peers: vec![MissionExpectedPeer {
            carrier: ExpectedPeer {
                id: b_carrier,
                address: SocketAddr::from(([127, 0, 0, 1], 9)),
            },
            mission: b_mission.identity,
        }],
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start passive C");
    let c_address = running_ipv4(&c);
    let c_events = c.selected_events();
    let b = start_node(NodeConfig {
        state: b_state,
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: b_mission.credentials,
        peers: vec![
            MissionExpectedPeer {
                carrier: ExpectedPeer {
                    id: a_carrier,
                    address: SocketAddr::from(([127, 0, 0, 1], 9)),
                },
                mission: a_mission.identity,
            },
            MissionExpectedPeer {
                carrier: ExpectedPeer {
                    id: c_carrier,
                    address: c_address,
                },
                mission: c_mission.identity,
            },
        ],
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start middle B");
    let b_address = running_ipv4(&b);
    let b_events = b.selected_events();
    wait_for_authenticated_contacts(&b_events, 1, "initial B to C").await;
    wait_for_authenticated_contacts(&c_events, 1, "initial C from B").await;

    let a = start_node(NodeConfig {
        state: a_state,
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: a_mission.credentials,
        peers: vec![MissionExpectedPeer {
            carrier: ExpectedPeer {
                id: b_carrier,
                address: b_address,
            },
            mission: b_mission.identity,
        }],
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start source A");
    let a_events = a.selected_events();
    wait_for_authenticated_contacts(&a_events, 1, "initial A to B").await;
    wait_for_authenticated_contacts(&b_events, 2, "initial B from A").await;
    let published = a_events
        .publish(crate::application::EventPublishRequest {
            operation_key: b"three-node-inbound-publication".to_vec(),
            predecessor: None,
            topic,
            scope,
            priority: Priority::Priority,
            logical_key: b"three-node-inbound".to_vec(),
            payload: b"inbound insertion must wake onward contact".to_vec(),
            tombstone: false,
        })
        .await
        .expect("publish three-node inbound Event");
    assert!(published.inserted);
    wait_for_event_delivery(
        &c_events,
        c_subscription,
        published.id,
        "inbound-at-B A to B to C",
    )
    .await;
    assert_contact_activity_quiesces(&[&a, &b, &c], "inbound topology").await;

    let (a_receipt, b_receipt, c_receipt) = tokio::join!(a.shutdown(), b.shutdown(), c.shutdown());
    assert!(a_receipt.expect("A shutdown").contacts > 0);
    assert!(b_receipt.expect("B shutdown").contacts >= 3);
    assert!(c_receipt.expect("C shutdown").contacts > 0);
    fs::remove_dir_all(test_root).expect("three-node inbound cleanup");
}

#[tokio::test]
async fn newly_published_event_propagates_outbound_at_middle_node() {
    // Break caught: B receives A's preseeded Event on B's outbound contact.
    // C is lower-ID and ReceiveOnly, so only B's insertion-triggered forced
    // contact can deliver before the 60-second periodic/fallback cadence.
    let test_root = root("new-event-three-node-outbound-middle");
    fs::create_dir_all(&test_root).expect("three-node outbound root");
    let mut carriers = (0..3)
        .map(|index| {
            let state = test_root.join(format!("carrier-{index}"));
            let id = NodeIdentity::load_or_create(&state)
                .expect("three-node outbound carrier")
                .id();
            #[cfg(unix)]
            fs::set_permissions(&state, fs::Permissions::from_mode(0o700))
                .expect("owner-only three-node outbound state");
            (id, state)
        })
        .collect::<Vec<_>>();
    carriers.sort_by_key(|(id, _)| *id);
    let (c_carrier, c_state) = carriers.remove(0);
    let (b_carrier, b_state) = carriers.remove(0);
    let (a_carrier, a_state) = carriers.remove(0);
    assert!(c_carrier < b_carrier && b_carrier < a_carrier);
    let mut missions = issue_missions(3);
    let c_mission = missions.remove(0);
    let b_mission = missions.remove(0);
    let a_mission = missions.remove(0);
    let topic = Topic::new("opaque").expect("three-node outbound topic");
    let scope = Scope::new("test/runtime-contact").expect("three-node outbound scope");
    let _b_subscription = seed_peerless_consume_subscription(
        b_state.clone(),
        b_mission.credentials.clone(),
        topic.clone(),
        scope.clone(),
        b"three-node-outbound-b",
    )
    .await;
    let c_subscription = seed_peerless_consume_subscription(
        c_state.clone(),
        c_mission.credentials.clone(),
        topic.clone(),
        scope.clone(),
        b"three-node-outbound-c",
    )
    .await;
    let peerless_a = start_node(NodeConfig {
        state: a_state.clone(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: a_mission.credentials.clone(),
        peers: Vec::new(),
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start peerless A");
    use crate::publication_journal::{Backend, Intent, Journal};
    let path = a_state.join("source-publication.redb");
    Journal::initialize(&path, b"three-node-source-fixture").unwrap();
    let events = peerless_a.selected_events();
    let mut journal = Journal::open(&path, b"three-node-source-fixture").unwrap();
    let mut backend = Backend::Live(&events);
    journal.recover(&mut backend).await.unwrap();
    let published = journal
        .publish_metadata(
            &mut backend,
            Intent {
                predecessor: None,
                topic: topic.as_str().to_owned(),
                scope: scope.as_str().to_owned(),
                priority: Priority::Priority as u8,
                logical_key: b"three-node-outbound".to_vec(),
                payload: b"outbound insertion must wake onward contact".to_vec(),
                tombstone: false,
                ttl_ms: None,
            },
        )
        .await
        .unwrap();
    journal.acknowledge(&mut backend).await.unwrap();
    drop(journal);
    assert!(published.inserted);
    peerless_a.shutdown().await.expect("shutdown peerless A");

    let a = start_node(NodeConfig {
        state: a_state,
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: a_mission.credentials,
        peers: vec![MissionExpectedPeer {
            carrier: ExpectedPeer {
                id: b_carrier,
                address: SocketAddr::from(([127, 0, 0, 1], 9)),
            },
            mission: b_mission.identity,
        }],
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start passive A");
    let a_address = running_ipv4(&a);
    let a_events = a.selected_events();
    let receive_only =
        SelectedForwardingConfig::default().with_emission_policy(EventEmissionPolicy::ReceiveOnly);
    let c = start_node_with_forwarding(
        NodeConfig {
            state: c_state,
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: c_mission.credentials,
            peers: vec![MissionExpectedPeer {
                carrier: ExpectedPeer {
                    id: b_carrier,
                    address: SocketAddr::from(([127, 0, 0, 1], 9)),
                },
                mission: b_mission.identity,
            }],
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        receive_only,
    )
    .await
    .expect("start ReceiveOnly C");
    let c_address = running_ipv4(&c);
    let c_events = c.selected_events();
    let b = start_node(NodeConfig {
        state: b_state,
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: b_mission.credentials,
        peers: vec![
            MissionExpectedPeer {
                carrier: ExpectedPeer {
                    id: a_carrier,
                    address: a_address,
                },
                mission: a_mission.identity,
            },
            MissionExpectedPeer {
                carrier: ExpectedPeer {
                    id: c_carrier,
                    address: c_address,
                },
                mission: c_mission.identity,
            },
        ],
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start middle B");
    let b_events = b.selected_events();
    wait_for_event_delivery(
        &c_events,
        c_subscription,
        published.id,
        "outbound-at-B A to B to C",
    )
    .await;
    wait_for_authenticated_contacts(&a_events, 1, "A from B").await;
    wait_for_authenticated_contacts(&b_events, 2, "B to A and C").await;
    wait_for_authenticated_contacts(&c_events, 1, "C from B").await;
    assert_contact_activity_quiesces(&[&a, &b, &c], "outbound topology").await;

    let (a_receipt, b_receipt, c_receipt) = tokio::join!(a.shutdown(), b.shutdown(), c.shutdown());
    assert!(a_receipt.expect("A shutdown").contacts > 0);
    assert!(b_receipt.expect("B shutdown").contacts >= 2);
    assert!(c_receipt.expect("C shutdown").contacts > 0);
    fs::remove_dir_all(test_root).expect("three-node outbound cleanup");
}
