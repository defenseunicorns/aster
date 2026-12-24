use super::*;

#[tokio::test]
#[should_panic(expected = "Event page test target entries must be within 1..=256")]
async fn event_page_test_target_rejects_zero() {
    with_test_contact_hooks(
        None,
        vec![TestCustodyPreopenRace::EventPageTargetEntries(0)],
        async { event_page_sender_target_entries() },
    )
    .await;
}

#[tokio::test]
#[should_panic(expected = "Event page test target entries must be within 1..=256")]
async fn event_page_test_target_rejects_above_production_target() {
    assert_eq!(EVENT_PAGE_SENDER_TARGET_ENTRIES, 256);
    with_test_contact_hooks(
        None,
        vec![TestCustodyPreopenRace::EventPageTargetEntries(
            EVENT_PAGE_SENDER_TARGET_ENTRIES + 1,
        )],
        async { event_page_sender_target_entries() },
    )
    .await;
}

fn seal_current_stack_boundary_event(
    reservation: &aster_redb_store::EventReservation,
    sealer: &mut ReferenceEnvelopeSealer,
    payload_size: usize,
) -> (Vec<u8>, Vec<u8>) {
    let payload = vec![0x52; payload_size];
    let header = reservation
        .header(
            Priority::Routine,
            b"serialization-boundary".to_vec(),
            None,
            payload_size as u64,
            false,
            1,
        )
        .expect("current-stack boundary header");
    let sealed = sealer
        .seal_event(&header, &payload)
        .expect("seal current-stack boundary Event");
    (sealed.bytes, payload)
}

fn assert_current_stack_event_serialization_boundary() {
    let services = control_test_services([0xd7; 32]);
    for (index, mission) in [services.member, services.other].into_iter().enumerate() {
        let state = root(&format!("current-stack-boundary-{index}"));
        fs::create_dir_all(&state).expect("current-stack boundary state");
        let store = Store::open_for_mission(state.join(STORE_FILE), mission.mission_authority_id())
            .expect("current-stack boundary store");
        let reservation = store
            .reserve_event(mission.identity(), &services.topic, &services.scope)
            .expect("current-stack boundary reservation");
        let mut sealer = open_test_sealer(&mission);

        let probe_size = MAX_OBJECT_BYTES - 11 * 1024;
        let (probe, _) = seal_current_stack_boundary_event(&reservation, &mut sealer, probe_size);
        let overhead = probe
            .len()
            .checked_sub(probe_size)
            .expect("current-stack envelope overhead");
        assert!(overhead > 10 * 1024 && overhead <= 11 * 1024);

        let exact_payload_size = MAX_OBJECT_BYTES
            .checked_sub(overhead)
            .expect("current-stack exact payload capacity");
        let (exact, expected) =
            seal_current_stack_boundary_event(&reservation, &mut sealer, exact_payload_size);
        assert_eq!(exact.len(), MAX_OBJECT_BYTES);
        assert!(mutable_source_fits_transfer_bound(exact.len() as u64));
        let route = sealer
            .verify_event(&exact)
            .expect("authenticate exact-boundary Event source");
        let EventContentVerification::ContentVerified { payload, .. } = sealer
            .verify_event_content(route, &exact)
            .expect("authenticate exact-boundary Event content")
        else {
            panic!("boundary source must retain its content grant")
        };
        assert_eq!(payload, expected);

        let (over_limit, _) =
            seal_current_stack_boundary_event(&reservation, &mut sealer, exact_payload_size + 1);
        assert_eq!(over_limit.len(), MAX_OBJECT_BYTES + 1);
        assert!(!mutable_source_fits_transfer_bound(over_limit.len() as u64));

        drop(store);
        fs::remove_dir_all(state).expect("current-stack boundary cleanup");
    }
}

#[test]
fn current_stack_near_two_mib_events_each_direction() {
    assert_current_stack_event_serialization_boundary();
}

#[tokio::test]
async fn current_stack_small_events_transfer_each_direction() {
    current_stack_event_regression("small-bidirectional", 4 * 1024, 1, false).await;
}

#[tokio::test]
#[ignore = "qualification transfers four near-2-MiB Events over real loopback contacts"]
async fn qualify_current_stack_near_two_mib_events_each_direction() {
    current_stack_event_regression("near-two-mib", MAX_OBJECT_BYTES - 11 * 1024, 2, false).await;
}

#[tokio::test]
async fn current_stack_exact_64_kib_event_after_fresh_auth_reconnect() {
    current_stack_event_regression("64-kib-reconnect", 64 * 1024, 1, true).await;
}

async fn current_stack_event_regression(
    label: &str,
    payload_size: usize,
    count: usize,
    reconnect: bool,
) {
    let services = control_test_services([0xd7; 32]);
    let states = [
        root(&format!("{label}-server")),
        root(&format!("{label}-client")),
    ];
    let missions = [services.member, services.other];
    let mut stores = Vec::new();
    let mut endpoint_owners = Vec::new();
    let mut endpoints = Vec::new();
    for (index, state) in states.iter().enumerate() {
        fs::create_dir_all(state).expect("isolated store parent");
        let store = Arc::new(
            Store::open_for_mission(
                state.join(STORE_FILE),
                missions[index].mission_authority_id(),
            )
            .expect("mission store"),
        );
        seed_test_event_subscription(
            &store,
            EventSubscriptionMode::Consume,
            &services.topic,
            &services.scope,
            b"current-stack-consume",
        );
        stores.push(store);
        let (owner, port) = bind_owned_direct_test_endpoint().await;
        endpoint_owners.push(owner);
        endpoints.push(port);
    }
    let node = |index: usize| TestForwardingNode {
        store: stores[index].clone(),
        mission: missions[index].clone(),
        policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
        clock: NodeCustodyClock::injected([0xd7 + index as u8; 16], 0, 0),
        reconciliation_exchanges_before_defer: None,
        preopen_custody_races: vec![],
    };
    let ids = [endpoints[0].id(), endpoints[1].id()];
    let addresses = [port_loopback(&endpoints[0]), port_loopback(&endpoints[1])];
    if reconnect {
        let (client, server, _, _) = contact_test_pair_on_endpoints(
            &endpoints[0],
            &endpoints[1],
            missions[1].identity(),
            node(0),
            node(1),
        )
        .await;
        assert_eq!(client.expect("first client authentication").fetched, 0);
        assert_eq!(server.expect("first server authentication").fetched, 0);
    }
    let mut publications = Vec::new();
    for index in 0..2 {
        let mut sealer = open_test_sealer(&missions[index]);
        for ordinal in 0..count {
            let payload = vec![0x40 + (index * count + ordinal) as u8; payload_size];
            let id = publish_test_epoch_one_event_with_payload(
                &stores[index],
                &mut sealer,
                &services.topic,
                &services.scope,
                format!("{label}-{index}-{ordinal}").as_bytes(),
                &payload,
                Priority::Routine,
            );
            let sealed_size = stores[index]
                .get_event(id)
                .expect("published lookup")
                .expect("published Event")
                .sealed
                .len();
            assert!(
                sealed_size <= MAX_OBJECT_BYTES,
                "sealed Event {sealed_size} exceeds {MAX_OBJECT_BYTES}"
            );
            let overhead = sealed_size
                .checked_sub(payload_size)
                .expect("envelope overhead");
            assert!(overhead > 10 * 1024 && overhead <= 11 * 1024);
            eprintln!("current-stack payload={payload_size} sealed={sealed_size}");
            publications.push((index, id, payload));
        }
    }
    if reconnect {
        // The carrier is unchanged, but a fresh mission check must reject the
        // wrong expected identity before newly published Events can be delivered.
        let (client, server, client_inserted, server_inserted) = contact_test_pair_on_endpoints(
            &endpoints[0],
            &endpoints[1],
            services.excluded.identity(),
            node(0),
            node(1),
        )
        .await;
        assert!(client.is_err());
        assert!(matches!(
            server,
            Err(NodeError::Mission(
                MissionSessionError::MissionIdentityMismatch { .. }
            ))
        ));
        assert!(!client_inserted.load(Ordering::SeqCst));
        assert!(!server_inserted.load(Ordering::SeqCst));
        for (source, id, _) in &publications {
            assert!(
                stores[1 - source]
                    .get_event(*id)
                    .expect("denied lookup")
                    .is_none()
            );
        }
    }
    let (client, server, client_inserted, server_inserted) = contact_test_pair_on_endpoints(
        &endpoints[0],
        &endpoints[1],
        missions[1].identity(),
        node(0),
        node(1),
    )
    .await;
    let client = client.expect("authenticated client transfer");
    let server = server.expect("authenticated server transfer");
    assert_eq!(client.fetched, count);
    assert_eq!(server.fetched, count);
    assert_eq!(client.offered, count);
    assert_eq!(server.offered, count);
    assert!(client_inserted.load(Ordering::SeqCst));
    assert!(server_inserted.load(Ordering::SeqCst));
    for (source, id, expected) in &publications {
        let receiver = 1 - source;
        let stored = stores[receiver]
            .get_event(*id)
            .expect("received lookup")
            .expect("received Event");
        let original = stores[*source]
            .get_event(*id)
            .expect("source lookup")
            .expect("source Event");
        assert_eq!(stored.sealed, original.sealed);
        let mut verifier = open_test_sealer(&missions[receiver]);
        let route = verifier
            .verify_event(&stored.sealed)
            .expect("source authentication");
        let EventContentVerification::ContentVerified { payload, .. } = verifier
            .verify_event_content(route, &stored.sealed)
            .expect("content authentication")
        else {
            panic!("receiver must have a content grant")
        };
        assert_eq!(&payload, expected);
        assert_eq!(payload.len(), payload_size);
    }
    assert_eq!([endpoints[0].id(), endpoints[1].id()], ids);
    assert_eq!(
        [port_loopback(&endpoints[0]), port_loopback(&endpoints[1]),],
        addresses
    );
    let (client, server, _, _) = contact_test_pair_on_endpoints(
        &endpoints[0],
        &endpoints[1],
        missions[1].identity(),
        node(0),
        node(1),
    )
    .await;
    assert_eq!(client.expect("converged client").fetched, 0);
    assert_eq!(server.expect("converged server").fetched, 0);
    for store in &stores {
        assert_eq!(
            store.event_count().expect("exact final count"),
            (2 * count) as u64
        );
    }
    for owner in endpoint_owners {
        owner.shutdown().await.expect("endpoint owner shutdown");
    }
    drop(stores);
    for state in states {
        fs::remove_dir_all(state).expect("store cleanup");
    }
}

async fn contact_test_pair_on_endpoints(
    server: &IrohNodePort,
    client: &IrohNodePort,
    expected_client: NodeId,
    server_node: TestForwardingNode,
    client_node: TestForwardingNode,
) -> (
    Result<CompletedPeerContact, NodeError>,
    Result<CompletedPeerContact, NodeError>,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
) {
    contact_test_pair_on_endpoints_with_interests(
        server,
        client,
        expected_client,
        server_node,
        client_node,
        MutableSourceInterests::default(),
        MutableSourceInterests::default(),
    )
    .await
}
