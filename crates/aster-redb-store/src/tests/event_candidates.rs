use super::*;

fn event_services_with_child_scope(seed: u8) -> EventServices {
    let mut provisioner = ReferenceProvisioner::from_seed([seed; 32]).expect("provisioner");
    let topics = vec![event_topic(), reaction_topic()];
    let parent = ProvisioningAccess::member(event_scope(), vec![1], topics.clone())
        .expect("parent member access");
    let child = ProvisioningAccess::member(child_event_scope(), vec![1], topics)
        .expect("child member access");
    let relay = ProvisioningAccess::relay(event_scope(), vec![1]).expect("relay access");
    let publisher = provisioner
        .issue_node(&[parent.clone(), child.clone()])
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("publisher");
    let reader = provisioner
        .issue_node(&[parent, child])
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("reader");
    let relay = provisioner
        .issue_node(&[relay])
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("relay");
    let authority = publisher.mission_authority_id();
    EventServices {
        publisher,
        reader,
        relay,
        authority,
    }
}

#[test]
fn fresh_event_candidate_query_is_bounded_ordered_filtered_and_route_separated() {
    let file = TestFile::new("event-candidate-query");
    let mut services = event_services_with_child_scope(0x42);
    let store = Store::open_for_mission(&file.0, services.authority).expect("fresh store");
    let publisher = services.publisher.identity();

    let first_payload = b"first accepted Event";
    let first = accept_event(
        &store,
        &mut services,
        event_header(
            publisher,
            1,
            1,
            VersionVector::default(),
            b"alpha",
            first_payload,
            None,
        ),
        first_payload,
    );
    let second_payload = b"second accepted Event";
    let mut second_header = event_header(
        publisher,
        2,
        1,
        VersionVector::default(),
        b"beta",
        second_payload,
        None,
    );
    second_header.topic = reaction_topic();
    let second = accept_event(&store, &mut services, second_header, second_payload);
    let third_payload = b"third accepted Event";
    let mut third_header = event_header(
        publisher,
        3,
        1,
        VersionVector::default(),
        b"alpha",
        third_payload,
        None,
    );
    third_header.scope = child_event_scope();
    let third = accept_event(&store, &mut services, third_header, third_payload);
    let fourth_payload = b"fourth accepted Event";
    let fourth = accept_event(
        &store,
        &mut services,
        event_header(
            publisher,
            4,
            2,
            VersionVector::default(),
            b"gamma",
            fourth_payload,
            None,
        ),
        fourth_payload,
    );

    let route_payload = b"route cache is not an accepted Event";
    let route_header = event_header(
        publisher,
        5,
        3,
        VersionVector::default(),
        b"route-only",
        route_payload,
        None,
    );
    let route_sealed = services
        .publisher
        .seal_event(&route_header, route_payload)
        .expect("seal route-only Event");
    let route = services
        .relay
        .verify_event(&route_sealed.bytes)
        .expect("route verification");
    store
        .cache_route_verified_event(&route, &route_sealed.bytes)
        .expect("cache route-only representation");

    let policy = store.control_policy_snapshot().expect("query policy");
    let unmatched = store
        .query_event_candidates_with_policy(
            &policy,
            &EventQueryFilter {
                publisher: Some([0xee; 32]),
                ..EventQueryFilter::default()
            },
            0,
            None,
            2,
        )
        .expect("bounded unmatched scan");
    assert!(unmatched.events.is_empty());
    assert_eq!(unmatched.scanned_through, 2);
    assert!(unmatched.has_more, "continuation is independent of matches");

    let first_page = store
        .query_event_candidates_with_policy(&policy, &EventQueryFilter::default(), 0, None, 2)
        .expect("first page");
    assert_eq!(
        first_page
            .events
            .iter()
            .map(|event| event.transfer_id)
            .collect::<Vec<_>>(),
        vec![first.transfer_id, second.transfer_id]
    );
    assert_eq!(first_page.scanned_through, 2);
    assert!(first_page.has_more);
    let second_page = store
        .query_event_candidates_with_policy(
            &policy,
            &EventQueryFilter::default(),
            first_page.scanned_through,
            None,
            2,
        )
        .expect("second page");
    assert_eq!(
        second_page
            .events
            .iter()
            .map(|event| event.transfer_id)
            .collect::<Vec<_>>(),
        vec![third.transfer_id, fourth.transfer_id]
    );
    assert_eq!(second_page.scanned_through, 4);
    assert!(!second_page.has_more);
    assert_eq!(
        store
            .event_stats()
            .expect("separate route stats")
            .route_cached,
        1
    );

    let descendant_match = store
        .query_event_candidates_with_policy(
            &policy,
            &EventQueryFilter {
                publisher: Some(publisher),
                topic: Some(event_topic()),
                scope: Some(event_scope()),
                logical_key: Some(b"alpha".to_vec()),
                maximum_content_bytes: None,
                include_descendant_scopes: true,
            },
            0,
            None,
            MAX_EVENT_PAGE,
        )
        .expect("combined descendant filter");
    assert_eq!(
        descendant_match
            .events
            .iter()
            .map(|event| event.transfer_id)
            .collect::<Vec<_>>(),
        vec![first.transfer_id, third.transfer_id]
    );
    assert_eq!(descendant_match.scanned_through, 4);
    assert!(!descendant_match.has_more);

    let exact_scope_match = store
        .query_event_candidates_with_policy(
            &policy,
            &EventQueryFilter {
                scope: Some(event_scope()),
                logical_key: Some(b"alpha".to_vec()),
                ..EventQueryFilter::default()
            },
            0,
            None,
            MAX_EVENT_PAGE,
        )
        .expect("exact scope filter");
    assert_eq!(exact_scope_match.events, vec![first.clone()]);
    let topic_match = store
        .query_event_candidates_with_policy(
            &policy,
            &EventQueryFilter {
                topic: Some(reaction_topic()),
                ..EventQueryFilter::default()
            },
            0,
            None,
            MAX_EVENT_PAGE,
        )
        .expect("topic filter");
    assert_eq!(topic_match.events, vec![second.clone()]);
    let key_match = store
        .query_event_candidates_with_policy(
            &policy,
            &EventQueryFilter {
                logical_key: Some(b"gamma".to_vec()),
                ..EventQueryFilter::default()
            },
            0,
            None,
            MAX_EVENT_PAGE,
        )
        .expect("logical-key filter");
    assert_eq!(key_match.events, vec![fourth.clone()]);

    for requested in [0, MAX_EVENT_PAGE + 1] {
        assert!(matches!(
            store.query_event_candidates_with_policy(
                &policy,
                &EventQueryFilter::default(),
                0,
                None,
                requested,
            ),
            Err(StoreError::EventPageLimitExceeded { maximum, .. })
                if maximum == MAX_EVENT_PAGE
        ));
    }
    let wrong_policy = ControlPolicySnapshot {
        authority: [0xed; 32],
        head: policy.head,
    };
    assert!(matches!(
        store.query_event_candidates_with_policy(
            &wrong_policy,
            &EventQueryFilter::default(),
            0,
            None,
            1,
        ),
        Err(StoreError::MissionAuthorityMismatch { .. })
    ));
}

#[test]
fn event_candidate_query_bounds_scan_before_loading_excluded_rows() {
    let file = TestFile::new("event-candidate-query-upper-bound");
    let mut services = event_services(0x44);
    let store = Store::open_for_mission(&file.0, services.authority).unwrap();
    let publisher = services.publisher.identity();
    for marker in 1..=3u64 {
        let payload = [marker as u8];
        accept_event(
            &store,
            &mut services,
            event_header(
                publisher,
                marker,
                marker,
                VersionVector::default(),
                &payload,
                &payload,
                None,
            ),
            &payload,
        );
    }
    let policy = store.control_policy_snapshot().unwrap();
    // An invalid excluded index row must not even be parsed, let alone
    // loaded/authenticated and then filtered out.
    let write = store.database.begin_write().unwrap();
    write
        .open_table(EVENT_ACCEPTANCE_ORDER)
        .unwrap()
        .insert(3, b"invalid".as_slice())
        .unwrap();
    write.commit().unwrap();
    let filter = EventQueryFilter::default();
    let page = store
        .query_event_candidates_with_policy(&policy, &filter, 0, Some(3), 8)
        .unwrap();
    assert_eq!(
        page.events
            .iter()
            .map(|event| event.acceptance_marker)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(page.scanned_through, 2);
    assert!(!page.has_more);
    assert!(
        store
            .query_event_candidates_with_policy(&policy, &filter, 0, None, 8)
            .is_err()
    );

    let unmatched = EventQueryFilter {
        logical_key: Some(b"absent".to_vec()),
        ..EventQueryFilter::default()
    };
    let first = store
        .query_event_candidates_with_policy(&policy, &unmatched, 0, Some(3), 1)
        .unwrap();
    assert!(first.events.is_empty());
    assert_eq!(first.scanned_through, 1);
    assert!(first.has_more);
    let second = store
        .query_event_candidates_with_policy(&policy, &unmatched, first.scanned_through, Some(3), 1)
        .unwrap();
    assert!(second.events.is_empty());
    assert_eq!(second.scanned_through, 2);
    assert!(!second.has_more);
    for (after, before) in [(0, 0), (0, 1), (2, 3), (3, 3), (4, 2), (u64::MAX, u64::MAX)] {
        let page = store
            .query_event_candidates_with_policy(&policy, &filter, after, Some(before), 8)
            .unwrap();
        assert!(page.events.is_empty());
        assert_eq!(page.scanned_through, after);
        assert!(!page.has_more);
    }
    // Bounds must not turn corruption inside the range into success.
    let write = store.database.begin_write().unwrap();
    write
        .open_table(EVENT_ACCEPTANCE_ORDER)
        .unwrap()
        .remove(2)
        .unwrap();
    write.commit().unwrap();
    assert!(
        store
            .query_event_candidates_with_policy(&policy, &filter, 0, Some(3), 8)
            .is_err()
    );
    // The policy guard still applies even to an empty interval.
    let wrong_policy = ControlPolicySnapshot {
        authority: [0xed; 32],
        head: policy.head,
    };
    assert!(matches!(
        store.query_event_candidates_with_policy(&wrong_policy, &filter, 0, Some(0), 8),
        Err(StoreError::MissionAuthorityMismatch { .. })
    ));
    assert!(matches!(
        store.query_event_candidates_with_policy(&policy, &filter, 0, Some(0), 0),
        Err(StoreError::EventPageLimitExceeded { .. })
    ));
}

#[test]
fn event_candidate_query_checks_content_length_before_loading_bytes() {
    let file = TestFile::new("event-candidate-query-content-bound");
    let mut services = event_services(0x45);
    let store = Store::open_for_mission(&file.0, services.authority).unwrap();
    let publisher = services.publisher.identity();
    let small_payload = [1u8];
    let small = accept_event(
        &store,
        &mut services,
        event_header(
            publisher,
            1,
            1,
            VersionVector::default(),
            b"small",
            &small_payload,
            None,
        ),
        &small_payload,
    );
    let large_payload = [2u8; 32];
    let large = accept_event(
        &store,
        &mut services,
        event_header(
            publisher,
            2,
            2,
            VersionVector::default(),
            b"large",
            &large_payload,
            None,
        ),
        &large_payload,
    );
    let policy = store.control_policy_snapshot().unwrap();

    let write = store.database.begin_write().unwrap();
    write
        .open_table(EVENT_BYTES)
        .unwrap()
        .remove(large.transfer_id.as_bytes().as_slice())
        .unwrap();
    write.commit().unwrap();

    let page = store
        .query_event_candidates_with_policy(
            &policy,
            &EventQueryFilter {
                maximum_content_bytes: Some(1),
                ..EventQueryFilter::default()
            },
            0,
            None,
            2,
        )
        .expect("oversize content must be excluded before its bytes are loaded");
    assert_eq!(page.events, vec![small]);
    assert_eq!(page.scanned_through, 2);
    assert!(!page.has_more);
    assert!(
        store
            .query_event_candidates_with_policy(
                &policy,
                &EventQueryFilter::default(),
                0,
                None,
                2,
            )
            .is_err()
    );
}

#[test]
fn event_candidate_query_rejects_inverse_gaps_and_truncated_high_water() {
    let file = TestFile::new("event-candidate-query-corruption");
    let mut services = event_services(0x44);
    let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
    let publisher = services.publisher.identity();
    let mut accepted = Vec::new();
    for marker in 1..=3u64 {
        let payload = format!("accepted Event {marker}").into_bytes();
        accepted.push(accept_event(
            &store,
            &mut services,
            event_header(
                publisher,
                marker,
                marker,
                VersionVector::default(),
                &[marker as u8],
                &payload,
                None,
            ),
            &payload,
        ));
    }
    let policy = store.control_policy_snapshot().expect("query policy");

    {
        let write = store.database.begin_write().expect("gap corruption write");
        {
            let mut order = write
                .open_table(EVENT_ACCEPTANCE_ORDER)
                .expect("acceptance order");
            assert!(order.remove(2).expect("remove middle marker").is_some());
        }
        write.commit().expect("commit middle gap");
    }
    assert!(matches!(
        store
            .query_event_candidates_with_policy(&policy, &EventQueryFilter::default(), 0, None, 3,),
        Err(StoreError::SemanticInvariant(
            "Event acceptance-order query encountered a nonconsecutive marker"
        ))
    ));

    {
        let write = store.database.begin_write().expect("tail corruption write");
        {
            let mut order = write
                .open_table(EVENT_ACCEPTANCE_ORDER)
                .expect("acceptance order");
            order
                .insert(2, accepted[1].transfer_id.as_bytes().as_slice())
                .expect("restore middle marker");
            assert!(order.remove(3).expect("remove tail marker").is_some());
        }
        write.commit().expect("commit truncated tail");
    }
    assert!(matches!(
        store
            .query_event_candidates_with_policy(&policy, &EventQueryFilter::default(), 0, None, 3,),
        Err(StoreError::SemanticInvariant(
            "Event acceptance-order query ended before durable acceptance high-water"
        ))
    ));
}

#[test]
fn acceptance_order_migrates_legacy_live_store_reopens_and_rejects_corruption() {
    let file = TestFile::new("event-acceptance-order-migration");
    let mut services = event_services(0x43);
    let publisher = services.publisher.identity();
    let (first, second) = {
        let store =
            Store::open_for_mission(&file.0, services.authority).expect("fresh bound store");
        let first_payload = b"legacy first Event";
        let first = accept_event(
            &store,
            &mut services,
            event_header(
                publisher,
                1,
                1,
                VersionVector::default(),
                b"first",
                first_payload,
                None,
            ),
            first_payload,
        );
        let second_payload = b"legacy second Event";
        let second = accept_event(
            &store,
            &mut services,
            event_header(
                publisher,
                2,
                2,
                VersionVector::default(),
                b"second",
                second_payload,
                None,
            ),
            second_payload,
        );
        (first, second)
    };

    {
        let database = Database::open(&file.0).expect("open legacy simulation");
        let write = database.begin_write().expect("legacy simulation write");
        write
            .delete_table(EVENT_ACCEPTANCE_ORDER)
            .expect("remove post-legacy index");
        write.commit().expect("commit legacy simulation");
    }
    assert_eq!(
        Store::inspect_existing(&file.0)
            .expect("legacy store remains read-only inspectable")
            .event_stats
            .events,
        2
    );

    {
        let migrated = Store::open_for_mission(&file.0, services.authority)
            .expect("live open backfills acceptance order");
        let policy = migrated.control_policy_snapshot().expect("migrated policy");
        let page = migrated
            .query_event_candidates_with_policy(
                &policy,
                &EventQueryFilter::default(),
                0,
                None,
                MAX_EVENT_PAGE,
            )
            .expect("query migrated order");
        assert_eq!(page.events, vec![first.clone(), second.clone()]);
        assert_eq!(page.scanned_through, 2);
        assert!(!page.has_more);
    }
    assert_eq!(
        Store::inspect_existing(&file.0)
            .expect("persisted backfill reopens read-only")
            .event_stats
            .events,
        2
    );

    {
        let database = Database::open(&file.0).expect("open corrupt index");
        let write = database.begin_write().expect("corrupt index write");
        {
            let mut order = write
                .open_table(EVENT_ACCEPTANCE_ORDER)
                .expect("acceptance order");
            order
                .insert(1, second.transfer_id.as_bytes().as_slice())
                .expect("misindex first marker");
        }
        write.commit().expect("commit corrupt index");
    }
    assert!(matches!(
        Store::inspect_existing(&file.0),
        Err(StoreError::SemanticInvariant(
            "Event acceptance-order index differs from its forward marker"
        ))
    ));
    assert!(matches!(
        Store::open_for_mission(&file.0, services.authority),
        Err(StoreError::SemanticInvariant(
            "Event acceptance-order index differs from its forward marker"
        ))
    ));
}

#[test]
fn wrong_kind_acceptance_order_fails_closed_without_unrelated_migration() {
    let file = TestFile::new("event-acceptance-order-wrong-kind");
    let services = event_services(0x45);
    {
        let store =
            Store::open_for_mission(&file.0, services.authority).expect("initialized store");
        assert_eq!(
            store.control_stats().expect("initialized control stats"),
            ControlStoreStats::default()
        );
    }
    {
        let database = Database::open(&file.0).expect("open wrong-kind store");
        let write = database.begin_write().expect("wrong-kind write");
        write
            .open_table(METADATA)
            .expect("metadata")
            .remove(SEMANTIC_ITEM_COUNT)
            .expect("remove unrelated migration target");
        write
            .delete_table(EVENT_ACCEPTANCE_ORDER)
            .expect("remove regular acceptance order");
        let definition =
            redb::MultimapTableDefinition::<u64, &[u8]>::new(EVENT_ACCEPTANCE_ORDER.name());
        write
            .open_multimap_table(definition)
            .expect("wrong-kind acceptance order")
            .insert(1, b"wrong-kind".as_slice())
            .expect("wrong-kind row");
        write.commit().expect("commit wrong-kind schema");
    }

    for result in [
        Store::inspect_existing(&file.0).map(|_| ()),
        Store::open_for_mission(&file.0, services.authority).map(|_| ()),
    ] {
        assert!(
            matches!(
                &result,
                Err(StoreError::SemanticInvariant(
                    "Event acceptance-order index has the wrong table kind"
                ))
            ),
            "unexpected wrong-kind result: {result:?}"
        );
    }

    let database = redb::Builder::new()
        .open_read_only(&file.0)
        .expect("read wrong-kind store");
    let read = database.begin_read().expect("read transaction");
    assert!(
        read.open_table(METADATA)
            .expect("metadata")
            .get(SEMANTIC_ITEM_COUNT)
            .expect("unrelated migration target")
            .is_none(),
        "wrong-kind rejection must not repair unrelated Event accounting"
    );
    assert!(
        !read
            .list_tables()
            .expect("regular tables")
            .any(|table| table.name() == EVENT_ACCEPTANCE_ORDER.name())
    );
    assert!(
        read.list_multimap_tables()
            .expect("multimap tables")
            .any(|table| table.name() == EVENT_ACCEPTANCE_ORDER.name())
    );
}

#[test]
fn route_only_content_tamper_cannot_create_semantic_ledgers_or_poison_valid_content() {
    let file = TestFile::new("route-content-boundary");
    let mut services = event_services(0x51);
    let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
    let payload = b"content authenticated separately";
    let header = event_header(
        services.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"content",
        payload,
        None,
    );
    let sealed = services
        .publisher
        .seal_event(&header, payload)
        .expect("seal Event");
    let mut tampered = sealed.bytes.clone();
    *tampered.last_mut().expect("sealed content") ^= 1;
    let route = services
        .relay
        .verify_event(&tampered)
        .expect("route metadata remains authenticated");
    store
        .cache_route_verified_event(&route, &tampered)
        .expect("bounded route cache");
    let alternate = services
        .publisher
        .seal_event(&header, payload)
        .expect("alternate randomized representation");
    let alternate_route = services
        .relay
        .verify_event(&alternate.bytes)
        .expect("alternate route token");
    store
        .cache_route_verified_event(&alternate_route, &alternate.bytes)
        .expect("second bounded route representation");
    let member_route = services
        .reader
        .verify_event(&tampered)
        .expect("member route verification");
    assert!(
        services
            .reader
            .verify_event_content(member_route, &tampered)
            .is_err()
    );
    assert_eq!(store.event_stats().expect("cache stats").events, 0);
    assert_eq!(store.event_stats().expect("cache stats").route_cached, 2);
    assert_eq!(store.event_gaps().expect("no semantic gaps"), Vec::new());

    let valid = content_event(&mut services.reader, &sealed.bytes);
    store
        .apply_verified_event(&valid, &sealed.bytes)
        .expect("valid content remains admissible");
    let stats = store.event_stats().expect("separate stats");
    assert_eq!(stats.events, 1);
    assert_eq!(stats.route_cached, 0);
    assert_eq!(
        store
            .transfer_inventory()
            .expect("combined inventory")
            .len(),
        1
    );
}

#[test]
fn exact_stream_gap_plan_is_bounded_verified_and_race_rechecked() {
    let file = TestFile::new("event-gap-scan-plan");
    let mut services = event_services(0x60);
    let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
    let policy = store.control_policy_snapshot().expect("gap policy");
    let publisher = services.publisher.identity();
    let mut accepted = Vec::new();
    for sequence in [1u64, 3] {
        let payload = format!("gap boundary {sequence}").into_bytes();
        accepted.push(accept_event(
            &store,
            &mut services,
            event_header(
                publisher,
                sequence,
                sequence,
                VersionVector::default(),
                &[sequence as u8],
                &payload,
                None,
            ),
            &payload,
        ));
    }
    let unrelated_payload = b"another exact topic stream";
    let mut unrelated_header = event_header(
        publisher,
        4,
        1,
        VersionVector::default(),
        b"unrelated",
        unrelated_payload,
        None,
    );
    unrelated_header.topic = reaction_topic();
    accept_event(&store, &mut services, unrelated_header, unrelated_payload);
    let fifth_payload = b"gap boundary 5";
    accepted.push(accept_event(
        &store,
        &mut services,
        event_header(
            publisher,
            5,
            5,
            VersionVector::default(),
            b"five",
            fifth_payload,
            None,
        ),
        fifth_payload,
    ));

    for requested in [0, MAX_EVENT_PAGE + 1] {
        assert!(matches!(
            store.prepare_event_gap_scan_with_policy(
                &policy,
                publisher,
                &event_topic(),
                &event_scope(),
                0,
                requested,
            ),
            Err(StoreError::EventPageLimitExceeded {
                requested: observed,
                maximum: MAX_EVENT_PAGE,
            }) if observed == requested
        ));
    }
    let plan = store
        .prepare_event_gap_scan_with_policy(
            &policy,
            publisher,
            &event_topic(),
            &event_scope(),
            0,
            2,
        )
        .expect("bounded exact-stream plan");
    assert_eq!(plan.control_policy(), &policy);
    assert_eq!(plan.publisher(), publisher);
    assert_eq!(plan.topic(), &event_topic());
    assert_eq!(plan.scope(), &event_scope());
    assert_eq!(plan.after_sequence(), 0);
    assert_eq!(plan.scan_limit(), 2);
    assert_eq!(
        plan.candidates()
            .iter()
            .map(EventGapCandidate::sequence)
            .collect::<Vec<_>>(),
        vec![1, 3]
    );
    assert_eq!(plan.candidates()[0].event(), &accepted[0]);
    assert_eq!(plan.candidates()[1].event(), &accepted[1]);
    assert_eq!(plan.scanned_through(), 3);
    assert_eq!(plan.high_water(), 5);
    assert!(plan.has_more(), "sequence 5 remains beyond the bound");
    for candidate in plan.candidates() {
        let verified = content_event(&mut services.reader, &candidate.event().sealed);
        assert_eq!(
            EventTransferId::new(verified.envelope_id()),
            candidate.event().transfer_id
        );
    }
    store
        .require_event_gap_scan_plan_with_policy(&policy, &plan)
        .expect("freshly verified plan remains exact");

    let second_payload = b"late sequence 2 closes the first structural gap";
    accept_event(
        &store,
        &mut services,
        event_header(
            publisher,
            2,
            2,
            VersionVector::default(),
            b"two",
            second_payload,
            None,
        ),
        second_payload,
    );
    assert!(matches!(
        store.require_event_gap_scan_plan_with_policy(&policy, &plan),
        Err(StoreError::EventGapScanPlanChanged)
    ));
    let current = store
        .prepare_event_gap_scan_with_policy(
            &policy,
            publisher,
            &event_topic(),
            &event_scope(),
            0,
            2,
        )
        .expect("replacement plan after race");
    assert_eq!(
        current
            .candidates()
            .iter()
            .map(EventGapCandidate::sequence)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(current.high_water(), 5);
    assert!(current.has_more());
    let tail = store
        .prepare_event_gap_scan_with_policy(
            &policy,
            publisher,
            &event_topic(),
            &event_scope(),
            3,
            MAX_EVENT_PAGE,
        )
        .expect("tail boundary plan");
    assert_eq!(tail.candidates().len(), 1);
    assert_eq!(tail.candidates()[0].sequence(), 5);
    assert_eq!(tail.scanned_through(), 5);
    assert_eq!(tail.high_water(), 5);
    assert!(!tail.has_more());
    let beyond = store
        .prepare_event_gap_scan_with_policy(
            &policy,
            publisher,
            &event_topic(),
            &event_scope(),
            10,
            1,
        )
        .expect("boundary beyond high-water");
    assert!(beyond.candidates().is_empty());
    assert_eq!(beyond.scanned_through(), 10);
    assert_eq!(beyond.high_water(), 5);
    assert!(!beyond.has_more());

    drop(store);
    let store = Store::open_for_mission(&file.0, services.authority)
        .expect("gap plan store reopens cleanly");
    let reopened_policy = store.control_policy_snapshot().expect("reopened policy");
    store
        .require_event_gap_scan_plan_with_policy(&reopened_policy, &current)
        .expect("exact plan survives a clean reopen");
    {
        let write = store
            .database
            .begin_write()
            .expect("begin position corruption");
        write
            .open_table(ACCEPTED_EVENTS)
            .expect("accepted positions")
            .remove(
                accepted_event_key(publisher, &event_topic(), &event_scope(), 2)
                    .expect("position key")
                    .as_slice(),
            )
            .expect("remove accepted position");
        write.commit().expect("commit position corruption");
    }
    assert!(matches!(
        store.require_event_gap_scan_plan_with_policy(&reopened_policy, &current),
        Err(StoreError::EventGapScanPlanChanged)
    ));
    drop(store);
    for result in [
        Store::inspect_existing(&file.0).map(|_| ()),
        Store::open_for_mission(&file.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::SemanticInvariant(
                "Event metadata is missing its accepted-position ledger row"
            ))
        ));
    }
}

#[test]
fn accepted_dot_and_event_position_ledgers_reject_equivocation_and_track_gaps() {
    let file = TestFile::new("event-ledgers");
    let mut services = event_services(0x61);
    let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
    let publisher = services.publisher.identity();

    let mut accepted = Vec::new();
    for sequence in [1u64, 3] {
        let payload = format!("event-{sequence}").into_bytes();
        let header = event_header(
            publisher,
            sequence,
            sequence,
            VersionVector::default(),
            &[sequence as u8],
            &payload,
            None,
        );
        let sealed = services
            .publisher
            .seal_event(&header, &payload)
            .expect("seal out-of-order Event");
        let event = content_event(&mut services.reader, &sealed.bytes);
        store
            .apply_verified_event(&event, &sealed.bytes)
            .expect("accept out of order");
        accepted.push((event, sealed.bytes));
    }
    assert_eq!(
        store.event_gaps().expect("gap after 1,3"),
        vec![EventGap {
            publisher,
            topic: event_topic(),
            scope: event_scope(),
            start_sequence: 2,
            end_sequence: 3,
        }]
    );

    let payload = b"event-2";
    let second_header = event_header(
        publisher,
        2,
        2,
        VersionVector::default(),
        b"2",
        payload,
        None,
    );
    let second = services
        .publisher
        .seal_event(&second_header, payload)
        .expect("seal missing Event");
    let second_event = content_event(&mut services.reader, &second.bytes);
    store
        .apply_verified_event(&second_event, &second.bytes)
        .expect("close gap");
    assert!(store.event_gaps().expect("closed gap").is_empty());

    let conflicting_dot_payload = b"different dot payload";
    let conflicting_dot_header = event_header(
        publisher,
        1,
        4,
        VersionVector::default(),
        b"dot-conflict",
        conflicting_dot_payload,
        None,
    );
    let conflicting_dot = services
        .publisher
        .seal_event(&conflicting_dot_header, conflicting_dot_payload)
        .expect("seal dot conflict");
    let conflicting_dot_event = content_event(&mut services.reader, &conflicting_dot.bytes);
    assert!(matches!(
        store.apply_verified_event(&conflicting_dot_event, &conflicting_dot.bytes),
        Err(StoreError::CausalEquivocation {
            publisher: source,
            counter: 1
        }) if source == publisher
    ));

    let conflicting_position_payload = b"different position payload";
    let conflicting_position_header = event_header(
        publisher,
        4,
        1,
        VersionVector::default(),
        b"position-conflict",
        conflicting_position_payload,
        None,
    );
    let conflicting_position = services
        .publisher
        .seal_event(&conflicting_position_header, conflicting_position_payload)
        .expect("seal position conflict");
    let conflicting_position_event =
        content_event(&mut services.reader, &conflicting_position.bytes);
    assert!(matches!(
        store.apply_verified_event(
            &conflicting_position_event,
            &conflicting_position.bytes
        ),
        Err(StoreError::EventEquivocation {
            publisher: source,
            sequence: 1
        }) if source == publisher
    ));
}
