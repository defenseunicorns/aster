use super::*;

fn prepare_test_received_page<'a>(
    verifier: &mut ReferenceEnvelopeSealer,
    events: &'a [StoredEvent],
) -> Vec<PreparedReceivedPageEntry<'a>> {
    events
        .iter()
        .map(|stored| {
            let route = verifier
                .verify_event(&stored.sealed)
                .expect("verify test page route");
            let claim = AuthenticatedEventRouteClaim::from_verified(
                &route,
                EventTransferState::Accepted,
                stored.sealed.len(),
            )
            .expect("build test page claim");
            let EventContentVerification::ContentVerified { event, .. } = verifier
                .verify_event_content(route, &stored.sealed)
                .expect("verify test page content")
            else {
                panic!("test page receiver lost its content grant")
            };
            PreparedReceivedPageEntry {
                event: PreparedReceivedEvent::Content {
                    event,
                    claim,
                    custody: None,
                },
                sealed: &stored.sealed,
            }
        })
        .collect()
}

async fn assert_event_page_boundary_sender_race<F>(
    label: &str,
    services: &ControlTestServices,
    race: TestCustodyPreopenRace,
    expected_source_error: F,
    reconnects_exact_remainder: bool,
) where
    F: Fn(&NodeError) -> bool,
{
    let source_state = root(&format!("{label}-source"));
    let receiver_state = root(&format!("{label}-receiver"));
    fs::create_dir_all(&source_state).expect("source state");
    fs::create_dir_all(&receiver_state).expect("receiver state");
    let authority = services.member.mission_authority_id();
    let source_store = Arc::new(
        Store::open_for_mission(source_state.join(STORE_FILE), authority).expect("source store"),
    );
    let receiver_store = Arc::new(
        Store::open_for_mission(receiver_state.join(STORE_FILE), authority)
            .expect("receiver store"),
    );
    seed_test_event_subscription(
        &receiver_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        format!("{label}-consume").as_bytes(),
    );
    let mut source_sealer = open_test_sealer(&services.member);
    let mut ids = Vec::new();
    for index in 0..3 {
        ids.push(publish_test_epoch_one_event(
            &source_store,
            &mut source_sealer,
            &services.topic,
            &services.scope,
            format!("{label}-{index}").as_bytes(),
        ));
    }

    let (receiver_result, source_result) = contact_test_pair_with_forwarding_results(
        TestForwardingNode {
            store: source_store.clone(),
            mission: services.member.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected([0xe1; 16], 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: vec![TestCustodyPreopenRace::EventPageTargetEntries(1), race],
        },
        TestForwardingNode {
            store: receiver_store.clone(),
            mission: services.other.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected([0xe2; 16], 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: vec![TestCustodyPreopenRace::EventPageTargetEntries(1)],
        },
    )
    .await;
    let source_error = source_result.expect_err("sender race must fail closed");
    assert!(
        expected_source_error(&source_error),
        "{label}: unexpected sender rejection: {source_error:?}"
    );
    assert!(
        receiver_result.is_err(),
        "{label}: receiver must observe the failed page turn"
    );
    let durable_prefix = receiver_store
        .event_count()
        .expect("sender-race durable prefix") as usize;
    assert!(
        durable_prefix <= 1,
        "{label}: the affected second page must never become visible"
    );

    if reconnects_exact_remainder {
        let (receiver_receipt, source_receipt) = contact_test_pair(
            source_store.clone(),
            services.member.clone(),
            receiver_store.clone(),
            services.other.clone(),
        )
        .await;
        let reconnect_remainder = 3 - durable_prefix;
        assert_eq!(
            receiver_receipt.event_page_entries_received, reconnect_remainder,
            "{label}"
        );
        assert_eq!(
            source_receipt.event_page_entries_sent, reconnect_remainder,
            "{label}"
        );
        assert_eq!(source_receipt.receiptful_event_offers, 0, "{label}");
        assert_eq!(
            receiver_store.event_count().expect("converged Event count"),
            3,
            "{label}: reconnect receives only the computed remainder"
        );
        for id in ids {
            assert!(
                receiver_store
                    .get_event(id)
                    .expect("converged Event lookup")
                    .is_some(),
                "{label}: every Event converges after reconnect"
            );
        }
    }

    drop(source_store);
    drop(receiver_store);
    fs::remove_dir_all(source_state).expect("source cleanup");
    fs::remove_dir_all(receiver_state).expect("receiver cleanup");
}

async fn assert_event_page_boundary_receiver_failure<F>(
    label: &str,
    page_target_entries: usize,
    expected_durable_prefix: u64,
    receiver_race: TestCustodyPreopenRace,
    expected_receiver_error: F,
) where
    F: Fn(&NodeError) -> bool,
{
    let services = control_test_services([0xee; 32]);
    let source_state = root(&format!("{label}-source"));
    let receiver_state = root(&format!("{label}-receiver"));
    fs::create_dir_all(&source_state).expect("source state");
    fs::create_dir_all(&receiver_state).expect("receiver state");
    let authority = services.member.mission_authority_id();
    let source_store = Arc::new(
        Store::open_for_mission(source_state.join(STORE_FILE), authority).expect("source store"),
    );
    let receiver_store = Arc::new(
        Store::open_for_mission(receiver_state.join(STORE_FILE), authority)
            .expect("receiver store"),
    );
    seed_test_event_subscription(
        &receiver_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        format!("{label}-consume").as_bytes(),
    );
    let mut source_sealer = open_test_sealer(&services.member);
    for index in 0..3 {
        publish_test_epoch_one_event(
            &source_store,
            &mut source_sealer,
            &services.topic,
            &services.scope,
            format!("{label}-{index}").as_bytes(),
        );
    }

    let (receiver_result, source_result) = contact_test_pair_with_forwarding_results(
        TestForwardingNode {
            store: source_store.clone(),
            mission: services.member.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected([0xe3; 16], 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: vec![TestCustodyPreopenRace::EventPageTargetEntries(
                page_target_entries,
            )],
        },
        TestForwardingNode {
            store: receiver_store.clone(),
            mission: services.other.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected([0xe4; 16], 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: vec![
                TestCustodyPreopenRace::EventPageTargetEntries(page_target_entries),
                receiver_race,
            ],
        },
    )
    .await;
    let receiver_error = receiver_result.expect_err("receiver failure must be surfaced");
    assert!(
        expected_receiver_error(&receiver_error),
        "{label}: unexpected receiver rejection: {receiver_error:?}"
    );
    assert!(
        source_result.is_err(),
        "{label}: sender observes failed turn"
    );
    assert_eq!(
        receiver_store.event_count().expect("durable prefix count"),
        expected_durable_prefix,
        "{label}: only complete storage sub-batches may remain durable"
    );

    let (receiver_receipt, source_receipt) = contact_test_pair(
        source_store.clone(),
        services.member,
        receiver_store.clone(),
        services.other,
    )
    .await;
    let expected_remainder = 3usize - expected_durable_prefix as usize;
    assert_eq!(
        receiver_receipt.event_page_entries_received, expected_remainder,
        "{label}"
    );
    assert_eq!(
        source_receipt.event_page_entries_sent, expected_remainder,
        "{label}"
    );
    assert_eq!(source_receipt.receiptful_event_offers, 0, "{label}");
    assert_eq!(
        receiver_store.event_count().expect("converged Event count"),
        3,
        "{label}: reconnect receives exactly the remainder"
    );

    drop(source_store);
    drop(receiver_store);
    fs::remove_dir_all(source_state).expect("source cleanup");
    fs::remove_dir_all(receiver_state).expect("receiver cleanup");
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EventPageSenderRaceCase {
    Revocation,
    Epoch,
    RouteGrant,
    Selector,
    Emission,
}

macro_rules! event_page_sender_race_cases {
    ($($name:ident => $case:expr),+ $(,)?) => {
        $(
            #[tokio::test]
            async fn $name() {
                assert_event_page_sender_race_case($case).await;
            }
        )+
    };
}

event_page_sender_race_cases! {
    event_page_revocation_race_fails_closed => EventPageSenderRaceCase::Revocation,
    event_page_epoch_race_fails_closed => EventPageSenderRaceCase::Epoch,
    event_page_route_grant_race_fails_closed => EventPageSenderRaceCase::RouteGrant,
    event_page_selector_race_fails_closed => EventPageSenderRaceCase::Selector,
    event_page_emission_race_fails_closed => EventPageSenderRaceCase::Emission,
}

async fn assert_event_page_sender_race_case(case: EventPageSenderRaceCase) {
    match case {
        EventPageSenderRaceCase::Revocation => {
            let revocation = control_test_services([0xe5; 32]);
            let mut authority = open_test_sealer(&revocation.authority);
            let exact = authority
                .seal_chained_revocation_control(revocation.other.identity(), 1, 1, None)
                .expect("seal receiver revocation");
            let transfer_id = ControlTransferId::new(
                authority
                    .verify_control(&exact)
                    .expect("verify receiver revocation")
                    .envelope_id(),
            );
            assert_event_page_boundary_sender_race(
        "page-boundary-revocation",
        &revocation,
        TestCustodyPreopenRace::PageControlChangeBeforeEventPage {
            remaining: 2,
            authority: revocation.authority.identity(),
            transfer_id,
            exact,
        },
        |error| matches!(error, NodeError::Revoked(peer) if *peer == revocation.other.identity()),
        false,
    )
    .await;
        }
        EventPageSenderRaceCase::Epoch => {
            let epoch = control_test_services([0xe6; 32]);
            let recipients = vec![
                ScopeRekeyRecipient::member(epoch.authority.identity(), vec![epoch.topic.clone()])
                    .expect("authority epoch recipient"),
                ScopeRekeyRecipient::member(epoch.member.identity(), vec![epoch.topic.clone()])
                    .expect("source epoch recipient"),
                ScopeRekeyRecipient::member(epoch.other.identity(), vec![epoch.topic.clone()])
                    .expect("receiver epoch recipient"),
            ];
            let mut authority = open_test_sealer(&epoch.authority);
            let (exact, _) = authority
                .seal_chained_scope_rekey_control_from_registry(
                    &epoch.registry,
                    0,
                    epoch.scope.clone(),
                    2,
                    recipients,
                    1,
                    None,
                )
                .expect("seal epoch advance");
            let transfer_id = ControlTransferId::new(
                authority
                    .verify_control(&exact)
                    .expect("verify epoch advance")
                    .envelope_id(),
            );
            assert_event_page_boundary_sender_race(
                "page-boundary-epoch",
                &epoch,
                TestCustodyPreopenRace::PageControlChangeBeforeEventPage {
                    remaining: 2,
                    authority: epoch.authority.identity(),
                    transfer_id,
                    exact,
                },
                |error| matches!(error, NodeError::Store(StoreError::ControlPolicyChanged)),
                false,
            )
            .await;
        }
        EventPageSenderRaceCase::RouteGrant => {
            let route = control_test_services([0xe7; 32]);
            let recipients = vec![
                ScopeRekeyRecipient::member(route.authority.identity(), vec![route.topic.clone()])
                    .expect("authority route recipient"),
                ScopeRekeyRecipient::member(route.member.identity(), vec![route.topic.clone()])
                    .expect("source route recipient"),
            ];
            let mut authority = open_test_sealer(&route.authority);
            let (exact, _) = authority
                .seal_chained_scope_rekey_control_from_registry(
                    &route.registry,
                    0,
                    route.scope.clone(),
                    1,
                    recipients,
                    1,
                    None,
                )
                .expect("seal receiver route replacement");
            let transfer_id = ControlTransferId::new(
                authority
                    .verify_control(&exact)
                    .expect("verify receiver route replacement")
                    .envelope_id(),
            );
            assert_event_page_boundary_sender_race(
                "page-boundary-route-grant",
                &route,
                TestCustodyPreopenRace::PageControlChangeBeforeEventPage {
                    remaining: 2,
                    authority: route.authority.identity(),
                    transfer_id,
                    exact,
                },
                |error| matches!(error, NodeError::Store(StoreError::ControlPolicyChanged)),
                false,
            )
            .await;
        }
        EventPageSenderRaceCase::Selector => {
            let selector = control_test_services([0xe8; 32]);
            assert_event_page_boundary_sender_race(
                "page-boundary-selector",
                &selector,
                TestCustodyPreopenRace::PageSelectorChangeBeforeEventPage {
                    remaining: 2,
                    topic: selector.topic.clone(),
                    scope: selector.scope.clone(),
                    key: b"page-boundary-selector-change".to_vec(),
                },
                |error| {
                    matches!(
                        error,
                        NodeError::Store(StoreError::EventSelectorRevisionChanged)
                    )
                },
                true,
            )
            .await;
        }
        EventPageSenderRaceCase::Emission => {
            let emission = control_test_services([0xe9; 32]);
            assert_event_page_boundary_sender_race(
                "page-boundary-emission",
                &emission,
                TestCustodyPreopenRace::FinalPolicyChangeBeforeEventPage(2),
                |error| matches!(error, NodeError::EmissionPolicyChanged),
                true,
            )
            .await;
        }
    }
}

#[tokio::test]
async fn event_page_boundary_capacity_and_storage_failures_retry_exact_remainder() {
    assert_event_page_boundary_receiver_failure(
        "page-boundary-storage",
        1,
        1,
        TestCustodyPreopenRace::FailEventPageStoreBeforePages(2),
        |error| {
            matches!(
                error,
                NodeError::Store(StoreError::ItemLimitExceeded {
                    current: 1,
                    limit: 1
                })
            )
        },
    )
    .await;
    assert_event_page_boundary_receiver_failure(
        "page-boundary-capacity",
        1,
        1,
        TestCustodyPreopenRace::ExhaustEventCapacityBeforePages(2),
        |error| {
            matches!(
                error,
                NodeError::Protocol(message)
                    if message == "Event page entry would consume the later-lane item reserve"
            )
        },
    )
    .await;
}

#[tokio::test]
async fn event_page_validates_complete_page_before_any_storage_write() {
    assert_event_page_boundary_receiver_failure(
        "page-validation-before-storage",
        3,
        0,
        TestCustodyPreopenRace::FailEventPageValidationAfterEntries(2),
        |error| {
            matches!(
                error,
                NodeError::Protocol(message)
                    if message == "injected Event page validation failure"
            )
        },
    )
    .await;
}

#[test]
fn event_page_batch_fatal_first_half_does_not_evaluate_second_half() {
    let second_half_evaluated = std::cell::Cell::new(false);
    let result = evaluate_event_batch_split(
        Err(NodeError::Store(StoreError::SemanticInvariant(
            "injected fatal batch failure",
        ))),
        || {
            second_half_evaluated.set(true);
            Ok(Vec::new())
        },
    );

    assert!(!second_half_evaluated.get());
    assert!(matches!(
        result,
        Err(NodeError::Store(StoreError::SemanticInvariant(
            "injected fatal batch failure"
        )))
    ));
}

#[test]
fn event_page_batch_isolates_item_local_conflict_and_commits_valid_companions() {
    let services = control_test_services([0xec; 32]);
    let authority = services.member.mission_authority_id();
    let source_state = root("page-batch-poison-source");
    let conflict_state = root("page-batch-poison-conflict");
    let receiver_state = root("page-batch-poison-receiver");
    for state in [&source_state, &conflict_state, &receiver_state] {
        fs::create_dir_all(state).expect("page poison state root");
    }
    let source_store = Store::open_for_mission(source_state.join(STORE_FILE), authority)
        .expect("page poison source store");
    let conflict_store = Store::open_for_mission(conflict_state.join(STORE_FILE), authority)
        .expect("page poison conflict store");
    let receiver_store = Store::open_for_mission(receiver_state.join(STORE_FILE), authority)
        .expect("page poison receiver store");
    seed_test_event_subscription(
        &receiver_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"page-batch-poison-consume",
    );

    let mut source_sealer = open_test_sealer(&services.member);
    let source_ids = (0..3)
        .map(|index| {
            publish_test_epoch_one_event(
                &source_store,
                &mut source_sealer,
                &services.topic,
                &services.scope,
                format!("page-batch-source-{index}").as_bytes(),
            )
        })
        .collect::<Vec<_>>();
    let mut conflict_sealer = open_test_sealer(&services.member);
    let conflict_id = publish_test_epoch_one_event(
        &conflict_store,
        &mut conflict_sealer,
        &services.topic,
        &services.scope,
        b"page-batch-conflict",
    );
    let conflict = conflict_store
        .get_event(conflict_id)
        .expect("load conflict Event")
        .expect("conflict Event exists");
    let mut receiver_verifier = open_test_sealer(&services.other);
    let route = receiver_verifier
        .verify_event(&conflict.sealed)
        .expect("verify conflict route");
    let EventContentVerification::ContentVerified {
        event: conflict_event,
        ..
    } = receiver_verifier
        .verify_event_content(route, &conflict.sealed)
        .expect("verify conflict content")
    else {
        panic!("receiver lost conflict content grant")
    };
    let replication = receiver_store
        .event_replication_policy_snapshot()
        .expect("page poison replication snapshot");
    receiver_store
        .apply_verified_event_with_replication_policy(
            &replication,
            &conflict_event,
            &conflict.sealed,
        )
        .expect("seed conflicting receiver Event");

    let source_events = source_ids
        .iter()
        .map(|id| {
            source_store
                .get_event(*id)
                .expect("load source page Event")
                .expect("source page Event exists")
        })
        .collect::<Vec<_>>();
    let prepared = prepare_test_received_page(&mut receiver_verifier, &source_events);
    assert!(matches!(
        apply_prepared_event_page(
            &receiver_store,
            &mut receiver_verifier,
            &replication,
            None,
            &prepared,
        ),
        Err(NodeError::Store(StoreError::CausalEquivocation { .. }))
    ));
    assert!(
        receiver_store
            .get_event(source_ids[0])
            .expect("poison source lookup")
            .is_none()
    );
    for id in &source_ids[1..] {
        assert!(
            receiver_store
                .get_event(*id)
                .expect("valid companion lookup")
                .is_some(),
            "valid companion must survive poison isolation"
        );
    }
    assert_eq!(receiver_store.event_count().expect("receiver count"), 3);

    drop(receiver_store);
    drop(conflict_store);
    drop(source_store);
    for state in [source_state, conflict_state, receiver_state] {
        fs::remove_dir_all(state).expect("page poison cleanup");
    }
}

#[test]
fn event_page_batch_splits_only_to_local_capacity_and_reopens_exact_remainder() {
    let services = control_test_services([0xed; 32]);
    let authority = services.member.mission_authority_id();
    let source_state = root("page-batch-capacity-source");
    let receiver_state = root("page-batch-capacity-receiver");
    fs::create_dir_all(&source_state).expect("capacity source root");
    fs::create_dir_all(&receiver_state).expect("capacity receiver root");
    let source_store = Store::open_for_mission(source_state.join(STORE_FILE), authority)
        .expect("capacity source store");
    let receiver_path = receiver_state.join(STORE_FILE);
    let limits = StoreLimits::new(
        MAX_CONTROL_ITEMS + CUSTODY_EMERGENCY_ITEM_RESERVE + 2,
        DEFAULT_MAX_TOTAL_PAYLOAD_BYTES,
    )
    .expect("two ordinary Event limits");
    let receiver_store = Store::open_with_limits_for_mission(&receiver_path, limits, authority)
        .expect("capacity receiver store");
    seed_test_event_subscription(
        &receiver_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"page-batch-capacity-consume",
    );
    let replication = receiver_store
        .event_replication_policy_snapshot()
        .expect("capacity replication snapshot");

    let mut source_sealer = open_test_sealer(&services.member);
    let source_ids = (0..3)
        .map(|index| {
            publish_test_epoch_one_event(
                &source_store,
                &mut source_sealer,
                &services.topic,
                &services.scope,
                format!("page-batch-capacity-{index}").as_bytes(),
            )
        })
        .collect::<Vec<_>>();
    let source_events = source_ids
        .iter()
        .map(|id| {
            source_store
                .get_event(*id)
                .expect("load capacity Event")
                .expect("capacity Event exists")
        })
        .collect::<Vec<_>>();
    let mut receiver_verifier = open_test_sealer(&services.other);
    let prepared = prepare_test_received_page(&mut receiver_verifier, &source_events);
    let error = apply_prepared_event_page(
        &receiver_store,
        &mut receiver_verifier,
        &replication,
        None,
        &prepared,
    )
    .expect_err("third Event must exceed local capacity");
    assert!(matches!(error, NodeError::Store(ref error) if event_batch_hit_capacity(error)));
    assert_eq!(receiver_store.event_count().expect("capacity prefix"), 2);
    assert!(
        receiver_store
            .get_event(source_ids[2])
            .expect("capacity remainder lookup")
            .is_none()
    );

    drop(prepared);
    drop(receiver_store);
    let receiver_store = Store::open_for_mission(&receiver_path, authority)
        .expect("reopen receiver without test capacity constraint");
    receiver_store
        .set_custody_quota(
            CustodyQuota::for_store_limits(StoreLimits::default())
                .expect("default reopened custody quota"),
        )
        .expect("raise reopened custody quota");
    let replication = receiver_store
        .event_replication_policy_snapshot()
        .expect("reopened replication snapshot");
    let mut receiver_verifier = open_test_sealer(&services.other);
    let prepared = prepare_test_received_page(&mut receiver_verifier, &source_events[2..]);
    let applied = apply_prepared_event_page(
        &receiver_store,
        &mut receiver_verifier,
        &replication,
        None,
        &prepared,
    )
    .expect("apply exact capacity remainder");
    assert_eq!(applied, vec![ReceivedEventApply::accepted(true)]);
    assert_eq!(receiver_store.event_count().expect("converged count"), 3);

    drop(receiver_store);
    drop(source_store);
    for state in [source_state, receiver_state] {
        fs::remove_dir_all(state).expect("page capacity cleanup");
    }
}

#[test]
fn event_page_batch_byte_capacity_isolates_unfit_head_and_commits_small_companion() {
    let services = control_test_services([0xeb; 32]);
    let authority = services.member.mission_authority_id();
    let source_state = root("page-batch-byte-source");
    let receiver_state = root("page-batch-byte-receiver");
    fs::create_dir_all(&source_state).expect("byte source root");
    fs::create_dir_all(&receiver_state).expect("byte receiver root");
    let source_store = Store::open_for_mission(source_state.join(STORE_FILE), authority)
        .expect("byte source store");
    let mut source_sealer = open_test_sealer(&services.member);
    let large_id = publish_test_epoch_one_event_with_payload(
        &source_store,
        &mut source_sealer,
        &services.topic,
        &services.scope,
        b"page-batch-byte-large",
        &[0x7a; 4096],
        Priority::Routine,
    );
    let small_id = publish_test_epoch_one_event_with_payload(
        &source_store,
        &mut source_sealer,
        &services.topic,
        &services.scope,
        b"page-batch-byte-small",
        b"x",
        Priority::Routine,
    );
    let source_events = [large_id, small_id]
        .into_iter()
        .map(|id| {
            source_store
                .get_event(id)
                .expect("load byte-capacity Event")
                .expect("byte-capacity Event exists")
        })
        .collect::<Vec<_>>();
    assert!(source_events[0].sealed.len() > source_events[1].sealed.len());
    let small_bytes = u64::try_from(source_events[1].sealed.len()).expect("small Event length");
    let limits = StoreLimits::new(
        MAX_CONTROL_ITEMS + CUSTODY_EMERGENCY_ITEM_RESERVE + 2,
        MAX_CONTROL_BYTES + CUSTODY_EMERGENCY_BYTE_RESERVE + small_bytes,
    )
    .expect("small-only byte capacity");
    let receiver_store =
        Store::open_with_limits_for_mission(receiver_state.join(STORE_FILE), limits, authority)
            .expect("byte receiver store");
    seed_test_event_subscription(
        &receiver_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"page-batch-byte-consume",
    );
    let replication = receiver_store
        .event_replication_policy_snapshot()
        .expect("byte replication snapshot");
    let mut receiver_verifier = open_test_sealer(&services.other);
    let prepared = prepare_test_received_page(&mut receiver_verifier, &source_events);
    let error = apply_prepared_event_page(
        &receiver_store,
        &mut receiver_verifier,
        &replication,
        None,
        &prepared,
    )
    .expect_err("large leading Event must exceed byte capacity");
    assert!(matches!(error, NodeError::Store(ref error) if event_batch_hit_capacity(error)));
    assert!(
        receiver_store
            .get_event(large_id)
            .expect("large Event lookup")
            .is_none()
    );
    assert!(
        receiver_store
            .get_event(small_id)
            .expect("small companion lookup")
            .is_some(),
        "small companion must commit despite an unfit leading Event"
    );
    assert_eq!(
        receiver_store.event_count().expect("byte receiver count"),
        1
    );

    drop(receiver_store);
    drop(source_store);
    for state in [source_state, receiver_state] {
        fs::remove_dir_all(state).expect("page byte cleanup");
    }
}

#[tokio::test]
async fn event_page_header_policy_failure_does_not_advance_attempt_cursor() {
    let services = control_test_services([0xd1; 32]);
    let source_state = root("page-header-policy-source");
    let receiver_state = root("page-header-policy-receiver");
    fs::create_dir_all(&source_state).expect("source state");
    fs::create_dir_all(&receiver_state).expect("receiver state");
    let authority = services.member.mission_authority_id();
    let source_store = Arc::new(
        Store::open_for_mission(source_state.join(STORE_FILE), authority).expect("source store"),
    );
    let receiver_store = Arc::new(
        Store::open_for_mission(receiver_state.join(STORE_FILE), authority)
            .expect("receiver store"),
    );
    seed_test_event_subscription(
        &receiver_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"page-header-policy-consume",
    );
    let mut source_sealer = open_test_sealer(&services.member);
    let source_id = publish_test_epoch_one_event(
        &source_store,
        &mut source_sealer,
        &services.topic,
        &services.scope,
        b"page-header-policy-source",
    );
    let receiver_peer = services.other.identity();
    let source_policy = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));

    let (receiver_result, source_result) = contact_test_pair_with_forwarding_results(
        TestForwardingNode {
            store: source_store.clone(),
            mission: services.member.clone(),
            policy: source_policy.clone(),
            clock: NodeCustodyClock::injected([0xd2; 16], 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: vec![TestCustodyPreopenRace::FinalPolicyChange],
        },
        TestForwardingNode {
            store: receiver_store.clone(),
            mission: services.other.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected([0xd3; 16], 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
    )
    .await;
    assert!(
        receiver_result.is_err(),
        "receiver must observe failed page turn"
    );
    assert!(matches!(
        source_result,
        Err(NodeError::EmissionPolicyChanged)
    ));
    assert_eq!(
        source_store
            .event_page_attempt_cursor(receiver_peer, Priority::Routine)
            .expect("source cursor lookup"),
        None,
        "failure before header emission must not advance scheduling state"
    );
    assert!(
        receiver_store
            .get_event(source_id)
            .expect("receiver Event lookup")
            .is_none(),
        "failed header authorization must emit no Event page"
    );
    assert_eq!(
        source_policy.snapshot().expect("changed policy").policy,
        EventEmissionPolicy::ReceiveOnly
    );

    drop(source_store);
    drop(receiver_store);
    fs::remove_dir_all(source_state).expect("source cleanup");
    fs::remove_dir_all(receiver_state).expect("receiver cleanup");
}

#[tokio::test]
async fn event_page_policy_failure_after_header_keeps_attempt_cursor_without_applying_page() {
    let services = control_test_services([0xd4; 32]);
    let source_state = root("page-policy-source");
    let receiver_state = root("page-policy-receiver");
    fs::create_dir_all(&source_state).expect("source state");
    fs::create_dir_all(&receiver_state).expect("receiver state");
    let authority = services.member.mission_authority_id();
    let source_store = Arc::new(
        Store::open_for_mission(source_state.join(STORE_FILE), authority).expect("source store"),
    );
    let receiver_store = Arc::new(
        Store::open_for_mission(receiver_state.join(STORE_FILE), authority)
            .expect("receiver store"),
    );
    seed_test_event_subscription(
        &receiver_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"page-policy-consume",
    );
    let mut source_sealer = open_test_sealer(&services.member);
    let source_id = publish_test_epoch_one_event(
        &source_store,
        &mut source_sealer,
        &services.topic,
        &services.scope,
        b"page-policy-source",
    );
    let receiver_peer = services.other.identity();
    let source_policy = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));

    let (receiver_result, source_result) = contact_test_pair_with_forwarding_results(
        TestForwardingNode {
            store: source_store.clone(),
            mission: services.member.clone(),
            policy: source_policy.clone(),
            clock: NodeCustodyClock::injected([0xd5; 16], 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: vec![TestCustodyPreopenRace::FinalPolicyChangeBeforeEventPage(
                1,
            )],
        },
        TestForwardingNode {
            store: receiver_store.clone(),
            mission: services.other.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected([0xd6; 16], 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
    )
    .await;
    assert!(
        receiver_result.is_err(),
        "receiver must observe failed page turn"
    );
    assert!(matches!(
        source_result,
        Err(NodeError::EmissionPolicyChanged)
    ));
    let cursor = source_store
        .event_page_attempt_cursor(receiver_peer, Priority::Routine)
        .expect("source cursor lookup")
        .expect("header emission advances the attempt cursor");
    assert_eq!(cursor.last_attempted(), *source_id.as_bytes());
    assert!(
        receiver_store
            .get_event(source_id)
            .expect("receiver Event lookup")
            .is_none(),
        "page-adjacent policy failure must emit no affected page"
    );
    assert_eq!(
        source_policy.snapshot().expect("changed policy").policy,
        EventEmissionPolicy::ReceiveOnly
    );

    drop(source_store);
    drop(receiver_store);
    fs::remove_dir_all(source_state).expect("source cleanup");
    fs::remove_dir_all(receiver_state).expect("receiver cleanup");
}

#[tokio::test]
async fn interrupted_event_page_preserves_prefix_and_reconnects_only_the_remainder() {
    const TEST_PAGE: usize = 2;
    let scope = Scope::new("test/page-interruption").expect("interruption scope");
    let topic = Topic::new("telemetry").expect("interruption topic");
    let access = ProvisioningAccess::member(scope.clone(), vec![1], vec![topic.clone()])
        .expect("interruption access");
    let mut provisioner =
        ReferenceProvisioner::from_seed([0x95; 32]).expect("interruption provisioner");
    let source_mission = UnprotectedReferenceMission::from_bytes(
        provisioner
            .issue_node(std::slice::from_ref(&access))
            .and_then(|bundle| bundle.to_bytes())
            .expect("source bundle"),
    )
    .expect("source mission");
    let receiver_mission = UnprotectedReferenceMission::from_bytes(
        provisioner
            .issue_node(&[access])
            .and_then(|bundle| bundle.to_bytes())
            .expect("receiver bundle"),
    )
    .expect("receiver mission");
    let source_state = root("page-interruption-source");
    let receiver_state = root("page-interruption-receiver");
    fs::create_dir_all(&source_state).expect("source state");
    fs::create_dir_all(&receiver_state).expect("receiver state");
    let authority = source_mission.mission_authority_id();
    let source_path = source_state.join(STORE_FILE);
    let source_store =
        Arc::new(Store::open_for_mission(&source_path, authority).expect("source store"));
    let receiver_path = receiver_state.join(STORE_FILE);
    let receiver_store =
        Arc::new(Store::open_for_mission(&receiver_path, authority).expect("receiver store"));
    seed_test_event_subscription(
        &receiver_store,
        EventSubscriptionMode::Consume,
        &topic,
        &scope,
        b"interruption-consume",
    );
    let mut source_sealer = open_test_sealer(&source_mission);
    let mut ids = Vec::new();
    for index in 0..=TEST_PAGE {
        let key = format!("telemetry-{index:04}");
        ids.push(publish_test_epoch_one_event(
            &source_store,
            &mut source_sealer,
            &topic,
            &scope,
            key.as_bytes(),
        ));
    }

    let (receiver_result, source_result) = contact_test_pair_with_forwarding_results(
        TestForwardingNode {
            store: source_store.clone(),
            mission: source_mission.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected([0xc1; 16], 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: vec![
                TestCustodyPreopenRace::EventPageTargetEntries(TEST_PAGE),
                TestCustodyPreopenRace::FailEventPageReceiveAfterPages(1),
            ],
        },
        TestForwardingNode {
            store: receiver_store.clone(),
            mission: receiver_mission.clone(),
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected([0xc2; 16], 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: vec![
                TestCustodyPreopenRace::EventPageTargetEntries(TEST_PAGE),
                TestCustodyPreopenRace::FailEventPageReceiveAfterPages(1),
            ],
        },
    )
    .await;
    let _source_result = source_result;
    assert!(
        receiver_result.is_err(),
        "injected post-commit interruption must fail receiver contact"
    );
    let durable_prefix = receiver_store.event_count().expect("durable prefix count") as usize;
    assert!(
        durable_prefix > 0,
        "the first page must commit a durable prefix"
    );
    assert!(
        durable_prefix < ids.len(),
        "the injected failure must leave a reconnect remainder"
    );
    drop(source_store);
    let custody = Store::inspect_existing(&source_path)
        .expect("source custody inspection")
        .custody_stats;
    assert_eq!(custody.peer_receipts, 0);
    assert_eq!(custody.retries, 0);
    let source_store =
        Arc::new(Store::open_for_mission(&source_path, authority).expect("reopen source store"));

    drop(receiver_store);
    let receiver_store = Arc::new(
        Store::open_for_mission(&receiver_path, authority).expect("reopen receiver store"),
    );
    let (receiver_receipt, source_receipt) = contact_test_pair(
        source_store.clone(),
        source_mission,
        receiver_store.clone(),
        receiver_mission,
    )
    .await;
    let reconnect_remainder = ids.len() - durable_prefix;
    assert_eq!(receiver_receipt.fetched, reconnect_remainder);
    assert_eq!(
        receiver_receipt.event_page_entries_received,
        reconnect_remainder
    );
    assert_eq!(source_receipt.offered, reconnect_remainder);
    assert_eq!(source_receipt.event_page_entries_sent, reconnect_remainder);
    assert_eq!(source_receipt.receiptful_event_offers, 0);
    assert_eq!(
        receiver_store.event_count().expect("converged count"),
        ids.len() as u64
    );
    for id in ids {
        assert!(
            receiver_store
                .get_event(id)
                .expect("converged Event lookup")
                .is_some()
        );
    }

    drop(source_store);
    drop(receiver_store);
    fs::remove_dir_all(source_state).expect("source cleanup");
    fs::remove_dir_all(receiver_state).expect("receiver cleanup");
}
