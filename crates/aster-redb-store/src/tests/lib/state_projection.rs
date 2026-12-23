use super::*;

#[test]
fn state_projection_retains_concurrent_superseded_and_tombstone_versions_and_rechecks_race() {
    let file = TestFile::new("State projection");
    let mut services = state_services(0xb2);
    let store = Store::open_for_mission(&file.0, services.authority).expect("open store");
    let policy = store.control_policy_snapshot().expect("settled policy");

    let first_reservation = store
        .reserve_state_with_policy(
            &policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reserve first concurrent State");
    let second_reservation = store
        .reserve_state_with_policy(
            &policy,
            services.second.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reserve second concurrent State");
    let (first, first_sealed, _) = reserved_state(
        &mut services.first,
        &mut services.reader,
        &first_reservation,
        b"asset/9",
        b"left",
        false,
        1,
    );
    let (second, second_sealed, _) = reserved_state(
        &mut services.second,
        &mut services.reader,
        &second_reservation,
        b"asset/9",
        b"right",
        false,
        1,
    );
    store
        .commit_reserved_state(&first_reservation, &first, &first_sealed)
        .expect("commit first concurrent State");
    store
        .commit_reserved_state(&second_reservation, &second, &second_sealed)
        .expect("commit second concurrent State");

    let raced = store
        .prepare_state_projection_with_policy(&policy, &state_topic(), &state_scope(), b"asset/9")
        .expect("prepare concurrent projection");
    assert_eq!(raced.candidates().len(), 2);
    assert_eq!(
        raced
            .candidates()
            .iter()
            .filter(|candidate| {
                candidate.disposition() == Some(StateVersionDisposition::Current)
            })
            .count(),
        1
    );
    assert_eq!(
        raced
            .candidates()
            .iter()
            .filter(|candidate| {
                candidate.disposition() == Some(StateVersionDisposition::Concurrent)
            })
            .count(),
        1
    );
    let expected_concurrent_winner = [first.item_id(), second.item_id()]
        .into_iter()
        .max()
        .expect("winner");
    assert_eq!(
        raced
            .current()
            .expect("current concurrent winner")
            .state
            .semantic_id,
        StateSemanticId::new(expected_concurrent_winner)
    );

    let successor_reservation = store
        .reserve_state_with_policy(
            &policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reserve causal successor");
    assert!(successor_reservation.context().observes(first.dot()));
    assert!(successor_reservation.context().observes(second.dot()));
    let (successor, successor_sealed, _) = reserved_state(
        &mut services.first,
        &mut services.reader,
        &successor_reservation,
        b"asset/9",
        b"joined",
        false,
        1,
    );
    store
        .commit_reserved_state(&successor_reservation, &successor, &successor_sealed)
        .expect("commit causal successor");
    assert!(matches!(
        store.require_state_projection_plan_with_policy(&policy, &raced),
        Err(StoreError::StateProjectionPlanChanged)
    ));

    let after_successor = store
        .prepare_state_projection_with_policy(&policy, &state_topic(), &state_scope(), b"asset/9")
        .expect("project causal successor");
    assert_eq!(after_successor.candidates().len(), 3);
    assert_eq!(
        after_successor
            .current()
            .expect("successor current")
            .state
            .semantic_id,
        StateSemanticId::new(successor.item_id())
    );
    assert_eq!(
        after_successor
            .candidates()
            .iter()
            .filter(|candidate| {
                candidate.disposition() == Some(StateVersionDisposition::Superseded)
            })
            .count(),
        2
    );

    let mut saw_live_winner = false;
    let mut saw_tombstone_winner = false;
    for index in 0..128u16 {
        let logical_key = format!("asset/tie/{index}").into_bytes();
        let live_tie_reservation = store
            .reserve_state_with_policy(
                &policy,
                services.first.identity(),
                &state_topic(),
                &state_scope(),
            )
            .expect("reserve concurrent live tie");
        let tombstone_tie_reservation = store
            .reserve_state_with_policy(
                &policy,
                services.second.identity(),
                &state_topic(),
                &state_scope(),
            )
            .expect("reserve concurrent tombstone tie");
        let (live_tie, live_tie_sealed, _) = reserved_state(
            &mut services.first,
            &mut services.reader,
            &live_tie_reservation,
            &logical_key,
            b"live",
            false,
            1,
        );
        let (tombstone_tie, tombstone_tie_sealed, _) = reserved_state(
            &mut services.second,
            &mut services.reader,
            &tombstone_tie_reservation,
            &logical_key,
            b"",
            true,
            1,
        );
        store
            .commit_reserved_state(&live_tie_reservation, &live_tie, &live_tie_sealed)
            .expect("commit concurrent live tie");
        store
            .commit_reserved_state(
                &tombstone_tie_reservation,
                &tombstone_tie,
                &tombstone_tie_sealed,
            )
            .expect("commit concurrent tombstone tie");
        let tie = store
            .prepare_state_projection_with_policy(
                &policy,
                &state_topic(),
                &state_scope(),
                &logical_key,
            )
            .expect("project live/tombstone tie");
        assert_eq!(tie.candidates().len(), 2);
        let tombstone_should_win = tombstone_tie.item_id() > live_tie.item_id();
        saw_tombstone_winner |= tombstone_should_win;
        saw_live_winner |= !tombstone_should_win;
        assert_eq!(
            tie.current().expect("tie winner").state.header.tombstone,
            tombstone_should_win,
            "concurrent tombstone must not receive delete-wins precedence"
        );
        if saw_live_winner && saw_tombstone_winner {
            break;
        }
    }
    assert!(
        saw_live_winner && saw_tombstone_winner,
        "deterministic fixture must exercise both semantic-ID ordering directions"
    );

    let tombstone_reservation = store
        .reserve_state_with_policy(
            &policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reserve tombstone");
    assert!(tombstone_reservation.context().observes(first.dot()));
    assert!(tombstone_reservation.context().observes(second.dot()));
    assert!(tombstone_reservation.context().observes(successor.dot()));
    let (tombstone, tombstone_sealed, _) = reserved_state(
        &mut services.first,
        &mut services.reader,
        &tombstone_reservation,
        b"asset/9",
        b"",
        true,
        1,
    );
    store
        .commit_reserved_state(&tombstone_reservation, &tombstone, &tombstone_sealed)
        .expect("commit tombstone");
    let projected = store
        .prepare_state_projection_with_policy(&policy, &state_topic(), &state_scope(), b"asset/9")
        .expect("project tombstone");
    assert_eq!(projected.candidates().len(), 4);
    let current_tombstone = projected.current().expect("current tombstone");
    assert_eq!(
        current_tombstone.state.semantic_id,
        StateSemanticId::new(tombstone.item_id())
    );
    assert!(current_tombstone.state.header.tombstone);
    assert_eq!(
        projected
            .candidates()
            .iter()
            .filter(|candidate| {
                candidate.disposition() == Some(StateVersionDisposition::Superseded)
            })
            .count(),
        3
    );
    for candidate in projected.candidates() {
        let (verified, _) = content_state(&mut services.reader, &candidate.state.sealed);
        assert_eq!(verified.item_id(), *candidate.state.semantic_id.as_bytes());
    }
    store
        .require_state_projection_plan_with_policy(&policy, &projected)
        .expect("exact projection recheck");

    drop(store);
    let reopened = Store::open_for_mission(&file.0, services.authority).expect("reopen store");
    let reopened_policy = reopened.control_policy_snapshot().expect("reopened policy");
    assert_eq!(
        reopened
            .prepare_state_projection_with_policy(
                &reopened_policy,
                &state_topic(),
                &state_scope(),
                b"asset/9",
            )
            .expect("reopened projection"),
        projected
    );
}

#[test]
fn event_and_state_share_causal_ledgers_but_keep_markers_and_inventory_disjoint() {
    let file = TestFile::new("Event State shared ledgers");
    let mut services = state_services(0xb3);
    let store = Store::open_for_mission(&file.0, services.authority).expect("open store");
    let publisher = services.first.identity();
    let policy = store.control_policy_snapshot().expect("settled policy");

    let first_state_reservation = store
        .reserve_state_with_policy(&policy, publisher, &state_topic(), &state_scope())
        .expect("reserve first State");
    let (first_state, first_state_sealed, _) = reserved_state(
        &mut services.first,
        &mut services.reader,
        &first_state_reservation,
        b"shared/key",
        b"one",
        false,
        1,
    );
    store
        .commit_reserved_state(&first_state_reservation, &first_state, &first_state_sealed)
        .expect("commit first State");

    let event_reservation = store
        .reserve_event_with_policy(&policy, publisher, &state_topic(), &state_scope())
        .expect("reserve interleaved Event");
    assert_eq!(event_reservation.counter(), 2);
    assert_eq!(event_reservation.event_sequence(), 1);
    assert!(event_reservation.context().observes(first_state.dot()));
    let event_header = event_reservation
        .header(
            Priority::Immediate,
            b"shared/event".to_vec(),
            None,
            3,
            false,
            1,
        )
        .expect("Event header");
    let event_sealed = services
        .first
        .seal_event(&event_header, b"evt")
        .expect("seal Event");
    let event = content_event(&mut services.reader, &event_sealed.bytes);
    store
        .commit_reserved_event(&event_reservation, &event, &event_sealed.bytes)
        .expect("commit Event");

    let second_state_reservation = store
        .reserve_state_with_policy(&policy, publisher, &state_topic(), &state_scope())
        .expect("reserve second State");
    assert_eq!(second_state_reservation.counter(), 3);
    assert!(second_state_reservation.context().observes(event.dot()));
    let (second_state, second_state_sealed, _) = reserved_state(
        &mut services.first,
        &mut services.reader,
        &second_state_reservation,
        b"shared/key",
        b"two",
        false,
        1,
    );
    store
        .commit_reserved_state(
            &second_state_reservation,
            &second_state,
            &second_state_sealed,
        )
        .expect("commit second State");

    assert_eq!(store.event_inventory().expect("Event inventory").len(), 1);
    assert_eq!(
        store
            .transfer_inventory()
            .expect("transfer inventory")
            .len(),
        1
    );
    assert_eq!(
        store
            .events_after(0, MAX_EVENT_PAGE)
            .expect("Event marker page")
            .iter()
            .map(|event| event.acceptance_marker)
            .collect::<Vec<_>>(),
        vec![1]
    );
    assert_eq!(store.state_stats().expect("State stats").states, 2);
    assert_eq!(
        store
            .state_stats()
            .expect("State stats")
            .last_acceptance_marker,
        2
    );
    drop(store);

    let inspection = Store::inspect_existing(&file.0).expect("read-only union audit");
    assert_eq!(inspection.event_stats.events, 1);
    assert_eq!(inspection.state_stats.states, 2);
    let reopened = Store::open_for_mission(&file.0, services.authority).expect("reopen union");
    let next_event = reopened
        .reserve_event(publisher, &state_topic(), &state_scope())
        .expect("reserve next Event");
    assert_eq!(next_event.counter(), 4);
    assert_eq!(next_event.event_sequence(), 2);
}

#[test]
fn event_state_cross_class_dot_equivocation_fails_atomically_in_both_orders() {
    let state_first_file = TestFile::new("State then Event dot equivocation");
    let mut state_first = state_services(0xb5);
    let store = Store::open_for_mission(&state_first_file.0, state_first.authority)
        .expect("open State-first store");
    let policy = store.control_policy_snapshot().expect("State-first policy");
    let reservation = store
        .reserve_state_with_policy(
            &policy,
            state_first.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reserve State first");
    let (state, state_sealed, _) = reserved_state(
        &mut state_first.first,
        &mut state_first.reader,
        &reservation,
        b"dot/key",
        b"state",
        false,
        1,
    );
    store
        .commit_reserved_state(&reservation, &state, &state_sealed)
        .expect("commit State first");
    let event_header = event_header(
        state_first.first.identity(),
        1,
        1,
        VersionVector::default(),
        b"dot/event",
        b"event",
        None,
    );
    let mut event_header = event_header;
    event_header.topic = state_topic();
    event_header.scope = state_scope();
    let event_sealed = state_first
        .first
        .seal_event(&event_header, b"event")
        .expect("seal conflicting Event");
    let event = content_event(&mut state_first.reader, &event_sealed.bytes);
    assert!(matches!(
        store.apply_verified_event(&event, &event_sealed.bytes),
        Err(StoreError::CausalEquivocation { counter: 1, .. })
    ));
    assert_eq!(store.event_stats().expect("Event stats").events, 0);
    assert_eq!(store.state_stats().expect("State stats").states, 1);
    drop(store);

    let event_first_file = TestFile::new("Event then State dot equivocation");
    let mut event_first = state_services(0xb6);
    let store = Store::open_for_mission(&event_first_file.0, event_first.authority)
        .expect("open Event-first store");
    let event_header = EnvelopeHeader {
        class: SemanticDataClass::Event,
        topic: state_topic(),
        scope: state_scope(),
        priority: Priority::Immediate,
        stamp: CausalStamp {
            dot: Dot {
                publisher: event_first.first.identity(),
                counter: 1,
            },
            context: VersionVector::default(),
        },
        event_sequence: Some(1),
        logical_key: b"dot/event".to_vec(),
        blob_route: None,
        ttl_ms: None,
        content_len: 5,
        tombstone: false,
        key_epoch: 1,
    };
    let event_sealed = event_first
        .first
        .seal_event(&event_header, b"event")
        .expect("seal first Event");
    let event = content_event(&mut event_first.reader, &event_sealed.bytes);
    store
        .apply_verified_event(&event, &event_sealed.bytes)
        .expect("commit Event first");
    let policy = store.control_policy_snapshot().expect("Event-first policy");
    let forged = StateReservation {
        control_policy: policy,
        publisher: event_first.first.identity(),
        topic: state_topic(),
        scope: state_scope(),
        previous_counter: 1,
        counter: 1,
        context: VersionVector::default(),
    };
    let (state, state_sealed, _) = reserved_state(
        &mut event_first.first,
        &mut event_first.reader,
        &forged,
        b"dot/key",
        b"state",
        false,
        1,
    );
    assert!(matches!(
        store.commit_reserved_state(&forged, &state, &state_sealed),
        Err(StoreError::CausalEquivocation { counter: 1, .. })
    ));
    assert_eq!(store.event_stats().expect("Event stats").events, 1);
    assert_eq!(store.state_stats().expect("State stats").states, 0);
}

#[test]
fn state_projection_never_withholds_structurally_inactive_or_corrupt_candidates() {
    let file = TestFile::new("State projection retained inactive");
    let mut services = state_services(0xb4);
    let store = Store::open_for_mission(&file.0, services.authority).expect("open store");
    let policy = store.control_policy_snapshot().expect("settled policy");
    let reservation = store
        .reserve_state_with_policy(
            &policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reserve State");
    let (state, sealed, _) = reserved_state(
        &mut services.first,
        &mut services.reader,
        &reservation,
        b"asset/corrupt",
        b"value",
        false,
        1,
    );
    store
        .commit_reserved_state(&reservation, &state, &sealed)
        .expect("commit State");

    let write = store.database.begin_write().expect("raw policy write");
    write
        .open_table(CONTROL_SCOPE_EPOCHS)
        .expect("scope epochs")
        .insert(
            state_scope().as_str(),
            encode_scope_epoch_index(2, ControlTransferId::new([0x44; 32])).as_slice(),
        )
        .expect("mark retained State stale");
    let transfer_id = StateTransferId::new(state.envelope_id());
    let mut corrupted = {
        let states = write.open_table(STATES).expect("State metadata");
        let encoded = states
            .get(transfer_id.as_bytes().as_slice())
            .expect("read State metadata")
            .expect("State metadata row");
        decode_state_metadata(encoded.value()).expect("decode State metadata")
    };
    corrupted.header.key_epoch = 0;
    let corrupted = encode_state_metadata(
        corrupted.transfer_id,
        corrupted.semantic_id,
        &corrupted.header,
    )
    .expect("encode corrupted structural metadata");
    write
        .open_table(STATES)
        .expect("State metadata")
        .insert(transfer_id.as_bytes().as_slice(), corrupted.as_slice())
        .expect("persist corrupted structural metadata");
    write.commit().expect("commit raw policy marker");

    let plan = store
        .prepare_state_projection_with_policy(
            &policy,
            &state_topic(),
            &state_scope(),
            b"asset/corrupt",
        )
        .expect("prepare inactive projection");
    assert_eq!(
        plan.candidates().len(),
        1,
        "inactive row must not be withheld"
    );
    assert_eq!(plan.candidates()[0].disposition(), None);
    let (verified, opened) =
        content_state(&mut services.reader, &plan.candidates()[0].state.sealed);
    assert_eq!(opened, b"value");
    assert_eq!(verified.header().key_epoch, 1);
    assert_eq!(plan.candidates()[0].state.header.key_epoch, 0);
    assert_ne!(verified.header(), &plan.candidates()[0].state.header);
    store
        .require_state_projection_plan_with_policy(&policy, &plan)
        .expect("inactive complete-set recheck");

    let cleanup = store.database.begin_write().expect("raw cleanup write");
    cleanup
        .open_table(CONTROL_SCOPE_EPOCHS)
        .expect("scope epochs")
        .remove(state_scope().as_str())
        .expect("remove synthetic scope epoch");
    cleanup.commit().expect("commit cleanup");
    drop(store);

    let database = Database::open(&file.0).expect("raw corruption store");
    let write = database.begin_write().expect("raw corruption write");
    let key = state_group_version_key(
        &state_topic(),
        &state_scope(),
        b"asset/corrupt",
        StateSemanticId::new(state.item_id()),
    )
    .expect("group key");
    write
        .open_table(STATE_GROUP_VERSIONS)
        .expect("State groups")
        .remove(key.as_slice())
        .expect("remove group row");
    write.commit().expect("commit group corruption");
    drop(database);
    assert!(matches!(
        Store::inspect_existing(&file.0),
        Err(StoreError::StateInvariant(_))
    ));
    assert!(matches!(
        Store::open_for_mission(&file.0, services.authority),
        Err(StoreError::StateInvariant(_))
    ));
}

#[test]
fn remote_state_ingest_is_policy_bound_idempotent_and_inventory_typed() {
    let origin_file = TestFile::new("remote State origin");
    let receiver_file = TestFile::new("remote State receiver");
    let mut services = state_services(0xe1);
    let origin = Store::open_for_mission(&origin_file.0, services.authority).expect("State origin");
    let receiver =
        Store::open_for_mission(&receiver_file.0, services.authority).expect("State receiver");
    let origin_policy = origin.control_policy_snapshot().expect("origin policy");
    let reservation = origin
        .reserve_state_with_policy(
            &origin_policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("origin reservation");
    let (state, sealed, _) = reserved_state(
        &mut services.first,
        &mut services.reader,
        &reservation,
        b"asset/network-state",
        b"ready",
        false,
        1,
    );
    origin
        .commit_reserved_state_with_policy(&origin_policy, &reservation, &state, &sealed)
        .expect("origin commit");

    let receiver_policy = receiver.control_policy_snapshot().expect("receiver policy");
    let inserted = receiver
        .apply_verified_state_with_policy(&receiver_policy, &state, &sealed)
        .expect("remote State insert");
    assert!(inserted.inserted());
    let duplicate = receiver
        .apply_verified_state_with_policy(&receiver_policy, &state, &sealed)
        .expect("remote State replay");
    assert!(!duplicate.inserted());
    let inventory = receiver
        .state_inventory_with_policy(&receiver_policy)
        .expect("State inventory");
    assert_eq!(inventory.len(), 1);
    assert_eq!(
        inventory.iter().copied().collect::<Vec<_>>(),
        vec![StateTransferId::new(state.envelope_id())]
    );
    assert_eq!(inventory.reconciliation_snapshot().len(), 1);
}
