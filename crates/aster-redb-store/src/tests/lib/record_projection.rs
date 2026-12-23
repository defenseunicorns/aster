use super::*;

#[test]
fn record_projection_is_arrival_independent_retains_n_way_heads_and_has_no_delete_wins() {
    let first_file = TestFile::new("Record projection order one");
    let second_file = TestFile::new("Record projection order two");
    let mut services = state_services(0xc2);
    let first_store =
        Store::open_for_mission(&first_file.0, services.authority).expect("first store");
    let second_store =
        Store::open_for_mission(&second_file.0, services.authority).expect("second store");
    let policy = first_store.control_policy_snapshot().expect("policy");
    assert_eq!(
        second_store
            .control_policy_snapshot()
            .expect("second policy"),
        policy
    );
    let first_reservation = first_store
        .reserve_record_with_policy(
            &policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("first reservation");
    let second_reservation = first_store
        .reserve_record_with_policy(
            &policy,
            services.second.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("second reservation");
    let third_reservation = first_store
        .reserve_record_with_policy(
            &policy,
            services.reader.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("third reservation");
    let (first, first_sealed, _) = reserved_record(
        &mut services.first,
        &mut services.reader,
        &first_reservation,
        b"record/n-way",
        b"first",
        false,
        1,
    );
    let (second, second_sealed, _) = reserved_record(
        &mut services.second,
        &mut services.reader,
        &second_reservation,
        b"record/n-way",
        b"second",
        false,
        1,
    );
    let third_header = third_reservation
        .header(Priority::Immediate, b"record/n-way".to_vec(), 0, true, 1)
        .expect("tombstone header");
    let third_sealed = services
        .reader
        .seal_record(&third_header, b"")
        .expect("seal tombstone")
        .bytes;
    let (third, opened) = content_record(&mut services.first, &third_sealed);
    assert!(opened.is_empty());

    for (reservation, record, sealed) in [
        (&first_reservation, &first, first_sealed.as_slice()),
        (&second_reservation, &second, second_sealed.as_slice()),
        (&third_reservation, &third, third_sealed.as_slice()),
    ] {
        first_store
            .commit_reserved_record_with_policy(&policy, reservation, record, sealed)
            .expect("first arrival order");
    }
    for (reservation, record, sealed) in [
        (&third_reservation, &third, third_sealed.as_slice()),
        (&first_reservation, &first, first_sealed.as_slice()),
        (&second_reservation, &second, second_sealed.as_slice()),
    ] {
        second_store
            .commit_reserved_record_with_policy(&policy, reservation, record, sealed)
            .expect("second arrival order");
    }
    let first_plan = first_store
        .prepare_record_projection_with_policy(
            &policy,
            &state_topic(),
            &state_scope(),
            b"record/n-way",
        )
        .expect("first projection");
    let second_plan = second_store
        .prepare_record_projection_with_policy(
            &policy,
            &state_topic(),
            &state_scope(),
            b"record/n-way",
        )
        .expect("second projection");
    let roles = |plan: &RecordProjectionPlan| {
        plan.candidates()
            .iter()
            .map(|candidate| (candidate.record().semantic_id, candidate.disposition()))
            .collect::<Vec<_>>()
    };
    assert_eq!(roles(&first_plan), roles(&second_plan));
    assert_eq!(first_plan.heads().count(), 3);
    assert_eq!(
        first_plan
            .current()
            .expect("deterministic current")
            .record()
            .semantic_id,
        [first.item_id(), second.item_id(), third.item_id()]
            .into_iter()
            .map(RecordSemanticId::new)
            .max()
            .expect("maximum ID")
    );
    let tombstone = first_plan
        .candidates()
        .iter()
        .find(|candidate| candidate.record().header.tombstone)
        .expect("retained tombstone");
    assert!(matches!(
        tombstone.disposition(),
        Some(RecordVersionDisposition::Current | RecordVersionDisposition::Concurrent)
    ));
    assert_eq!(
        first_plan
            .candidates()
            .iter()
            .filter(|candidate| candidate.record().header.tombstone)
            .count(),
        1
    );
}

#[test]
fn record_conflicts_require_explicit_stale_guard_and_resolution_intent_binds_heads() {
    let file = TestFile::new("Record explicit resolution");
    let mut services = state_services(0xc3);
    let store = Store::open_for_mission(&file.0, services.authority).expect("Record store");
    let policy = store.control_policy_snapshot().expect("policy");
    let first_reservation = store
        .reserve_record_with_policy(
            &policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("first reservation");
    let second_reservation = store
        .reserve_record_with_policy(
            &policy,
            services.second.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("second reservation");
    let (first, first_sealed, _) = reserved_record(
        &mut services.first,
        &mut services.reader,
        &first_reservation,
        b"record/conflict",
        b"left",
        false,
        1,
    );
    let (second, second_sealed, _) = reserved_record(
        &mut services.second,
        &mut services.reader,
        &second_reservation,
        b"record/conflict",
        b"right",
        false,
        1,
    );
    store
        .commit_reserved_record_with_policy(&policy, &first_reservation, &first, &first_sealed)
        .expect("commit left");
    store
        .commit_reserved_record_with_policy(&policy, &second_reservation, &second, &second_sealed)
        .expect("commit right");
    let conflict = store
        .prepare_record_projection_with_policy(
            &policy,
            &state_topic(),
            &state_scope(),
            b"record/conflict",
        )
        .expect("conflict plan");
    assert_eq!(conflict.heads().count(), 2);

    let resolution_operation =
        RecordOperationKey::new(b"record/resolve/1".to_vec()).expect("resolution key");
    let resolution_reservation = store
        .reserve_record_with_policy(
            &policy,
            services.reader.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("resolution reservation");
    let resolution_header = resolution_reservation
        .header(
            Priority::Immediate,
            b"record/conflict".to_vec(),
            6,
            false,
            1,
        )
        .expect("resolution header");
    let resolution_intent = RecordPublicationIntent::new(
        services.reader.identity(),
        state_topic(),
        state_scope(),
        Priority::Immediate,
        b"record/conflict".to_vec(),
        b"merged",
        false,
    )
    .expect("resolution intent");
    let resolution_sealed = services
        .reader
        .seal_record(&resolution_header, b"merged")
        .expect("seal resolution")
        .bytes;
    let (resolution_record, opened) = content_record(&mut services.first, &resolution_sealed);
    assert_eq!(opened, b"merged");
    let publication =
        RecordOperationRequest::new(&resolution_operation, &resolution_intent, b"merged")
            .expect("resolution publication");

    let before = store.record_stats().expect("stats before implicit merge");
    assert!(matches!(
        store.commit_reserved_record_once_with_policy(
            &policy,
            &publication,
            &resolution_reservation,
            &resolution_record,
            &resolution_sealed,
        ),
        Err(StoreError::RecordConflictRequiresResolution)
    ));
    assert_eq!(store.record_stats().expect("rollback stats"), before);

    // Reserve a branch before resolution so it can become a later sibling
    // without implicitly observing the successful resolution revision.
    let later_branch_reservation = store
        .reserve_record_with_policy(
            &policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("pre-resolution branch reservation");
    let (later_branch, later_branch_sealed, _) = reserved_record(
        &mut services.first,
        &mut services.second,
        &later_branch_reservation,
        b"record/conflict",
        b"later",
        false,
        1,
    );
    let resolution =
        RecordResolutionRequest::new(&publication, &conflict).expect("resolution request");
    let resolved = store
        .commit_reserved_record_resolution_once_with_policy(
            &policy,
            &resolution,
            &resolution_reservation,
            &resolution_record,
            &resolution_sealed,
        )
        .expect("explicit resolution");
    assert!(matches!(resolved, RecordOnceOutcome::Inserted { .. }));
    store
        .commit_reserved_record_with_policy(
            &policy,
            &later_branch_reservation,
            &later_branch,
            &later_branch_sealed,
        )
        .expect("later concurrent branch");
    let later_conflict = store
        .prepare_record_projection_with_policy(
            &policy,
            &state_topic(),
            &state_scope(),
            b"record/conflict",
        )
        .expect("later conflict");
    assert_eq!(later_conflict.heads().count(), 2);

    let retry_reservation = store
        .reserve_record_with_policy(
            &policy,
            services.reader.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("retry reservation");
    let (retry_record, retry_sealed, retry_intent) = reserved_record(
        &mut services.reader,
        &mut services.second,
        &retry_reservation,
        b"record/conflict",
        b"merged",
        false,
        1,
    );
    let retry_publication =
        RecordOperationRequest::new(&resolution_operation, &retry_intent, b"merged")
            .expect("retry publication");
    let stale_operation =
        RecordOperationKey::new(b"record/resolve/stale".to_vec()).expect("stale key");
    let stale_publication = RecordOperationRequest::new(&stale_operation, &retry_intent, b"merged")
        .expect("stale publication");
    let stale_resolution = RecordResolutionRequest::new(&stale_publication, &conflict)
        .expect("stale resolution guard");
    let stable = store.record_stats().expect("stable stats");
    assert!(matches!(
        store.commit_reserved_record_resolution_once_with_policy(
            &policy,
            &stale_resolution,
            &retry_reservation,
            &retry_record,
            &retry_sealed,
        ),
        Err(StoreError::RecordProjectionPlanChanged)
    ));
    assert_eq!(
        store
            .record_for_operation(&stale_operation)
            .expect("stale operation lookup"),
        None
    );
    assert_eq!(store.record_stats().expect("stale rollback"), stable);
    let different_guard = RecordResolutionRequest::new(&retry_publication, &later_conflict)
        .expect("different resolution guard");
    assert!(matches!(
        store.commit_reserved_record_resolution_once_with_policy(
            &policy,
            &different_guard,
            &retry_reservation,
            &retry_record,
            &retry_sealed,
        ),
        Err(StoreError::RecordOperationConflict)
    ));
    assert_eq!(store.record_stats().expect("conflict rollback"), stable);
    let original_guard =
        RecordResolutionRequest::new(&retry_publication, &conflict).expect("original guard retry");
    let existing = store
        .commit_reserved_record_resolution_once_with_policy(
            &policy,
            &original_guard,
            &retry_reservation,
            &retry_record,
            &retry_sealed,
        )
        .expect("original exact guard retry");
    assert!(matches!(existing, RecordOnceOutcome::Existing { .. }));
    assert_eq!(existing.record(), resolved.record());

    // An authorized exact retry may reseal at the current epoch while the
    // durable result remains the original immutable revision. Current epoch
    // is enforced before operation lookup; the old plan is used only to
    // reproduce the same plan-bound operation digest.
    let write = store.database.begin_write().expect("synthetic rekey write");
    write
        .open_table(CONTROL_SCOPE_EPOCHS)
        .expect("scope epochs")
        .insert(
            state_scope().as_str(),
            encode_scope_epoch_index(2, ControlTransferId::new([0xd2; 32])).as_slice(),
        )
        .expect("activate synthetic epoch");
    write.commit().expect("commit synthetic epoch");
    let rekey_reservation = store
        .reserve_record_with_policy(
            &policy,
            services.reader.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("post-rekey retry reservation");
    let (rekey_record, rekey_sealed, rekey_intent) = reserved_record(
        &mut services.reader,
        &mut services.second,
        &rekey_reservation,
        b"record/conflict",
        b"merged",
        false,
        2,
    );
    let rekey_publication =
        RecordOperationRequest::new(&resolution_operation, &rekey_intent, b"merged")
            .expect("post-rekey publication");
    let rekey_resolution = RecordResolutionRequest::new(&rekey_publication, &conflict)
        .expect("post-rekey exact guard");
    let rekey_existing = store
        .commit_reserved_record_resolution_once_with_policy(
            &policy,
            &rekey_resolution,
            &rekey_reservation,
            &rekey_record,
            &rekey_sealed,
        )
        .expect("authorized post-rekey exact retry");
    assert!(matches!(rekey_existing, RecordOnceOutcome::Existing { .. }));
    assert_eq!(rekey_existing.record(), resolved.record());
}

#[test]
fn concurrent_record_tombstone_and_edit_cover_both_semantic_id_directions() {
    for (seed, edit_should_be_greater) in [(0xc6, true), (0xc7, false)] {
        let file = TestFile::new("Record tombstone ID direction");
        let mut services = state_services(seed);
        let store = Store::open_for_mission(&file.0, services.authority).expect("Record store");
        let policy = store.control_policy_snapshot().expect("policy");
        let tombstone_reservation = store
            .reserve_record_with_policy(
                &policy,
                services.first.identity(),
                &state_topic(),
                &state_scope(),
            )
            .expect("tombstone reservation");
        let edit_reservation = store
            .reserve_record_with_policy(
                &policy,
                services.second.identity(),
                &state_topic(),
                &state_scope(),
            )
            .expect("edit reservation");
        let tombstone_header = tombstone_reservation
            .header(
                Priority::Immediate,
                b"record/tombstone-order".to_vec(),
                0,
                true,
                1,
            )
            .expect("tombstone header");
        let tombstone_sealed = services
            .first
            .seal_record(&tombstone_header, b"")
            .expect("seal tombstone")
            .bytes;
        let (tombstone, opened) = content_record(&mut services.reader, &tombstone_sealed);
        assert!(opened.is_empty());
        let tombstone_id = RecordSemanticId::new(tombstone.item_id());

        let (edit, edit_sealed) = (0..4096u32)
            .find_map(|index| {
                let payload = format!("edit-{index}").into_bytes();
                let header = edit_reservation
                    .header(
                        Priority::Immediate,
                        b"record/tombstone-order".to_vec(),
                        payload.len() as u64,
                        false,
                        1,
                    )
                    .expect("edit header");
                let sealed = services
                    .second
                    .seal_record(&header, &payload)
                    .expect("seal edit")
                    .bytes;
                let (record, opened) = content_record(&mut services.reader, &sealed);
                assert_eq!(opened, payload);
                let edit_id = RecordSemanticId::new(record.item_id());
                ((edit_id > tombstone_id) == edit_should_be_greater).then_some((record, sealed))
            })
            .expect("find requested semantic-ID direction");
        let edit_id = RecordSemanticId::new(edit.item_id());
        assert_eq!(edit_id > tombstone_id, edit_should_be_greater);
        store
            .commit_reserved_record_with_policy(
                &policy,
                &tombstone_reservation,
                &tombstone,
                &tombstone_sealed,
            )
            .expect("commit tombstone");
        store
            .commit_reserved_record_with_policy(&policy, &edit_reservation, &edit, &edit_sealed)
            .expect("commit edit");
        let plan = store
            .prepare_record_projection_with_policy(
                &policy,
                &state_topic(),
                &state_scope(),
                b"record/tombstone-order",
            )
            .expect("projection");
        assert_eq!(plan.heads().count(), 2);
        let tombstone_role = plan
            .candidates()
            .iter()
            .find(|candidate| candidate.record().semantic_id == tombstone_id)
            .expect("tombstone candidate")
            .disposition();
        let edit_role = plan
            .candidates()
            .iter()
            .find(|candidate| candidate.record().semantic_id == edit_id)
            .expect("edit candidate")
            .disposition();
        if edit_should_be_greater {
            assert_eq!(edit_role, Some(RecordVersionDisposition::Current));
            assert_eq!(tombstone_role, Some(RecordVersionDisposition::Concurrent));
        } else {
            assert_eq!(tombstone_role, Some(RecordVersionDisposition::Current));
            assert_eq!(edit_role, Some(RecordVersionDisposition::Concurrent));
        }
    }
}

#[test]
fn event_state_and_record_share_dot_high_water_and_frontier_but_not_markers_or_inventory() {
    let file = TestFile::new("Event State Record shared ledgers");
    let mut services = state_services(0xc8);
    let store = Store::open_for_mission(&file.0, services.authority).expect("shared store");
    let policy = store.control_policy_snapshot().expect("policy");
    let publisher = services.first.identity();

    let record_reservation = store
        .reserve_record_with_policy(&policy, publisher, &state_topic(), &state_scope())
        .expect("first Record reservation");
    assert_eq!(record_reservation.counter(), 1);
    let (record, record_sealed, _) = reserved_record(
        &mut services.first,
        &mut services.reader,
        &record_reservation,
        b"cross/record",
        b"record",
        false,
        1,
    );
    store
        .commit_reserved_record_with_policy(&policy, &record_reservation, &record, &record_sealed)
        .expect("commit Record");

    let state_reservation = store
        .reserve_state_with_policy(&policy, publisher, &state_topic(), &state_scope())
        .expect("State reservation");
    assert_eq!(state_reservation.counter(), 2);
    assert!(
        state_reservation
            .context()
            .observes(record.header().stamp.dot)
    );
    let (state, state_sealed, _) = reserved_state(
        &mut services.first,
        &mut services.reader,
        &state_reservation,
        b"cross/state",
        b"state",
        false,
        1,
    );
    store
        .commit_reserved_state_with_policy(&policy, &state_reservation, &state, &state_sealed)
        .expect("commit State");

    let event_reservation = store
        .reserve_event_with_policy(&policy, publisher, &state_topic(), &state_scope())
        .expect("Event reservation");
    assert_eq!(event_reservation.counter(), 3);
    assert_eq!(event_reservation.event_sequence(), 1);
    assert!(
        event_reservation
            .context()
            .observes(state.header().stamp.dot)
    );
    let event_header = event_reservation
        .header(
            Priority::Immediate,
            b"cross/event".to_vec(),
            None,
            5,
            false,
            1,
        )
        .expect("Event header");
    let event_sealed = services
        .first
        .seal_event(&event_header, b"event")
        .expect("seal Event")
        .bytes;
    let event = content_event(&mut services.reader, &event_sealed);
    store
        .commit_reserved_event_with_policy(&policy, &event_reservation, &event, &event_sealed)
        .expect("commit Event");

    let next = store
        .reserve_record_with_policy(&policy, publisher, &state_topic(), &state_scope())
        .expect("next Record reservation");
    assert_eq!(next.counter(), 4);
    assert!(next.context().observes(event.header().stamp.dot));
    assert_eq!(store.record_stats().expect("Record stats").records, 1);
    assert_eq!(store.state_stats().expect("State stats").states, 1);
    assert_eq!(store.event_stats().expect("Event stats").events, 1);
    let inventory = store.event_inventory().expect("Event-only inventory");
    assert_eq!(inventory.len(), 1);
    assert_eq!(
        inventory.iter().copied().collect::<Vec<_>>(),
        vec![EventTransferId::new(event.envelope_id())]
    );
    drop(store);
    let inspection = Store::inspect_existing(&file.0).expect("shared strict inspection");
    assert_eq!(inspection.record_stats.records, 1);
    assert_eq!(inspection.state_stats.states, 1);
    assert_eq!(inspection.event_stats.events, 1);
}

#[test]
fn remote_record_ingest_preserves_disconnected_siblings_without_merge_code() {
    let first_file = TestFile::new("remote Record first origin");
    let second_file = TestFile::new("remote Record second origin");
    let receiver_file = TestFile::new("remote Record receiver");
    let mut services = state_services(0xe2);
    let first = Store::open_for_mission(&first_file.0, services.authority).expect("first origin");
    let second =
        Store::open_for_mission(&second_file.0, services.authority).expect("second origin");
    let receiver =
        Store::open_for_mission(&receiver_file.0, services.authority).expect("Record receiver");
    let first_policy = first.control_policy_snapshot().expect("first policy");
    let second_policy = second.control_policy_snapshot().expect("second policy");
    let first_reservation = first
        .reserve_record_with_policy(
            &first_policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("first reservation");
    let second_reservation = second
        .reserve_record_with_policy(
            &second_policy,
            services.second.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("second reservation");
    let (first_record, first_sealed, _) = reserved_record(
        &mut services.first,
        &mut services.reader,
        &first_reservation,
        b"asset/network-record",
        b"alpha",
        false,
        1,
    );
    let (second_record, second_sealed, _) = reserved_record(
        &mut services.second,
        &mut services.reader,
        &second_reservation,
        b"asset/network-record",
        b"bravo",
        false,
        1,
    );
    first
        .commit_reserved_record_with_policy(
            &first_policy,
            &first_reservation,
            &first_record,
            &first_sealed,
        )
        .expect("first origin commit");
    second
        .commit_reserved_record_with_policy(
            &second_policy,
            &second_reservation,
            &second_record,
            &second_sealed,
        )
        .expect("second origin commit");

    let receiver_policy = receiver.control_policy_snapshot().expect("receiver policy");
    receiver
        .apply_verified_record_with_policy(&receiver_policy, &second_record, &second_sealed)
        .expect("second remote revision");
    receiver
        .apply_verified_record_with_policy(&receiver_policy, &first_record, &first_sealed)
        .expect("first remote revision");
    let duplicate = receiver
        .apply_verified_record_with_policy(&receiver_policy, &first_record, &first_sealed)
        .expect("remote Record replay");
    assert!(!duplicate.inserted());

    let plan = receiver
        .prepare_record_projection_with_policy(
            &receiver_policy,
            &state_topic(),
            &state_scope(),
            b"asset/network-record",
        )
        .expect("Record conflict projection");
    assert_eq!(plan.heads().count(), 2);
    let inventory = receiver
        .record_inventory_with_policy(&receiver_policy)
        .expect("Record inventory");
    assert_eq!(inventory.len(), 2);
    assert_eq!(inventory.reconciliation_snapshot().len(), 2);
}
