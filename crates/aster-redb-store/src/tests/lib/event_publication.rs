use super::*;

#[test]
fn event_group_reservation_is_serial_equivalent_and_requires_unchanged_store() {
    let file = TestFile::new("event-group-reservation");
    let mut services = event_services(0x70);
    let publisher = services.publisher.identity();
    let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
    let policy = store.control_policy_snapshot().expect("settled policy");

    let predecessor_payload = b"cross-topic predecessor";
    let predecessor_reservation = store
        .reserve_event_with_policy(&policy, publisher, &event_topic(), &event_scope())
        .expect("reserve predecessor");
    let predecessor_header = predecessor_reservation
        .header(
            Priority::Immediate,
            b"predecessor".to_vec(),
            None,
            predecessor_payload.len() as u64,
            false,
            1,
        )
        .expect("predecessor header");
    let predecessor_sealed = services
        .publisher
        .seal_event(&predecessor_header, predecessor_payload)
        .expect("seal predecessor");
    let predecessor_event = content_event(&mut services.reader, &predecessor_sealed.bytes);
    store
        .commit_reserved_event_with_policy(
            &policy,
            &predecessor_reservation,
            &predecessor_event,
            &predecessor_sealed.bytes,
        )
        .expect("commit predecessor");
    let predecessor = EventSemanticId::new(predecessor_event.item_id());

    let reservations = store
        .reserve_event_group_with_policy(
            &policy,
            publisher,
            &reaction_topic(),
            &event_scope(),
            &[None, Some(predecessor), None],
        )
        .expect("reserve ordered group");
    assert_eq!(reservations.len(), 3);
    assert_eq!(reservations[0].counter(), 2);
    assert_eq!(reservations[1].counter(), 3);
    assert_eq!(reservations[2].counter(), 4);
    assert_eq!(reservations[0].event_sequence(), 1);
    assert_eq!(reservations[1].event_sequence(), 2);
    assert_eq!(reservations[2].event_sequence(), 3);
    assert!(reservations[1].context().observes(Dot {
        publisher,
        counter: reservations[0].counter(),
    }));
    assert!(reservations[1].context().observes(predecessor_event.dot()));
    assert!(reservations[2].context().observes(Dot {
        publisher,
        counter: reservations[1].counter(),
    }));

    let intervening_payload = b"advance durable publisher state";
    let intervening_reservation = store
        .reserve_event_with_policy(&policy, publisher, &event_topic(), &event_scope())
        .expect("reserve intervening Event");
    let intervening_header = intervening_reservation
        .header(
            Priority::Immediate,
            b"intervening".to_vec(),
            None,
            intervening_payload.len() as u64,
            false,
            1,
        )
        .expect("intervening header");
    let intervening_sealed = services
        .publisher
        .seal_event(&intervening_header, intervening_payload)
        .expect("seal intervening Event");
    let intervening_event = content_event(&mut services.reader, &intervening_sealed.bytes);
    store
        .commit_reserved_event_with_policy(
            &policy,
            &intervening_reservation,
            &intervening_event,
            &intervening_sealed.bytes,
        )
        .expect("commit intervening Event");

    let stale_payload = b"stale first group member";
    let stale_header = reservations[0]
        .header(
            Priority::Immediate,
            b"stale".to_vec(),
            None,
            stale_payload.len() as u64,
            false,
            1,
        )
        .expect("stale header");
    let stale_sealed = services
        .publisher
        .seal_event(&stale_header, stale_payload)
        .expect("seal stale Event");
    let stale_event = content_event(&mut services.reader, &stale_sealed.bytes);
    assert!(matches!(
        store.commit_reserved_event_with_policy(
            &policy,
            &reservations[0],
            &stale_event,
            &stale_sealed.bytes,
        ),
        Err(StoreError::ReservationChanged)
    ));
}

#[test]
fn event_group_commit_is_atomic_restart_idempotent_and_counts_one_writer() {
    let file = TestFile::new("event-group-commit");
    let mut services = event_services(0x72);
    let publisher = services.publisher.identity();
    let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
    let policy = store.control_policy_snapshot().expect("settled policy");
    let reservations = store
        .reserve_event_group_with_policy(
            &policy,
            publisher,
            &event_topic(),
            &event_scope(),
            &[None, None],
        )
        .expect("reserve commit group");

    let first_payload = b"first grouped Event";
    let first_header = reservations[0]
        .header(
            Priority::Immediate,
            b"group/first".to_vec(),
            None,
            first_payload.len() as u64,
            false,
            1,
        )
        .expect("first header");
    let first_intent = event_publication_intent(&first_header, first_payload);
    let first_key = EventOperationKey::new(b"group/first/once".to_vec()).expect("first key");
    let first_request = EventOperationRequest::new(&first_key, &first_intent, first_payload, None)
        .expect("first request");
    let first_sealed = services
        .publisher
        .seal_event(&first_header, first_payload)
        .expect("seal first");
    let first_event = content_event(&mut services.reader, &first_sealed.bytes);

    let second_payload = b"second grouped Event";
    let second_header = reservations[1]
        .header(
            Priority::Routine,
            b"group/second".to_vec(),
            None,
            second_payload.len() as u64,
            false,
            1,
        )
        .expect("second header");
    let second_intent = event_publication_intent(&second_header, second_payload);
    let second_key = EventOperationKey::new(b"group/second/once".to_vec()).expect("second key");
    let second_request =
        EventOperationRequest::new(&second_key, &second_intent, second_payload, None)
            .expect("second request");
    let second_sealed = services
        .publisher
        .seal_event(&second_header, second_payload)
        .expect("seal second");
    let second_event = content_event(&mut services.reader, &second_sealed.bytes);

    let commits = [
        ReservedEventOnceCommit::new(
            &first_request,
            &reservations[0],
            &first_event,
            &first_sealed.bytes,
        ),
        ReservedEventOnceCommit::new(
            &second_request,
            &reservations[1],
            &second_event,
            &second_sealed.bytes,
        ),
    ];
    let committed = store
        .commit_reserved_event_group_once_with_policy(&policy, &commits)
        .expect("commit group");
    assert_eq!(committed.writer_commits(), 1);
    assert!(
        committed
            .outcomes()
            .iter()
            .all(|outcome| matches!(outcome, EventOnceOutcome::Inserted { .. }))
    );
    assert_eq!(store.event_stats().expect("group stats").events, 2);
    drop(store);

    let reopened = Store::open_for_mission(&file.0, services.authority).expect("reopen");
    let retry_policy = reopened.control_policy_snapshot().expect("retry policy");
    let retried = reopened
        .commit_reserved_event_group_once_with_policy(&retry_policy, &commits)
        .expect("retry exact group");
    assert_eq!(retried.writer_commits(), 0);
    assert!(
        retried
            .outcomes()
            .iter()
            .all(|outcome| matches!(outcome, EventOnceOutcome::Existing { .. }))
    );
    let next = reopened
        .reserve_event_with_policy(&retry_policy, publisher, &event_topic(), &event_scope())
        .expect("reserve after retry");
    assert_eq!(next.counter(), 3);
    assert_eq!(next.event_sequence(), 3);
}

#[test]
fn event_group_commit_duplicate_and_conflict_preserve_exact_operation_frontier() {
    let duplicate_file = TestFile::new("event-group-duplicate");
    let mut duplicate_services = event_services(0x73);
    let duplicate_store = Store::open_for_mission(&duplicate_file.0, duplicate_services.authority)
        .expect("duplicate store");
    let duplicate_policy = duplicate_store
        .control_policy_snapshot()
        .expect("duplicate policy");
    let duplicate_reservation = duplicate_store
        .reserve_event_group_with_policy(
            &duplicate_policy,
            duplicate_services.publisher.identity(),
            &event_topic(),
            &event_scope(),
            &[None],
        )
        .expect("duplicate reservation")
        .remove(0);
    let duplicate_payload = b"same grouped operation";
    let duplicate_header = duplicate_reservation
        .header(
            Priority::Immediate,
            b"group/duplicate".to_vec(),
            None,
            duplicate_payload.len() as u64,
            false,
            1,
        )
        .expect("duplicate header");
    let duplicate_intent = event_publication_intent(&duplicate_header, duplicate_payload);
    let duplicate_key =
        EventOperationKey::new(b"group/duplicate/once".to_vec()).expect("duplicate key");
    let duplicate_request =
        EventOperationRequest::new(&duplicate_key, &duplicate_intent, duplicate_payload, None)
            .expect("duplicate request");
    let duplicate_sealed = duplicate_services
        .publisher
        .seal_event(&duplicate_header, duplicate_payload)
        .expect("seal duplicate");
    let duplicate_event = content_event(&mut duplicate_services.reader, &duplicate_sealed.bytes);
    let duplicate_commits = [
        ReservedEventOnceCommit::new(
            &duplicate_request,
            &duplicate_reservation,
            &duplicate_event,
            &duplicate_sealed.bytes,
        ),
        ReservedEventOnceCommit::new(
            &duplicate_request,
            &duplicate_reservation,
            &duplicate_event,
            &duplicate_sealed.bytes,
        ),
    ];
    let duplicate_outcome = duplicate_store
        .commit_reserved_event_group_once_with_policy(&duplicate_policy, &duplicate_commits)
        .expect("commit duplicate group");
    assert_eq!(duplicate_outcome.writer_commits(), 1);
    assert!(matches!(
        duplicate_outcome.outcomes(),
        [
            EventOnceOutcome::Inserted { .. },
            EventOnceOutcome::Existing { .. }
        ]
    ));
    let duplicate_next = duplicate_store
        .reserve_event_with_policy(
            &duplicate_policy,
            duplicate_services.publisher.identity(),
            &event_topic(),
            &event_scope(),
        )
        .expect("reservation after duplicate");
    assert_eq!(duplicate_next.counter(), 2);
    assert_eq!(duplicate_next.event_sequence(), 2);

    let conflict_file = TestFile::new("event-group-conflict");
    let mut conflict_services = event_services(0x74);
    let conflict_store = Store::open_for_mission(&conflict_file.0, conflict_services.authority)
        .expect("conflict store");
    let conflict_policy = conflict_store
        .control_policy_snapshot()
        .expect("conflict policy");
    let conflict_reservations = conflict_store
        .reserve_event_group_with_policy(
            &conflict_policy,
            conflict_services.publisher.identity(),
            &event_topic(),
            &event_scope(),
            &[None, None],
        )
        .expect("conflict reservations");
    let conflict_key =
        EventOperationKey::new(b"group/conflict/once".to_vec()).expect("conflict key");
    let first_payload = b"conflict first";
    let first_header = conflict_reservations[0]
        .header(
            Priority::Immediate,
            b"group/conflict/first".to_vec(),
            None,
            first_payload.len() as u64,
            false,
            1,
        )
        .expect("conflict first header");
    let first_intent = event_publication_intent(&first_header, first_payload);
    let first_request =
        EventOperationRequest::new(&conflict_key, &first_intent, first_payload, None)
            .expect("conflict first request");
    let first_sealed = conflict_services
        .publisher
        .seal_event(&first_header, first_payload)
        .expect("seal conflict first");
    let first_event = content_event(&mut conflict_services.reader, &first_sealed.bytes);
    let second_payload = b"conflict second";
    let second_header = conflict_reservations[1]
        .header(
            Priority::Immediate,
            b"group/conflict/second".to_vec(),
            None,
            second_payload.len() as u64,
            false,
            1,
        )
        .expect("conflict second header");
    let second_intent = event_publication_intent(&second_header, second_payload);
    let second_request =
        EventOperationRequest::new(&conflict_key, &second_intent, second_payload, None)
            .expect("conflict second request");
    let second_sealed = conflict_services
        .publisher
        .seal_event(&second_header, second_payload)
        .expect("seal conflict second");
    let second_event = content_event(&mut conflict_services.reader, &second_sealed.bytes);
    let conflict_commits = [
        ReservedEventOnceCommit::new(
            &first_request,
            &conflict_reservations[0],
            &first_event,
            &first_sealed.bytes,
        ),
        ReservedEventOnceCommit::new(
            &second_request,
            &conflict_reservations[1],
            &second_event,
            &second_sealed.bytes,
        ),
    ];
    assert!(matches!(
        conflict_store
            .commit_reserved_event_group_once_with_policy(&conflict_policy, &conflict_commits,),
        Err(StoreError::EventOperationConflict)
    ));
    assert_eq!(
        conflict_store
            .event_stats()
            .expect("rolled-back conflict stats")
            .events,
        0
    );
    let conflict_next = conflict_store
        .reserve_event_with_policy(
            &conflict_policy,
            conflict_services.publisher.identity(),
            &event_topic(),
            &event_scope(),
        )
        .expect("reservation after conflict");
    assert_eq!(conflict_next.counter(), 1);
    assert_eq!(conflict_next.event_sequence(), 1);
}

#[test]
fn event_group_commit_finite_members_share_one_explicit_custody_checkpoint() {
    let file = TestFile::new("event-group-finite-commit");
    let mut services = event_services(0x75);
    let publisher = services.publisher.identity();
    let store = Store::open_for_mission(&file.0, services.authority).expect("finite store");
    let policy = store.control_policy_snapshot().expect("finite policy");
    let reservations = store
        .reserve_event_group_with_policy(
            &policy,
            publisher,
            &event_topic(),
            &event_scope(),
            &[None, None],
        )
        .expect("finite reservations");

    let first_payload = b"first finite grouped Event";
    let first_header = reservations[0]
        .header(
            Priority::Routine,
            b"group/finite/first".to_vec(),
            Some(100),
            first_payload.len() as u64,
            false,
            1,
        )
        .expect("first finite header");
    let first_intent = event_publication_intent(&first_header, first_payload);
    let first_key = EventOperationKey::new(b"group/finite/first/once".to_vec()).expect("first key");
    let first_request = EventOperationRequest::new(&first_key, &first_intent, first_payload, None)
        .expect("first finite request");
    let first_sealed = services
        .publisher
        .seal_event(&first_header, first_payload)
        .expect("seal first finite Event");
    let first_event = content_event(&mut services.reader, &first_sealed.bytes);

    let second_payload = b"second finite grouped Event";
    let second_header = reservations[1]
        .header(
            Priority::Routine,
            b"group/finite/second".to_vec(),
            Some(250),
            second_payload.len() as u64,
            false,
            1,
        )
        .expect("second finite header");
    let second_intent = event_publication_intent(&second_header, second_payload);
    let second_key =
        EventOperationKey::new(b"group/finite/second/once".to_vec()).expect("second key");
    let second_request =
        EventOperationRequest::new(&second_key, &second_intent, second_payload, None)
            .expect("second finite request");
    let second_sealed = services
        .publisher
        .seal_event(&second_header, second_payload)
        .expect("seal second finite Event");
    let second_event = content_event(&mut services.reader, &second_sealed.bytes);
    let commits = [
        ReservedEventOnceCommit::new(
            &first_request,
            &reservations[0],
            &first_event,
            &first_sealed.bytes,
        ),
        ReservedEventOnceCommit::new(
            &second_request,
            &reservations[1],
            &second_event,
            &second_sealed.bytes,
        ),
    ];
    let initial_sample = aster_mesh::CustodySample {
        clock_id: [0x75; 16],
        tick_ms: 1_000,
    };
    let checkpoint = LocalCustodyCheckpoint::new(
        store.custody_policy_revision().expect("custody revision"),
        initial_sample,
    );
    let committed = store
        .commit_reserved_event_group_once_with_custody_policy(&policy, checkpoint, &commits)
        .expect("finite group commit");
    assert_eq!(committed.writer_commits(), 1);
    let transfer_ids = committed
        .outcomes()
        .iter()
        .map(|outcome| match outcome {
            EventOnceOutcome::Inserted { transfer_id, .. } => *transfer_id,
            outcome => panic!("unexpected finite group outcome: {outcome:?}"),
        })
        .collect::<Vec<_>>();
    let later_sample = aster_mesh::CustodySample {
        clock_id: initial_sample.clock_id,
        tick_ms: 1_050,
    };
    assert_eq!(
        store
            .custody_age_status(CustodyObjectKey::event(transfer_ids[0]), Some(later_sample))
            .expect("first finite age"),
        Some(CustodyAgeStatus::Forwardable {
            age_ms: 50,
            remaining_ms: 50,
        })
    );
    assert_eq!(
        store
            .custody_age_status(CustodyObjectKey::event(transfer_ids[1]), Some(later_sample))
            .expect("second finite age"),
        Some(CustodyAgeStatus::Forwardable {
            age_ms: 50,
            remaining_ms: 200,
        })
    );
}

#[test]
fn event_group_fallback_commits_retired_route_fence_and_counts_singletons() {
    let file = TestFile::new("event-group-retired-route-fallback");
    let mut services = event_services(0x79);
    let publisher = services.publisher.identity();
    let store = Store::open_for_mission(&file.0, services.authority).expect("finite store");
    let policy = store.control_policy_snapshot().expect("finite policy");
    let reservations = store
        .reserve_event_group_with_policy(
            &policy,
            publisher,
            &event_topic(),
            &event_scope(),
            &[None, None],
        )
        .expect("finite reservations");

    let valid_payload = b"valid sibling";
    let valid_header = reservations[0]
        .header(
            Priority::Routine,
            b"group/retired-route/valid".to_vec(),
            Some(100),
            valid_payload.len() as u64,
            false,
            1,
        )
        .expect("valid header");
    let valid_intent = event_publication_intent(&valid_header, valid_payload);
    let valid_key =
        EventOperationKey::new(b"group/retired-route/valid/once".to_vec()).expect("valid key");
    let valid_request = EventOperationRequest::new(&valid_key, &valid_intent, valid_payload, None)
        .expect("valid request");
    let valid_sealed = services
        .publisher
        .seal_event(&valid_header, valid_payload)
        .expect("seal valid Event");
    let valid_event = content_event(&mut services.reader, &valid_sealed.bytes);

    let retired_payload = b"retired route sibling";
    let retired_header = reservations[1]
        .header(
            Priority::Routine,
            b"group/retired-route/expired".to_vec(),
            Some(10),
            retired_payload.len() as u64,
            false,
            1,
        )
        .expect("retired header");
    let retired_intent = event_publication_intent(&retired_header, retired_payload);
    let retired_key =
        EventOperationKey::new(b"group/retired-route/expired/once".to_vec()).expect("retired key");
    let retired_request =
        EventOperationRequest::new(&retired_key, &retired_intent, retired_payload, None)
            .expect("retired request");
    let retired_sealed = services
        .publisher
        .seal_event(&retired_header, retired_payload)
        .expect("seal retired Event");
    let retired_route = services
        .relay
        .verify_event(&retired_sealed.bytes)
        .expect("verify retired route");
    let retired_event = content_event(&mut services.reader, &retired_sealed.bytes);
    let retired_transfer = EventTransferId::new(retired_event.envelope_id());

    let initial_sample = aster_mesh::CustodySample {
        clock_id: [0x79; 16],
        tick_ms: 100,
    };
    store
        .cache_route_verified_event_internal(
            EventAdmissionGuard::Control(&policy),
            &retired_route,
            &retired_sealed.bytes,
            Some(PendingEventCustody {
                expected_policy: store
                    .custody_policy_revision()
                    .expect("initial custody revision"),
                authenticated_age_ms: 0,
                sample: Some(initial_sample),
            }),
        )
        .expect("seed exact finite route");

    let commits = [
        ReservedEventOnceCommit::new(
            &valid_request,
            &reservations[0],
            &valid_event,
            &valid_sealed.bytes,
        ),
        ReservedEventOnceCommit::new(
            &retired_request,
            &reservations[1],
            &retired_event,
            &retired_sealed.bytes,
        ),
    ];
    let expired_sample = aster_mesh::CustodySample {
        clock_id: initial_sample.clock_id,
        tick_ms: 110,
    };
    let checkpoint = LocalCustodyCheckpoint::new(
        store
            .custody_policy_revision()
            .expect("group custody revision"),
        expired_sample,
    );
    assert!(matches!(
        store.commit_reserved_event_group_once_with_custody_policy(&policy, checkpoint, &commits,),
        Err(StoreError::Custody(CustodyStoreError::AlreadyRetired))
    ));
    assert_eq!(
        store.event_stats().expect("rolled-back group stats").events,
        0,
        "the multi-item fast path must not commit its valid sibling before fallback"
    );

    let valid = store.commit_reserved_event_once_with_custody_policy_observed(
        &policy,
        checkpoint,
        &valid_request,
        &reservations[0],
        &valid_event,
        &valid_sealed.bytes,
    );
    assert_eq!(valid.writer_commits(), 1);
    assert!(matches!(
        valid.into_result(),
        Ok(EventOnceOutcome::Inserted { .. })
    ));
    let retired = store.commit_reserved_event_once_with_custody_policy_observed(
        &policy,
        checkpoint,
        &retired_request,
        &reservations[1],
        &retired_event,
        &retired_sealed.bytes,
    );
    assert_eq!(retired.writer_commits(), 1);
    assert!(matches!(
        retired.into_result(),
        Err(StoreError::Custody(CustodyStoreError::AlreadyRetired))
    ));
    assert_eq!(store.event_stats().expect("fallback stats").events, 1);
    drop(store);

    let inspection = Store::inspect_existing(&file.0).expect("inspect retired fence");
    assert_eq!(inspection.event_stats.events, 1);
    assert_eq!(inspection.event_stats.route_cached, 0);
    assert_eq!(inspection.custody_stats.items, 1);
    assert_eq!(inspection.custody_stats.retirements, 1);
    let reopened = Store::open_for_mission(&file.0, services.authority).expect("reopen");
    assert_eq!(
        reopened
            .custody_sender_status(
                CustodyObjectKey::route_event(retired_transfer),
                Some(expired_sample),
            )
            .expect("reopened retired route status"),
        Some(CustodySenderStatus::Retired { age_ms: 10 })
    );
    assert_eq!(
        reopened.get_event(retired_transfer).expect("retired get"),
        None
    );
    assert_eq!(
        reopened
            .event_operation_resolution(&retired_key)
            .expect("retired operation resolution"),
        None,
        "the narrow custody fence must not manufacture an operation result"
    );
}

#[test]
fn observed_event_singleton_persists_clock_transition_before_fresh_revision_retry() {
    let file = TestFile::new("event-singleton-policy-transition-reopen");
    let mut services = event_services(0x7a);
    let store = Store::open_for_mission(&file.0, services.authority).expect("finite store");
    let policy = store.control_policy_snapshot().expect("finite policy");
    let initial_sample = aster_mesh::CustodySample {
        clock_id: [0x7a; 16],
        tick_ms: 100,
    };
    let retained = accept_local_finite_event(
        &store,
        &mut services,
        0x01,
        b"retained before clock transition",
        1_000,
        initial_sample,
    );

    let operation =
        EventOperationKey::new(b"singleton/transition/retry".to_vec()).expect("operation key");
    let reservation = store
        .reserve_event_with_policy(
            &policy,
            services.publisher.identity(),
            &event_topic(),
            &event_scope(),
        )
        .expect("transition reservation");
    let payload = b"publish after clock transition";
    let header = reservation
        .header(
            Priority::Routine,
            b"singleton/transition".to_vec(),
            Some(1_000),
            payload.len() as u64,
            false,
            1,
        )
        .expect("transition header");
    let intent = event_publication_intent(&header, payload);
    let request =
        EventOperationRequest::new(&operation, &intent, payload, None).expect("transition request");
    let sealed = services
        .publisher
        .seal_event(&header, payload)
        .expect("seal transition Event");
    let event = content_event(&mut services.reader, &sealed.bytes);
    let transfer_id = EventTransferId::new(event.envelope_id());
    let stale_revision = store
        .custody_policy_revision()
        .expect("pre-transition revision");
    let changed_sample = aster_mesh::CustodySample {
        clock_id: [0x7b; 16],
        tick_ms: 1,
    };

    let transition = store.commit_reserved_event_once_with_custody_policy_observed(
        &policy,
        LocalCustodyCheckpoint::new(stale_revision, changed_sample),
        &request,
        &reservation,
        &event,
        &sealed.bytes,
    );
    let transition_writer_commits = transition.writer_commits();
    assert!(matches!(
        transition.into_result(),
        Err(StoreError::Custody(CustodyStoreError::PolicyChanged))
    ));
    assert_eq!(store.event_count().expect("pre-reopen Event count"), 1);
    drop(store);

    let reopened = Store::open_for_mission(&file.0, services.authority).expect("reopen store");
    let fresh_revision = reopened
        .custody_policy_revision()
        .expect("persisted transition revision");
    assert_eq!(
        fresh_revision.value(),
        stale_revision
            .value()
            .checked_add(1)
            .expect("bounded policy revision")
    );
    assert_eq!(transition_writer_commits, 1);
    assert_eq!(
        reopened
            .custody_age_status(CustodyObjectKey::event(retained), Some(initial_sample))
            .expect("persisted continuity status"),
        Some(CustodyAgeStatus::WithheldUnknownAge),
        "the old clock must remain invalid before the retry mutates the reopened store"
    );
    assert_eq!(
        reopened
            .get_event(transfer_id)
            .expect("transition Event lookup"),
        None
    );
    assert_eq!(
        reopened
            .event_operation_resolution(&operation)
            .expect("transition operation lookup"),
        None
    );

    let retry = reopened.commit_reserved_event_once_with_custody_policy_observed(
        &policy,
        LocalCustodyCheckpoint::new(fresh_revision, changed_sample),
        &request,
        &reservation,
        &event,
        &sealed.bytes,
    );
    assert_eq!(retry.writer_commits(), 1);
    assert!(matches!(
        retry.into_result(),
        Ok(EventOnceOutcome::Inserted {
            transfer_id: committed,
            ..
        }) if committed == transfer_id
    ));
    assert_eq!(reopened.event_count().expect("final Event count"), 2);
}

#[test]
fn event_group_commit_custody_collection_reports_every_writer_commit() {
    let file = TestFile::new("event-group-custody-accounting");
    let mut services = event_services(0x76);
    let store = Store::open_for_mission(&file.0, services.authority).expect("custody store");
    let initial_sample = aster_mesh::CustodySample {
        clock_id: [0x76; 16],
        tick_ms: 1_000,
    };
    let initial = store.collect_custody_garbage_observed(
        Some(initial_sample),
        store.custody_policy_revision().expect("initial revision"),
        MAX_CUSTODY_PAGE,
    );
    assert_eq!(initial.writer_commits(), 1);
    assert!(
        initial
            .into_result()
            .expect("initial maintenance")
            .marked
            .is_empty()
    );

    let no_pressure = store.collect_custody_pressure_observed(
        None,
        CustodyPressureDemand {
            usage: CustodyUsage { items: 0, bytes: 0 },
            priority: Priority::Flash,
        },
        Some(initial_sample),
        store
            .custody_policy_revision()
            .expect("no-pressure revision"),
        MAX_CUSTODY_PAGE,
    );
    assert_eq!(no_pressure.writer_commits(), 0);
    assert!(
        no_pressure
            .into_result()
            .expect("no-pressure collection")
            .retired
            .is_empty()
    );

    let changed_clock = aster_mesh::CustodySample {
        clock_id: [0x77; 16],
        tick_ms: 1,
    };
    let committed_transition = store.collect_custody_garbage_observed(
        Some(changed_clock),
        store
            .custody_policy_revision()
            .expect("pre-transition revision"),
        MAX_CUSTODY_PAGE,
    );
    assert_eq!(committed_transition.writer_commits(), 1);
    assert!(matches!(
        committed_transition.into_result(),
        Err(StoreError::Custody(CustodyStoreError::PolicyChanged))
    ));

    let finite_file = TestFile::new("event-group-custody-retirement-accounting");
    let finite_store =
        Store::open_for_mission(&finite_file.0, services.authority).expect("finite store");
    let finite_sample = aster_mesh::CustodySample {
        clock_id: [0x78; 16],
        tick_ms: 100,
    };
    let transfer_id = accept_local_finite_event(
        &finite_store,
        &mut services,
        0x76,
        b"finite maintenance accounting",
        100,
        finite_sample,
    );
    let retired = finite_store.collect_custody_garbage_observed(
        Some(aster_mesh::CustodySample {
            clock_id: finite_sample.clock_id,
            tick_ms: 200,
        }),
        finite_store
            .custody_policy_revision()
            .expect("retirement revision"),
        MAX_CUSTODY_PAGE,
    );
    assert_eq!(retired.writer_commits(), 1);
    assert_eq!(
        retired
            .into_result()
            .expect("retirement collection")
            .retired,
        vec![CustodyObjectKey::event(transfer_id)]
    );
}

#[test]
fn operation_and_reaction_commit_are_atomic_causal_and_restart_idempotent() {
    let file = TestFile::new("operation-reaction");
    let mut services = event_services(0x71);
    let publisher = services.publisher.identity();
    let ping_key = EventOperationKey::new(b"sample/ping/once".to_vec()).expect("Ping key");
    let ping_alias_key =
        EventOperationKey::new(b"sample/ping/alias".to_vec()).expect("Ping alias key");
    let pong_key = EventOperationKey::new(b"sample/pong/for-ping-1".to_vec()).expect("Pong key");
    let ping_semantic;
    let pong_event;
    let pong_bytes;
    {
        let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
        let ping_payload = b"Ping";
        let ping_reservation = store
            .reserve_event(publisher, &event_topic(), &event_scope())
            .expect("reserve Ping");
        let ping_header = ping_reservation
            .header(
                Priority::Immediate,
                b"ping".to_vec(),
                None,
                ping_payload.len() as u64,
                false,
                1,
            )
            .expect("Ping header");
        let ping = services
            .publisher
            .seal_event(&ping_header, ping_payload)
            .expect("seal Ping");
        let ping_event = content_event(&mut services.reader, &ping.bytes);
        let ping_intent = event_publication_intent(&ping_header, ping_payload);
        let ping_request = EventOperationRequest::new(&ping_key, &ping_intent, ping_payload, None)
            .expect("Ping request");
        let ping_outcome = store
            .commit_reserved_event_once(&ping_request, &ping_reservation, &ping_event, &ping.bytes)
            .expect("atomic Ping");
        ping_semantic = match ping_outcome {
            EventOnceOutcome::Inserted { semantic_id, .. } => semantic_id,
            EventOnceOutcome::BoundExisting { .. } => {
                panic!("first Ping cannot bind an existing Event")
            }
            EventOnceOutcome::Existing { .. } => panic!("first Ping is new"),
            EventOnceOutcome::Retired { .. } | EventOnceOutcome::RetiredOperation { .. } => {
                panic!("first Ping cannot be retired")
            }
        };
        let ping_alias_request =
            EventOperationRequest::new(&ping_alias_key, &ping_intent, ping_payload, None)
                .expect("Ping alias request");
        assert!(matches!(
            store
                .commit_reserved_event_once(
                    &ping_alias_request,
                    &ping_reservation,
                    &ping_event,
                    &ping.bytes,
                )
                .expect("bind a new operation to the accepted exact Ping"),
            EventOnceOutcome::BoundExisting { .. }
        ));
        let after_alias = store.event_stats().expect("alias stats");
        assert_eq!(after_alias.events, 1);
        assert_eq!(after_alias.acceptance_markers, 1);

        let pong_payload = b"Pong";
        let ordinary_pong_reservation = store
            .reserve_event(publisher, &reaction_topic(), &event_scope())
            .expect("ordinary cross-topic reservation");
        assert!(
            !ordinary_pong_reservation
                .context()
                .observes(ping_event.dot())
        );
        let pong_reservation = store
            .reserve_reaction_event(publisher, &reaction_topic(), &event_scope(), ping_semantic)
            .expect("reserve cross-topic Pong reaction");
        assert!(pong_reservation.context().observes(ping_event.dot()));
        let pong_header = pong_reservation
            .header(
                Priority::Immediate,
                ping_semantic.as_bytes().to_vec(),
                None,
                pong_payload.len() as u64,
                false,
                1,
            )
            .expect("Pong header");
        let sealed_pong = services
            .publisher
            .seal_event(&pong_header, pong_payload)
            .expect("seal Pong");
        pong_event = content_event(&mut services.reader, &sealed_pong.bytes);
        pong_bytes = sealed_pong.bytes;
        let pong_intent = event_publication_intent(&pong_header, pong_payload);
        let pong_request =
            EventOperationRequest::new(&pong_key, &pong_intent, pong_payload, Some(ping_semantic))
                .expect("Pong request");
        assert!(matches!(
            store
                .commit_reserved_event_once(
                    &pong_request,
                    &pong_reservation,
                    &pong_event,
                    &pong_bytes,
                )
                .expect("atomic reaction"),
            EventOnceOutcome::Inserted { .. }
        ));
        let wrong_predecessor =
            EventOperationRequest::new(&pong_key, &pong_intent, pong_payload, None)
                .expect("wrong predecessor request");
        assert!(matches!(
            store.commit_reserved_event_once(
                &wrong_predecessor,
                &pong_reservation,
                &pong_event,
                &pong_bytes,
            ),
            Err(StoreError::EventOperationConflict)
        ));
    }

    let reopened = Store::open_for_mission(&file.0, services.authority).expect("reopen");
    assert!(
        reopened
            .event_for_operation(&ping_key)
            .expect("Ping operation")
            .is_some()
    );
    assert!(
        reopened
            .event_for_operation(&ping_alias_key)
            .expect("Ping alias operation")
            .is_some()
    );
    let stale_reservation = reopened
        .reserve_event(publisher, &event_topic(), &event_scope())
        .expect("stale retry reservation");
    let pong_intent = event_publication_intent(pong_event.header(), b"Pong");
    let pong_request =
        EventOperationRequest::new(&pong_key, &pong_intent, b"Pong", Some(ping_semantic))
            .expect("reopened Pong request");
    assert!(matches!(
        reopened
            .commit_reserved_event_once(
                &pong_request,
                &stale_reservation,
                &pong_event,
                &pong_bytes,
            )
            .expect("operation result wins before reservation"),
        EventOnceOutcome::Existing { .. }
    ));
    let stats = reopened.event_stats().expect("Event stats");
    assert_eq!(stats.events, 2);
    assert_eq!(stats.acceptance_markers, 2);
    let usage = reopened.aggregate_usage().expect("aggregate usage");
    assert_eq!(
        usage.items, 2,
        "only the two Events consume ordinary item quota"
    );
    assert_eq!(
        usage.payload_bytes, stats.total_sealed_bytes,
        "the operation ledger has dedicated logical-byte accounting"
    );
    assert_eq!(stats.operation_stats.records_total, 3);
    assert_eq!(stats.operation_stats.logical_bytes, 486);
    assert!(usage.items <= reopened.limits().max_items());
    assert!(usage.payload_bytes <= reopened.limits().max_total_payload_bytes());
}

#[test]
fn event_operation_intent_survives_randomized_reseal_and_rejects_changed_plaintext() {
    let file = TestFile::new("Event stable operation intent");
    let mut services = event_services(0xd1);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let policy = store.control_policy_snapshot().expect("policy");
    let operation = EventOperationKey::new(b"event/stable-intent".to_vec()).expect("key");
    let payload = b"same";

    let first_reservation = store
        .reserve_event_with_policy(
            &policy,
            services.publisher.identity(),
            &event_topic(),
            &event_scope(),
        )
        .expect("first reservation");
    let first_header = first_reservation
        .header(
            Priority::Immediate,
            b"stable".to_vec(),
            None,
            payload.len() as u64,
            false,
            1,
        )
        .expect("first header");
    let intent = event_publication_intent(&first_header, payload);
    let request =
        EventOperationRequest::new(&operation, &intent, payload, None).expect("first request");
    let first = services
        .publisher
        .seal_event(&first_header, payload)
        .expect("first seal");
    let first_event = content_event(&mut services.reader, &first.bytes);
    assert!(matches!(
        store
            .commit_reserved_event_once_with_policy(
                &policy,
                &request,
                &first_reservation,
                &first_event,
                &first.bytes,
            )
            .expect("first commit"),
        EventOnceOutcome::Inserted { .. }
    ));

    let retry_reservation = store
        .reserve_event_with_policy(
            &policy,
            services.publisher.identity(),
            &event_topic(),
            &event_scope(),
        )
        .expect("retry reservation");
    let retry_header = retry_reservation
        .header(
            Priority::Immediate,
            b"stable".to_vec(),
            None,
            payload.len() as u64,
            false,
            1,
        )
        .expect("retry header");
    let retry = services
        .publisher
        .seal_event(&retry_header, payload)
        .expect("retry seal");
    assert_ne!(
        first.id, retry.id,
        "fresh reservation changes semantic identity"
    );
    let retry_event = content_event(&mut services.reader, &retry.bytes);
    assert!(matches!(
        store
            .commit_reserved_event_once_with_policy(
                &policy,
                &request,
                &retry_reservation,
                &retry_event,
                &retry.bytes,
            )
            .expect("stable retry"),
        EventOnceOutcome::Existing { .. }
    ));

    let changed_payload = b"evil";
    let changed_intent = event_publication_intent(&retry_header, changed_payload);
    let changed_request =
        EventOperationRequest::new(&operation, &changed_intent, changed_payload, None)
            .expect("changed request");
    let changed = services
        .publisher
        .seal_event(&retry_header, changed_payload)
        .expect("changed seal");
    let changed_event = content_event(&mut services.reader, &changed.bytes);
    assert!(matches!(
        store.commit_reserved_event_once_with_policy(
            &policy,
            &changed_request,
            &retry_reservation,
            &changed_event,
            &changed.bytes,
        ),
        Err(StoreError::EventOperationConflict)
    ));
    assert_eq!(
        store
            .event_stats()
            .expect("stats")
            .operation_stats
            .records_total,
        1
    );
}

#[test]
fn event_operation_witness_wrong_kind_fails_read_and_write_audits() {
    let file = TestFile::new("Event witness wrong kind");
    let services = event_services(0xd6);
    let store = Store::open_for_mission(&file.0, services.authority).expect("base store");
    drop(store);
    let database = Database::open(&file.0).expect("raw database");
    let write = database.begin_write().expect("raw write");
    write
        .delete_table(EVENT_OPERATION_WITNESSES)
        .expect("delete normal witness table");
    let wrong =
        redb::MultimapTableDefinition::<&[u8], &[u8]>::new(EVENT_OPERATION_WITNESSES.name());
    write
        .open_multimap_table(wrong)
        .expect("wrong-kind witness table")
        .insert(b"transfer".as_slice(), b"digest".as_slice())
        .expect("wrong-kind row");
    write.commit().expect("commit wrong kind");
    drop(database);
    for result in [
        Store::inspect_existing(&file.0).map(|_| ()),
        Store::open_for_mission(&file.0, services.authority).map(|_| ()),
    ] {
        assert!(
            matches!(
                result,
                Err(StoreError::SemanticInvariant(
                    "Event operation-witness index has the wrong table kind"
                ))
            ),
            "unexpected wrong-kind result: {result:?}"
        );
    }
}
