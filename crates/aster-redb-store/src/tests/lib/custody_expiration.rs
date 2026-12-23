use super::*;

fn seed_numbered_local_finite_event_group(
    store: &Store,
    services: &mut EventServices,
    count: usize,
    ttl_ms: u64,
    sample: aster_mesh::CustodySample,
) {
    let policy = store
        .control_policy_snapshot()
        .expect("numbered finite Event policy");
    let reservations = store
        .reserve_event_group_with_policy(
            &policy,
            services.publisher.identity(),
            &event_topic(),
            &event_scope(),
            &vec![None; count],
        )
        .expect("numbered finite Event reservations");
    let payloads = (0..count)
        .map(|suffix| {
            u64::try_from(suffix)
                .expect("bounded Event suffix")
                .to_be_bytes()
        })
        .collect::<Vec<_>>();
    let identities = payloads
        .iter()
        .map(|suffix| {
            let mut identity = b"finite/page/".to_vec();
            identity.extend_from_slice(suffix);
            identity
        })
        .collect::<Vec<_>>();
    let headers = reservations
        .iter()
        .zip(&identities)
        .zip(&payloads)
        .map(|((reservation, identity), payload)| {
            reservation
                .header(
                    Priority::Routine,
                    identity.clone(),
                    Some(ttl_ms),
                    payload.len() as u64,
                    false,
                    1,
                )
                .expect("numbered finite Event header")
        })
        .collect::<Vec<_>>();
    let intents = headers
        .iter()
        .zip(&payloads)
        .map(|(header, payload)| event_publication_intent(header, payload))
        .collect::<Vec<_>>();
    let operations = identities
        .iter()
        .cloned()
        .map(|identity| EventOperationKey::new(identity).expect("numbered finite Event operation"))
        .collect::<Vec<_>>();
    let sealeds = headers
        .iter()
        .zip(&payloads)
        .map(|(header, payload)| {
            services
                .publisher
                .seal_event(header, payload)
                .expect("seal numbered finite Event")
        })
        .collect::<Vec<_>>();
    let events = sealeds
        .iter()
        .map(|sealed| content_event(&mut services.reader, &sealed.bytes))
        .collect::<Vec<_>>();
    let requests = operations
        .iter()
        .zip(&intents)
        .zip(&payloads)
        .map(|((operation, intent), payload)| {
            EventOperationRequest::new(operation, intent, payload, None)
                .expect("numbered finite Event request")
        })
        .collect::<Vec<_>>();
    let commits = requests
        .iter()
        .zip(&reservations)
        .zip(&events)
        .zip(&sealeds)
        .map(|(((request, reservation), event), sealed)| {
            ReservedEventOnceCommit::new(request, reservation, event, &sealed.bytes)
        })
        .collect::<Vec<_>>();
    let committed = store
        .commit_reserved_event_group_once_with_custody_policy(
            &policy,
            LocalCustodyCheckpoint::new(
                store.custody_policy_revision().expect("custody revision"),
                sample,
            ),
            &commits,
        )
        .expect("commit numbered finite Event group");
    assert_eq!(committed.writer_commits(), 1);
    assert_eq!(committed.outcomes().len(), count);
    assert!(
        committed
            .outcomes()
            .iter()
            .all(|outcome| matches!(outcome, EventOnceOutcome::Inserted { .. }))
    );
}

fn custody_expiration_generation_count(store: &Store, generation: u64) -> usize {
    store
        .database
        .begin_read()
        .expect("expiration generation read")
        .open_table(custody::CUSTODY_EXPIRATIONS)
        .expect("expiration generation table")
        .iter()
        .expect("expiration generation rows")
        .map(|row| {
            let (key, _) = row.expect("expiration generation row");
            custody::custody_expiration_generation_for_test(key.value())
                .expect("expiration generation key")
        })
        .filter(|candidate| *candidate == generation)
        .count()
}

#[test]
fn custody_lost_age_expires_across_later_domains() {
    let file = TestFile::new("custody lost age expires across later domains");
    let mut services = event_services(0xe1);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let initial = aster_mesh::CustodySample {
        clock_id: [0xa1; 16],
        tick_ms: 100,
    };
    let transfer = accept_local_finite_event(&store, &mut services, 1, b"finite", 30, initial);
    let key = CustodyObjectKey::event(transfer);

    let clock_b = aster_mesh::CustodySample {
        clock_id: [0xb2; 16],
        tick_ms: 1_000,
    };
    let transition = store.collect_custody_garbage_observed(
        Some(clock_b),
        store
            .custody_policy_revision()
            .expect("pre-B transition revision"),
        1,
    );
    assert!(matches!(
        transition.into_result(),
        Err(StoreError::Custody(CustodyStoreError::PolicyChanged))
    ));
    let reanchored = store
        .collect_custody_garbage(
            Some(clock_b),
            store.custody_policy_revision().expect("B revision"),
            1,
        )
        .expect("re-anchor in B");
    assert_eq!(reanchored.examined_expirations, 0);
    assert!(reanchored.marked.is_empty());
    assert_eq!(
        store
            .custody_age_status(key, Some(clock_b))
            .expect("B status"),
        Some(CustodyAgeStatus::WithheldUnknownAge)
    );

    let b_high_water = aster_mesh::CustodySample {
        clock_id: clock_b.clock_id,
        tick_ms: 1_029,
    };
    let before_due = store
        .collect_custody_garbage(
            Some(b_high_water),
            store
                .custody_policy_revision()
                .expect("B high-water revision"),
            1,
        )
        .expect("persist B high-water");
    assert!(before_due.marked.is_empty());

    let clock_c = aster_mesh::CustodySample {
        clock_id: [0xc3; 16],
        tick_ms: 9_000,
    };
    let transition = store.collect_custody_garbage_observed(
        Some(clock_c),
        store
            .custody_policy_revision()
            .expect("pre-C transition revision"),
        1,
    );
    assert!(matches!(
        transition.into_result(),
        Err(StoreError::Custody(CustodyStoreError::PolicyChanged))
    ));
    let second_reanchor = store
        .collect_custody_garbage(
            Some(clock_c),
            store.custody_policy_revision().expect("C revision"),
            1,
        )
        .expect("account B and re-anchor C");
    assert_eq!(second_reanchor.examined_expirations, 0);
    assert!(second_reanchor.marked.is_empty());
    assert_eq!(
        store
            .custody_age_status(key, Some(clock_c))
            .expect("C status"),
        Some(CustodyAgeStatus::WithheldUnknownAge)
    );

    let expired = aster_mesh::CustodySample {
        clock_id: clock_c.clock_id,
        tick_ms: 9_001,
    };
    let retired = store
        .collect_custody_garbage(
            Some(expired),
            store.custody_policy_revision().expect("expiry revision"),
            1,
        )
        .expect("expire from proven lower bound");
    assert_eq!(retired.marked, vec![key]);
    assert_eq!(retired.retired, vec![key]);
    assert_eq!(
        store
            .custody_sender_status(key, Some(expired))
            .expect("retired status"),
        Some(CustodySenderStatus::Retired { age_ms: 30 })
    );
    assert!(matches!(
        store
            .event_operation_resolution(
                &EventOperationKey::new(vec![b'f', 1]).expect("operation key")
            )
            .expect("retired operation"),
        Some(EventOperationResolution::RetiredOperation {
            reason: CustodyRetirementReason::Expired,
        })
    ));
}

#[test]
fn custody_reanchor_progress_survives_reopen() {
    let file = TestFile::new("custody re-anchor survives reopen");
    let mut services = event_services(0xe2);
    let initial = aster_mesh::CustodySample {
        clock_id: [0xd1; 16],
        tick_ms: 100,
    };
    let transfer = {
        let store = Store::open_for_mission(&file.0, services.authority).expect("store");
        let transfer = accept_local_finite_event(&store, &mut services, 2, b"reopen", 20, initial);
        let reanchor = aster_mesh::CustodySample {
            clock_id: [0xd2; 16],
            tick_ms: 5_000,
        };
        let transition = store.collect_custody_garbage_observed(
            Some(reanchor),
            store
                .custody_policy_revision()
                .expect("pre-re-anchor revision"),
            1,
        );
        assert!(matches!(
            transition.into_result(),
            Err(StoreError::Custody(CustodyStoreError::PolicyChanged))
        ));
        let report = store
            .collect_custody_garbage(
                Some(reanchor),
                store.custody_policy_revision().expect("re-anchor revision"),
                1,
            )
            .expect("re-anchor");
        assert_eq!(report.examined_expirations, 0);
        assert!(report.marked.is_empty());
        transfer
    };

    Store::inspect_existing(&file.0).expect("inspect re-anchored store");
    let store = Store::open_for_mission(&file.0, services.authority).expect("reopen");
    let key = CustodyObjectKey::event(transfer);
    let before = aster_mesh::CustodySample {
        clock_id: [0xd2; 16],
        tick_ms: 5_019,
    };
    assert!(
        store
            .collect_custody_garbage(
                Some(before),
                store.custody_policy_revision().expect("before revision"),
                1,
            )
            .expect("before expiry")
            .marked
            .is_empty()
    );
    assert_eq!(
        store
            .custody_age_status(key, Some(before))
            .expect("withheld before expiry"),
        Some(CustodyAgeStatus::WithheldUnknownAge)
    );
    let due = aster_mesh::CustodySample {
        clock_id: [0xd2; 16],
        tick_ms: 5_020,
    };
    let report = store
        .collect_custody_garbage(
            Some(due),
            store.custody_policy_revision().expect("due revision"),
            1,
        )
        .expect("expiry after reopen");
    assert_eq!(report.marked, vec![key]);
    assert_eq!(report.retired, vec![key]);
}

#[test]
fn custody_collection_limit_keeps_the_production_maximum_and_fails_closed() {
    assert_eq!(MAX_CUSTODY_PAGE, 1_024);
    let file = TestFile::new("custody collection page limit contract");
    let services = event_services(0xec);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let revision = store.custody_policy_revision().expect("policy revision");

    for limit in [0, MAX_CUSTODY_PAGE + 1] {
        assert!(matches!(
            store.collect_custody_garbage(None, revision, limit),
            Err(StoreError::Custody(CustodyStoreError::PageLimitExceeded {
                requested,
                maximum: MAX_CUSTODY_PAGE,
            })) if requested == limit
        ));
    }
}

#[test]
fn custody_reanchors_more_than_one_page_transactionally_across_reopen() {
    const TEST_PAGE: usize = 2;
    let file = TestFile::new("custody multi-page re-anchor survives reopen");
    let mut services = event_services(0xed);
    let initial = aster_mesh::CustodySample {
        clock_id: [0xd3; 16],
        tick_ms: 100,
    };
    let changed = aster_mesh::CustodySample {
        clock_id: [0xd4; 16],
        tick_ms: 5_000,
    };
    let item_count = TEST_PAGE + 1;
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    seed_numbered_local_finite_event_group(&store, &mut services, item_count, 10_000, initial);
    assert_eq!(custody_expiration_generation_count(&store, 1), item_count);

    let transition = store.collect_custody_garbage_observed(
        Some(changed),
        store
            .custody_policy_revision()
            .expect("pre-transition revision"),
        TEST_PAGE,
    );
    assert_eq!(transition.writer_commits(), 1);
    assert!(matches!(
        transition.into_result(),
        Err(StoreError::Custody(CustodyStoreError::PolicyChanged))
    ));
    assert_eq!(custody_expiration_generation_count(&store, 1), 1);
    assert_eq!(custody_expiration_generation_count(&store, 2), TEST_PAGE);
    drop(store);

    Store::inspect_existing(&file.0).expect("inspect partially re-anchored store");
    let store = Store::open_for_mission(&file.0, services.authority).expect("reopen store");
    let final_page = store
        .collect_custody_garbage(
            Some(changed),
            store.custody_policy_revision().expect("reopened revision"),
            TEST_PAGE,
        )
        .expect("finish re-anchor");
    assert_eq!(final_page.examined_expirations, 1);
    assert!(final_page.marked.is_empty());
    assert_eq!(custody_expiration_generation_count(&store, 1), 0);
    assert_eq!(custody_expiration_generation_count(&store, 2), item_count);
    drop(store);

    Store::inspect_existing(&file.0).expect("inspect fully re-anchored store");
    Store::open_for_mission(&file.0, services.authority).expect("reopen completed store");
}

#[test]
fn custody_unknown_gap_is_never_counted() {
    let file = TestFile::new("custody unknown gap is never counted");
    let mut services = event_services(0xe3);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let transfer = accept_local_finite_event(
        &store,
        &mut services,
        3,
        b"unknown-gap",
        100,
        aster_mesh::CustodySample {
            clock_id: [0xe1; 16],
            tick_ms: 5,
        },
    );
    let key = CustodyObjectKey::event(transfer);
    let reanchor = aster_mesh::CustodySample {
        clock_id: [0xe2; 16],
        tick_ms: u64::MAX - 100,
    };
    let transition = store.collect_custody_garbage_observed(
        Some(reanchor),
        store
            .custody_policy_revision()
            .expect("pre-gap transition revision"),
        1,
    );
    assert!(matches!(
        transition.into_result(),
        Err(StoreError::Custody(CustodyStoreError::PolicyChanged))
    ));
    store
        .collect_custody_garbage(
            Some(reanchor),
            store.custody_policy_revision().expect("re-anchor revision"),
            1,
        )
        .expect("large unknown gap");
    assert_eq!(
        store
            .custody_age_status(key, Some(reanchor))
            .expect("post-gap status"),
        Some(CustodyAgeStatus::WithheldUnknownAge)
    );
    assert!(store.get_event(transfer).expect("retained Event").is_some());
}

#[test]
fn custody_garbage_collection_examines_only_due_rows() {
    let file = TestFile::new("indexed custody garbage collection");
    let mut services = event_services(0xe4);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let publisher = services.publisher.identity();
    let mut unrelated_transfer = None;
    for sequence in 1_u64..=64 {
        let logical_key = sequence.to_be_bytes();
        let stored = accept_event(
            &store,
            &mut services,
            event_header(
                publisher,
                sequence,
                sequence,
                VersionVector::default(),
                &logical_key,
                &logical_key,
                None,
            ),
            &logical_key,
        );
        unrelated_transfer.get_or_insert(stored.transfer_id);
    }

    let clock_id = [0x64; 16];
    let initial_sample = aster_mesh::CustodySample {
        clock_id,
        tick_ms: 1_000,
    };
    let finite =
        accept_local_finite_event(&store, &mut services, 0, b"finite", 100, initial_sample);

    // Seed one unrelated dependency, then make only its value malformed.
    // A collection wake for the finite Event must range only that Event's
    // reverse-reference prefix; the unrelated retry remains an audit-time
    // failure but cannot turn per-wake maintenance back into a ledger scan.
    let unrelated = CustodyObjectKey::event(unrelated_transfer.expect("durable Event"));
    let peer = services.relay.identity();
    let lease = store
        .begin_custody_send(
            peer,
            unrelated,
            CustodyPeerSelectorRevision::new(1),
            Some(initial_sample),
            1,
            store.custody_policy_revision().expect("retry policy"),
        )
        .expect("seed unrelated retry");
    store
        .release_transfer_lease(lease.id)
        .expect("retain unrelated retry");
    let mut retry_key = [0u8; 65];
    retry_key[..32].copy_from_slice(&peer);
    retry_key[32] = CustodyObjectClass::Event as u8;
    retry_key[33..].copy_from_slice(unrelated_transfer.expect("durable Event").as_bytes());
    let corrupt = store
        .database
        .begin_write()
        .expect("corrupt unrelated retry");
    corrupt
        .open_table(custody::CUSTODY_RETRIES)
        .expect("retry table")
        .insert(retry_key.as_slice(), &[0u8].as_slice())
        .expect("replace unrelated retry");
    corrupt.commit().expect("commit unrelated corruption");

    let before_due = store
        .collect_custody_garbage(
            Some(aster_mesh::CustodySample {
                clock_id,
                tick_ms: 1_099,
            }),
            store
                .custody_policy_revision()
                .expect("before-due GC revision"),
            MAX_CUSTODY_PAGE,
        )
        .expect("before-due GC pass");
    assert_eq!(before_due.examined_expirations, 0);
    assert_eq!(before_due.examined_retirements, 0);
    assert!(before_due.marked.is_empty());
    assert!(before_due.retired.is_empty());
    let persisted_tick = custody_continuity_tick(&store);
    assert_eq!(persisted_tick, 1_099);

    let at_due = store
        .collect_custody_garbage(
            Some(aster_mesh::CustodySample {
                clock_id,
                tick_ms: 1_100,
            }),
            store.custody_policy_revision().expect("due GC revision"),
            MAX_CUSTODY_PAGE,
        )
        .expect("due GC pass");
    assert_eq!(at_due.examined_expirations, 1);
    assert_eq!(at_due.examined_retirements, 1);
    assert_eq!(at_due.marked, vec![CustodyObjectKey::event(finite)]);
    assert_eq!(at_due.retired, vec![CustodyObjectKey::event(finite)]);
    assert_eq!(store.event_count().expect("durable Events remain"), 64);
}

#[test]
fn delayed_same_clock_read_uses_persisted_continuity_high_water() {
    let file = TestFile::new("delayed custody read sample");
    let mut services = event_services(0xd5);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let policy = store.control_policy_snapshot().expect("policy");
    let operation = EventOperationKey::new(b"event/delayed-sample".to_vec()).expect("key");
    let payload = b"age";
    let reservation = store
        .reserve_event_with_policy(
            &policy,
            services.publisher.identity(),
            &event_topic(),
            &event_scope(),
        )
        .expect("reservation");
    let header = reservation
        .header(
            Priority::Routine,
            b"age".to_vec(),
            Some(100),
            payload.len() as u64,
            false,
            1,
        )
        .expect("header");
    let intent = event_publication_intent(&header, payload);
    let request = EventOperationRequest::new(&operation, &intent, payload, None).expect("request");
    let sealed = services
        .publisher
        .seal_event(&header, payload)
        .expect("seal");
    let event = content_event(&mut services.reader, &sealed.bytes);
    let clock_id = [0x55; 16];
    let initial = aster_mesh::CustodySample {
        clock_id,
        tick_ms: 100,
    };
    let transfer_id = match store
        .commit_reserved_event_once_with_custody_policy(
            &policy,
            LocalCustodyCheckpoint::new(
                store.custody_policy_revision().expect("revision"),
                initial,
            ),
            &request,
            &reservation,
            &event,
            &sealed.bytes,
        )
        .expect("commit")
    {
        EventOnceOutcome::Inserted { transfer_id, .. } => transfer_id,
        _ => panic!("expected Event insertion before seeding a custody retry"),
    };
    let key = CustodyObjectKey::event(transfer_id);
    let lease = store
        .begin_custody_send(
            services.relay.identity(),
            key,
            CustodyPeerSelectorRevision::new(1),
            Some(initial),
            1,
            store.custody_policy_revision().expect("lease revision"),
        )
        .expect("seed retry");
    store
        .release_transfer_lease(lease.id)
        .expect("retain retry after lease release");
    let policy_before_stale = store
        .custody_policy_revision()
        .expect("policy before stale");
    let write = store.database.begin_write().expect("continuity write");
    let current = custody::observe_continuity_write(
        &write,
        aster_mesh::CustodySample {
            clock_id,
            tick_ms: 200,
        },
    )
    .expect("advance continuity");
    write.commit().expect("commit continuity");
    let stale = store
        .database
        .begin_write()
        .expect("stale continuity write");
    let normalized = custody::observe_continuity_write(
        &stale,
        aster_mesh::CustodySample {
            clock_id,
            tick_ms: 150,
        },
    )
    .expect("normalize stale same-clock sample");
    assert_eq!(normalized, current);
    stale.commit().expect("commit normalized continuity");
    assert_eq!(
        store.custody_policy_revision().expect("policy after stale"),
        policy_before_stale
    );
    assert_eq!(
        store
            .database
            .begin_read()
            .expect("retry read")
            .open_table(custody::CUSTODY_RETRIES)
            .expect("retry table")
            .len()
            .expect("retry count"),
        1
    );
    assert_eq!(
        store
            .custody_age_status(
                key,
                Some(aster_mesh::CustodySample {
                    clock_id,
                    tick_ms: 150,
                }),
            )
            .expect("delayed read"),
        Some(CustodyAgeStatus::Expired { age_ms: 100 })
    );
    drop(store);
    let reopened = Store::open_for_mission(&file.0, services.authority).expect("reopen");
    assert_eq!(
        reopened
            .database
            .begin_read()
            .expect("reopened retry read")
            .open_table(custody::CUSTODY_RETRIES)
            .expect("reopened retry table")
            .len()
            .expect("reopened retry count"),
        1
    );
    assert_eq!(
        reopened
            .custody_sender_status(
                key,
                Some(aster_mesh::CustodySample {
                    clock_id,
                    tick_ms: 200,
                }),
            )
            .expect("reopened sender status"),
        Some(CustodySenderStatus::Age(CustodyAgeStatus::Expired {
            age_ms: 100
        }))
    );
}
