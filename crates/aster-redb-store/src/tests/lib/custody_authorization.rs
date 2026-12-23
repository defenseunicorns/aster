use super::*;

#[test]
fn finite_ttl_fails_closed_for_route_remote_and_local_durability() {
    let file = TestFile::new("ttl-fail-closed");
    let mut services = event_services(0x81);
    let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
    let payload = b"finite TTL";
    let header = event_header(
        services.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"ttl",
        payload,
        Some(100),
    );
    let sealed = services
        .publisher
        .seal_event(&header, payload)
        .expect("seal TTL Event");
    let route = services
        .relay
        .verify_event(&sealed.bytes)
        .expect("route TTL Event");
    assert!(matches!(
        store.cache_route_verified_event(&route, &sealed.bytes),
        Err(StoreError::AuthenticatedCustodyAgeRequired)
    ));
    let event = content_event(&mut services.reader, &sealed.bytes);
    assert!(matches!(
        store.apply_verified_event(&event, &sealed.bytes),
        Err(StoreError::AuthenticatedCustodyAgeRequired)
    ));
    let reservation = store
        .reserve_event(
            services.publisher.identity(),
            &event_topic(),
            &event_scope(),
        )
        .expect("reserve local TTL Event");
    let local_header = reservation
        .header(
            Priority::Immediate,
            b"local-ttl".to_vec(),
            Some(100),
            payload.len() as u64,
            false,
            1,
        )
        .expect("local TTL header");
    let local = services
        .publisher
        .seal_event(&local_header, payload)
        .expect("seal local TTL Event");
    let local_event = content_event(&mut services.reader, &local.bytes);
    assert!(matches!(
        store.commit_reserved_event(&reservation, &local_event, &local.bytes),
        Err(StoreError::AuthenticatedCustodyAgeRequired)
    ));
    assert_eq!(store.event_stats().expect("empty stats").events, 0);
}

#[test]
fn ttl_tombstone_needs_no_custody_claim_and_is_not_quota_charged() {
    let file = TestFile::new("TTL tombstone custody");
    let mut services = event_services(0xd2);
    let transfer_id;
    {
        let store = Store::open_for_mission(&file.0, services.authority).expect("store");
        let mut header = event_header(
            services.publisher.identity(),
            1,
            1,
            VersionVector::default(),
            b"deleted",
            b"",
            Some(0),
        );
        header.tombstone = true;
        let sealed = services
            .publisher
            .seal_event(&header, b"")
            .expect("seal tombstone");
        transfer_id = EventTransferId::new(Sha256::digest(&sealed.bytes).into());
        let route = services
            .relay
            .verify_event(&sealed.bytes)
            .expect("route tombstone");
        assert!(matches!(
            store
                .cache_route_verified_event(&route, &sealed.bytes)
                .expect("cache tombstone without custody claim"),
            RouteCacheOutcome::Inserted { .. }
        ));
        let event = content_event(&mut services.reader, &sealed.bytes);
        assert!(matches!(
            store
                .apply_verified_event(&event, &sealed.bytes)
                .expect("accept tombstone without custody claim"),
            ApplyOutcome::Inserted { .. }
        ));
        assert_eq!(
            store.custody_usage(None).expect("ordinary usage"),
            CustodyUsage::default()
        );
        assert_eq!(
            store
                .custody_age_status(CustodyObjectKey::event(transfer_id), None)
                .expect("tombstone status"),
            Some(CustodyAgeStatus::Durable)
        );
    }
    let inspection = Store::inspect_existing(&file.0).expect("read-only audit");
    assert_eq!(inspection.custody_stats.items, 1);
    let reopened = Store::open_for_mission(&file.0, services.authority).expect("reopen");
    assert_eq!(
        reopened.custody_usage(None).expect("reopened usage"),
        CustodyUsage::default()
    );
    assert_eq!(reopened.event_stats().expect("Event stats").events, 1);
}

#[test]
fn receipt_free_custody_authorization_tracks_age_without_peer_state() {
    let file = TestFile::new("receipt-free custody authorization");
    let mut services = event_services(0xd3);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let policy = store.control_policy_snapshot().expect("policy");
    let operation = EventOperationKey::new(b"event/receipt-free-custody".to_vec()).expect("key");
    let payload = b"finite page";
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
            b"receipt-free".to_vec(),
            Some(100),
            payload.len() as u64,
            false,
            1,
        )
        .expect("header");
    let intent = event_publication_intent(&header, payload);
    let request =
        EventOperationRequest::new(&operation, &intent, payload, None).expect("operation request");
    let sealed = services
        .publisher
        .seal_event(&header, payload)
        .expect("seal");
    let event = content_event(&mut services.reader, &sealed.bytes);
    let clock_id = [0x43; 16];
    let initial_sample = aster_mesh::CustodySample {
        clock_id,
        tick_ms: 1_000,
    };
    let transfer_id = match store
        .commit_reserved_event_once_with_custody_policy(
            &policy,
            LocalCustodyCheckpoint::new(
                store.custody_policy_revision().expect("custody revision"),
                initial_sample,
            ),
            &request,
            &reservation,
            &event,
            &sealed.bytes,
        )
        .expect("finite commit")
    {
        EventOnceOutcome::Inserted { transfer_id, .. } => transfer_id,
        outcome => panic!("unexpected finite commit: {outcome:?}"),
    };
    let object = CustodyObjectKey::event(transfer_id);
    let revision = store.custody_policy_revision().expect("revision");
    let authorized = store
        .authorize_receipt_free_custody_send(
            object,
            Some(aster_mesh::CustodySample {
                clock_id,
                tick_ms: 1_050,
            }),
            revision,
        )
        .expect("receipt-free authorization");
    assert_eq!(authorized.age_ms, 50);
    assert_eq!(authorized.sample.expect("normalized sample").tick_ms, 1_050);

    drop(store);
    let inspection = Store::inspect_existing(&file.0).expect("inspect authorization");
    assert_eq!(inspection.custody_stats.transfer_leases, 0);
    assert_eq!(inspection.custody_stats.retries, 0);
    assert_eq!(inspection.custody_stats.peer_receipts, 0);

    let store = Store::open_for_mission(&file.0, services.authority).expect("reopen");
    let revision = store.custody_policy_revision().expect("reopened revision");
    assert!(matches!(
        store.authorize_receipt_free_custody_send(
            object,
            Some(aster_mesh::CustodySample {
                clock_id,
                tick_ms: 1_100,
            }),
            revision,
        ),
        Err(StoreError::Custody(CustodyStoreError::Expired))
    ));
    drop(store);
    let inspection = Store::inspect_existing(&file.0).expect("inspect expiry");
    assert_eq!(inspection.custody_stats.transfer_leases, 0);
    assert_eq!(inspection.custody_stats.retries, 0);
    assert_eq!(inspection.custody_stats.peer_receipts, 0);
}

#[test]
fn receipt_free_custody_batch_authorization_preserves_order_and_common_sample() {
    let file = TestFile::new("receipt-free custody batch authorization");
    let mut services = event_services(0xd5);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let clock_id = [0x44; 16];
    let first = accept_local_finite_event(
        &store,
        &mut services,
        1,
        b"first finite page entry",
        1_000,
        aster_mesh::CustodySample {
            clock_id,
            tick_ms: 1_000,
        },
    );
    let second = accept_local_finite_event(
        &store,
        &mut services,
        2,
        b"second finite page entry",
        1_000,
        aster_mesh::CustodySample {
            clock_id,
            tick_ms: 1_020,
        },
    );
    let revision = store.custody_policy_revision().expect("revision");
    let authorization_sample = aster_mesh::CustodySample {
        clock_id,
        tick_ms: 1_050,
    };

    let authorized = store
        .authorize_receipt_free_custody_sends(
            &[
                CustodyObjectKey::event(second),
                CustodyObjectKey::event(first),
            ],
            Some(authorization_sample),
            revision,
        )
        .expect("receipt-free batch authorization");

    assert_eq!(authorized.len(), 2);
    assert_eq!(authorized[0].age_ms, 30);
    assert_eq!(authorized[1].age_ms, 50);
    assert_eq!(authorized[0].sample, Some(authorization_sample));
    assert_eq!(authorized[1].sample, Some(authorization_sample));

    drop(store);
    let inspection = Store::inspect_existing(&file.0).expect("inspect batch authorization");
    assert_eq!(inspection.custody_stats.transfer_leases, 0);
    assert_eq!(inspection.custody_stats.retries, 0);
    assert_eq!(inspection.custody_stats.peer_receipts, 0);
}

#[test]
fn receipt_free_custody_batch_commits_terminal_lifecycle_state() {
    let file = TestFile::new("receipt-free custody batch terminal state");
    let mut services = event_services(0xd6);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let clock_id = [0x46; 16];
    let valid = accept_local_finite_event(
        &store,
        &mut services,
        1,
        b"valid before terminal entry",
        1_000,
        aster_mesh::CustodySample {
            clock_id,
            tick_ms: 1_000,
        },
    );
    let expiring = accept_local_finite_event(
        &store,
        &mut services,
        2,
        b"expiring",
        50,
        aster_mesh::CustodySample {
            clock_id,
            tick_ms: 1_000,
        },
    );
    let valid_key = CustodyObjectKey::event(valid);
    let expiring_key = CustodyObjectKey::event(expiring);
    let revision = store.custody_policy_revision().expect("revision");
    let expired_sample = aster_mesh::CustodySample {
        clock_id,
        tick_ms: 1_050,
    };

    assert!(matches!(
        store.authorize_receipt_free_custody_sends(
            &[valid_key, expiring_key],
            Some(expired_sample),
            revision,
        ),
        Err(StoreError::Custody(CustodyStoreError::Expired))
    ));
    assert_eq!(
        store
            .custody_sender_status(expiring_key, Some(expired_sample))
            .expect("expired status"),
        Some(CustodySenderStatus::Retiring)
    );
    let revision = store
        .custody_policy_revision()
        .expect("post-expiry revision");
    let valid_after_terminal = store
        .authorize_receipt_free_custody_send(
            valid_key,
            Some(aster_mesh::CustodySample {
                clock_id,
                tick_ms: 1_030,
            }),
            revision,
        )
        .expect("valid entry after committed terminal batch");
    assert_eq!(valid_after_terminal.age_ms, 50);
    assert_eq!(
        valid_after_terminal
            .sample
            .expect("normalized sample")
            .tick_ms,
        1_050
    );

    let continuity_lost = accept_local_finite_event(
        &store,
        &mut services,
        3,
        b"continuity lost",
        1_000,
        aster_mesh::CustodySample {
            clock_id,
            tick_ms: 1_060,
        },
    );
    let continuity_lost_key = CustodyObjectKey::event(continuity_lost);
    let revision = store.custody_policy_revision().expect("revision");
    assert!(matches!(
        store.authorize_receipt_free_custody_sends(&[continuity_lost_key], None, revision,),
        Err(StoreError::Custody(CustodyStoreError::ContinuityLost))
    ));
    assert_eq!(
        store
            .custody_sender_status(continuity_lost_key, None)
            .expect("continuity-lost status"),
        Some(CustodySenderStatus::Age(
            CustodyAgeStatus::WithheldUnknownAge
        ))
    );
}

#[test]
fn receipt_free_custody_batch_rolls_back_on_missing_item() {
    let file = TestFile::new("receipt-free custody batch missing item rollback");
    let mut services = event_services(0xd7);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let clock_id = [0x48; 16];
    let transfer_id = accept_local_finite_event(
        &store,
        &mut services,
        1,
        b"present",
        1_000,
        aster_mesh::CustodySample {
            clock_id,
            tick_ms: 1_000,
        },
    );
    let key = CustodyObjectKey::event(transfer_id);
    let missing = CustodyObjectKey::event(EventTransferId::new([0xff; 32]));
    let revision = store.custody_policy_revision().expect("revision");

    assert!(matches!(
        store.authorize_receipt_free_custody_sends(
            &[key, missing],
            Some(aster_mesh::CustodySample {
                clock_id,
                tick_ms: 1_050,
            }),
            revision,
        ),
        Err(StoreError::Custody(CustodyStoreError::ItemNotFound))
    ));

    let authorized = store
        .authorize_receipt_free_custody_send(
            key,
            Some(aster_mesh::CustodySample {
                clock_id,
                tick_ms: 1_030,
            }),
            revision,
        )
        .expect("authorization after rolled-back batch");
    assert_eq!(authorized.age_ms, 30);
    assert_eq!(authorized.sample.expect("sample").tick_ms, 1_030);
}

#[test]
fn finite_retirement_mark_is_receiver_only_until_lease_drain() {
    let file = TestFile::new("finite retirement sender split");
    let mut services = event_services(0xd4);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let policy = store.control_policy_snapshot().expect("policy");
    let operation = EventOperationKey::new(b"event/finite-retirement".to_vec()).expect("key");
    let payload = b"finite";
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
            b"finite".to_vec(),
            Some(100),
            payload.len() as u64,
            false,
            1,
        )
        .expect("header");
    let intent = event_publication_intent(&header, payload);
    let request =
        EventOperationRequest::new(&operation, &intent, payload, None).expect("operation request");
    let sealed = services
        .publisher
        .seal_event(&header, payload)
        .expect("seal");
    let event = content_event(&mut services.reader, &sealed.bytes);
    let clock_id = [0x44; 16];
    let initial_sample = aster_mesh::CustodySample {
        clock_id,
        tick_ms: 1_000,
    };
    let transfer_id = match store
        .commit_reserved_event_once_with_custody_policy(
            &policy,
            LocalCustodyCheckpoint::new(
                store.custody_policy_revision().expect("custody revision"),
                initial_sample,
            ),
            &request,
            &reservation,
            &event,
            &sealed.bytes,
        )
        .expect("finite commit")
    {
        EventOnceOutcome::Inserted { transfer_id, .. } => transfer_id,
        _ => panic!("expected finite Event insertion before retirement"),
    };
    let key = CustodyObjectKey::event(transfer_id);
    let lease = store
        .begin_custody_send(
            services.relay.identity(),
            key,
            CustodyPeerSelectorRevision::new(1),
            Some(initial_sample),
            1,
            store.custody_policy_revision().expect("lease revision"),
        )
        .expect("lease");
    let expired_sample = aster_mesh::CustodySample {
        clock_id,
        tick_ms: 1_100,
    };
    let projection_revision = store
        .custody_policy_revision()
        .expect("projection revision");
    assert!(
        store
            .sender_transfer_inventory_with_policy(
                &policy,
                Some(expired_sample),
                projection_revision,
            )
            .expect("expired projection")
            .is_empty()
    );
    assert!(
        store
            .sender_transfer_inventory_with_policy(
                &policy,
                Some(aster_mesh::CustodySample {
                    clock_id: [0x45; 16],
                    tick_ms: 1_050,
                }),
                projection_revision,
            )
            .expect("lost-continuity projection")
            .is_empty()
    );
    let report = store
        .collect_custody_garbage(
            Some(expired_sample),
            store.custody_policy_revision().expect("GC revision"),
            1,
        )
        .expect("mark expiry");
    assert_eq!(report.marked, vec![key]);
    assert!(report.retired.is_empty());
    assert_eq!(report.blocked_by_leases, 1);
    assert_eq!(
        event_operation::inspect_event_operation_accounting_read(
            &store.database.begin_read().expect("held ledger read")
        )
        .expect("held ledger"),
        EventOperationStats {
            records_total: 1,
            records_active: 1,
            records_retired: 0,
            reverse_rows: 1,
            logical_bytes: 162,
        }
    );
    assert_eq!(store.get_event(transfer_id).expect("public get"), None);
    assert!(
        store
            .event_inventory()
            .expect("sender inventory")
            .is_empty()
    );
    assert_eq!(store.event_count().expect("live count"), 0);
    let stats = store.event_stats().expect("marked stats");
    assert_eq!((stats.events, stats.retiring_events), (1, 1));
    assert_eq!(
        store
            .custody_sender_status(key, Some(expired_sample))
            .expect("sender status"),
        Some(CustodySenderStatus::Retiring)
    );
    assert_eq!(
        store
            .load_scheduled_custody_transfer(
                key,
                Some(expired_sample),
                store
                    .custody_policy_revision()
                    .expect("marked lookup revision"),
            )
            .expect("marked scheduled lookup"),
        None
    );
    assert!(
        store
            .sender_transfer_inventory_with_policy(
                &policy,
                Some(expired_sample),
                store
                    .custody_policy_revision()
                    .expect("marked projection revision"),
            )
            .expect("marked projection")
            .is_empty()
    );
    let mut retained_visits = 0usize;
    assert_eq!(
        store
            .visit_retained_custody_event_sources_with_policy(
                &policy,
                store
                    .custody_policy_revision()
                    .expect("retained-source revision"),
                |transfer| {
                    retained_visits += 1;
                    assert!(matches!(
                        transfer,
                        StoredEventTransfer::Accepted(event)
                            if event.transfer_id == transfer_id
                    ));
                    Ok::<(), StoreError>(())
                },
            )
            .expect("retiring source remains available to authentication gate"),
        1
    );
    assert_eq!(retained_visits, 1);
    assert!(matches!(
        store
            .event_operation_resolution(&operation)
            .expect("operation resolution"),
        Some(EventOperationResolution::RetiredOperation {
            reason: CustodyRetirementReason::Expired,
        })
    ));

    store
        .release_transfer_lease(lease.id)
        .expect("release lease");
    let finalized = store
        .collect_custody_garbage(
            Some(expired_sample),
            store.custody_policy_revision().expect("finalize revision"),
            1,
        )
        .expect("finalize expiry");
    assert_eq!(finalized.retired, vec![key]);
    assert!(matches!(
        store
            .event_operation_resolution(&operation)
            .expect("retired operation"),
        Some(EventOperationResolution::RetiredOperation {
            reason: CustodyRetirementReason::Expired,
        })
    ));
    drop(store);
    let inspection = Store::inspect_existing(&file.0).expect("inspect retired store");
    assert_eq!(inspection.event_stats.retiring_events, 0);
    assert_eq!(inspection.custody_stats.retirements, 1);
    Store::open_for_mission(&file.0, services.authority).expect("reopen retired store");
}
