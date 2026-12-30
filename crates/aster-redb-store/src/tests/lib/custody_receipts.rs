use super::*;

fn seed_peer_retry_rows(
    store: &Store,
    rows: &[(NodeId, CustodyObjectKey)],
    sample: aster_mesh::CustodySample,
    link_floor_ms: u64,
    expected_policy: CustodyPolicyRevision,
) -> u64 {
    let write = store.database.begin_write().expect("retry-row write");
    let count =
        custody::seed_peer_retry_rows_write(&write, rows, sample, link_floor_ms, expected_policy)
            .expect("seed retry rows");
    write.commit().expect("commit retry rows");
    count
}

#[test]
fn writable_reopen_clears_crash_stale_lease_but_preserves_retry() {
    let file = TestFile::new("crash stale custody lease");
    let mut services = event_services(0xd8);
    let transfer_id;
    let clock_id = [0x58; 16];
    {
        let store = Store::open_for_mission(&file.0, services.authority).expect("store");
        let policy = store.control_policy_snapshot().expect("policy");
        let operation = EventOperationKey::new(b"event/crash-lease".to_vec()).expect("key");
        let payload = b"durable";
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
                b"durable".to_vec(),
                None,
                payload.len() as u64,
                false,
                1,
            )
            .expect("header");
        let intent = event_publication_intent(&header, payload);
        let request = EventOperationRequest::new(&operation, &intent, payload, None)
            .expect("operation request");
        let sealed = services
            .publisher
            .seal_event(&header, payload)
            .expect("seal");
        let event = content_event(&mut services.reader, &sealed.bytes);
        transfer_id = match store
            .commit_reserved_event_once_with_policy(
                &policy,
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
        let _abandoned = store
            .begin_custody_send(
                services.relay.identity(),
                CustodyObjectKey::event(transfer_id),
                CustodyPeerSelectorRevision::new(1),
                Some(aster_mesh::CustodySample {
                    clock_id,
                    tick_ms: 1_000,
                }),
                1,
                store.custody_policy_revision().expect("lease revision"),
            )
            .expect("abandoned lease");
    }
    let stopped = Store::inspect_existing(&file.0).expect("inspect crash state");
    assert_eq!(stopped.custody_stats.transfer_leases, 1);
    assert_eq!(stopped.custody_stats.retries, 1);

    let reopened = Store::open_for_mission(&file.0, services.authority).expect("reopen");
    let read = reopened
        .database
        .begin_read()
        .expect("read recovered tables");
    assert_eq!(
        read.open_table(custody::CUSTODY_LEASES)
            .expect("leases")
            .len()
            .expect("lease count"),
        0
    );
    assert_eq!(
        read.open_table(custody::CUSTODY_RETRIES)
            .expect("retries")
            .len()
            .expect("retry count"),
        1
    );
    drop(read);
    let replacement = reopened
        .begin_custody_send(
            services.relay.identity(),
            CustodyObjectKey::event(transfer_id),
            CustodyPeerSelectorRevision::new(1),
            Some(aster_mesh::CustodySample {
                clock_id,
                tick_ms: 1_000_000,
            }),
            1,
            reopened
                .custody_policy_revision()
                .expect("replacement revision"),
        )
        .expect("retry becomes eligible after recovered lease");
    reopened
        .release_transfer_lease(replacement.id)
        .expect("release replacement");
}

#[test]
fn carry_receipt_does_not_suppress_consume_reoffer_or_retry_cadence() {
    let source_file = TestFile::new("Carry receipt source");
    let receiver_file = TestFile::new("Carry receipt receiver");
    let mut services = event_services(0xe1);
    let source = Store::open_for_mission(&source_file.0, services.authority).expect("source");
    let receiver = Store::open_for_mission(&receiver_file.0, services.authority).expect("receiver");
    let mut header = event_header(
        services.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"carry-to-consume",
        b"payload",
        None,
    );
    header.priority = Priority::Routine;
    let stored = accept_event(&source, &mut services, header, b"payload");
    let transfer_id = stored.transfer_id;
    let event_key = CustodyObjectKey::event(transfer_id);
    let route_key = CustodyObjectKey::route_event(transfer_id);
    let source_peer = services.reader.identity();
    let receiver_peer = services.publisher.identity();
    let source_sample = aster_mesh::CustodySample {
        clock_id: [0x81; 16],
        tick_ms: 1_000,
    };
    let receiver_sample = aster_mesh::CustodySample {
        clock_id: [0x82; 16],
        tick_ms: 2_000,
    };

    let receiver_policy = receiver.control_policy_snapshot().expect("receiver policy");
    receiver
        .create_event_subscription_with_policy(
            &receiver
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &receiver_policy,
            &EventSubscriptionKey::new(b"custody/carry".to_vec()).expect("Carry key"),
            subscription_spec(EventSubscriptionMode::Carry),
        )
        .expect("create Carry selector");
    let carry = receiver
        .event_replication_policy_snapshot()
        .expect("Carry replication policy");
    let route = services
        .relay
        .verify_event(&stored.sealed)
        .expect("route verification");
    let carry_outcome = receiver
        .cache_route_verified_event_with_replication_policy(&carry, &route, &stored.sealed)
        .expect("cache Carry representation");
    assert!(matches!(
        carry_outcome,
        RouteCacheOutcome::Inserted { transfer_id: id, .. } if id == transfer_id
    ));
    assert_eq!(
        carry_outcome.custody_disposition(),
        CustodyPeerApplyDisposition::Satisfied
    );

    // The receiver's own route-class receipt must also be invalidated by
    // its later route-to-accepted promotion rather than aliased to Event.
    let receiver_revision = receiver
        .custody_policy_revision()
        .expect("receiver custody revision");
    let receiver_lease = receiver
        .begin_custody_send(
            receiver_peer,
            route_key,
            CustodyPeerSelectorRevision::new(1),
            Some(receiver_sample),
            10,
            receiver_revision,
        )
        .expect("route lease");
    receiver
        .require_custody_send(&receiver_lease, Some(receiver_sample), receiver_revision)
        .expect("authorize route send");
    receiver
        .record_peer_custody_receipt(
            &receiver_lease,
            0,
            Some(receiver_sample),
            CustodyPeerSelectorRevision::new(1),
            receiver_revision,
        )
        .expect("record route-class receipt");

    // Carry receipt on the source suppresses ordinary retransmission.
    let source_revision = source
        .custody_policy_revision()
        .expect("source custody revision");
    let source_lease = source
        .begin_custody_send(
            source_peer,
            event_key,
            CustodyPeerSelectorRevision::new(1),
            Some(source_sample),
            10,
            source_revision,
        )
        .expect("source Event lease");
    source
        .require_custody_send(&source_lease, Some(source_sample), source_revision)
        .expect("authorize source send");
    source
        .record_peer_custody_receipt(
            &source_lease,
            0,
            Some(source_sample),
            CustodyPeerSelectorRevision::new(1),
            source_revision,
        )
        .expect("record Carry receipt");
    assert!(
        source
            .next_custody_outbound(
                source_peer,
                CustodyReconciliationSelection::new(
                    Priority::Routine,
                    CustodyReconciliationEvidence::Blind(CustodyPeerSelectorRevision::new(1),),
                ),
                CustodyOutboundBudget {
                    max_items: 1,
                    max_bytes: u64::MAX,
                },
                Some(source_sample),
                source_revision,
            )
            .expect("receipt-suppressed ordinary plan")
            .is_empty()
    );
    drop(source);
    drop(receiver);
    assert_eq!(
        Store::inspect_existing(&source_file.0)
            .expect("inspect source receipt")
            .custody_stats
            .peer_receipts,
        1
    );
    assert_eq!(
        Store::inspect_existing(&receiver_file.0)
            .expect("inspect route receipt")
            .custody_stats
            .peer_receipts,
        1
    );

    let source =
        Store::open_for_mission(&source_file.0, services.authority).expect("reopen source");
    let receiver =
        Store::open_for_mission(&receiver_file.0, services.authority).expect("reopen receiver");
    let receiver_policy = receiver
        .control_policy_snapshot()
        .expect("reopened receiver policy");
    receiver
        .create_event_subscription_with_policy(
            &receiver
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &receiver_policy,
            &EventSubscriptionKey::new(b"custody/consume".to_vec()).expect("Consume key"),
            subscription_spec(EventSubscriptionMode::Consume),
        )
        .expect("create dominating Consume selector");
    let consume = receiver
        .event_replication_policy_snapshot()
        .expect("Consume replication policy");
    assert_eq!(
        consume.effective_mode(&event_topic(), &event_scope()),
        Some(EventSubscriptionMode::Consume)
    );
    assert!(
        receiver
            .get_event(transfer_id)
            .expect("accepted lookup")
            .is_none()
    );
    assert!(
        receiver
            .get_route_cached_event(transfer_id)
            .expect("route lookup")
            .is_some()
    );

    // The authenticated Consume reconciliation difference supersedes the
    // older Event receipt atomically on the source.
    let source_revision = source
        .custody_policy_revision()
        .expect("reopened source revision");
    assert!(
        source
            .next_custody_outbound_bulk_from_transfers(
                source_peer,
                &[transfer_id],
                CustodyReconciliationSelection::new(
                    Priority::Routine,
                    CustodyReconciliationEvidence::Blind(CustodyPeerSelectorRevision::new(1)),
                ),
                1,
                Some(source_sample),
                source_revision,
            )
            .expect("blind scheduling remains receipt-suppressed")
            .is_empty()
    );
    let selected = source
        .next_custody_outbound_bulk_from_transfers(
            source_peer,
            &[transfer_id],
            CustodyReconciliationSelection::new(
                Priority::Routine,
                CustodyReconciliationEvidence::AuthenticatedPeerMissing(
                    CustodyPeerSelectorRevision::new(2),
                ),
            ),
            1,
            Some(source_sample),
            source_revision,
        )
        .expect("authenticated missing-set selection");
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].object, event_key);

    let event = content_event(&mut services.reader, &stored.sealed);
    assert!(matches!(
        receiver
            .apply_verified_event_with_replication_policy(&consume, &event, &stored.sealed)
            .expect("promote route representation under Consume"),
        ApplyOutcome::Inserted { .. }
    ));
    assert!(
        receiver
            .get_event(transfer_id)
            .expect("promoted Event")
            .is_some()
    );
    assert!(
        receiver
            .get_route_cached_event(transfer_id)
            .expect("promoted route lookup")
            .is_none()
    );
    assert_eq!(
        receiver
            .next_custody_outbound(
                receiver_peer,
                CustodyReconciliationSelection::new(
                    Priority::Routine,
                    CustodyReconciliationEvidence::Blind(CustodyPeerSelectorRevision::new(1),),
                ),
                CustodyOutboundBudget {
                    max_items: 1,
                    max_bytes: u64::MAX,
                },
                Some(receiver_sample),
                receiver
                    .custody_policy_revision()
                    .expect("promoted receiver revision"),
            )
            .expect("accepted Event is a fresh receiver-side obligation")[0]
            .object,
        event_key
    );

    // Receipt invalidation does not bypass the durable retry floor.
    let link_floor_ms = 10;
    let lease = source
        .begin_custody_send(
            source_peer,
            event_key,
            CustodyPeerSelectorRevision::new(2),
            Some(source_sample),
            link_floor_ms,
            source_revision,
        )
        .expect("fresh Consume lease");
    source
        .require_custody_send(&lease, Some(source_sample), source_revision)
        .expect("authorize Consume reoffer");
    source
        .release_transfer_lease(lease.id)
        .expect("retain retry floor");
    drop(source);
    let source = Store::open_for_mission(&source_file.0, services.authority).expect("retry reopen");
    let source_revision = source.custody_policy_revision().expect("retry revision");
    assert!(
        source
            .next_custody_outbound_bulk_from_transfers(
                source_peer,
                &[transfer_id],
                CustodyReconciliationSelection::new(
                    Priority::Routine,
                    CustodyReconciliationEvidence::AuthenticatedPeerMissing(
                        CustodyPeerSelectorRevision::new(2),
                    ),
                ),
                1,
                Some(source_sample),
                source_revision,
            )
            .expect("retry-floor selection")
            .is_empty()
    );
    let due_sample = aster_mesh::CustodySample {
        clock_id: source_sample.clock_id,
        tick_ms: source_sample.tick_ms
            + aster_mesh::retry_delay_ms(Priority::Routine, 0, link_floor_ms),
    };
    assert_eq!(
        source
            .next_custody_outbound_bulk_from_transfers(
                source_peer,
                &[transfer_id],
                CustodyReconciliationSelection::new(
                    Priority::Routine,
                    CustodyReconciliationEvidence::AuthenticatedPeerMissing(
                        CustodyPeerSelectorRevision::new(2),
                    ),
                ),
                1,
                Some(due_sample),
                source_revision,
            )
            .expect("due retry selection")[0]
            .object,
        event_key
    );
    drop(source);
    drop(receiver);
    let source_inspection = Store::inspect_existing(&source_file.0).expect("inspect source");
    assert_eq!(source_inspection.custody_stats.peer_receipts, 0);
    assert_eq!(source_inspection.custody_stats.retries, 1);
    let receiver_inspection = Store::inspect_existing(&receiver_file.0).expect("inspect receiver");
    assert_eq!(receiver_inspection.custody_stats.peer_receipts, 0);
    assert_eq!(receiver_inspection.custody_stats.retries, 0);
    Store::open_for_mission(&source_file.0, services.authority).expect("final source reopen");
    Store::open_for_mission(&receiver_file.0, services.authority).expect("final receiver reopen");
}

#[test]
fn blind_receipts_are_bound_to_opaque_peer_selector_revision() {
    let file = TestFile::new("blind selector-bound receipt");
    let mut services = event_services(0xe5);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let publisher = services.publisher.identity();
    let stored = accept_event(
        &store,
        &mut services,
        event_header(
            publisher,
            1,
            1,
            VersionVector::default(),
            b"blind-selector",
            b"payload",
            None,
        ),
        b"payload",
    );
    let object = CustodyObjectKey::event(stored.transfer_id);
    let peer = services.reader.identity();
    let sample = aster_mesh::CustodySample {
        clock_id: [0x86; 16],
        tick_ms: 70_000,
    };
    let policy = store.custody_policy_revision().expect("policy");
    let selector_zero = CustodyPeerSelectorRevision::new(0);
    let selector_one = CustodyPeerSelectorRevision::new(1);
    let selector_two = CustodyPeerSelectorRevision::new(2);
    let lease = store
        .begin_custody_send(peer, object, selector_zero, Some(sample), 1, policy)
        .expect("initial blind lease");
    assert!(matches!(
        store.settle_peer_custody_apply(
            &lease,
            CustodyPeerApplyEvidence::new(CustodyPeerApplyDisposition::Satisfied, selector_one,),
            0,
            Some(sample),
            policy,
        ),
        Err(StoreError::Custody(CustodyStoreError::ItemChanged))
    ));
    store
        .require_custody_send(&lease, Some(sample), policy)
        .expect("mismatched selector evidence cannot consume the lease");
    store
        .record_peer_custody_receipt(&lease, 0, Some(sample), selector_zero, policy)
        .expect("selector-zero satisfied receipt");
    drop(store);

    let store = Store::open_for_mission(&file.0, services.authority).expect("receipt reopen");
    assert!(
        store
            .next_custody_outbound_bulk_from_transfers(
                peer,
                &[stored.transfer_id],
                CustodyReconciliationSelection::new(
                    Priority::Routine,
                    CustodyReconciliationEvidence::Blind(selector_zero),
                ),
                1,
                Some(sample),
                policy,
            )
            .expect("same selector revision remains suppressed")
            .is_empty()
    );
    assert_eq!(
        store
            .next_custody_outbound_bulk_from_transfers(
                peer,
                &[stored.transfer_id],
                CustodyReconciliationSelection::new(
                    Priority::Routine,
                    CustodyReconciliationEvidence::Blind(selector_one),
                ),
                1,
                Some(sample),
                policy,
            )
            .expect("changed selector revision permits one reoffer")[0]
            .object,
        object
    );
    let replacement = store
        .begin_custody_send(peer, object, selector_one, Some(sample), 1, policy)
        .expect("changed-selector lease");
    store
        .settle_peer_custody_apply(
            &replacement,
            CustodyPeerApplyEvidence::new(CustodyPeerApplyDisposition::Satisfied, selector_one),
            0,
            Some(sample),
            policy,
        )
        .expect("bind replacement receipt to selector one");
    assert!(
        store
            .next_custody_outbound_bulk_from_transfers(
                peer,
                &[stored.transfer_id],
                CustodyReconciliationSelection::new(
                    Priority::Routine,
                    CustodyReconciliationEvidence::Blind(selector_one),
                ),
                1,
                Some(sample),
                policy,
            )
            .expect("replacement selector remains suppressed")
            .is_empty()
    );

    // A second contact can install the newly satisfied receipt after a
    // stale plan was selected. Begin maps that race to typed stale work.
    assert_eq!(
        store
            .next_custody_outbound_bulk_from_transfers(
                peer,
                &[stored.transfer_id],
                CustodyReconciliationSelection::new(
                    Priority::Routine,
                    CustodyReconciliationEvidence::Blind(selector_two),
                ),
                1,
                Some(sample),
                policy,
            )
            .expect("selector-two stale plan")[0]
            .object,
        object
    );
    let competing = store
        .begin_custody_send(peer, object, selector_two, Some(sample), 1, policy)
        .expect("competing selector-two lease");
    store
        .settle_peer_custody_apply(
            &competing,
            CustodyPeerApplyEvidence::new(CustodyPeerApplyDisposition::Satisfied, selector_two),
            0,
            Some(sample),
            policy,
        )
        .expect("competing selector-two settlement");
    assert!(matches!(
        store.begin_custody_send(peer, object, selector_two, Some(sample), 1, policy),
        Err(StoreError::Custody(CustodyStoreError::ItemChanged))
    ));
    drop(store);
    let inspection = Store::inspect_existing(&file.0).expect("inspect selector receipts");
    assert_eq!(inspection.custody_stats.peer_receipts, 1);
    assert_eq!(inspection.custody_stats.retries, 0);
    assert_eq!(inspection.custody_stats.transfer_leases, 0);
    Store::open_for_mission(&file.0, services.authority).expect("final selector reopen");
}

#[test]
fn legacy_unbound_peer_receipt_is_dropped_before_revision_zero_scheduling() {
    let file = TestFile::new("legacy unbound peer receipt");
    let mut services = event_services(0xe6);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let publisher = services.publisher.identity();
    let stored = accept_event(
        &store,
        &mut services,
        event_header(
            publisher,
            1,
            1,
            VersionVector::default(),
            b"legacy-receipt",
            b"payload",
            None,
        ),
        b"payload",
    );
    let object = CustodyObjectKey::event(stored.transfer_id);
    let peer = services.reader.identity();
    let sample = aster_mesh::CustodySample {
        clock_id: [0x87; 16],
        tick_ms: 80_000,
    };
    let policy = store.custody_policy_revision().expect("policy");
    let selector = CustodyPeerSelectorRevision::new(7);
    let lease = store
        .begin_custody_send(peer, object, selector, Some(sample), 1, policy)
        .expect("seed version-two receipt lease");
    store
        .record_peer_custody_receipt(&lease, 0, Some(sample), selector, policy)
        .expect("seed version-two receipt");
    drop(store);

    let mut receipt_key = [0u8; 65];
    receipt_key[..32].copy_from_slice(&peer);
    receipt_key[32] = CustodyObjectClass::Event as u8;
    receipt_key[33..].copy_from_slice(stored.transfer_id.as_bytes());
    {
        let database = Database::open(&file.0).expect("raw legacy receipt database");
        let write = database.begin_write().expect("raw legacy receipt write");
        let mut encoded = write
            .open_table(custody::CUSTODY_PEER_RECEIPTS)
            .expect("receipt table")
            .get(receipt_key.as_slice())
            .expect("read receipt")
            .expect("receipt row")
            .value()
            .to_vec();
        assert_eq!(encoded.len(), 25);
        encoded[0] = 1;
        encoded.truncate(17);
        write
            .open_table(custody::CUSTODY_PEER_RECEIPTS)
            .expect("receipt table")
            .insert(receipt_key.as_slice(), encoded.as_slice())
            .expect("replace with version-one receipt");
        write.commit().expect("commit version-one receipt");
    }

    let stopped = Store::inspect_existing(&file.0).expect("inspect legacy receipt");
    assert_eq!(stopped.custody_stats.peer_receipts, 1);
    let store = Store::open_for_mission(&file.0, services.authority)
        .expect("writable legacy receipt migration");
    let policy = store
        .custody_policy_revision()
        .expect("post-migration policy");
    drop(store);
    let migrated = Store::inspect_existing(&file.0).expect("inspect migrated receipt");
    assert_eq!(migrated.custody_stats.peer_receipts, 0);
    assert_eq!(
        migrated.custody_stats.policy_revision,
        stopped.custody_stats.policy_revision
    );
    assert_eq!(
        migrated.custody_stats.mutation_revision,
        stopped
            .custody_stats
            .mutation_revision
            .checked_add(1)
            .expect("migration mutation revision")
    );
    let store = Store::open_for_mission(&file.0, services.authority)
        .expect("reopen migrated receipt store");
    let selector_zero = CustodyPeerSelectorRevision::new(0);
    let selected = store
        .next_custody_outbound_from(
            peer,
            &[object],
            CustodyReconciliationSelection::new(
                Priority::Routine,
                CustodyReconciliationEvidence::Blind(selector_zero),
            ),
            CustodyOutboundBudget {
                max_items: 1,
                max_bytes: u64::MAX,
            },
            Some(sample),
            policy,
        )
        .expect("legacy hint cannot suppress canonical selector zero");
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].object, object);
    let lease = store
        .begin_custody_send(peer, object, selector_zero, Some(sample), 1, policy)
        .expect("revision-zero lease after legacy cleanup");
    store
        .release_transfer_lease(lease.id)
        .expect("release migrated retry lease");
    drop(store);
    Store::open_for_mission(&file.0, services.authority).expect("final migrated reopen");
}

#[test]
fn content_pending_and_authenticated_peer_presence_settle_retry_exactly() {
    let source_file = TestFile::new("content-pending retry source");
    let receiver_file = TestFile::new("content-pending retry receiver");
    let mut services = event_services(0xe2);
    let source = Store::open_for_mission(&source_file.0, services.authority).expect("source");
    let receiver = Store::open_for_mission(&receiver_file.0, services.authority).expect("receiver");
    let mut header = event_header(
        services.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"content-pending",
        b"payload",
        None,
    );
    header.priority = Priority::Routine;
    let stored = accept_event(&source, &mut services, header, b"payload");
    let transfer_id = stored.transfer_id;
    let object = CustodyObjectKey::event(transfer_id);
    let peer = services.reader.identity();
    let sample = aster_mesh::CustodySample {
        clock_id: [0x83; 16],
        tick_ms: 10_000,
    };
    let link_floor_ms = 10;

    let receiver_policy = receiver.control_policy_snapshot().expect("receiver policy");
    receiver
        .create_event_subscription_with_policy(
            &receiver
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &receiver_policy,
            &EventSubscriptionKey::new(b"custody/pending-consume".to_vec()).expect("Consume key"),
            subscription_spec(EventSubscriptionMode::Consume),
        )
        .expect("create Consume selector");
    let consume = receiver
        .event_replication_policy_snapshot()
        .expect("Consume policy");
    let route = services
        .relay
        .verify_event(&stored.sealed)
        .expect("route verification without content key");
    let route_outcome = receiver
        .cache_route_verified_event_with_replication_policy(&consume, &route, &stored.sealed)
        .expect("retain route-only Consume representation");
    assert_eq!(
        route_outcome.custody_disposition(),
        CustodyPeerApplyDisposition::ContentAcceptancePending
    );

    // A prior satisfied receipt is superseded only after authenticated
    // normal reconciliation selects this exact missing transfer.
    let revision = source.custody_policy_revision().expect("revision");
    let prior = source
        .begin_custody_send(
            peer,
            object,
            CustodyPeerSelectorRevision::new(3),
            Some(sample),
            link_floor_ms,
            revision,
        )
        .expect("prior Carry lease");
    source
        .require_custody_send(&prior, Some(sample), revision)
        .expect("prior send authorization");
    source
        .record_peer_custody_receipt(
            &prior,
            0,
            Some(sample),
            CustodyPeerSelectorRevision::new(3),
            revision,
        )
        .expect("prior satisfied receipt");
    assert_eq!(
        source
            .next_custody_outbound_bulk_from_transfers(
                peer,
                &[transfer_id],
                CustodyReconciliationSelection::new(
                    Priority::Routine,
                    CustodyReconciliationEvidence::AuthenticatedPeerMissing(
                        CustodyPeerSelectorRevision::new(3),
                    ),
                ),
                1,
                Some(sample),
                revision,
            )
            .expect("authenticated receipt supersession")[0]
            .object,
        object
    );

    // A policy mutation after bytes left cannot prevent authenticated
    // Pending settlement. The lease drains, while its paid retry remains.
    let first = source
        .begin_custody_send(
            peer,
            object,
            CustodyPeerSelectorRevision::new(3),
            Some(sample),
            link_floor_ms,
            revision,
        )
        .expect("first promotion-attempt lease");
    source
        .require_custody_send(&first, Some(sample), revision)
        .expect("first promotion-attempt authorization");
    let current_revision = source
        .set_custody_protection(
            object,
            CustodyProtection::new(false, true, false, false),
            revision,
        )
        .expect("concurrent protection policy change");
    source
        .settle_peer_custody_apply(
            &first,
            CustodyPeerApplyEvidence::new(
                CustodyPeerApplyDisposition::ContentAcceptancePending,
                CustodyPeerSelectorRevision::new(3),
            ),
            0,
            Some(sample),
            revision,
        )
        .expect("content-pending settlement after policy change");
    drop(source);
    let pending = Store::inspect_existing(&source_file.0).expect("inspect pending retry");
    assert_eq!(pending.custody_stats.transfer_leases, 0);
    assert_eq!(pending.custody_stats.peer_receipts, 0);
    assert_eq!(pending.custody_stats.retries, 1);

    let source =
        Store::open_for_mission(&source_file.0, services.authority).expect("pending reopen");
    assert_eq!(
        source.custody_policy_revision().expect("reopened revision"),
        current_revision
    );
    assert!(
        source
            .next_custody_outbound_bulk_from_transfers(
                peer,
                &[transfer_id],
                CustodyReconciliationSelection::new(
                    Priority::Routine,
                    CustodyReconciliationEvidence::AuthenticatedPeerMissing(
                        CustodyPeerSelectorRevision::new(3),
                    ),
                ),
                1,
                Some(sample),
                current_revision,
            )
            .expect("retry is not immediately due")
            .is_empty()
    );
    let first_due = aster_mesh::CustodySample {
        clock_id: sample.clock_id,
        tick_ms: sample.tick_ms + aster_mesh::retry_delay_ms(Priority::Routine, 0, link_floor_ms),
    };
    assert_eq!(
        source
            .next_custody_outbound_bulk_from_transfers(
                peer,
                &[transfer_id],
                CustodyReconciliationSelection::new(
                    Priority::Routine,
                    CustodyReconciliationEvidence::AuthenticatedPeerMissing(
                        CustodyPeerSelectorRevision::new(3),
                    ),
                ),
                1,
                Some(first_due),
                current_revision,
            )
            .expect("first retry boundary")[0]
            .object,
        object
    );
    let second = source
        .begin_custody_send(
            peer,
            object,
            CustodyPeerSelectorRevision::new(3),
            Some(first_due),
            link_floor_ms,
            current_revision,
        )
        .expect("second promotion-attempt lease");
    source
        .require_custody_send(&second, Some(first_due), current_revision)
        .expect("second promotion-attempt authorization");
    source
        .settle_peer_custody_apply(
            &second,
            CustodyPeerApplyEvidence::new(
                CustodyPeerApplyDisposition::ContentAcceptancePending,
                CustodyPeerSelectorRevision::new(3),
            ),
            0,
            Some(first_due),
            current_revision,
        )
        .expect("second pending settlement");
    drop(source);

    let source =
        Store::open_for_mission(&source_file.0, services.authority).expect("second pending reopen");
    let second_delay = aster_mesh::retry_delay_ms(Priority::Routine, 1, link_floor_ms);
    let before_second_due = aster_mesh::CustodySample {
        clock_id: sample.clock_id,
        tick_ms: first_due.tick_ms + second_delay - 1,
    };
    assert!(
        source
            .next_custody_outbound_bulk_from_transfers(
                peer,
                &[transfer_id],
                CustodyReconciliationSelection::new(
                    Priority::Routine,
                    CustodyReconciliationEvidence::AuthenticatedPeerMissing(
                        CustodyPeerSelectorRevision::new(3),
                    ),
                ),
                1,
                Some(before_second_due),
                current_revision,
            )
            .expect("second retry remains before deadline")
            .is_empty()
    );
    let second_due = aster_mesh::CustodySample {
        clock_id: sample.clock_id,
        tick_ms: first_due.tick_ms + second_delay,
    };
    assert_eq!(
        source
            .next_custody_outbound_bulk_from_transfers(
                peer,
                &[transfer_id],
                CustodyReconciliationSelection::new(
                    Priority::Routine,
                    CustodyReconciliationEvidence::AuthenticatedPeerMissing(
                        CustodyPeerSelectorRevision::new(3),
                    ),
                ),
                1,
                Some(second_due),
                current_revision,
            )
            .expect("second retry deadline")[0]
            .object,
        object
    );

    // Peer-present evidence never races an active send. Once that lease is
    // released, the same authenticated common set drains the retry and
    // installs one receipt for future blind suppression.
    let active = source
        .begin_custody_send(
            peer,
            object,
            CustodyPeerSelectorRevision::new(3),
            Some(second_due),
            link_floor_ms,
            current_revision,
        )
        .expect("active concurrent lease");
    assert_eq!(
        source
            .settle_authenticated_peer_inventory(
                peer,
                &[transfer_id],
                &[],
                CustodyPeerSelectorRevision::new(3),
                current_revision,
            )
            .expect("active lease is excluded"),
        0
    );
    source
        .require_custody_send(&active, Some(second_due), current_revision)
        .expect("common settlement did not revoke active send");
    source
        .release_transfer_lease(active.id)
        .expect("release concurrent lease");
    assert_eq!(
        source
            .settle_authenticated_peer_inventory(
                peer,
                &[transfer_id],
                &[],
                CustodyPeerSelectorRevision::new(3),
                current_revision,
            )
            .expect("settle authenticated peer-present retry"),
        1
    );
    assert!(
        source
            .next_custody_outbound_bulk_from_transfers(
                peer,
                &[transfer_id],
                CustodyReconciliationSelection::new(
                    Priority::Routine,
                    CustodyReconciliationEvidence::Blind(CustodyPeerSelectorRevision::new(3)),
                ),
                1,
                Some(second_due),
                current_revision,
            )
            .expect("peer-present receipt suppresses blind scheduling")
            .is_empty()
    );
    drop(source);
    drop(receiver);
    let settled = Store::inspect_existing(&source_file.0).expect("inspect settled retry");
    assert_eq!(settled.custody_stats.transfer_leases, 0);
    assert_eq!(settled.custody_stats.retries, 0);
    assert_eq!(settled.custody_stats.peer_receipts, 1);
    Store::open_for_mission(&source_file.0, services.authority).expect("final source reopen");
    Store::open_for_mission(&receiver_file.0, services.authority).expect("final receiver reopen");
}

#[test]
fn equal_priority_retry_cap_preserves_multi_peer_progress() {
    let file = TestFile::new("peer-present retry cap");
    let mut services = event_services(0xe3);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let peer_a = services.reader.identity();
    let peer_b = services.relay.identity();
    let sample = aster_mesh::CustodySample {
        clock_id: [0x84; 16],
        tick_ms: 1_000_000,
    };
    let revision = store.custody_policy_revision().expect("revision");
    let mut retry_ids = Vec::with_capacity(2);
    let mut filler_object = None;
    for counter in 1..=2u64 {
        let logical_key = counter.to_be_bytes();
        let mut header = event_header(
            services.publisher.identity(),
            counter,
            counter,
            VersionVector::default(),
            &logical_key,
            &logical_key,
            None,
        );
        header.priority = Priority::Routine;
        let stored = accept_event(&store, &mut services, header, &logical_key);
        let object = CustodyObjectKey::event(stored.transfer_id);
        let peer_a_lease = store
            .begin_custody_send(
                peer_a,
                object,
                CustodyPeerSelectorRevision::new(4),
                Some(sample),
                1,
                revision,
            )
            .expect("construct peer A retry canary");
        store
            .release_transfer_lease(peer_a_lease.id)
            .expect("retain peer A retry canary");
        retry_ids.push(stored.transfer_id);
        filler_object.get_or_insert(object);
    }
    let filler_object = filler_object.expect("peer A filler object");
    let filler_sample = aster_mesh::CustodySample {
        clock_id: sample.clock_id,
        tick_ms: sample.tick_ms - 1,
    };
    let mut filler_rows = Vec::with_capacity(
        usize::try_from(MAX_CUSTODY_RETRY_RECORDS - 2)
            .expect("retry-cap filler row count fits usize"),
    );
    let mut filler_counter = 1u64;
    while filler_rows.len()
        < usize::try_from(MAX_CUSTODY_RETRY_RECORDS - 2)
            .expect("retry-cap filler row count fits usize")
    {
        let mut filler_peer = [0u8; 32];
        filler_peer[..8].copy_from_slice(&filler_counter.to_be_bytes());
        filler_peer[31] = 0xa5;
        filler_counter = filler_counter
            .checked_add(1)
            .expect("retry-cap filler peer counter");
        if filler_peer != peer_a && filler_peer != peer_b {
            filler_rows.push((filler_peer, filler_object));
        }
    }
    assert_eq!(
        seed_peer_retry_rows(&store, &filler_rows, filler_sample, 1, revision),
        MAX_CUSTODY_RETRY_RECORDS - 2
    );
    assert_eq!(
        store
            .database
            .begin_read()
            .expect("retry-cap read")
            .open_table(custody::CUSTODY_RETRIES)
            .expect("retry-cap table")
            .len()
            .expect("retry-cap length"),
        MAX_CUSTODY_RETRY_RECORDS
    );

    let next_counter = 3u64;
    let next_key = next_counter.to_be_bytes();
    let mut next_header = event_header(
        services.publisher.identity(),
        next_counter,
        next_counter,
        VersionVector::default(),
        &next_key,
        &next_key,
        None,
    );
    next_header.priority = Priority::Routine;
    let next = accept_event(&store, &mut services, next_header, &next_key);
    let peer_b_lease = store
        .begin_custody_send(
            peer_b,
            CustodyObjectKey::event(next.transfer_id),
            CustodyPeerSelectorRevision::new(4),
            Some(sample),
            1,
            revision,
        )
        .expect("another peer replaces one inactive equal-priority retry hint");
    store
        .require_custody_send(&peer_b_lease, Some(sample), revision)
        .expect("peer B send authorization");

    store
        .settle_peer_custody_apply(
            &peer_b_lease,
            CustodyPeerApplyEvidence::new(
                CustodyPeerApplyDisposition::ContentAcceptancePending,
                CustodyPeerSelectorRevision::new(4),
            ),
            0,
            Some(sample),
            revision,
        )
        .expect("peer B pending settlement remains durable");
    drop(store);

    let full = Store::inspect_existing(&file.0).expect("inspect full multi-peer retry set");
    assert_eq!(full.custody_stats.retries, MAX_CUSTODY_RETRY_RECORDS);
    assert_eq!(full.custody_stats.peer_receipts, 0);
    let store = Store::open_for_mission(&file.0, services.authority)
        .expect("reopen full multi-peer retry set");

    retry_ids.sort_unstable();
    let evicted = store
        .next_custody_outbound_bulk_from_transfers(
            peer_a,
            &retry_ids,
            CustodyReconciliationSelection::new(
                Priority::Routine,
                CustodyReconciliationEvidence::AuthenticatedPeerMissing(
                    CustodyPeerSelectorRevision::new(4),
                ),
            ),
            1,
            Some(sample),
            revision,
        )
        .expect("evicted peer A hint leaves custody work eligible");
    assert_eq!(evicted.len(), 1);
    assert!(retry_ids.contains(&EventTransferId::new(evicted[0].object.transfer_id())));
    let peer_a_replacement = store
        .begin_custody_send(
            peer_a,
            evicted[0].object,
            CustodyPeerSelectorRevision::new(4),
            Some(sample),
            1,
            revision,
        )
        .expect("peer A work remains eligible at the full cap");
    store
        .release_transfer_lease(peer_a_replacement.id)
        .expect("retain peer A replacement retry");

    assert_eq!(
        store
            .settle_authenticated_peer_inventory(
                peer_b,
                &[next.transfer_id],
                &[],
                CustodyPeerSelectorRevision::new(4),
                revision,
            )
            .expect("settle peer B authenticated common set"),
        1
    );
    drop(store);

    let inspection = Store::inspect_existing(&file.0).expect("inspect cap settlement");
    assert_eq!(inspection.custody_stats.peer_receipts, 1);
    assert_eq!(
        inspection.custody_stats.retries,
        MAX_CUSTODY_RETRY_RECORDS - 1
    );
    Store::open_for_mission(&file.0, services.authority).expect("reopen cap settlement");
}

#[test]
fn authenticated_missing_invalidates_only_the_selected_receipt() {
    let file = TestFile::new("selected receipt invalidation");
    let mut services = event_services(0xe4);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let peer = services.reader.identity();
    let sample = aster_mesh::CustodySample {
        clock_id: [0x85; 16],
        tick_ms: 50_000,
    };
    let revision = store.custody_policy_revision().expect("revision");
    let mut routine_header = event_header(
        services.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"selected/routine",
        b"routine",
        None,
    );
    routine_header.priority = Priority::Routine;
    let routine = accept_event(&store, &mut services, routine_header, b"routine");
    let mut flash_header = event_header(
        services.publisher.identity(),
        2,
        2,
        VersionVector::default(),
        b"selected/flash",
        b"flash",
        None,
    );
    flash_header.priority = Priority::Flash;
    let flash = accept_event(&store, &mut services, flash_header, b"flash");
    for transfer_id in [routine.transfer_id, flash.transfer_id] {
        let lease = store
            .begin_custody_send(
                peer,
                CustodyObjectKey::event(transfer_id),
                CustodyPeerSelectorRevision::new(5),
                Some(sample),
                1,
                revision,
            )
            .expect("receipt lease");
        store
            .record_peer_custody_receipt(
                &lease,
                0,
                Some(sample),
                CustodyPeerSelectorRevision::new(5),
                revision,
            )
            .expect("record receipt");
    }
    let mut difference = [routine.transfer_id, flash.transfer_id];
    difference.sort_unstable();
    let selected = store
        .next_custody_outbound_bulk_from_transfers(
            peer,
            &difference,
            CustodyReconciliationSelection::new(
                Priority::Routine,
                CustodyReconciliationEvidence::AuthenticatedPeerMissing(
                    CustodyPeerSelectorRevision::new(5),
                ),
            ),
            1,
            Some(sample),
            revision,
        )
        .expect("select one authenticated reoffer");
    assert_eq!(selected.len(), 1);
    assert_eq!(
        selected[0].object,
        CustodyObjectKey::event(flash.transfer_id)
    );
    let flash_lease = store
        .begin_custody_send(
            peer,
            CustodyObjectKey::event(flash.transfer_id),
            CustodyPeerSelectorRevision::new(5),
            Some(sample),
            1,
            revision,
        )
        .expect("selected receipt was invalidated");
    store
        .release_transfer_lease(flash_lease.id)
        .expect("release selected lease");
    assert!(matches!(
        store.begin_custody_send(
            peer,
            CustodyObjectKey::event(routine.transfer_id),
            CustodyPeerSelectorRevision::new(5),
            Some(sample),
            1,
            revision,
        ),
        Err(StoreError::Custody(CustodyStoreError::ItemChanged))
    ));
    drop(store);
    let inspection = Store::inspect_existing(&file.0).expect("inspect selected invalidation");
    assert_eq!(inspection.custody_stats.peer_receipts, 1);
    assert_eq!(inspection.custody_stats.retries, 1);
    Store::open_for_mission(&file.0, services.authority).expect("reopen selected invalidation");
}
