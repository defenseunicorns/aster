use super::*;

fn seal_test_revoke_then_rekey(
    services: &ControlTestServices,
    revoked: NodeId,
    recipients: Vec<ScopeRekeyRecipient>,
) -> (Vec<u8>, Vec<u8>) {
    let mut authority = open_test_sealer(&services.authority);
    let first = authority
        .seal_chained_revocation_control(revoked, 1, 1, None)
        .expect("seal first revocation");
    let first_id = authority
        .verify_control(&first)
        .expect("verify first revocation")
        .envelope_id();
    let (second, _) = authority
        .seal_chained_scope_rekey_control_from_registry(
            &services.registry,
            0,
            services.scope.clone(),
            2,
            recipients,
            2,
            Some(first_id),
        )
        .expect("seal second rekey");
    (first, second)
}

fn publish_test_epoch_two_event(
    store: &Store,
    sealer: &mut ReferenceEnvelopeSealer,
    services: &ControlTestServices,
) -> StoredEvent {
    let policy = store
        .control_policy_snapshot()
        .expect("settled epoch policy");
    let reservation = store
        .reserve_event_with_policy(&policy, sealer.identity(), &services.topic, &services.scope)
        .expect("reserve epoch-two Event");
    let payload = b"selected epoch two";
    let header = reservation
        .header(
            Priority::Immediate,
            b"epoch-two".to_vec(),
            None,
            payload.len() as u64,
            false,
            2,
        )
        .expect("epoch-two header");
    let sealed = sealer
        .seal_event(&header, payload)
        .expect("seal epoch-two Event");
    let route = sealer
        .verify_event(&sealed.bytes)
        .expect("verify local epoch-two route");
    let EventContentVerification::ContentVerified { event, .. } = sealer
        .verify_event_content(route, &sealed.bytes)
        .expect("verify local epoch-two content")
    else {
        panic!("authority must retain epoch-two content grant");
    };
    store
        .commit_reserved_event_with_policy(&policy, &reservation, &event, &sealed.bytes)
        .expect("commit epoch-two Event");
    let transfer_id = EventTransferId::new(event.envelope_id());
    match store
        .get_transfer_with_policy(&policy, transfer_id)
        .expect("reload epoch-two Event")
    {
        Some(StoredEventTransfer::Accepted(event)) => event,
        _ => panic!("epoch-two Event is not semantically accepted"),
    }
}

#[tokio::test]
async fn pending_control_never_activates_and_defers_event_application_and_contact() {
    let state = root("pending-control-defers-event");
    fs::create_dir_all(&state).expect("state root");
    let services = control_test_services([0xb1; 32]);
    let mut member = open_test_sealer(&services.member);
    let store = Store::open_for_mission(state.join(STORE_FILE), member.mission_authority_id())
        .expect("member store");
    let recipients = vec![
        ScopeRekeyRecipient::member(services.authority.identity(), vec![services.topic.clone()])
            .expect("authority recipient"),
        ScopeRekeyRecipient::member(services.member.identity(), vec![services.topic.clone()])
            .expect("member recipient"),
    ];
    let (_missing_first, second) =
        seal_test_revoke_then_rekey(&services, services.other.identity(), recipients);
    let verified_second = member
        .verify_control(&second)
        .expect("verify pending rekey");
    let pending = store
        .ingest_verified_control(&verified_second, &second)
        .expect("retain pending rekey");
    assert!(matches!(pending, ControlOutcome::Pending { .. }));
    assert!(pending.activated().is_empty());
    assert_eq!(
        activate_committed_controls(&store, &mut member, pending.activated(), None)
            .expect("empty activation suffix"),
        0
    );
    assert_eq!(store.control_stats().expect("control stats").pending, 1);

    let policy_lock = Arc::new(RwLock::new(()));
    let lease = policy_lock.read_owned().await;
    let contact_error = match EventLaneGuard::capture(
        lease,
        &store,
        services.member.identity(),
        services.authority.identity(),
        0,
    ) {
        Err(error) => error,
        Ok(_) => panic!("pending gap must block Event contact"),
    };
    assert!(matches!(
        contact_error,
        NodeError::Store(StoreError::ControlPolicyUnsettled { pending: 1 })
    ));

    let mut application = open_test_sealer(&services.member);
    let mut application_head = None;
    assert_eq!(
        refresh_application_policy(
            &store,
            &services.member,
            &mut application,
            &mut application_head,
        )
        .expect("pending application state defers"),
        None
    );
    assert_eq!(store.event_count().expect("Event count"), 0);
    fs::remove_dir_all(state).expect("cleanup");
}

#[test]
fn revoke_then_rekey_suffix_fully_activates_before_local_revocation_closes_runtime() {
    let state = root("local-revoke-rekey-suffix");
    fs::create_dir_all(&state).expect("state root");
    let services = control_test_services([0xb2; 32]);
    let mut member = open_test_sealer(&services.member);
    let store = Store::open_for_mission(state.join(STORE_FILE), member.mission_authority_id())
        .expect("member store");
    let recipients = vec![
        ScopeRekeyRecipient::member(services.authority.identity(), vec![services.topic.clone()])
            .expect("authority recipient"),
        ScopeRekeyRecipient::member(services.other.identity(), vec![services.topic.clone()])
            .expect("surviving recipient"),
    ];
    let (first, second) =
        seal_test_revoke_then_rekey(&services, services.member.identity(), recipients);
    let verified_second = member
        .verify_control(&second)
        .expect("verify pending second");
    let second_id = ControlTransferId::new(verified_second.envelope_id());
    let pending = store
        .ingest_verified_control(&verified_second, &second)
        .expect("retain second out of order");
    assert!(matches!(pending, ControlOutcome::Pending { .. }));

    let first_id = ControlTransferId::new(
        member
            .verify_control(&first)
            .expect("verify first")
            .envelope_id(),
    );
    let error = accept_received_control(
        &store,
        &mut member,
        services.authority.identity(),
        first_id,
        &first,
    )
    .expect_err("local revocation closes only after the full committed suffix");
    assert!(matches!(
        error,
        NodeError::Revoked(principal) if principal == services.member.identity()
    ));
    let stats = store.control_stats().expect("control stats");
    assert_eq!(stats.applied, 2);
    assert_eq!(stats.pending, 0);
    assert_eq!(
        store.control_head().expect("control head"),
        Some((2, second_id))
    );

    // Restart deterministically replays both exact links before the caller
    // enforces the durable local-revocation startup gate.
    let replayed =
        open_replayed_verifier(&store, &services.member).expect("complete applied prefix replays");
    let restart_error = ensure_principal_active(&store, replayed.identity())
        .expect_err("revoked local identity cannot reopen selected runtime");
    assert!(matches!(
        restart_error,
        NodeError::Revoked(principal) if principal == services.member.identity()
    ));
    fs::remove_dir_all(state).expect("cleanup");
}

#[test]
fn scope_rekey_publication_retry_requires_exact_canonical_durable_intent() {
    let state = root("rekey-publication-intent");
    let services = control_test_services([0xb3; 32]);
    let recipients = vec![
        ScopeRekeyRecipient::member(services.authority.identity(), vec![services.topic.clone()])
            .expect("authority recipient"),
        ScopeRekeyRecipient::member(services.member.identity(), vec![services.topic.clone()])
            .expect("member recipient"),
    ];
    let first = publish_scope_rekey_control(
        &state,
        &services.authority,
        &services.registry,
        0,
        services.scope.clone(),
        2,
        recipients.clone(),
    )
    .expect("commit rekey intent");
    assert!(first.emitted);

    // Simulate an honest pre-Step4 local publication: metadata-v1 retained
    // the exact sealed control and intent, but not authenticated recipient IDs.
    {
        const CONTROL_RECORDS: redb::TableDefinition<&[u8], &[u8]> =
            redb::TableDefinition::new("aster.mission-controls.v1");
        let database =
            redb::Database::open(state.join(STORE_FILE)).expect("open legacy control fixture");
        let write = database.begin_write().expect("legacy control write");
        let encoded = write
            .open_table(CONTROL_RECORDS)
            .expect("control records")
            .get(first.transfer_id.as_bytes().as_slice())
            .expect("read control row")
            .expect("committed control row")
            .value()
            .to_vec();
        let mut legacy = encoded[..encoded.len() - (1 + 2 + 32 * recipients.len())].to_vec();
        legacy[0] = 1;
        write
            .open_table(CONTROL_RECORDS)
            .expect("control records")
            .insert(first.transfer_id.as_bytes().as_slice(), legacy.as_slice())
            .expect("downgrade recipient metadata");
        write.commit().expect("commit legacy fixture");
    }
    assert_eq!(
        Store::inspect_existing(state.join(STORE_FILE))
            .expect("inspect legacy control")
            .control_stats
            .scope_rekey_recipient_backfills_required,
        1
    );

    // This is the crash-after-commit path. The impossible high-water floor
    // proves the durable exact match returns before registry authentication,
    // reservation, fresh key generation, or randomized resealing.
    let exact_retry = publish_scope_rekey_control(
        &state,
        &services.authority,
        &services.registry,
        u64::MAX,
        services.scope.clone(),
        2,
        recipients.clone(),
    )
    .expect("exact intent retry");
    assert!(!exact_retry.emitted);
    assert_eq!(exact_retry.transfer_id, first.transfer_id);
    assert_eq!(exact_retry.sequence, first.sequence);
    assert_eq!(
        Store::inspect_existing(state.join(STORE_FILE))
            .expect("inspect migrated control")
            .control_stats
            .scope_rekey_recipient_backfills_required,
        0
    );

    let reordered_retry = publish_scope_rekey_control(
        &state,
        &services.authority,
        &services.registry,
        0,
        services.scope.clone(),
        2,
        recipients.iter().cloned().rev().collect(),
    )
    .expect("recipient ordering is canonical");
    assert!(!reordered_retry.emitted);
    assert_eq!(reordered_retry.transfer_id, first.transfer_id);

    let changed_recipients = vec![
        ScopeRekeyRecipient::member(services.authority.identity(), vec![services.topic.clone()])
            .expect("authority recipient"),
        ScopeRekeyRecipient::member(services.other.identity(), vec![services.topic.clone()])
            .expect("different member recipient"),
    ];
    let changed_recipient_error = publish_scope_rekey_control(
        &state,
        &services.authority,
        &services.registry,
        0,
        services.scope.clone(),
        2,
        changed_recipients,
    )
    .expect_err("same epoch with another recipient policy must fail closed");
    assert!(matches!(
        changed_recipient_error,
        NodeError::Store(StoreError::ControlPublicationIntentConflict { transfer_id })
            if transfer_id == first.transfer_id
    ));

    let changed_registry_error = publish_scope_rekey_control(
        &state,
        &services.authority,
        &services.registry_next,
        0,
        services.scope.clone(),
        2,
        recipients,
    )
    .expect_err("same epoch with another authenticated registry must fail closed");
    assert!(matches!(
        changed_registry_error,
        NodeError::Store(StoreError::ControlPublicationIntentConflict { transfer_id })
            if transfer_id == first.transfer_id
    ));
    fs::remove_dir_all(state).expect("cleanup");
}

#[test]
fn content_only_revoked_rekey_recipient_is_rejected_before_publication() {
    let state = root("rekey-revoked-content-only-recipient");
    let services = control_test_services([0xb5; 32]);
    let revoked_recipient = services.member.identity();
    let revocation = publish_revocation_control(&state, &services.authority, revoked_recipient, 1)
        .expect("publish recipient revocation");
    assert!(revocation.emitted);
    let before = Store::inspect_existing(state.join(STORE_FILE))
        .expect("inspect before rejected rekey")
        .control_stats;

    let error = publish_scope_rekey_control(
        &state,
        &services.authority,
        &services.registry,
        0,
        services.scope.clone(),
        2,
        vec![
            ScopeRekeyRecipient::route_only(services.authority.identity()),
            ScopeRekeyRecipient::content_only(revoked_recipient, vec![services.topic.clone()])
                .expect("content-only recipient"),
        ],
    )
    .expect_err("revoked content-only recipient must fail before publication");
    assert!(matches!(
        error,
        NodeError::Store(StoreError::ControlRecipientRevoked(node))
            if node == revoked_recipient
    ));
    let store = Store::open_for_mission(
        state.join(STORE_FILE),
        services.authority.mission_authority_id(),
    )
    .expect("reopen stable store");
    assert_eq!(store.control_stats().expect("stable stats"), before);
    assert_eq!(
        store.control_head().expect("stable head"),
        Some((revocation.sequence, revocation.transfer_id))
    );
    assert_eq!(
        store
            .active_scope_epoch(&services.scope)
            .expect("no rejected epoch"),
        None
    );
    drop(store);
    fs::remove_dir_all(state).expect("cleanup");
}

#[test]
fn self_revocation_returns_commit_receipt_and_historical_retries_precede_liveness() {
    let state = root("self-revocation-historical-retries");
    let services = control_test_services([0xb6; 32]);
    let recipients = vec![
        ScopeRekeyRecipient::member(services.authority.identity(), vec![services.topic.clone()])
            .expect("authority recipient"),
        ScopeRekeyRecipient::member(services.member.identity(), vec![services.topic.clone()])
            .expect("member recipient"),
    ];
    let rekey = publish_scope_rekey_control(
        &state,
        &services.authority,
        &services.registry,
        0,
        services.scope.clone(),
        2,
        recipients.clone(),
    )
    .expect("publish pre-revocation rekey");
    assert!(rekey.emitted);

    let local = services.authority.identity();
    let revocation = publish_revocation_control(&state, &services.authority, local, 1)
        .expect("self-revocation returns its committed receipt");
    assert!(revocation.emitted);
    assert_eq!(revocation.activated, 1);

    let exact_revocation = publish_revocation_control(&state, &services.authority, local, 1)
        .expect("exact self-revocation retry precedes liveness");
    assert!(!exact_revocation.emitted);
    assert_eq!(exact_revocation.transfer_id, revocation.transfer_id);
    assert_eq!(exact_revocation.sequence, revocation.sequence);

    let exact_rekey = publish_scope_rekey_control(
        &state,
        &services.authority,
        &services.registry,
        u64::MAX,
        services.scope.clone(),
        2,
        recipients.clone(),
    )
    .expect("exact historical rekey retry precedes liveness and provider high-water");
    assert!(!exact_rekey.emitted);
    assert_eq!(exact_rekey.transfer_id, rekey.transfer_id);

    assert!(matches!(
        publish_revocation_control(&state, &services.authority, local, 2),
        Err(NodeError::Revoked(node)) if node == local
    ));
    assert!(matches!(
        publish_scope_rekey_control(
            &state,
            &services.authority,
            &services.registry_next,
            0,
            services.scope.clone(),
            3,
            recipients,
        ),
        Err(NodeError::Revoked(node)) if node == local
    ));
    let inspection =
        Store::inspect_existing(state.join(STORE_FILE)).expect("inspect committed controls");
    assert_eq!(inspection.control_stats.controls, 2);
    assert_eq!(inspection.control_stats.applied, 2);
    assert_eq!(inspection.control_stats.pending, 0);
    fs::remove_dir_all(state).expect("cleanup");
}

#[test]
fn historical_local_control_receipts_survive_later_highwaters_but_remote_rows_do_not() {
    let state = root("historical-local-control-receipts");
    let services = control_test_services([0xa9; 32]);
    let recipients = vec![
        ScopeRekeyRecipient::member(services.authority.identity(), vec![services.topic.clone()])
            .expect("authority recipient"),
        ScopeRekeyRecipient::member(services.member.identity(), vec![services.topic.clone()])
            .expect("member recipient"),
    ];
    let epoch_two = publish_scope_rekey_control(
        &state,
        &services.authority,
        &services.registry,
        0,
        services.scope.clone(),
        2,
        recipients.clone(),
    )
    .expect("publish epoch two");
    let epoch_three = publish_scope_rekey_control(
        &state,
        &services.authority,
        &services.registry_next,
        0,
        services.scope.clone(),
        3,
        recipients.clone(),
    )
    .expect("publish epoch three");
    assert!(epoch_two.emitted && epoch_three.emitted);

    let subject = services.other.identity();
    let generation_one = publish_revocation_control(&state, &services.authority, subject, 1)
        .expect("publish generation one");
    let generation_two = publish_revocation_control(&state, &services.authority, subject, 2)
        .expect("publish generation two");
    assert!(generation_one.emitted && generation_two.emitted);

    let epoch_two_retry = publish_scope_rekey_control(
        &state,
        &services.authority,
        &services.registry,
        u64::MAX,
        services.scope.clone(),
        2,
        recipients.iter().cloned().rev().collect(),
    )
    .expect("historical epoch retry bypasses current registry high-water");
    assert!(!epoch_two_retry.emitted);
    assert_eq!(epoch_two_retry.transfer_id, epoch_two.transfer_id);

    let generation_one_retry = publish_revocation_control(&state, &services.authority, subject, 1)
        .expect("historical revocation retry");
    assert!(!generation_one_retry.emitted);
    assert_eq!(generation_one_retry.transfer_id, generation_one.transfer_id);

    assert!(matches!(
        publish_scope_rekey_control(
            &state,
            &services.authority,
            &services.registry_next,
            0,
            services.scope.clone(),
            2,
            recipients,
        ),
        Err(NodeError::Store(
            StoreError::ControlPublicationIntentConflict { .. }
        ))
    ));
    let inspection =
        Store::inspect_existing(state.join(STORE_FILE)).expect("inspect historical local receipts");
    assert_eq!(inspection.control_stats.controls, 4);
    assert_eq!(inspection.control_stats.applied, 4);
    assert_eq!(inspection.control_stats.reservation_receipts, 4);
    drop(inspection);
    Store::open_for_mission(
        state.join(STORE_FILE),
        services.authority.mission_authority_id(),
    )
    .expect("reopen historical receipt store");
    let retry_after_reopen = publish_revocation_control(&state, &services.authority, subject, 1)
        .expect("historical revocation retry after reopen");
    assert_eq!(retry_after_reopen.transfer_id, generation_one.transfer_id);
    assert!(!retry_after_reopen.emitted);
    fs::remove_dir_all(&state).expect("cleanup historical receipt state");

    let remote_state = root("remote-control-is-not-local-receipt");
    fs::create_dir_all(&remote_state).expect("remote receipt state root");
    let remote_services = control_test_services([0xaa; 32]);
    let remote_subject = remote_services.other.identity();
    let mut signer = open_test_sealer(&remote_services.authority);
    let sealed = signer
        .seal_chained_revocation_control(remote_subject, 1, 1, None)
        .expect("seal remote-equivalent control");
    let verified = signer
        .verify_control(&sealed)
        .expect("verify remote control");
    let store = Store::open_for_mission(
        remote_state.join(STORE_FILE),
        remote_services.authority.mission_authority_id(),
    )
    .expect("remote receipt store");
    store
        .ingest_verified_control(&verified, &sealed)
        .expect("ingest without local reservation");
    drop(store);
    assert!(matches!(
        publish_revocation_control(
            &remote_state,
            &remote_services.authority,
            remote_subject,
            1,
        ),
        Err(NodeError::Protocol(message)) if message == CONTROL_PUBLICATION_CONFLICT
    ));
    fs::remove_dir_all(remote_state).expect("cleanup remote receipt state");
}

#[tokio::test]
async fn rekey_reopens_all_nodes_before_fresh_event_and_public_visibility() {
    use crate::application::{
        EventPollRequest, EventPublishRequest, EventQuery, EventSubscriptionRequest,
    };

    let states = [
        root("rekey-reopen-authority"),
        root("rekey-reopen-member"),
        root("rekey-reopen-excluded"),
    ];
    let services = control_test_services([0xd4; 32]);
    let missions = [&services.authority, &services.member, &services.excluded];
    let identities = missions.map(|mission| mission.identity());
    // Reuse the protected bootstrap fixture with locally generated bundles.
    let open = |index: usize| {
        let mut provider = RuntimeTestUnprotector {
            calls: 0,
            plaintext: Some(
                missions[index]
                    .fresh_bundle()
                    .expect("fresh bundle")
                    .to_bytes()
                    .expect("encode bundle"),
            ),
        };
        let node = SelectedEventNode::from_protected_bytes(
            &states[index],
            b"test-protected",
            &mut provider,
        )
        .expect("open public application");
        assert_eq!(provider.calls, 1);
        assert_eq!(node.identity(), identities[index]);
        node
    };
    let recover_client = |node: &mut crate::application::SelectedEventNode, index: usize| {
        let path = states[index].join("rekey-consumer-journal.redb");
        let id = b"test.rekey-consumer";
        if !path.exists() {
            crate::publication_journal::Journal::initialize(&path, id).unwrap();
        }
        let mut journal = crate::publication_journal::Journal::open(&path, id).unwrap();
        journal.recover_stopped(node).unwrap();
        journal.client_context().unwrap()
    };
    let subscriptions = [1, 2].map(|index| {
        let mut node = open(index);
        let client = recover_client(&mut node, index);
        node.subscribe(EventSubscriptionRequest {
            client,
            operation_key: b"rekey-persisted-consume".to_vec(),
            topic: services.topic.clone(),
            scope: services.scope.clone(),
            include_descendant_scopes: false,
        })
        .expect("subscribe before rekey")
        .id
    });
    publish_scope_rekey_control(
        &states[0],
        &services.authority,
        &services.registry_next,
        0,
        services.scope.clone(),
        2,
        vec![
            ScopeRekeyRecipient::member(identities[0], vec![services.topic.clone()])
                .expect("authority recipient"),
            ScopeRekeyRecipient::member(identities[1], vec![services.topic.clone()])
                .expect("included recipient"),
        ],
    )
    .expect("publish rekey");
    let open_store = |index: usize| {
        Arc::new(
            Store::open_for_mission(
                states[index].join(STORE_FILE),
                missions[index].mission_authority_id(),
            )
            .expect("open durable store"),
        )
    };
    {
        let stores = [open_store(0), open_store(1), open_store(2)];
        for index in [1, 2] {
            let (receipt, _) = contact_test_pair(
                stores[0].clone(),
                missions[0].clone(),
                stores[index].clone(),
                missions[index].clone(),
            )
            .await;
            assert_eq!(receipt.controls_activated, 1);
            assert_eq!(receipt.controls_remaining, 0);
            assert_eq!(receipt.fetched, 0, "no Event exists before all-node reopen");
            let controls = stores[index].control_stats().expect("applied rekey");
            assert_eq!(controls.applied, 1);
            assert_eq!(controls.pending, 0);
        }
    } // Every Store and contact endpoint is closed before fresh publication.
    let mut reopened = [open(0), open(1), open(2)];
    for index in [1, 2] {
        let client = recover_client(&mut reopened[index], index);
        let page = reopened[index]
            .poll(EventPollRequest {
                client,
                subscription: subscriptions[index - 1],
                delivery_limit: 8,
                scan_limit: 8,
            })
            .expect("persisted subscription after reopen");
        assert!(page.deliveries.is_empty());
    }
    let payload = b"fresh Event only after every rekeyed node reopened";
    let published = reopened[0]
        .publish(EventPublishRequest {
            operation_key: b"after-all-reopen".to_vec(),
            predecessor: None,
            topic: services.topic.clone(),
            scope: services.scope.clone(),
            priority: Priority::Immediate,
            logical_key: b"fresh-rekey-event".to_vec(),
            payload: payload.to_vec(),
            tombstone: false,
        })
        .expect("publish fresh epoch-two Event");
    drop(reopened);
    {
        let stores = [open_store(0), open_store(1), open_store(2)];
        let (included, _) = contact_test_pair(
            stores[0].clone(),
            missions[0].clone(),
            stores[1].clone(),
            missions[1].clone(),
        )
        .await;
        assert_eq!(included.fetched, 1);
        let (excluded, _) = contact_test_pair(
            stores[0].clone(),
            missions[0].clone(),
            stores[2].clone(),
            missions[2].clone(),
        )
        .await;
        assert_eq!(excluded.fetched, 0);
        assert_eq!(excluded.offered, 0);
        let policy = stores[2]
            .control_policy_snapshot()
            .expect("excluded policy");
        assert!(
            stores[2]
                .transfer_inventory_with_policy(&policy)
                .expect("excluded inventory")
                .is_empty()
        );
        assert_eq!(
            stores[2]
                .event_stats()
                .expect("excluded stats")
                .route_cached,
            0
        );
        let source_policy = stores[0].control_policy_snapshot().expect("source policy");
        let inventory = stores[0]
            .transfer_inventory_with_policy(&source_policy)
            .expect("source inventory");
        assert_eq!(inventory.len(), 1);
        let Some(StoredEventTransfer::Accepted(event)) = stores[0]
            .get_transfer_with_policy(
                &source_policy,
                *inventory.iter().next().expect("source transfer"),
            )
            .expect("fresh source Event")
        else {
            panic!("source Event missing")
        };
        assert_eq!(event.header.key_epoch, 2);
        let mut excluded_verifier =
            open_replayed_verifier(&stores[2], missions[2]).expect("excluded replay");
        assert!(excluded_verifier.verify_event(&event.sealed).is_err());
    }
    for index in [1, 2] {
        let mut node = open(index);
        let client = recover_client(&mut node, index);
        let page = node
            .poll(EventPollRequest {
                client,
                subscription: subscriptions[index - 1],
                delivery_limit: 8,
                scan_limit: 8,
            })
            .expect("public poll after contact");
        let query = node
            .query(EventQuery::default())
            .expect("public query after contact");
        if index == 1 {
            assert_eq!(page.deliveries.len(), 1);
            assert_eq!(page.deliveries[0].event.id, published.id);
            assert_eq!(page.deliveries[0].event.payload, payload);
            assert_eq!(query.items.len(), 1);
            assert_eq!(query.items[0].id, published.id);
            assert_eq!(query.items[0].payload, payload);
        } else {
            assert!(page.deliveries.is_empty());
            assert!(query.items.is_empty());
        }
    }
    for state in states {
        fs::remove_dir_all(state).expect("cleanup rekey state");
    }
}

#[tokio::test]
async fn same_contact_rekey_uses_authenticated_peer_identity_for_member_route_and_exclusion() {
    let authority_state = root("same-contact-rekey-authority");
    let member_state = root("same-contact-rekey-member");
    let route_state = root("same-contact-rekey-route");
    let excluded_state = root("same-contact-rekey-excluded");
    for state in [&member_state, &route_state, &excluded_state] {
        fs::create_dir_all(state).expect("contact state root");
    }
    let services = control_test_services([0xb4; 32]);
    let recipients = vec![
        ScopeRekeyRecipient::member(services.authority.identity(), vec![services.topic.clone()])
            .expect("authority recipient"),
        ScopeRekeyRecipient::member(services.member.identity(), vec![services.topic.clone()])
            .expect("content member recipient"),
        ScopeRekeyRecipient::route_only(services.other.identity()),
    ];
    let publication = publish_scope_rekey_control(
        &authority_state,
        &services.authority,
        &services.registry_next,
        0,
        services.scope.clone(),
        2,
        recipients,
    )
    .expect("publish recipient-filtered rekey");
    assert!(publication.emitted);

    let authority_bootstrap = open_test_sealer(&services.authority);
    let authority_store = Arc::new(
        Store::open_for_mission(
            authority_state.join(STORE_FILE),
            authority_bootstrap.mission_authority_id(),
        )
        .expect("authority store"),
    );
    let mut authority_verifier =
        open_replayed_verifier(&authority_store, &services.authority).expect("authority replay");
    assert_eq!(
        authority_store
            .control_stats()
            .expect("authority control stats")
            .pending,
        0
    );
    let event = publish_test_epoch_two_event(&authority_store, &mut authority_verifier, &services);

    let member_store = Arc::new(
        Store::open_for_mission(
            member_state.join(STORE_FILE),
            open_test_sealer(&services.member).mission_authority_id(),
        )
        .expect("member store"),
    );
    seed_test_event_subscription(
        &member_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"same-contact-member",
    );
    let (member_receipt, _) = contact_test_pair(
        authority_store.clone(),
        services.authority.clone(),
        member_store.clone(),
        services.member.clone(),
    )
    .await;
    assert_eq!(member_receipt.controls_activated, 1);
    assert_eq!(member_receipt.controls_remaining, 0);
    assert_eq!(member_receipt.fetched, 1);
    assert_eq!(member_receipt.inserted, 1);
    assert_eq!(member_store.event_count().expect("member Events"), 1);
    let member_controls = member_store.control_stats().expect("member controls");
    assert_eq!(member_controls.applied, 1);
    assert_eq!(member_controls.pending, 0);
    let member_policy = member_store
        .control_policy_snapshot()
        .expect("member settled policy");
    let member_stored = match member_store
        .get_transfer_with_policy(&member_policy, event.transfer_id)
        .expect("member exact Event")
    {
        Some(StoredEventTransfer::Accepted(event)) => event,
        _ => panic!("included member did not content-accept epoch-two Event"),
    };
    let mut member_verifier =
        open_replayed_verifier(&member_store, &services.member).expect("member replay");
    let member_route = member_verifier
        .verify_event(&member_stored.sealed)
        .expect("member verifies epoch-two route");
    assert!(matches!(
        member_verifier
            .verify_event_content(member_route, &member_stored.sealed)
            .expect("member opens epoch-two content"),
        EventContentVerification::ContentVerified { .. }
    ));

    let route_store = Arc::new(
        Store::open_for_mission(
            route_state.join(STORE_FILE),
            open_test_sealer(&services.other).mission_authority_id(),
        )
        .expect("route-only store"),
    );
    seed_test_event_subscription(
        &route_store,
        EventSubscriptionMode::Carry,
        &services.topic,
        &services.scope,
        b"same-contact-route",
    );
    let (route_receipt, _) = contact_test_pair(
        authority_store.clone(),
        services.authority.clone(),
        route_store.clone(),
        services.other.clone(),
    )
    .await;
    assert_eq!(route_receipt.controls_activated, 1);
    assert_eq!(route_receipt.controls_remaining, 0);
    assert_eq!(route_receipt.fetched, 1);
    assert_eq!(route_receipt.inserted, 1);
    let route_stats = route_store.event_stats().expect("route-only stats");
    assert_eq!(route_stats.events, 0);
    assert_eq!(route_stats.route_cached, 1);
    let route_policy = route_store
        .control_policy_snapshot()
        .expect("route settled policy");
    let route_cached = match route_store
        .get_transfer_with_policy(&route_policy, event.transfer_id)
        .expect("route exact Event")
    {
        Some(StoredEventTransfer::RouteCached(event)) => event,
        _ => panic!("route-only recipient crossed semantic acceptance boundary"),
    };
    assert_eq!(route_cached.sealed, event.sealed);
    let mut route_verifier =
        open_replayed_verifier(&route_store, &services.other).expect("route replay");
    let route_capability = route_verifier
        .verify_event(&route_cached.sealed)
        .expect("route-only verifies epoch-two route");
    assert!(matches!(
        route_verifier
            .verify_event_content(route_capability, &route_cached.sealed)
            .expect("route-only content decision"),
        EventContentVerification::RouteOnly(_)
    ));

    let excluded_store = Arc::new(
        Store::open_for_mission(
            excluded_state.join(STORE_FILE),
            open_test_sealer(&services.excluded).mission_authority_id(),
        )
        .expect("excluded store"),
    );
    seed_test_event_subscription(
        &excluded_store,
        EventSubscriptionMode::Carry,
        &services.topic,
        &services.scope,
        b"same-contact-excluded",
    );
    let (excluded_receipt, _) = contact_test_pair(
        authority_store.clone(),
        services.authority.clone(),
        excluded_store.clone(),
        services.excluded.clone(),
    )
    .await;
    assert_eq!(excluded_receipt.controls_activated, 1);
    assert_eq!(excluded_receipt.controls_remaining, 0);
    assert_eq!(excluded_receipt.fetched, 0);
    assert_eq!(excluded_receipt.offered, 0);
    let excluded_controls = excluded_store.control_stats().expect("excluded controls");
    assert_eq!(excluded_controls.applied, 1);
    assert_eq!(excluded_controls.pending, 0);
    assert_eq!(excluded_store.event_count().expect("excluded Events"), 0);
    assert_eq!(
        excluded_store
            .event_stats()
            .expect("excluded Event stats")
            .route_cached,
        0
    );
    let excluded_policy = excluded_store
        .control_policy_snapshot()
        .expect("excluded settled policy");
    assert!(
        excluded_store
            .transfer_inventory_with_policy(&excluded_policy)
            .expect("excluded inventory")
            .is_empty()
    );
    let mut excluded_verifier = open_replayed_verifier(&excluded_store, &services.excluded)
        .expect("excluded restart replay");
    assert!(
        excluded_verifier.verify_event(&event.sealed).is_err(),
        "excluded restart recovered an epoch-two route grant"
    );

    // Dynamic epoch authorization is keyed by the independently hybrid-
    // authenticated mission NodeId after exact provider replay. Static
    // baseline commitment input is deliberately empty here.
    let authority_policy = authority_store
        .control_policy_snapshot()
        .expect("authority settled policy");
    let receiver_interest = exact_event_interest(&services.topic, &services.scope);
    assert_eq!(
        transfer_inventory_for_peer(
            &authority_store,
            &authority_policy,
            &mut authority_verifier,
            services.member.identity(),
            &[],
            &receiver_interest,
            true,
        )
        .expect("member dynamic inventory")
        .len(),
        1
    );
    assert_eq!(
        transfer_inventory_for_peer(
            &authority_store,
            &authority_policy,
            &mut authority_verifier,
            services.other.identity(),
            &[],
            &receiver_interest,
            true,
        )
        .expect("route dynamic inventory")
        .len(),
        1
    );
    assert!(
        transfer_inventory_for_peer(
            &authority_store,
            &authority_policy,
            &mut authority_verifier,
            services.excluded.identity(),
            &[],
            &receiver_interest,
            true,
        )
        .expect("excluded dynamic inventory")
        .is_empty()
    );

    drop(authority_store);
    for state in [authority_state, member_state, route_state, excluded_state] {
        fs::remove_dir_all(state).expect("cleanup same-contact state");
    }
}

#[test]
fn valid_relay_cannot_reintroduce_event_from_durably_revoked_source() {
    let authority_state = root("revoked-source-authority");
    let source_state = root("revoked-source-member");
    let relay_state = root("revoked-source-relay");
    for state in [&authority_state, &source_state, &relay_state] {
        fs::create_dir_all(state).expect("revoked-source state");
    }
    let services = control_test_services([0xb5; 32]);
    let mut authority = open_test_sealer(&services.authority);
    let mut source = open_test_sealer(&services.member);
    let mut relay = open_test_sealer(&services.other);
    let authority_store = Store::open_for_mission(
        authority_state.join(STORE_FILE),
        authority.mission_authority_id(),
    )
    .expect("authority store");
    let source_store =
        Store::open_for_mission(source_state.join(STORE_FILE), source.mission_authority_id())
            .expect("source store");
    let relay_store =
        Store::open_for_mission(relay_state.join(STORE_FILE), relay.mission_authority_id())
            .expect("relay store");

    let recipients = vec![
        ScopeRekeyRecipient::member(authority.identity(), vec![services.topic.clone()])
            .expect("authority recipient"),
        ScopeRekeyRecipient::member(source.identity(), vec![services.topic.clone()])
            .expect("source recipient"),
        ScopeRekeyRecipient::route_only(relay.identity()),
    ];
    let (rekey, _) = authority
        .seal_chained_scope_rekey_control_from_registry(
            &services.registry,
            0,
            services.scope.clone(),
            2,
            recipients,
            1,
            None,
        )
        .expect("seal initial rekey");
    let rekey_id = ControlTransferId::new(
        authority
            .verify_control(&rekey)
            .expect("verify rekey")
            .envelope_id(),
    );
    for (store, verifier, peer) in [
        (&authority_store, &mut authority, services.other.identity()),
        (&source_store, &mut source, services.authority.identity()),
        (&relay_store, &mut relay, services.authority.identity()),
    ] {
        let accepted = accept_received_control(store, verifier, peer, rekey_id, &rekey)
            .expect("apply initial rekey");
        assert_eq!(accepted.activated, 1);
        assert_eq!(store.control_stats().expect("settled rekey").pending, 0);
    }
    seed_test_event_subscription(
        &authority_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"revoked-source-authority-consume",
    );
    seed_test_event_subscription(
        &relay_store,
        EventSubscriptionMode::Carry,
        &services.topic,
        &services.scope,
        b"revoked-source-relay-carry",
    );

    let source_policy = source_store
        .control_policy_snapshot()
        .expect("source policy");
    let reservation = source_store
        .reserve_event_with_policy(
            &source_policy,
            source.identity(),
            &services.topic,
            &services.scope,
        )
        .expect("source reservation");
    let payload = b"pre-revocation source Event";
    let header = reservation
        .header(
            Priority::Immediate,
            b"revoked-source".to_vec(),
            None,
            payload.len() as u64,
            false,
            2,
        )
        .expect("source Event header");
    let sealed = source
        .seal_event(&header, payload)
        .expect("seal source Event");
    let source_route = source
        .verify_event(&sealed.bytes)
        .expect("verify source route");
    let EventContentVerification::ContentVerified {
        event: source_event,
        ..
    } = source
        .verify_event_content(source_route, &sealed.bytes)
        .expect("verify source content")
    else {
        panic!("source lost content grant");
    };
    source_store
        .commit_reserved_event_with_policy(
            &source_policy,
            &reservation,
            &source_event,
            &sealed.bytes,
        )
        .expect("commit source Event");
    let event_id = EventTransferId::new(source_event.envelope_id());
    let receiver_interest = exact_event_interest(&services.topic, &services.scope);
    let authority_replication_policy = authority_store
        .event_replication_policy_snapshot()
        .expect("authority pre-revoke replication policy");
    assert!(
        accept_received_transfer(
            &authority_store,
            &mut authority,
            EventReceiveAuthority {
                peer: source.identity(),
                peer_route_commitments: &[],
                receiver_interest: &receiver_interest,
                local_replication_policy: &authority_replication_policy,
            },
            event_id,
            &sealed.bytes,
            None,
        )
        .expect("authority accepts active source Event")
        .inserted
    );

    let revocation = authority
        .seal_chained_revocation_control(source.identity(), 1, 2, Some(*rekey_id.as_bytes()))
        .expect("seal source revocation");
    let revocation_id = ControlTransferId::new(
        authority
            .verify_control(&revocation)
            .expect("verify source revocation")
            .envelope_id(),
    );
    for (store, verifier, peer) in [
        (&authority_store, &mut authority, services.other.identity()),
        (&relay_store, &mut relay, services.authority.identity()),
    ] {
        let accepted = accept_received_control(store, verifier, peer, revocation_id, &revocation)
            .expect("apply source revocation");
        assert_eq!(accepted.activated, 1);
    }

    let authority_replication_policy = authority_store
        .event_replication_policy_snapshot()
        .expect("authority post-revoke replication policy");
    let authority_policy = authority_replication_policy.control_policy();
    assert!(
        transfer_inventory_for_peer(
            &authority_store,
            authority_policy,
            &mut authority,
            relay.identity(),
            &[],
            &receiver_interest,
            true,
        )
        .expect("relay inventory after source revocation")
        .is_empty(),
        "revoked source Event identity leaked through a valid relay path"
    );
    let serve_error =
        load_verified_transfer(&authority_store, authority_policy, &mut authority, event_id)
            .expect_err("revoked source Event cannot be served");
    assert!(matches!(
        serve_error,
        NodeError::Revoked(principal) if principal == source.identity()
    ));
    let reintroduction_error = accept_received_transfer(
        &authority_store,
        &mut authority,
        EventReceiveAuthority {
            peer: relay.identity(),
            peer_route_commitments: &[],
            receiver_interest: &receiver_interest,
            local_replication_policy: &authority_replication_policy,
        },
        event_id,
        &sealed.bytes,
        None,
    )
    .expect_err("valid relay cannot reintroduce revoked-source bytes to a member");
    assert!(matches!(
        reintroduction_error,
        NodeError::Revoked(principal) if principal == source.identity()
    ));

    let relay_replication_policy = relay_store
        .event_replication_policy_snapshot()
        .expect("relay post-revoke replication policy");
    let relay_error = accept_received_transfer(
        &relay_store,
        &mut relay,
        EventReceiveAuthority {
            peer: authority.identity(),
            peer_route_commitments: &[],
            receiver_interest: &receiver_interest,
            local_replication_policy: &relay_replication_policy,
        },
        event_id,
        &sealed.bytes,
        None,
    )
    .expect_err("valid relay cannot reintroduce revoked-source bytes");
    assert!(matches!(
        relay_error,
        NodeError::Revoked(principal) if principal == source.identity()
    ));
    assert_eq!(relay_store.event_count().expect("relay Event count"), 0);
    assert_eq!(
        relay_store
            .event_stats()
            .expect("relay Event stats")
            .route_cached,
        0
    );

    drop(authority_store);
    drop(source_store);
    drop(relay_store);
    for state in [authority_state, source_state, relay_state] {
        fs::remove_dir_all(state).expect("cleanup revoked-source state");
    }
}

#[tokio::test]
async fn post_authority_revocation_control_ingest_surfaces_exact_durable_principal() {
    let state = root("authority-revocation-attribution");
    let peer_state = root("authority-revocation-event-peer");
    fs::create_dir_all(&state).expect("authority-revocation state");
    fs::create_dir_all(&peer_state).expect("authority-revocation peer state");
    let services = control_test_services([0xb6; 32]);
    let mut authority = open_test_sealer(&services.authority);
    let mut member = open_test_sealer(&services.member);
    let store = Arc::new(
        Store::open_for_mission(state.join(STORE_FILE), member.mission_authority_id())
            .expect("member store"),
    );
    let stable_authority = authority.mission_authority_id();
    let first = authority
        .seal_chained_revocation_control(stable_authority, 1, 1, None)
        .expect("seal authority revocation");
    let first_id = ControlTransferId::new(
        authority
            .verify_control(&first)
            .expect("verify authority revocation")
            .envelope_id(),
    );
    let accepted =
        accept_received_control(&store, &mut member, authority.identity(), first_id, &first)
            .expect("commit authority revocation");
    assert_eq!(accepted.activated, 1);
    assert!(
        store
            .is_control_principal_revoked(stable_authority)
            .expect("authority revocation state")
    );

    let second = authority
        .seal_chained_revocation_control(
            services.other.identity(),
            1,
            2,
            Some(*first_id.as_bytes()),
        )
        .expect("seal post-revocation control");
    let second_id = ControlTransferId::new(
        authority
            .verify_control(&second)
            .expect("verify post-revocation control")
            .envelope_id(),
    );
    let error = accept_received_control(
        &store,
        &mut member,
        authority.identity(),
        second_id,
        &second,
    )
    .expect_err("revoked authority cannot append another control");
    assert!(matches!(
        error,
        NodeError::Revoked(principal) if principal == stable_authority
    ));
    let stats = store.control_stats().expect("control stats");
    assert_eq!(stats.applied, 1);
    assert_eq!(stats.pending, 0);
    assert!(
        store
            .get_control(second_id)
            .expect("second lookup")
            .is_none()
    );

    // Revoking the stable control authority freezes further control
    // append; it does not revoke this non-authority publisher or turn the
    // retained Event plane off. Exercise the runtime's policy-bound local
    // publication and per-peer inventory path under that exact state.
    let policy = store
        .control_policy_snapshot()
        .expect("settled Event policy after authority revocation");
    let reservation = store
        .reserve_event_with_policy(&policy, member.identity(), &services.topic, &services.scope)
        .expect("reserve Event after authority revocation");
    let payload = b"nonrevoked Event continuity";
    let header = reservation
        .header(
            Priority::Immediate,
            b"authority-revoked-event-continuity".to_vec(),
            None,
            payload.len() as u64,
            false,
            1,
        )
        .expect("Event continuity header");
    let sealed = member
        .seal_event(&header, payload)
        .expect("seal Event after authority revocation");
    let route = member
        .verify_event(&sealed.bytes)
        .expect("verify Event continuity route");
    let EventContentVerification::ContentVerified { event, .. } = member
        .verify_event_content(route, &sealed.bytes)
        .expect("verify Event continuity content")
    else {
        panic!("nonrevoked member lost retained content grant");
    };
    store
        .commit_reserved_event_with_policy(&policy, &reservation, &event, &sealed.bytes)
        .expect("commit Event after authority revocation");
    let transfer_id = EventTransferId::new(event.envelope_id());
    let peer_store = Arc::new(
        Store::open_for_mission(peer_state.join(STORE_FILE), member.mission_authority_id())
            .expect("nonrevoked peer store"),
    );
    seed_test_event_subscription(
        &peer_store,
        EventSubscriptionMode::Consume,
        &services.topic,
        &services.scope,
        b"post-authority-revocation-peer",
    );
    let (client_receipt, server_receipt) = contact_test_pair(
        store.clone(),
        services.member.clone(),
        peer_store.clone(),
        services.other.clone(),
    )
    .await;
    assert!(
        client_receipt.inserted + server_receipt.inserted >= 1,
        "post-authority-revocation contact transferred no nonrevoked Event"
    );
    assert!(
        peer_store
            .get_event(transfer_id)
            .expect("peer Event lookup")
            .is_some(),
        "authority revocation improperly stopped nonrevoked Event replication"
    );
    drop(peer_store);
    drop(store);
    fs::remove_dir_all(state).expect("cleanup authority-revocation state");
    fs::remove_dir_all(peer_state).expect("cleanup authority-revocation peer state");
}

#[tokio::test]
async fn event_read_lease_serializes_control_commit_and_stale_snapshot_rejects_admission() {
    let state = root("event-policy-race");
    fs::create_dir_all(&state).expect("policy-race state");
    let services = control_test_services([0xb7; 32]);
    let member = open_test_sealer(&services.member);
    let store = Arc::new(
        Store::open_for_mission(state.join(STORE_FILE), member.mission_authority_id())
            .expect("member store"),
    );
    let stale_policy = store.control_policy_snapshot().expect("initial policy");
    let reservation = store
        .reserve_event_with_policy(
            &stale_policy,
            member.identity(),
            &services.topic,
            &services.scope,
        )
        .expect("stale reservation");
    let payload = b"must not cross a raced policy";
    let header = reservation
        .header(
            Priority::Immediate,
            b"policy-race".to_vec(),
            None,
            payload.len() as u64,
            false,
            1,
        )
        .expect("policy-race header");
    let mut publishing_member = open_test_sealer(&services.member);
    let sealed = publishing_member
        .seal_event(&header, payload)
        .expect("seal raced Event");
    let route = publishing_member
        .verify_event(&sealed.bytes)
        .expect("verify raced route");
    let EventContentVerification::ContentVerified { event, .. } = publishing_member
        .verify_event_content(route, &sealed.bytes)
        .expect("verify raced content")
    else {
        panic!("member must open its raced Event");
    };

    let mut authority = open_test_sealer(&services.authority);
    let control = authority
        .seal_chained_revocation_control(services.other.identity(), 1, 1, None)
        .expect("seal racing control");
    let control_id = ControlTransferId::new(
        authority
            .verify_control(&control)
            .expect("verify racing control")
            .envelope_id(),
    );
    let policy_lock = Arc::new(RwLock::new(()));
    let event_lease = policy_lock.clone().read_owned().await;
    let (started_sender, mut started_receiver) = mpsc::channel(1);
    let writer = tokio::spawn({
        let store = store.clone();
        let policy_lock = policy_lock.clone();
        let mission = services.member.clone();
        let peer = services.authority.identity();
        async move {
            started_sender.send(()).await.expect("signal writer");
            let _control_lease = policy_lock.write_owned().await;
            let mut verifier = open_test_sealer(&mission);
            accept_received_control(&store, &mut verifier, peer, control_id, &control)
        }
    });
    started_receiver.recv().await.expect("writer started");
    sleep(Duration::from_millis(25)).await;
    assert_eq!(
        store.control_head().expect("head while Event lease held"),
        None,
        "control commit crossed the Event disclosure lease"
    );
    drop(event_lease);
    writer
        .await
        .expect("writer task")
        .expect("control commit after Event lease");
    assert_eq!(
        store.control_head().expect("head after writer"),
        Some((1, control_id))
    );

    let admission_error = store
        .commit_reserved_event_with_policy(&stale_policy, &reservation, &event, &sealed.bytes)
        .expect_err("stale policy must fail in the Event write transaction");
    assert!(matches!(admission_error, StoreError::ControlPolicyChanged));
    assert_eq!(store.event_count().expect("Event count"), 0);
    drop(store);
    fs::remove_dir_all(state).expect("cleanup policy-race state");
}

#[tokio::test]
async fn durable_local_and_authenticated_peer_revocation_precede_identity_and_inventory() {
    let local_state = root("revoked-local-before-bind");
    let peer_state = root("revoked-peer-before-inventory");
    fs::create_dir_all(&local_state).expect("local state");
    fs::create_dir_all(&peer_state).expect("peer state");
    let services = control_test_services([0xb8; 32]);

    let mut authority = open_test_sealer(&services.authority);
    let local_revocation = authority
        .seal_chained_revocation_control(services.member.identity(), 1, 1, None)
        .expect("seal local revocation");
    let local_revocation_id = ControlTransferId::new(
        authority
            .verify_control(&local_revocation)
            .expect("verify local revocation")
            .envelope_id(),
    );
    {
        let mut local = open_test_sealer(&services.member);
        let store =
            Store::open_for_mission(local_state.join(STORE_FILE), local.mission_authority_id())
                .expect("local store");
        let error = accept_received_control(
            &store,
            &mut local,
            services.authority.identity(),
            local_revocation_id,
            &local_revocation,
        )
        .expect_err("local revocation closes contact after commit");
        assert!(matches!(
            error,
            NodeError::Revoked(principal) if principal == services.member.identity()
        ));
    }
    let startup_error = run_node(NodeConfig {
        state: local_state.clone(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: services.member.clone(),
        peers: Vec::new(),
        mutable_interests: Default::default(),
        sync_interval: Duration::from_millis(10),
        run_for: Some(Duration::from_millis(1)),
        application: NodeApplication::Relay,
    })
    .await
    .expect_err("durably revoked local node cannot restart");
    assert!(matches!(
        startup_error,
        NodeError::Revoked(principal) if principal == services.member.identity()
    ));
    assert!(
        !local_state.join("identity.key").exists(),
        "carrier identity was created before durable revocation replay"
    );

    let mut peer_authority = open_test_sealer(&services.authority);
    let peer_revocation = peer_authority
        .seal_chained_revocation_control(services.member.identity(), 1, 1, None)
        .expect("seal peer revocation");
    let peer_revocation_id = ControlTransferId::new(
        peer_authority
            .verify_control(&peer_revocation)
            .expect("verify peer revocation")
            .envelope_id(),
    );
    let mut local = open_test_sealer(&services.other);
    let peer_store =
        Store::open_for_mission(peer_state.join(STORE_FILE), local.mission_authority_id())
            .expect("peer-gate store");
    accept_received_control(
        &peer_store,
        &mut local,
        services.authority.identity(),
        peer_revocation_id,
        &peer_revocation,
    )
    .expect("commit peer revocation");
    let policy_lock = Arc::new(RwLock::new(()));
    let lease = policy_lock.read_owned().await;
    let peer_error = match EventLaneGuard::capture(
        lease,
        &peer_store,
        services.other.identity(),
        services.member.identity(),
        0,
    ) {
        Err(error) => error,
        Ok(_) => panic!("revoked authenticated peer reached Event inventory"),
    };
    assert!(matches!(
        peer_error,
        NodeError::Revoked(principal) if principal == services.member.identity()
    ));
    assert_eq!(peer_store.event_count().expect("peer-gate Events"), 0);

    fs::remove_dir_all(local_state).expect("cleanup local state");
    fs::remove_dir_all(peer_state).expect("cleanup peer state");
}

#[test]
fn stale_epoch_duplicate_fork_and_rollback_fail_without_policy_regression() {
    let state = root("stale-and-rollback-control");
    fs::create_dir_all(&state).expect("stale state");
    let services = control_test_services([0xb9; 32]);
    let mut authority = open_test_sealer(&services.authority);
    let mut member = open_test_sealer(&services.member);
    let store = Store::open_for_mission(state.join(STORE_FILE), member.mission_authority_id())
        .expect("member store");
    let recipients = vec![
        ScopeRekeyRecipient::member(services.authority.identity(), vec![services.topic.clone()])
            .expect("authority recipient"),
        ScopeRekeyRecipient::member(services.member.identity(), vec![services.topic.clone()])
            .expect("member recipient"),
    ];
    let (rekey, _) = authority
        .seal_chained_scope_rekey_control_from_registry(
            &services.registry,
            0,
            services.scope.clone(),
            2,
            recipients,
            1,
            None,
        )
        .expect("seal epoch-two rekey");
    let rekey_id = ControlTransferId::new(
        authority
            .verify_control(&rekey)
            .expect("verify rekey")
            .envelope_id(),
    );
    let accepted =
        accept_received_control(&store, &mut member, authority.identity(), rekey_id, &rekey)
            .expect("apply epoch-two rekey");
    assert!(accepted.retained);
    assert_eq!(accepted.activated, 1);

    let duplicate =
        accept_received_control(&store, &mut member, authority.identity(), rekey_id, &rekey)
            .expect("exact control duplicate");
    assert!(!duplicate.retained);
    assert_eq!(duplicate.activated, 0);
    assert_eq!(
        store
            .active_scope_epoch(&services.scope)
            .expect("active epoch")
            .map(|(epoch, _)| epoch),
        Some(2)
    );

    let mut stale_publisher =
        open_replayed_verifier(&store, &services.member).expect("member epoch-two replay");
    let policy = store.control_policy_snapshot().expect("epoch-two policy");
    let stale_reservation = store
        .reserve_event_with_policy(
            &policy,
            stale_publisher.identity(),
            &services.topic,
            &services.scope,
        )
        .expect("stale Event reservation");
    let payload = b"stale epoch one";
    let stale_header = stale_reservation
        .header(
            Priority::Immediate,
            b"stale-epoch".to_vec(),
            None,
            payload.len() as u64,
            false,
            1,
        )
        .expect("stale Event header");
    let stale_sealed = stale_publisher
        .seal_event(&stale_header, payload)
        .expect("seal stale Event");
    let stale_route = stale_publisher
        .verify_event(&stale_sealed.bytes)
        .expect("verify stale route");
    let EventContentVerification::ContentVerified {
        event: stale_event, ..
    } = stale_publisher
        .verify_event_content(stale_route, &stale_sealed.bytes)
        .expect("verify stale content")
    else {
        panic!("member lost epoch-one baseline content");
    };
    let stale_error = store
        .commit_reserved_event_with_policy(
            &policy,
            &stale_reservation,
            &stale_event,
            &stale_sealed.bytes,
        )
        .expect_err("stale epoch Event must fail in write transaction");
    assert!(matches!(
        stale_error,
        StoreError::EventKeyEpochStale {
            current: 2,
            received: 1
        }
    ));

    let mut fork_signer = open_test_sealer(&services.authority);
    let fork = fork_signer
        .seal_chained_revocation_control(services.other.identity(), 9, 1, None)
        .expect("seal fork");
    let fork_verified = member.verify_control(&fork).expect("verify fork");
    let fork_error = store
        .ingest_verified_control(&fork_verified, &fork)
        .expect_err("same-sequence fork must fail");
    assert!(matches!(fork_error, StoreError::ControlFork));

    let second = authority
        .seal_chained_revocation_control(
            services.other.identity(),
            2,
            2,
            Some(*rekey_id.as_bytes()),
        )
        .expect("seal monotonic revocation");
    let second_id = ControlTransferId::new(
        authority
            .verify_control(&second)
            .expect("verify monotonic revocation")
            .envelope_id(),
    );
    accept_received_control(
        &store,
        &mut member,
        authority.identity(),
        second_id,
        &second,
    )
    .expect("apply monotonic revocation");
    let mut rollback_signer = open_test_sealer(&services.authority);
    let rollback = rollback_signer
        .seal_chained_revocation_control(
            services.other.identity(),
            1,
            3,
            Some(*second_id.as_bytes()),
        )
        .expect("seal rollback candidate");
    let rollback_verified = member
        .verify_control(&rollback)
        .expect("verify rollback candidate");
    let rollback_outcome = store
        .ingest_verified_control(&rollback_verified, &rollback)
        .expect("authenticated rollback is rejected without aborting the transaction");
    assert!(matches!(
        rollback_outcome,
        ControlOutcome::Rejected {
            reason: ControlRejectionReason::EffectRollback,
            ..
        }
    ));
    assert_eq!(
        store.control_head().expect("final head"),
        Some((2, second_id))
    );
    assert_eq!(store.event_count().expect("Event count"), 0);
    fs::remove_dir_all(state).expect("cleanup stale state");
}
