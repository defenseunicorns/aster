use super::*;

#[test]
fn zeroization_intent_requires_two_bounded_nonsecret_descriptors() {
    assert!(matches!(
        ZeroizationIntent::new(Vec::new(), b"identity".to_vec()),
        Err(StoreError::InvalidZeroizationDescriptor {
            artifact: ZeroizationArtifact::MissionBundle,
            length: 0,
        })
    ));
    assert!(matches!(
        ZeroizationIntent::new(
            b"mission".to_vec(),
            vec![0; MAX_ZEROIZATION_DESCRIPTOR_BYTES + 1]
        ),
        Err(StoreError::InvalidZeroizationDescriptor {
            artifact: ZeroizationArtifact::CarrierIdentity,
            length,
        }) if length == MAX_ZEROIZATION_DESCRIPTOR_BYTES + 1
    ));
    let intent = ZeroizationIntent::new(
        vec![0x11; MAX_ZEROIZATION_DESCRIPTOR_BYTES],
        vec![0x22; MAX_ZEROIZATION_DESCRIPTOR_BYTES],
    )
    .expect("bounded descriptors");
    assert_eq!(
        intent.descriptor(ZeroizationArtifact::MissionBundle).len(),
        MAX_ZEROIZATION_DESCRIPTOR_BYTES
    );
    assert_eq!(
        intent
            .descriptor(ZeroizationArtifact::CarrierIdentity)
            .len(),
        MAX_ZEROIZATION_DESCRIPTOR_BYTES
    );
}

#[test]
fn stopped_live_store_can_enter_terminal_state_only_through_cleanup_handle() {
    let file = TestFile::new("zeroization-offline-entry");
    let services = event_services(0xd0);
    {
        let store = Store::open_for_mission(&file.0, services.authority).expect("live store");
        store.apply(item(0xd0), b"durable row").expect("row");
    }
    let live = Store::inspect_zeroization_state(&file.0).expect("live status");
    assert_eq!(live.state(), StoreZeroizationState::Live);
    assert_eq!(live.mission_authority(), Some(services.authority));
    assert_eq!(live.intent(), None);

    let intent = ZeroizationIntent::new(
        b"mission file identity".to_vec(),
        b"carrier file identity".to_vec(),
    )
    .expect("intent");
    let mut cleanup = Store::open_for_zeroization(&file.0).expect("offline cleanup writer");
    assert_eq!(cleanup.zeroization_state(), StoreZeroizationState::Live);
    assert_eq!(cleanup.zeroization_intent(), None);
    assert_eq!(
        cleanup.begin_zeroization(&intent).expect("terminal entry"),
        BeginZeroizationOutcome::EnteredCleanupPending
    );
    drop(cleanup);

    assert!(matches!(
        Store::open_for_mission(&file.0, services.authority),
        Err(StoreError::StoreZeroized(
            StoreZeroizationState::CleanupPending
        ))
    ));
    let preserved = Store::inspect_existing(&file.0).expect("terminal inspection");
    assert_eq!(preserved.stats.items, 1);
    assert_eq!(preserved.zeroization.intent(), Some(&intent));
}

#[cfg(unix)]
#[test]
fn stopped_cleanup_identity_exposes_the_opened_inode_across_path_swap() {
    let selected = TestFile::new("zeroization-swap-selected");
    let replacement = TestFile::new("zeroization-swap-replacement");
    let parked_original = TestFile::new("zeroization-swap-original-parked");
    let parked_replacement = TestFile::new("zeroization-swap-replacement-parked");
    let services = event_services(0xd8);
    let original_identity = {
        let store =
            Store::open_for_mission(&selected.0, services.authority).expect("original store");
        store.apply(item(0xd8), b"original").expect("original row");
        store.backing_identity()
    };
    let replacement_identity = {
        let store =
            Store::open_for_mission(&replacement.0, services.authority).expect("replacement store");
        store
            .apply(item(0xd9), b"replacement")
            .expect("replacement row");
        store.backing_identity()
    };
    assert_ne!(original_identity, replacement_identity);

    std::fs::rename(&selected.0, &parked_original.0).expect("park original");
    std::fs::rename(&replacement.0, &selected.0).expect("select replacement");
    let mut cleanup =
        Store::open_for_zeroization(&selected.0).expect("open selected replacement handle");
    assert_eq!(cleanup.backing_identity(), replacement_identity);
    assert_ne!(cleanup.backing_identity(), original_identity);

    std::fs::rename(&selected.0, &parked_replacement.0).expect("park replacement");
    std::fs::rename(&parked_original.0, &selected.0).expect("restore original pathname");
    assert_eq!(
        cleanup.backing_identity(),
        replacement_identity,
        "cleanup identity must remain tied to its opened handle, not the restored pathname"
    );
    assert!(matches!(
        cleanup.require_process_exclusive_lock(),
        Err(StoreError::ProcessExclusiveLockUnavailable)
    ));
    let intent = ZeroizationIntent::new(
        b"swap mission descriptor".to_vec(),
        b"swap identity descriptor".to_vec(),
    )
    .expect("intent");
    cleanup
        .begin_zeroization(&intent)
        .expect("mark exact opened replacement");
    drop(cleanup);

    assert_eq!(
        Store::inspect_zeroization_state(&selected.0)
            .expect("restored original status")
            .state(),
        StoreZeroizationState::Live,
        "restoring the original pathname must not redirect the opened cleanup handle"
    );
    assert_eq!(
        Store::inspect_zeroization_state(&parked_replacement.0)
            .expect("replacement status")
            .state(),
        StoreZeroizationState::CleanupPending
    );
}

#[cfg(unix)]
#[test]
fn terminal_store_conversion_preserves_the_same_handle_after_path_replacement() {
    let selected = TestFile::new("zeroization-convert-selected");
    let replacement = TestFile::new("zeroization-convert-replacement");
    let parked_original = TestFile::new("zeroization-convert-original-parked");
    let services = event_services(0xda);
    let mut store =
        Store::open_for_mission(&selected.0, services.authority).expect("original store");
    let original_identity = store.backing_identity();
    let replacement_identity = {
        let replacement_store =
            Store::open_for_mission(&replacement.0, services.authority).expect("replacement store");
        replacement_store.backing_identity()
    };
    let intent = ZeroizationIntent::new(
        b"conversion mission descriptor".to_vec(),
        b"conversion identity descriptor".to_vec(),
    )
    .expect("intent");
    store.begin_zeroization(&intent).expect("terminal marker");

    std::fs::rename(&selected.0, &parked_original.0).expect("park original");
    std::fs::rename(&replacement.0, &selected.0).expect("replace pathname");
    let mut cleanup = store.into_zeroization().expect("same-handle conversion");
    assert_eq!(cleanup.backing_identity(), original_identity);
    assert_ne!(cleanup.backing_identity(), replacement_identity);
    assert_eq!(
        cleanup.zeroization_state(),
        StoreZeroizationState::CleanupPending
    );
    cleanup
        .mark_mission_destroyed()
        .expect("mission receipt on original handle");
    cleanup
        .mark_identity_destroyed()
        .expect("identity receipt on original handle");
    cleanup
        .finalize_zeroization()
        .expect("finalize original handle");
    drop(cleanup);

    assert_eq!(
        Store::inspect_zeroization_state(&selected.0)
            .expect("replacement status")
            .state(),
        StoreZeroizationState::Live
    );
    assert_eq!(
        Store::inspect_zeroization_state(&parked_original.0)
            .expect("original status")
            .state(),
        StoreZeroizationState::Complete
    );
}

#[test]
fn cleanup_conversion_requires_a_bound_terminal_store() {
    let unbound = TestFile::new("zeroization-convert-unbound");
    let store = Store::open(&unbound.0).expect("unbound store");
    assert!(matches!(
        store.into_zeroization(),
        Err(StoreError::MissionNotBound)
    ));

    let live = TestFile::new("zeroization-convert-live");
    let services = event_services(0xdc);
    let store = Store::open_for_mission(&live.0, services.authority).expect("bound live store");
    assert!(matches!(
        store.into_zeroization(),
        Err(StoreError::ZeroizationOrderViolation(
            "terminal lockout is required before converting the live store"
        ))
    ));
}

#[test]
fn terminal_zeroization_reopens_linearly_and_preserves_every_data_namespace() {
    let file = TestFile::new("zeroization-linear-reopen");
    let mut events = event_services(0xd1);
    let mut controls = control_services(0xd1);
    assert_eq!(events.authority, controls.authority_id);
    let intent = ZeroizationIntent::new(
        b"v1:mission:/exact/bundle:dev=7:ino=11".to_vec(),
        b"v1:identity:/exact/state/identity.key:dev=7:ino=12".to_vec(),
    )
    .expect("zeroization intent");
    let different_intent = ZeroizationIntent::new(
        b"v1:mission:/replacement:dev=7:ino=99".to_vec(),
        b"v1:identity:/exact/state/identity.key:dev=7:ino=12".to_vec(),
    )
    .expect("different intent");

    let mut store = Store::open_for_mission(&file.0, events.authority).expect("bound store");
    store
        .require_process_exclusive_lock()
        .expect("exact writer exclusion");
    assert!(matches!(
        Store::open_for_zeroization(&file.0),
        Err(StoreError::StoreInUse)
    ));
    let opaque_id = item(0xd1);
    store
        .apply(opaque_id, b"preserved opaque row")
        .expect("opaque row");

    let payload = b"preserved semantic Event";
    let header = event_header(
        events.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"zeroization-preserved-event",
        payload,
        None,
    );
    let sealed_event = events
        .publisher
        .seal_event(&header, payload)
        .expect("seal Event");
    let verified_event = content_event(&mut events.reader, &sealed_event.bytes);
    store
        .apply_verified_event(&verified_event, &sealed_event.bytes)
        .expect("semantic Event row");

    let sealed_control = controls
        .authority
        .seal_chained_revocation_control([0xe1; 32], 1, 1, None)
        .expect("seal control");
    let verified_control = verify_control(&mut controls.verifier, &sealed_control);
    store
        .ingest_verified_control(&verified_control, &sealed_control)
        .expect("control row");

    let event_query_policy = store
        .control_policy_snapshot()
        .expect("terminal test Event query policy");
    let event_candidates = store
        .query_event_candidates_with_policy(
            &event_query_policy,
            &EventQueryFilter::default(),
            0,
            None,
            1,
        )
        .expect("Event candidate before terminal transition");
    assert_eq!(event_candidates.events.len(), 1);
    assert_eq!(event_candidates.scanned_through, 1);
    assert!(!event_candidates.has_more);

    let subscription = store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &event_query_policy,
            &EventSubscriptionKey::new(b"terminal/preserved".to_vec())
                .expect("terminal subscription key"),
            subscription_spec(EventSubscriptionMode::Consume),
        )
        .expect("terminal subscription")
        .id;
    let subscription_plan = store
        .prepare_event_subscription_poll_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &event_query_policy,
            subscription,
            1,
            1,
        )
        .expect("terminal subscription plan");
    let subscription_selection = verify_subscription_plan(&mut events.reader, &subscription_plan);
    store
        .commit_event_subscription_poll_with_policy(
            &event_query_policy,
            &subscription_plan,
            &subscription_selection,
        )
        .expect("terminal pending delivery");
    assert_eq!(
        store
            .acknowledge_event_delivery_with_policy(
                &store
                    .test_event_client_context()
                    .expect("recovered subscription fixture"),
                &event_query_policy,
                subscription,
                event_candidates.events[0].semantic_id,
            )
            .expect("terminal acknowledgement receipt"),
        EventDeliveryAck::Acknowledged
    );

    let opaque_before = store.stats().expect("opaque stats");
    let events_before = store.event_stats().expect("Event stats");
    let subscriptions_before = store
        .event_subscription_stats()
        .expect("subscription stats");
    let controls_before = store.control_stats().expect("control stats");
    assert_eq!(opaque_before.items, 1);
    assert_eq!(events_before.events, 1);
    assert_eq!(subscriptions_before.subscriptions, 1);
    assert_eq!(subscriptions_before.pending_deliveries, 0);
    assert_eq!(subscriptions_before.acknowledged_deliveries, 1);
    assert_eq!(controls_before.controls, 1);

    assert_eq!(
        store.begin_zeroization(&intent).expect("terminal marker"),
        BeginZeroizationOutcome::EnteredCleanupPending
    );
    assert!(matches!(
        store.get(opaque_id),
        Err(StoreError::StoreZeroized(
            StoreZeroizationState::CleanupPending
        ))
    ));
    assert!(matches!(
        store.event_count(),
        Err(StoreError::StoreZeroized(
            StoreZeroizationState::CleanupPending
        ))
    ));
    assert!(matches!(
        store.query_event_candidates_with_policy(
            &event_query_policy,
            &EventQueryFilter::default(),
            0,
            None,
            1,
        ),
        Err(StoreError::StoreZeroized(
            StoreZeroizationState::CleanupPending
        ))
    ));
    assert!(matches!(
        store.prepare_event_subscription_poll_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &event_query_policy,
            subscription,
            1,
            1,
        ),
        Err(StoreError::StoreZeroized(
            StoreZeroizationState::CleanupPending
        ))
    ));
    assert!(matches!(
        store.acknowledge_event_delivery_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &event_query_policy,
            subscription,
            event_candidates.events[0].semantic_id,
        ),
        Err(StoreError::StoreZeroized(
            StoreZeroizationState::CleanupPending
        ))
    ));
    assert!(matches!(
        store.control_inventory(),
        Err(StoreError::StoreZeroized(
            StoreZeroizationState::CleanupPending
        ))
    ));
    assert!(matches!(
        store.apply(item(0xd2), b"must not commit"),
        Err(StoreError::StoreZeroized(
            StoreZeroizationState::CleanupPending
        ))
    ));
    drop(store);

    for result in [
        Store::open(&file.0),
        Store::open_with_limits(&file.0, StoreLimits::default()),
        Store::open_for_mission(&file.0, events.authority),
        Store::open_with_limits_for_mission(&file.0, StoreLimits::default(), events.authority),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::StoreZeroized(
                StoreZeroizationState::CleanupPending
            ))
        ));
    }

    let pending = Store::inspect_existing(&file.0).expect("terminal-safe full inspection");
    assert_eq!(pending.stats, opaque_before);
    assert_eq!(pending.event_stats, events_before);
    assert_eq!(pending.event_subscription_stats, subscriptions_before);
    assert_eq!(pending.control_stats, controls_before);
    assert_eq!(
        pending.zeroization.state(),
        StoreZeroizationState::CleanupPending
    );
    assert_eq!(pending.zeroization.intent(), Some(&intent));
    assert_eq!(
        pending.inventory.iter().copied().collect::<Vec<_>>(),
        vec![opaque_id]
    );

    let mut cleanup = Store::open_for_zeroization(&file.0).expect("resume pending cleanup");
    cleanup
        .require_process_exclusive_lock()
        .expect("cleanup writer exclusion");
    assert_eq!(cleanup.zeroization_intent(), Some(&intent));
    assert_eq!(
        cleanup.begin_zeroization(&intent).expect("exact retry"),
        BeginZeroizationOutcome::AlreadyStarted(StoreZeroizationState::CleanupPending)
    );
    assert!(matches!(
        cleanup.begin_zeroization(&different_intent),
        Err(StoreError::ZeroizationIntentConflict)
    ));
    assert!(matches!(
        cleanup.mark_identity_destroyed(),
        Err(StoreError::ZeroizationOrderViolation(_))
    ));
    assert!(matches!(
        cleanup.finalize_zeroization(),
        Err(StoreError::ZeroizationOrderViolation(_))
    ));
    assert_eq!(
        cleanup.mark_mission_destroyed().expect("mission receipt"),
        ArtifactDestructionOutcome::Marked
    );
    drop(cleanup);

    let mission = Store::inspect_zeroization_state(&file.0).expect("mission receipt reopen");
    assert_eq!(mission.state(), StoreZeroizationState::MissionDestroyed);
    assert_eq!(mission.intent(), Some(&intent));
    let mut cleanup = Store::open_for_zeroization(&file.0).expect("resume after mission");
    assert!(cleanup.mission_destroyed());
    assert!(!cleanup.identity_destroyed());
    assert_eq!(
        cleanup
            .mark_mission_destroyed()
            .expect("idempotent mission receipt"),
        ArtifactDestructionOutcome::AlreadyMarked
    );
    assert_eq!(
        cleanup.mark_identity_destroyed().expect("identity receipt"),
        ArtifactDestructionOutcome::Marked
    );
    drop(cleanup);

    assert_eq!(
        Store::inspect_zeroization_state(&file.0)
            .expect("identity receipt reopen")
            .state(),
        StoreZeroizationState::IdentityDestroyed
    );
    let mut cleanup = Store::open_for_zeroization(&file.0).expect("resume before finalize");
    assert_eq!(
        cleanup
            .mark_identity_destroyed()
            .expect("idempotent identity receipt"),
        ArtifactDestructionOutcome::AlreadyMarked
    );
    assert_eq!(
        cleanup.finalize_zeroization().expect("finalize"),
        FinalizeZeroizationOutcome::Finalized
    );
    drop(cleanup);

    let mut cleanup = Store::open_for_zeroization(&file.0).expect("complete cleanup reopen");
    assert_eq!(cleanup.zeroization_state(), StoreZeroizationState::Complete);
    assert_eq!(
        cleanup
            .begin_zeroization(&intent)
            .expect("complete exact retry"),
        BeginZeroizationOutcome::AlreadyStarted(StoreZeroizationState::Complete)
    );
    assert_eq!(
        cleanup.finalize_zeroization().expect("idempotent finalize"),
        FinalizeZeroizationOutcome::AlreadyComplete
    );
    let preserved = cleanup
        .inspect_preserved()
        .expect("preserved terminal rows");
    assert_eq!(preserved.stats, opaque_before);
    assert_eq!(preserved.event_stats, events_before);
    assert_eq!(preserved.event_subscription_stats, subscriptions_before);
    assert_eq!(preserved.control_stats, controls_before);
    assert_eq!(
        preserved.zeroization.state(),
        StoreZeroizationState::Complete
    );
}

#[test]
fn normal_open_write_gate_observes_terminal_marker_before_any_schema_touch() {
    let file = TestFile::new("zeroization-open-write-gate");
    let services = event_services(0xd2);
    let intent = ZeroizationIntent::new(
        b"mission write-gate descriptor".to_vec(),
        b"identity write-gate descriptor".to_vec(),
    )
    .expect("intent");
    {
        let mut store = Store::open_for_mission(&file.0, services.authority).expect("store");
        store.apply(item(0xd2), b"preserved").expect("row");
        store.begin_zeroization(&intent).expect("terminal marker");
    }

    let database = Database::open(&file.0).expect("raw normal-open writer");
    let write = database
        .begin_write()
        .expect("normal-open write transaction");
    let tables_before = write
        .list_tables()
        .expect("tables before guard")
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    assert!(matches!(
        enforce_live_write(&write),
        Err(StoreError::StoreZeroized(
            StoreZeroizationState::CleanupPending
        ))
    ));
    let tables_after = write
        .list_tables()
        .expect("tables after guard")
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        tables_after, tables_before,
        "guard must not create or repair tables"
    );
    drop(write);
    drop(database);

    let inspection = Store::inspect_existing(&file.0).expect("preserved terminal store");
    assert_eq!(inspection.stats.items, 1);
    assert_eq!(
        inspection.zeroization.state(),
        StoreZeroizationState::CleanupPending
    );
}

#[test]
fn wrong_kind_reserved_terminal_table_fails_closed_without_application_repair() {
    let file = TestFile::new("zeroization-wrong-table-kind");
    let services = event_services(0xd6);
    {
        let store = Store::open_for_mission(&file.0, services.authority).expect("store");
        store.apply(item(0xd6), b"preserved").expect("row");
    }
    {
        let database = Database::open(&file.0).expect("raw wrong-kind store");
        let write = database.begin_write().expect("wrong-kind write");
        write
            .open_table(METADATA)
            .expect("metadata")
            .remove(TOTAL_PAYLOAD_BYTES)
            .expect("remove migration target");
        let definition = redb::MultimapTableDefinition::<&str, &[u8]>::new("aster.zeroization.v1");
        write
            .open_multimap_table(definition)
            .expect("reserved-name multimap")
            .insert("state", b"wrong-kind".as_slice())
            .expect("wrong-kind row");
        write.commit().expect("commit wrong-kind schema");
    }

    for result in [
        Store::inspect_zeroization_state(&file.0).map(|_| ()),
        Store::inspect_existing(&file.0).map(|_| ()),
        Store::open_for_mission(&file.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::ZeroizationInvariant(
                "reserved terminal table name has the wrong table kind"
            ))
        ));
    }
    let database = redb::Builder::new()
        .open_read_only(&file.0)
        .expect("read wrong-kind store");
    let read = database.begin_read().expect("read transaction");
    assert!(
        read.open_table(METADATA)
            .expect("metadata")
            .get(TOTAL_PAYLOAD_BYTES)
            .expect("migration target")
            .is_none(),
        "wrong-kind terminal rejection must not repair application metadata"
    );
}

#[test]
fn partial_or_corrupt_terminal_schema_fails_closed_without_repair() {
    let base = TestFile::new("zeroization-corruption-base");
    let services = event_services(0xd3);
    let intent = ZeroizationIntent::new(
        b"mission descriptor".to_vec(),
        b"identity descriptor".to_vec(),
    )
    .expect("intent");
    {
        let mut store = Store::open_for_mission(&base.0, services.authority).expect("store");
        store.apply(item(0xd3), b"preserve me").expect("row");
        store.begin_zeroization(&intent).expect("begin");
    }

    let reject_without_repair = |file: &TestFile| {
        let before = std::fs::read(&file.0).expect("corrupt store bytes");
        assert!(matches!(
            Store::inspect_zeroization_state(&file.0),
            Err(StoreError::ZeroizationInvariant(_))
        ));
        assert!(matches!(
            Store::inspect_existing(&file.0),
            Err(StoreError::ZeroizationInvariant(_))
        ));
        assert!(matches!(
            Store::open_for_mission(&file.0, services.authority),
            Err(StoreError::ZeroizationInvariant(_))
        ));
        assert_eq!(
            std::fs::read(&file.0).expect("bytes after rejected opens"),
            before,
            "terminal rejection must not repair or rewrite the store"
        );
    };

    let empty = TestFile::new("zeroization-empty-table");
    std::fs::copy(&base.0, &empty.0).expect("copy empty-table case");
    {
        let database = Database::open(&empty.0).expect("raw empty store");
        let write = database.begin_write().expect("raw empty write");
        write
            .delete_table(ZEROIZATION)
            .expect("delete terminal table");
        write
            .open_table(ZEROIZATION)
            .expect("recreate empty terminal table");
        write.commit().expect("commit empty terminal table");
    }
    reject_without_repair(&empty);

    let extra = TestFile::new("zeroization-extra-row");
    std::fs::copy(&base.0, &extra.0).expect("copy extra-row case");
    {
        let database = Database::open(&extra.0).expect("raw extra store");
        let write = database.begin_write().expect("raw extra write");
        write
            .open_table(ZEROIZATION)
            .expect("terminal table")
            .insert("extra", b"unexpected".as_slice())
            .expect("insert extra row");
        write.commit().expect("commit extra row");
    }
    reject_without_repair(&extra);

    let bad_digest = TestFile::new("zeroization-bad-digest");
    std::fs::copy(&base.0, &bad_digest.0).expect("copy digest case");
    {
        let database = Database::open(&bad_digest.0).expect("raw digest store");
        let write = database.begin_write().expect("raw digest write");
        let mut encoded = write
            .open_table(ZEROIZATION)
            .expect("terminal table")
            .get(ZEROIZATION_STATE_KEY)
            .expect("read terminal")
            .expect("state row")
            .value()
            .to_vec();
        encoded[10] ^= 0x01;
        write
            .open_table(ZEROIZATION)
            .expect("terminal table")
            .insert(ZEROIZATION_STATE_KEY, encoded.as_slice())
            .expect("write corrupt digest");
        write.commit().expect("commit corrupt digest");
    }
    reject_without_repair(&bad_digest);

    let bad_receipts = TestFile::new("zeroization-bad-receipts");
    std::fs::copy(&base.0, &bad_receipts.0).expect("copy receipt case");
    {
        let database = Database::open(&bad_receipts.0).expect("raw receipt store");
        let write = database.begin_write().expect("raw receipt write");
        let mut encoded = write
            .open_table(ZEROIZATION)
            .expect("terminal table")
            .get(ZEROIZATION_STATE_KEY)
            .expect("read terminal")
            .expect("state row")
            .value()
            .to_vec();
        encoded[8] = 1;
        encoded[9] = 3;
        let digest_offset = encoded.len() - ZEROIZATION_DIGEST_BYTES;
        let digest: [u8; ZEROIZATION_DIGEST_BYTES] =
            Sha256::digest(&encoded[..digest_offset]).into();
        encoded[digest_offset..].copy_from_slice(&digest);
        write
            .open_table(ZEROIZATION)
            .expect("terminal table")
            .insert(ZEROIZATION_STATE_KEY, encoded.as_slice())
            .expect("write inconsistent receipts");
        write.commit().expect("commit inconsistent receipts");
    }
    reject_without_repair(&bad_receipts);

    for (name, length_offset, length, expected_reason) in [
        (
            "zeroization-hostile-mission-length",
            42usize,
            u32::MAX,
            "terminal mission descriptor length is outside its bound",
        ),
        (
            "zeroization-hostile-identity-length",
            46usize,
            0u32,
            "terminal identity descriptor length is outside its bound",
        ),
    ] {
        let hostile = TestFile::new(name);
        std::fs::copy(&base.0, &hostile.0).expect("copy hostile length case");
        {
            let database = Database::open(&hostile.0).expect("raw hostile store");
            let write = database.begin_write().expect("raw hostile write");
            let mut encoded = write
                .open_table(ZEROIZATION)
                .expect("terminal table")
                .get(ZEROIZATION_STATE_KEY)
                .expect("read terminal")
                .expect("state row")
                .value()
                .to_vec();
            encoded[length_offset..length_offset + 4].copy_from_slice(&length.to_be_bytes());
            let digest_offset = encoded.len() - ZEROIZATION_DIGEST_BYTES;
            let digest: [u8; ZEROIZATION_DIGEST_BYTES] =
                Sha256::digest(&encoded[..digest_offset]).into();
            encoded[digest_offset..].copy_from_slice(&digest);
            write
                .open_table(ZEROIZATION)
                .expect("terminal table")
                .insert(ZEROIZATION_STATE_KEY, encoded.as_slice())
                .expect("write hostile valid-digest length");
            write.commit().expect("commit hostile length");
        }
        assert!(matches!(
            Store::inspect_zeroization_state(&hostile.0),
            Err(StoreError::ZeroizationInvariant(reason)) if reason == expected_reason
        ));
        reject_without_repair(&hostile);
    }

    let oversized = TestFile::new("zeroization-hostile-oversized-record");
    std::fs::copy(&base.0, &oversized.0).expect("copy oversized record case");
    {
        let database = Database::open(&oversized.0).expect("raw oversized store");
        let write = database.begin_write().expect("raw oversized write");
        let mut encoded = write
            .open_table(ZEROIZATION)
            .expect("terminal table")
            .get(ZEROIZATION_STATE_KEY)
            .expect("read terminal")
            .expect("state row")
            .value()
            .to_vec();
        encoded.truncate(encoded.len() - ZEROIZATION_DIGEST_BYTES);
        encoded.resize(
            (MAX_ZEROIZATION_RECORD_BYTES + 1) - ZEROIZATION_DIGEST_BYTES,
            0xa5,
        );
        let digest: [u8; ZEROIZATION_DIGEST_BYTES] = Sha256::digest(&encoded).into();
        encoded.extend_from_slice(&digest);
        assert_eq!(encoded.len(), MAX_ZEROIZATION_RECORD_BYTES + 1);
        write
            .open_table(ZEROIZATION)
            .expect("terminal table")
            .insert(ZEROIZATION_STATE_KEY, encoded.as_slice())
            .expect("write oversized valid-digest record");
        write.commit().expect("commit oversized record");
    }
    assert!(matches!(
        Store::inspect_zeroization_state(&oversized.0),
        Err(StoreError::ZeroizationInvariant(
            "terminal record exceeds maximum encoded length"
        ))
    ));
    reject_without_repair(&oversized);
}
