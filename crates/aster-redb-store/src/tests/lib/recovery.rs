use super::*;

#[test]
fn abrupt_redb_exit_child() {
    let Some(path) = std::env::var_os(ABRUPT_STORE_PATH) else {
        return;
    };
    let mode = std::env::var(ABRUPT_STORE_MODE).expect("abrupt store mode");
    let mut services = event_services(0xd4);
    let path = PathBuf::from(path);
    let mut store = if mode == "unbound-live-missing-accounting" {
        Store::open(&path).expect("abrupt unbound child store")
    } else {
        Store::open_for_mission(&path, services.authority).expect("abrupt child store")
    };
    store
        .apply(item(0xd4), b"committed before abrupt exit")
        .expect("abrupt child row");
    match mode.as_str() {
        "live" => {}
        "subscription" => {
            let policy = store
                .control_policy_snapshot()
                .expect("subscription policy");
            let subscription = store
                .create_event_subscription_with_policy(
                    &store
                        .test_event_client_context()
                        .expect("recovered subscription fixture"),
                    &policy,
                    &EventSubscriptionKey::new(b"abrupt/subscription".to_vec())
                        .expect("subscription key"),
                    subscription_spec(EventSubscriptionMode::Consume),
                )
                .expect("create abrupt subscription")
                .id;
            let payload = b"committed delivery before abrupt exit";
            let publisher = services.publisher.identity();
            accept_event(
                &store,
                &mut services,
                event_header(
                    publisher,
                    1,
                    1,
                    VersionVector::default(),
                    b"abrupt-delivery",
                    payload,
                    None,
                ),
                payload,
            );
            let plan = store
                .prepare_event_subscription_poll_with_policy(
                    &store
                        .test_event_client_context()
                        .expect("recovered subscription fixture"),
                    &policy,
                    subscription,
                    1,
                    1,
                )
                .expect("abrupt delivery plan");
            let selection = verify_subscription_plan(&mut services.reader, &plan);
            let page = store
                .commit_event_subscription_poll_with_policy(&policy, &plan, &selection)
                .expect("commit abrupt delivery");
            assert_eq!(page.deliveries[0].attempt, 1);
        }
        "live-missing-accounting" => {
            let write = store.database.begin_write().expect("remove accounting");
            write
                .open_table(METADATA)
                .expect("metadata")
                .remove(TOTAL_PAYLOAD_BYTES)
                .expect("remove payload accounting");
            write.commit().expect("commit missing accounting");
        }
        "unbound-live-missing-accounting" => {
            let write = store.database.begin_write().expect("remove accounting");
            write
                .open_table(METADATA)
                .expect("metadata")
                .remove(TOTAL_PAYLOAD_BYTES)
                .expect("remove payload accounting");
            write.commit().expect("commit missing accounting");
        }
        "terminal" => {
            let intent = ZeroizationIntent::new(
                b"abrupt mission descriptor".to_vec(),
                b"abrupt identity descriptor".to_vec(),
            )
            .expect("abrupt intent");
            store
                .begin_zeroization(&intent)
                .expect("abrupt terminal marker");
        }
        "terminal-corrupt" => {
            let intent = ZeroizationIntent::new(
                b"abrupt mission descriptor".to_vec(),
                b"abrupt identity descriptor".to_vec(),
            )
            .expect("abrupt intent");
            store
                .begin_zeroization(&intent)
                .expect("abrupt terminal marker");
            let write = store.database.begin_write().expect("corrupt terminal");
            write
                .open_table(METADATA)
                .expect("metadata")
                .remove(TOTAL_PAYLOAD_BYTES)
                .expect("remove migration target");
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
                .expect("write corrupt terminal");
            write.commit().expect("commit corrupt terminal");
        }
        _ => panic!("unknown abrupt store mode"),
    }
    // Skip Store/Database destructors, matching the dirty redb state seen
    // when the production node is killed after its last durable commit.
    std::process::exit(86);
}

#[test]
fn committed_subscription_attempt_survives_abrupt_process_exit() {
    let file = TestFile::new("event-subscription-abrupt-restart");
    run_abrupt_store_child(&file, "subscription");
    assert!(matches!(
        Store::inspect_existing(&file.0),
        Err(ref error) if error.is_read_only_repair_required()
    ));

    let mut services = event_services(0xd4);
    let store = Store::open_for_mission(&file.0, services.authority)
        .expect("writer recovery after abrupt subscription commit");
    let policy = store.control_policy_snapshot().expect("recovered policy");
    let subscription = store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &EventSubscriptionKey::new(b"abrupt/subscription".to_vec()).expect("same key"),
            subscription_spec(EventSubscriptionMode::Consume),
        )
        .expect("exact subscription retry")
        .id;
    let plan = store
        .prepare_event_subscription_poll_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            subscription,
            1,
            1,
        )
        .expect("recovered pending attempt");
    assert_eq!(plan.pending_candidates()[0].previous_attempt, 1);
    let selection = verify_subscription_plan(&mut services.reader, &plan);
    let page = store
        .commit_event_subscription_poll_with_policy(&policy, &plan, &selection)
        .expect("commit post-crash retry");
    assert_eq!(page.deliveries[0].attempt, 2);
}

#[test]
fn dirty_live_store_uses_writer_recovery_then_reopens_normally() {
    let file = TestFile::new("zeroization-dirty-live-restart");
    run_abrupt_store_child(&file, "live");
    assert!(matches!(
        Store::inspect_zeroization_state(&file.0),
        Err(ref error) if error.is_read_only_repair_required()
    ));
    assert!(matches!(
        Store::inspect_existing(&file.0),
        Err(ref error) if error.is_read_only_repair_required()
    ));

    let services = event_services(0xd4);
    let store = Store::open_for_mission(&file.0, services.authority)
        .expect("writer recovery must reach a live normal open");
    assert_eq!(
        store.get(item(0xd4)).expect("recovered row"),
        Some(b"committed before abrupt exit".to_vec())
    );
    drop(store);
    let inspection = Store::inspect_existing(&file.0).expect("clean recovered inspection");
    assert_eq!(inspection.zeroization.state(), StoreZeroizationState::Live);
    assert_eq!(inspection.stats.items, 1);
}

#[test]
fn terminal_status_inspection_normalizes_live_writer_contention() {
    let file = TestFile::new("zeroization-status-writer-contention");
    let store = Store::open(&file.0).expect("live writer");
    store
        .apply(item(0xd7), b"writer-owned row")
        .expect("writer-owned row");

    assert!(matches!(
        Store::inspect_zeroization_state(&file.0),
        Err(StoreError::StoreInUse)
    ));
    assert_eq!(
        store.get(item(0xd7)).expect("live writer remains usable"),
        Some(b"writer-owned row".to_vec())
    );

    drop(store);
    let status = Store::inspect_zeroization_state(&file.0).expect("released writer status");
    assert_eq!(status.state(), StoreZeroizationState::Live);
}

#[test]
fn dirty_wrong_mission_rejects_before_reconstructing_application_metadata() {
    let file = TestFile::new("zeroization-dirty-wrong-mission");
    run_abrupt_store_child(&file, "live-missing-accounting");
    assert!(matches!(
        Store::inspect_zeroization_state(&file.0),
        Err(ref error) if error.is_read_only_repair_required()
    ));

    let original = event_services(0xd4);
    let wrong = event_services(0xd5);
    assert_ne!(original.authority, wrong.authority);
    let before = std::fs::read(&file.0).expect("snapshot unclean store");
    assert!(matches!(
        Store::open_for_mission(&file.0, wrong.authority),
        Err(StoreError::MissionAuthorityMismatch { bound, received })
            if bound == original.authority && received == wrong.authority
    ));

    assert!(
        std::fs::read(&file.0).expect("read rejected store") == before,
        "wrong-authority rejection must not repair the original store"
    );
    Store::require_store_compatible(&file.0, |read| {
        assert!(
            read.open_table(METADATA)?
                .get(TOTAL_PAYLOAD_BYTES)?
                .is_none(),
            "wrong-authority rejection must not reconstruct missing accounting"
        );
        assert_eq!(
            inspect_mission_binding_read(read)?,
            Some(original.authority)
        );
        Ok(())
    })
    .expect("inspect recovered disposable copy");

    let store = Store::open_for_mission(&file.0, original.authority)
        .expect("correct authority may perform normal reconstruction");
    assert_eq!(
        store.get(item(0xd4)).expect("preserved item"),
        Some(b"committed before abrupt exit".to_vec())
    );
    assert_eq!(
        store
            .stats()
            .expect("reconstructed stats")
            .total_payload_bytes,
        28
    );
}

#[test]
fn dirty_terminal_store_uses_writer_recovery_then_normal_open_rejects() {
    let file = TestFile::new("zeroization-dirty-terminal-restart");
    run_abrupt_store_child(&file, "terminal");
    assert!(matches!(
        Store::inspect_zeroization_state(&file.0),
        Err(ref error) if error.is_read_only_repair_required()
    ));
    assert!(matches!(
        Store::inspect_existing(&file.0),
        Err(ref error) if error.is_read_only_repair_required()
    ));

    assert!(matches!(
        Store::open(&file.0),
        Err(StoreError::StoreZeroized(
            StoreZeroizationState::CleanupPending
        ))
    ));
    let status = Store::inspect_zeroization_state(&file.0)
        .expect("writer recovery leaves terminal state inspectable");
    assert_eq!(status.state(), StoreZeroizationState::CleanupPending);
    let inspection = Store::inspect_existing(&file.0).expect("terminal preserved inspection");
    assert_eq!(inspection.stats.items, 1);
    assert_eq!(
        inspection.inventory.iter().copied().collect::<Vec<_>>(),
        vec![item(0xd4)]
    );
    assert_eq!(
        inspection.zeroization.state(),
        StoreZeroizationState::CleanupPending
    );
}

#[test]
fn recovery_only_status_repairs_dirty_unbound_live_without_application_migration() {
    let file = TestFile::new("zeroization-recover-unbound-live");
    run_abrupt_store_child(&file, "unbound-live-missing-accounting");
    assert!(matches!(
        Store::inspect_zeroization_state(&file.0),
        Err(ref error) if error.is_read_only_repair_required()
    ));

    let status =
        Store::recover_zeroization_state(&file.0).expect("recovery-only unbound live status");
    assert_eq!(status.state(), StoreZeroizationState::Live);
    assert_eq!(status.mission_authority(), None);
    assert_eq!(status.intent(), None);
    let database = redb::Builder::new()
        .open_read_only(&file.0)
        .expect("read recovered unbound store");
    let read = database.begin_read().expect("read transaction");
    assert!(
        read.open_table(METADATA)
            .expect("metadata")
            .get(TOTAL_PAYLOAD_BYTES)
            .expect("migration target")
            .is_none(),
        "recovery-only status must not reconstruct application accounting"
    );
    drop(read);
    drop(database);

    let store = Store::open(&file.0).expect("normal generic open may reconstruct");
    assert_eq!(store.mission_authority(), None);
    assert_eq!(
        store.get(item(0xd4)).expect("preserved row"),
        Some(b"committed before abrupt exit".to_vec())
    );
    assert_eq!(
        store
            .stats()
            .expect("reconstructed stats")
            .total_payload_bytes,
        28
    );
}

#[test]
fn recovery_only_status_repairs_dirty_terminal_before_identity_loading() {
    let file = TestFile::new("zeroization-recover-terminal");
    run_abrupt_store_child(&file, "terminal");
    assert!(matches!(
        Store::inspect_zeroization_state(&file.0),
        Err(ref error) if error.is_read_only_repair_required()
    ));

    let status = Store::recover_zeroization_state(&file.0).expect("recovery-only terminal status");
    assert_eq!(status.state(), StoreZeroizationState::CleanupPending);
    assert_eq!(
        status.mission_authority(),
        Some(event_services(0xd4).authority)
    );
    assert!(status.intent().is_some());
    assert!(matches!(
        Store::open(&file.0),
        Err(StoreError::StoreZeroized(
            StoreZeroizationState::CleanupPending
        ))
    ));
    let inspection = Store::inspect_existing(&file.0).expect("preserved terminal rows");
    assert_eq!(inspection.stats.items, 1);
    assert_eq!(
        inspection.zeroization.state(),
        StoreZeroizationState::CleanupPending
    );
}

#[test]
fn recovery_only_status_repairs_backend_but_rejects_corrupt_terminal_schema() {
    let file = TestFile::new("zeroization-recover-corrupt-terminal");
    run_abrupt_store_child(&file, "terminal-corrupt");
    assert!(matches!(
        Store::inspect_zeroization_state(&file.0),
        Err(ref error) if error.is_read_only_repair_required()
    ));

    assert!(matches!(
        Store::recover_zeroization_state(&file.0),
        Err(StoreError::ZeroizationInvariant(
            "terminal record digest does not match its encoded state"
        ))
    ));
    assert!(matches!(
        Store::inspect_zeroization_state(&file.0),
        Err(StoreError::ZeroizationInvariant(
            "terminal record digest does not match its encoded state"
        ))
    ));
    assert!(matches!(
        Store::open(&file.0),
        Err(StoreError::ZeroizationInvariant(
            "terminal record digest does not match its encoded state"
        ))
    ));
    let database = redb::Builder::new()
        .open_read_only(&file.0)
        .expect("read recovered corrupt store");
    let read = database.begin_read().expect("read transaction");
    assert!(
        read.open_table(METADATA)
            .expect("metadata")
            .get(TOTAL_PAYLOAD_BYTES)
            .expect("migration target")
            .is_none(),
        "corrupt terminal recovery must not repair application accounting"
    );
}

#[test]
fn recovery_only_status_rejects_wrong_kind_mission_domain_without_application_mutation() {
    let file = TestFile::new("zeroization-wrong-domain-kind");
    {
        let database = Database::create(&file.0).expect("create wrong-kind store");
        let write = database.begin_write().expect("wrong-kind write");
        let definition =
            redb::MultimapTableDefinition::<&str, &[u8]>::new("aster.semantic-domain.v1");
        write
            .open_multimap_table(definition)
            .expect("wrong-kind mission domain")
            .insert(MISSION_AUTHORITY_ID, b"not-a-binding".as_slice())
            .expect("wrong-kind row");
        write.commit().expect("commit wrong-kind schema");
    }

    for result in [
        Store::inspect_zeroization_state(&file.0).map(|_| ()),
        Store::recover_zeroization_state(&file.0).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::SemanticInvariant(
                "semantic mission domain has the wrong table kind"
            ))
        ));
    }

    let database = redb::Builder::new()
        .open_read_only(&file.0)
        .expect("read wrong-kind store");
    let read = database.begin_read().expect("read transaction");
    assert_eq!(
        read.list_tables().expect("regular tables").count(),
        0,
        "recovery-only rejection must not create any Aster application table"
    );
    assert!(
        read.list_multimap_tables()
            .expect("multimap tables")
            .any(|table| table.name() == SEMANTIC_DOMAIN.name())
    );
}
