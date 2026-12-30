use super::*;

fn cursor_peer(index: u64) -> NodeId {
    let mut peer = [0x6d; 32];
    peer[24..].copy_from_slice(&index.to_be_bytes());
    peer
}

#[test]
fn event_page_attempt_cursor_batch_cas_reconcile_and_reopen() {
    let file = TestFile::new("event-page-attempt-cursor-lifecycle");
    let services = event_services(0x70);
    let peer = cursor_peer(1);
    let stale_peer = cursor_peer(2);
    let store = Store::open_for_mission(&file.0, services.authority).expect("mission store");
    let routine = EventPageAttemptCursor::new([0x11; 32], 11, 1, 7, 9);
    let flash = EventPageAttemptCursor::new([0x22; 32], 22, 1, 7, 9);

    assert_eq!(
        store
            .event_page_attempt_cursor(peer, Priority::Routine)
            .expect("missing Event cursor"),
        None
    );
    assert!(
        store
            .compare_and_advance_event_page_attempt_cursors(
                peer,
                &[
                    EventPageAttemptCursorUpdate::new(Priority::Routine, None, routine),
                    EventPageAttemptCursorUpdate::new(Priority::Flash, None, flash),
                ],
            )
            .expect("create Event cursors")
    );
    let next_routine = EventPageAttemptCursor::new([0x33; 32], 33, 2, 8, 10);
    assert!(
        !store
            .compare_and_advance_event_page_attempt_cursors(
                peer,
                &[EventPageAttemptCursorUpdate::new(
                    Priority::Routine,
                    None,
                    next_routine,
                )],
            )
            .expect("stale Event cursor CAS")
    );
    assert_eq!(
        store
            .event_page_attempt_cursor(peer, Priority::Routine)
            .expect("unchanged Event cursor"),
        Some(routine)
    );
    assert!(
        store
            .compare_and_advance_event_page_attempt_cursors(
                peer,
                &[EventPageAttemptCursorUpdate::new(
                    Priority::Routine,
                    Some(routine),
                    next_routine,
                )],
            )
            .expect("replace Event cursor generation")
    );
    store
        .compare_and_advance_event_page_attempt_cursors(
            stale_peer,
            &[EventPageAttemptCursorUpdate::new(
                Priority::Immediate,
                None,
                EventPageAttemptCursor::new([0x44; 32], 44, 1, 1, 1),
            )],
        )
        .expect("create stale-peer Event cursor");
    store
        .reconcile_event_page_attempt_cursor_peers(&[peer])
        .expect("prune stale Event cursor peer");
    assert_eq!(
        store
            .event_page_attempt_cursor(stale_peer, Priority::Immediate)
            .expect("pruned Event cursor"),
        None
    );
    drop(store);

    let reopened =
        Store::open_for_mission(&file.0, services.authority).expect("reopen Event cursor store");
    assert_eq!(
        reopened
            .event_page_attempt_cursor(peer, Priority::Routine)
            .expect("persistent Event cursor"),
        Some(next_routine)
    );
    assert_eq!(
        reopened
            .event_page_attempt_cursor(peer, Priority::Flash)
            .expect("persistent Flash cursor"),
        Some(flash)
    );
}

#[test]
fn mutable_transfer_cursor_cas_reconcile_reopen_and_terminal_preservation() {
    let file = TestFile::new("mutable-transfer-cursor-lifecycle");
    let services = event_services(0x71);
    let first_peer = cursor_peer(1);
    let stale_peer = cursor_peer(2);
    let first = [0x11; 32];
    let second = [0x22; 32];
    let stale = [0x33; 32];
    let store = Store::open_for_mission(&file.0, services.authority).expect("mission store");

    assert_eq!(
        store
            .mutable_transfer_cursor(
                first_peer,
                MutableTransferCursorClass::State,
                MutableTransferCursorMode::OfferToPeer,
            )
            .expect("missing cursor"),
        None
    );
    assert!(
        store
            .compare_and_advance_mutable_transfer_cursor(
                first_peer,
                MutableTransferCursorClass::State,
                MutableTransferCursorMode::OfferToPeer,
                None,
                first,
            )
            .expect("create cursor")
    );
    assert!(
        !store
            .compare_and_advance_mutable_transfer_cursor(
                first_peer,
                MutableTransferCursorClass::State,
                MutableTransferCursorMode::OfferToPeer,
                None,
                second,
            )
            .expect("mismatched cursor is nonfatal")
    );
    assert_eq!(
        store
            .mutable_transfer_cursor(
                first_peer,
                MutableTransferCursorClass::State,
                MutableTransferCursorMode::OfferToPeer,
            )
            .expect("unchanged cursor"),
        Some(first)
    );
    assert!(
        store
            .compare_and_advance_mutable_transfer_cursor(
                first_peer,
                MutableTransferCursorClass::State,
                MutableTransferCursorMode::OfferToPeer,
                Some(first),
                second,
            )
            .expect("advance cursor")
    );
    assert!(
        store
            .compare_and_advance_mutable_transfer_cursor(
                first_peer,
                MutableTransferCursorClass::State,
                MutableTransferCursorMode::OfferToPeer,
                Some([0xff; 32]),
                second,
            )
            .expect("already-current cursor is success")
    );
    store
        .compare_and_advance_mutable_transfer_cursor(
            stale_peer,
            MutableTransferCursorClass::Record,
            MutableTransferCursorMode::FetchFromPeer,
            None,
            stale,
        )
        .expect("create stale-peer cursor");

    let overbound = (0..=MAX_MUTABLE_TRANSFER_CURSOR_PEERS)
        .map(|index| cursor_peer(index as u64 + 100))
        .collect::<Vec<_>>();
    assert!(matches!(
        store.reconcile_mutable_transfer_cursor_peers(&overbound),
        Err(StoreError::MutableTransferCursorPeerLimitExceeded {
            requested,
            limit: MAX_MUTABLE_TRANSFER_CURSOR_PEERS,
        }) if requested == MAX_MUTABLE_TRANSFER_CURSOR_PEERS + 1
    ));
    store
        .reconcile_mutable_transfer_cursor_peers(&[first_peer])
        .expect("prune stale peer");
    assert_eq!(
        store
            .mutable_transfer_cursor(
                stale_peer,
                MutableTransferCursorClass::Record,
                MutableTransferCursorMode::FetchFromPeer,
            )
            .expect("pruned cursor"),
        None
    );
    let replacement_peer = cursor_peer(3);
    assert!(
        store
            .compare_and_advance_mutable_transfer_cursor(
                replacement_peer,
                MutableTransferCursorClass::Record,
                MutableTransferCursorMode::FetchFromPeer,
                None,
                [0x55; 32],
            )
            .expect("replacement peer after prune")
    );
    store
        .reconcile_mutable_transfer_cursor_peers(&[first_peer])
        .expect("prune replacement peer churn");
    drop(store);

    let mut reopened =
        Store::open_for_mission(&file.0, services.authority).expect("reopen cursor store");
    assert_eq!(
        reopened
            .mutable_transfer_cursor(
                first_peer,
                MutableTransferCursorClass::State,
                MutableTransferCursorMode::OfferToPeer,
            )
            .expect("persistent cursor"),
        Some(second)
    );
    let intent = ZeroizationIntent::new(
        b"cursor mission descriptor".to_vec(),
        b"cursor identity descriptor".to_vec(),
    )
    .expect("zeroization intent");
    reopened
        .begin_zeroization(&intent)
        .expect("terminal marker");
    drop(reopened);
    assert_eq!(
        Store::inspect_zeroization_state(&file.0)
            .expect("terminal cursor audit")
            .state(),
        StoreZeroizationState::CleanupPending
    );
    let database = redb::Builder::new()
        .open_read_only(&file.0)
        .expect("read terminal cursor table");
    let read = database.begin_read().expect("read terminal cursor rows");
    let table = read
        .open_table(MUTABLE_TRANSFER_CURSORS)
        .expect("cursor table");
    assert_eq!(table.len().expect("cursor rows"), 1);
    let key = mutable_transfer_cursor_key(
        first_peer,
        MutableTransferCursorClass::State,
        MutableTransferCursorMode::OfferToPeer,
    );
    assert_eq!(
        table
            .get(key.as_slice())
            .expect("cursor lookup")
            .expect("preserved cursor")
            .value(),
        second
    );
}

#[test]
fn mutable_transfer_cursors_are_outside_ordinary_admission_quota() {
    let file = TestFile::new("mutable-transfer-cursor-dedicated-quota");
    let services = event_services(0x72);
    let authority_only = StoreLimits::new(
        MAX_CONTROL_ITEMS + CUSTODY_EMERGENCY_ITEM_RESERVE,
        MAX_CONTROL_BYTES + CUSTODY_EMERGENCY_BYTE_RESERVE,
    )
    .expect("authority-only limits");
    let store = Store::open_with_limits_for_mission(&file.0, authority_only, services.authority)
        .expect("authority-only store");
    assert!(
        store
            .compare_and_advance_mutable_transfer_cursor(
                cursor_peer(1),
                MutableTransferCursorClass::Record,
                MutableTransferCursorMode::FetchFromPeer,
                None,
                [0x44; 32],
            )
            .expect("cursor outside ordinary quota")
    );
    assert_eq!(
        store.stats().expect("ordinary stats"),
        StoreStats::default()
    );
}

#[test]
fn mutable_transfer_cursor_accepts_exact_peer_lane_cap_and_rejects_next_row() {
    let file = TestFile::new("mutable-transfer-cursor-exact-cap");
    let services = event_services(0x76);
    drop(Store::open_for_mission(&file.0, services.authority).expect("cap base"));
    let classes = [
        MutableTransferCursorClass::State,
        MutableTransferCursorClass::Record,
        MutableTransferCursorClass::Blob,
    ];
    let modes = [
        MutableTransferCursorMode::OfferToPeer,
        MutableTransferCursorMode::FetchFromPeer,
    ];
    {
        let database = Database::open(&file.0).expect("cap database");
        let write = database.begin_write().expect("cap write");
        let mut table = write
            .open_table(MUTABLE_TRANSFER_CURSORS)
            .expect("cursor table");
        for peer_index in 0..MAX_MUTABLE_TRANSFER_CURSOR_PEERS {
            let peer = cursor_peer(peer_index as u64);
            for class in classes {
                for mode in modes {
                    let key = mutable_transfer_cursor_key(peer, class, mode);
                    let mut value = [0u8; 32];
                    value[..8].copy_from_slice(&(peer_index as u64).to_be_bytes());
                    value[8] = class.tag();
                    value[9] = mode.tag();
                    table
                        .insert(key.as_slice(), value.as_slice())
                        .expect("bounded cursor row");
                }
            }
        }
        assert_eq!(
            table.len().expect("exact cap rows"),
            MAX_MUTABLE_TRANSFER_CURSORS as u64
        );
        drop(table);
        write.commit().expect("commit exact cursor cap");
    }

    let store =
        Store::open_for_mission(&file.0, services.authority).expect("exact cursor cap is valid");
    let configured = (0..MAX_MUTABLE_TRANSFER_CURSOR_PEERS)
        .map(|index| cursor_peer(index as u64))
        .collect::<Vec<_>>();
    store
        .reconcile_mutable_transfer_cursor_peers(&configured)
        .expect("exact configured peer cap");
    let read = store.database.begin_read().expect("read exact cursor cap");
    let table = read
        .open_table(MUTABLE_TRANSFER_CURSORS)
        .expect("cursor table");
    let mut observed = std::collections::BTreeSet::new();
    for row in table.iter().expect("cursor rows") {
        let (key, value) = row.expect("cursor row");
        let (peer, class, mode, _) = decode_mutable_transfer_cursor_row(key.value(), value.value())
            .expect("valid cursor row");
        assert!(observed.insert((peer, class, mode)));
    }
    assert_eq!(observed.len(), MAX_MUTABLE_TRANSFER_CURSORS);
    for peer in configured {
        for class in classes {
            for mode in modes {
                assert!(observed.contains(&(peer, class, mode)));
            }
        }
    }
    drop(table);
    drop(read);
    assert!(matches!(
        store.compare_and_advance_mutable_transfer_cursor(
            cursor_peer(10_000),
            MutableTransferCursorClass::State,
            MutableTransferCursorMode::OfferToPeer,
            None,
            [0xaa; 32],
        ),
        Err(StoreError::MutableTransferCursorLimitExceeded {
            current,
            limit,
        }) if current == MAX_MUTABLE_TRANSFER_CURSORS as u64
            && limit == MAX_MUTABLE_TRANSFER_CURSORS as u64
    ));
}

#[test]
fn mutable_transfer_cursor_schema_is_additive_strict_and_mission_bound() {
    let services = event_services(0x73);

    let legacy = TestFile::new("mutable-transfer-cursor-absent-migration");
    drop(Store::open_for_mission(&legacy.0, services.authority).expect("legacy base"));
    {
        let database = Database::open(&legacy.0).expect("legacy database");
        let write = database.begin_write().expect("legacy write");
        write
            .delete_table(MUTABLE_TRANSFER_CURSORS)
            .expect("delete additive cursor table");
        write.commit().expect("commit absent cursor schema");
    }
    Store::inspect_existing(&legacy.0).expect("whole-absent cursor schema is inspectable");
    {
        let database = redb::Builder::new()
            .open_read_only(&legacy.0)
            .expect("read absent schema");
        let read = database.begin_read().expect("read absent tables");
        assert!(
            !read
                .list_tables()
                .expect("list absent schema")
                .any(|table| table.name() == MUTABLE_TRANSFER_CURSORS.name()),
            "read-only inspection must not migrate the absent table"
        );
    }
    drop(
        Store::open_for_mission(&legacy.0, services.authority)
            .expect("writable additive cursor migration"),
    );
    {
        let database = redb::Builder::new()
            .open_read_only(&legacy.0)
            .expect("read migrated schema");
        let read = database.begin_read().expect("read migrated tables");
        assert!(
            read.list_tables()
                .expect("list migrated schema")
                .any(|table| table.name() == MUTABLE_TRANSFER_CURSORS.name())
        );
    }

    let wrong_kind = TestFile::new("mutable-transfer-cursor-wrong-kind");
    drop(Store::open_for_mission(&wrong_kind.0, services.authority).expect("wrong-kind base"));
    {
        let database = Database::open(&wrong_kind.0).expect("wrong-kind database");
        let write = database.begin_write().expect("wrong-kind write");
        write
            .delete_table(MUTABLE_TRANSFER_CURSORS)
            .expect("delete regular cursor table");
        let definition =
            redb::MultimapTableDefinition::<&[u8], &[u8]>::new("aster.mutable-transfer-cursors.v1");
        write
            .open_multimap_table(definition)
            .expect("wrong-kind cursor table")
            .insert(b"key".as_slice(), b"value".as_slice())
            .expect("wrong-kind cursor row");
        write.commit().expect("commit wrong-kind cursor table");
    }
    for result in [
        Store::inspect_zeroization_state(&wrong_kind.0).map(|_| ()),
        Store::inspect_existing(&wrong_kind.0).map(|_| ()),
        Store::open_for_mission(&wrong_kind.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::MutableTransferCursorInvariant(
                "mutable-transfer cursor table has the wrong table kind"
            ))
        ));
    }

    let malformed_rows = [
        ("key-length", vec![1; 33], vec![2; 32]),
        (
            "class-tag",
            {
                let mut key = mutable_transfer_cursor_key(
                    cursor_peer(1),
                    MutableTransferCursorClass::State,
                    MutableTransferCursorMode::OfferToPeer,
                );
                key[32] = 0xff;
                key.to_vec()
            },
            vec![2; 32],
        ),
        (
            "mode-tag",
            {
                let mut key = mutable_transfer_cursor_key(
                    cursor_peer(1),
                    MutableTransferCursorClass::State,
                    MutableTransferCursorMode::OfferToPeer,
                );
                key[33] = 0xff;
                key.to_vec()
            },
            vec![2; 32],
        ),
        (
            "value-length",
            mutable_transfer_cursor_key(
                cursor_peer(1),
                MutableTransferCursorClass::State,
                MutableTransferCursorMode::OfferToPeer,
            )
            .to_vec(),
            vec![2; 31],
        ),
    ];
    for (name, key, value) in malformed_rows {
        let file = TestFile::new(name);
        drop(Store::open_for_mission(&file.0, services.authority).expect("malformed-row base"));
        {
            let database = Database::open(&file.0).expect("malformed-row database");
            let write = database.begin_write().expect("malformed-row write");
            write
                .open_table(MUTABLE_TRANSFER_CURSORS)
                .expect("cursor table")
                .insert(key.as_slice(), value.as_slice())
                .expect("malformed cursor row");
            write.commit().expect("commit malformed cursor row");
        }
        assert!(matches!(
            Store::inspect_zeroization_state(&file.0),
            Err(StoreError::MutableTransferCursorInvariant(_))
        ));
    }

    let overbound = TestFile::new("mutable-transfer-cursor-overbound");
    drop(Store::open_for_mission(&overbound.0, services.authority).expect("overbound base"));
    {
        let database = Database::open(&overbound.0).expect("overbound database");
        let write = database.begin_write().expect("overbound write");
        let mut table = write
            .open_table(MUTABLE_TRANSFER_CURSORS)
            .expect("cursor table");
        for index in 0..=MAX_MUTABLE_TRANSFER_CURSORS {
            let key = mutable_transfer_cursor_key(
                cursor_peer(index as u64),
                MutableTransferCursorClass::State,
                MutableTransferCursorMode::OfferToPeer,
            );
            table
                .insert(key.as_slice(), [index as u8; 32].as_slice())
                .expect("overbound cursor row");
        }
        drop(table);
        write.commit().expect("commit overbound cursor rows");
    }
    assert!(matches!(
        Store::inspect_existing(&overbound.0),
        Err(StoreError::MutableTransferCursorInvariant(
            "mutable-transfer cursor table exceeds its row bound"
        ))
    ));

    let unbound = TestFile::new("mutable-transfer-cursor-unbound");
    drop(Store::open(&unbound.0).expect("unbound base"));
    {
        let database = Database::open(&unbound.0).expect("unbound database");
        let write = database.begin_write().expect("unbound write");
        let key = mutable_transfer_cursor_key(
            cursor_peer(9),
            MutableTransferCursorClass::Record,
            MutableTransferCursorMode::FetchFromPeer,
        );
        write
            .open_table(MUTABLE_TRANSFER_CURSORS)
            .expect("cursor table")
            .insert(key.as_slice(), [9; 32].as_slice())
            .expect("unbound cursor row");
        write.commit().expect("commit unbound cursor row");
    }
    assert!(matches!(
        Store::open_for_mission(&unbound.0, services.authority),
        Err(StoreError::MutableTransferCursorInvariant(
            "unbound store contains mutable-transfer cursor rows"
        ))
    ));
}
