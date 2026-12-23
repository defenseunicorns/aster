use super::*;

#[test]
fn state_schema_group_migrates_only_whole_absent_and_rejects_partial_or_wrong_kind() {
    let mut services = event_services(0xb9);
    let payload = b"preserved Event ledger";
    let header = event_header(
        services.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"preserved/event",
        payload,
        None,
    );
    let sealed = services
        .publisher
        .seal_event(&header, payload)
        .expect("seal preserved Event");
    let verified = content_event(&mut services.reader, &sealed.bytes);
    let event_transfer = EventTransferId::new(verified.envelope_id());
    let create_event_store = |path: &Path| {
        let store = Store::open_for_mission(path, services.authority)
            .expect("open native Event fixture store");
        store
            .apply_verified_event(&verified, &sealed.bytes)
            .expect("commit preserved Event");
    };

    let missing_table = TestFile::new("State schema missing table");
    create_event_store(&missing_table.0);
    {
        let database = Database::open(&missing_table.0).expect("missing-table database");
        let write = database.begin_write().expect("missing-table write");
        write
            .delete_table(STATE_OPERATIONS)
            .expect("delete State operation table");
        write.commit().expect("commit missing State table");
    }
    for result in [
        Store::inspect_existing(&missing_table.0).map(|_| ()),
        Store::open_for_mission(&missing_table.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::StateInvariant(
                "mission-scoped State schema group is incomplete"
            ))
        ));
    }
    {
        let database = redb::Builder::new()
            .open_read_only(&missing_table.0)
            .expect("read missing-table store");
        let read = database.begin_read().expect("missing-table read");
        assert!(
            !read
                .list_tables()
                .expect("list missing-table schema")
                .any(|table| table.name() == STATE_OPERATIONS.name())
        );
    }

    let missing_counter = TestFile::new("State schema missing counter");
    create_event_store(&missing_counter.0);
    {
        let database = Database::open(&missing_counter.0).expect("missing-counter database");
        let write = database.begin_write().expect("missing-counter write");
        write
            .open_table(METADATA)
            .expect("metadata")
            .remove(STATE_OPERATION_COUNT)
            .expect("remove State operation counter");
        write.commit().expect("commit missing State counter");
    }
    for result in [
        Store::inspect_existing(&missing_counter.0).map(|_| ()),
        Store::open_for_mission(&missing_counter.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::StateInvariant(
                "mission-scoped State schema group is incomplete"
            ))
        ));
    }
    {
        let database = redb::Builder::new()
            .open_read_only(&missing_counter.0)
            .expect("read missing-counter store");
        let read = database.begin_read().expect("missing-counter read");
        assert!(
            read.open_table(METADATA)
                .expect("metadata")
                .get(STATE_OPERATION_COUNT)
                .expect("State operation counter")
                .is_none()
        );
    }

    let wrong_kind = TestFile::new("State schema wrong kind");
    create_event_store(&wrong_kind.0);
    {
        let database = Database::open(&wrong_kind.0).expect("wrong-kind database");
        let write = database.begin_write().expect("wrong-kind write");
        write
            .delete_table(STATE_OPERATIONS)
            .expect("delete normal State operation table");
        let definition =
            redb::MultimapTableDefinition::<&[u8], &[u8]>::new("aster.state-operations.v1");
        write
            .open_multimap_table(definition)
            .expect("wrong-kind State operation table")
            .insert(b"operation".as_slice(), b"record".as_slice())
            .expect("wrong-kind State operation row");
        write.commit().expect("commit wrong-kind State schema");
    }
    for result in [
        Store::inspect_existing(&wrong_kind.0).map(|_| ()),
        Store::open_for_mission(&wrong_kind.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::StateInvariant(
                "mission-scoped State schema has the wrong table kind"
            ))
        ));
    }
    {
        let database = redb::Builder::new()
            .open_read_only(&wrong_kind.0)
            .expect("read wrong-kind store");
        let read = database.begin_read().expect("wrong-kind read");
        assert!(
            read.list_multimap_tables()
                .expect("list wrong-kind schema")
                .any(|table| table.name() == STATE_OPERATIONS.name())
        );
        assert!(
            !read
                .list_tables()
                .expect("list normal State schema")
                .any(|table| table.name() == STATE_OPERATIONS.name())
        );
    }

    let legacy = TestFile::new("State schema whole-absent migration");
    create_event_store(&legacy.0);
    {
        let database = Database::open(&legacy.0).expect("legacy database");
        let write = database.begin_write().expect("legacy write");
        write.delete_table(STATES).expect("delete State metadata");
        write.delete_table(STATE_BYTES).expect("delete State bytes");
        write
            .delete_table(STATE_ACCEPTANCE_MARKERS)
            .expect("delete State markers");
        write
            .delete_table(STATE_SEMANTIC_ITEMS)
            .expect("delete State semantic index");
        write
            .delete_table(STATE_GROUP_VERSIONS)
            .expect("delete State group index");
        write
            .delete_table(STATE_OPERATIONS)
            .expect("delete State operations");
        write
            .delete_table(STATE_ACCEPTANCE_ORDER)
            .expect("delete post-legacy State acceptance order");
        write
            .delete_table(state_subscription::STATE_SUBSCRIPTIONS)
            .expect("delete post-legacy State subscriptions");
        write
            .delete_table(state_subscription::STATE_SUBSCRIPTION_PENDING)
            .expect("delete post-legacy State pending deliveries");
        write
            .delete_table(state_subscription::STATE_DELIVERY_ACKNOWLEDGEMENTS)
            .expect("delete post-legacy State acknowledgements");
        write
            .delete_table(state_subscription::STATE_DELIVERY_CURSORS)
            .expect("delete post-legacy State delivery cursors");
        {
            let mut metadata = write.open_table(METADATA).expect("metadata");
            for field in [
                STATE_ITEM_COUNT,
                STATE_TOTAL_BYTES,
                LAST_STATE_ACCEPTANCE_MARKER,
                STATE_OPERATION_COUNT,
                STATE_OPERATION_TOTAL_BYTES,
                state_subscription::STATE_SUBSCRIPTION_COUNT,
                state_subscription::STATE_PENDING_DELIVERY_COUNT,
                state_subscription::STATE_ACKNOWLEDGEMENT_COUNT,
                state_subscription::STATE_DELIVERY_CURSOR_COUNT,
                state_subscription::STATE_SELECTOR_GENERATION,
            ] {
                metadata.remove(field).expect("remove State counter");
            }
        }
        write.commit().expect("commit whole-absent legacy group");
    }
    let before = Store::inspect_existing(&legacy.0).expect("inspect legacy Event store");
    assert_eq!(before.event_stats.events, 1);
    assert_eq!(before.state_stats, StateStoreStats::default());
    {
        let migrated = Store::open_for_mission(&legacy.0, services.authority)
            .expect("atomically create State schema group");
        assert_eq!(
            migrated.state_stats().expect("migrated State stats"),
            StateStoreStats::default()
        );
        assert!(
            migrated
                .get_event(event_transfer)
                .expect("preserved Event lookup")
                .is_some()
        );
        assert_eq!(
            migrated
                .event_stats()
                .expect("preserved Event stats")
                .events,
            1
        );
    }
    let after = Store::inspect_existing(&legacy.0).expect("inspect migrated store");
    assert_eq!(after.event_stats, before.event_stats);
    assert_eq!(after.state_stats, StateStoreStats::default());
    {
        let database = redb::Builder::new()
            .open_read_only(&legacy.0)
            .expect("read migrated store");
        let read = database.begin_read().expect("migrated read");
        let table_names = read
            .list_tables()
            .expect("list migrated tables")
            .map(|table| table.name().to_owned())
            .collect::<std::collections::BTreeSet<_>>();
        for table in [
            STATES.name(),
            STATE_BYTES.name(),
            STATE_ACCEPTANCE_MARKERS.name(),
            STATE_SEMANTIC_ITEMS.name(),
            STATE_GROUP_VERSIONS.name(),
            STATE_OPERATIONS.name(),
        ] {
            assert!(table_names.contains(table));
        }
        let metadata = read.open_table(METADATA).expect("migrated metadata");
        for field in [
            STATE_ITEM_COUNT,
            STATE_TOTAL_BYTES,
            LAST_STATE_ACCEPTANCE_MARKER,
            STATE_OPERATION_COUNT,
            STATE_OPERATION_TOTAL_BYTES,
        ] {
            assert_eq!(
                metadata
                    .get(field)
                    .expect("migrated State counter")
                    .expect("State counter present")
                    .value(),
                0
            );
        }
    }
}

#[test]
fn state_acceptance_order_migrates_exact_legacy_absence_and_rejects_corruption() {
    let file = TestFile::new("State acceptance order migration");
    let mut services = state_services(0xbc);
    let (first_stored, second_stored) = {
        let store = Store::open_for_mission(&file.0, services.authority).expect("open State store");
        let policy = store.control_policy_snapshot().expect("settled policy");
        let first_reservation = store
            .reserve_state_with_policy(
                &policy,
                services.first.identity(),
                &state_topic(),
                &state_scope(),
            )
            .expect("reserve first State");
        let (first, first_sealed, _) = reserved_state(
            &mut services.first,
            &mut services.reader,
            &first_reservation,
            b"asset/order/one",
            b"one",
            false,
            1,
        );
        store
            .commit_reserved_state(&first_reservation, &first, &first_sealed)
            .expect("commit first State");
        let second_reservation = store
            .reserve_state_with_policy(
                &policy,
                services.first.identity(),
                &state_topic(),
                &state_scope(),
            )
            .expect("reserve second State");
        let (second, second_sealed, _) = reserved_state(
            &mut services.first,
            &mut services.reader,
            &second_reservation,
            b"asset/order/two",
            b"two",
            false,
            1,
        );
        store
            .commit_reserved_state(&second_reservation, &second, &second_sealed)
            .expect("commit second State");
        (
            store
                .state_by_semantic_id(StateSemanticId::from_bytes(first.item_id()))
                .expect("read first State")
                .expect("first State row"),
            store
                .state_by_semantic_id(StateSemanticId::from_bytes(second.item_id()))
                .expect("read second State")
                .expect("second State row"),
        )
    };
    {
        let database = Database::open(&file.0).expect("open legacy simulation");
        let write = database.begin_write().expect("legacy simulation write");
        write
            .delete_table(STATE_ACCEPTANCE_ORDER)
            .expect("remove post-legacy State index");
        write
            .delete_table(state_subscription::STATE_SUBSCRIPTIONS)
            .expect("remove post-legacy State subscriptions");
        write
            .delete_table(state_subscription::STATE_SUBSCRIPTION_PENDING)
            .expect("remove post-legacy State pending deliveries");
        write
            .delete_table(state_subscription::STATE_DELIVERY_ACKNOWLEDGEMENTS)
            .expect("remove post-legacy State acknowledgements");
        write
            .delete_table(state_subscription::STATE_DELIVERY_CURSORS)
            .expect("remove post-legacy State delivery cursors");
        {
            let mut metadata = write.open_table(METADATA).expect("legacy metadata");
            for field in [
                state_subscription::STATE_SUBSCRIPTION_COUNT,
                state_subscription::STATE_PENDING_DELIVERY_COUNT,
                state_subscription::STATE_ACKNOWLEDGEMENT_COUNT,
                state_subscription::STATE_DELIVERY_CURSOR_COUNT,
                state_subscription::STATE_SELECTOR_GENERATION,
            ] {
                metadata
                    .remove(field)
                    .expect("remove post-legacy subscription metadata");
            }
        }
        write.commit().expect("commit legacy simulation");
    }
    assert_eq!(
        Store::inspect_existing(&file.0)
            .expect("legacy State store remains read-only inspectable")
            .state_stats
            .states,
        2
    );
    drop(
        Store::open_for_mission(&file.0, services.authority)
            .expect("writable open backfills State acceptance order"),
    );
    {
        let database = redb::Builder::new()
            .open_read_only(&file.0)
            .expect("read migrated State store");
        let read = database.begin_read().expect("read transaction");
        let order = read
            .open_table(STATE_ACCEPTANCE_ORDER)
            .expect("migrated State order");
        assert_eq!(
            order
                .get(1)
                .expect("first order row")
                .expect("first row")
                .value(),
            first_stored.transfer_id.as_bytes().as_slice()
        );
        assert_eq!(
            order
                .get(2)
                .expect("second order row")
                .expect("second row")
                .value(),
            second_stored.transfer_id.as_bytes().as_slice()
        );
    }
    {
        let database = Database::open(&file.0).expect("open corrupt State index");
        let write = database.begin_write().expect("corrupt State index write");
        write
            .open_table(STATE_ACCEPTANCE_ORDER)
            .expect("State acceptance order")
            .insert(1, second_stored.transfer_id.as_bytes().as_slice())
            .expect("misindex first marker");
        write.commit().expect("commit corrupt State order");
    }
    for result in [
        Store::inspect_existing(&file.0).map(|_| ()),
        Store::open_for_mission(&file.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::StateInvariant(
                "State acceptance-order index differs from its forward marker"
            ))
        ));
    }
}

#[test]
fn current_state_subscription_schema_rejects_missing_acceptance_order() {
    let file = TestFile::new("current State acceptance order deletion");
    let mut services = state_services(0xbd);
    let store =
        Store::open_for_mission(&file.0, services.authority).expect("open current State store");
    let policy = store.control_policy_snapshot().expect("settled policy");
    let subscription = store
        .create_state_subscription_with_policy(
            &policy,
            &StateSubscriptionKey::new(b"application/current-order".to_vec())
                .expect("subscription key"),
            StateSubscriptionSpec {
                topic: state_topic(),
                scope: state_scope(),
                include_descendant_scopes: false,
            },
        )
        .expect("create current subscription")
        .id;
    let reservation = store
        .reserve_state_with_policy(
            &policy,
            services.first.identity(),
            &state_topic(),
            &state_scope(),
        )
        .expect("reserve subscribed State");
    let (state, sealed, _) = reserved_state(
        &mut services.first,
        &mut services.reader,
        &reservation,
        b"asset/current-order",
        b"current",
        false,
        1,
    );
    store
        .commit_reserved_state(&reservation, &state, &sealed)
        .expect("commit subscribed State");
    let semantic_id = StateSemanticId::from_bytes(state.item_id());
    let plan = store
        .prepare_state_subscription_poll_with_policy(&policy, subscription, 1, 8)
        .expect("prepare current-schema delivery");
    let page = store
        .commit_state_subscription_poll_with_policy(
            &policy,
            &plan,
            &StateSubscriptionPollSelection {
                current: vec![semantic_id],
                noncurrent: Vec::new(),
                inactive: Vec::new(),
            },
        )
        .expect("commit current-schema delivery");
    assert_eq!(page.deliveries.len(), 1);
    drop(store);

    {
        let database = Database::open(&file.0).expect("open current-schema corruption");
        let write = database
            .begin_write()
            .expect("current-schema corruption write");
        write
            .delete_table(STATE_ACCEPTANCE_ORDER)
            .expect("delete current-schema State acceptance order");
        write.commit().expect("commit current-schema corruption");
    }
    for result in [
        Store::inspect_existing(&file.0).map(|_| ()),
        Store::open_for_mission(&file.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::StateInvariant(
                "State acceptance-order index is missing from current schema"
            ))
        ));
    }
}

#[test]
fn current_state_schema_rejects_whole_base_deletion() {
    let file = TestFile::new("current whole State base deletion");
    let services = state_services(0xbe);
    drop(
        Store::open_for_mission(&file.0, services.authority)
            .expect("open empty current State store"),
    );
    {
        let database = Database::open(&file.0).expect("open base-schema corruption");
        let write = database
            .begin_write()
            .expect("base-schema corruption write");
        write.delete_table(STATES).expect("delete State metadata");
        write.delete_table(STATE_BYTES).expect("delete State bytes");
        write
            .delete_table(STATE_ACCEPTANCE_MARKERS)
            .expect("delete State acceptance markers");
        write
            .delete_table(STATE_SEMANTIC_ITEMS)
            .expect("delete State semantic index");
        write
            .delete_table(STATE_GROUP_VERSIONS)
            .expect("delete State group index");
        write
            .delete_table(STATE_OPERATIONS)
            .expect("delete State operations");
        {
            let mut metadata = write.open_table(METADATA).expect("base metadata");
            for field in [
                STATE_ITEM_COUNT,
                STATE_TOTAL_BYTES,
                LAST_STATE_ACCEPTANCE_MARKER,
                STATE_OPERATION_COUNT,
                STATE_OPERATION_TOTAL_BYTES,
            ] {
                metadata.remove(field).expect("remove State base metadata");
            }
        }
        write.commit().expect("commit base-schema corruption");
    }
    for result in [
        Store::inspect_existing(&file.0).map(|_| ()),
        Store::open_for_mission(&file.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::StateInvariant(
                "mission-scoped State schema group is incomplete"
            ))
        ));
    }
}

#[test]
fn current_state_schema_rejects_whole_subscription_deletion() {
    let file = TestFile::new("current whole State subscription deletion");
    let services = state_services(0xbf);
    drop(
        Store::open_for_mission(&file.0, services.authority)
            .expect("open empty current State store"),
    );
    {
        let database = Database::open(&file.0).expect("open subscription-schema corruption");
        let write = database
            .begin_write()
            .expect("subscription-schema corruption write");
        write
            .delete_table(state_subscription::STATE_SUBSCRIPTIONS)
            .expect("delete State subscriptions");
        write
            .delete_table(state_subscription::STATE_SUBSCRIPTION_PENDING)
            .expect("delete State pending deliveries");
        write
            .delete_table(state_subscription::STATE_DELIVERY_ACKNOWLEDGEMENTS)
            .expect("delete State acknowledgements");
        write
            .delete_table(state_subscription::STATE_DELIVERY_CURSORS)
            .expect("delete State delivery cursors");
        {
            let mut metadata = write.open_table(METADATA).expect("subscription metadata");
            for field in [
                state_subscription::STATE_SUBSCRIPTION_COUNT,
                state_subscription::STATE_PENDING_DELIVERY_COUNT,
                state_subscription::STATE_ACKNOWLEDGEMENT_COUNT,
                state_subscription::STATE_DELIVERY_CURSOR_COUNT,
                state_subscription::STATE_SELECTOR_GENERATION,
            ] {
                metadata
                    .remove(field)
                    .expect("remove State subscription metadata");
            }
        }
        write
            .commit()
            .expect("commit subscription-schema corruption");
    }
    for result in [
        Store::inspect_existing(&file.0).map(|_| ()),
        Store::open_for_mission(&file.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::StateInvariant(
                "State subscription schema group is incomplete"
            ))
        ));
    }
}
