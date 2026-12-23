use super::*;

#[test]
fn record_schema_migrates_only_whole_absent_and_corruption_fails_reopen_and_inspection() {
    let migrated = TestFile::new("Record whole absent migration");
    let authority = state_services(0xc5).authority;
    let store = Store::open_for_mission(&migrated.0, authority).expect("create schema");
    drop(store);
    let database = Database::open(&migrated.0).expect("raw migration database");
    let write = database.begin_write().expect("raw delete transaction");
    write.delete_table(RECORDS).expect("delete Record metadata");
    write
        .delete_table(RECORD_BYTES)
        .expect("delete Record bytes");
    write
        .delete_table(RECORD_ACCEPTANCE_MARKERS)
        .expect("delete Record markers");
    write
        .delete_table(RECORD_SEMANTIC_ITEMS)
        .expect("delete Record semantic index");
    write
        .delete_table(RECORD_GROUP_VERSIONS)
        .expect("delete Record groups");
    write
        .delete_table(RECORD_OPERATIONS)
        .expect("delete Record operations");
    write
        .delete_table(RECORD_ACCEPTANCE_ORDER)
        .expect("delete Record acceptance order");
    write
        .delete_table(record_subscription::RECORD_SUBSCRIPTIONS)
        .expect("delete Record subscriptions");
    write
        .delete_table(record_subscription::RECORD_SUBSCRIPTION_PENDING)
        .expect("delete Record pending deliveries");
    write
        .delete_table(record_subscription::RECORD_DELIVERY_ACKNOWLEDGEMENTS)
        .expect("delete Record acknowledgements");
    write
        .delete_table(record_subscription::RECORD_DELIVERY_CURSORS)
        .expect("delete Record delivery cursors");
    {
        let mut metadata = write.open_table(METADATA).expect("metadata");
        for field in [
            RECORD_ITEM_COUNT,
            RECORD_TOTAL_BYTES,
            LAST_RECORD_ACCEPTANCE_MARKER,
            RECORD_OPERATION_COUNT,
            RECORD_OPERATION_TOTAL_BYTES,
            record_subscription::RECORD_SUBSCRIPTION_COUNT,
            record_subscription::RECORD_PENDING_DELIVERY_COUNT,
            record_subscription::RECORD_ACKNOWLEDGEMENT_COUNT,
            record_subscription::RECORD_DELIVERY_CURSOR_COUNT,
            record_subscription::RECORD_SELECTOR_GENERATION,
        ] {
            metadata.remove(field).expect("remove Record counter");
        }
    }
    write.commit().expect("commit whole-absent fixture");
    drop(database);
    assert_eq!(
        Store::inspect_existing(&migrated.0)
            .expect("legacy inspection")
            .record_stats,
        RecordStoreStats::default()
    );
    let store = Store::open_for_mission(&migrated.0, authority).expect("atomic migration");
    assert_eq!(
        store.record_stats().expect("migrated stats"),
        RecordStoreStats::default()
    );
    drop(store);

    let partial = TestFile::new("Record partial schema");
    let store = Store::open_for_mission(&partial.0, authority).expect("partial base");
    drop(store);
    let database = Database::open(&partial.0).expect("raw partial database");
    let write = database.begin_write().expect("raw partial transaction");
    write
        .delete_table(RECORD_OPERATIONS)
        .expect("delete one Record table");
    write.commit().expect("commit partial fixture");
    drop(database);
    assert!(matches!(
        Store::inspect_existing(&partial.0),
        Err(StoreError::RecordInvariant(
            "mission-scoped Record schema group is incomplete"
        ))
    ));
    assert!(matches!(
        Store::open_for_mission(&partial.0, authority),
        Err(StoreError::RecordInvariant(
            "mission-scoped Record schema group is incomplete"
        ))
    ));
    let database = Database::open(&partial.0).expect("verify no repair");
    assert!(
        !database
            .begin_read()
            .expect("read")
            .list_tables()
            .expect("tables")
            .any(|table| table.name() == RECORD_OPERATIONS.name())
    );

    let wrong_kind = TestFile::new("Record wrong-kind schema");
    let store = Store::open_for_mission(&wrong_kind.0, authority).expect("wrong-kind base");
    drop(store);
    let database = Database::open(&wrong_kind.0).expect("raw wrong-kind database");
    let write = database.begin_write().expect("raw wrong-kind transaction");
    write
        .delete_table(RECORD_OPERATIONS)
        .expect("delete normal Record operation table");
    let definition =
        redb::MultimapTableDefinition::<&[u8], &[u8]>::new("aster.record-operations.v1");
    write
        .open_multimap_table(definition)
        .expect("wrong-kind Record operation table")
        .insert(b"operation".as_slice(), b"record".as_slice())
        .expect("wrong-kind Record operation row");
    write.commit().expect("commit wrong-kind Record schema");
    drop(database);
    for result in [
        Store::inspect_existing(&wrong_kind.0).map(|_| ()),
        Store::open_for_mission(&wrong_kind.0, authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::RecordInvariant(
                "mission-scoped Record schema has the wrong table kind"
            ))
        ));
    }
}

#[test]
fn record_acceptance_order_and_subscription_schema_migrate_exactly_and_reject_corruption() {
    let migrated = TestFile::new("Record acceptance-order migration");
    let mut services = state_services(0xd0);
    let (first_stored, second_stored) = {
        let store = Store::open_for_mission(&migrated.0, services.authority).expect("Record store");
        let policy = store.control_policy_snapshot().expect("settled policy");
        let (first, first_sealed) = verified_record_for_remote_apply(
            &mut services.first,
            &mut services.reader,
            1,
            VersionVector::default(),
            b"record/order/one",
            b"one",
        );
        let (second, second_sealed) = verified_record_for_remote_apply(
            &mut services.second,
            &mut services.reader,
            1,
            VersionVector::default(),
            b"record/order/two",
            b"two",
        );
        store
            .apply_verified_record_with_policy(&policy, &first, &first_sealed)
            .expect("apply first Record");
        store
            .apply_verified_record_with_policy(&policy, &second, &second_sealed)
            .expect("apply second Record");
        (
            store
                .record_by_semantic_id(RecordSemanticId::new(first.item_id()))
                .expect("read first Record")
                .expect("first Record row"),
            store
                .record_by_semantic_id(RecordSemanticId::new(second.item_id()))
                .expect("read second Record")
                .expect("second Record row"),
        )
    };
    {
        let database = Database::open(&migrated.0).expect("open legacy simulation");
        let write = database.begin_write().expect("legacy simulation write");
        write
            .delete_table(RECORD_ACCEPTANCE_ORDER)
            .expect("remove post-legacy Record acceptance order");
        for table in [
            record_subscription::RECORD_SUBSCRIPTIONS,
            record_subscription::RECORD_SUBSCRIPTION_PENDING,
            record_subscription::RECORD_DELIVERY_ACKNOWLEDGEMENTS,
            record_subscription::RECORD_DELIVERY_CURSORS,
        ] {
            write
                .delete_table(table)
                .expect("remove post-legacy Record table");
        }
        {
            let mut metadata = write.open_table(METADATA).expect("legacy metadata");
            for field in [
                record_subscription::RECORD_SUBSCRIPTION_COUNT,
                record_subscription::RECORD_PENDING_DELIVERY_COUNT,
                record_subscription::RECORD_ACKNOWLEDGEMENT_COUNT,
                record_subscription::RECORD_DELIVERY_CURSOR_COUNT,
                record_subscription::RECORD_SELECTOR_GENERATION,
            ] {
                metadata
                    .remove(field)
                    .expect("remove post-legacy Record metadata");
            }
        }
        write.commit().expect("commit legacy simulation");
    }
    let legacy = Store::inspect_existing(&migrated.0)
        .expect("exact legacy Record schema remains inspectable");
    assert_eq!(legacy.record_stats.records, 2);
    assert_eq!(
        legacy.record_subscription_stats,
        RecordSubscriptionStats::default()
    );
    drop(
        Store::open_for_mission(&migrated.0, services.authority)
            .expect("writable open atomically migrates Record extensions"),
    );
    {
        let database = redb::Builder::new()
            .open_read_only(&migrated.0)
            .expect("read migrated Record store");
        let read = database.begin_read().expect("read transaction");
        let order = read
            .open_table(RECORD_ACCEPTANCE_ORDER)
            .expect("migrated Record order");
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
        let database = Database::open(&migrated.0).expect("open corrupt Record index");
        let write = database.begin_write().expect("corrupt Record index write");
        write
            .open_table(RECORD_ACCEPTANCE_ORDER)
            .expect("Record acceptance order")
            .insert(1, second_stored.transfer_id.as_bytes().as_slice())
            .expect("misindex first marker");
        write.commit().expect("commit corrupt Record order");
    }
    for result in [
        Store::inspect_existing(&migrated.0).map(|_| ()),
        Store::open_for_mission(&migrated.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::RecordInvariant(
                "Record acceptance-order index differs from its forward marker"
            ))
        ));
    }

    let missing_order = TestFile::new("current Record missing acceptance order");
    let store = Store::open_for_mission(&missing_order.0, services.authority)
        .expect("current Record store");
    let policy = store.control_policy_snapshot().expect("policy");
    store
        .create_record_subscription_with_policy(
            &policy,
            &RecordSubscriptionKey::new(b"application/current-record".to_vec())
                .expect("subscription key"),
            RecordSubscriptionSpec {
                topic: state_topic(),
                scope: state_scope(),
                include_descendant_scopes: false,
            },
        )
        .expect("create current Record subscription");
    drop(store);
    {
        let database = Database::open(&missing_order.0).expect("open current schema");
        let write = database.begin_write().expect("delete current Record order");
        write
            .delete_table(RECORD_ACCEPTANCE_ORDER)
            .expect("delete current Record acceptance order");
        write.commit().expect("commit missing-order corruption");
    }
    for result in [
        Store::inspect_existing(&missing_order.0).map(|_| ()),
        Store::open_for_mission(&missing_order.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::RecordInvariant(
                "Record acceptance-order index is missing from current schema"
            ))
        ));
    }

    let wrong_kind = TestFile::new("Record acceptance-order wrong kind");
    drop(Store::open_for_mission(&wrong_kind.0, services.authority).expect("wrong-kind base"));
    {
        let database = Database::open(&wrong_kind.0).expect("open wrong-kind database");
        let write = database.begin_write().expect("wrong-kind write");
        write
            .delete_table(RECORD_ACCEPTANCE_ORDER)
            .expect("delete normal Record order");
        let definition = redb::MultimapTableDefinition::<u64, &[u8]>::new(
            "aster.semantic-record-acceptance-order.v1",
        );
        write
            .open_multimap_table(definition)
            .expect("wrong-kind Record order")
            .insert(1, b"not-a-transfer".as_slice())
            .expect("wrong-kind row");
        write.commit().expect("commit wrong-kind Record order");
    }
    for result in [
        Store::inspect_existing(&wrong_kind.0).map(|_| ()),
        Store::open_for_mission(&wrong_kind.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::RecordInvariant(
                "mission-scoped Record schema has the wrong table kind"
            ))
        ));
    }
}

#[test]
fn record_subscription_schema_corruption_fails_inspection_and_reopen_without_repair() {
    let authority = state_services(0xd1).authority;

    let missing_table = TestFile::new("Record subscription missing table");
    drop(Store::open_for_mission(&missing_table.0, authority).expect("missing-table fixture base"));
    {
        let database = Database::open(&missing_table.0).expect("open missing-table fixture");
        let write = database.begin_write().expect("missing-table write");
        write
            .delete_table(record_subscription::RECORD_DELIVERY_CURSORS)
            .expect("delete one Record subscription table");
        write.commit().expect("commit missing table");
    }
    for result in [
        Store::inspect_existing(&missing_table.0).map(|_| ()),
        Store::open_for_mission(&missing_table.0, authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::RecordInvariant(
                "Record subscription schema group is incomplete"
            ))
        ));
    }
    let database = Database::open(&missing_table.0).expect("verify missing table unchanged");
    assert!(
        !database
            .begin_read()
            .expect("read missing table")
            .list_tables()
            .expect("list missing-table schema")
            .any(|table| table.name() == record_subscription::RECORD_DELIVERY_CURSORS.name())
    );
    drop(database);

    let wrong_kind = TestFile::new("Record subscription wrong kind");
    drop(Store::open_for_mission(&wrong_kind.0, authority).expect("wrong-kind fixture base"));
    {
        let database = Database::open(&wrong_kind.0).expect("open wrong-kind fixture");
        let write = database.begin_write().expect("wrong-kind write");
        write
            .delete_table(record_subscription::RECORD_SUBSCRIPTION_PENDING)
            .expect("delete normal pending table");
        let definition = redb::MultimapTableDefinition::<&[u8], &[u8]>::new(
            "aster.semantic-record-delivery-pending.v1",
        );
        write
            .open_multimap_table(definition)
            .expect("wrong-kind pending table")
            .insert(b"key".as_slice(), b"value".as_slice())
            .expect("wrong-kind pending row");
        write.commit().expect("commit wrong-kind pending table");
    }
    for result in [
        Store::inspect_existing(&wrong_kind.0).map(|_| ()),
        Store::open_for_mission(&wrong_kind.0, authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::RecordInvariant(
                "Record subscription schema has the wrong table kind"
            ))
        ));
    }

    let missing_counter = TestFile::new("Record subscription missing counter");
    drop(
        Store::open_for_mission(&missing_counter.0, authority)
            .expect("missing-counter fixture base"),
    );
    {
        let database = Database::open(&missing_counter.0).expect("open missing counter");
        let write = database.begin_write().expect("missing-counter write");
        write
            .open_table(METADATA)
            .expect("metadata")
            .remove(record_subscription::RECORD_PENDING_DELIVERY_COUNT)
            .expect("remove pending counter");
        write.commit().expect("commit missing counter");
    }
    for result in [
        Store::inspect_existing(&missing_counter.0).map(|_| ()),
        Store::open_for_mission(&missing_counter.0, authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::RecordInvariant(
                "Record subscription schema group is incomplete"
            ))
        ));
    }
    let database = Database::open(&missing_counter.0).expect("verify counter unchanged");
    assert!(
        database
            .begin_read()
            .expect("read missing counter")
            .open_table(METADATA)
            .expect("metadata")
            .get(record_subscription::RECORD_PENDING_DELIVERY_COUNT)
            .expect("read pending counter")
            .is_none()
    );
    drop(database);

    let mismatched_counter = TestFile::new("Record subscription mismatched counter");
    drop(
        Store::open_for_mission(&mismatched_counter.0, authority)
            .expect("mismatched-counter fixture base"),
    );
    {
        let database = Database::open(&mismatched_counter.0).expect("open mismatched counter");
        let write = database.begin_write().expect("mismatched-counter write");
        write
            .open_table(METADATA)
            .expect("metadata")
            .insert(record_subscription::RECORD_SUBSCRIPTION_COUNT, 1)
            .expect("inflate subscription counter");
        write.commit().expect("commit mismatched counter");
    }
    for result in [
        Store::inspect_existing(&mismatched_counter.0).map(|_| ()),
        Store::open_for_mission(&mismatched_counter.0, authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::AccountingMismatch {
                field: record_subscription::RECORD_SUBSCRIPTION_COUNT,
                durable: 1,
                reconstructed: 0,
            })
        ));
    }
    let database = Database::open(&mismatched_counter.0).expect("verify mismatch unchanged");
    assert_eq!(
        database
            .begin_read()
            .expect("read mismatched counter")
            .open_table(METADATA)
            .expect("metadata")
            .get(record_subscription::RECORD_SUBSCRIPTION_COUNT)
            .expect("read subscription counter")
            .expect("counter remains present")
            .value(),
        1
    );
}
