use super::*;

#[test]
fn read_only_inspection_does_not_create_an_absent_store() {
    let file = TestFile::new("inspect-absent");
    assert!(!file.0.exists());

    let error = Store::inspect_existing(&file.0).expect_err("absent inspection must fail");
    assert!(
        matches!(&error, StoreError::Backend(_))
            || matches!(
                &error,
                StoreError::StorePath(source)
                    if source.kind() == std::io::ErrorKind::NotFound
            )
    );
    assert!(!file.0.exists());
}

#[test]
fn read_only_inspection_preserves_existing_file_bytes_and_modification_time() {
    let file = TestFile::new("inspect-no-mutation");
    let id = item(0x51);
    {
        let store = Store::open(&file.0).expect("create store");
        store.apply(id, b"opaque inspection").expect("apply item");
    }
    let bytes_before = std::fs::read(&file.0).expect("read before inspection");
    let modified_before = std::fs::metadata(&file.0)
        .expect("metadata before inspection")
        .modified()
        .expect("modified before inspection");

    let inspection = Store::inspect_existing(&file.0).expect("read-only inspection");
    assert_eq!(
        inspection.inventory.iter().copied().collect::<Vec<_>>(),
        vec![id]
    );
    assert_eq!(
        inspection.stats,
        StoreStats {
            items: 1,
            acceptance_markers: 1,
            total_payload_bytes: 17,
            last_acceptance_marker: 1,
        }
    );
    assert_eq!(inspection.event_stats, EventStoreStats::default());
    assert_eq!(inspection.mission_authority, None);

    assert_eq!(
        std::fs::read(&file.0).expect("read after inspection"),
        bytes_before
    );
    assert_eq!(
        std::fs::metadata(&file.0)
            .expect("metadata after inspection")
            .modified()
            .expect("modified after inspection"),
        modified_before
    );
}

#[test]
fn read_only_inspection_requires_complete_consistent_accounting_without_repair() {
    let file = TestFile::new("inspect-accounting");
    {
        let store = Store::open(&file.0).expect("create store");
        store.apply(item(0x61), b"abc").expect("apply item");
    }
    {
        let database = Database::open(&file.0).expect("open raw database");
        let write = database.begin_write().expect("begin raw write");
        {
            let mut metadata = write.open_table(METADATA).expect("open metadata");
            metadata
                .remove(ITEM_COUNT)
                .expect("remove item count")
                .expect("existing item count");
        }
        write.commit().expect("commit missing accounting");
    }
    let bytes_without_count = std::fs::read(&file.0).expect("read missing-count store");
    assert!(matches!(
        Store::inspect_existing(&file.0),
        Err(StoreError::MissingAccountingMetadata { field }) if field == ITEM_COUNT
    ));
    assert_eq!(
        std::fs::read(&file.0).expect("read after failed inspection"),
        bytes_without_count
    );

    write_metadata(&file.0, ITEM_COUNT, 9);
    assert!(matches!(
        Store::inspect_existing(&file.0),
        Err(StoreError::AccountingMismatch {
            field,
            durable: 9,
            reconstructed: 1,
        }) if field == ITEM_COUNT
    ));
}

#[test]
fn original_v1_effect_schema_literals_remain_readable_and_writable() {
    const HISTORICAL_ITEMS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("aster.items.v1");
    const HISTORICAL_EFFECTS: TableDefinition<&[u8], u64> =
        TableDefinition::new("aster.effects.v1");
    const HISTORICAL_METADATA: TableDefinition<&str, u64> =
        TableDefinition::new("aster.metadata.v1");
    const HISTORICAL_LAST_EFFECT_MARKER: &str = "last_effect_marker";

    let file = TestFile::new("historical-effect-schema");
    let first = item(0x71);
    {
        let database = Database::create(&file.0).expect("create historical database");
        let write = database.begin_write().expect("begin historical write");
        {
            let mut items = write
                .open_table(HISTORICAL_ITEMS)
                .expect("open historical items");
            items
                .insert(first.as_bytes().as_slice(), b"old".as_slice())
                .expect("insert historical item");
        }
        {
            let mut effects = write
                .open_table(HISTORICAL_EFFECTS)
                .expect("open historical effects");
            effects
                .insert(first.as_bytes().as_slice(), 1)
                .expect("insert historical effect marker");
        }
        {
            let mut metadata = write
                .open_table(HISTORICAL_METADATA)
                .expect("open historical metadata");
            metadata
                .insert(HISTORICAL_LAST_EFFECT_MARKER, 1)
                .expect("insert historical marker high water");
            metadata.insert(ITEM_COUNT, 1).expect("insert item count");
            metadata
                .insert(TOTAL_PAYLOAD_BYTES, 3)
                .expect("insert payload bytes");
        }
        write.commit().expect("commit historical schema");
    }

    let inspection = Store::inspect_existing(&file.0).expect("inspect historical schema");
    assert_eq!(
        inspection.inventory.iter().copied().collect::<Vec<_>>(),
        vec![first]
    );
    assert_eq!(inspection.stats.last_acceptance_marker, 1);
    assert_eq!(inspection.event_stats, EventStoreStats::default());
    assert_eq!(inspection.mission_authority, None);

    let store = Store::open(&file.0).expect("reopen historical schema for writes");
    assert_eq!(
        store
            .apply(item(0x72), b"new")
            .expect("append using current API")
            .acceptance_marker(),
        2
    );
}

#[test]
fn read_only_inspection_reports_all_namespaces_without_mutating_the_store() {
    let file = TestFile::new("inspect-semantic-namespaces");
    let mut services = event_services(0xa1);
    {
        let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
        store.apply(item(0xa1), b"opaque").expect("opaque item");

        let accepted_payload = b"accepted";
        let accepted_header = event_header(
            services.publisher.identity(),
            1,
            1,
            VersionVector::default(),
            b"accepted",
            accepted_payload,
            None,
        );
        let accepted = services
            .publisher
            .seal_event(&accepted_header, accepted_payload)
            .expect("seal accepted Event");
        let accepted_event = content_event(&mut services.reader, &accepted.bytes);
        store
            .apply_verified_event(&accepted_event, &accepted.bytes)
            .expect("accept semantic Event");

        let cached_payload = b"route-only";
        let cached_header = event_header(
            services.publisher.identity(),
            2,
            2,
            VersionVector::default(),
            b"cached",
            cached_payload,
            None,
        );
        let cached = services
            .publisher
            .seal_event(&cached_header, cached_payload)
            .expect("seal cached Event");
        let cached_route = services
            .relay
            .verify_event(&cached.bytes)
            .expect("route cached Event");
        store
            .cache_route_verified_event(&cached_route, &cached.bytes)
            .expect("cache route Event");
    }
    let bytes_before = std::fs::read(&file.0).expect("read before inspection");
    let modified_before = std::fs::metadata(&file.0)
        .expect("metadata before inspection")
        .modified()
        .expect("modified before inspection");
    let inspection = Store::inspect_existing(&file.0).expect("strict read-only inspection");
    assert_eq!(inspection.stats.items, 1);
    assert_eq!(inspection.event_stats.events, 1);
    assert_eq!(inspection.event_stats.acceptance_markers, 1);
    assert_eq!(inspection.event_stats.route_cached, 1);
    assert!(inspection.event_stats.total_sealed_bytes > 0);
    assert!(inspection.event_stats.route_cached_bytes > 0);
    assert_eq!(inspection.mission_authority, Some(services.authority));
    assert_eq!(
        std::fs::read(&file.0).expect("read after inspection"),
        bytes_before
    );
    assert_eq!(
        std::fs::metadata(&file.0)
            .expect("metadata after inspection")
            .modified()
            .expect("modified after inspection"),
        modified_before
    );
}

#[test]
fn read_only_inspection_rejects_partial_schema() {
    let partial = TestFile::new("inspect-partial-semantic-schema");
    {
        let store = Store::open(&partial.0).expect("create current schema");
        let write = store
            .database
            .begin_write()
            .expect("begin schema corruption");
        write
            .delete_table(ROUTE_CACHE_CLAIMS)
            .expect("delete one semantic table");
        write.commit().expect("commit partial schema");
    }
    assert!(matches!(
        Store::inspect_existing(&partial.0),
        Err(StoreError::SemanticInvariant(
            "mission-scoped Event schema is incomplete"
        ))
    ));
}
