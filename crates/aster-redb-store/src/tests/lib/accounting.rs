use super::*;

#[test]
fn causal_frontier_audit_merges_live_and_expired_blob_requirements() {
    const TEST_FRONTIER: TableDefinition<&[u8], u64> =
        TableDefinition::new("aster.test-causal-frontier.v1");

    let file = TestFile::new("merged-causal-frontier-audit");
    let database = Database::create(&file.0).expect("create causal audit database");
    let write = database.begin_write().expect("begin causal audit write");
    let key = b"shared-frontier".to_vec();
    let mut frontier = write
        .open_table(TEST_FRONTIER)
        .expect("open causal frontier");
    frontier
        .insert(key.as_slice(), 5)
        .expect("insert merged frontier high-water");
    let expected = std::collections::BTreeMap::from([(key.clone(), 1)]);
    let historical = std::collections::BTreeMap::from([(Sha256::digest(key.as_slice()).into(), 5)]);

    audit_causal_frontier_with_expired_blob_evidence(&frontier, &expected, &historical)
        .expect("live and expired authorities merge to their maximum");
}

#[test]
fn store_limits_require_nonzero_bounds_and_default_conservatively() {
    assert_eq!(StoreLimits::new(0, 1), Err(StoreLimitsError::ZeroMaxItems));
    assert_eq!(
        StoreLimits::new(1, 0),
        Err(StoreLimitsError::ZeroMaxTotalPayloadBytes)
    );
    assert_eq!(
        StoreLimits::default(),
        StoreLimits::new(DEFAULT_MAX_ITEMS, DEFAULT_MAX_TOTAL_PAYLOAD_BYTES)
            .expect("default limits")
    );
}

#[test]
fn aggregate_usage_reports_logical_items_and_payload_bytes() {
    let file = TestFile::new("aggregate usage");
    let store = Store::open(&file.0).expect("open aggregate-usage fixture");
    store.apply(item(0x41), b"abc").expect("apply fixture item");

    assert_eq!(
        store.aggregate_usage().expect("aggregate usage"),
        AggregateStoreUsage {
            items: 1,
            payload_bytes: 3,
        }
    );
}

#[test]
fn mutable_class_capacity_uses_the_tighter_configured_limits() {
    let file = TestFile::new("mutable class configured limits");
    let store = Store::open(&file.0).expect("open capacity fixture");
    let write = store
        .database
        .begin_write()
        .expect("capacity fixture write");
    let mut metadata = write.open_table(METADATA).expect("metadata");
    let limits = StoreLimits::new(7, 31).expect("tight mutable limits");

    metadata
        .insert(STATE_ITEM_COUNT, 6)
        .expect("exact item predecessor");
    metadata
        .insert(STATE_TOTAL_BYTES, 30)
        .expect("exact byte predecessor");
    require_mutable_class_capacity(&metadata, limits, STATE_ITEM_COUNT, STATE_TOTAL_BYTES, 1)
        .expect("exact configured class bounds");

    metadata
        .insert(STATE_ITEM_COUNT, 7)
        .expect("saturated item count");
    assert!(matches!(
        require_mutable_class_capacity(&metadata, limits, STATE_ITEM_COUNT, STATE_TOTAL_BYTES, 1,),
        Err(StoreError::ItemLimitExceeded {
            current: 7,
            limit: 7,
        })
    ));

    metadata
        .insert(STATE_ITEM_COUNT, 6)
        .expect("restore item predecessor");
    metadata
        .insert(STATE_TOTAL_BYTES, 31)
        .expect("saturated byte count");
    assert!(matches!(
        require_mutable_class_capacity(&metadata, limits, STATE_ITEM_COUNT, STATE_TOTAL_BYTES, 1,),
        Err(StoreError::PayloadByteLimitExceeded {
            current: 31,
            incoming: 1,
            limit: 31,
        })
    ));
}

#[test]
fn duplicate_exact_bytes_is_harmless_and_conflicting_bytes_are_rejected() {
    let file = TestFile::new("duplicate");
    let store = Store::open(&file.0).expect("open store");
    let id = item(1);

    assert_eq!(
        store.apply(id, b"opaque-one").expect("first apply"),
        ApplyOutcome::Inserted {
            acceptance_marker: 1
        }
    );
    assert_eq!(
        store.apply(id, b"opaque-one").expect("duplicate apply"),
        ApplyOutcome::Duplicate {
            acceptance_marker: 1
        }
    );
    assert!(matches!(
        store.apply(id, b"different"),
        Err(StoreError::IdentityConflict { id: conflict }) if conflict == id
    ));
    assert_eq!(
        store.get(id).expect("read item"),
        Some(b"opaque-one".to_vec())
    );
    assert_eq!(
        store.stats().expect("store stats"),
        StoreStats {
            items: 1,
            acceptance_markers: 1,
            total_payload_bytes: 10,
            last_acceptance_marker: 1,
        }
    );
}

#[test]
fn item_quota_rejects_new_state_but_allows_exact_duplicate_at_capacity() {
    let file = TestFile::new("item-quota");
    let limits = StoreLimits::new(1, 3).expect("limits");
    let store = Store::open_with_limits(&file.0, limits).expect("open store");
    let accepted = item(1);
    let rejected = item(2);

    assert_eq!(store.limits(), limits);
    assert_eq!(
        store.apply(accepted, b"abc").expect("first apply"),
        ApplyOutcome::Inserted {
            acceptance_marker: 1
        }
    );
    assert_eq!(
        store.apply(accepted, b"abc").expect("duplicate at quota"),
        ApplyOutcome::Duplicate {
            acceptance_marker: 1
        }
    );
    assert!(matches!(
        store.apply(accepted, b"different"),
        Err(StoreError::IdentityConflict { id }) if id == accepted
    ));
    assert!(matches!(
        store.apply(rejected, b""),
        Err(StoreError::ItemLimitExceeded {
            current: 1,
            limit: 1
        })
    ));
    assert_eq!(store.get(rejected).expect("rejected item"), None);
    assert_eq!(
        store.acceptance_marker(rejected).expect("rejected marker"),
        None
    );
    assert_eq!(
        store.stats().expect("stats"),
        StoreStats {
            items: 1,
            acceptance_markers: 1,
            total_payload_bytes: 3,
            last_acceptance_marker: 1,
        }
    );
}

#[test]
fn byte_quota_rejection_is_atomic_and_does_not_consume_acceptance_marker() {
    let file = TestFile::new("byte-quota");
    let limits = StoreLimits::new(3, 5).expect("limits");
    let store = Store::open_with_limits(&file.0, limits).expect("open store");
    let first = item(1);
    let rejected = item(2);
    let second = item(3);

    assert_eq!(
        store.apply(first, b"abc").expect("first apply"),
        ApplyOutcome::Inserted {
            acceptance_marker: 1
        }
    );
    assert!(matches!(
        store.apply(rejected, b"def"),
        Err(StoreError::PayloadByteLimitExceeded {
            current: 3,
            incoming: 3,
            limit: 5
        })
    ));
    assert_eq!(store.get(rejected).expect("rejected item"), None);
    assert_eq!(
        store.acceptance_marker(rejected).expect("rejected marker"),
        None
    );
    assert_eq!(
        store.apply(second, b"xy").expect("exact remaining bytes"),
        ApplyOutcome::Inserted {
            acceptance_marker: 2
        }
    );
    assert_eq!(
        store.stats().expect("stats"),
        StoreStats {
            items: 2,
            acceptance_markers: 2,
            total_payload_bytes: 5,
            last_acceptance_marker: 2,
        }
    );
}

#[test]
fn reopen_reconstructs_and_persists_payload_accounting_from_item_truth() {
    let file = TestFile::new("accounting-restart");
    let limits = StoreLimits::new(3, 6).expect("limits");
    let first = item(1);
    let second = item(2);
    let rejected = item(3);

    {
        let store = Store::open_with_limits(&file.0, limits).expect("create store");
        store.apply(first, b"abc").expect("first apply");
        store.apply(second, b"def").expect("second apply");
    }

    // Simulate an earlier schema without the new accounting metadata. The
    // Authoritative item/acceptance-marker pairs remain intact on disk.
    {
        let database = Database::open(&file.0).expect("open raw database");
        let write = database.begin_write().expect("begin raw write");
        {
            let mut metadata = write.open_table(METADATA).expect("open metadata");
            metadata
                .remove(ITEM_COUNT)
                .expect("remove item count")
                .expect("existing item count");
            metadata
                .remove(TOTAL_PAYLOAD_BYTES)
                .expect("remove payload count")
                .expect("existing payload count");
        }
        write.commit().expect("commit stale accounting");
    }

    {
        let reopened = Store::open_with_limits(&file.0, limits).expect("reopen and reconstruct");
        assert_eq!(
            reopened.stats().expect("reconstructed stats"),
            StoreStats {
                items: 2,
                acceptance_markers: 2,
                total_payload_bytes: 6,
                last_acceptance_marker: 2,
            }
        );
        assert_eq!(
            reopened.apply(first, b"abc").expect("duplicate at quota"),
            ApplyOutcome::Duplicate {
                acceptance_marker: 1
            }
        );
        assert!(matches!(
            reopened.apply(rejected, b"x"),
            Err(StoreError::PayloadByteLimitExceeded {
                current: 6,
                incoming: 1,
                limit: 6
            })
        ));
        assert_eq!(reopened.get(rejected).expect("rejected item"), None);
    }

    let database = Database::open(&file.0).expect("verify durable reconstruction");
    let read = database.begin_read().expect("begin raw read");
    let metadata = read.open_table(METADATA).expect("open metadata");
    assert_eq!(
        metadata
            .get(ITEM_COUNT)
            .expect("read item count")
            .expect("item count")
            .value(),
        2
    );
    assert_eq!(
        metadata
            .get(TOTAL_PAYLOAD_BYTES)
            .expect("read payload count")
            .expect("payload count")
            .value(),
        6
    );
}

#[test]
fn reopen_fails_closed_on_present_item_or_payload_accounting_mismatch() {
    let file = TestFile::new("accounting-corruption");
    {
        let store = Store::open(&file.0).expect("create store");
        store.apply(item(1), b"abc").expect("apply item");
    }

    write_metadata(&file.0, ITEM_COUNT, 0);
    assert!(matches!(
        Store::open(&file.0),
        Err(StoreError::AccountingMismatch {
            field,
            durable: 0,
            reconstructed: 1,
        }) if field == ITEM_COUNT
    ));

    write_metadata(&file.0, ITEM_COUNT, 1);
    write_metadata(&file.0, TOTAL_PAYLOAD_BYTES, 2);
    assert!(matches!(
        Store::open(&file.0),
        Err(StoreError::AccountingMismatch {
            field,
            durable: 2,
            reconstructed: 3,
        }) if field == TOTAL_PAYLOAD_BYTES
    ));

    write_metadata(&file.0, TOTAL_PAYLOAD_BYTES, 3);
    let repaired = Store::open(&file.0).expect("open after explicit repair");
    assert_eq!(repaired.stats().expect("stats").total_payload_bytes, 3);
}

#[test]
fn reopen_fails_closed_on_acceptance_marker_high_water_mismatch() {
    let file = TestFile::new("marker-corruption");
    {
        let store = Store::open(&file.0).expect("create store");
        store.apply(item(1), b"abc").expect("apply item");
    }

    write_metadata(&file.0, LAST_ACCEPTANCE_MARKER, 9);
    assert!(matches!(
        Store::open(&file.0),
        Err(StoreError::AccountingMismatch {
            field,
            durable: 9,
            reconstructed: 1,
        }) if field == LAST_ACCEPTANCE_MARKER
    ));

    write_metadata(&file.0, LAST_ACCEPTANCE_MARKER, 1);
    let repaired = Store::open(&file.0).expect("open after explicit repair");
    assert_eq!(repaired.stats().expect("stats").last_acceptance_marker, 1);
}

#[test]
fn committed_item_and_acceptance_marker_survive_a_real_close_and_reopen() {
    let file = TestFile::new("restart");
    let first = item(0x11);
    let second = item(0x22);

    {
        let store = Store::open(&file.0).expect("create store");
        assert_eq!(
            store
                .apply(first, b"first")
                .expect("apply first")
                .acceptance_marker(),
            1
        );
        assert_eq!(
            store
                .apply(second, b"second")
                .expect("apply second")
                .acceptance_marker(),
            2
        );
    }

    let reopened = Store::open(&file.0).expect("reopen store");
    assert_eq!(
        reopened.get(first).expect("read first"),
        Some(b"first".to_vec())
    );
    assert_eq!(
        reopened.get(second).expect("read second"),
        Some(b"second".to_vec())
    );
    assert_eq!(
        reopened.acceptance_marker(first).expect("first marker"),
        Some(1)
    );
    assert_eq!(
        reopened.acceptance_marker(second).expect("second marker"),
        Some(2)
    );
    assert_eq!(
        reopened
            .inventory()
            .expect("inventory")
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![first, second]
    );
    assert_eq!(
        reopened
            .apply(item(0x44), b"third")
            .expect("apply after restart")
            .acceptance_marker(),
        3
    );
}

#[test]
fn dropped_transaction_leaves_neither_item_nor_acceptance_marker_after_restart() {
    let file = TestFile::new("abort");
    let id = item(0x33);
    {
        let store = Store::open(&file.0).expect("create store");
        let write = store.database.begin_write().expect("begin write");
        {
            let mut items = write.open_table(ITEMS).expect("open items");
            items
                .insert(id.as_bytes().as_slice(), b"uncommitted".as_slice())
                .expect("insert item");
        }
        {
            let mut acceptance_markers = write
                .open_table(ACCEPTANCE_MARKERS)
                .expect("open acceptance_markers");
            acceptance_markers
                .insert(id.as_bytes().as_slice(), 1)
                .expect("insert acceptance marker");
        }
        drop(write);
    }

    let reopened = Store::open(&file.0).expect("reopen store");
    assert_eq!(reopened.get(id).expect("read item"), None);
    assert_eq!(reopened.acceptance_marker(id).expect("read marker"), None);
    assert_eq!(reopened.stats().expect("stats"), StoreStats::default());
}

#[test]
fn inventory_is_full_id_ordered_not_insertion_ordered() {
    let file = TestFile::new("inventory");
    let store = Store::open(&file.0).expect("open store");
    for id in [item(0xff), item(0x00), item(0x80)] {
        store.apply(id, id.as_bytes()).expect("apply item");
    }

    assert_eq!(
        store
            .inventory()
            .expect("inventory")
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![item(0x00), item(0x80), item(0xff)]
    );
}

#[test]
fn semantic_and_transfer_identity_are_distinct_and_opaque_collision_cannot_poison_acceptance() {
    let file = TestFile::new("semantic-transfer");
    let mut services = event_services(0x41);
    let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
    let payload = b"same semantic Event";
    let header = event_header(
        services.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"same",
        payload,
        None,
    );
    let first = services
        .publisher
        .seal_event(&header, payload)
        .expect("first seal");
    let second = services
        .publisher
        .seal_event(&header, payload)
        .expect("second randomized seal");
    assert_eq!(first.id, second.id);
    assert_ne!(
        <[u8; 32]>::from(Sha256::digest(&first.bytes)),
        <[u8; 32]>::from(Sha256::digest(&second.bytes))
    );
    let first_content = content_event(&mut services.reader, &first.bytes);
    let second_content = content_event(&mut services.reader, &second.bytes);
    let first_transfer = EventTransferId::new(first_content.envelope_id());

    store
        .apply(first_transfer.reconciliation_item_id(), b"opaque collision")
        .expect("legacy opaque collision is isolated");
    assert!(matches!(
        store
            .apply_verified_event(&first_content, &first.bytes)
            .expect("semantic acceptance"),
        ApplyOutcome::Inserted {
            acceptance_marker: 1
        }
    ));
    let accepted_route = services
        .relay
        .verify_event(&first.bytes)
        .expect("route replay of accepted Event");
    assert!(matches!(
        store
            .cache_route_verified_event(&accepted_route, &first.bytes)
            .expect("accepted exact transfer is a cache no-op"),
        RouteCacheOutcome::Duplicate { .. }
    ));
    assert_eq!(store.event_stats().expect("separate stats").route_cached, 0);
    assert_eq!(
        store
            .transfer_inventory()
            .expect("disjoint inventory")
            .len(),
        1
    );
    let alternate_route = services
        .relay
        .verify_event(&second.bytes)
        .expect("alternate route representation");
    assert!(matches!(
        store.cache_route_verified_event(&alternate_route, &second.bytes),
        Err(StoreError::SemanticRepresentationConflict { .. })
    ));
    assert!(matches!(
        store
            .apply_verified_event(&first_content, &first.bytes)
            .expect("exact replay"),
        ApplyOutcome::Duplicate {
            acceptance_marker: 1
        }
    ));
    assert!(matches!(
        store.apply_verified_event(&second_content, &second.bytes),
        Err(StoreError::SemanticRepresentationConflict { .. })
    ));
    assert_eq!(
        store
            .get(first_transfer.reconciliation_item_id())
            .expect("legacy read"),
        Some(b"opaque collision".to_vec())
    );
    assert_eq!(
        store
            .get_event(first_transfer)
            .expect("semantic read")
            .expect("semantic Event")
            .sealed,
        first.bytes
    );
    assert_eq!(store.inventory().expect("legacy inventory").len(), 1);
    assert_eq!(store.event_inventory().expect("Event inventory").len(), 1);
    assert_eq!(store.stats().expect("legacy stats").items, 1);
    assert_eq!(store.event_stats().expect("Event stats").events, 1);
}

#[test]
fn route_cache_caps_each_semantic_claim_and_aggregate_quota_spans_namespaces() {
    let file = TestFile::new("route-cache-cap");
    let mut services = event_services(0x91);
    let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
    let payload = b"randomized route representation";
    let header = event_header(
        services.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"route-cap",
        payload,
        None,
    );
    for index in 0..=MAX_ROUTE_CACHE_REPRESENTATIONS_PER_SEMANTIC {
        let sealed = services
            .publisher
            .seal_event(&header, payload)
            .expect("randomized seal");
        let route = services
            .relay
            .verify_event(&sealed.bytes)
            .expect("route token");
        let outcome = store.cache_route_verified_event(&route, &sealed.bytes);
        if index < MAX_ROUTE_CACHE_REPRESENTATIONS_PER_SEMANTIC {
            outcome.expect("within per-semantic cap");
        } else {
            assert!(matches!(
                outcome,
                Err(StoreError::RouteCacheSemanticRepresentationLimit { .. })
            ));
        }
    }
    assert_eq!(
        store.event_stats().expect("route cache stats").route_cached,
        MAX_ROUTE_CACHE_REPRESENTATIONS_PER_SEMANTIC
    );

    let quota_file = TestFile::new("aggregate-quota");
    let limits = StoreLimits::new(
        MAX_CONTROL_ITEMS + CUSTODY_EMERGENCY_ITEM_RESERVE + 2,
        MAX_CONTROL_BYTES + CUSTODY_EMERGENCY_BYTE_RESERVE + 1024 * 1024,
    )
    .expect("limits");
    let quota_store =
        Store::open_with_limits_for_mission(&quota_file.0, limits, services.authority)
            .expect("quota store");
    quota_store
        .apply(item(0xaa), b"opaque")
        .expect("opaque namespace");
    let cached_payload = b"cached";
    let cached_header = event_header(
        services.publisher.identity(),
        10,
        10,
        VersionVector::default(),
        b"cached",
        cached_payload,
        None,
    );
    let cached = services
        .publisher
        .seal_event(&cached_header, cached_payload)
        .expect("cache seal");
    let cached_route = services
        .relay
        .verify_event(&cached.bytes)
        .expect("cache route");
    quota_store
        .cache_route_verified_event(&cached_route, &cached.bytes)
        .expect("route namespace");
    let semantic_payload = b"semantic";
    let semantic_header = event_header(
        services.publisher.identity(),
        11,
        11,
        VersionVector::default(),
        b"semantic",
        semantic_payload,
        None,
    );
    let semantic = services
        .publisher
        .seal_event(&semantic_header, semantic_payload)
        .expect("semantic seal");
    let semantic_event = content_event(&mut services.reader, &semantic.bytes);
    assert!(matches!(
        quota_store.apply_verified_event(&semantic_event, &semantic.bytes),
        Err(StoreError::ItemLimitExceeded {
            current: 2,
            limit: 2
        })
    ));
}

#[test]
fn publisher_counter_audit_preserves_allocations_and_rejects_regression() {
    for allocated in [None, Some(0), Some(1), Some(99), Some(u64::MAX)] {
        let file = TestFile::new("inspect-publisher-allocation");
        let mut services = event_services(0xa2);
        let publisher = services.publisher.identity();
        {
            let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
            let payload = b"audited";
            let header = event_header(
                publisher,
                2,
                1,
                VersionVector::default(),
                b"audit",
                payload,
                None,
            );
            let sealed = services
                .publisher
                .seal_event(&header, payload)
                .expect("seal Event");
            let event = content_event(&mut services.reader, &sealed.bytes);
            store
                .apply_verified_event(&event, &sealed.bytes)
                .expect("accept Event");
            let write = store.database.begin_write().expect("write allocation");
            {
                let mut table = write.open_table(PUBLISHER_HIGH_WATER).expect("counters");
                match allocated {
                    Some(value) => {
                        table
                            .insert(publisher.as_slice(), value)
                            .expect("set allocation");
                    }
                    None => {
                        table
                            .remove(publisher.as_slice())
                            .expect("remove allocation");
                    }
                }
            }
            write.commit().expect("commit allocation");
        }
        let before = std::fs::read(&file.0).expect("read store before inspection");
        let inspected = Store::inspect_existing(&file.0);
        assert_eq!(
            std::fs::read(&file.0).expect("inspection is read-only"),
            before
        );
        let reopened = Store::open_for_mission(&file.0, services.authority);
        match allocated {
            Some(99) | Some(u64::MAX) => {
                inspected.expect("inspect allocations ahead of accepted dots");
                let store = reopened.expect("preserve allocations on reopen");
                let reservation = store.reserve_event(publisher, &event_topic(), &event_scope());
                if allocated == Some(99) {
                    let reservation = reservation.expect("reserve after unused allocations");
                    assert_eq!(reservation.counter(), 100);
                    assert_eq!(reservation.event_sequence(), 2);
                } else {
                    assert!(
                        matches!(reservation, Err(StoreError::InvalidSemanticEvent(_))),
                        "counter exhaustion must not wrap or reuse a dot"
                    );
                }
            }
            _ => {
                assert!(matches!(inspected, Err(StoreError::SemanticInvariant(_))));
                assert!(matches!(reopened, Err(StoreError::SemanticInvariant(_))));
            }
        }
    }
}

#[test]
fn publisher_counter_audit_rejects_invalid_allocation_rows() {
    for (key, value) in [(vec![0x77; 32], 0), (vec![0x77; 31], 1)] {
        let file = TestFile::new("invalid-publisher-allocation");
        {
            let store = Store::open_for_mission(&file.0, [0xa3; 32]).expect("bound store");
            let write = store
                .database
                .begin_write()
                .expect("write invalid allocation");
            write
                .open_table(PUBLISHER_HIGH_WATER)
                .expect("counters")
                .insert(key.as_slice(), value)
                .expect("insert invalid allocation");
            write.commit().expect("commit invalid allocation");
        }
        assert!(Store::inspect_existing(&file.0).is_err());
        assert!(Store::open_for_mission(&file.0, [0xa3; 32]).is_err());
    }
}

#[test]
fn causal_frontier_bound_rejects_a_new_direct_publisher_without_partial_acceptance() {
    let file = TestFile::new("frontier-cap");
    let mut services = event_services(0xa3);
    let store = Store::open_for_mission(&file.0, services.authority).expect("bound store");
    let incoming_publisher = services.publisher.identity();
    {
        let write = store.database.begin_write().expect("begin frontier seed");
        let mut frontier = write.open_table(CAUSAL_FRONTIER).expect("frontier");
        let mut inserted = 0usize;
        let mut candidate = 0u64;
        while inserted < MAX_CAUSAL_CONTEXT_ENTRIES {
            let mut publisher = [0xee; 32];
            publisher[24..].copy_from_slice(&candidate.to_be_bytes());
            candidate += 1;
            if publisher == incoming_publisher {
                continue;
            }
            let key = causal_frontier_key(&event_topic(), &event_scope(), publisher)
                .expect("frontier key");
            frontier.insert(key.as_slice(), 1).expect("seed frontier");
            inserted += 1;
        }
        drop(frontier);
        write.commit().expect("commit frontier seed");
    }
    assert!(matches!(
        store.reserve_event(incoming_publisher, &event_topic(), &event_scope()),
        Err(StoreError::InvalidSemanticEvent(
            "causal frontier publisher limit reached"
        ))
    ));

    let payload = b"one publisher too many";
    let header = event_header(
        incoming_publisher,
        1,
        1,
        VersionVector::default(),
        b"frontier-overflow",
        payload,
        None,
    );
    let sealed = services
        .publisher
        .seal_event(&header, payload)
        .expect("seal overflow Event");
    let event = content_event(&mut services.reader, &sealed.bytes);
    assert!(matches!(
        store.apply_verified_event(&event, &sealed.bytes),
        Err(StoreError::InvalidSemanticEvent(
            "causal frontier publisher limit reached"
        ))
    ));
    assert_eq!(store.event_count().expect("no accepted Events"), 0);
    let read = store.database.begin_read().expect("read ledgers");
    assert_eq!(
        read.open_table(SEMANTIC_ITEMS)
            .expect("semantic items")
            .len()
            .expect("len"),
        0
    );
    assert_eq!(
        read.open_table(ACCEPTED_DOTS)
            .expect("accepted dots")
            .len()
            .expect("len"),
        0
    );
    assert_eq!(
        read.open_table(ACCEPTED_EVENTS)
            .expect("accepted positions")
            .len()
            .expect("len"),
        0
    );
}

#[test]
fn state_and_record_frontier_capacity_errors_are_typed_and_transactional() {
    let seed_full_frontier = |store: &Store, incoming_publisher: NodeId| {
        let write = store.database.begin_write().expect("begin frontier seed");
        let mut frontier = write.open_table(CAUSAL_FRONTIER).expect("frontier");
        let mut inserted = 0usize;
        let mut candidate = 0u64;
        while inserted < MAX_CAUSAL_CONTEXT_ENTRIES {
            let mut publisher = [0xce; 32];
            publisher[24..].copy_from_slice(&candidate.to_be_bytes());
            candidate += 1;
            if publisher == incoming_publisher {
                continue;
            }
            let key = causal_frontier_key(&state_topic(), &state_scope(), publisher)
                .expect("frontier key");
            frontier.insert(key.as_slice(), 1).expect("seed frontier");
            inserted += 1;
        }
        drop(frontier);
        write.commit().expect("commit frontier seed");
    };

    let state_file = TestFile::new("state-frontier-capacity-typed");
    let mut state_fixture = state_services(0x74);
    let state_store =
        Store::open_for_mission(&state_file.0, state_fixture.authority).expect("State store");
    let state_publisher = state_fixture.first.identity();
    seed_full_frontier(&state_store, state_publisher);
    assert!(matches!(
        state_store.reserve_state(state_publisher, &state_topic(), &state_scope()),
        Err(StoreError::StateCausalFrontierLimitExceeded {
            current: MAX_CAUSAL_CONTEXT_ENTRIES,
            limit: MAX_CAUSAL_CONTEXT_ENTRIES,
        })
    ));
    let state_policy = state_store
        .control_policy_snapshot()
        .expect("State control policy");
    let (state, state_sealed) = verified_state_for_remote_apply(
        &mut state_fixture.first,
        &mut state_fixture.reader,
        1,
        VersionVector::default(),
        b"frontier-capacity-state",
        b"State beyond frontier capacity",
    );
    let state_stats_before = state_store.state_stats().expect("State stats before");
    let state_indexes_before = {
        let read = state_store
            .database
            .begin_read()
            .expect("State indexes before");
        (
            read.open_table(STATES).expect("States").len().expect("len"),
            read.open_table(STATE_SEMANTIC_ITEMS)
                .expect("State semantic index")
                .len()
                .expect("len"),
            read.open_table(ACCEPTED_DOTS)
                .expect("accepted dots")
                .len()
                .expect("len"),
        )
    };
    assert!(matches!(
        state_store.apply_verified_state_with_policy(&state_policy, &state, &state_sealed,),
        Err(StoreError::StateCausalFrontierLimitExceeded {
            current: MAX_CAUSAL_CONTEXT_ENTRIES,
            limit: MAX_CAUSAL_CONTEXT_ENTRIES,
        })
    ));
    assert_eq!(
        state_store.state_stats().expect("State stats after"),
        state_stats_before
    );
    let state_indexes_after = {
        let read = state_store
            .database
            .begin_read()
            .expect("State indexes after");
        (
            read.open_table(STATES).expect("States").len().expect("len"),
            read.open_table(STATE_SEMANTIC_ITEMS)
                .expect("State semantic index")
                .len()
                .expect("len"),
            read.open_table(ACCEPTED_DOTS)
                .expect("accepted dots")
                .len()
                .expect("len"),
        )
    };
    assert_eq!(state_indexes_after, state_indexes_before);

    let record_file = TestFile::new("record-frontier-capacity-typed");
    let mut record_services = state_services(0x75);
    let record_store =
        Store::open_for_mission(&record_file.0, record_services.authority).expect("Record store");
    let record_publisher = record_services.first.identity();
    seed_full_frontier(&record_store, record_publisher);
    assert!(matches!(
        record_store.reserve_record(record_publisher, &state_topic(), &state_scope()),
        Err(StoreError::RecordCausalFrontierLimitExceeded {
            current: MAX_CAUSAL_CONTEXT_ENTRIES,
            limit: MAX_CAUSAL_CONTEXT_ENTRIES,
        })
    ));
    let record_policy = record_store
        .control_policy_snapshot()
        .expect("Record control policy");
    let (record, record_sealed) = verified_record_for_remote_apply(
        &mut record_services.first,
        &mut record_services.reader,
        1,
        VersionVector::default(),
        b"frontier-capacity-record",
        b"Record beyond frontier capacity",
    );
    let record_stats_before = record_store.record_stats().expect("Record stats before");
    let record_indexes_before = {
        let read = record_store
            .database
            .begin_read()
            .expect("Record indexes before");
        (
            read.open_table(RECORDS)
                .expect("Records")
                .len()
                .expect("len"),
            read.open_table(RECORD_SEMANTIC_ITEMS)
                .expect("Record semantic index")
                .len()
                .expect("len"),
            read.open_table(ACCEPTED_DOTS)
                .expect("accepted dots")
                .len()
                .expect("len"),
        )
    };
    assert!(matches!(
        record_store.apply_verified_record_with_policy(&record_policy, &record, &record_sealed,),
        Err(StoreError::RecordCausalFrontierLimitExceeded {
            current: MAX_CAUSAL_CONTEXT_ENTRIES,
            limit: MAX_CAUSAL_CONTEXT_ENTRIES,
        })
    ));
    assert_eq!(
        record_store.record_stats().expect("Record stats after"),
        record_stats_before
    );
    let record_indexes_after = {
        let read = record_store
            .database
            .begin_read()
            .expect("Record indexes after");
        (
            read.open_table(RECORDS)
                .expect("Records")
                .len()
                .expect("len"),
            read.open_table(RECORD_SEMANTIC_ITEMS)
                .expect("Record semantic index")
                .len()
                .expect("len"),
            read.open_table(ACCEPTED_DOTS)
                .expect("accepted dots")
                .len()
                .expect("len"),
        )
    };
    assert_eq!(record_indexes_after, record_indexes_before);
}

#[test]
fn tiny_store_limits_make_the_emergency_reserve_explicit_and_reopenable() {
    let default_limits = StoreLimits::default();
    let default_quota = CustodyQuota::for_store_limits(default_limits).expect("default quota");
    assert_eq!(
        default_quota.max_items(),
        DEFAULT_MAX_ITEMS - MAX_CONTROL_ITEMS - CUSTODY_EMERGENCY_ITEM_RESERVE
    );
    assert_eq!(
        default_quota.max_bytes(),
        DEFAULT_MAX_TOTAL_PAYLOAD_BYTES - MAX_CONTROL_BYTES - CUSTODY_EMERGENCY_BYTE_RESERVE
    );
    for bound in [1, 7, 8] {
        let limits = StoreLimits::new(bound, bound).expect("tiny limits");
        let quota = CustodyQuota::for_store_limits(limits).expect("derived quota");
        let (reserved_items, reserved_bytes) = custody::custody_emergency_reserve(limits);
        let (tombstone_items, tombstone_bytes) = custody::custody_tombstone_allowance(limits);
        assert_eq!(quota.max_items() + reserved_items, bound);
        assert_eq!(quota.max_bytes() + reserved_bytes, bound);
        assert!(reserved_items >= 1 && reserved_bytes >= 1);
        assert_eq!((tombstone_items, tombstone_bytes), (0, 0));
    }

    let file = TestFile::new("one-unit emergency reserve");
    let services = event_services(0xd3);
    let limits = StoreLimits::new(1, 1).expect("one-unit limits");
    let store = Store::open_with_limits_for_mission(&file.0, limits, services.authority)
        .expect("open one-unit store");
    assert_eq!(
        store.custody_usage(None).expect("empty usage"),
        CustodyUsage::default()
    );
    assert!(matches!(
        store.apply(item(0xd3), b""),
        Err(StoreError::ItemLimitExceeded {
            current: 0,
            limit: 0
        })
    ));
    drop(store);
    Store::inspect_existing(&file.0).expect("inspect one-unit store");
    Store::open_with_limits_for_mission(&file.0, limits, services.authority)
        .expect("reopen one-unit store");
}

#[test]
fn writable_reopen_classifies_legacy_state_tombstone_and_operation_as_ordinary() {
    let file = TestFile::new("legacy State tombstone ordinary partition");
    let mut services = state_services(0xda);
    {
        let store = Store::open_for_mission(&file.0, services.authority).expect("store");
        let policy = store.control_policy_snapshot().expect("policy");
        let reservation = store
            .reserve_state_with_policy(
                &policy,
                services.first.identity(),
                &state_topic(),
                &state_scope(),
            )
            .expect("reserve tombstone");
        let (state, sealed, intent) = reserved_state(
            &mut services.first,
            &mut services.reader,
            &reservation,
            b"legacy/tombstone",
            b"",
            true,
            1,
        );
        let operation = StateOperationKey::new(b"legacy/tombstone/op".to_vec()).expect("operation");
        let request = StateOperationRequest::new(&operation, &intent, b"").expect("request");
        assert!(matches!(
            store
                .commit_reserved_state_once_with_policy(
                    &policy,
                    &request,
                    &reservation,
                    &state,
                    &sealed,
                )
                .expect("commit legacy-shaped tombstone"),
            StateOnceOutcome::Inserted { .. }
        ));
    }
    Store::inspect_existing(&file.0).expect("read-only structural inspection");
    let authority_only_limits =
        StoreLimits::new(MAX_CONTROL_ITEMS, MAX_CONTROL_BYTES).expect("authority-only limits");
    assert!(matches!(
        Store::open_with_limits_for_mission(&file.0, authority_only_limits, services.authority,),
        Err(StoreError::ItemLimitExceeded {
            current: 2,
            limit: 0,
        })
    ));
    Store::open_for_mission(&file.0, services.authority)
        .expect("failed tighter reopen left the durable store unchanged");
}
