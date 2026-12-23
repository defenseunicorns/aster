use super::*;

#[test]
fn bulk_outbound_scans_one_custody_snapshot_for_maximal_sparse_difference() {
    let file = TestFile::new("bulk custody outbound");
    let mut services = event_services(0xdb);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let publisher = services.publisher.identity();
    let mut routine_header = event_header(
        publisher,
        1,
        1,
        VersionVector::default(),
        b"bulk/routine",
        b"routine",
        None,
    );
    routine_header.priority = Priority::Routine;
    let stored = accept_event(&store, &mut services, routine_header, b"routine");
    let mut flash_header = event_header(
        publisher,
        2,
        2,
        VersionVector::default(),
        b"bulk/flash",
        b"flash",
        None,
    );
    flash_header.priority = Priority::Flash;
    let flash = accept_event(&store, &mut services, flash_header, b"flash");
    let immediate = accept_event(
        &store,
        &mut services,
        event_header(
            publisher,
            3,
            3,
            VersionVector::default(),
            b"bulk/immediate",
            b"immediate",
            None,
        ),
        b"immediate",
    );
    let mut difference = Vec::with_capacity(MAX_CUSTODY_BULK_CANDIDATES);
    for index in 0..(MAX_CUSTODY_BULK_CANDIDATES - 3) {
        let mut digest = [0u8; 32];
        digest[..8].copy_from_slice(
            &u64::try_from(index)
                .expect("bounded bulk index")
                .to_be_bytes(),
        );
        difference.push(EventTransferId::new(digest));
    }
    for transfer_id in [stored.transfer_id, flash.transfer_id, immediate.transfer_id] {
        if let Err(index) = difference.binary_search(&transfer_id) {
            difference.insert(index, transfer_id);
        }
    }
    assert!(difference.len() <= MAX_CUSTODY_BULK_CANDIDATES);
    let selected = store
        .next_custody_outbound_bulk_from_transfers(
            services.relay.identity(),
            &difference,
            CustodyReconciliationSelection::new(
                Priority::Routine,
                CustodyReconciliationEvidence::AuthenticatedPeerMissing(
                    CustodyPeerSelectorRevision::new(1),
                ),
            ),
            2,
            None,
            store.custody_policy_revision().expect("policy revision"),
        )
        .expect("one-snapshot sparse selection");
    assert_eq!(selected.len(), 2);
    assert_eq!(
        selected[0].object,
        CustodyObjectKey::event(flash.transfer_id)
    );
    assert_eq!(selected[0].priority, Priority::Flash);
    assert_eq!(
        selected[1].object,
        CustodyObjectKey::event(immediate.transfer_id)
    );
    assert_eq!(selected[1].priority, Priority::Immediate);
    assert_eq!(custody::bulk_custody_lookup_visits(1, 262_144), 2);
    assert_eq!(
        custody::bulk_custody_lookup_visits(MAX_CUSTODY_BULK_CANDIDATES, 3),
        3
    );
    let revision = store
        .custody_policy_revision()
        .expect("direct lookup revision");
    let direct = store
        .next_custody_outbound_bulk_from_transfers(
            services.relay.identity(),
            &[stored.transfer_id],
            CustodyReconciliationSelection::new(
                Priority::Routine,
                CustodyReconciliationEvidence::AuthenticatedPeerMissing(
                    CustodyPeerSelectorRevision::new(1),
                ),
            ),
            1,
            None,
            revision,
        )
        .expect("small exact set uses direct lookup");
    assert_eq!(direct.len(), 1);
    assert_eq!(
        direct[0].object,
        CustodyObjectKey::event(stored.transfer_id)
    );
    assert!(matches!(
        store
            .load_scheduled_custody_transfer(
                direct[0].object,
                None,
                revision,
            )
            .expect("atomic scheduled transfer"),
        Some(StoredEventTransfer::Accepted(event)) if event.transfer_id == stored.transfer_id
    ));
    let control_policy = store.control_policy_snapshot().expect("control policy");
    let projections = store
        .sender_transfer_inventory_with_policy(&control_policy, None, revision)
        .expect("one-snapshot sender projection");
    assert_eq!(projections.len(), 3);
    let routine_projection = projections
        .iter()
        .find(|projection| projection.object() == CustodyObjectKey::event(stored.transfer_id))
        .expect("Routine projection");
    assert_eq!(
        routine_projection.semantic_id(),
        *stored.semantic_id.as_bytes()
    );
    assert_eq!(routine_projection.source_publisher(), publisher);
    assert_eq!(routine_projection.priority(), Priority::Routine);
    assert_eq!(routine_projection.ttl_ms(), None);
    assert!(!routine_projection.tombstone());
    assert_eq!(
        routine_projection.accounted_bytes(),
        u64::try_from(stored.sealed.len()).expect("bounded Event bytes")
    );
    assert_eq!(routine_projection.status(), CustodyAgeStatus::Durable);
    let mut visited_ids = Vec::new();
    let visited = store
        .visit_sender_transfer_sources_with_policy(&control_policy, None, revision, |transfer| {
            visited_ids.push(match transfer {
                StoredEventTransfer::Accepted(event) => event.transfer_id,
                StoredEventTransfer::RouteCached(event) => event.transfer_id,
            });
            Ok::<(), StoreError>(())
        })
        .expect("bounded sender source visitor");
    assert_eq!(visited, 3);
    assert_eq!(visited_ids.len(), 3);
    assert!(visited_ids.contains(&stored.transfer_id));
    let read = store.database.begin_read().expect("bounded snapshot read");
    assert!(matches!(
        sender_transfer_inventory_read(
            &read,
            None,
            StoreLimits::new(1, u64::MAX).expect("item preflight limits"),
        ),
        Err(StoreError::ItemLimitExceeded {
            current: 3,
            limit: 1,
        })
    ));
    assert!(matches!(
        sender_transfer_inventory_read(
            &read,
            None,
            StoreLimits::new(10, 1).expect("byte preflight limits"),
        ),
        Err(StoreError::PayloadByteLimitExceeded { limit: 1, .. })
    ));
    drop(read);
    let mut early_visits = 0usize;
    assert!(matches!(
        store.visit_sender_transfer_sources_with_policy(
            &control_policy,
            None,
            revision,
            |_| {
                early_visits += 1;
                Err(StoreError::SemanticVerification(
                    "intentional visitor stop".to_owned(),
                ))
            },
        ),
        Err(StoreError::SemanticVerification(message))
            if message == "intentional visitor stop"
    ));
    assert_eq!(early_visits, 1);

    let revision = store
        .custody_policy_revision()
        .expect("validation revision");
    let duplicate = [stored.transfer_id, stored.transfer_id];
    assert!(matches!(
        store.next_custody_outbound_bulk_from_transfers(
            services.relay.identity(),
            &duplicate,
            CustodyReconciliationSelection::new(
                Priority::Routine,
                CustodyReconciliationEvidence::AuthenticatedPeerMissing(
                    CustodyPeerSelectorRevision::new(1),
                ),
            ),
            1,
            None,
            revision,
        ),
        Err(StoreError::Custody(CustodyStoreError::InvalidAdmission(
            "bulk Event transfer candidates must be strictly sorted and unique"
        )))
    ));
    let mut unsorted = [stored.transfer_id, flash.transfer_id];
    unsorted.sort();
    unsorted.reverse();
    assert!(matches!(
        store.next_custody_outbound_bulk_from_transfers(
            services.relay.identity(),
            &unsorted,
            CustodyReconciliationSelection::new(
                Priority::Routine,
                CustodyReconciliationEvidence::AuthenticatedPeerMissing(
                    CustodyPeerSelectorRevision::new(1),
                ),
            ),
            1,
            None,
            revision,
        ),
        Err(StoreError::Custody(CustodyStoreError::InvalidAdmission(_)))
    ));
    drop(difference);
    let over_cap = vec![EventTransferId::new([0; 32]); MAX_CUSTODY_BULK_CANDIDATES + 1];
    assert!(matches!(
        store.next_custody_outbound_bulk_from_transfers(
            services.relay.identity(),
            &over_cap,
            CustodyReconciliationSelection::new(
                Priority::Routine,
                CustodyReconciliationEvidence::AuthenticatedPeerMissing(
                    CustodyPeerSelectorRevision::new(1),
                ),
            ),
            1,
            None,
            revision,
        ),
        Err(StoreError::Custody(CustodyStoreError::PageLimitExceeded {
            requested,
            maximum: MAX_CUSTODY_BULK_CANDIDATES,
        })) if requested == MAX_CUSTODY_BULK_CANDIDATES + 1
    ));

    let event_key = CustodyObjectKey::event(stored.transfer_id);
    let mut encoded_event_key = [0u8; 33];
    encoded_event_key[0] = CustodyObjectClass::Event as u8;
    encoded_event_key[1..].copy_from_slice(stored.transfer_id.as_bytes());
    let mut encoded_route_key = encoded_event_key;
    encoded_route_key[0] = CustodyObjectClass::RouteEvent as u8;
    let write = store.database.begin_write().expect("dual custody write");
    let encoded_item = write
        .open_table(custody::CUSTODY_ITEMS)
        .expect("custody items")
        .get(encoded_event_key.as_slice())
        .expect("read custody item")
        .expect("accepted custody item")
        .value()
        .to_vec();
    write
        .open_table(custody::CUSTODY_ITEMS)
        .expect("custody items")
        .insert(encoded_route_key.as_slice(), encoded_item.as_slice())
        .expect("insert dual route row");
    write.commit().expect("commit dual custody row");
    assert!(matches!(
        store.next_custody_outbound_bulk_from_transfers(
            services.relay.identity(),
            &[stored.transfer_id],
            CustodyReconciliationSelection::new(
                Priority::Routine,
                CustodyReconciliationEvidence::AuthenticatedPeerMissing(
                    CustodyPeerSelectorRevision::new(1),
                ),
            ),
            1,
            None,
            revision,
        ),
        Err(StoreError::SemanticInvariant(
            "one Event transfer appears in multiple live or retired custody states"
        ))
    ));
    assert!(matches!(
        store.sender_transfer_inventory_with_policy(&control_policy, None, revision),
        Err(StoreError::SemanticInvariant(
            "one Event transfer has custody state in both accepted and route namespaces"
        ))
    ));
    let write = store.database.begin_write().expect("dual custody cleanup");
    write
        .open_table(custody::CUSTODY_ITEMS)
        .expect("custody items")
        .remove(encoded_route_key.as_slice())
        .expect("remove dual route row");
    write.commit().expect("commit dual custody cleanup");

    let write = store
        .database
        .begin_write()
        .expect("dual representation write");
    let encoded_metadata = write
        .open_table(EVENTS)
        .expect("Event metadata")
        .get(stored.transfer_id.as_bytes().as_slice())
        .expect("read Event metadata")
        .expect("stored Event metadata")
        .value()
        .to_vec();
    write
        .open_table(ROUTE_CACHE)
        .expect("route bytes")
        .insert(
            stored.transfer_id.as_bytes().as_slice(),
            stored.sealed.as_slice(),
        )
        .expect("insert duplicate route bytes");
    write
        .open_table(ROUTE_CACHE_CLAIMS)
        .expect("route claims")
        .insert(
            stored.transfer_id.as_bytes().as_slice(),
            encoded_metadata.as_slice(),
        )
        .expect("insert duplicate route claim");
    write.commit().expect("commit dual representation");
    assert!(matches!(
        store.load_scheduled_custody_transfer(event_key, None, revision),
        Err(StoreError::SemanticInvariant(
            "one Event transfer has accepted and route exact representations"
        ))
    ));
    assert!(matches!(
        store.sender_transfer_inventory_with_policy(&control_policy, None, revision),
        Err(StoreError::SemanticInvariant(
            "one Event transfer has accepted and route exact representations"
        ))
    ));
    let write = store
        .database
        .begin_write()
        .expect("source corruption write");
    write
        .open_table(ROUTE_CACHE)
        .expect("route bytes")
        .remove(stored.transfer_id.as_bytes().as_slice())
        .expect("remove duplicate route bytes");
    write
        .open_table(ROUTE_CACHE_CLAIMS)
        .expect("route claims")
        .remove(stored.transfer_id.as_bytes().as_slice())
        .expect("remove duplicate route claim");
    write
        .open_table(EVENT_BYTES)
        .expect("Event bytes")
        .remove(stored.transfer_id.as_bytes().as_slice())
        .expect("remove live Event bytes");
    write.commit().expect("commit source corruption");
    assert!(matches!(
        store.load_scheduled_custody_transfer(event_key, None, revision),
        Err(StoreError::SemanticInvariant(
            "Event metadata is missing exact source bytes"
        )) | Err(StoreError::SemanticInvariant(
            "live accepted custody row is missing its exact Event representation"
        )) | Err(StoreError::SemanticInvariant(
            "sendable custody row is missing its exact Event transfer representation"
        ))
    ));
    assert!(matches!(
        store.sender_transfer_inventory_with_policy(&control_policy, None, revision),
        Err(StoreError::SemanticInvariant(
            "sender Event metadata, bytes, and acceptance marker are not atomically paired"
        ))
    ));
}

#[test]
fn sender_projection_rejects_priority_ttl_length_and_class_tamper() {
    let file = TestFile::new("sender projection field tamper");
    let mut services = event_services(0xdc);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let publisher = services.publisher.identity();
    let mut header = event_header(
        publisher,
        1,
        1,
        VersionVector::default(),
        b"projection/tamper",
        b"value",
        None,
    );
    header.priority = Priority::Routine;
    let stored = accept_event(&store, &mut services, header, b"value");
    let policy = store.control_policy_snapshot().expect("control policy");
    let revision = store.custody_policy_revision().expect("custody policy");
    let original_metadata = store
        .database
        .begin_read()
        .expect("metadata read")
        .open_table(EVENTS)
        .expect("Event metadata")
        .get(stored.transfer_id.as_bytes().as_slice())
        .expect("metadata lookup")
        .expect("stored metadata")
        .value()
        .to_vec();

    for tamper in ["priority", "ttl"] {
        let mut metadata = decode_event_metadata(&original_metadata).expect("decode metadata");
        match tamper {
            "priority" => metadata.header.priority = Priority::Flash,
            "ttl" => metadata.header.ttl_ms = Some(10),
            _ => unreachable!("fixed tamper table"),
        }
        let encoded =
            encode_event_metadata(metadata.transfer_id, metadata.semantic_id, &metadata.header)
                .expect("encode tampered metadata");
        let write = store.database.begin_write().expect("metadata tamper write");
        write
            .open_table(EVENTS)
            .expect("Event metadata")
            .insert(stored.transfer_id.as_bytes().as_slice(), encoded.as_slice())
            .expect("tamper Event metadata");
        write.commit().expect("commit metadata tamper");
        assert!(matches!(
            store.sender_transfer_inventory_with_policy(&policy, None, revision),
            Err(StoreError::SemanticInvariant(
                "sender custody projection differs from authenticated Event metadata or exact length"
            ))
        ));
        let write = store
            .database
            .begin_write()
            .expect("metadata restore write");
        write
            .open_table(EVENTS)
            .expect("Event metadata")
            .insert(
                stored.transfer_id.as_bytes().as_slice(),
                original_metadata.as_slice(),
            )
            .expect("restore Event metadata");
        write.commit().expect("commit metadata restore");
    }

    let mut longer_source = stored.sealed.clone();
    longer_source.push(0);
    let write = store.database.begin_write().expect("length tamper write");
    write
        .open_table(EVENT_BYTES)
        .expect("Event bytes")
        .insert(
            stored.transfer_id.as_bytes().as_slice(),
            longer_source.as_slice(),
        )
        .expect("tamper source length");
    write.commit().expect("commit length tamper");
    assert!(matches!(
        store.sender_transfer_inventory_with_policy(&policy, None, revision),
        Err(StoreError::SemanticInvariant(
            "sender custody projection differs from authenticated Event metadata or exact length"
        ))
    ));
    let write = store.database.begin_write().expect("length restore write");
    write
        .open_table(EVENT_BYTES)
        .expect("Event bytes")
        .insert(
            stored.transfer_id.as_bytes().as_slice(),
            stored.sealed.as_slice(),
        )
        .expect("restore source bytes");
    write.commit().expect("commit length restore");

    let revocation =
        encode_revocation_index(services.authority, 1, ControlTransferId::new([0xa1; 32]));
    let write = store
        .database
        .begin_write()
        .expect("revocation filter write");
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("revocations")
        .insert(publisher.as_slice(), revocation.as_slice())
        .expect("insert publisher revocation");
    write.commit().expect("commit publisher revocation");
    assert!(
        store
            .sender_transfer_inventory_with_policy(&policy, None, revision)
            .expect("revoked projection filter")
            .is_empty()
    );
    let write = store
        .database
        .begin_write()
        .expect("revocation cleanup write");
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("revocations")
        .remove(publisher.as_slice())
        .expect("remove publisher revocation");
    write.commit().expect("commit revocation cleanup");

    let future_epoch = encode_scope_epoch_index(2, ControlTransferId::new([0xa2; 32]));
    let write = store.database.begin_write().expect("epoch filter write");
    write
        .open_table(CONTROL_SCOPE_EPOCHS)
        .expect("scope epochs")
        .insert(event_scope().as_str(), future_epoch.as_slice())
        .expect("insert future active epoch");
    write.commit().expect("commit future epoch");
    assert!(
        store
            .sender_transfer_inventory_with_policy(&policy, None, revision)
            .expect("inactive epoch projection filter")
            .is_empty()
    );
    let write = store.database.begin_write().expect("epoch cleanup write");
    write
        .open_table(CONTROL_SCOPE_EPOCHS)
        .expect("scope epochs")
        .remove(event_scope().as_str())
        .expect("remove future active epoch");
    write.commit().expect("commit epoch cleanup");

    let mut event_key = [0u8; 33];
    event_key[0] = CustodyObjectClass::Event as u8;
    event_key[1..].copy_from_slice(stored.transfer_id.as_bytes());
    let mut route_key = event_key;
    route_key[0] = CustodyObjectClass::RouteEvent as u8;
    let write = store.database.begin_write().expect("class tamper write");
    let encoded_item = write
        .open_table(custody::CUSTODY_ITEMS)
        .expect("custody items")
        .remove(event_key.as_slice())
        .expect("remove Event custody")
        .expect("Event custody row")
        .value()
        .to_vec();
    write
        .open_table(custody::CUSTODY_ITEMS)
        .expect("custody items")
        .insert(route_key.as_slice(), encoded_item.as_slice())
        .expect("move custody to route class");
    write.commit().expect("commit class tamper");
    assert!(matches!(
        store.sender_transfer_inventory_with_policy(&policy, None, revision),
        Err(StoreError::SemanticInvariant(
            "live route custody row is missing its exact Event representation"
        ))
    ));
}

#[test]
fn retained_source_authentication_precedes_expiry_maintenance() {
    let file = TestFile::new("retained source authentication before maintenance");
    let mut services = event_services(0xde);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let publisher = services.publisher.identity();
    let mut header = event_header(
        publisher,
        1,
        1,
        VersionVector::default(),
        b"retained/source-auth",
        b"value",
        None,
    );
    header.priority = Priority::Routine;
    let stored = accept_event(&store, &mut services, header, b"value");
    let key = CustodyObjectKey::event(stored.transfer_id);
    let mut encoded_key = [0u8; 33];
    encoded_key[0] = CustodyObjectClass::Event as u8;
    encoded_key[1..].copy_from_slice(stored.transfer_id.as_bytes());

    // Corrupt both structural projections coherently: ordinary reopen
    // auditing cannot authenticate these claims against the sealed source.
    // The forged zero TTL would otherwise make maintenance immediately
    // retire the exact bytes and mint a permanent receiver fence.
    let write = store.database.begin_write().expect("coherent tamper write");
    let encoded_metadata = write
        .open_table(EVENTS)
        .expect("Event metadata")
        .get(stored.transfer_id.as_bytes().as_slice())
        .expect("metadata lookup")
        .expect("stored metadata")
        .value()
        .to_vec();
    let mut metadata = decode_event_metadata(&encoded_metadata).expect("decode metadata");
    metadata.header.priority = Priority::Flash;
    metadata.header.ttl_ms = Some(0);
    let tampered_metadata =
        encode_event_metadata(metadata.transfer_id, metadata.semantic_id, &metadata.header)
            .expect("encode coherent metadata tamper");
    let encoded_item = write
        .open_table(custody::CUSTODY_ITEMS)
        .expect("custody items")
        .get(encoded_key.as_slice())
        .expect("custody lookup")
        .expect("custody item")
        .value()
        .to_vec();
    let tampered_item =
        custody::reencode_item_source_claims_for_test(&encoded_item, Priority::Flash, Some(0))
            .expect("encode coherent custody tamper");
    write
        .open_table(EVENTS)
        .expect("Event metadata")
        .insert(
            stored.transfer_id.as_bytes().as_slice(),
            tampered_metadata.as_slice(),
        )
        .expect("tamper Event metadata");
    write
        .open_table(custody::CUSTODY_ITEMS)
        .expect("custody items")
        .insert(encoded_key.as_slice(), tampered_item.as_slice())
        .expect("tamper custody metadata");
    let expiration_key =
        custody::custody_expiration_key_for_test(encoded_key.as_slice(), tampered_item.as_slice())
            .expect("derive coherent custody expiration")
            .expect("finite custody sentinel");
    write
        .open_table(custody::CUSTODY_EXPIRATIONS)
        .expect("custody expirations")
        .insert(expiration_key.as_slice(), &[][..])
        .expect("insert coherent custody expiration");
    write.commit().expect("commit coherent metadata tamper");
    drop(store);

    // Structural inspection and writable reopen remain possible: fresh
    // source authentication, deliberately outside redb's trust boundary,
    // is the gate that must run before any mutation.
    Store::inspect_existing(&file.0).expect("structurally coherent inspection");
    let reopened =
        Store::open_for_mission(&file.0, services.authority).expect("structurally coherent reopen");
    let policy = reopened.control_policy_snapshot().expect("control policy");
    let revision = reopened.custody_policy_revision().expect("custody policy");
    assert!(
        reopened
            .sender_transfer_inventory_with_policy(&policy, None, revision)
            .expect("expired sender projection")
            .is_empty()
    );
    assert_eq!(
        reopened
            .custody_age_status(key, None)
            .expect("expired custody status"),
        Some(CustodyAgeStatus::Expired { age_ms: 0 })
    );
    let before = {
        let read = reopened.database.begin_read().expect("pre-visitor read");
        let item = read
            .open_table(custody::CUSTODY_ITEMS)
            .expect("custody items")
            .get(encoded_key.as_slice())
            .expect("custody lookup")
            .expect("retained custody row")
            .value()
            .to_vec();
        let exact = read
            .open_table(EVENT_BYTES)
            .expect("Event bytes")
            .get(stored.transfer_id.as_bytes().as_slice())
            .expect("exact source lookup")
            .expect("retained exact source")
            .value()
            .to_vec();
        let metadata = read
            .open_table(EVENTS)
            .expect("Event metadata")
            .get(stored.transfer_id.as_bytes().as_slice())
            .expect("Event metadata lookup")
            .expect("retained Event metadata")
            .value()
            .to_vec();
        let marker = read
            .open_table(EVENT_ACCEPTANCE_MARKERS)
            .expect("Event markers")
            .get(stored.transfer_id.as_bytes().as_slice())
            .expect("Event marker lookup")
            .expect("retained Event marker")
            .value();
        let route_rows = (
            read.open_table(ROUTE_CACHE)
                .expect("route bytes")
                .len()
                .expect("route byte rows"),
            read.open_table(ROUTE_CACHE_CLAIMS)
                .expect("route claims")
                .len()
                .expect("route claim rows"),
        );
        let retirement_rows = read
            .open_table(custody::CUSTODY_RETIREMENTS)
            .expect("retirements")
            .len()
            .expect("retirement rows");
        (item, exact, metadata, marker, route_rows, retirement_rows)
    };

    let mut visits = 0usize;
    assert!(matches!(
        reopened.visit_retained_custody_event_sources_with_policy(
            &policy,
            revision,
            |transfer| {
                visits += 1;
                let (transfer_id, semantic_id, persisted_header, sealed) = match transfer {
                    StoredEventTransfer::Accepted(event) => (
                        event.transfer_id,
                        event.semantic_id,
                        &event.header,
                        event.sealed.as_slice(),
                    ),
                    StoredEventTransfer::RouteCached(event) => (
                        event.transfer_id,
                        event.semantic_claim,
                        &event.header_claim,
                        event.sealed.as_slice(),
                    ),
                };
                let verified = services
                    .reader
                    .verify_event(sealed)
                    .map_err(|error| StoreError::SemanticVerification(error.to_string()))?;
                if EventTransferId::new(verified.envelope_id()) != transfer_id
                    || EventSemanticId::new(verified.item_id()) != semantic_id
                    || verified.header() != persisted_header
                {
                    return Err(StoreError::SemanticVerification(
                        "persisted Event claim differs from fresh source verification"
                            .to_owned(),
                    ));
                }
                Ok(())
            },
        ),
        Err(StoreError::SemanticVerification(message))
            if message == "persisted Event claim differs from fresh source verification"
    ));
    assert_eq!(visits, 1);

    let after = {
        let read = reopened.database.begin_read().expect("post-visitor read");
        assert!(
            read.open_table(custody::CUSTODY_RETIREMENTS)
                .expect("retirements")
                .get(encoded_key.as_slice())
                .expect("retirement lookup")
                .is_none()
        );
        let item = read
            .open_table(custody::CUSTODY_ITEMS)
            .expect("custody items")
            .get(encoded_key.as_slice())
            .expect("custody lookup")
            .expect("retained custody row")
            .value()
            .to_vec();
        let exact = read
            .open_table(EVENT_BYTES)
            .expect("Event bytes")
            .get(stored.transfer_id.as_bytes().as_slice())
            .expect("exact source lookup")
            .expect("retained exact source")
            .value()
            .to_vec();
        let metadata = read
            .open_table(EVENTS)
            .expect("Event metadata")
            .get(stored.transfer_id.as_bytes().as_slice())
            .expect("Event metadata lookup")
            .expect("retained Event metadata")
            .value()
            .to_vec();
        let marker = read
            .open_table(EVENT_ACCEPTANCE_MARKERS)
            .expect("Event markers")
            .get(stored.transfer_id.as_bytes().as_slice())
            .expect("Event marker lookup")
            .expect("retained Event marker")
            .value();
        let route_rows = (
            read.open_table(ROUTE_CACHE)
                .expect("route bytes")
                .len()
                .expect("route byte rows"),
            read.open_table(ROUTE_CACHE_CLAIMS)
                .expect("route claims")
                .len()
                .expect("route claim rows"),
        );
        let retirement_rows = read
            .open_table(custody::CUSTODY_RETIREMENTS)
            .expect("retirements")
            .len()
            .expect("retirement rows");
        (item, exact, metadata, marker, route_rows, retirement_rows)
    };
    assert_eq!(after, before);
    assert_eq!(
        reopened
            .custody_policy_revision()
            .expect("unchanged custody policy"),
        revision
    );
    drop(reopened);
    Store::inspect_existing(&file.0).expect("nonmutating visitor inspection");
}

#[test]
fn event_route_class_is_unique_across_live_and_retired_custody_state() {
    let file = TestFile::new("custody Event class uniqueness");
    let mut services = event_services(0xdd);
    let store = Store::open_for_mission(&file.0, services.authority).expect("store");
    let publisher = services.publisher.identity();
    let live = accept_event(
        &store,
        &mut services,
        event_header(
            publisher,
            1,
            1,
            VersionVector::default(),
            b"class/live",
            b"live",
            None,
        ),
        b"live",
    );
    let clock_id = [0x77; 16];
    let retired = accept_owned_finite_event(
        &store,
        &mut services,
        2,
        b"retired",
        1,
        aster_mesh::CustodySample {
            clock_id,
            tick_ms: 10,
        },
    );
    let retired_report = store
        .collect_custody_garbage(
            Some(aster_mesh::CustodySample {
                clock_id,
                tick_ms: 11,
            }),
            store.custody_policy_revision().expect("GC revision"),
            1,
        )
        .expect("retire finite Event");
    assert_eq!(
        retired_report.retired,
        vec![CustodyObjectKey::event(retired)]
    );
    let control = store.control_policy_snapshot().expect("control policy");
    store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &control,
            &EventSubscriptionKey::new(b"class/fences".to_vec()).expect("selector key"),
            subscription_spec(EventSubscriptionMode::Carry),
        )
        .expect("create fence selector");
    let replication = store
        .event_replication_policy_snapshot()
        .expect("replication policy");

    let mut retired_event_key = [0u8; 33];
    retired_event_key[0] = CustodyObjectClass::Event as u8;
    retired_event_key[1..].copy_from_slice(retired.as_bytes());
    let mut retired_route_key = retired_event_key;
    retired_route_key[0] = CustodyObjectClass::RouteEvent as u8;
    let mut live_route_key = [0u8; 33];
    live_route_key[0] = CustodyObjectClass::RouteEvent as u8;
    live_route_key[1..].copy_from_slice(live.transfer_id.as_bytes());
    let encoded_retirement = store
        .database
        .begin_read()
        .expect("retirement read")
        .open_table(custody::CUSTODY_RETIREMENTS)
        .expect("retirements")
        .get(retired_event_key.as_slice())
        .expect("retirement lookup")
        .expect("retired Event fence")
        .value()
        .to_vec();

    let write = store
        .database
        .begin_write()
        .expect("opposite retirement write");
    write
        .open_table(custody::CUSTODY_RETIREMENTS)
        .expect("retirements")
        .insert(live_route_key.as_slice(), encoded_retirement.as_slice())
        .expect("insert opposite retirement");
    write.commit().expect("commit opposite retirement");
    assert!(matches!(
        store.sender_transfer_inventory_with_policy(
            &control,
            None,
            store
                .custody_policy_revision()
                .expect("projection revision"),
        ),
        Err(StoreError::SemanticInvariant(
            "one Event transfer has custody state in both accepted and route namespaces"
        ))
    ));
    assert!(matches!(
        store.event_receiver_fences_with_policy(&replication, None, MAX_CUSTODY_PAGE),
        Err(StoreError::SemanticInvariant(
            "one Event transfer has custody state in both accepted and route namespaces"
        ))
    ));
    drop(store);
    for result in [
        Store::inspect_existing(&file.0).map(|_| ()),
        Store::open_for_mission(&file.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::Custody(CustodyStoreError::Invariant(
                "one Event transfer appears in multiple live or retired custody states"
            )))
        ));
    }

    let database = Database::open(&file.0).expect("raw cleanup open");
    let write = database.begin_write().expect("raw cleanup write");
    write
        .open_table(custody::CUSTODY_RETIREMENTS)
        .expect("retirements")
        .remove(live_route_key.as_slice())
        .expect("remove opposite retirement");
    write.commit().expect("commit raw cleanup");
    drop(database);
    let store = Store::open_for_mission(&file.0, services.authority).expect("clean reopen");
    let replication = store
        .event_replication_policy_snapshot()
        .expect("reopened replication policy");
    let write = store.database.begin_write().expect("dual retirement write");
    write
        .open_table(custody::CUSTODY_RETIREMENTS)
        .expect("retirements")
        .insert(retired_route_key.as_slice(), encoded_retirement.as_slice())
        .expect("insert opposite retired class");
    write.commit().expect("commit dual retirement");
    assert!(matches!(
        store.event_receiver_fences_with_policy(&replication, None, MAX_CUSTODY_PAGE),
        Err(StoreError::SemanticInvariant(
            "one Event transfer has custody state in both accepted and route namespaces"
        ))
    ));
    drop(store);
    for result in [
        Store::inspect_existing(&file.0).map(|_| ()),
        Store::open_for_mission(&file.0, services.authority).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::Custody(CustodyStoreError::Invariant(
                "one Event transfer appears in multiple live or retired custody states"
            )))
        ));
    }
}
