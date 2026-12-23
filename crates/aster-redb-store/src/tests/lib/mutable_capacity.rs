use super::*;

fn mutable_fixture_bytes(class: SemanticDataClass, index: u64, length: usize) -> Vec<u8> {
    assert!(length >= 16);
    let mut sealed = vec![
        match class {
            SemanticDataClass::State => 0x53,
            SemanticDataClass::Record => 0x52,
            _ => unreachable!("mutable fixture class"),
        };
        length
    ];
    sealed[length - 8..].copy_from_slice(&index.to_be_bytes());
    sealed
}

fn mutable_fixture_semantic_id(class: SemanticDataClass, index: u64) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(match class {
        SemanticDataClass::State => b"aster/test/state-cap-fixture".as_slice(),
        SemanticDataClass::Record => b"aster/test/record-cap-fixture".as_slice(),
        _ => unreachable!("mutable fixture class"),
    });
    digest.update(index.to_be_bytes());
    digest.finalize().into()
}

fn mutable_fixture_header(
    class: SemanticDataClass,
    publisher: NodeId,
    counter: u64,
    index: u64,
) -> EnvelopeHeader {
    EnvelopeHeader {
        class,
        topic: state_topic(),
        scope: state_scope(),
        priority: Priority::Immediate,
        stamp: CausalStamp {
            dot: Dot { publisher, counter },
            context: VersionVector::default(),
        },
        event_sequence: None,
        logical_key: index.to_be_bytes().to_vec(),
        blob_route: None,
        ttl_ms: None,
        content_len: 0,
        tombstone: false,
        key_epoch: 1,
    }
}

fn prefill_state_cap_fixture(store: &Store, publisher: NodeId, row_count: u64, total_bytes: u64) {
    assert!(row_count > 0);
    let minimum = row_count.checked_mul(16).expect("fixture minimum bytes");
    assert!(total_bytes >= minimum);
    assert_eq!(store.state_stats().expect("empty State fixture").states, 0);
    let write = store
        .database
        .begin_write()
        .expect("State cap fixture write");
    let mut states = write.open_table(STATES).expect("State metadata");
    let mut bytes = write.open_table(STATE_BYTES).expect("State bytes");
    let mut markers = write
        .open_table(STATE_ACCEPTANCE_MARKERS)
        .expect("State markers");
    let mut acceptance_order = write
        .open_table(STATE_ACCEPTANCE_ORDER)
        .expect("State acceptance order");
    let mut semantics = write
        .open_table(STATE_SEMANTIC_ITEMS)
        .expect("State semantic items");
    let mut groups = write
        .open_table(STATE_GROUP_VERSIONS)
        .expect("State group versions");
    let mut dots = write.open_table(ACCEPTED_DOTS).expect("accepted dots");
    for index in 0..row_count {
        let length = if index + 1 == row_count {
            total_bytes - 16 * (row_count - 1)
        } else {
            16
        };
        let length = usize::try_from(length).expect("State fixture row length");
        let sealed = mutable_fixture_bytes(SemanticDataClass::State, index, length);
        let transfer_id = StateTransferId::new(Sha256::digest(&sealed).into());
        let semantic_id =
            StateSemanticId::new(mutable_fixture_semantic_id(SemanticDataClass::State, index));
        let header = mutable_fixture_header(SemanticDataClass::State, publisher, index + 1, index);
        let metadata = encode_state_metadata(transfer_id, semantic_id, &header)
            .expect("encode State fixture metadata");
        let group_key = state_group_version_key(
            &header.topic,
            &header.scope,
            &header.logical_key,
            semantic_id,
        )
        .expect("State fixture group key");
        let dot_key = accepted_dot_key(header.stamp.dot);
        states
            .insert(transfer_id.as_bytes().as_slice(), metadata.as_slice())
            .expect("insert State fixture metadata");
        bytes
            .insert(transfer_id.as_bytes().as_slice(), sealed.as_slice())
            .expect("insert State fixture bytes");
        markers
            .insert(transfer_id.as_bytes().as_slice(), index + 1)
            .expect("insert State fixture marker");
        acceptance_order
            .insert(index + 1, transfer_id.as_bytes().as_slice())
            .expect("insert State fixture acceptance order");
        semantics
            .insert(
                semantic_id.as_bytes().as_slice(),
                transfer_id.as_bytes().as_slice(),
            )
            .expect("insert State fixture semantic item");
        groups
            .insert(group_key.as_slice(), transfer_id.as_bytes().as_slice())
            .expect("insert State fixture group version");
        dots.insert(dot_key.as_slice(), semantic_id.as_bytes().as_slice())
            .expect("insert State fixture dot");
    }
    drop((
        states,
        bytes,
        markers,
        acceptance_order,
        semantics,
        groups,
        dots,
    ));
    write
        .open_table(PUBLISHER_HIGH_WATER)
        .expect("publisher high-water")
        .insert(publisher.as_slice(), row_count)
        .expect("insert State fixture publisher high-water");
    let frontier_key = causal_frontier_key(&state_topic(), &state_scope(), publisher)
        .expect("State fixture frontier key");
    write
        .open_table(CAUSAL_FRONTIER)
        .expect("causal frontier")
        .insert(frontier_key.as_slice(), row_count)
        .expect("insert State fixture frontier");
    let mut metadata = write.open_table(METADATA).expect("metadata");
    metadata
        .insert(STATE_ITEM_COUNT, row_count)
        .expect("State fixture item count");
    metadata
        .insert(STATE_TOTAL_BYTES, total_bytes)
        .expect("State fixture byte count");
    metadata
        .insert(LAST_STATE_ACCEPTANCE_MARKER, row_count)
        .expect("State fixture marker count");
    drop(metadata);
    write.commit().expect("commit State cap fixture");
}

fn prefill_record_cap_fixture(store: &Store, publisher: NodeId, row_count: u64, total_bytes: u64) {
    assert!(row_count > 0);
    let minimum = row_count.checked_mul(16).expect("fixture minimum bytes");
    assert!(total_bytes >= minimum);
    assert_eq!(
        store.record_stats().expect("empty Record fixture").records,
        0
    );
    let write = store
        .database
        .begin_write()
        .expect("Record cap fixture write");
    let mut records = write.open_table(RECORDS).expect("Record metadata");
    let mut bytes = write.open_table(RECORD_BYTES).expect("Record bytes");
    let mut markers = write
        .open_table(RECORD_ACCEPTANCE_MARKERS)
        .expect("Record markers");
    let mut acceptance_order = write
        .open_table(RECORD_ACCEPTANCE_ORDER)
        .expect("Record acceptance order");
    let mut semantics = write
        .open_table(RECORD_SEMANTIC_ITEMS)
        .expect("Record semantic items");
    let mut groups = write
        .open_table(RECORD_GROUP_VERSIONS)
        .expect("Record group versions");
    let mut dots = write.open_table(ACCEPTED_DOTS).expect("accepted dots");
    for index in 0..row_count {
        let length = if index + 1 == row_count {
            total_bytes - 16 * (row_count - 1)
        } else {
            16
        };
        let length = usize::try_from(length).expect("Record fixture row length");
        let sealed = mutable_fixture_bytes(SemanticDataClass::Record, index, length);
        let transfer_id = RecordTransferId::new(Sha256::digest(&sealed).into());
        let semantic_id = RecordSemanticId::new(mutable_fixture_semantic_id(
            SemanticDataClass::Record,
            index,
        ));
        let header = mutable_fixture_header(SemanticDataClass::Record, publisher, index + 1, index);
        let metadata = encode_record_metadata(transfer_id, semantic_id, &header)
            .expect("encode Record fixture metadata");
        let group_key = record_group_version_key(
            &header.topic,
            &header.scope,
            &header.logical_key,
            semantic_id,
        )
        .expect("Record fixture group key");
        let dot_key = accepted_dot_key(header.stamp.dot);
        records
            .insert(transfer_id.as_bytes().as_slice(), metadata.as_slice())
            .expect("insert Record fixture metadata");
        bytes
            .insert(transfer_id.as_bytes().as_slice(), sealed.as_slice())
            .expect("insert Record fixture bytes");
        markers
            .insert(transfer_id.as_bytes().as_slice(), index + 1)
            .expect("insert Record fixture marker");
        acceptance_order
            .insert(index + 1, transfer_id.as_bytes().as_slice())
            .expect("insert Record fixture acceptance order");
        semantics
            .insert(
                semantic_id.as_bytes().as_slice(),
                transfer_id.as_bytes().as_slice(),
            )
            .expect("insert Record fixture semantic item");
        groups
            .insert(group_key.as_slice(), transfer_id.as_bytes().as_slice())
            .expect("insert Record fixture group version");
        dots.insert(dot_key.as_slice(), semantic_id.as_bytes().as_slice())
            .expect("insert Record fixture dot");
    }
    drop((
        records,
        bytes,
        markers,
        acceptance_order,
        semantics,
        groups,
        dots,
    ));
    write
        .open_table(PUBLISHER_HIGH_WATER)
        .expect("publisher high-water")
        .insert(publisher.as_slice(), row_count)
        .expect("insert Record fixture publisher high-water");
    let frontier_key = causal_frontier_key(&state_topic(), &state_scope(), publisher)
        .expect("Record fixture frontier key");
    write
        .open_table(CAUSAL_FRONTIER)
        .expect("causal frontier")
        .insert(frontier_key.as_slice(), row_count)
        .expect("insert Record fixture frontier");
    let mut metadata = write.open_table(METADATA).expect("metadata");
    metadata
        .insert(RECORD_ITEM_COUNT, row_count)
        .expect("Record fixture item count");
    metadata
        .insert(RECORD_TOTAL_BYTES, total_bytes)
        .expect("Record fixture byte count");
    metadata
        .insert(LAST_RECORD_ACCEPTANCE_MARKER, row_count)
        .expect("Record fixture marker count");
    drop(metadata);
    write.commit().expect("commit Record cap fixture");
}

#[test]
fn remote_state_apply_stops_at_retained_item_cap_without_mutation_across_reopen() {
    let file = TestFile::new("remote State retained item cap");
    let mut services = state_services(0xe4);
    let publisher = services.first.identity();
    let (at_limit, at_limit_sealed) = verified_state_for_remote_apply(
        &mut services.first,
        &mut services.reader,
        1,
        VersionVector::default(),
        b"network-cap/state/exact",
        b"exact",
    );
    let mut second_context = VersionVector::default();
    second_context.observe(Dot {
        publisher,
        counter: 1,
    });
    let (over_limit, over_limit_sealed) = verified_state_for_remote_apply(
        &mut services.first,
        &mut services.reader,
        2,
        second_context,
        b"network-cap/state/over",
        b"over",
    );
    let store = Store::open_for_mission(&file.0, services.authority).expect("State store");
    let policy = store.control_policy_snapshot().expect("State policy");
    prefill_state_cap_fixture(
        &store,
        services.second.identity(),
        MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS - 1,
        16 * (MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS - 1),
    );

    let inserted = store
        .apply_verified_state_with_policy(&policy, &at_limit, &at_limit_sealed)
        .expect("admit exact State item bound");
    assert!(inserted.inserted());
    let exact_stats = store.state_stats().expect("exact State cap stats");
    assert_eq!(exact_stats.states, MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS);
    assert_eq!(
        store
            .retained_state_sender_inventory_with_policy(&policy)
            .expect("exact State sender inventory")
            .len(),
        usize::try_from(MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS).expect("State item cap usize")
    );
    assert!(
        !store
            .apply_verified_state_with_policy(&policy, &at_limit, &at_limit_sealed)
            .expect("duplicate State at item cap")
            .inserted()
    );
    assert!(matches!(
        store.apply_verified_state_with_policy(&policy, &over_limit, &over_limit_sealed,),
        Err(StoreError::ItemLimitExceeded {
            current: MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS,
            limit: MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS,
        })
    ));
    assert_eq!(
        store.state_stats().expect("State rejection stats"),
        exact_stats
    );
    assert_eq!(
        store
            .state_by_semantic_id(StateSemanticId::new(over_limit.item_id()))
            .expect("rejected State lookup"),
        None
    );
    drop(store);

    let reopened =
        Store::open_for_mission(&file.0, services.authority).expect("reopen State item cap");
    let reopened_policy = reopened.control_policy_snapshot().expect("reopened policy");
    assert_eq!(
        reopened.state_stats().expect("reopened State stats"),
        exact_stats
    );
    assert!(
        !reopened
            .apply_verified_state_with_policy(&reopened_policy, &at_limit, &at_limit_sealed)
            .expect("reopened duplicate State")
            .inserted()
    );
    assert!(matches!(
        reopened.apply_verified_state_with_policy(
            &reopened_policy,
            &over_limit,
            &over_limit_sealed,
        ),
        Err(StoreError::ItemLimitExceeded {
            current: MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS,
            limit: MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS,
        })
    ));
    assert_eq!(
        reopened.state_stats().expect("final State cap stats"),
        exact_stats
    );
}

#[test]
fn remote_record_apply_stops_at_retained_item_cap_without_mutation_across_reopen() {
    let file = TestFile::new("remote Record retained item cap");
    let mut services = state_services(0xe5);
    let publisher = services.first.identity();
    let (at_limit, at_limit_sealed) = verified_record_for_remote_apply(
        &mut services.first,
        &mut services.reader,
        1,
        VersionVector::default(),
        b"network-cap/record/exact",
        b"exact",
    );
    let mut second_context = VersionVector::default();
    second_context.observe(Dot {
        publisher,
        counter: 1,
    });
    let (over_limit, over_limit_sealed) = verified_record_for_remote_apply(
        &mut services.first,
        &mut services.reader,
        2,
        second_context,
        b"network-cap/record/over",
        b"over",
    );
    let store = Store::open_for_mission(&file.0, services.authority).expect("Record store");
    let policy = store.control_policy_snapshot().expect("Record policy");
    prefill_record_cap_fixture(
        &store,
        services.second.identity(),
        MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS - 1,
        16 * (MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS - 1),
    );

    let inserted = store
        .apply_verified_record_with_policy(&policy, &at_limit, &at_limit_sealed)
        .expect("admit exact Record item bound");
    assert!(inserted.inserted());
    let exact_stats = store.record_stats().expect("exact Record cap stats");
    assert_eq!(exact_stats.records, MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS);
    assert_eq!(
        store
            .retained_record_sender_inventory_with_policy(&policy)
            .expect("exact Record sender inventory")
            .len(),
        usize::try_from(MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS).expect("Record item cap usize")
    );
    assert!(
        !store
            .apply_verified_record_with_policy(&policy, &at_limit, &at_limit_sealed)
            .expect("duplicate Record at item cap")
            .inserted()
    );
    assert!(matches!(
        store.apply_verified_record_with_policy(&policy, &over_limit, &over_limit_sealed,),
        Err(StoreError::ItemLimitExceeded {
            current: MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS,
            limit: MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS,
        })
    ));
    assert_eq!(
        store.record_stats().expect("Record rejection stats"),
        exact_stats
    );
    assert_eq!(
        store
            .record_by_semantic_id(RecordSemanticId::new(over_limit.item_id()))
            .expect("rejected Record lookup"),
        None
    );
    drop(store);

    let reopened =
        Store::open_for_mission(&file.0, services.authority).expect("reopen Record item cap");
    let reopened_policy = reopened.control_policy_snapshot().expect("reopened policy");
    assert_eq!(
        reopened.record_stats().expect("reopened Record stats"),
        exact_stats
    );
    assert!(
        !reopened
            .apply_verified_record_with_policy(&reopened_policy, &at_limit, &at_limit_sealed)
            .expect("reopened duplicate Record")
            .inserted()
    );
    assert!(matches!(
        reopened.apply_verified_record_with_policy(
            &reopened_policy,
            &over_limit,
            &over_limit_sealed,
        ),
        Err(StoreError::ItemLimitExceeded {
            current: MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS,
            limit: MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS,
        })
    ));
    assert_eq!(
        reopened.record_stats().expect("final Record cap stats"),
        exact_stats
    );
}

#[test]
fn remote_state_apply_stops_at_retained_byte_cap_without_mutation_across_reopen() {
    let file = TestFile::new("remote State retained byte cap");
    let mut services = state_services(0xe6);
    let publisher = services.first.identity();
    let (at_limit, at_limit_sealed) = verified_state_for_remote_apply(
        &mut services.first,
        &mut services.reader,
        1,
        VersionVector::default(),
        b"network-byte-cap/state/exact",
        b"exact",
    );
    let mut second_context = VersionVector::default();
    second_context.observe(Dot {
        publisher,
        counter: 1,
    });
    let (over_limit, over_limit_sealed) = verified_state_for_remote_apply(
        &mut services.first,
        &mut services.reader,
        2,
        second_context,
        b"network-byte-cap/state/over",
        b"over",
    );
    let store = Store::open_for_mission(&file.0, services.authority).expect("State store");
    let policy = store.control_policy_snapshot().expect("State policy");
    let retained_fixture_bytes = MAX_MUTABLE_NETWORK_BYTES_PER_CLASS
        .checked_sub(u64::try_from(at_limit_sealed.len()).expect("State exact sealed length"))
        .expect("State fixture fits byte cap");
    prefill_state_cap_fixture(
        &store,
        services.second.identity(),
        1,
        retained_fixture_bytes,
    );

    assert!(
        store
            .apply_verified_state_with_policy(&policy, &at_limit, &at_limit_sealed)
            .expect("admit exact State byte bound")
            .inserted()
    );
    let exact_stats = store.state_stats().expect("exact State byte stats");
    assert_eq!(
        exact_stats.total_sealed_bytes,
        MAX_MUTABLE_NETWORK_BYTES_PER_CLASS
    );
    assert!(
        !store
            .apply_verified_state_with_policy(&policy, &at_limit, &at_limit_sealed)
            .expect("duplicate State at byte cap")
            .inserted()
    );
    assert!(matches!(
        store.apply_verified_state_with_policy(
            &policy,
            &over_limit,
            &over_limit_sealed,
        ),
        Err(StoreError::PayloadByteLimitExceeded {
            current: MAX_MUTABLE_NETWORK_BYTES_PER_CLASS,
            incoming,
            limit: MAX_MUTABLE_NETWORK_BYTES_PER_CLASS,
        }) if incoming == over_limit_sealed.len() as u64
    ));
    assert_eq!(
        store.state_stats().expect("State byte rejection stats"),
        exact_stats
    );
    drop(store);

    let reopened =
        Store::open_for_mission(&file.0, services.authority).expect("reopen State byte cap");
    let reopened_policy = reopened.control_policy_snapshot().expect("reopened policy");
    assert_eq!(
        reopened.state_stats().expect("reopened State byte stats"),
        exact_stats
    );
    assert!(
        !reopened
            .apply_verified_state_with_policy(&reopened_policy, &at_limit, &at_limit_sealed)
            .expect("reopened duplicate State")
            .inserted()
    );
    assert!(matches!(
        reopened.apply_verified_state_with_policy(
            &reopened_policy,
            &over_limit,
            &over_limit_sealed,
        ),
        Err(StoreError::PayloadByteLimitExceeded {
            current: MAX_MUTABLE_NETWORK_BYTES_PER_CLASS,
            limit: MAX_MUTABLE_NETWORK_BYTES_PER_CLASS,
            ..
        })
    ));
    assert_eq!(
        reopened.state_stats().expect("final State byte stats"),
        exact_stats
    );
}

#[test]
fn remote_record_apply_stops_at_retained_byte_cap_without_mutation_across_reopen() {
    let file = TestFile::new("remote Record retained byte cap");
    let mut services = state_services(0xe7);
    let publisher = services.first.identity();
    let (at_limit, at_limit_sealed) = verified_record_for_remote_apply(
        &mut services.first,
        &mut services.reader,
        1,
        VersionVector::default(),
        b"network-byte-cap/record/exact",
        b"exact",
    );
    let mut second_context = VersionVector::default();
    second_context.observe(Dot {
        publisher,
        counter: 1,
    });
    let (over_limit, over_limit_sealed) = verified_record_for_remote_apply(
        &mut services.first,
        &mut services.reader,
        2,
        second_context,
        b"network-byte-cap/record/over",
        b"over",
    );
    let store = Store::open_for_mission(&file.0, services.authority).expect("Record store");
    let policy = store.control_policy_snapshot().expect("Record policy");
    let retained_fixture_bytes = MAX_MUTABLE_NETWORK_BYTES_PER_CLASS
        .checked_sub(u64::try_from(at_limit_sealed.len()).expect("Record exact sealed length"))
        .expect("Record fixture fits byte cap");
    prefill_record_cap_fixture(
        &store,
        services.second.identity(),
        1,
        retained_fixture_bytes,
    );

    assert!(
        store
            .apply_verified_record_with_policy(&policy, &at_limit, &at_limit_sealed)
            .expect("admit exact Record byte bound")
            .inserted()
    );
    let exact_stats = store.record_stats().expect("exact Record byte stats");
    assert_eq!(
        exact_stats.total_sealed_bytes,
        MAX_MUTABLE_NETWORK_BYTES_PER_CLASS
    );
    assert!(
        !store
            .apply_verified_record_with_policy(&policy, &at_limit, &at_limit_sealed)
            .expect("duplicate Record at byte cap")
            .inserted()
    );
    assert!(matches!(
        store.apply_verified_record_with_policy(
            &policy,
            &over_limit,
            &over_limit_sealed,
        ),
        Err(StoreError::PayloadByteLimitExceeded {
            current: MAX_MUTABLE_NETWORK_BYTES_PER_CLASS,
            incoming,
            limit: MAX_MUTABLE_NETWORK_BYTES_PER_CLASS,
        }) if incoming == over_limit_sealed.len() as u64
    ));
    assert_eq!(
        store.record_stats().expect("Record byte rejection stats"),
        exact_stats
    );
    drop(store);

    let reopened =
        Store::open_for_mission(&file.0, services.authority).expect("reopen Record byte cap");
    let reopened_policy = reopened.control_policy_snapshot().expect("reopened policy");
    assert_eq!(
        reopened.record_stats().expect("reopened Record byte stats"),
        exact_stats
    );
    assert!(
        !reopened
            .apply_verified_record_with_policy(&reopened_policy, &at_limit, &at_limit_sealed)
            .expect("reopened duplicate Record")
            .inserted()
    );
    assert!(matches!(
        reopened.apply_verified_record_with_policy(
            &reopened_policy,
            &over_limit,
            &over_limit_sealed,
        ),
        Err(StoreError::PayloadByteLimitExceeded {
            current: MAX_MUTABLE_NETWORK_BYTES_PER_CLASS,
            limit: MAX_MUTABLE_NETWORK_BYTES_PER_CLASS,
            ..
        })
    ));
    assert_eq!(
        reopened.record_stats().expect("final Record byte stats"),
        exact_stats
    );
}

#[test]
fn active_mutable_inventories_omit_revoked_retained_history_across_reopen() {
    let file = TestFile::new("active mutable sender inventory");
    let mut services = state_services(0xe3);
    let first_identity = services.first.identity();
    let state_transfer;
    let record_transfer;
    let state_fingerprint;
    let record_fingerprint;
    {
        let store = Store::open_for_mission(&file.0, services.authority).expect("open store");
        let policy = store.control_policy_snapshot().expect("initial policy");

        let state_reservation = store
            .reserve_state_with_policy(&policy, first_identity, &state_topic(), &state_scope())
            .expect("State reservation");
        let (state, state_sealed, _) = reserved_state(
            &mut services.first,
            &mut services.reader,
            &state_reservation,
            b"asset/revoked-state",
            b"retained",
            false,
            1,
        );
        store
            .commit_reserved_state_with_policy(&policy, &state_reservation, &state, &state_sealed)
            .expect("commit State");
        state_transfer = StateTransferId::new(state.envelope_id());

        let record_reservation = store
            .reserve_record_with_policy(&policy, first_identity, &state_topic(), &state_scope())
            .expect("Record reservation");
        let (record, record_sealed, _) = reserved_record(
            &mut services.first,
            &mut services.reader,
            &record_reservation,
            b"asset/revoked-record",
            b"retained",
            false,
            1,
        );
        store
            .commit_reserved_record_with_policy(
                &policy,
                &record_reservation,
                &record,
                &record_sealed,
            )
            .expect("commit Record");
        record_transfer = RecordTransferId::new(record.envelope_id());
        let state_projection = store
            .state_sender_inventory_with_policy(&policy)
            .expect("State sender projection");
        assert_eq!(state_projection.len(), 1);
        assert_eq!(state_projection[0].transfer_id(), state_transfer);
        assert_eq!(state_projection[0].publisher(), first_identity);
        assert_eq!(state_projection[0].exact_len(), state_sealed.len() as u64);
        state_fingerprint = state_projection[0].metadata_fingerprint();
        let record_projection = store
            .record_sender_inventory_with_policy(&policy)
            .expect("Record sender projection");
        assert_eq!(record_projection.len(), 1);
        assert_eq!(record_projection[0].transfer_id(), record_transfer);
        assert_eq!(record_projection[0].publisher(), first_identity);
        assert_eq!(record_projection[0].exact_len(), record_sealed.len() as u64);
        record_fingerprint = record_projection[0].metadata_fingerprint();
        let (stored_state, exact_state_projection) = store
            .retained_state_source_with_policy(&policy, state_transfer)
            .expect("read exact retained State")
            .expect("exact retained State source");
        assert_eq!(stored_state.transfer_id, state_transfer);
        assert_eq!(exact_state_projection.transfer_id(), state_transfer);
        assert_eq!(
            exact_state_projection.metadata_fingerprint(),
            state_fingerprint
        );
        let (stored_record, exact_record_projection) = store
            .retained_record_source_with_policy(&policy, record_transfer)
            .expect("read exact retained Record")
            .expect("exact retained Record source");
        assert_eq!(stored_record.transfer_id, record_transfer);
        assert_eq!(exact_record_projection.transfer_id(), record_transfer);
        assert_eq!(
            exact_record_projection.metadata_fingerprint(),
            record_fingerprint
        );
        let mut state_visits = 0usize;
        assert_eq!(
            store
                .visit_retained_state_sources_with_policy::<StoreError, _>(
                    &policy,
                    |stored, projection| {
                        state_visits += 1;
                        assert_eq!(stored.transfer_id, state_transfer);
                        assert_eq!(projection.metadata_fingerprint(), state_fingerprint);
                        Ok(())
                    },
                )
                .expect("visit retained State"),
            1
        );
        assert_eq!(state_visits, 1);
        let mut record_visits = 0usize;
        assert_eq!(
            store
                .visit_retained_record_sources_with_policy::<StoreError, _>(
                    &policy,
                    |stored, projection| {
                        record_visits += 1;
                        assert_eq!(stored.transfer_id, record_transfer);
                        assert_eq!(projection.metadata_fingerprint(), record_fingerprint);
                        Ok(())
                    },
                )
                .expect("visit retained Record"),
            1
        );
        assert_eq!(record_visits, 1);
        assert_eq!(
            store
                .active_state_inventory_with_policy(&policy)
                .expect("active State inventory")
                .len(),
            1
        );
        assert_eq!(
            store
                .active_record_inventory_with_policy(&policy)
                .expect("active Record inventory")
                .len(),
            1
        );

        let sealed_control = services
            .authority_signer
            .seal_chained_revocation_control(first_identity, 1, 1, None)
            .expect("seal publisher revocation");
        let verified_control = services
            .reader
            .verify_control(&sealed_control)
            .expect("verify publisher revocation");
        assert!(matches!(
            store
                .ingest_verified_control(&verified_control, &sealed_control)
                .expect("apply publisher revocation"),
            ControlOutcome::Applied { .. }
        ));
        let revoked_policy = store.control_policy_snapshot().expect("revoked policy");
        assert_eq!(
            store
                .state_inventory_with_policy(&revoked_policy)
                .expect("retained State inventory")
                .len(),
            1
        );
        assert_eq!(
            store
                .record_inventory_with_policy(&revoked_policy)
                .expect("retained Record inventory")
                .len(),
            1
        );
        assert!(
            store
                .active_state_inventory_with_policy(&revoked_policy)
                .expect("filtered State inventory")
                .is_empty()
        );
        assert!(
            store
                .active_record_inventory_with_policy(&revoked_policy)
                .expect("filtered Record inventory")
                .is_empty()
        );
        assert_eq!(
            store
                .visit_retained_state_sources_with_policy::<StoreError, _>(
                    &revoked_policy,
                    |stored, projection| {
                        assert_eq!(stored.transfer_id, state_transfer);
                        assert_eq!(projection.metadata_fingerprint(), state_fingerprint);
                        Ok(())
                    },
                )
                .expect("visit revoked retained State"),
            1
        );
        assert_eq!(
            store
                .visit_retained_record_sources_with_policy::<StoreError, _>(
                    &revoked_policy,
                    |stored, projection| {
                        assert_eq!(stored.transfer_id, record_transfer);
                        assert_eq!(projection.metadata_fingerprint(), record_fingerprint);
                        Ok(())
                    },
                )
                .expect("visit revoked retained Record"),
            1
        );
        assert!(
            store
                .state_sender_projection_with_policy(&revoked_policy, state_transfer)
                .expect("revoked active State projection")
                .is_none()
        );
        assert!(
            store
                .record_sender_projection_with_policy(&revoked_policy, record_transfer)
                .expect("revoked active Record projection")
                .is_none()
        );
        assert!(
            store
                .retained_state_source_with_policy(&revoked_policy, state_transfer)
                .expect("revoked exact retained State")
                .is_some()
        );
        assert!(
            store
                .retained_record_source_with_policy(&revoked_policy, record_transfer)
                .expect("revoked exact retained Record")
                .is_some()
        );
    }

    let reopened = Store::open_for_mission(&file.0, services.authority).expect("reopen store");
    let policy = reopened.control_policy_snapshot().expect("reopened policy");
    assert!(
        reopened
            .active_state_inventory_with_policy(&policy)
            .expect("reopened State inventory")
            .is_empty()
    );
    assert!(
        reopened
            .active_record_inventory_with_policy(&policy)
            .expect("reopened Record inventory")
            .is_empty()
    );
    assert_eq!(
        reopened
            .visit_retained_state_sources_with_policy::<StoreError, _>(
                &policy,
                |stored, projection| {
                    assert_eq!(stored.transfer_id, state_transfer);
                    assert_eq!(projection.metadata_fingerprint(), state_fingerprint);
                    Ok(())
                },
            )
            .expect("reopened retained State visitor"),
        1
    );
    assert_eq!(
        reopened
            .visit_retained_record_sources_with_policy::<StoreError, _>(
                &policy,
                |stored, projection| {
                    assert_eq!(stored.transfer_id, record_transfer);
                    assert_eq!(projection.metadata_fingerprint(), record_fingerprint);
                    Ok(())
                },
            )
            .expect("reopened retained Record visitor"),
        1
    );
    let (stored_state, state_projection) = reopened
        .retained_state_source_with_policy(&policy, state_transfer)
        .expect("reopened exact retained State")
        .expect("reopened retained State source");
    assert_eq!(stored_state.transfer_id, state_transfer);
    assert_eq!(state_projection.metadata_fingerprint(), state_fingerprint);
    let (stored_record, record_projection) = reopened
        .retained_record_source_with_policy(&policy, record_transfer)
        .expect("reopened exact retained Record")
        .expect("reopened retained Record source");
    assert_eq!(stored_record.transfer_id, record_transfer);
    assert_eq!(record_projection.metadata_fingerprint(), record_fingerprint);
}
