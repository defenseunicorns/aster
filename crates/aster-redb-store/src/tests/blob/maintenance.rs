use super::*;

fn maintenance_cursor_charge_for_test(
    store: &Store,
    class: lifecycle::BlobMaintenanceClass,
) -> (u64, u64) {
    let read = store
        .database
        .begin_read()
        .expect("maintenance cursor charge read");
    let cursors = read
        .open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
        .expect("maintenance cursor charge table");
    let bytes = [0, class.cursor_key()]
        .into_iter()
        .map(|key| {
            let value = cursors
                .get(key)
                .expect("maintenance cursor charge lookup")
                .expect("maintenance cursor charge row");
            u64::try_from(std::mem::size_of::<u8>() + value.value().len())
                .expect("maintenance cursor charge bytes")
        })
        .sum();
    (2, bytes)
}

#[test]
fn blob_open_audit_rejects_missing_root_reverse_edges_and_dangling_operations() {
    let publication_root = BlobTestRoot::new("manifest-audit-missing-publication-reference");
    let mut publication_services = blob_services(0xd0);
    let publication_store =
        Store::open_for_mission(&publication_root.database, publication_services.authority)
            .expect("missing-publication-reference store");
    let publication_plaintext = b"publication reverse edge".to_vec();
    let publication_prepared = prepared_blob(&publication_plaintext);
    let (publication, _, _) = publish_blob(
        &publication_store,
        &mut publication_services,
        &publication_prepared,
        &publication_plaintext,
        1,
        b"missing-publication-reference",
    );
    let write = publication_store
        .database
        .begin_write()
        .expect("remove publication reverse edge");
    lifecycle::remove_variant_reference(
        &write,
        publication.variant_id,
        lifecycle::VariantReferenceOwner::Publication,
        publication.transfer_id,
    )
    .expect("remove publication reverse edge");
    write
        .commit()
        .expect("commit missing publication reverse edge");
    drop(publication_store);
    assert!(matches!(
        Store::open_for_mission(&publication_root.database, publication_services.authority,),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(_)))
    ));

    let pending_source_root = BlobTestRoot::new("manifest-audit-pending-source");
    let pending_root = BlobTestRoot::new("manifest-audit-missing-pending-reference");
    let mut pending_services = blob_services(0xd1);
    let pending_source =
        Store::open_for_mission(&pending_source_root.database, pending_services.authority)
            .expect("pending audit source");
    let pending_store = Store::open_for_mission(&pending_root.database, pending_services.authority)
        .expect("missing-pending-reference store");
    let transfer = stage_pending_source_for_maintenance(
        &pending_source,
        &pending_store,
        &mut pending_services,
        b"pending reverse edge",
        1,
        false,
    );
    let variant = pending_store
        .pending_blob_source(transfer)
        .expect("pending reverse-edge lookup")
        .expect("pending reverse-edge row")
        .variant_id;
    let write = pending_store
        .database
        .begin_write()
        .expect("remove pending reverse edge");
    lifecycle::remove_variant_reference(
        &write,
        variant,
        lifecycle::VariantReferenceOwner::PendingSource,
        transfer,
    )
    .expect("remove pending reverse edge");
    write.commit().expect("commit missing pending reverse edge");
    drop(pending_store);
    assert!(matches!(
        Store::open_for_mission(&pending_root.database, pending_services.authority),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(_)))
    ));

    let operation_root = BlobTestRoot::new("manifest-audit-dangling-operation");
    let mut operation_services = blob_services(0xd2);
    let operation_store =
        Store::open_for_mission(&operation_root.database, operation_services.authority)
            .expect("dangling-operation store");
    let operation_plaintext = b"dangling operation".to_vec();
    let operation_prepared = prepared_blob(&operation_plaintext);
    let (_, operation, intent) = publish_blob(
        &operation_store,
        &mut operation_services,
        &operation_prepared,
        &operation_plaintext,
        1,
        b"dangling-operation",
    );
    let encoded = encode_blob_operation_record(BlobOperationRecord {
        transfer_id: BlobTransferId::new([0xd2; 32]),
        intent_digest: intent.digest(),
    });
    let write = operation_store
        .database
        .begin_write()
        .expect("dangling operation write");
    let operation_storage_key = blob_operation_owner_key(&BlobOperationOwner::new(
        intent.publisher(),
        operation.clone(),
    ))
    .expect("operation owner key");
    write
        .open_table(BLOB_OPERATIONS)
        .expect("operations")
        .insert(operation_storage_key.as_slice(), encoded.as_slice())
        .expect("replace with dangling operation");
    write.commit().expect("commit dangling operation");
    drop(operation_store);
    assert!(matches!(
        Store::open_for_mission(&operation_root.database, operation_services.authority),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(_)))
    ));
}

#[derive(Clone, Copy, Debug)]
enum MaintenancePublicationCorruption {
    LineageOwnerBinding,
    ReplaySourceLength,
    ReplaySourceDigest,
    ConflictingAcceptedDot,
    LaggingPublisherHighWater,
    MissingCausalFrontier,
}

fn corrupt_maintenance_publication(
    store: &Store,
    publication: &StoredBlob,
    corruption: MaintenancePublicationCorruption,
) {
    match corruption {
        MaintenancePublicationCorruption::ConflictingAcceptedDot => {
            corrupt_blob_causal_point(
                store,
                publication,
                BlobCausalPointCorruption::ConflictingAcceptedDot,
            );
            return;
        }
        MaintenancePublicationCorruption::LaggingPublisherHighWater => {
            corrupt_blob_causal_point(
                store,
                publication,
                BlobCausalPointCorruption::LaggingPublisherHighWater,
            );
            return;
        }
        MaintenancePublicationCorruption::MissingCausalFrontier => {
            corrupt_blob_causal_point(
                store,
                publication,
                BlobCausalPointCorruption::MissingFrontier,
            );
            return;
        }
        _ => {}
    }

    let write = store
        .database
        .begin_write()
        .expect("maintenance evidence corruption transaction");
    match corruption {
        MaintenancePublicationCorruption::LineageOwnerBinding => {
            let key = publication.variant_id.as_bytes().as_slice();
            let mut encoded = write
                .open_table(lifecycle::BLOB_LINEAGE_FENCES)
                .expect("lineage fences")
                .get(key)
                .expect("lineage lookup")
                .expect("lineage fence")
                .value()
                .to_vec();
            assert_eq!(encoded.len(), 65);
            encoded[33] ^= 1;
            write
                .open_table(lifecycle::BLOB_LINEAGE_FENCES)
                .expect("lineage fences")
                .insert(key, encoded.as_slice())
                .expect("corrupt lineage owner binding");
        }
        MaintenancePublicationCorruption::ReplaySourceLength
        | MaintenancePublicationCorruption::ReplaySourceDigest => {
            let key = accepted_dot_key(publication.header.stamp.dot);
            let mut encoded = write
                .open_table(lifecycle::BLOB_REPLAY_FENCES)
                .expect("replay fences")
                .get(key.as_slice())
                .expect("replay lookup")
                .expect("replay fence")
                .value()
                .to_vec();
            assert_eq!(encoded.len(), 145);
            let offset = match corruption {
                MaintenancePublicationCorruption::ReplaySourceLength => 112,
                MaintenancePublicationCorruption::ReplaySourceDigest => 113,
                _ => unreachable!(),
            };
            encoded[offset] ^= 1;
            write
                .open_table(lifecycle::BLOB_REPLAY_FENCES)
                .expect("replay fences")
                .insert(key.as_slice(), encoded.as_slice())
                .expect("corrupt replay evidence");
        }
        MaintenancePublicationCorruption::ConflictingAcceptedDot
        | MaintenancePublicationCorruption::LaggingPublisherHighWater
        | MaintenancePublicationCorruption::MissingCausalFrontier => unreachable!(),
    }
    write
        .commit()
        .expect("commit maintenance evidence corruption");
}

#[test]
fn blob_maintenance_publication_requires_complete_lineage_replay_and_causal_evidence() {
    let mut missed = Vec::new();
    for (index, corruption) in [
        MaintenancePublicationCorruption::LineageOwnerBinding,
        MaintenancePublicationCorruption::ReplaySourceLength,
        MaintenancePublicationCorruption::ReplaySourceDigest,
        MaintenancePublicationCorruption::ConflictingAcceptedDot,
        MaintenancePublicationCorruption::LaggingPublisherHighWater,
        MaintenancePublicationCorruption::MissingCausalFrontier,
    ]
    .into_iter()
    .enumerate()
    {
        let root = BlobTestRoot::new(&format!("maintenance-evidence-{index}"));
        let mut services = blob_services(0x80 + u8::try_from(index).expect("case index"));
        let store = Store::open_for_mission(&root.database, services.authority)
            .expect("maintenance evidence store");
        let plaintext = format!("maintenance exact evidence {index}").into_bytes();
        let prepared = prepared_blob(&plaintext);
        let (publication, _, _) = publish_blob(
            &store,
            &mut services,
            &prepared,
            &plaintext,
            1,
            format!("maintenance-evidence-operation-{index}").as_bytes(),
        );
        corrupt_maintenance_publication(&store, &publication, corruption);
        set_maintenance_next_class(
            &store,
            lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
        );
        let before = blob_current_admission_digest(&store);
        match store.run_blob_maintenance_turn(maintenance_budget(64)) {
            Err(error) => {
                assert_blob_schema_invariant(&error);
                assert_eq!(
                    blob_current_admission_digest(&store),
                    before,
                    "{corruption:?} advanced a cursor before rejecting corruption"
                );
            }
            Ok(_) => missed.push(format!("{corruption:?}")),
        }
    }
    assert!(
        missed.is_empty(),
        "maintenance accepted incomplete authority: {missed:?}"
    );
}

#[test]
fn blob_maintenance_budgets_and_round_robin_are_bounded_and_fair() {
    // Break caught: a nonempty early class, or an empty later class, must
    // not reset the durable scheduler and starve another class.
    let root = BlobTestRoot::new("maintenance-bounds-fairness");
    let source_root = BlobTestRoot::new("maintenance-bounds-source");
    let mut services = blob_services(0x41);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("maintenance fairness store");
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("maintenance fairness source");
    for index in 0..8u8 {
        let plaintext = vec![0x40 | index; 192 + usize::from(index)];
        let prepared = prepared_blob(&plaintext);
        publish_blob(
            &store,
            &mut services,
            &prepared,
            &plaintext,
            1,
            format!("maintenance-fairness-{index}").as_bytes(),
        );
        publish_blob(
            &source,
            &mut services,
            &prepared,
            &plaintext,
            1,
            format!("maintenance-fairness-source-{index}").as_bytes(),
        );
    }
    for index in 0..2u8 {
        stage_pending_source_for_maintenance(
            &source,
            &store,
            &mut services,
            &vec![0x70 | index; 320 + usize::from(index)],
            1,
            false,
        );
    }
    for index in 0..2u8 {
        install_unreferenced_variant(
            &store,
            &services,
            &vec![0x20 | index; 256 + usize::from(index)],
            1,
            index == 1,
        );
    }
    synchronize_blob_policy_for_maintenance_test(&store);
    let exact_rows = {
        let read = store
            .database
            .begin_read()
            .expect("maintenance fairness identity read");
        let referenced = read
            .open_table(lifecycle::BLOB_VARIANT_REFERENCES)
            .expect("maintenance fairness references")
            .len()
            .expect("maintenance fairness reference count");
        assert_eq!(referenced, 10);
        // The complete import page owns import+lineage+reference for each
        // referenced variant and import+lineage for both unreferenced
        // variants. Exact short-unit rollback is covered by the dedicated
        // import-evidence and manifest-plan budget tests below.
        referenced
            .checked_mul(3)
            .and_then(|rows| rows.checked_add(2 * 2))
            .expect("maintenance fairness row bound")
    };
    assert_eq!(exact_rows, 34);
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
    );

    let budget = maintenance_budget(exact_rows);
    let mut selected = Vec::new();
    let mut rows = Vec::new();
    let mut first_class_more = 0;
    for _ in 0..12 {
        let progress = store
            .run_blob_maintenance_turn(budget)
            .expect("bounded maintenance turn");
        assert!(progress.rows_examined <= budget.rows);
        assert!(progress.files_examined <= budget.files);
        assert!(progress.bytes_examined <= budget.bytes);
        if progress.class == lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources {
            first_class_more += usize::from(progress.class_has_more_work);
        }
        selected.push(progress.class);
        rows.push(progress.rows_examined);
    }
    assert_eq!(
        selected,
        lifecycle::BlobMaintenanceClass::ALL
            .into_iter()
            .cycle()
            .take(12)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        first_class_more, 2,
        "continuous first-class rows must not prevent later-class turns"
    );
    assert_eq!(rows, [14, 10, 34, 34, 18, 2, 14, 10, 34, 34, 18, 1]);
}

#[test]
fn blob_gc_persists_fair_cursor_across_bounded_pages() {
    // Break caught: startup must not reconstruct scheduling at the first
    // precedence class after a clean restart.
    let budget = maintenance_budget(2);
    for stop_after in 0..lifecycle::BlobMaintenanceClass::ALL.len() {
        let actual_root = BlobTestRoot::new(&format!("maintenance-restart-{stop_after}"));
        let uninterrupted_root =
            BlobTestRoot::new(&format!("maintenance-uninterrupted-{stop_after}"));
        let services = blob_services(0x50 + u8::try_from(stop_after).expect("small class"));
        let actual = Store::open_for_mission(&actual_root.database, services.authority)
            .expect("restart actual store");
        let uninterrupted =
            Store::open_for_mission(&uninterrupted_root.database, services.authority)
                .expect("restart uninterrupted store");
        for _ in 0..stop_after {
            actual
                .run_blob_maintenance_turn(budget)
                .expect("advance restart store");
            uninterrupted
                .run_blob_maintenance_turn(budget)
                .expect("advance uninterrupted store");
        }
        drop(actual);
        let reopened = Store::open_for_mission(&actual_root.database, services.authority)
            .expect("reopen maintenance store");
        assert_eq!(
            reopened
                .run_blob_maintenance_turn(budget)
                .expect("restarted next turn")
                .class,
            uninterrupted
                .run_blob_maintenance_turn(budget)
                .expect("uninterrupted next turn")
                .class,
            "restart after class {stop_after} changed the next class"
        );
    }
}

#[test]
fn blob_maintenance_removed_cursor_row_resumes_exclusively_and_wraps() {
    // Break caught: a cursor key names a lexicographic position, not a
    // foreign-key requirement on the row that happened to occupy it.
    let root = BlobTestRoot::new("maintenance-removed-cursor-row");
    let mut services = blob_services(0x5a);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("removed-cursor store");
    for key in [b"cursor-a".as_slice(), b"cursor-b", b"cursor-c"] {
        let plaintext = key.to_vec();
        let prepared = prepared_blob(&plaintext);
        publish_blob(&store, &mut services, &prepared, &plaintext, 1, key);
    }
    synchronize_blob_policy_for_maintenance_test(&store);
    let operation_storage_key = |operation: &[u8]| {
        blob_operation_owner_key(&BlobOperationOwner::new(
            services.publisher.identity(),
            BlobOperationKey::new(operation.to_vec()).expect("cursor operation key"),
        ))
        .expect("cursor operation owner key")
    };
    let cursor_a = operation_storage_key(b"cursor-a");
    let cursor_b = operation_storage_key(b"cursor-b");
    let cursor_c = operation_storage_key(b"cursor-c");
    {
        let write = store
            .database
            .begin_write()
            .expect("remove cursor operation");
        let removed = write
            .open_table(BLOB_OPERATIONS)
            .expect("Blob operations")
            .remove(cursor_b.as_slice())
            .expect("remove cursor operation row")
            .expect("cursor operation exists")
            .value()
            .to_vec();
        let mut metadata = write.open_table(METADATA).expect("store metadata");
        metadata
            .insert(BLOB_OPERATION_COUNT, 2)
            .expect("decrement operation rows");
        let bytes = metadata
            .get(BLOB_OPERATION_TOTAL_BYTES)
            .expect("operation bytes")
            .expect("operation bytes exist")
            .value();
        metadata
            .insert(
                BLOB_OPERATION_TOTAL_BYTES,
                bytes
                    - u64::try_from(cursor_b.len() + removed.len())
                        .expect("removed operation size"),
            )
            .expect("decrement operation bytes");
        drop(metadata);
        let mut cursors = write
            .open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
            .expect("maintenance cursors");
        cursors
            .insert(0, [1, 5].as_slice())
            .expect("select operation class");
        cursors
            .insert(5, maintenance_cursor_value(Some(&cursor_b)).as_slice())
            .expect("position removed-row cursor");
        drop(cursors);
        write.commit().expect("commit removed cursor row");
    }

    let progress = store
        .run_blob_maintenance_turn(maintenance_budget(4))
        .expect("resume strictly after removed row");
    assert_eq!(
        progress.class,
        lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords
    );
    assert!(progress.class_has_more_work);
    let read = store.database.begin_read().expect("read advanced cursor");
    assert_eq!(
        read.open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
            .expect("maintenance cursors")
            .get(5)
            .expect("operation cursor")
            .expect("operation cursor exists")
            .value(),
        maintenance_cursor_value(Some(&cursor_c))
    );
    drop(read);

    for _ in 0..5 {
        store
            .run_blob_maintenance_turn(maintenance_budget(4))
            .expect("rotate to operation class");
    }
    let wrapped = store
        .run_blob_maintenance_turn(maintenance_budget(4))
        .expect("wrap operation cursor");
    assert_eq!(
        wrapped.class,
        lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords
    );
    let read = store.database.begin_read().expect("read wrapped cursor");
    assert_eq!(
        read.open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
            .expect("maintenance cursors")
            .get(5)
            .expect("operation cursor")
            .expect("operation cursor exists")
            .value(),
        maintenance_cursor_value(Some(&cursor_a))
    );
}

#[test]
fn blob_maintenance_carrier_evidence_is_charged_before_cursor_advance() {
    // Break caught: selecting a carrier prefix must not clone and decode
    // its pending-source evidence outside the reported row/byte budget.
    let root = BlobTestRoot::new("maintenance-carrier-evidence-budget");
    let source_root = BlobTestRoot::new("maintenance-carrier-evidence-source");
    let mut services = blob_services(0x5c);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("carrier evidence target");
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("carrier evidence source");
    let transfer = stage_pending_source_for_maintenance(
        &source,
        &store,
        &mut services,
        &vec![0x5d; SELECTED_BLOB_CHUNK_SIZE as usize + 29],
        1,
        true,
    );
    synchronize_blob_policy_for_maintenance_test(&store);
    let (carrier_key, carrier_bytes, supporting_bytes) = {
        let read = store.database.begin_read().expect("carrier evidence read");
        let carriers = read
            .open_table(BLOB_CARRIER_PREFIXES)
            .expect("carrier prefixes");
        let (key, value) = carriers
            .iter()
            .expect("carrier rows")
            .next()
            .expect("carrier row exists")
            .expect("carrier row");
        let carrier_bytes =
            maintenance_entry_bytes(key.value(), value.value()).expect("carrier encoded bytes");
        let pending = read
            .open_table(BLOB_PENDING_SOURCES)
            .expect("pending sources");
        let pending = pending
            .get(transfer.as_bytes().as_slice())
            .expect("pending lookup")
            .expect("pending evidence exists");
        let pending_bytes = maintenance_entry_bytes(transfer.as_bytes(), pending.value())
            .expect("pending encoded bytes");
        let pending_record =
            decode_pending_blob_source(pending.value()).expect("pending evidence record");
        let variant = pending_record.metadata.variant_id;
        let imports = read.open_table(BLOB_IMPORTS).expect("depot imports");
        let import = imports
            .get(variant.as_bytes().as_slice())
            .expect("import lookup")
            .expect("import evidence exists");
        let import_bytes = maintenance_entry_bytes(variant.as_bytes(), import.value())
            .expect("import encoded bytes");
        let lineages = read
            .open_table(lifecycle::BLOB_LINEAGE_FENCES)
            .expect("lineage fences");
        let lineage = lineages
            .get(variant.as_bytes().as_slice())
            .expect("lineage lookup")
            .expect("lineage evidence exists");
        let lineage_bytes = maintenance_entry_bytes(variant.as_bytes(), lineage.value())
            .expect("lineage encoded bytes");
        let mut reference_key = Vec::with_capacity(65);
        reference_key.extend_from_slice(variant.as_bytes());
        reference_key.extend_from_slice(&lifecycle::VariantReferenceOwner::PendingSource.encode());
        reference_key.extend_from_slice(transfer.as_bytes());
        let references = read
            .open_table(lifecycle::BLOB_VARIANT_REFERENCES)
            .expect("variant references");
        let reference = references
            .get(reference_key.as_slice())
            .expect("reference lookup")
            .expect("reference evidence exists");
        let reference_bytes = maintenance_entry_bytes(&reference_key, reference.value())
            .expect("reference encoded bytes");
        (
            key.value().to_vec(),
            carrier_bytes,
            pending_bytes + import_bytes + lineage_bytes + reference_bytes,
        )
    };
    let mut after_pending = vec![MAINTENANCE_PRIMARY_SOURCE_TAG];
    after_pending.extend_from_slice(transfer.as_bytes());
    let encoded_after_pending = maintenance_cursor_value(Some(&after_pending));
    set_maintenance_cursor(
        &store,
        lifecycle::BlobMaintenanceClass::InvalidPendingWork,
        Some(&after_pending),
    );
    let (cursor_rows, cursor_bytes) = maintenance_cursor_charge_for_test(
        &store,
        lifecycle::BlobMaintenanceClass::InvalidPendingWork,
    );
    let exact_rows = 5 + cursor_rows;
    let exact_bytes = carrier_bytes + supporting_bytes + cursor_bytes;

    {
        let write = store
            .database
            .begin_write()
            .expect("carrier exact charge transaction");
        let page = bounded_composite_maintenance_page(
            &write,
            BLOB_PENDING_SOURCES,
            MaintenanceRowKind::Pending,
            BLOB_CARRIER_PREFIXES,
            MaintenanceRowKind::Carrier,
            Some(&after_pending),
            BlobMaintenanceBudget::new(u64::MAX, 1, u64::MAX)
                .expect("unbounded carrier charge budget"),
        )
        .expect("carrier exact evidence page");
        let mut charge = MaintenanceCharge {
            budget: BlobMaintenanceBudget::new(u64::MAX, 1, u64::MAX)
                .expect("unbounded carrier charge budget"),
            rows: page.rows_examined,
            bytes: page.bytes,
            identities: page.identities,
        };
        assert!(
            lifecycle::charge_maintenance_cursor_write(
                &write,
                lifecycle::BlobMaintenanceClass::InvalidPendingWork,
                &mut charge,
            )
            .expect("charge exact carrier cursor")
        );
        assert_eq!((charge.rows, charge.bytes), (exact_rows, exact_bytes));
    }

    for budget in [
        BlobMaintenanceBudget::new(exact_rows - 1, 1, u64::MAX).expect("row-limited budget"),
        BlobMaintenanceBudget::new(exact_rows, 1, exact_bytes - 1).expect("byte-limited budget"),
    ] {
        set_maintenance_cursor(
            &store,
            lifecycle::BlobMaintenanceClass::InvalidPendingWork,
            Some(&after_pending),
        );
        let progress = store
            .run_blob_maintenance_turn(budget)
            .expect("insufficient carrier evidence budget is ordinary progress");
        assert_eq!(
            progress.class,
            lifecycle::BlobMaintenanceClass::InvalidPendingWork
        );
        assert!(progress.rows_examined <= budget.rows());
        assert!(progress.bytes_examined <= budget.bytes());
        assert!(progress.class_has_more_work);
        let read = store.database.begin_read().expect("read retained cursor");
        assert_eq!(
            read.open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
                .expect("maintenance cursors")
                .get(2)
                .expect("invalid-pending cursor")
                .expect("invalid-pending cursor exists")
                .value(),
            encoded_after_pending,
            "insufficient supporting evidence must not advance the page"
        );
    }

    set_maintenance_cursor(
        &store,
        lifecycle::BlobMaintenanceClass::InvalidPendingWork,
        Some(&after_pending),
    );
    let admitted = store
        .run_blob_maintenance_turn(
            BlobMaintenanceBudget::new(exact_rows, 1, exact_bytes)
                .expect("exact carrier evidence budget"),
        )
        .expect("exact carrier evidence budget admits the row");
    assert_eq!(admitted.rows_examined, exact_rows);
    assert_eq!(
        admitted.bytes_examined, exact_bytes,
        "progress charges carrier authority and both dispatcher cursor identities"
    );
    assert!(admitted.class_has_more_work);
    let mut expected_position = vec![MAINTENANCE_SECONDARY_SOURCE_TAG];
    expected_position.extend_from_slice(&carrier_key);
    let read = store.database.begin_read().expect("read advanced cursor");
    let cursors = read
        .open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
        .expect("maintenance cursors");
    assert_eq!(
        cursors
            .get(2)
            .expect("invalid-pending cursor")
            .expect("invalid-pending cursor exists")
            .value(),
        maintenance_cursor_value(Some(&expected_position)),
        "the precharged cursor budget reserves bounded progress at the carrier"
    );
    assert_eq!(
        cursors
            .get(0)
            .expect("next-class cursor")
            .expect("next-class cursor exists")
            .value(),
        [
            1,
            lifecycle::BlobMaintenanceClass::UnreferencedLocalImportStaging.cursor_key()
        ],
        "bounded source progress still advances six-class fairness"
    );
}

#[test]
fn blob_maintenance_publication_evidence_obeys_exact_row_and_byte_budgets() {
    // One selected publication needs eleven independent support rows. A
    // turn may report a partial evidence scan, but cannot validate or move
    // the publication cursor until the complete set fits.
    let root = BlobTestRoot::new("maintenance-publication-evidence-budget");
    let mut services = blob_services(0x68);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("publication evidence store");
    let plaintext = vec![0x69; SELECTED_BLOB_CHUNK_SIZE as usize + 41];
    let prepared = prepared_blob(&plaintext);
    let (publication, _, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"maintenance-publication-evidence-budget",
    );
    synchronize_blob_policy_for_maintenance_test(&store);

    let exact_bytes = {
        let read = store
            .database
            .begin_read()
            .expect("publication evidence read");
        macro_rules! bytes_entry {
            ($definition:expr, $key:expr) => {{
                let key: &[u8] = $key;
                let table = read.open_table($definition).expect("evidence table");
                let value = table
                    .get(key)
                    .expect("evidence lookup")
                    .expect("evidence row");
                maintenance_entry_bytes(key, value.value()).expect("evidence bytes")
            }};
        }
        macro_rules! u64_entry {
            ($definition:expr, $key:expr) => {{
                let key: &[u8] = $key;
                read.open_table($definition)
                    .expect("u64 evidence table")
                    .get(key)
                    .expect("u64 evidence lookup")
                    .expect("u64 evidence row");
                u64::try_from(key.len() + std::mem::size_of::<u64>()).expect("u64 evidence bytes")
            }};
        }
        let transfer = publication.transfer_id.as_bytes().as_slice();
        let variant = publication.variant_id.as_bytes().as_slice();
        let dot_key = accepted_dot_key(publication.header.stamp.dot);
        let frontier_key = causal_frontier_key(
            &publication.header.topic,
            &publication.header.scope,
            publication.header.stamp.dot.publisher,
        )
        .expect("frontier key");
        let content_key = blob_content_key(
            &publication.header.topic,
            &publication.header.scope,
            publication.blob_id,
            publication.semantic_id,
        )
        .expect("content key");
        let mut reference_key = Vec::with_capacity(65);
        reference_key.extend_from_slice(variant);
        reference_key.extend_from_slice(&lifecycle::VariantReferenceOwner::Publication.encode());
        reference_key.extend_from_slice(transfer);
        bytes_entry!(BLOB_PUBLICATIONS, transfer)
            + bytes_entry!(BLOB_IMPORTS, variant)
            + bytes_entry!(lifecycle::BLOB_LINEAGE_FENCES, variant)
            + bytes_entry!(lifecycle::BLOB_VARIANT_REFERENCES, &reference_key)
            + bytes_entry!(BLOB_BYTES, transfer)
            + u64_entry!(BLOB_ACCEPTANCE_MARKERS, transfer)
            + bytes_entry!(BLOB_SEMANTIC_ITEMS, publication.semantic_id.as_bytes())
            + bytes_entry!(BLOB_CONTENT_INDEX, &content_key)
            + bytes_entry!(lifecycle::BLOB_REPLAY_FENCES, &dot_key)
            + bytes_entry!(ACCEPTED_DOTS, &dot_key)
            + u64_entry!(
                PUBLISHER_HIGH_WATER,
                &publication.header.stamp.dot.publisher
            )
            + u64_entry!(CAUSAL_FRONTIER, &frontier_key)
    };
    let unset_cursor = maintenance_cursor_value(None);
    set_maintenance_cursor(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
        None,
    );
    let (cursor_rows, cursor_bytes) = maintenance_cursor_charge_for_test(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
    );
    let exact_rows = 12 + cursor_rows;
    let exact_bytes = exact_bytes + cursor_bytes;
    for budget in [
        BlobMaintenanceBudget::new(exact_rows - 1, 1, exact_bytes).expect("one-row-short budget"),
        BlobMaintenanceBudget::new(exact_rows, 1, exact_bytes - 1).expect("one-byte-short budget"),
    ] {
        set_maintenance_cursor(
            &store,
            lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
            None,
        );
        let progress = store
            .run_blob_maintenance_turn(budget)
            .expect("partial publication evidence is ordinary progress");
        assert!(progress.rows_examined <= budget.rows());
        assert!(progress.bytes_examined <= budget.bytes());
        assert!(progress.class_has_more_work);
        let read = store
            .database
            .begin_read()
            .expect("retained publication cursor");
        assert_eq!(
            read.open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
                .expect("maintenance cursors")
                .get(1)
                .expect("publication cursor lookup")
                .expect("publication cursor")
                .value(),
            unset_cursor,
            "incomplete publication evidence advanced the row cursor"
        );
    }

    set_maintenance_cursor(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
        None,
    );
    let admitted = store
        .run_blob_maintenance_turn(
            BlobMaintenanceBudget::new(exact_rows, 1, exact_bytes)
                .expect("exact publication evidence budget"),
        )
        .expect("exact publication evidence budget admits the row");
    assert_eq!(admitted.rows_examined, exact_rows);
    assert_eq!(admitted.bytes_examined, exact_bytes);
    let mut expected_position = vec![MAINTENANCE_PRIMARY_SOURCE_TAG];
    expected_position.extend_from_slice(publication.transfer_id.as_bytes());
    let read = store
        .database
        .begin_read()
        .expect("advanced publication cursor");
    assert_eq!(
        read.open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
            .expect("maintenance cursors")
            .get(1)
            .expect("publication cursor lookup")
            .expect("publication cursor")
            .value(),
        maintenance_cursor_value(Some(&expected_position))
    );
}

#[test]
fn blob_maintenance_pending_evidence_obeys_budgets_in_both_classes() {
    let root = BlobTestRoot::new("maintenance-pending-evidence-budget");
    let source_root = BlobTestRoot::new("maintenance-pending-evidence-source");
    let mut services = blob_services(0x6b);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("pending evidence target");
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("pending evidence source");
    let transfer = stage_pending_source_for_maintenance(
        &source,
        &store,
        &mut services,
        b"pending evidence uses four durable rows",
        1,
        false,
    );
    synchronize_blob_policy_for_maintenance_test(&store);
    let exact_bytes = {
        let read = store.database.begin_read().expect("pending evidence read");
        let pending = read
            .open_table(BLOB_PENDING_SOURCES)
            .expect("pending table")
            .get_owned(transfer.as_bytes().as_slice())
            .expect("pending lookup")
            .expect("pending row");
        let pending_bytes =
            maintenance_entry_bytes(transfer.as_bytes(), pending.value()).expect("pending bytes");
        let pending_record = decode_pending_blob_source(pending.value()).expect("pending record");
        let variant = pending_record.metadata.variant_id;
        let import = read
            .open_table(BLOB_IMPORTS)
            .expect("imports")
            .get_owned(variant.as_bytes().as_slice())
            .expect("import lookup")
            .expect("import row");
        let lineage = read
            .open_table(lifecycle::BLOB_LINEAGE_FENCES)
            .expect("lineages")
            .get_owned(variant.as_bytes().as_slice())
            .expect("lineage lookup")
            .expect("lineage row");
        let reference_key = variant_reference_key(
            variant,
            lifecycle::VariantReferenceOwner::PendingSource,
            transfer,
        );
        let reference = read
            .open_table(lifecycle::BLOB_VARIANT_REFERENCES)
            .expect("references")
            .get_owned(reference_key.as_slice())
            .expect("reference lookup")
            .expect("reference row");
        pending_bytes
            + maintenance_entry_bytes(variant.as_bytes(), import.value()).expect("import bytes")
            + maintenance_entry_bytes(variant.as_bytes(), lineage.value()).expect("lineage bytes")
            + maintenance_entry_bytes(&reference_key, reference.value()).expect("reference bytes")
    };

    for (class, tag) in [
        (
            lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
            MAINTENANCE_SECONDARY_SOURCE_TAG,
        ),
        (
            lifecycle::BlobMaintenanceClass::InvalidPendingWork,
            MAINTENANCE_PRIMARY_SOURCE_TAG,
        ),
    ] {
        set_maintenance_cursor(&store, class, None);
        let (cursor_rows, cursor_bytes) = maintenance_cursor_charge_for_test(&store, class);
        let exact_rows = 4 + cursor_rows;
        let exact_unit_bytes = exact_bytes + cursor_bytes;
        for budget in [
            BlobMaintenanceBudget::new(exact_rows - 1, 1, exact_unit_bytes)
                .expect("one-row-short pending"),
            BlobMaintenanceBudget::new(exact_rows, 1, exact_unit_bytes - 1)
                .expect("one-byte-short pending"),
        ] {
            set_maintenance_cursor(&store, class, None);
            let progress = store
                .run_blob_maintenance_turn(budget)
                .expect("partial pending evidence progress");
            assert!(progress.rows_examined <= budget.rows());
            assert!(progress.bytes_examined <= budget.bytes());
            assert_eq!(progress.files_examined, 0);
            assert!(progress.class_has_more_work);
            let read = store.database.begin_read().expect("pending cursor read");
            assert_eq!(
                read.open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
                    .expect("maintenance cursors")
                    .get(class.cursor_key())
                    .expect("pending cursor lookup")
                    .expect("pending cursor")
                    .value(),
                maintenance_cursor_value(None)
            );
        }

        set_maintenance_cursor(&store, class, None);
        let progress = store
            .run_blob_maintenance_turn(
                BlobMaintenanceBudget::new(exact_rows, 1, exact_unit_bytes)
                    .expect("exact pending evidence"),
            )
            .expect("exact pending evidence progress");
        assert_eq!(progress.rows_examined, exact_rows);
        assert_eq!(progress.bytes_examined, exact_unit_bytes);
        assert_eq!(progress.files_examined, 0);
        let mut expected_position = vec![tag];
        expected_position.extend_from_slice(transfer.as_bytes());
        let read = store
            .database
            .begin_read()
            .expect("advanced pending cursor");
        assert_eq!(
            read.open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
                .expect("maintenance cursors")
                .get(class.cursor_key())
                .expect("pending cursor lookup")
                .expect("pending cursor")
                .value(),
            maintenance_cursor_value(Some(&expected_position))
        );
    }
}

#[test]
fn blob_maintenance_import_evidence_obeys_budgets_with_and_without_references() {
    for (index, class, referenced, finalized) in [
        (
            0u8,
            lifecycle::BlobMaintenanceClass::UnreferencedLocalImportStaging,
            false,
            false,
        ),
        (
            1,
            lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
            false,
            true,
        ),
        (
            2,
            lifecycle::BlobMaintenanceClass::UnreferencedLocalImportStaging,
            true,
            true,
        ),
        (
            3,
            lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
            true,
            true,
        ),
    ] {
        let root = BlobTestRoot::new(&format!("maintenance-import-evidence-{index}"));
        let mut services = blob_services(0x90 + index);
        let store = Store::open_for_mission(&root.database, services.authority)
            .expect("import evidence store");
        let plaintext = format!("import evidence {index}").into_bytes();
        let (variant, transfer) = if referenced {
            let prepared = prepared_blob(&plaintext);
            let (publication, _, _) = publish_blob(
                &store,
                &mut services,
                &prepared,
                &plaintext,
                1,
                format!("import-evidence-operation-{index}").as_bytes(),
            );
            (publication.variant_id, Some(publication.transfer_id))
        } else {
            (
                install_unreferenced_variant(&store, &services, &plaintext, 1, finalized),
                None,
            )
        };
        let (exact_rows, exact_bytes) = {
            let read = store.database.begin_read().expect("import evidence read");
            let import = read
                .open_table(BLOB_IMPORTS)
                .expect("imports")
                .get_owned(variant.as_bytes().as_slice())
                .expect("import lookup")
                .expect("import row");
            let lineage = read
                .open_table(lifecycle::BLOB_LINEAGE_FENCES)
                .expect("lineages")
                .get_owned(variant.as_bytes().as_slice())
                .expect("lineage lookup")
                .expect("lineage row");
            let mut bytes = maintenance_entry_bytes(variant.as_bytes(), import.value())
                .expect("import bytes")
                + maintenance_entry_bytes(variant.as_bytes(), lineage.value())
                    .expect("lineage bytes");
            let rows = if let Some(transfer) = transfer {
                let key = variant_reference_key(
                    variant,
                    lifecycle::VariantReferenceOwner::Publication,
                    transfer,
                );
                let reference = read
                    .open_table(lifecycle::BLOB_VARIANT_REFERENCES)
                    .expect("references")
                    .get_owned(key.as_slice())
                    .expect("reference lookup")
                    .expect("reference row");
                bytes += maintenance_entry_bytes(&key, reference.value()).expect("reference bytes");
                3
            } else {
                2
            };
            (rows, bytes)
        };

        for budget in [
            BlobMaintenanceBudget::new(exact_rows - 1, 1, exact_bytes)
                .expect("one-row-short import"),
            BlobMaintenanceBudget::new(exact_rows, 1, exact_bytes - 1)
                .expect("one-byte-short import"),
        ] {
            set_maintenance_cursor(&store, class, None);
            let progress = store
                .run_blob_maintenance_turn(budget)
                .expect("partial import evidence progress");
            assert!(progress.rows_examined <= budget.rows());
            assert!(progress.bytes_examined <= budget.bytes());
            assert_eq!(progress.files_examined, 0);
            assert!(progress.candidates.is_empty());
            let read = store.database.begin_read().expect("import cursor read");
            assert_eq!(
                read.open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
                    .expect("maintenance cursors")
                    .get(class.cursor_key())
                    .expect("import cursor lookup")
                    .expect("import cursor")
                    .value(),
                maintenance_cursor_value(None)
            );
        }

        set_maintenance_cursor(&store, class, None);
        let progress = store
            .run_blob_maintenance_turn(
                BlobMaintenanceBudget::new(exact_rows, 1, exact_bytes)
                    .expect("exact import evidence"),
            )
            .expect("exact import evidence progress");
        assert_eq!(progress.rows_examined, exact_rows);
        assert_eq!(progress.bytes_examined, exact_bytes);
        assert_eq!(progress.files_examined, 0);
        let read = store
            .database
            .begin_read()
            .expect("exact import cursor read");
        let cursor = read
            .open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
            .expect("maintenance cursors")
            .get_owned(class.cursor_key())
            .expect("import cursor lookup")
            .expect("import cursor");
        if referenced {
            assert!(progress.candidates.is_empty());
            assert_eq!(
                cursor.value(),
                maintenance_cursor_value(Some(variant.as_bytes()))
            );
        } else {
            assert_eq!(progress.candidates.len(), 1);
            assert!(!progress.awaiting_later_handler);
            assert_eq!(
                cursor.value(),
                maintenance_cursor_value(Some(variant.as_bytes()))
            );
            assert!(
                deletion::variant_has_deletion_manifest_read(&read, variant)
                    .expect("admitted manifest lookup")
            );
        }
    }
}

#[test]
fn blob_maintenance_operation_evidence_obeys_exact_row_and_byte_budgets() {
    let root = BlobTestRoot::new("maintenance-operation-evidence-budget");
    let mut services = blob_services(0x95);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("operation evidence store");
    let plaintext = b"operation evidence publication".to_vec();
    let prepared = prepared_blob(&plaintext);
    let (publication, operation, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"maintenance-operation-evidence",
    );
    let operation_storage_key = blob_operation_owner_key(&BlobOperationOwner::new(
        services.publisher.identity(),
        operation,
    ))
    .expect("operation owner key");
    synchronize_blob_policy_for_maintenance_test(&store);
    let exact_bytes = {
        let read = store
            .database
            .begin_read()
            .expect("operation evidence read");
        let operation_value = read
            .open_table(BLOB_OPERATIONS)
            .expect("operations")
            .get_owned(operation_storage_key.as_slice())
            .expect("operation lookup")
            .expect("operation row");
        let publication_value = read
            .open_table(BLOB_PUBLICATIONS)
            .expect("publications")
            .get_owned(publication.transfer_id.as_bytes().as_slice())
            .expect("publication lookup")
            .expect("publication row");
        maintenance_entry_bytes(operation_storage_key.as_slice(), operation_value.value())
            .expect("operation bytes")
            + maintenance_entry_bytes(
                publication.transfer_id.as_bytes(),
                publication_value.value(),
            )
            .expect("publication bytes")
    };
    let class = lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords;
    set_maintenance_cursor(&store, class, None);
    let (cursor_rows, cursor_bytes) = maintenance_cursor_charge_for_test(&store, class);
    let exact_rows = 2 + cursor_rows;
    let exact_bytes = exact_bytes + cursor_bytes;
    for budget in [
        BlobMaintenanceBudget::new(exact_rows - 1, 1, exact_bytes)
            .expect("one-row-short operation"),
        BlobMaintenanceBudget::new(exact_rows, 1, exact_bytes - 1)
            .expect("one-byte-short operation"),
    ] {
        set_maintenance_cursor(&store, class, None);
        let progress = store
            .run_blob_maintenance_turn(budget)
            .expect("partial operation evidence progress");
        assert!(progress.rows_examined <= budget.rows());
        assert!(progress.bytes_examined <= budget.bytes());
        assert_eq!(progress.files_examined, 0);
        assert!(progress.class_has_more_work);
        let read = store.database.begin_read().expect("operation cursor read");
        assert_eq!(
            read.open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
                .expect("maintenance cursors")
                .get(class.cursor_key())
                .expect("operation cursor lookup")
                .expect("operation cursor")
                .value(),
            maintenance_cursor_value(None)
        );
    }

    set_maintenance_cursor(&store, class, None);
    let progress = store
        .run_blob_maintenance_turn(
            BlobMaintenanceBudget::new(exact_rows, 1, exact_bytes)
                .expect("exact operation evidence"),
        )
        .expect("exact operation evidence progress");
    assert_eq!(progress.rows_examined, exact_rows);
    assert_eq!(progress.bytes_examined, exact_bytes);
    assert_eq!(progress.files_examined, 0);
    let read = store
        .database
        .begin_read()
        .expect("advanced operation cursor");
    assert_eq!(
        read.open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
            .expect("maintenance cursors")
            .get(class.cursor_key())
            .expect("operation cursor lookup")
            .expect("operation cursor")
            .value(),
        maintenance_cursor_value(Some(operation_storage_key.as_slice()))
    );
}

#[test]
fn blob_maintenance_wrong_kind_carrier_cursor_fails_turn_and_restart() {
    // Break caught: a composite cursor is typed durable state, not merely
    // a tag plus a byte string of the right length.
    for mode in ["turn", "restart"] {
        let root = BlobTestRoot::new(&format!("maintenance-wrong-kind-cursor-{mode}"));
        let services = blob_services(if mode == "turn" { 0x5e } else { 0x5f });
        let store = Store::open_for_mission(&root.database, services.authority)
            .expect("wrong-kind cursor store");
        let mut position = vec![MAINTENANCE_SECONDARY_SOURCE_TAG];
        position.extend_from_slice(&[0x77; 32]);
        position.extend_from_slice(&[0x01; BLOB_CARRIER_OBJECT_ID_BYTES]);
        set_maintenance_cursor(
            &store,
            lifecycle::BlobMaintenanceClass::InvalidPendingWork,
            Some(&position),
        );
        let before = blob_current_admission_digest(&store);
        if mode == "turn" {
            assert_blob_schema_invariant(
                &store
                    .run_blob_maintenance_turn(maintenance_budget(1))
                    .expect_err("wrong-kind cursor fails the turn"),
            );
            assert_eq!(blob_current_admission_digest(&store), before);
        } else {
            drop(store);
            match Store::open_for_mission(&root.database, services.authority) {
                Ok(_) => panic!("wrong-kind cursor passed startup audit"),
                Err(error) => assert_blob_schema_invariant(&error),
            }
        }
    }
}

#[test]
fn blob_maintenance_malformed_cursors_and_impossible_accounting_fail_closed() {
    // Break caught: damaged durable progress or impossible lifecycle
    // counters must not silently restart scheduling at class one.
    for (label, corrupt) in [("class", 0u8), ("key", 1u8), ("accounting", 2u8)] {
        let root = BlobTestRoot::new(&format!("maintenance-corrupt-{label}"));
        let services = blob_services(0x60 + corrupt);
        let store = Store::open_for_mission(&root.database, services.authority)
            .expect("maintenance corruption store");
        let write = store
            .database
            .begin_write()
            .expect("maintenance corruption transaction");
        match corrupt {
            0 => {
                write
                    .open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
                    .expect("maintenance cursors")
                    .insert(0, [1, 7].as_slice())
                    .expect("corrupt next class");
            }
            1 => {
                let mut cursors = write
                    .open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
                    .expect("maintenance cursors");
                cursors
                    .insert(0, [1, 3].as_slice())
                    .expect("select staging class");
                cursors
                    .insert(3, [1, 1, 0].as_slice())
                    .expect("corrupt staging cursor key");
            }
            2 => {
                write
                    .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
                    .expect("lifecycle metadata")
                    .insert("publication_rows", 1)
                    .expect("corrupt publication accounting");
            }
            _ => unreachable!(),
        }
        write.commit().expect("commit maintenance corruption");
        let before = blob_current_admission_digest(&store);
        assert_blob_schema_invariant(
            &store
                .run_blob_maintenance_turn(maintenance_budget(1))
                .expect_err("maintenance corruption fails closed"),
        );
        assert_eq!(blob_current_admission_digest(&store), before);
    }
}

#[test]
fn blob_maintenance_admits_manifests_without_physical_mutation() {
    // Break caught: metadata admission may move exact chunk authority, but
    // this increment must perform no physical deletion.
    let root = BlobTestRoot::new("maintenance-nondestructive");
    let source_root = BlobTestRoot::new("maintenance-nondestructive-source");
    let mut services = blob_services(0x6a);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("non-destructive maintenance store");
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("non-destructive maintenance source");
    let published_plaintext = vec![0x31; SELECTED_BLOB_CHUNK_SIZE as usize + 17];
    let prepared = prepared_blob(&published_plaintext);
    publish_blob(
        &store,
        &mut services,
        &prepared,
        &published_plaintext,
        1,
        b"maintenance-nondestructive-operation",
    );
    publish_blob(
        &source,
        &mut services,
        &prepared,
        &published_plaintext,
        1,
        b"maintenance-nondestructive-source-operation",
    );
    stage_pending_source_for_maintenance(
        &source,
        &store,
        &mut services,
        &vec![0x42; SELECTED_BLOB_CHUNK_SIZE as usize + 23],
        1,
        true,
    );
    let staging_variant =
        install_unreferenced_variant(&store, &services, b"unreferenced local staging", 1, false);
    let completed_variant = install_unreferenced_variant(
        &store,
        &services,
        b"unreferenced completed variant",
        1,
        true,
    );
    let before_stats = store.blob_stats().expect("maintenance before stats");
    let before_files = depot_file_snapshot(&root.depot());
    let budget = maintenance_budget(64);
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::UnreferencedLocalImportStaging,
    );
    let staging_progress = store
        .run_blob_maintenance_turn(budget)
        .expect("non-destructive staging admission turn");
    assert_eq!(staging_progress.files_examined, 0);
    assert!(!staging_progress.awaiting_later_handler);
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
    );
    let completed_progress = store
        .run_blob_maintenance_turn(budget)
        .expect("non-destructive completed admission turn");
    assert_eq!(completed_progress.files_examined, 0);
    assert!(!completed_progress.awaiting_later_handler);
    assert!(staging_progress.candidates.contains(
        &lifecycle::BlobMaintenanceCandidate::UnreferencedLocalImport { staging_variant }
    ));
    assert!(completed_progress.candidates.contains(
        &lifecycle::BlobMaintenanceCandidate::UnreferencedCompletedVariant {
            variant: completed_variant,
        }
    ));
    assert_eq!(
        store.blob_stats().expect("maintenance after stats"),
        before_stats
    );
    deletion_manifest_for_test(&store, staging_variant);
    deletion_manifest_for_test(&store, completed_variant);
    assert_eq!(depot_file_snapshot(&root.depot()), before_files);
}

#[test]
fn blob_maintenance_structural_contradiction_fails_before_cursor_advance() {
    // Break caught: maintenance must preserve contradictory evidence and
    // leave both class and per-class progress at the failing position.
    let root = BlobTestRoot::new("maintenance-structural-contradiction");
    let mut services = blob_services(0x72);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("maintenance contradiction store");
    let plaintext = b"maintenance contradiction publication".to_vec();
    let prepared = prepared_blob(&plaintext);
    let (stored, _, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"maintenance-contradiction-operation",
    );
    synchronize_blob_policy_for_maintenance_test(&store);
    {
        let write = store
            .database
            .begin_write()
            .expect("contradict maintenance authority");
        let mut key = Vec::with_capacity(65);
        key.extend_from_slice(stored.variant_id.as_bytes());
        key.push(1);
        key.extend_from_slice(stored.transfer_id.as_bytes());
        write
            .open_table(lifecycle::BLOB_VARIANT_REFERENCES)
            .expect("variant references")
            .remove(key.as_slice())
            .expect("remove publication reference")
            .expect("publication reference exists");
        write
            .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
            .expect("lifecycle metadata")
            .insert("reference_rows", 0)
            .expect("adjust reference accounting");
        write.commit().expect("commit maintenance contradiction");
    }
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
    );
    let before = blob_current_admission_digest(&store);
    assert_blob_schema_invariant(
        &store
            .run_blob_maintenance_turn(maintenance_budget(6))
            .expect_err("structural contradiction fails maintenance"),
    );
    assert_eq!(blob_current_admission_digest(&store), before);
}
