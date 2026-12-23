use super::*;

fn blob_manifest_admission_digest(store: &Store) -> [u8; 32] {
    fn field(digest: &mut Sha256, label: &[u8], key: &[u8], value: &[u8]) {
        for bytes in [label, key, value] {
            digest.update(
                u64::try_from(bytes.len())
                    .expect("admission digest field length")
                    .to_be_bytes(),
            );
            digest.update(bytes);
        }
    }

    let read = store.database.begin_read().expect("admission digest read");
    let mut digest = Sha256::new();
    for row in read
        .open_table(deletion::BLOB_DELETION_METADATA)
        .expect("deletion metadata")
        .iter()
        .expect("deletion metadata rows")
    {
        let (key, value) = row.expect("deletion metadata row");
        field(
            &mut digest,
            b"deletion-metadata",
            key.value().as_bytes(),
            &value.value().to_be_bytes(),
        );
    }
    for (label, definition) in [
        (
            b"deletion-manifests".as_slice(),
            deletion::BLOB_DELETION_MANIFESTS,
        ),
        (
            b"deletion-chunks".as_slice(),
            deletion::BLOB_DELETION_CHUNKS,
        ),
        (b"active-imports".as_slice(), BLOB_IMPORTS),
        (b"active-chunks".as_slice(), BLOB_CHUNKS),
        (b"lineage-fences".as_slice(), lifecycle::BLOB_LINEAGE_FENCES),
    ] {
        for row in read
            .open_table(definition)
            .expect("admission byte table")
            .iter()
            .expect("admission byte rows")
        {
            let (key, value) = row.expect("admission byte row");
            field(&mut digest, label, key.value(), value.value());
        }
    }
    for row in read
        .open_table(deletion::BLOB_DELETION_CONTINUITY)
        .expect("deletion continuity")
        .iter()
        .expect("deletion continuity rows")
    {
        let (key, value) = row.expect("deletion continuity row");
        field(
            &mut digest,
            b"deletion-continuity",
            &[key.value()],
            value.value(),
        );
    }
    for row in read
        .open_table(BLOB_DEPOT_METADATA)
        .expect("depot metadata")
        .iter()
        .expect("depot metadata rows")
    {
        let (key, value) = row.expect("depot metadata row");
        field(
            &mut digest,
            b"depot-metadata",
            key.value().as_bytes(),
            &value.value().to_be_bytes(),
        );
    }
    for row in read
        .open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
        .expect("maintenance cursors")
        .iter()
        .expect("maintenance cursor rows")
    {
        let (key, value) = row.expect("maintenance cursor row");
        field(
            &mut digest,
            b"maintenance-cursors",
            &[key.value()],
            value.value(),
        );
    }
    digest.finalize().into()
}

#[test]
fn blob_unreferenced_staging_and_completed_variants_enter_exact_manifests() {
    // Break caught: maintenance must not stop at discovery or admit a
    // different variant than the exact already-unreferenced import.
    for (label, finalized, class) in [
        (
            "staging",
            false,
            lifecycle::BlobMaintenanceClass::UnreferencedLocalImportStaging,
        ),
        (
            "completed",
            true,
            lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
        ),
    ] {
        let root = BlobTestRoot::new(&format!("manifest-admission-{label}"));
        let services = blob_services(if finalized { 0xc2 } else { 0xc1 });
        let store = Store::open_for_mission(&root.database, services.authority)
            .expect("manifest admission store");
        let variant = install_unreferenced_variant(
            &store,
            &services,
            format!("exact unreferenced {label}").as_bytes(),
            1,
            finalized,
        );
        set_maintenance_next_class(&store, class);

        let progress = store
            .run_blob_maintenance_turn(maintenance_budget(16))
            .expect("admit exact unreferenced variant");

        assert_eq!(progress.class, class);
        assert!(!progress.awaiting_later_handler);
        let manifest = deletion_manifest_for_test(&store, variant);
        assert_eq!(manifest.variant_id, variant);
        assert_eq!(manifest.finalized_root.is_some(), finalized);
        let read = store.database.begin_read().expect("read moved authority");
        assert!(
            read.open_table(BLOB_CHUNKS)
                .expect("active chunks")
                .iter()
                .expect("active chunk rows")
                .all(|row| !row
                    .expect("active chunk row")
                    .0
                    .value()
                    .starts_with(variant.as_bytes()))
        );
    }
}

#[test]
fn blob_manifest_admission_preserves_full_charge_and_import_metadata() {
    // Break caught: admission must not release quota, rewrite import
    // evidence, or charge deletion rows a second time.
    let root = BlobTestRoot::new("manifest-admission-accounting");
    let services = blob_services(0xc3);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("manifest accounting store");
    let plaintext = vec![0xc3; SELECTED_BLOB_CHUNK_SIZE as usize + 97];
    let variant = install_unreferenced_variant(&store, &services, &plaintext, 1, true);
    let (before_stats, before_import) = {
        let stats = store.blob_stats().expect("pre-admission Blob stats");
        let read = store.database.begin_read().expect("read original import");
        let import = read
            .open_table(BLOB_IMPORTS)
            .expect("imports")
            .get(variant.as_bytes().as_slice())
            .expect("import lookup")
            .expect("exact import")
            .value()
            .to_vec();
        (stats, import)
    };
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
    );

    store
        .run_blob_maintenance_turn(maintenance_budget(16))
        .expect("admit charged variant");

    assert_eq!(
        store.blob_stats().expect("post-admission Blob stats"),
        before_stats
    );
    let manifest = deletion_manifest_for_test(&store, variant);
    assert_eq!(manifest.original_import, before_import);
    assert_eq!(manifest.totals.charged_variants, 1);
    assert_eq!(manifest.totals.chunks, 2);
    assert_eq!(manifest.totals.charged_files, 2);
    assert_eq!(
        manifest.totals.charged_reserved_bytes,
        before_stats.reserved_file_bytes
    );
    assert_eq!(
        manifest.totals.charged_committed_bytes,
        before_stats.committed_file_bytes
    );
}

#[test]
fn blob_shared_reference_and_active_lease_prevent_manifest_admission() {
    // Break caught: neither a durable typed root nor a process-local exact
    // lease may be retired by maintenance discovery.
    let rooted_root = BlobTestRoot::new("manifest-admission-rooted");
    let mut rooted_services = blob_services(0xc4);
    let rooted = Store::open_for_mission(&rooted_root.database, rooted_services.authority)
        .expect("rooted admission store");
    let rooted_plaintext = b"live rooted completed variant".to_vec();
    let rooted_prepared = prepared_blob(&rooted_plaintext);
    let (publication, _, _) = publish_blob(
        &rooted,
        &mut rooted_services,
        &rooted_prepared,
        &rooted_plaintext,
        1,
        b"rooted-manifest-admission",
    );
    set_maintenance_next_class(
        &rooted,
        lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
    );
    rooted
        .run_blob_maintenance_turn(maintenance_budget(16))
        .expect("skip rooted completed variant");
    let read = rooted.database.begin_read().expect("read rooted result");
    assert!(
        deletion::inspect_blob_deletion_read(&read, Some(rooted.blob_depot_owner_binding))
            .expect("audit rooted result")
            .manifests
            .is_empty()
    );
    assert!(
        rooted
            .get_blob(publication.transfer_id)
            .expect("rooted publication lookup")
            .is_some()
    );
    drop(read);

    let leased_root = BlobTestRoot::new("manifest-admission-leased");
    let mut leased_services = blob_services(0xc5);
    let leased = Store::open_for_mission(&leased_root.database, leased_services.authority)
        .expect("leased admission store");
    let leased_plaintext = b"actively leased completed variant".to_vec();
    let leased_prepared = prepared_blob(&leased_plaintext);
    let proof = prepare_blob_proof(
        &leased,
        &mut leased_services,
        &leased_prepared,
        &leased_plaintext,
        1,
    );
    let variant = proof.completion.variant_id();
    let held = leased
        .blob_depot_for_authenticated_read(&proof.completion)
        .expect("hold exact application read lease");
    set_maintenance_next_class(
        &leased,
        lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
    );
    let before_cursor = blob_maintenance_cursor_rows(&leased);
    let progress = leased
        .run_blob_maintenance_turn(maintenance_budget(16))
        .expect("active operation defers maintenance");
    assert!(progress.awaiting_later_handler);
    assert!(progress.class_has_more_work);
    assert_eq!(blob_maintenance_cursor_rows(&leased), before_cursor);
    let read = leased.database.begin_read().expect("read leased result");
    deletion::require_variant_available_read(&read, variant).expect("lease kept variant available");
    drop(read);
    drop(held);
}

#[test]
fn blob_inactivity_alone_never_makes_a_variant_collectible() {
    // Break caught: repeated maintenance turns must not reinterpret an
    // authenticated pending source as abandoned merely because it is idle.
    let source_root = BlobTestRoot::new("manifest-inactivity-source");
    let target_root = BlobTestRoot::new("manifest-inactivity-target");
    let mut services = blob_services(0xc6);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("inactivity source");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("inactivity target");
    let transfer = stage_pending_source_for_maintenance(
        &source,
        &target,
        &mut services,
        b"valid pending source has no inactivity timeout",
        1,
        false,
    );
    for _ in 0..4 {
        set_maintenance_next_class(
            &target,
            lifecycle::BlobMaintenanceClass::UnreferencedLocalImportStaging,
        );
        target
            .run_blob_maintenance_turn(maintenance_budget(16))
            .expect("idle pending source remains rooted");
    }
    assert!(
        target
            .pending_blob_source(transfer)
            .expect("pending source lookup")
            .is_some()
    );
    let read = target
        .database
        .begin_read()
        .expect("read inactivity result");
    assert!(
        deletion::inspect_blob_deletion_read(&read, Some(target.blob_depot_owner_binding))
            .expect("audit inactivity result")
            .manifests
            .is_empty()
    );
}

#[test]
fn blob_manifest_preserves_expected_only_and_committed_chunk_states() {
    // Break caught: only a committed-file row may authorize unlink;
    // expected-only and digest-only rows must remain exact evidence but be
    // born already DeletedDurable in the manifest.
    let root = BlobTestRoot::new("manifest-admission-chunk-states");
    let services = blob_services(0xc7);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("chunk-state admission store");
    let plaintext = vec![0xc7; (2 * SELECTED_BLOB_CHUNK_SIZE as usize) + 31];
    let prepared = prepared_blob(&plaintext);
    let depot = store.blob_depot().expect("chunk-state depot");
    let mut service = services
        .publisher
        .blob_service_with_store(&blob_scope(), &blob_topic(), 1, depot)
        .expect("chunk-state Blob service");
    let manifest = service
        .install_prepared(&prepared)
        .expect("install digest-only rows");
    service
        .encrypt_some(&mut Cursor::new(&plaintext), &manifest, 1)
        .expect("commit one exact chunk");
    let second =
        &plaintext[SELECTED_BLOB_CHUNK_SIZE as usize..2 * SELECTED_BLOB_CHUNK_SIZE as usize];
    let expected_only = aster_mesh::BlobChunkRecord::from_parts(
        Sha256::digest(second).into(),
        [0x5e; 32],
        SELECTED_BLOB_CHUNK_SIZE,
        SELECTED_BLOB_CHUNK_SIZE + 16,
    )
    .expect("canonical expected-only record");
    drop(service);
    let variant = BlobVariantId::for_content(
        manifest.id(),
        manifest.content_group(),
        manifest.content_epoch(),
    );
    let write = store
        .database
        .begin_write()
        .expect("stage expected-only test row");
    depot::set_expected_chunk_for_test(&write, variant, 1, expected_only)
        .expect("stage expected-only row");
    write.commit().expect("commit expected-only row");
    let (before_stats, original_rows) = {
        let stats = store.blob_stats().expect("mixed-state before stats");
        let read = store
            .database
            .begin_read()
            .expect("read original chunk rows");
        let import = read
            .open_table(BLOB_IMPORTS)
            .expect("mixed-state imports")
            .get(variant.as_bytes().as_slice())
            .expect("mixed-state import lookup")
            .expect("mixed-state import")
            .value()
            .to_vec();
        let chunks = read.open_table(BLOB_CHUNKS).expect("ordinary chunks");
        let rows = chunks
            .iter()
            .expect("ordinary chunk rows")
            .filter_map(|row| {
                let (key, value) = row.expect("ordinary chunk row");
                if !key.value().starts_with(variant.as_bytes()) {
                    return None;
                }
                let index = u64::from_be_bytes(
                    key.value()[32..]
                        .try_into()
                        .expect("mixed-state chunk index"),
                );
                let original = value.value().to_vec();
                let charge = depot::deletion_chunk_projection(&import, index, &original)
                    .expect("mixed-state chunk charge");
                Some((index, original, charge))
            })
            .collect::<Vec<_>>();
        (stats, rows)
    };
    assert_eq!(original_rows.len(), 3);
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::UnreferencedLocalImportStaging,
    );

    store
        .run_blob_maintenance_turn(maintenance_budget(16))
        .expect("admit mixed-state staging");

    let deletion = deletion_manifest_for_test(&store, variant);
    assert_eq!(
        deletion
            .chunks
            .iter()
            .map(|chunk| chunk.original_chunk.clone())
            .collect::<Vec<_>>(),
        original_rows
            .iter()
            .map(|(_, original, _)| original.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(deletion.totals.queued, 1);
    assert_eq!(deletion.totals.deleted, 2);
    assert_eq!(
        deletion
            .chunks
            .iter()
            .map(|chunk| chunk.state)
            .collect::<Vec<_>>(),
        vec![
            deletion::BlobDeletionChunkState::DeleteQueued,
            deletion::BlobDeletionChunkState::DeletedDurable,
            deletion::BlobDeletionChunkState::DeletedDurable,
        ]
    );
    for (chunk, (index, _, charge)) in deletion.chunks.iter().zip(&original_rows) {
        assert_eq!(chunk.index, *index);
        assert_eq!(chunk.charged_reserved_bytes, charge.charged_reserved_bytes);
        assert_eq!(
            chunk.charged_committed_bytes,
            charge.charged_committed_bytes
        );
    }
    assert_eq!(
        deletion.totals.charged_reserved_bytes,
        original_rows
            .iter()
            .map(|(_, _, charge)| charge.charged_reserved_bytes)
            .sum()
    );
    assert_eq!(
        deletion.totals.charged_committed_bytes,
        original_rows
            .iter()
            .map(|(_, _, charge)| charge.charged_committed_bytes)
            .sum()
    );
    assert_eq!(
        store.blob_stats().expect("mixed-state after stats"),
        before_stats
    );
}

#[test]
fn blob_manifest_admission_fault_rolls_back_exact_before_image() {
    // Break caught: every table mutation, including cursor mutation, must
    // remain inside the one admission transaction and reproduce the exact
    // before-image when its ordinal fault fires.
    let control_root = BlobTestRoot::new("manifest-admission-fault-control");
    let mut control_services = blob_services(0xc8);
    let control = Store::open_for_mission(&control_root.database, control_services.authority)
        .expect("fault-control store");
    let plaintext = vec![0xc8; SELECTED_BLOB_CHUNK_SIZE as usize + 9];
    let prepared = prepared_blob(&plaintext);
    prepare_blob_proof(&control, &mut control_services, &prepared, &plaintext, 1);
    set_maintenance_next_class(
        &control,
        lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
    );
    deletion::set_manifest_admission_fault_ordinal_for_test(None);
    control
        .run_blob_maintenance_turn(maintenance_budget(16))
        .expect("successful mutation-count control admission");
    let mutation_count = deletion::manifest_admission_mutations_for_test();
    assert!(
        mutation_count > 2,
        "admission must cover more than cursor writes"
    );

    for ordinal in 1..=mutation_count {
        let root = BlobTestRoot::new(&format!("manifest-admission-fault-{ordinal}"));
        let mut services = blob_services(0xc8);
        let store = Store::open_for_mission(&root.database, services.authority)
            .expect("fault fixture store");
        let prepared = prepared_blob(&plaintext);
        let proof = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 1);
        let variant = proof.completion.variant_id();
        set_maintenance_next_class(
            &store,
            lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
        );
        let before = blob_manifest_admission_digest(&store);
        let before_cursor = blob_maintenance_cursor_rows(&store);
        let before_registry = (
            store.test_blob_lease_entries(),
            store.test_blob_lease_watches(),
            store.test_blob_lease_active(variant),
        );
        deletion::set_manifest_admission_fault_ordinal_for_test(Some(ordinal));
        let result = store.run_blob_maintenance_turn(maintenance_budget(16));
        deletion::set_manifest_admission_fault_ordinal_for_test(None);

        assert!(matches!(
            result,
            Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
                "injected Blob manifest admission mutation failure"
            )))
        ));
        assert_eq!(blob_manifest_admission_digest(&store), before);
        assert_eq!(blob_maintenance_cursor_rows(&store), before_cursor);
        assert_eq!(
            (
                store.test_blob_lease_entries(),
                store.test_blob_lease_watches(),
                store.test_blob_lease_active(variant),
            ),
            before_registry,
            "fault ordinal {ordinal} must restore the production lease registry"
        );
        let read = store
            .database
            .begin_read()
            .expect("fault availability read");
        deletion::require_variant_available_read(&read, variant)
            .expect("failed admission keeps variant available");
        drop(read);
        let authenticated = store
            .blob_depot_for_authenticated_read(&proof.completion)
            .expect("fault rollback permits a fresh authenticated read lease");
        assert_eq!(store.test_blob_lease_active(variant), 1);
        drop(authenticated);
        assert_eq!(
            (
                store.test_blob_lease_entries(),
                store.test_blob_lease_watches(),
                store.test_blob_lease_active(variant),
            ),
            before_registry,
            "fresh authenticated read release restores the registry"
        );
        store
            .run_blob_maintenance_turn(maintenance_budget(16))
            .expect("clean retry admits the exact variant");
        deletion_manifest_for_test(&store, variant);
    }
}

#[test]
fn blob_structural_contradiction_fails_before_cursor_advance() {
    // Break caught: a bounded exact reference is not a root unless its
    // named owner row exists and agrees with the referenced variant.
    let root = BlobTestRoot::new("manifest-admission-contradiction");
    let services = blob_services(0xc9);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("contradiction store");
    let variant = install_unreferenced_variant(
        &store,
        &services,
        b"manifest admission contradiction",
        1,
        true,
    );
    let missing_publication = BlobTransferId::new([0xc9; 32]);
    let write = store.database.begin_write().expect("contradiction write");
    lifecycle::insert_variant_reference(
        &write,
        variant,
        lifecycle::VariantReferenceOwner::Publication,
        missing_publication,
    )
    .expect("insert contradictory exact reference");
    write.commit().expect("commit contradiction");
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
    );
    let before_cursor = blob_maintenance_cursor_rows(&store);

    assert!(matches!(
        store.run_blob_maintenance_turn(maintenance_budget(16)),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "Blob publication reference has no exact publication"
        )))
    ));
    assert_eq!(blob_maintenance_cursor_rows(&store), before_cursor);
    let read = store
        .database
        .begin_read()
        .expect("contradiction result read");
    assert!(
        !deletion::variant_has_deletion_manifest_read(&read, variant).expect("manifest absence")
    );
}

#[test]
fn blob_manifest_admission_rechecks_generation_after_discovery() {
    // Break caught: an acquire/release between the snapshot and the
    // provisional fence changes the exact generation and makes the turn
    // deferred without changing durable authority or cursor state.
    let root = BlobTestRoot::new("manifest-admission-generation");
    let services = blob_services(0xca);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("generation store");
    install_unreferenced_variant(
        &store,
        &services,
        b"manifest admission generation recheck",
        1,
        true,
    );
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
    );
    let before = blob_manifest_admission_digest(&store);
    let before_cursor = blob_maintenance_cursor_rows(&store);
    TEST_BLOB_MANIFEST_ADMISSION_GENERATION_CHURN.set(true);
    let progress = store
        .run_blob_maintenance_turn(maintenance_budget(16))
        .expect("generation change defers maintenance");
    TEST_BLOB_MANIFEST_ADMISSION_GENERATION_CHURN.set(false);

    assert!(progress.awaiting_later_handler);
    assert!(progress.class_has_more_work);
    assert_eq!(blob_manifest_admission_digest(&store), before);
    assert_eq!(blob_maintenance_cursor_rows(&store), before_cursor);
}

#[test]
fn blob_manifest_and_live_reference_is_a_nonadvancing_contradiction() {
    let root = BlobTestRoot::new("manifest-admission-manifest-with-root");
    let mut services = blob_services(0xcb);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("manifest-with-root store");
    let plaintext = b"manifest and live reference contradiction".to_vec();
    let prepared = prepared_blob(&plaintext);
    let (stored, _, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"manifest-with-root",
    );
    let write = store
        .database
        .begin_write()
        .expect("force manifest-with-root fixture");
    deletion::move_finalized_variant_to_manifest_for_test(&write, stored.variant_id)
        .expect("force contradictory manifest");
    write.commit().expect("commit contradictory manifest");
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
    );
    let before_cursor = blob_maintenance_cursor_rows(&store);

    assert!(matches!(
        store.run_blob_maintenance_turn(maintenance_budget(16)),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "Blob deletion manifest has a live variant reference"
        )))
    ));
    assert_eq!(blob_maintenance_cursor_rows(&store), before_cursor);

    let clean_root = BlobTestRoot::new("manifest-admission-manifest-zero-root");
    let clean_services = blob_services(0xcc);
    let clean = Store::open_for_mission(&clean_root.database, clean_services.authority)
        .expect("manifest-zero-root store");
    let clean_variant = install_unreferenced_variant(
        &clean,
        &clean_services,
        b"manifest without live reference",
        1,
        true,
    );
    set_maintenance_next_class(
        &clean,
        lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
    );
    clean
        .run_blob_maintenance_turn(maintenance_budget(16))
        .expect("admit zero-root manifest");
    set_maintenance_cursor(
        &clean,
        lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
        None,
    );
    let progress = clean
        .run_blob_maintenance_turn(maintenance_budget(16))
        .expect("skip already-manifested zero-root import");
    assert!(progress.candidates.is_empty());
    let cursors = blob_maintenance_cursor_rows(&clean);
    assert!(cursors.contains(&(
        lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants.cursor_key(),
        maintenance_cursor_value(Some(clean_variant.as_bytes())),
    )));
}

#[test]
fn blob_manifest_admission_rejects_preexisting_deletion_chunk_authority() {
    let root = BlobTestRoot::new("manifest-admission-existing-deletion-chunk");
    let services = blob_services(0xcd);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("existing deletion-chunk store");
    let variant = install_unreferenced_variant(
        &store,
        &services,
        b"pre-existing deletion chunk authority",
        1,
        true,
    );
    let mut key = Vec::with_capacity(40);
    key.extend_from_slice(variant.as_bytes());
    key.extend_from_slice(&0u64.to_be_bytes());
    let write = store
        .database
        .begin_write()
        .expect("pre-existing deletion chunk write");
    write
        .open_table(deletion::BLOB_DELETION_CHUNKS)
        .expect("deletion chunks")
        .insert(key.as_slice(), [0xff].as_slice())
        .expect("insert pre-existing deletion chunk");
    write
        .open_table(deletion::BLOB_DELETION_METADATA)
        .expect("deletion metadata")
        .insert(deletion::BLOB_DELETION_CHUNK_ROWS, 1)
        .expect("account pre-existing deletion chunk row");
    write.commit().expect("commit pre-existing deletion chunk");
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
    );
    let before = blob_manifest_admission_digest(&store);
    let before_cursor = blob_maintenance_cursor_rows(&store);

    assert!(matches!(
        store.run_blob_maintenance_turn(maintenance_budget(16)),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "Blob manifest admission found pre-existing deletion chunk authority"
        )))
    ));
    assert_eq!(blob_manifest_admission_digest(&store), before);
    assert_eq!(blob_maintenance_cursor_rows(&store), before_cursor);
}

#[test]
fn blob_manifest_admission_reports_typed_counter_overflow() {
    for (name, field, count_overflow) in [
        ("count", deletion::BLOB_DELETION_QUEUED_CHUNKS, true),
        ("bytes", deletion::BLOB_DELETION_MANIFEST_BYTES, false),
    ] {
        let root = BlobTestRoot::new(&format!("manifest-admission-{name}-overflow"));
        let services = blob_services(0xcd);
        let store =
            Store::open_for_mission(&root.database, services.authority).expect("overflow store");
        install_unreferenced_variant(
            &store,
            &services,
            format!("manifest admission {name} overflow").as_bytes(),
            1,
            true,
        );
        let write = store
            .database
            .begin_write()
            .expect("overflow fixture write");
        write
            .open_table(deletion::BLOB_DELETION_METADATA)
            .expect("overflow deletion metadata")
            .insert(field, u64::MAX)
            .expect("set overflowing deletion counter");
        write.commit().expect("commit overflow fixture");
        set_maintenance_next_class(
            &store,
            lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
        );
        let before = blob_manifest_admission_digest(&store);
        let before_cursor = blob_maintenance_cursor_rows(&store);

        let error = store
            .run_blob_maintenance_turn(maintenance_budget(16))
            .expect_err("manifest admission must reject counter overflow");
        assert!(if count_overflow {
            matches!(error, StoreError::ItemCountAccountingOverflow)
        } else {
            matches!(error, StoreError::PayloadByteAccountingOverflow)
        });
        assert_eq!(blob_manifest_admission_digest(&store), before);
        assert_eq!(blob_maintenance_cursor_rows(&store), before_cursor);
    }
}

#[test]
fn blob_production_manifest_admission_reopens_with_durable_fences() {
    let root = BlobTestRoot::new("manifest-admission-production-reopen");
    let mut services = blob_services(0xce);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("production-reopen store");
    let plaintext = vec![0xce; SELECTED_BLOB_CHUNK_SIZE as usize + 23];
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 1);
    let variant = proof.completion.variant_id();
    let before_stats = store.blob_stats().expect("production-reopen before stats");
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
    );
    store
        .run_blob_maintenance_turn(maintenance_budget(16))
        .expect("production admission");
    let committed_cursor = blob_maintenance_cursor_rows(&store);
    let committed_digest = blob_manifest_admission_digest(&store);
    let committed_manifest = deletion_manifest_for_test(&store, variant);
    assert_eq!(store.blob_stats().expect("committed stats"), before_stats);
    drop(store);

    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen audits production manifest");
    assert_eq!(reopened.blob_stats().expect("reopened stats"), before_stats);
    assert_eq!(blob_maintenance_cursor_rows(&reopened), committed_cursor);
    assert_eq!(blob_manifest_admission_digest(&reopened), committed_digest);
    assert_eq!(
        deletion_manifest_for_test(&reopened, variant),
        committed_manifest
    );
    let read = reopened.database.begin_read().expect("durable fence read");
    assert!(matches!(
        deletion::require_variant_available_read(&read, variant),
        Err(StoreError::Blob(BlobStoreError::VariantDeleting))
    ));
    drop(read);
    assert!(matches!(
        reopened.blob_depot_for_authenticated_read(&proof.completion),
        Err(StoreError::Blob(BlobStoreError::CompletionMismatch))
    ));
    // Completion capabilities are deliberately bound to one Store
    // instance. Rebind only the private test copy so this post-reopen
    // assertion reaches the durable deletion fence with an otherwise
    // exact completion.
    let mut reopened_completion = proof.completion.clone();
    reopened_completion.authority = Arc::clone(&reopened.blob_completion_authority);
    reopened_completion.backing_identity = reopened.backing_identity;
    assert!(matches!(
        reopened.blob_depot_for_authenticated_read(&reopened_completion),
        Err(StoreError::Blob(BlobStoreError::VariantDeleting))
    ));
    let write = reopened.database.begin_write().expect("root fence write");
    assert!(matches!(
        lifecycle::insert_variant_reference(
            &write,
            variant,
            lifecycle::VariantReferenceOwner::Publication,
            BlobTransferId::new([0xce; 32]),
        ),
        Err(StoreError::Blob(BlobStoreError::VariantDeleting))
    ));
    drop(write);
    let operation =
        BlobOperationKey::new(b"durable-import-fence".to_vec()).expect("durable import operation");
    let (mut depot, _attempt) = reopened
        .blob_depot_for_local_publish_with_operation(&operation, false)
        .expect("open durable import attempt");
    assert!(matches!(
        CoreBlobStore::begin_blob_with_lineage(
            &mut depot,
            proof.blob.manifest(),
            proof.blob.physical_lineage(),
        ),
        Err(StoreError::Blob(BlobStoreError::VariantDeleting))
    ));
}

#[test]
fn blob_manifest_admission_preflight_is_byte_stable_including_continuity() {
    // Break caught: planning used to call the mutating continuity observer
    // before deciding whether the full admission fit its budget.
    let root = BlobTestRoot::new("manifest-admission-plan-byte-stable");
    let services = blob_services(0xd3);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("plan byte-stability store");
    let variant = install_unreferenced_variant(
        &store,
        &services,
        b"manifest admission retained plan byte stability",
        1,
        true,
    );
    let first_sample = CustodySample {
        clock_id: [0xd3; 16],
        tick_ms: 10,
    };
    let write = store.database.begin_write().expect("seed continuity");
    deletion::observe_blob_deletion_continuity_write(&write, first_sample)
        .expect("seed continuity sample");
    write.commit().expect("commit seeded continuity");
    let before = blob_manifest_admission_digest(&store);

    let write = store.database.begin_write().expect("plan-only transaction");
    let expected_import = write
        .open_table(BLOB_IMPORTS)
        .unwrap()
        .get(variant.as_bytes().as_slice())
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    let expected_lineage = write
        .open_table(lifecycle::BLOB_LINEAGE_FENCES)
        .unwrap()
        .get(variant.as_bytes().as_slice())
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    let mut charge = MaintenanceCharge {
        budget: lifecycle::BlobMaintenanceBudget::new(u64::MAX, 1, u64::MAX).unwrap(),
        rows: 0,
        bytes: 0,
        identities: BTreeMap::new(),
    };
    let plan = deletion::plan_variant_admission_write(
        &write,
        variant,
        &expected_import,
        &expected_lineage,
        store.blob_depot_owner_binding,
        Some(CustodySample {
            clock_id: [0xd3; 16],
            tick_ms: 20,
        }),
        Some(&mut charge),
    )
    .expect("build retained admission plan")
    .expect("variant admits a deletion manifest");
    assert!(charge.rows > 0);
    drop(plan);
    write.commit().expect("commit plan-only transaction");
    assert_eq!(blob_manifest_admission_digest(&store), before);
}

#[test]
fn blob_manifest_admission_apply_uses_only_retained_exact_mutations() {
    // Break caught: applying pressure admission used to perform a second
    // uncharged manifest/chunk discovery pass.
    let root = BlobTestRoot::new("manifest-admission-retained-apply");
    let services = blob_services(0xd4);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("retained apply store");
    let variant = install_unreferenced_variant(
        &store,
        &services,
        &vec![0xd4; SELECTED_BLOB_CHUNK_SIZE as usize + 17],
        1,
        true,
    );
    let write = store
        .database
        .begin_write()
        .expect("retained apply transaction");
    let expected_import = write
        .open_table(BLOB_IMPORTS)
        .unwrap()
        .get(variant.as_bytes().as_slice())
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    let expected_lineage = write
        .open_table(lifecycle::BLOB_LINEAGE_FENCES)
        .unwrap()
        .get(variant.as_bytes().as_slice())
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    let mut charge = MaintenanceCharge {
        budget: lifecycle::BlobMaintenanceBudget::new(u64::MAX, 1, u64::MAX).unwrap(),
        rows: 0,
        bytes: 0,
        identities: BTreeMap::new(),
    };
    let plan = deletion::plan_variant_admission_write(
        &write,
        variant,
        &expected_import,
        &expected_lineage,
        store.blob_depot_owner_binding,
        Some(CustodySample {
            clock_id: [0xd4; 16],
            tick_ms: 11,
        }),
        Some(&mut charge),
    )
    .expect("build retained exact plan")
    .expect("variant admits exact plan");
    deletion::set_manifest_admission_discovery_forbidden_for_test(true);
    deletion::apply_variant_admission_plan_write(&write, plan)
        .expect("apply retained plan without discovery");
    deletion::set_manifest_admission_discovery_forbidden_for_test(false);
    write.commit().expect("commit retained exact plan");

    let committed = deletion_manifest_for_test(&store, variant);
    assert_eq!(committed.totals.chunks, 2);
    drop(store);
    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen retained-plan manifest");
    assert_eq!(deletion_manifest_for_test(&reopened, variant), committed);
}

#[test]
fn blob_manifest_admission_over_budget_plan_does_not_advance_continuity() {
    // Hand-derived one-chunk bound: 22 charged rows reach the existing
    // continuity row but cannot also retain the manifest insertion.
    let root = BlobTestRoot::new("manifest-admission-plan-over-budget");
    let services = blob_services(0xd5);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("over-budget plan store");
    let variant = install_unreferenced_variant(
        &store,
        &services,
        b"one chunk over-budget retained admission plan",
        1,
        true,
    );
    let write = store
        .database
        .begin_write()
        .expect("seed budget continuity");
    deletion::observe_blob_deletion_continuity_write(
        &write,
        CustodySample {
            clock_id: [0xd5; 16],
            tick_ms: 10,
        },
    )
    .unwrap();
    write.commit().unwrap();
    let before = blob_manifest_admission_digest(&store);

    let write = store
        .database
        .begin_write()
        .expect("bounded plan transaction");
    let expected_import = write
        .open_table(BLOB_IMPORTS)
        .unwrap()
        .get(variant.as_bytes().as_slice())
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    let expected_lineage = write
        .open_table(lifecycle::BLOB_LINEAGE_FENCES)
        .unwrap()
        .get(variant.as_bytes().as_slice())
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    let mut charge = MaintenanceCharge {
        budget: lifecycle::BlobMaintenanceBudget::new(22, 1, u64::MAX).unwrap(),
        rows: 0,
        bytes: 0,
        identities: BTreeMap::new(),
    };
    assert!(
        deletion::plan_variant_admission_write(
            &write,
            variant,
            &expected_import,
            &expected_lineage,
            store.blob_depot_owner_binding,
            Some(CustodySample {
                clock_id: [0xd5; 16],
                tick_ms: 20,
            }),
            Some(&mut charge),
        )
        .expect("bounded plan refusal")
        .is_none()
    );
    assert_eq!(charge.rows, 22);
    write.commit().expect("commit refused plan transaction");
    assert_eq!(blob_manifest_admission_digest(&store), before);
}

#[test]
fn blob_manifest_admission_moves_only_one_same_class_variant_per_turn() {
    let root = BlobTestRoot::new("manifest-admission-one-per-turn");
    let services = blob_services(0xcf);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("one-per-turn store");
    let mut variants = [
        install_unreferenced_variant(&store, &services, b"same class first", 1, true),
        install_unreferenced_variant(&store, &services, b"same class second", 1, true),
    ];
    variants.sort_by_key(|variant| *variant.as_bytes());
    let class = lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants;
    set_maintenance_next_class(&store, class);

    let first = store
        .run_blob_maintenance_turn(maintenance_budget(16))
        .expect("first same-class admission");
    assert_eq!(
        first.candidates,
        vec![
            lifecycle::BlobMaintenanceCandidate::UnreferencedCompletedVariant {
                variant: variants[0],
            }
        ]
    );
    let read = store
        .database
        .begin_read()
        .expect("first-turn manifest read");
    let deletion =
        deletion::inspect_blob_deletion_read(&read, Some(store.blob_depot_owner_binding))
            .expect("first-turn deletion audit");
    assert_eq!(deletion.manifests.len(), 1);
    assert!(deletion.manifests.contains_key(&variants[0]));
    drop(read);
    let first_cursors = blob_maintenance_cursor_rows(&store);
    assert!(first_cursors.contains(&(
        class.cursor_key(),
        maintenance_cursor_value(Some(variants[0].as_bytes())),
    )));
    assert!(first_cursors.contains(&(0, vec![1, class.next().cursor_key()],)));

    set_maintenance_next_class(&store, class);
    let second = store
        .run_blob_maintenance_turn(maintenance_budget(16))
        .expect("second same-class admission");
    assert_eq!(
        second.candidates,
        vec![
            lifecycle::BlobMaintenanceCandidate::UnreferencedCompletedVariant {
                variant: variants[1],
            }
        ]
    );
    let read = store
        .database
        .begin_read()
        .expect("second-turn manifest read");
    let deletion =
        deletion::inspect_blob_deletion_read(&read, Some(store.blob_depot_owner_binding))
            .expect("second-turn deletion audit");
    assert_eq!(deletion.manifests.len(), 2);
    assert!(deletion.manifests.contains_key(&variants[1]));
    drop(read);
    let second_cursors = blob_maintenance_cursor_rows(&store);
    assert!(second_cursors.contains(&(
        class.cursor_key(),
        maintenance_cursor_value(Some(variants[1].as_bytes())),
    )));
}
