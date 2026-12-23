use super::*;

#[test]
fn blob_durable_capacity_gc_finalizes_existing_orphan_and_enables_transfer() {
    // Break caught: contact-safe cleanup must reclaim already-authorized
    // orphan physical data so a durable transfer can proceed, without
    // borrowing lifecycle expiry or manifest-admission authority.
    let root = BlobTestRoot::new("pressure-depot-admission-recovery");
    let mut services = blob_services(0xb6);
    let first_plaintext = vec![0xb6; 512];
    let first_prepared = prepared_blob(&first_plaintext);
    let reserved_limit = 153 + 16 + u64::try_from(first_plaintext.len()).unwrap();
    let store = Store::open_with_limits_and_blob_depot_limits_for_mission(
        &root.database,
        StoreLimits::default(),
        BlobDepotLimits::new(reserved_limit, 1, 1)
            .expect("one active variant, chunk, and file reservation"),
        services.authority,
    )
    .expect("pressure admission-recovery store");
    let first_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &first_prepared,
        &first_plaintext,
        1,
        Priority::Routine,
    );
    let first = commit_blob_proof(&store, &services, &first_proof, b"pressure-admission-first")
        .0
        .blob()
        .clone();
    let recovered = store
        .run_blob_pressure_recovery(
            pressure::BlobCapacityRecoveryDemand::new(
                pressure::BlobCapacityPartition::DepotVariants,
                Priority::Immediate,
                1,
            )
            .unwrap(),
            pressure::BlobPressureRecoveryBudget::new(
                MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS,
                MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES,
                1,
                2,
                1,
            )
            .unwrap(),
            None,
        )
        .expect("recover one depot variant");
    assert!(!recovered.deficit_met());
    assert_eq!(recovered.recovered_units(), 0);
    deletion_manifest_for_test(&store, first.variant_id);

    let second_plaintext = vec![0xb7; 512];
    let second_prepared = prepared_blob(&second_plaintext);
    let error = finish_variant(
        &store,
        &services.publisher,
        &second_prepared,
        &second_plaintext,
        2,
    )
    .expect_err("pending physical deletion retains depot capacity charge");
    assert!(
        error.contains("durable import rows"),
        "unexpected retained-charge error: {error}"
    );
    let progress = store
        .run_durable_blob_capacity_gc_for(
            BlobCapacityGcTarget::Depot,
            BlobMaintenanceBudget::new(64, 16, 128 * 1024 * 1024)
                .expect("physical finalization budget"),
            None,
        )
        .expect("physically finalize pressure deletion");
    assert_eq!(progress.manifests_finalized, 1);
    let second = finish_variant(
        &store,
        &services.publisher,
        &second_prepared,
        &second_plaintext,
        2,
    )
    .expect("physical finalization releases admission capacity");
    assert_ne!(second.id(), first.blob_id);
    let read = store
        .database
        .begin_read()
        .expect("finalized manifest read");
    assert!(
        !deletion::variant_has_deletion_manifest_read(&read, first.variant_id)
            .expect("finalized deletion authority")
    );
}

#[test]
fn blob_pressure_cache_reconciliation_continues_only_the_selected_manifest() {
    // Break caught: the post-cache continuation must not scan the global
    // deletion queue and prove the selected pressure deficit by finalizing
    // an unrelated manifest that sorts first.
    let root = BlobTestRoot::new("pressure-exact-post-cache-continuation");
    let mut services = blob_services(0xb7);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("exact post-cache continuation store");
    let first_plaintext = b"exact continuation candidate one".to_vec();
    let second_plaintext = b"exact continuation candidate two".to_vec();
    let first_prepared = prepared_blob(&first_plaintext);
    let second_prepared = prepared_blob(&second_plaintext);
    let first_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &first_prepared,
        &first_plaintext,
        1,
        Priority::Routine,
    );
    let unrelated = commit_blob_proof(&store, &services, &first_proof, b"pressure-exact-unrelated")
        .0
        .blob()
        .clone();
    let second_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &second_prepared,
        &second_plaintext,
        1,
        Priority::Routine,
    );
    let selected = commit_blob_proof(&store, &services, &second_proof, b"pressure-exact-selected")
        .0
        .blob()
        .clone();
    let selected_shared_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &second_prepared,
        &second_plaintext,
        1,
        Priority::Routine,
    );
    let selected_shared = commit_blob_proof(
        &store,
        &services,
        &selected_shared_proof,
        b"pressure-exact-selected-shared",
    )
    .0
    .blob()
    .clone();
    assert_eq!(selected_shared.variant_id, selected.variant_id);
    assert!(unrelated.variant_id < selected.variant_id);
    let pressure_budget = pressure::BlobPressureRecoveryBudget::new(
        MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS,
        MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES,
        1,
        1,
        1,
    )
    .expect("single-root pressure budget");
    let demand = pressure::BlobCapacityRecoveryDemand::new(
        pressure::BlobCapacityPartition::DepotVariants,
        Priority::Immediate,
        1,
    )
    .expect("one-variant pressure demand");
    let unrelated_recovery = store
        .run_blob_pressure_recovery(demand, pressure_budget, None)
        .expect("admit unrelated deletion manifest");
    assert_eq!(
        unrelated_recovery.evicted_transfer_ids(),
        &[unrelated.transfer_id]
    );
    let admission_error = StoreError::Blob(BlobStoreError::DepotVariantLimitExceeded {
        current: 2,
        limit: 2,
    });
    let selected_recovery = store
        .run_blob_pressure_recovery_after_cleanup(
            &admission_error,
            Priority::Immediate,
            None,
            (0, 1),
            BlobMaintenanceBudget::new(
                MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS + 64,
                2,
                MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES + 128 * 1024 * 1024,
            )
            .expect("pressure plus one-manifest physical budget"),
            None,
        )
        .expect("select exact pressure recovery")
        .expect("typed depot capacity demand");
    let mut evicted = selected_recovery.evicted_transfer_ids().to_vec();
    evicted.sort_unstable();
    let mut expected = vec![selected.transfer_id, selected_shared.transfer_id];
    expected.sort_unstable();
    assert_eq!(evicted, expected);
    deletion_manifest_for_test(&store, unrelated.variant_id);
    deletion_manifest_for_test(&store, selected.variant_id);

    drop(store);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen exact post-cache continuation store");

    let continued = store
        .continue_blob_pressure_recovery_after_cache_reconciliation(selected_recovery)
        .expect("continue the exact selected pressure recovery");
    assert!(continued.deficit_met());
    let read = store
        .database
        .begin_read()
        .expect("continuation manifest read");
    assert!(
        deletion::variant_has_deletion_manifest_read(&read, unrelated.variant_id)
            .expect("unrelated manifest remains")
    );
    assert!(
        !deletion::variant_has_deletion_manifest_read(&read, selected.variant_id)
            .expect("selected manifest finalized")
    );
}

#[test]
fn blob_exact_physical_selection_stops_on_delayed_or_missing_authority() {
    // Break caught: an exact continuation must report no selected work
    // instead of falling through to an unrelated globally-ready manifest.
    let root = BlobTestRoot::new("pressure-exact-authority-boundary");
    let services = blob_services(0xba);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("exact authority-boundary store");
    let first =
        install_unreferenced_variant(&store, &services, b"exact authority first variant", 1, true);
    let second = install_unreferenced_variant(
        &store,
        &services,
        b"exact authority second variant",
        2,
        true,
    );
    store
        .test_admit_blob_deletion_manifest(first)
        .expect("admit first exact authority manifest");
    store
        .test_admit_blob_deletion_manifest(second)
        .expect("admit second exact authority manifest");
    let (unrelated, delayed) = if first < second {
        (first, second)
    } else {
        (second, first)
    };
    let delayed_manifest = deletion_manifest_for_test(&store, delayed);
    let next_retry_turn = {
        let read = store.database.begin_read().expect("read deletion turn");
        read.open_table(deletion::BLOB_DELETION_METADATA)
            .expect("deletion metadata")
            .get(deletion::BLOB_DELETION_MAINTENANCE_TURN)
            .expect("deletion turn lookup")
            .expect("deletion turn")
            .value()
            + 8
    };
    let write = store
        .database
        .begin_write()
        .expect("delay exact authority manifest");
    deletion::set_blob_deletion_phase_for_test(
        &write,
        delayed,
        delayed_manifest.phase,
        deletion::BlobDeletionRetry {
            category: Some(deletion::BlobDeletionFailureCategory::ChunkUnlink),
            attempts: 1,
            next_retry_turn,
        },
    )
    .expect("persist delayed exact authority");
    write.commit().expect("commit delayed exact authority");

    let read = store.database.begin_read().expect("exact selection read");
    assert!(matches!(
        deletion::select_exact_physical_work_read(&read, delayed, None, u64::MAX, u64::MAX,)
            .expect("delayed exact selection"),
        deletion::BlobDeletionSelection::Complete { .. }
    ));
    assert!(matches!(
        deletion::select_physical_work_read(&read, None, u64::MAX, u64::MAX)
            .expect("global unrelated selection"),
        deletion::BlobDeletionSelection::Work(work) if work.manifest.variant_id == unrelated
    ));
    let missing = BlobVariantId::from_bytes([0xff; 32]);
    assert_ne!(missing, first);
    assert_ne!(missing, second);
    assert!(matches!(
        deletion::select_exact_physical_work_read(&read, missing, None, u64::MAX, u64::MAX,)
            .expect("missing exact selection"),
        deletion::BlobDeletionSelection::Complete { .. }
    ));
}

#[test]
fn blob_exact_continuation_does_not_credit_unrelated_release_when_authority_is_missing() {
    // Break caught: disappearance of the selected manifest is not proof
    // that this continuation released capacity. An unrelated manifest may
    // have finalized after the receipt baseline was captured.
    let root = BlobTestRoot::new("pressure-exact-missing-authority-credit");
    let services = blob_services(0xbc);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("exact missing-authority credit store");
    let first = install_unreferenced_variant(
        &store,
        &services,
        b"exact missing authority first variant",
        1,
        true,
    );
    let second = install_unreferenced_variant(
        &store,
        &services,
        b"exact missing authority second variant",
        2,
        true,
    );
    store
        .test_admit_blob_deletion_manifest(first)
        .expect("admit first missing-authority manifest");
    store
        .test_admit_blob_deletion_manifest(second)
        .expect("admit second missing-authority manifest");
    let (unrelated, selected) = if first < second {
        (first, second)
    } else {
        (second, first)
    };
    let receipt_budget = BlobMaintenanceBudget::new(128, 2, 128 * 1024 * 1024)
        .expect("missing-authority receipt budget");
    let demand = pressure::BlobCapacityRecoveryDemand::new(
        pressure::BlobCapacityPartition::DepotVariants,
        Priority::Immediate,
        1,
    )
    .expect("missing-authority demand");
    let recovery = pressure::BlobCapacityRecoveryResult::recovered_with_physical_candidate(
        vec![BlobTransferId::new([0xbc; 32])],
        0,
        demand,
        0,
        0,
        selected,
    )
    .bind_physical_recovery(2, receipt_budget);

    let progress = store
        .run_durable_blob_capacity_gc_for(BlobCapacityGcTarget::Depot, receipt_budget, None)
        .expect("finalize only the unrelated manifest");
    assert_eq!(progress.manifests_finalized, 1);
    let read = store.database.begin_read().expect("manifest state read");
    assert!(
        !deletion::variant_has_deletion_manifest_read(&read, unrelated)
            .expect("unrelated authority finalized")
    );
    assert!(
        deletion::variant_has_deletion_manifest_read(&read, selected)
            .expect("selected authority remains")
    );
    drop(read);

    let write = store
        .database
        .begin_write()
        .expect("remove selected authority");
    {
        let mut manifests = write
            .open_table(deletion::BLOB_DELETION_MANIFESTS)
            .expect("selected authority table");
        assert!(
            manifests
                .remove(selected.as_bytes().as_slice())
                .expect("remove selected authority")
                .is_some()
        );
    }
    write.commit().expect("commit missing selected authority");

    let continued = store
        .continue_blob_pressure_recovery_after_cache_reconciliation(recovery)
        .expect("continue with missing selected authority");
    assert!(!continued.deficit_met());
    assert_eq!(continued.recovered_units(), 0);
}

#[test]
fn blob_exact_pressure_continuation_honors_partial_file_budget() {
    // Break caught: exhausting the selected receipt's file budget must
    // retain both manifests and must not spend the remainder globally.
    let root = BlobTestRoot::new("pressure-exact-partial-budget");
    let mut services = blob_services(0xbb);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("exact partial-budget store");
    let first_plaintext = b"exact continuation candidate one".to_vec();
    let second_plaintext = b"exact continuation candidate two".to_vec();
    let first_prepared = prepared_blob(&first_plaintext);
    let second_prepared = prepared_blob(&second_plaintext);
    let first_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &first_prepared,
        &first_plaintext,
        1,
        Priority::Routine,
    );
    let unrelated = commit_blob_proof(
        &store,
        &services,
        &first_proof,
        b"pressure-partial-unrelated",
    )
    .0
    .blob()
    .clone();
    let second_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &second_prepared,
        &second_plaintext,
        1,
        Priority::Routine,
    );
    let selected = commit_blob_proof(
        &store,
        &services,
        &second_proof,
        b"pressure-partial-selected",
    )
    .0
    .blob()
    .clone();
    assert!(unrelated.variant_id < selected.variant_id);
    let demand = pressure::BlobCapacityRecoveryDemand::new(
        pressure::BlobCapacityPartition::DepotVariants,
        Priority::Immediate,
        1,
    )
    .expect("one-variant partial demand");
    let unrelated_recovery = store
        .run_blob_pressure_recovery(
            demand,
            pressure::BlobPressureRecoveryBudget::new(
                MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS,
                MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES,
                1,
                1,
                1,
            )
            .expect("partial unrelated pressure budget"),
            None,
        )
        .expect("admit partial unrelated manifest");
    assert_eq!(
        unrelated_recovery.evicted_transfer_ids(),
        &[unrelated.transfer_id]
    );
    let recovery = store
        .run_blob_pressure_recovery_after_cleanup(
            &StoreError::Blob(BlobStoreError::DepotVariantLimitExceeded {
                current: 2,
                limit: 2,
            }),
            Priority::Immediate,
            None,
            (0, 1),
            BlobMaintenanceBudget::new(
                MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS + 64,
                1,
                MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES + 128 * 1024 * 1024,
            )
            .expect("one-file exact continuation budget"),
            None,
        )
        .expect("select partial exact recovery")
        .expect("typed partial exact recovery");
    assert_eq!(recovery.evicted_transfer_ids(), &[selected.transfer_id]);
    let continued = store
        .continue_blob_pressure_recovery_after_cache_reconciliation(recovery)
        .expect("run bounded exact continuation");
    assert!(!continued.deficit_met());
    let unrelated_manifest = deletion_manifest_for_test(&store, unrelated.variant_id);
    let selected_manifest = deletion_manifest_for_test(&store, selected.variant_id);
    assert_eq!(unrelated_manifest.totals.deleted, 0);
    assert_eq!(selected_manifest.totals.deleted, 1);
}

#[test]
fn blob_pressure_expected_only_chunks_release_exactly_at_finalization() {
    // Break caught: deletion-owned expected rows have no committed files,
    // but each still occupies one depot chunk slot through finalization.
    let source_root = BlobTestRoot::new("pressure-expected-only-release-source");
    let target_root = BlobTestRoot::new("pressure-expected-only-release-target");
    let mut services = blob_services(0xb8);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("expected-only release source");
    let plaintext = vec![0xb8; SELECTED_BLOB_CHUNK_SIZE as usize + 1];
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof_with_priority(
        &source,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Routine,
    );
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("expected-only release plan");
    let chunk_rows = plan.manifest().chunk_count();
    assert_eq!(chunk_rows, 2);
    let target = Store::open_with_limits_and_blob_depot_limits_for_mission(
        &target_root.database,
        StoreLimits::default(),
        BlobDepotLimits::new(DEFAULT_MAX_BLOB_DEPOT_BYTES, chunk_rows, 2)
            .expect("expected-only release depot limits"),
        services.authority,
    )
    .expect("expected-only release target");
    let policy = target
        .control_policy_snapshot()
        .expect("expected-only release policy");
    let transfer = BlobTransferId::new(proof.blob.envelope_id());
    target
        .stage_verified_blob_source_with_policy(&policy, &proof.blob, &proof.sealed, &plan)
        .expect("stage expected-only release source");
    let variant = proof.completion.variant_id();
    for index in 0..chunk_rows {
        assert!(!target_root.chunk_path(variant, index).exists());
    }
    let before = {
        let read = target
            .database
            .begin_read()
            .expect("read active chunk usage");
        depot::depot_admission_usage_read(&read).expect("active chunk usage")
    };
    assert_eq!(before.chunks, chunk_rows);

    let recovered = target
        .run_blob_pressure_recovery(
            pressure::BlobCapacityRecoveryDemand::new(
                pressure::BlobCapacityPartition::DepotChunks,
                Priority::Immediate,
                chunk_rows,
            )
            .expect("expected-only chunk demand"),
            pressure::BlobPressureRecoveryBudget::new(
                MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS,
                MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES,
                1,
                1,
                1,
            )
            .expect("expected-only pressure budget"),
            None,
        )
        .expect("retire expected-only source");
    assert_eq!(recovered.evicted_transfer_ids(), &[transfer]);
    assert_eq!(recovered.recovered_units(), 0);
    assert!(!recovered.deficit_met());
    let during = {
        let read = target
            .database
            .begin_read()
            .expect("read deletion-owned chunk usage");
        depot::depot_admission_usage_read(&read).expect("deletion-owned chunk usage")
    };
    assert_eq!(during.chunks, chunk_rows);
    let manifest = deletion_manifest_for_test(&target, variant);
    assert_eq!(manifest.totals.chunks, chunk_rows);
    assert_eq!(manifest.totals.charged_files, 0);

    for _ in 0..chunk_rows + 2 {
        run_physical_deletion_turn(&target);
    }
    let after = {
        let read = target
            .database
            .begin_read()
            .expect("read finalized chunk usage");
        depot::depot_admission_usage_read(&read).expect("finalized chunk usage")
    };
    assert_eq!(before.chunks.checked_sub(after.chunks), Some(chunk_rows));
    let read = target
        .database
        .begin_read()
        .expect("read finalized expected-only manifest");
    assert!(
        !deletion::variant_has_deletion_manifest_read(&read, variant)
            .expect("expected-only manifest finalized")
    );
}

#[test]
fn blob_pressure_expected_only_finalization_failure_retains_chunk_charge() {
    // Break caught: an atomic finalization failure must not make an
    // expected-only deletion row disappear from depot admission usage.
    let source_root = BlobTestRoot::new("pressure-expected-only-fault-source");
    let target_root = BlobTestRoot::new("pressure-expected-only-fault-target");
    let mut services = blob_services(0xb9);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("expected-only fault source");
    let first_plaintext = b"expected-only finalization fault".to_vec();
    let first_prepared = prepared_blob(&first_plaintext);
    let first = prepare_blob_proof_with_priority(
        &source,
        &mut services,
        &first_prepared,
        &first_plaintext,
        1,
        Priority::Routine,
    );
    let first_plan = first
        .blob
        .transfer_plan(&first.manifest_bytes)
        .expect("expected-only fault plan");
    assert_eq!(first_plan.manifest().chunk_count(), 1);
    let target = Store::open_with_limits_and_blob_depot_limits_for_mission(
        &target_root.database,
        StoreLimits::default(),
        BlobDepotLimits::new(DEFAULT_MAX_BLOB_DEPOT_BYTES, 1, 2)
            .expect("expected-only fault depot limits"),
        services.authority,
    )
    .expect("expected-only fault target");
    let policy = target
        .control_policy_snapshot()
        .expect("expected-only fault policy");
    target
        .stage_verified_blob_source_with_policy(&policy, &first.blob, &first.sealed, &first_plan)
        .expect("stage expected-only fault source");
    let first_variant = first.completion.variant_id();
    let retired = target
        .run_blob_pressure_recovery(
            pressure::BlobCapacityRecoveryDemand::new(
                pressure::BlobCapacityPartition::DepotChunks,
                Priority::Immediate,
                1,
            )
            .expect("expected-only fault demand"),
            pressure::BlobPressureRecoveryBudget::new(
                MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS,
                MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES,
                1,
                1,
                1,
            )
            .expect("expected-only fault pressure budget"),
            None,
        )
        .expect("retire expected-only fault source");
    assert_eq!(retired.recovered_units(), 0);
    assert!(!retired.deficit_met());

    run_physical_deletion_turn(&target);
    run_physical_deletion_turn(&target);
    let variant_directory = target_root
        .depot()
        .join(test_hex32(first_variant.as_bytes()));
    assert!(
        !variant_directory.exists(),
        "expected-only directory is durably absent before finalization"
    );
    deletion::set_manifest_finalization_fault_ordinal_for_test(Some(1));
    let failure = run_physical_deletion_turn_result(&target);
    deletion::set_manifest_finalization_fault_ordinal_for_test(None);
    assert!(matches!(
        failure,
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "injected Blob manifest finalization mutation failure"
        )))
    ));
    deletion_manifest_for_test(&target, first_variant);
    let retained = {
        let read = target
            .database
            .begin_read()
            .expect("read failed-finalization chunk usage");
        depot::depot_admission_usage_read(&read).expect("failed-finalization chunk usage")
    };
    assert_eq!(retained.chunks, 1);

    let second_plaintext = b"second expected-only source".to_vec();
    let second_prepared = prepared_blob(&second_plaintext);
    let second = prepare_blob_proof_with_priority(
        &source,
        &mut services,
        &second_prepared,
        &second_plaintext,
        1,
        Priority::Immediate,
    );
    let second_plan = second
        .blob
        .transfer_plan(&second.manifest_bytes)
        .expect("second expected-only plan");
    let error = target
        .stage_verified_blob_source_with_policy(&policy, &second.blob, &second.sealed, &second_plan)
        .expect_err("failed finalization retains the only chunk slot");
    assert!(
        matches!(
            error,
            StoreError::Blob(BlobStoreError::DepotChunkLimitExceeded {
                current: 1,
                limit: 1,
            })
        ),
        "unexpected retained-charge error: {error:?}"
    );
}

#[test]
fn blob_pressure_does_not_skip_an_over_budget_highest_ranked_unit() {
    // Break caught: substituting a cheaper lower-ranked publication would
    // violate deterministic global-first selection under bounded work.
    let root = BlobTestRoot::new("pressure-no-skip-over-budget");
    let mut services = blob_services(0xb5);
    let shared_plaintext = b"oldest shared publication needs two root inspections".to_vec();
    let shared_prepared = prepared_blob(&shared_plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("pressure no-skip store");
    let oldest_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &shared_prepared,
        &shared_plaintext,
        1,
        Priority::Routine,
    );
    let oldest = commit_blob_proof(&store, &services, &oldest_proof, b"pressure-no-skip-oldest")
        .0
        .blob()
        .clone();
    let protected_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &shared_prepared,
        &shared_plaintext,
        1,
        Priority::Immediate,
    );
    let protected = commit_blob_proof(
        &store,
        &services,
        &protected_proof,
        b"pressure-no-skip-shared",
    )
    .0
    .blob()
    .clone();
    assert_eq!(oldest.variant_id, protected.variant_id);
    let lower_plaintext = b"later standalone publication would fit the root budget".to_vec();
    let lower_prepared = prepared_blob(&lower_plaintext);
    let lower_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &lower_prepared,
        &lower_plaintext,
        1,
        Priority::Routine,
    );
    let lower = commit_blob_proof(&store, &services, &lower_proof, b"pressure-no-skip-lower")
        .0
        .blob()
        .clone();
    let before = blob_complete_logical_digest(&store);

    let recovery = store
        .run_blob_pressure_recovery(
            pressure::BlobCapacityRecoveryDemand::new(
                pressure::BlobCapacityPartition::AggregateItems,
                Priority::Immediate,
                1,
            )
            .unwrap(),
            pressure::BlobPressureRecoveryBudget::new(
                MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS,
                MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES,
                1,
                4,
                1,
            )
            .unwrap(),
            None,
        )
        .expect("bounded no-skip pressure attempt");
    assert!(recovery.evicted_transfer_ids().is_empty());
    assert_eq!(
        recovery.rows_examined(),
        4,
        "two selection rows, the selected publication, and root plus-one proof"
    );
    assert_eq!(blob_complete_logical_digest(&store), before);
    assert!(store.get_blob(oldest.transfer_id).unwrap().is_some());
    assert!(store.get_blob(lower.transfer_id).unwrap().is_some());
}

#[test]
fn blob_pressure_whole_variant_rolls_back_when_manifest_rows_do_not_fit() {
    // Hand-derived lower bound: the selected two-chunk final variant needs
    // two active-chunk reads, two removals, two deletion-row inserts, one
    // manifest insert, and twelve accounting-row updates in addition to
    // selection and the publication-retirement unit.
    let root = BlobTestRoot::new("pressure-manifest-row-bound");
    let mut services = blob_services(0xc1);
    let plaintext = vec![0xc1; SELECTED_BLOB_CHUNK_SIZE as usize + 1];
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("manifest row-bound store");
    let proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Routine,
    );
    let stored = commit_blob_proof(&store, &services, &proof, b"manifest-row-bound")
        .0
        .blob()
        .clone();
    let before = blob_complete_logical_digest(&store);

    let byte_limited = store
        .run_blob_pressure_recovery(
            pressure::BlobCapacityRecoveryDemand::new(
                pressure::BlobCapacityPartition::DepotVariants,
                Priority::Immediate,
                1,
            )
            .unwrap(),
            pressure::BlobPressureRecoveryBudget::new(u64::MAX, 200, 1, 1, 1).unwrap(),
            None,
        )
        .expect("bounded byte refusal");
    assert!(byte_limited.evicted_transfer_ids().is_empty());
    assert!(byte_limited.bytes_examined() <= 200);
    assert_eq!(blob_complete_logical_digest(&store), before);

    let recovery = store
        .run_blob_pressure_recovery(
            pressure::BlobCapacityRecoveryDemand::new(
                pressure::BlobCapacityPartition::DepotVariants,
                Priority::Immediate,
                1,
            )
            .unwrap(),
            pressure::BlobPressureRecoveryBudget::new(45, u64::MAX, 1, 1, 1).unwrap(),
            None,
        )
        .expect("bounded manifest refusal");
    assert!(recovery.evicted_transfer_ids().is_empty());
    assert!(recovery.rows_examined() <= 45);
    assert_eq!(blob_complete_logical_digest(&store), before);
    assert!(store.get_blob(stored.transfer_id).unwrap().is_some());
    let read = store.database.begin_read().unwrap();
    assert!(!deletion::variant_has_deletion_manifest_read(&read, stored.variant_id).unwrap());
}

#[test]
fn blob_pressure_operation_plus_one_is_charged_before_atomic_refusal() {
    let root = BlobTestRoot::new("pressure-operation-plus-one");
    let mut services = blob_services(0xc2);
    let plaintext = b"one publication with two operation aliases".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("operation-bound store");
    let proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Routine,
    );
    let stored = commit_blob_proof(&store, &services, &proof, b"pressure-operation-first")
        .0
        .blob()
        .clone();
    let second_key = blob_operation_owner_key(&BlobOperationOwner::new(
        services.publisher.identity(),
        BlobOperationKey::new(b"pressure-operation-second".to_vec()).unwrap(),
    ))
    .unwrap();
    let write = store.database.begin_write().unwrap();
    let encoded = lifecycle::active_operation_record(
        &write,
        &encode_blob_operation_record(BlobOperationRecord {
            transfer_id: stored.transfer_id,
            intent_digest: [0xc2; 32],
        }),
    )
    .unwrap();
    write
        .open_table(BLOB_OPERATIONS)
        .unwrap()
        .insert(second_key.as_slice(), encoded.as_slice())
        .unwrap();
    lifecycle::insert_operation_owner(&write, stored.transfer_id, &second_key).unwrap();
    let mut metadata = write.open_table(METADATA).unwrap();
    let operation_count = metadata.get(BLOB_OPERATION_COUNT).unwrap().unwrap().value();
    let operation_bytes = metadata
        .get(BLOB_OPERATION_TOTAL_BYTES)
        .unwrap()
        .unwrap()
        .value();
    metadata
        .insert(BLOB_OPERATION_COUNT, operation_count + 1)
        .unwrap();
    metadata
        .insert(
            BLOB_OPERATION_TOTAL_BYTES,
            operation_bytes + u64::try_from(second_key.len() + encoded.len()).unwrap(),
        )
        .unwrap();
    drop(metadata);
    write.commit().unwrap();
    let before = blob_complete_logical_digest(&store);

    let recovery = store
        .run_blob_pressure_recovery(
            pressure::BlobCapacityRecoveryDemand::new(
                pressure::BlobCapacityPartition::AggregateItems,
                Priority::Immediate,
                1,
            )
            .unwrap(),
            pressure::BlobPressureRecoveryBudget::new(
                MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS,
                MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES,
                1,
                1,
                1,
            )
            .unwrap(),
            None,
        )
        .expect("operation-budget refusal");
    assert!(recovery.evicted_transfer_ids().is_empty());
    assert!(recovery.rows_examined() > 3);
    assert!(recovery.rows_examined() <= MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS);
    assert_eq!(blob_complete_logical_digest(&store), before);
    assert!(store.get_blob(stored.transfer_id).unwrap().is_some());
}

#[test]
fn blob_pressure_revalidates_new_root_after_ordered_selection() {
    let root = BlobTestRoot::new("pressure-root-race");
    let mut services = blob_services(0xc4);
    let plaintext = b"shared variant gains a protected root after selection".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("root-race store");
    let low_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Routine,
    );
    let low = commit_blob_proof(&store, &services, &low_proof, b"pressure-root-race-low")
        .0
        .blob()
        .clone();
    let demand = pressure::BlobCapacityRecoveryDemand::new(
        pressure::BlobCapacityPartition::DepotVariants,
        Priority::Immediate,
        1,
    )
    .unwrap();
    let budget = pressure::BlobPressureRecoveryBudget::new(
        MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS * 2,
        MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES * 2,
        2,
        4,
        1,
    )
    .unwrap();
    let read = store.database.begin_read().unwrap();
    let selection = pressure::select_pressure_candidate_read(&read, demand, budget).unwrap();
    drop(read);
    assert_eq!(
        selection.candidate(),
        Some(pressure::PressureCandidate::Variant(low.variant_id))
    );

    let protected_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Immediate,
    );
    let protected = commit_blob_proof(
        &store,
        &services,
        &protected_proof,
        b"pressure-root-race-protected",
    )
    .0
    .blob()
    .clone();
    assert_eq!(protected.variant_id, low.variant_id);
    let before = blob_complete_logical_digest(&store);
    assert_blob_schema_invariant(
        &store
            .run_blob_variant_pressure_recovery(
                low.variant_id,
                demand,
                budget,
                selection,
                None,
                BlobContactEligibility::AllVisible,
            )
            .expect_err("new protected root invalidates stale selection"),
    );
    assert_eq!(blob_complete_logical_digest(&store), before);
    assert!(store.get_blob(low.transfer_id).unwrap().is_some());
    assert!(store.get_blob(protected.transfer_id).unwrap().is_some());
}

#[test]
fn blob_real_admission_reports_item_before_byte_and_preserves_acceptance_order() {
    let root = BlobTestRoot::new("pressure-real-first-partition");
    let mut services = blob_services(0xc3);
    let first_plaintext = b"first valid admission fills both tight dimensions".to_vec();
    let first_prepared = prepared_blob(&first_plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("first-partition seed store");
    publish_blob(
        &store,
        &mut services,
        &first_prepared,
        &first_plaintext,
        1,
        b"pressure-first-partition-seed",
    );
    let second_plaintext = b"second valid admission exceeds items and bytes".to_vec();
    let second_prepared = prepared_blob(&second_plaintext);
    let second = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &second_prepared,
        &second_plaintext,
        1,
        Priority::Immediate,
    );
    let usage = store.aggregate_usage().unwrap();
    let (_, byte_reserve) = custody::custody_emergency_reserve(StoreLimits::default());
    let marker_before = store.blob_stats().unwrap().last_acceptance_marker;
    drop(store);

    let limits = StoreLimits::new(
        MAX_CONTROL_ITEMS + CUSTODY_EMERGENCY_ITEM_RESERVE + 2,
        usage.payload_bytes.checked_add(byte_reserve).unwrap(),
    )
    .unwrap();
    let tight = Store::open_with_limits_for_mission(&root.database, limits, services.authority)
        .expect("simultaneously tight admission store");
    let second_completion = tight
        .blob_depot()
        .and_then(|mut depot| depot.completed_blob(&second.blob, &second.manifest_bytes))
        .expect("rebind rejected completion to reopened store");
    let operation = BlobOperationKey::new(b"pressure-first-partition-rejected".to_vec())
        .expect("rejected operation key");
    let intent = BlobPublicationIntent::new(
        services.publisher.identity(),
        blob_topic(),
        blob_scope(),
        second.blob.header().priority,
        second.blob.blob_id(),
    )
    .expect("rejected publication intent");
    let request = BlobOperationRequest::new(&operation, &intent);
    let rejected = tight
        .commit_reserved_blob_once_with_policy(
            &second.policy,
            &request,
            &second.reservation,
            &second.blob,
            &second.sealed,
            &second_completion,
        )
        .expect_err("simultaneous item/byte rejection");
    assert!(
        matches!(
            rejected,
            StoreError::ItemLimitExceeded {
                current: 2,
                limit: 2,
            }
        ),
        "unexpected simultaneous rejection: {rejected:?}"
    );
    assert_eq!(
        tight.blob_stats().unwrap().last_acceptance_marker,
        marker_before
    );
    let demand = pressure::capacity_recovery_demand(
        &rejected,
        pressure::BlobCapacityRecoveryContext::new(Priority::Immediate),
    )
    .unwrap()
    .expect("actual capacity rejection maps to pressure demand");
    assert_eq!(
        demand.partition(),
        pressure::BlobCapacityPartition::AggregateItems
    );
    assert_eq!(demand.deficit(), 1);
}
