use super::*;

#[test]
fn blob_pressure_shared_publications_have_hand_derived_summary_and_reopen() {
    let root = BlobTestRoot::new("pressure-shared-publications");
    let mut services = blob_services(0xe4);
    let plaintext = vec![0x64; SELECTED_BLOB_CHUNK_SIZE as usize + 17];
    let prepared = prepared_blob(&plaintext);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("pressure shared store");
    let first_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Routine,
    );
    let first = commit_blob_proof(&store, &services, &first_proof, b"pressure-shared-first")
        .0
        .blob()
        .clone();
    let second_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Immediate,
    );
    let second = commit_blob_proof(&store, &services, &second_proof, b"pressure-shared-second")
        .0
        .blob()
        .clone();
    assert_eq!(first.variant_id, second.variant_id);
    assert_ne!(first.transfer_id, second.transfer_id);
    let expected_order = first.acceptance_marker.min(second.acceptance_marker);
    let read = store.database.begin_read().expect("pressure summary read");
    let summaries = read
        .open_table(pressure::BLOB_PRESSURE_VARIANT_SUMMARIES)
        .expect("pressure summaries");
    assert_eq!(summaries.len().expect("pressure summary count"), 1);
    let encoded = summaries
        .get(first.variant_id.as_bytes().as_slice())
        .expect("read pressure summary")
        .expect("shared pressure summary");
    let summary =
        pressure::decode_variant_summary(encoded.value()).expect("decode shared pressure summary");
    assert_eq!(summary.effective_priority, Priority::Immediate);
    assert_eq!(summary.minimum_root_acceptance_order, expected_order);
    assert_eq!(summary.publication_roots, 2);
    assert_eq!(summary.pending_roots, 0);
    assert!(summary.finalized);
    assert_eq!(
        summary.committed_progress.numerator(),
        plaintext.len() as u64
    );
    assert_eq!(
        summary.committed_progress.denominator(),
        plaintext.len() as u64
    );
    drop(encoded);
    drop(summaries);
    drop(read);
    drop(store);

    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen shared pressure store");
    assert_eq!(
        reopened.blob_inventory().expect("reopened inventory").len(),
        2
    );
}

#[test]
fn blob_pressure_evicts_lower_priority_shared_publication_metadata_only() {
    // Break caught: pressure retirement used to require policy invalidity
    // and could either spare the best candidate or delete shared content.
    let root = BlobTestRoot::new("pressure-shared-metadata-only");
    let mut services = blob_services(0xb1);
    let plaintext = b"shared pressure content remains for the protected root".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("pressure shared metadata store");
    let low_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Routine,
    );
    let (low_outcome, low_operation, low_intent) =
        commit_blob_proof(&store, &services, &low_proof, b"pressure-low-shared");
    let low = low_outcome.blob().clone();
    let high_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Immediate,
    );
    let high = commit_blob_proof(&store, &services, &high_proof, b"pressure-high-shared")
        .0
        .blob()
        .clone();
    assert_eq!(low.variant_id, high.variant_id);
    store
        .run_blob_maintenance_turn(maintenance_budget(1))
        .expect("ordinary cleanup precedes pressure");
    let before_cursors = blob_maintenance_cursor_rows(&store);
    let before_stats = store.blob_stats().expect("before pressure stats");

    let recovery = store
        .run_blob_pressure_recovery(
            pressure::BlobCapacityRecoveryDemand::new(
                pressure::BlobCapacityPartition::AggregateItems,
                Priority::Immediate,
                2,
            )
            .unwrap(),
            pressure::BlobPressureRecoveryBudget::new(
                MAX_BLOB_POLICY_RETIREMENT_ROWS,
                MAX_BLOB_POLICY_RETIREMENT_BYTES,
                2,
                4,
                1,
            )
            .unwrap(),
            None,
        )
        .expect("shared pressure recovery");
    assert_eq!(recovery.evicted_transfer_ids(), &[low.transfer_id]);
    assert_eq!(recovery.recovered_units(), 1);
    assert!(!recovery.deficit_met());
    assert_eq!(blob_maintenance_cursor_rows(&store), before_cursors);
    assert!(matches!(
        store.get_blob(low.transfer_id),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert_eq!(
        store
            .get_blob(high.transfer_id)
            .expect("protected shared publication read")
            .expect("protected shared publication exists")
            .sealed,
        high.sealed
    );
    assert!(matches!(
        store.blob_for_operation_with_policy(
            &store.control_policy_snapshot().expect("pressure policy"),
            &BlobOperationRequest::new(&low_operation, &low_intent),
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    let read = store
        .database
        .begin_read()
        .expect("pressure retirement read");
    let encoded = read
        .open_table(BLOB_PUBLICATIONS)
        .expect("pressure publication table")
        .get_owned(low.transfer_id.as_bytes().as_slice())
        .expect("pressure publication lookup")
        .expect("retired pressure publication");
    assert_eq!(
        lifecycle::publication_retirement(encoded.value())
            .expect("decode pressure retirement")
            .expect("pressure retirement state")
            .0,
        lifecycle::RetirementReason::Evicted
    );
    assert!(
        !deletion::variant_has_deletion_manifest_read(&read, low.variant_id)
            .expect("shared pressure manifest state")
    );
    let dot = low.header.stamp.dot;
    let dot_key = accepted_dot_key(dot);
    assert!(
        read.open_table(ACCEPTED_DOTS)
            .unwrap()
            .get(dot_key.as_slice())
            .unwrap()
            .is_some()
    );
    assert!(
        read.open_table(lifecycle::BLOB_REPLAY_FENCES)
            .unwrap()
            .get(dot_key.as_slice())
            .unwrap()
            .is_some()
    );
    let frontier_key = causal_frontier_key(&low.header.topic, &low.header.scope, dot.publisher)
        .expect("pressure causal-frontier key");
    assert!(
        read.open_table(CAUSAL_FRONTIER)
            .unwrap()
            .get(frontier_key.as_slice())
            .unwrap()
            .is_some()
    );
    drop(encoded);
    drop(read);
    let after_stats = store.blob_stats().expect("after pressure stats");
    assert_eq!(after_stats.lineage_fences, before_stats.lineage_fences);
    assert_eq!(after_stats.replay_fences, before_stats.replay_fences);
    assert_eq!(
        before_stats
            .publications
            .checked_sub(after_stats.publications),
        Some(1)
    );
    assert_eq!(
        after_stats.publication_lifecycle_rows,
        before_stats.publication_lifecycle_rows
    );
}

#[test]
fn blob_pressure_retires_an_expired_finite_candidate_as_expired() {
    // Mutation caught: v5 expiry-first pressure ordering must not convert
    // a provably expired finite root into an eviction tombstone merely
    // because capacity recovery selected the bounded unit.
    let root = BlobTestRoot::new("pressure-expired-finite-reason");
    let mut services = blob_services(0xb7);
    let plaintext = b"shared content keeps pressure expiry metadata-only".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("expired finite pressure store");
    let low_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Routine,
    );
    let (low_outcome, low_operation, _) =
        commit_blob_proof(&store, &services, &low_proof, b"pressure-expired-low");
    let low = low_outcome.blob().clone();
    let high_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Immediate,
    );
    let high = commit_blob_proof(&store, &services, &high_proof, b"pressure-expired-high")
        .0
        .blob()
        .clone();
    assert_eq!(low.variant_id, high.variant_id);
    let checkpoint = CustodySample {
        clock_id: [0xb8; 16],
        tick_ms: 100,
    };
    rewrite_live_blob_as_finite_for_retirement_test(
        &store,
        &low,
        Some(&low_operation),
        100,
        50,
        checkpoint,
    );
    let deadline = CustodySample {
        clock_id: checkpoint.clock_id,
        tick_ms: 150,
    };
    let write = store
        .database
        .begin_write()
        .expect("persist pressure expiry continuity");
    custody::observe_continuity_write(&write, deadline)
        .expect("advance pressure expiry continuity");
    synchronize_blob_policy_generation_write(&write).expect("synchronize pressure expiry policy");
    write.commit().expect("commit pressure expiry continuity");

    let recovery = store
        .run_blob_pressure_recovery(
            pressure::BlobCapacityRecoveryDemand::new(
                pressure::BlobCapacityPartition::AggregateItems,
                Priority::Immediate,
                1,
            )
            .expect("expired finite pressure demand"),
            pressure::BlobPressureRecoveryBudget::new(
                MAX_BLOB_POLICY_RETIREMENT_ROWS,
                MAX_BLOB_POLICY_RETIREMENT_BYTES,
                2,
                4,
                1,
            )
            .expect("expired finite pressure budget"),
            None,
        )
        .expect("recover expired finite pressure root");
    assert_eq!(recovery.evicted_transfer_ids(), &[low.transfer_id]);
    assert!(store.get_blob(high.transfer_id).unwrap().is_some());
    let read = store.database.begin_read().expect("expired pressure read");
    let encoded = read
        .open_table(BLOB_PUBLICATIONS)
        .expect("expired pressure publications")
        .get(low.transfer_id.as_bytes().as_slice())
        .expect("expired pressure lookup")
        .expect("retained expired pressure publication")
        .value()
        .to_vec();
    assert_eq!(
        lifecycle::publication_retirement(&encoded)
            .expect("decode expired pressure retirement")
            .expect("expired pressure retirement exists")
            .0,
        lifecycle::RetirementReason::Expired
    );
    assert!(
        !deletion::variant_has_deletion_manifest_read(&read, low.variant_id)
            .expect("shared expired pressure manifest")
    );
}

#[test]
fn blob_pressure_observes_discontinuous_sample_before_candidate_selection() {
    // Break caught: selecting from a clean clock-A pressure index before
    // observing clock B can retire the A-ranked root as Evicted even though
    // the generation change must first establish a fenced reanchor pass.
    let root = BlobTestRoot::new("pressure-sample-before-selection");
    let mut services = blob_services(0xba);
    let plaintext = b"shared pressure content crosses one clock discontinuity".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("pressure discontinuity store");
    let low_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Routine,
    );
    let (low_outcome, low_operation, _) =
        commit_blob_proof(&store, &services, &low_proof, b"pressure-clock-a-low");
    let low = low_outcome.blob().clone();
    let high_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Immediate,
    );
    let high = commit_blob_proof(&store, &services, &high_proof, b"pressure-clock-a-high")
        .0
        .blob()
        .clone();
    assert_eq!(low.variant_id, high.variant_id);
    let clock_a = CustodySample {
        clock_id: [0xba; 16],
        tick_ms: 100,
    };
    rewrite_live_blob_as_finite_for_retirement_test(
        &store,
        &low,
        Some(&low_operation),
        100,
        50,
        clock_a,
    );
    let clock_b = CustodySample {
        clock_id: [0xbb; 16],
        tick_ms: 1,
    };
    let demand = pressure::BlobCapacityRecoveryDemand::new(
        pressure::BlobCapacityPartition::AggregateItems,
        Priority::Immediate,
        1,
    )
    .expect("pressure discontinuity demand");
    let pressure_budget = |rows, bytes| {
        pressure::BlobPressureRecoveryBudget::new(rows, bytes, 2, 4, 1)
            .expect("pressure discontinuity budget")
    };
    let publication_is_live = |transfer: BlobTransferId| {
        let read = store
            .database
            .begin_read()
            .expect("pressure discontinuity publication read");
        let encoded = read
            .open_table(BLOB_PUBLICATIONS)
            .expect("pressure discontinuity publications")
            .get(transfer.as_bytes().as_slice())
            .expect("pressure discontinuity publication lookup")
            .expect("pressure discontinuity publication exists")
            .value()
            .to_vec();
        lifecycle::publication_retirement(&encoded)
            .expect("decode pressure discontinuity publication")
            .is_none()
    };
    let before_continuity = {
        let read = store
            .database
            .begin_read()
            .expect("clock-A continuity read");
        custody::lower_bound_continuity_read(&read)
            .expect("clock-A continuity")
            .expect("clock-A continuity exists")
    };
    let (sync_rows, sync_bytes) = {
        let write = store
            .database
            .begin_write()
            .expect("pressure sync charge writer");
        custody::observe_continuity_write(&write, clock_b).expect("project clock-B continuity");
        let plan = plan_blob_policy_generation_sync_write(&write)
            .expect("plan pressure discontinuity sync");
        assert!(plan.reset_pressure_reanchor);
        let mut charge = MaintenanceCharge::new(maintenance_budget(u64::MAX), 0, 0);
        assert!(
            charge_blob_policy_generation_sync_write(&write, plan, &mut charge)
                .expect("charge pressure discontinuity sync")
        );
        (charge.rows, charge.bytes)
    };
    assert!(sync_rows > 0 && sync_bytes > 0);
    let before_short = blob_complete_logical_digest(&store);
    for budget in [
        pressure_budget(sync_rows - 1, sync_bytes),
        pressure_budget(sync_rows, sync_bytes - 1),
    ] {
        let short = store
            .run_blob_pressure_recovery(demand, budget, Some(clock_b))
            .expect("bounded pressure sync refusal");
        assert!(short.evicted_transfer_ids().is_empty());
        assert_eq!(blob_complete_logical_digest(&store), before_short);
        let read = store
            .database
            .begin_read()
            .expect("short pressure continuity read");
        assert_eq!(
            custody::lower_bound_continuity_read(&read).expect("short pressure continuity"),
            Some(before_continuity)
        );
    }

    let synchronized = store
        .run_blob_pressure_recovery(
            demand,
            pressure_budget(sync_rows, sync_bytes),
            Some(clock_b),
        )
        .expect("observe and synchronize pressure discontinuity");
    assert!(synchronized.evicted_transfer_ids().is_empty());
    assert!(publication_is_live(low.transfer_id));
    assert!(store.get_blob(high.transfer_id).unwrap().is_some());
    {
        let read = store
            .database
            .begin_read()
            .expect("synchronized pressure read");
        let continuity = custody::lower_bound_continuity_read(&read)
            .expect("synchronized continuity")
            .expect("synchronized continuity exists");
        assert_eq!(continuity.generation, before_continuity.generation + 1);
        assert_eq!(continuity.sample, clock_b);
        let metadata = read
            .open_table(pressure::BLOB_PRESSURE_METADATA)
            .expect("synchronized pressure metadata");
        assert_eq!(
            metadata
                .get("reanchor_target_generation")
                .expect("pressure target read")
                .expect("pressure target exists")
                .value(),
            continuity.generation
        );
        assert_eq!(
            metadata
                .get("reanchor_dirty")
                .expect("pressure dirty read")
                .expect("pressure dirty exists")
                .value(),
            1
        );
    }
    let gated = store
        .run_blob_pressure_recovery(
            demand,
            pressure_budget(
                MAX_BLOB_POLICY_RETIREMENT_ROWS,
                MAX_BLOB_POLICY_RETIREMENT_BYTES,
            ),
            Some(clock_b),
        )
        .expect("dirty pressure remains gated");
    assert!(gated.evicted_transfer_ids().is_empty());
    assert!(publication_is_live(low.transfer_id));

    synchronize_blob_policy_for_maintenance_test(&store);
    let recovered = store
        .run_blob_pressure_recovery(
            demand,
            pressure_budget(
                MAX_BLOB_POLICY_RETIREMENT_ROWS,
                MAX_BLOB_POLICY_RETIREMENT_BYTES,
            ),
            Some(clock_b),
        )
        .expect("same-generation pressure recovery");
    assert_eq!(recovered.evicted_transfer_ids(), &[low.transfer_id]);
    assert!(store.get_blob(high.transfer_id).unwrap().is_some());
}

fn assert_expired_final_publication_pressure_is_lease_independent(
    label: &str,
    partition: pressure::BlobCapacityPartition,
    expected_recovered_units: u64,
) {
    let root = BlobTestRoot::new(label);
    let mut services = blob_services(0xbc);
    let plaintext = format!("{label} finite final pressure root").into_bytes();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("finite final pressure store");
    let proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Routine,
    );
    let (outcome, operation, _) = commit_blob_proof(&store, &services, &proof, label.as_bytes());
    let stored = outcome.blob().clone();
    let checkpoint = CustodySample {
        clock_id: [0xbc; 16],
        tick_ms: 100,
    };
    rewrite_live_blob_as_finite_for_retirement_test(
        &store,
        &stored,
        Some(&operation),
        100,
        50,
        checkpoint,
    );
    let deadline = CustodySample {
        clock_id: checkpoint.clock_id,
        tick_ms: 150,
    };
    {
        let write = store
            .database
            .begin_write()
            .expect("finite final deadline writer");
        custody::observe_continuity_write(&write, deadline).expect("advance finite final deadline");
        synchronize_blob_policy_generation_write(&write).expect("synchronize finite final policy");
        write.commit().expect("commit finite final deadline");
    }
    let lease = store
        .test_acquire_blob_lease(stored.variant_id, lease::BlobLeaseKind::ApplicationPageRead)
        .expect("active finite final publication lease");
    let recovery = store
        .run_blob_pressure_recovery(
            pressure::BlobCapacityRecoveryDemand::new(partition, Priority::Immediate, 1)
                .expect("finite final pressure demand"),
            pressure::BlobPressureRecoveryBudget::new(
                MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS,
                MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES,
                1,
                2,
                0,
            )
            .expect("finite final pressure budget"),
            None,
        )
        .expect("finite final pressure recovery");
    assert_eq!(recovery.evicted_transfer_ids(), &[stored.transfer_id]);
    assert_eq!(recovery.recovered_units(), expected_recovered_units);
    assert_eq!(recovery.deficit_met(), expected_recovered_units >= 1);
    {
        let read = store
            .database
            .begin_read()
            .expect("finite final retirement read");
        let encoded = read
            .open_table(BLOB_PUBLICATIONS)
            .expect("finite final publications")
            .get(stored.transfer_id.as_bytes().as_slice())
            .expect("finite final publication lookup")
            .expect("finite final retained retirement")
            .value()
            .to_vec();
        assert!(matches!(
            lifecycle::publication_retirement(&encoded).expect("decode finite final retirement"),
            Some((lifecycle::RetirementReason::Expired, _, _))
        ));
        assert!(
            !deletion::variant_has_deletion_manifest_read(&read, stored.variant_id)
                .expect("finite final manifest before maintenance")
        );
    }
    drop(lease);
    drop(store);

    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen finite final retirement");
    assert!(matches!(
        reopened.get_blob(stored.transfer_id),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    {
        let read = reopened.database.begin_read().unwrap();
        assert!(
            !deletion::variant_has_deletion_manifest_read(&read, stored.variant_id)
                .expect("reopened finite final manifest before maintenance")
        );
    }
    drive_maintenance_class_until(
        &reopened,
        lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
        Some(deadline),
        |store| {
            let read = store.database.begin_read().expect("later manifest read");
            deletion::variant_has_deletion_manifest_read(&read, stored.variant_id)
                .expect("later manifest state")
        },
    )
    .expect("later finite final manifest admission");
}

#[test]
fn blob_pressure_expired_final_publication_retires_with_active_lease() {
    assert_expired_final_publication_pressure_is_lease_independent(
        "pressure-expired-final-publication",
        pressure::BlobCapacityPartition::AggregateItems,
        1,
    );
}

#[test]
fn blob_pressure_expired_final_variant_retires_with_active_lease() {
    assert_expired_final_publication_pressure_is_lease_independent(
        "pressure-expired-final-variant",
        pressure::BlobCapacityPartition::DepotVariants,
        0,
    );
}

#[test]
fn blob_pressure_expired_final_pending_retires_with_active_lease() {
    let source_root = BlobTestRoot::new("pressure-expired-pending-source");
    let target_root = BlobTestRoot::new("pressure-expired-pending-target");
    let mut services = blob_services(0xbd);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("finite pending source store");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("finite pending target store");
    let checkpoint = CustodySample {
        clock_id: [0xbd; 16],
        tick_ms: 100,
    };
    let continuity = {
        let write = target
            .database
            .begin_write()
            .expect("finite pending continuity writer");
        let continuity = custody::observe_continuity_write(&write, checkpoint)
            .expect("finite pending continuity");
        pressure::synchronize_reanchor_state_write(&write).expect("finite pending pressure target");
        write.commit().expect("commit finite pending continuity");
        continuity
    };
    let plaintext = b"finite pending final root waits for later deletion".to_vec();
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof_with_lifetime(
        &source,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Routine,
        Some(100),
    );
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("finite pending plan");
    let policy = target
        .control_policy_snapshot()
        .expect("finite pending policy");
    let transfer = BlobTransferId::new(proof.blob.envelope_id());
    assert_eq!(
        target
            .stage_verified_blob_source_with_lifetime(
                &policy,
                &proof.blob,
                &proof.sealed,
                &plan,
                Some(VerifiedFiniteBlobAdmission::for_test(
                    proof.blob.envelope_id(),
                    u64::try_from(proof.sealed.len()).expect("finite pending source length"),
                    proof.blob.item_id(),
                    proof.blob.blob_id(),
                    proof.blob.priority(),
                    100,
                    50,
                    checkpoint,
                )),
            )
            .expect("stage finite pending root"),
        BlobSourceStageOutcome::Inserted
    );
    let deadline = CustodySample {
        clock_id: checkpoint.clock_id,
        tick_ms: 150,
    };
    {
        let write = target
            .database
            .begin_write()
            .expect("finite pending deadline writer");
        let observed = custody::observe_continuity_write(&write, deadline)
            .expect("advance finite pending deadline");
        assert_eq!(observed.generation(), continuity.generation());
        synchronize_blob_policy_generation_write(&write)
            .expect("synchronize finite pending policy");
        write.commit().expect("commit finite pending deadline");
    }
    let variant = proof.completion.variant_id();
    let lease = target
        .test_acquire_blob_lease(variant, lease::BlobLeaseKind::ApplicationPageRead)
        .expect("active finite pending lease");
    let recovery = target
        .run_blob_pressure_recovery(
            pressure::BlobCapacityRecoveryDemand::new(
                pressure::BlobCapacityPartition::NetworkStagingRows,
                Priority::Immediate,
                1,
            )
            .expect("finite pending pressure demand"),
            pressure::BlobPressureRecoveryBudget::new(
                MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS,
                MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES,
                1,
                1,
                0,
            )
            .expect("finite pending pressure budget"),
            None,
        )
        .expect("finite pending pressure recovery");
    assert_eq!(recovery.evicted_transfer_ids(), &[transfer]);
    assert_eq!(recovery.recovered_units(), 1);
    assert!(recovery.deficit_met());
    assert!(target.pending_blob_source(transfer).unwrap().is_none());
    {
        let read = target.database.begin_read().unwrap();
        assert!(
            !deletion::variant_has_deletion_manifest_read(&read, variant)
                .expect("finite pending manifest before maintenance")
        );
    }
    drop(lease);
    drop(source);
    drop(target);

    let reopened = Store::open_for_mission(&target_root.database, services.authority)
        .expect("reopen finite pending retirement");
    assert!(reopened.pending_blob_source(transfer).unwrap().is_none());
    {
        let read = reopened.database.begin_read().unwrap();
        assert!(
            !deletion::variant_has_deletion_manifest_read(&read, variant)
                .expect("reopened finite pending manifest before maintenance")
        );
    }
    drive_maintenance_class_until(
        &reopened,
        lifecycle::BlobMaintenanceClass::UnreferencedLocalImportStaging,
        Some(deadline),
        |store| {
            let read = store
                .database
                .begin_read()
                .expect("later pending manifest read");
            deletion::variant_has_deletion_manifest_read(&read, variant)
                .expect("later pending manifest state")
        },
    )
    .expect("later finite pending manifest admission");
}

#[test]
fn blob_pressure_final_root_is_lease_fenced_and_commits_deletion_manifest() {
    // Break caught: retiring a final root before fencing readers leaves a
    // live lease over deleting files, while retiring without a manifest
    // falsely claims physical recovery.
    let root = BlobTestRoot::new("pressure-final-root-manifest");
    let mut services = blob_services(0xb2);
    let plaintext = b"one final pressure root enters resumable deletion".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("pressure final-root store");
    let proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Routine,
    );
    let stored = commit_blob_proof(&store, &services, &proof, b"pressure-final-root-operation")
        .0
        .blob()
        .clone();
    let demand = pressure::BlobCapacityRecoveryDemand::new(
        pressure::BlobCapacityPartition::AggregateItems,
        Priority::Immediate,
        1,
    )
    .unwrap();
    let budget = pressure::BlobPressureRecoveryBudget::new(
        MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS,
        MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES,
        1,
        2,
        1,
    )
    .unwrap();
    let no_manifest_budget = pressure::BlobPressureRecoveryBudget::new(
        MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS,
        MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES,
        1,
        2,
        0,
    )
    .unwrap();
    let before_no_manifest = blob_complete_logical_digest(&store);
    let no_manifest = store
        .run_blob_pressure_recovery(demand, no_manifest_budget, None)
        .expect("manifest-budget refusal");
    assert!(no_manifest.evicted_transfer_ids().is_empty());
    assert_eq!(blob_complete_logical_digest(&store), before_no_manifest);
    TEST_BLOB_MANIFEST_ADMISSION_GENERATION_CHURN.set(true);
    let generation_race = store
        .run_blob_pressure_recovery(demand, budget, None)
        .expect("lease-generation race defers pressure");
    TEST_BLOB_MANIFEST_ADMISSION_GENERATION_CHURN.set(false);
    assert!(generation_race.evicted_transfer_ids().is_empty());
    assert_eq!(blob_complete_logical_digest(&store), before_no_manifest);
    let lease = store
        .test_acquire_blob_lease(stored.variant_id, lease::BlobLeaseKind::ApplicationPageRead)
        .expect("pressure active read lease");
    let before = blob_complete_logical_digest(&store);
    let blocked = store
        .run_blob_pressure_recovery(demand, budget, None)
        .expect("lease-blocked pressure recovery");
    assert!(blocked.evicted_transfer_ids().is_empty());
    assert_eq!(blob_complete_logical_digest(&store), before);
    assert!(store.get_blob(stored.transfer_id).unwrap().is_some());
    drop(lease);

    let recovered = store
        .run_blob_pressure_recovery(demand, budget, None)
        .expect("final-root pressure recovery");
    assert_eq!(recovered.evicted_transfer_ids(), &[stored.transfer_id]);
    assert_eq!(recovered.recovered_units(), 1);
    assert!(recovered.deficit_met());
    let read = store.database.begin_read().expect("pressure manifest read");
    assert!(
        deletion::variant_has_deletion_manifest_read(&read, stored.variant_id)
            .expect("pressure manifest state")
    );
    drop(read);
    assert!(matches!(
        store.get_blob(stored.transfer_id),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    depot::inject_test_fault(
        &root.path,
        depot::DepotFaultPoint::ManifestChunkBeforeUnlink,
    );
    run_physical_deletion_turn_result(&store)
        .expect("pressure manifest records retryable deletion failure");
    assert_eq!(
        deletion_manifest_for_test(&store, stored.variant_id)
            .retry
            .attempts,
        1
    );
    drop(store);

    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen pressure final-root store");
    assert_eq!(
        deletion_manifest_for_test(&reopened, stored.variant_id)
            .retry
            .attempts,
        1
    );
    assert!(matches!(
        reopened.get_blob(stored.transfer_id),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    for _ in 0..4 {
        run_physical_deletion_turn_result(&reopened)
            .expect("resume pressure deletion after reopen");
    }
    let read = reopened.database.begin_read().unwrap();
    assert!(!deletion::variant_has_deletion_manifest_read(&read, stored.variant_id).unwrap());
}

#[test]
fn blob_pressure_staging_evicts_pending_source_and_exact_prefix_units() {
    // Break caught: publication or variant scans cannot prove how many
    // staging rows/bytes one pending-source retirement actually releases.
    let source_root = BlobTestRoot::new("pressure-staging-source");
    let target_root = BlobTestRoot::new("pressure-staging-target");
    let mut services = blob_services(0xb3);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("pressure staging source");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("pressure staging target");
    let plaintext = b"pending pressure source with one durable carrier prefix".to_vec();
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
        .expect("pressure staging plan");
    let policy = target
        .control_policy_snapshot()
        .expect("target pressure policy");
    let transfer = BlobTransferId::new(proof.blob.envelope_id());
    target
        .stage_verified_blob_source_with_policy(&policy, &proof.blob, &proof.sealed, &plan)
        .expect("stage pressure pending source");
    let carrier = {
        let mut depot = source.blob_depot().expect("pressure source depot");
        CoreBlobStore::begin_blob_with_lineage(
            &mut depot,
            plan.manifest(),
            plan.physical_lineage(),
        )
        .expect("activate pressure source plan");
        plan.build_carrier(&mut depot, 0)
            .expect("build pressure carrier")
    };
    let object = BlobCarrierObjectId::new(carrier.object_id().wire_bytes())
        .expect("pressure carrier identity");
    target
        .append_blob_carrier_prefix_with_policy(
            &policy,
            transfer,
            object,
            u64::try_from(carrier.bytes().len()).unwrap(),
            0,
            &carrier.bytes()[..carrier.bytes().len().min(MAX_BLOB_NETWORK_RANGE_BYTES)],
        )
        .expect("append pressure carrier prefix");
    // Reproduce the valid crash boundary after the depot chunk commits
    // but before the redb prefix cleanup commits. Pressure progress sees
    // the durable chunk; pending removal must still charge and remove the
    // surviving prefix row.
    {
        let mut depot = BlobDepot::open_network_mutation(&target, false)
            .expect("open crash-shape target depot");
        CoreBlobStore::begin_blob_with_lineage(
            &mut depot,
            plan.manifest(),
            plan.physical_lineage(),
        )
        .expect("activate crash-shape target plan");
        let verified = plan
            .verify_carrier(object.as_bytes(), carrier.bytes())
            .expect("verify crash-shape carrier");
        plan.install_verified_carrier(&mut depot, &verified)
            .expect("commit crash-shape carrier without prefix cleanup");
        CoreBlobStore::finalize_blob(&mut depot, plan.manifest().id(), *plan.manifest_digest())
            .expect("finalize crash-shape target variant");
    }
    let before = target.blob_stats().expect("before staging pressure stats");
    assert_eq!(before.pending_sources, 1);
    assert_eq!(before.carrier_prefixes, 1);

    let pending = {
        let read = target.database.begin_read().unwrap();
        let encoded = read
            .open_table(BLOB_PENDING_SOURCES)
            .unwrap()
            .get(transfer.as_bytes().as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        decode_pending_blob_source(&encoded).unwrap()
    };
    let (exact_rows, exact_bytes) = {
        let write = target.database.begin_write().unwrap();
        let mut charge = MaintenanceCharge::new(
            lifecycle::BlobMaintenanceBudget::new(u64::MAX, 1, u64::MAX).unwrap(),
            0,
            0,
        );
        let authority = plan_pending_removal_authority_write(
            &write,
            services.authority,
            transfer,
            &pending,
            &mut charge,
        )
        .unwrap()
        .expect("exact crash-shape pending-removal authority");
        assert_eq!(authority.prefixes.len(), 1);
        assert!(charge.identities.contains_key(&MaintenanceRowIdentity::new(
            "aster.pending-blob-carrier-prefixes.v1",
            blob_carrier_prefix_key(transfer, object),
        )));
        (charge.rows, charge.bytes)
    };
    assert_eq!(
        exact_rows, 5,
        "pending row, retained prefix, and three staging metadata rows"
    );
    let before_short = blob_complete_logical_digest(&target);
    for budget in [
        lifecycle::BlobMaintenanceBudget::new(exact_rows - 1, 1, exact_bytes).unwrap(),
        lifecycle::BlobMaintenanceBudget::new(exact_rows, 1, exact_bytes - 1).unwrap(),
    ] {
        let write = target.database.begin_write().unwrap();
        let mut charge = MaintenanceCharge::new(budget, 0, 0);
        assert!(
            plan_pending_removal_authority_write(
                &write,
                services.authority,
                transfer,
                &pending,
                &mut charge,
            )
            .unwrap()
            .is_none()
        );
    }
    assert_eq!(blob_complete_logical_digest(&target), before_short);

    let recovered = target
        .run_blob_pressure_recovery(
            pressure::BlobCapacityRecoveryDemand::new(
                pressure::BlobCapacityPartition::NetworkStagingRows,
                Priority::Immediate,
                2,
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
        .expect("pending staging pressure recovery");
    assert_eq!(recovered.evicted_transfer_ids(), &[transfer]);
    assert_eq!(recovered.recovered_units(), 2);
    assert!(recovered.deficit_met());
    assert!(target.pending_blob_source(transfer).unwrap().is_none());
    let after = target.blob_stats().expect("after staging pressure stats");
    assert_eq!(after.pending_sources, 0);
    assert_eq!(after.carrier_prefixes, 0);
    assert_eq!(after.lineage_fences, before.lineage_fences);
    let read = target.database.begin_read().expect("staging manifest read");
    assert!(
        deletion::variant_has_deletion_manifest_read(&read, proof.completion.variant_id())
            .expect("staging pressure manifest")
    );
}

#[test]
fn blob_pressure_depot_evicts_every_shared_root_as_one_atomic_variant() {
    // Break caught: depot pressure used to return no candidate after the
    // ordered whole-variant index had selected an eligible shared variant.
    let root = BlobTestRoot::new("pressure-depot-whole-variant");
    let mut services = blob_services(0xb4);
    let plaintext = vec![0xb4; SELECTED_BLOB_CHUNK_SIZE as usize + 37];
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("whole-variant pressure store");
    let routine_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Routine,
    );
    let routine = commit_blob_proof(
        &store,
        &services,
        &routine_proof,
        b"pressure-variant-routine",
    )
    .0
    .blob()
    .clone();
    let priority_proof = prepare_blob_proof_with_priority(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Priority,
    );
    let priority = commit_blob_proof(
        &store,
        &services,
        &priority_proof,
        b"pressure-variant-priority",
    )
    .0
    .blob()
    .clone();
    assert_eq!(routine.variant_id, priority.variant_id);
    let before = store.blob_stats().expect("before whole-variant pressure");

    let equal_priority = store
        .run_blob_pressure_recovery(
            pressure::BlobCapacityRecoveryDemand::new(
                pressure::BlobCapacityPartition::DepotVariants,
                Priority::Priority,
                1,
            )
            .unwrap(),
            pressure::BlobPressureRecoveryBudget::new(
                MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS * 2,
                MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES * 2,
                2,
                4,
                1,
            )
            .unwrap(),
            None,
        )
        .expect("equal-priority depot pressure");
    assert!(equal_priority.evicted_transfer_ids().is_empty());
    assert_eq!(store.blob_stats().unwrap(), before);

    let recovered = store
        .run_blob_pressure_recovery(
            pressure::BlobCapacityRecoveryDemand::new(
                pressure::BlobCapacityPartition::DepotVariants,
                Priority::Immediate,
                1,
            )
            .unwrap(),
            pressure::BlobPressureRecoveryBudget::new(
                MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS * 2,
                MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES * 2,
                2,
                4,
                1,
            )
            .unwrap(),
            None,
        )
        .expect("eligible whole-variant pressure");
    let mut evicted = recovered.evicted_transfer_ids().to_vec();
    evicted.sort_unstable();
    let mut expected = vec![routine.transfer_id, priority.transfer_id];
    expected.sort_unstable();
    assert_eq!(evicted, expected);
    assert_eq!(recovered.recovered_units(), 0);
    assert!(!recovered.deficit_met());
    assert!(matches!(
        store.get_blob(routine.transfer_id),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(matches!(
        store.get_blob(priority.transfer_id),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    let read = store
        .database
        .begin_read()
        .expect("whole-variant manifest read");
    assert!(
        deletion::variant_has_deletion_manifest_read(&read, routine.variant_id)
            .expect("whole-variant pressure manifest")
    );
    drop(read);
    let committed_manifest = deletion_manifest_for_test(&store, routine.variant_id);
    assert_eq!(committed_manifest.totals.chunks, 2);
    let after = store.blob_stats().expect("after whole-variant pressure");
    assert_eq!(after.lineage_fences, before.lineage_fences);
    assert_eq!(after.replay_fences, before.replay_fences);
    assert_eq!(before.publications.checked_sub(after.publications), Some(2));
    drop(store);
    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen whole-variant pressure manifest");
    assert_eq!(
        deletion_manifest_for_test(&reopened, routine.variant_id),
        committed_manifest
    );
}
