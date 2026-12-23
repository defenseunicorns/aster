use super::*;

fn blob_test_carriers(
    source: &Store,
    plan: &VerifiedBlobTransferPlan,
) -> Vec<(BlobCarrierObjectId, Vec<u8>)> {
    let mut source_depot = source.blob_depot().expect("source depot");
    CoreBlobStore::begin_blob_with_lineage(
        &mut source_depot,
        plan.manifest(),
        plan.physical_lineage(),
    )
    .expect("activate source plan");
    (0..plan.manifest().chunk_count())
        .map(|index| {
            let carrier = plan
                .build_carrier(&mut source_depot, index)
                .expect("build exact carrier");
            (
                BlobCarrierObjectId::new(carrier.object_id().wire_bytes())
                    .expect("typed carrier id"),
                carrier.bytes().to_vec(),
            )
        })
        .collect()
}

fn assert_durable_contact_rejects_without_mutation<T>(
    store: &Store,
    operation: impl FnOnce() -> Result<T, StoreError>,
) {
    let before = blob_complete_logical_digest(store);
    assert!(matches!(
        operation(),
        Err(StoreError::Blob(BlobStoreError::ReadPlanChanged))
    ));
    assert_eq!(
        blob_complete_logical_digest(store),
        before,
        "durable-contact rejection must leave the logical database unchanged"
    );
}

#[test]
fn blob_contact_eligibility_binds_exact_finite_profile_provenance() {
    let finite = |provenance| BlobLifetime::Finite {
        ttl_ms: 60_000,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 1,
            checkpoint: Some(CustodySample {
                clock_id: [0x5a; 16],
                tick_ms: 10,
            }),
            continuity_generation: 1,
            continuity_lost: false,
        },
        provenance,
    };
    let cases = [
        ("durable", BlobLifetime::Durable, true, true),
        (
            "local-finite",
            finite(BlobFiniteProvenance::Local),
            false,
            true,
        ),
        (
            "v8-custody",
            finite(BlobFiniteProvenance::NetworkV1 {
                semantic_version: 8,
                profile_id: RETAINED_BLOB_CUSTODY_PROFILE_ID,
            }),
            false,
            true,
        ),
        (
            "v8-legacy",
            finite(BlobFiniteProvenance::NetworkV1 {
                semantic_version: 8,
                profile_id: aster_mesh::TransferProfileId::LegacyV6 as u16,
            }),
            false,
            false,
        ),
        (
            "v7-custody-profile-number",
            finite(BlobFiniteProvenance::NetworkV1 {
                semantic_version: 7,
                profile_id: RETAINED_BLOB_CUSTODY_PROFILE_ID,
            }),
            false,
            false,
        ),
        (
            "future-version-custody-profile-number",
            finite(BlobFiniteProvenance::NetworkV1 {
                semantic_version: 9,
                profile_id: RETAINED_BLOB_CUSTODY_PROFILE_ID,
            }),
            false,
            false,
        ),
    ];

    for (label, lifetime, durable, custody_v1) in cases {
        assert_eq!(
            BlobContactEligibility::DurableOnly.admits(lifetime),
            durable,
            "{label}: legacy contact eligibility"
        );
        assert_eq!(
            BlobContactEligibility::CustodyV1.admits(lifetime),
            custody_v1,
            "{label}: custody contact eligibility"
        );
    }
}

#[test]
fn blob_custody_pressure_skips_incompatible_finite_provenance() {
    // Break caught: a v8 custody contact must not use local AllVisible
    // pressure and evict a finite row from an unsupported profile. Keep
    // the incompatible and eligible cases isolated: a bounded pressure
    // pass is allowed to stop after exact revalidation rejects its oldest
    // index candidate rather than scanning past it.
    let root = BlobTestRoot::new("custody-pressure-provenance");
    let mut services = blob_services(0x5c);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("custody pressure provenance store");
    let checkpoint = CustodySample {
        clock_id: [0x5d; 16],
        tick_ms: 10_000,
    };
    let future_plaintext = b"future provenance pressure row".to_vec();
    let future_prepared = prepared_blob(&future_plaintext);
    let (future, future_operation, _) = publish_blob(
        &store,
        &mut services,
        &future_prepared,
        &future_plaintext,
        1,
        b"custody-pressure-future",
    );
    rewrite_live_blob_as_finite_with_provenance_for_test(
        &store,
        &future,
        Some(&future_operation),
        60_000,
        10,
        checkpoint,
        BlobFiniteProvenance::NetworkV1 {
            semantic_version: 9,
            profile_id: RETAINED_BLOB_CUSTODY_PROFILE_ID,
        },
    );

    let recovery = store
        .run_custody_blob_pressure_recovery_after_cleanup(
            &StoreError::ItemLimitExceeded {
                current: 1,
                limit: 0,
            },
            Priority::Flash,
            None,
            (0, 0),
            BlobMaintenanceBudget::new(
                MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS,
                2,
                MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES,
            )
            .expect("custody pressure provenance budget"),
            Some(CustodySample {
                clock_id: checkpoint.clock_id,
                tick_ms: checkpoint.tick_ms + 1,
            }),
        )
        .expect("custody pressure provenance recovery")
        .expect("typed custody pressure demand");
    assert!(recovery.evicted_transfer_ids().is_empty());
    assert!(store.get_blob(future.transfer_id).unwrap().is_some());

    let eligible_root = BlobTestRoot::new("custody-pressure-v8-provenance");
    let mut eligible_services = blob_services(0x5e);
    let eligible_store =
        Store::open_for_mission(&eligible_root.database, eligible_services.authority)
            .expect("v8 custody pressure provenance store");
    let v8_plaintext = b"v8 custody pressure row".to_vec();
    let v8_prepared = prepared_blob(&v8_plaintext);
    let (v8, v8_operation, _) = publish_blob(
        &eligible_store,
        &mut eligible_services,
        &v8_prepared,
        &v8_plaintext,
        1,
        b"custody-pressure-v8",
    );
    rewrite_live_blob_as_finite_with_provenance_for_test(
        &eligible_store,
        &v8,
        Some(&v8_operation),
        60_000,
        10,
        checkpoint,
        BlobFiniteProvenance::NetworkV1 {
            semantic_version: 8,
            profile_id: RETAINED_BLOB_CUSTODY_PROFILE_ID,
        },
    );
    let eligible_recovery = eligible_store
        .run_custody_blob_pressure_recovery_after_cleanup(
            &StoreError::ItemLimitExceeded {
                current: 1,
                limit: 0,
            },
            Priority::Flash,
            None,
            (0, 0),
            BlobMaintenanceBudget::new(
                MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS,
                2,
                MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES,
            )
            .expect("v8 custody pressure provenance budget"),
            Some(CustodySample {
                clock_id: checkpoint.clock_id,
                tick_ms: checkpoint.tick_ms + 1,
            }),
        )
        .expect("v8 custody pressure provenance recovery")
        .expect("typed v8 custody pressure demand");
    assert_eq!(eligible_recovery.evicted_transfer_ids(), &[v8.transfer_id]);
}

#[test]
fn blob_durable_contact_omits_finite_before_inventory_and_pending_ordering() {
    // Mutation caught: filtering finite roots after reconciliation or
    // lexicographic pending selection would either disclose them or let a
    // lower finite identity starve otherwise eligible durable work.
    let source_root = BlobTestRoot::new("durable-contact-source");
    let target_root = BlobTestRoot::new("durable-contact-target");
    let mut services = blob_services(0x5a);
    let mut pending_services = blob_services(0x5a);
    assert_eq!(services.authority, pending_services.authority);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("durable-contact source store");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("durable-contact target store");
    let checkpoint = CustodySample {
        clock_id: [0x5b; 16],
        tick_ms: 10_000,
    };

    let finite_live_plaintext = b"finite live omitted from durable contact".to_vec();
    let finite_live_prepared = prepared_blob(&finite_live_plaintext);
    let (finite_live, finite_live_operation, _) = publish_blob(
        &target,
        &mut services,
        &finite_live_prepared,
        &finite_live_plaintext,
        1,
        b"durable-contact-finite-live",
    );
    rewrite_live_blob_as_finite_for_retirement_test(
        &target,
        &finite_live,
        Some(&finite_live_operation),
        50_000,
        100,
        checkpoint,
    );

    let durable_reclaim_plaintext = b"durable contact pressure victim".to_vec();
    let durable_reclaim_prepared = prepared_blob(&durable_reclaim_plaintext);
    let (durable_reclaim, _, _) = publish_blob(
        &target,
        &mut services,
        &durable_reclaim_prepared,
        &durable_reclaim_plaintext,
        1,
        b"durable-contact-pressure-victim",
    );
    let (durable_shared, _, _) = publish_blob(
        &target,
        &mut services,
        &finite_live_prepared,
        &finite_live_plaintext,
        1,
        b"durable-contact-shared-finite-variant",
    );
    assert_eq!(durable_shared.variant_id, finite_live.variant_id);

    let durable_live_plaintext = b"durable live remains contact eligible".to_vec();
    let durable_live_prepared = prepared_blob(&durable_live_plaintext);
    let (durable_live, _, _) = publish_blob(
        &target,
        &mut services,
        &durable_live_prepared,
        &durable_live_plaintext,
        1,
        b"durable-contact-durable-live",
    );

    let read = target
        .database
        .begin_read()
        .expect("durable variant selection read");
    let variant_selection = pressure::select_durable_pressure_candidate_read(
        &read,
        pressure::BlobCapacityRecoveryDemand::new(
            pressure::BlobCapacityPartition::DepotVariants,
            Priority::Flash,
            1,
        )
        .expect("durable variant selection demand"),
        pressure::BlobPressureRecoveryBudget::new(
            MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS,
            MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES,
            8,
            8,
            1,
        )
        .expect("durable variant selection budget"),
    )
    .expect("durable variant selection");
    assert_eq!(
        variant_selection.candidate(),
        Some(pressure::PressureCandidate::Variant(
            durable_reclaim.variant_id
        )),
        "mixed finite/durable variants must be omitted before variant ordering"
    );
    drop(read);

    let finite_pending_plaintext = b"finite pending omitted before ordering".to_vec();
    let finite_pending_prepared = prepared_blob(&finite_pending_plaintext);
    let finite_pending_proof = prepare_blob_proof_with_lifetime(
        &source,
        &mut pending_services,
        &finite_pending_prepared,
        &finite_pending_plaintext,
        1,
        Priority::Immediate,
        Some(50_000),
    );
    // Advance the source publisher frontier after sealing the finite
    // source so the independently staged durable source receives a later
    // causal dot. The target never observes this filler publication.
    let source_frontier_plaintext = b"durable-contact source frontier".to_vec();
    let source_frontier_prepared = prepared_blob(&source_frontier_plaintext);
    publish_blob(
        &source,
        &mut pending_services,
        &source_frontier_prepared,
        &source_frontier_plaintext,
        1,
        b"durable-contact-source-frontier",
    );
    let finite_pending_plan = finite_pending_proof
        .blob
        .transfer_plan(&finite_pending_proof.manifest_bytes)
        .expect("finite pending plan");
    let finite_pending = BlobTransferId::new(finite_pending_proof.blob.envelope_id());
    let policy = target
        .control_policy_snapshot()
        .expect("durable-contact target policy");
    assert_eq!(
        target
            .test_stage_verified_finite_blob_source_with_policy(
                &policy,
                &finite_pending_proof.blob,
                &finite_pending_proof.sealed,
                &finite_pending_plan,
                100,
                checkpoint,
            )
            .expect("stage finite pending source"),
        BlobSourceStageOutcome::Inserted
    );

    let durable_pending_plaintext = b"durable pending must not be starved".to_vec();
    let durable_pending_prepared = prepared_blob(&durable_pending_plaintext);
    let durable_pending_proof = prepare_blob_proof(
        &source,
        &mut pending_services,
        &durable_pending_prepared,
        &durable_pending_plaintext,
        1,
    );
    let durable_pending_plan = durable_pending_proof
        .blob
        .transfer_plan(&durable_pending_proof.manifest_bytes)
        .expect("durable pending plan");
    let durable_pending = BlobTransferId::new(durable_pending_proof.blob.envelope_id());
    let before = blob_complete_logical_digest(&target);
    assert!(matches!(
        target.test_stage_verified_finite_blob_source_with_policy(
            &policy,
            &durable_pending_proof.blob,
            &durable_pending_proof.sealed,
            &durable_pending_plan,
            100,
            checkpoint,
        ),
        Err(StoreError::Blob(BlobStoreError::InvalidPublication(
            "finite Blob fixture source is missing its signed TTL"
        )))
    ));
    assert_eq!(blob_complete_logical_digest(&target), before);
    assert_eq!(
        target
            .stage_verified_blob_source_with_lifetime(
                &policy,
                &durable_pending_proof.blob,
                &durable_pending_proof.sealed,
                &durable_pending_plan,
                None,
            )
            .expect("stage durable pending source"),
        BlobSourceStageOutcome::Inserted
    );

    let finite_live_before_recovery = target
        .get_blob(finite_live.transfer_id)
        .expect("finite completed recovery lookup")
        .expect("finite completed recovery source");
    let finite_live_projection_before_recovery = target
        .blob_source_projection(finite_live.transfer_id)
        .expect("finite completed recovery projection")
        .expect("finite completed recovery projection exists");
    let finite_pending_before_recovery = target
        .blob_source_projection(finite_pending)
        .expect("finite pending recovery projection")
        .expect("finite pending recovery projection exists");
    let recovery = target
        .run_durable_blob_pressure_recovery_after_cleanup(
            &StoreError::ItemLimitExceeded {
                current: 1,
                limit: 1,
            },
            Priority::Flash,
            None,
            (0, 0),
            BlobMaintenanceBudget::new(
                MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS,
                8,
                MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES,
            )
            .expect("durable contact recovery budget"),
            Some(CustodySample {
                clock_id: checkpoint.clock_id,
                tick_ms: checkpoint.tick_ms + 1,
            }),
        )
        .expect("durable contact pressure recovery")
        .expect("typed capacity demand");
    assert!(recovery.deficit_met());
    assert_eq!(
        recovery.evicted_transfer_ids(),
        &[durable_reclaim.transfer_id],
        "finite-first ordering must not hide the next eligible durable candidate"
    );
    assert_eq!(
        target
            .get_blob(finite_live.transfer_id)
            .expect("finite completed after durable recovery")
            .expect("finite completed remains after durable recovery"),
        finite_live_before_recovery,
    );
    assert_eq!(
        target
            .blob_source_projection(finite_live.transfer_id)
            .expect("finite completed projection after durable recovery")
            .expect("finite completed projection remains after durable recovery"),
        finite_live_projection_before_recovery,
    );
    assert_eq!(
        target
            .blob_source_projection(finite_pending)
            .expect("finite pending projection after durable recovery")
            .expect("finite pending remains after durable recovery"),
        finite_pending_before_recovery,
    );

    let before = blob_complete_logical_digest(&target);
    assert!(
        target
            .durable_blob_source_projection(finite_live.transfer_id)
            .expect("finite durable-only exact projection")
            .is_none()
    );
    assert_eq!(
        target
            .durable_blob_source_projection(durable_live.transfer_id)
            .expect("durable exact projection")
            .expect("durable completed exact projection")
            .source
            .transfer_id,
        durable_live.transfer_id
    );
    let mut durable_retained = Vec::new();
    target
        .visit_durable_retained_blob_sources(Some(&policy), |item| {
            durable_retained.push((item.source.transfer_id, item.retention));
        })
        .expect("durable retained visitor");
    let mut expected_durable_retained = vec![
        (
            durable_shared.transfer_id,
            BlobSourceRetention::Completed {
                acceptance_marker: durable_shared.acceptance_marker,
            },
        ),
        (
            durable_live.transfer_id,
            BlobSourceRetention::Completed {
                acceptance_marker: durable_live.acceptance_marker,
            },
        ),
        (durable_pending, BlobSourceRetention::Pending),
    ];
    expected_durable_retained.sort_unstable_by_key(|(source, _)| *source);
    assert_eq!(durable_retained, expected_durable_retained);
    let mut durable_pending_visited = Vec::new();
    target
        .visit_durable_pending_blob_sources(Some(&policy), |source| {
            durable_pending_visited.push(source.transfer_id);
        })
        .expect("durable pending visitor");
    assert_eq!(durable_pending_visited, vec![durable_pending]);
    let mut completed_inventory = Vec::new();
    target
        .visit_retained_blob_sources_with_eligibility(
            Some(&policy),
            BlobContactEligibility::DurableOnly,
            |item| {
                if matches!(item.retention, BlobSourceRetention::Completed { .. }) {
                    completed_inventory.push(item.source.transfer_id);
                }
            },
        )
        .expect("durable completed inventory");
    let mut expected_completed_inventory =
        vec![durable_shared.transfer_id, durable_live.transfer_id];
    expected_completed_inventory.sort_unstable();
    assert_eq!(completed_inventory, expected_completed_inventory);
    let mut pending_inventory = Vec::new();
    target
        .visit_pending_blob_sources_with_eligibility(
            Some(&policy),
            BlobContactEligibility::DurableOnly,
            |projection| pending_inventory.push(projection.transfer_id),
        )
        .expect("durable pending inventory");
    assert_eq!(pending_inventory, vec![durable_pending]);
    assert_eq!(
        target
            .pending_blob_transfer_progress_with_eligibility(
                &policy,
                BlobContactEligibility::DurableOnly,
            )
            .expect("durable pending progress")
            .pending
            .iter()
            .map(|progress| progress.source.transfer_id)
            .collect::<Vec<_>>(),
        vec![durable_pending]
    );
    let after = (finite_pending > durable_pending).then_some(durable_pending);
    assert_eq!(
        target
            .next_durable_pending_blob_source_with_policy(&policy, after)
            .expect("next durable pending source")
            .map(|projection| projection.transfer_id),
        Some(durable_pending),
        "finite ordering must not consume the one selected contact slot"
    );
    assert_eq!(
        blob_complete_logical_digest(&target),
        before,
        "durable-contact filtering must not repair, checkpoint, or mutate finite authority"
    );

    let finite_carriers = blob_test_carriers(&source, &finite_pending_plan);
    let (finite_object, finite_bytes) = &finite_carriers[0];
    let finite_total = u64::try_from(finite_bytes.len()).expect("finite carrier length");
    assert_durable_contact_rejects_without_mutation(&target, || {
        target.durable_pending_blob_carrier_work_with_policy(
            &policy,
            finite_pending,
            &finite_pending_plan,
        )
    });
    assert_durable_contact_rejects_without_mutation(&target, || {
        target.append_durable_blob_carrier_prefix_with_policy(
            &policy,
            finite_pending,
            *finite_object,
            finite_total,
            0,
            &finite_bytes[..finite_bytes.len().min(MAX_BLOB_NETWORK_RANGE_BYTES)],
        )
    });

    for (object, bytes) in &finite_carriers {
        let total = u64::try_from(bytes.len()).expect("finite carrier total");
        for (index, range) in bytes.chunks(MAX_BLOB_NETWORK_RANGE_BYTES).enumerate() {
            target
                .append_blob_carrier_prefix_with_policy(
                    &policy,
                    finite_pending,
                    *object,
                    total,
                    u64::try_from(index * MAX_BLOB_NETWORK_RANGE_BYTES)
                        .expect("finite carrier offset"),
                    range,
                )
                .expect("stage finite carrier outside legacy contact");
        }
        assert_durable_contact_rejects_without_mutation(&target, || {
            target.commit_complete_durable_blob_carrier_with_policy(
                &policy,
                finite_pending,
                *object,
                &finite_pending_plan,
            )
        });
        target
            .commit_complete_blob_carrier_with_policy(
                &policy,
                finite_pending,
                *object,
                &finite_pending_plan,
            )
            .expect("commit finite carrier outside legacy contact");
    }
    assert_durable_contact_rejects_without_mutation(&target, || {
        target.completed_durable_pending_blob_with_policy(
            &policy,
            finite_pending,
            &finite_pending_proof.blob,
            &finite_pending_proof.manifest_bytes,
            &finite_pending_plan,
        )
    });
    let finite_completion = target
        .completed_pending_blob_with_policy(
            &policy,
            finite_pending,
            &finite_pending_proof.blob,
            &finite_pending_proof.manifest_bytes,
            &finite_pending_plan,
        )
        .expect("complete finite source outside legacy contact");
    let finite_content_completion = {
        let depot = target
            .blob_depot_for_authenticated_read(&finite_completion)
            .expect("finite authenticated depot");
        let mut service = pending_services
            .reader
            .blob_service_with_store(&blob_scope(), &blob_topic(), 1, depot)
            .expect("finite content verifier");
        service
            .verify_blob_content_completion(
                &finite_pending_proof.blob,
                &finite_pending_proof.manifest_bytes,
            )
            .expect("finite content completion")
    };
    let finite_lineage = pending_services
        .reader
        .verify_current_blob_lineage(&finite_pending_proof.blob)
        .expect("finite current lineage");
    assert_durable_contact_rejects_without_mutation(&target, || {
        target.apply_verified_durable_blob_with_policy(
            &policy,
            &finite_pending_plan,
            &finite_lineage,
            &finite_completion,
            &finite_content_completion,
        )
    });
    target
        .apply_verified_blob_with_policy(
            &policy,
            &finite_pending_plan,
            &finite_lineage,
            &finite_completion,
            &finite_content_completion,
        )
        .expect("promote finite source outside legacy contact");
    assert_durable_contact_rejects_without_mutation(&target, || {
        target.read_completed_durable_blob_carrier_range_with_policy(
            &policy,
            &finite_completion,
            &finite_lineage,
            finite_pending,
            *finite_object,
            0,
            finite_bytes.len().min(MAX_BLOB_NETWORK_RANGE_BYTES),
            &finite_pending_plan,
        )
    });

    // Mutation caught: applying the finite gate to the whole Blob lane
    // would regress the historical durable carrier and promotion path.
    let durable_carriers = blob_test_carriers(&source, &durable_pending_plan);
    assert_eq!(
        target
            .durable_pending_blob_carrier_work_with_policy(
                &policy,
                durable_pending,
                &durable_pending_plan,
            )
            .expect("durable carrier work")
            .len(),
        durable_carriers.len()
    );
    for (object, bytes) in &durable_carriers {
        let total = u64::try_from(bytes.len()).expect("durable carrier total");
        for (index, range) in bytes.chunks(MAX_BLOB_NETWORK_RANGE_BYTES).enumerate() {
            target
                .append_durable_blob_carrier_prefix_with_policy(
                    &policy,
                    durable_pending,
                    *object,
                    total,
                    u64::try_from(index * MAX_BLOB_NETWORK_RANGE_BYTES)
                        .expect("durable carrier offset"),
                    range,
                )
                .expect("append durable carrier");
        }
        target
            .commit_complete_durable_blob_carrier_with_policy(
                &policy,
                durable_pending,
                *object,
                &durable_pending_plan,
            )
            .expect("commit durable carrier");
    }
    let durable_completion = target
        .completed_durable_pending_blob_with_policy(
            &policy,
            durable_pending,
            &durable_pending_proof.blob,
            &durable_pending_proof.manifest_bytes,
            &durable_pending_plan,
        )
        .expect("complete durable source");
    let durable_content_completion = {
        let depot = target
            .blob_depot_for_authenticated_read(&durable_completion)
            .expect("durable authenticated depot");
        let mut service = pending_services
            .reader
            .blob_service_with_store(&blob_scope(), &blob_topic(), 1, depot)
            .expect("durable content verifier");
        service
            .verify_blob_content_completion(
                &durable_pending_proof.blob,
                &durable_pending_proof.manifest_bytes,
            )
            .expect("durable content completion")
    };
    let durable_lineage = pending_services
        .reader
        .verify_current_blob_lineage(&durable_pending_proof.blob)
        .expect("durable current lineage");
    target
        .apply_verified_durable_blob_with_policy(
            &policy,
            &durable_pending_plan,
            &durable_lineage,
            &durable_completion,
            &durable_content_completion,
        )
        .expect("promote durable source");
    let (durable_object, durable_bytes) = &durable_carriers[0];
    assert_eq!(
        target
            .read_completed_durable_blob_carrier_range_with_policy(
                &policy,
                &durable_completion,
                &durable_lineage,
                durable_pending,
                *durable_object,
                0,
                durable_bytes.len().min(MAX_BLOB_NETWORK_RANGE_BYTES),
                &durable_pending_plan,
            )
            .expect("read durable carrier range")
            .expect("durable carrier range present")
            .1,
        durable_bytes[..durable_bytes.len().min(MAX_BLOB_NETWORK_RANGE_BYTES)]
    );
}
