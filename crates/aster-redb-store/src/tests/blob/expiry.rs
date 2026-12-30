use super::*;

#[test]
fn blob_expired_retirement_is_atomic_shared_root_safe_and_lease_independent() {
    let root = BlobTestRoot::new("expired-retirement-shared-lease");
    let mut services = blob_services(0xe0);
    let plaintext = b"expired publication retirement keeps physical custody separate".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("expired retirement store");
    let (first, first_operation, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"expired-shared-first",
    );
    let (second, second_operation, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"expired-shared-second",
    );
    assert_eq!(first.variant_id, second.variant_id);
    let checkpoint = CustodySample {
        clock_id: [0xe1; 16],
        tick_ms: 100,
    };
    let first_intent = rewrite_live_blob_as_finite_for_retirement_test(
        &store,
        &first,
        Some(&first_operation),
        100,
        50,
        checkpoint,
    );
    let second_intent = rewrite_live_blob_as_finite_for_retirement_test(
        &store,
        &second,
        Some(&second_operation),
        150,
        50,
        checkpoint,
    );
    let policy = store.control_policy_snapshot().expect("expired policy");
    let subscription = store
        .create_blob_subscription_with_policy(
            &policy,
            &BlobSubscriptionKey::new(b"expired-retirement-delivery".to_vec())
                .expect("expired subscription key"),
            BlobSubscriptionSpec {
                topic: blob_topic(),
                scope: blob_scope(),
                include_descendant_scopes: false,
            },
        )
        .expect("expired subscription");
    let poll = store
        .prepare_blob_subscription_poll_with_policy(&policy, subscription.id, 2, 16)
        .expect("expired delivery poll");
    let page = store
        .commit_blob_subscription_poll_with_policy(
            &policy,
            &poll,
            &all_blob_subscription_candidates_deliverable(&poll),
        )
        .expect("expired delivery page");
    let first_delivery = page
        .deliveries
        .iter()
        .find(|delivery| delivery.semantic_id == first.semantic_id)
        .expect("first pending delivery")
        .clone();
    let lease = store
        .test_acquire_blob_lease(first.variant_id, lease::BlobLeaseKind::ApplicationPageRead)
        .expect("bounded page lease");

    let retire = |stored: &StoredBlob, sample: CustodySample| -> Result<(), StoreError> {
        let write = store
            .database
            .begin_write()
            .expect("expired retirement writer");
        let mut charge = MaintenanceCharge {
            budget: maintenance_budget(64),
            rows: 0,
            bytes: 0,
            identities: BTreeMap::new(),
        };
        let mut remaining_operations = MAX_BLOB_OPERATIONS;
        let plan = plan_blob_publication_retirement_write(
            &write,
            store.blob_lifecycle_limits,
            stored.transfer_id,
            lifecycle::RetirementReason::Expired,
            PublicationPressurePreflight::Required,
            Some(sample),
            &mut charge,
            &mut remaining_operations,
        )?
        .ok_or_else(|| blob_error(BlobStoreError::InvalidMaintenanceBudget))?;
        apply_blob_publication_retirement_plan_write(
            &write,
            store.blob_lifecycle_limits,
            plan,
            PublicationPressureApply::RefreshVariant,
        )?;
        Ok(write.commit()?)
    };

    let before_early_retirement = blob_current_admission_digest(&store);
    assert!(matches!(
        retire(
            &first,
            CustodySample {
                clock_id: checkpoint.clock_id,
                tick_ms: 149,
            },
        ),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "Blob expiry retirement candidate is not provably expired"
        )))
    ));
    assert_eq!(
        blob_current_admission_digest(&store),
        before_early_retirement,
        "a live finite candidate must roll back the complete retirement unit"
    );
    retire(
        &first,
        CustodySample {
            clock_id: checkpoint.clock_id,
            tick_ms: 150,
        },
    )
    .expect("retire first exact-expiry publication");
    assert!(matches!(
        store.blob_for_operation_with_policy(
            &policy,
            &BlobOperationRequest::new(&first_operation, &first_intent),
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(matches!(
        store.acknowledge_blob_delivery_with_policy(
            &policy,
            subscription.id,
            first.semantic_id,
            first_delivery.token,
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(
        store
            .get_blob(second.transfer_id)
            .expect("shared live publication")
            .is_some(),
        "retiring one shared publication must retain the other root"
    );
    {
        let read = store.database.begin_read().expect("shared retirement read");
        assert!(
            !deletion::variant_has_deletion_manifest_read(&read, first.variant_id)
                .expect("shared deletion manifest lookup")
        );
    }

    retire(
        &second,
        CustodySample {
            clock_id: checkpoint.clock_id,
            tick_ms: 200,
        },
    )
    .expect("retire final exact-expiry publication");
    assert!(matches!(
        store.blob_for_operation_with_policy(
            &policy,
            &BlobOperationRequest::new(&second_operation, &second_intent),
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    {
        let read = store.database.begin_read().expect("final retirement read");
        assert!(
            !deletion::variant_has_deletion_manifest_read(&read, first.variant_id)
                .expect("lease-delayed deletion manifest lookup"),
            "logical retirement must not wait for or combine with DeletePending admission"
        );
        for stored in [&first, &second] {
            let encoded = read
                .open_table(BLOB_PUBLICATIONS)
                .expect("retired publications")
                .get(stored.transfer_id.as_bytes().as_slice())
                .expect("retired publication lookup")
                .expect("retired publication row")
                .value()
                .to_vec();
            assert!(matches!(
                lifecycle::publication_retirement(&encoded).expect("decode retirement"),
                Some((lifecycle::RetirementReason::Expired, _, _))
            ));
        }
    }
    drop(lease);
    drop(store);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen expired retirement store");
    for stored in [&first, &second] {
        assert!(matches!(
            store.get_blob(stored.transfer_id),
            Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
        ));
    }
    assert!(matches!(
        store.blob_for_operation_with_policy(
            &policy,
            &BlobOperationRequest::new(&second_operation, &second_intent),
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
    );
    store
        .run_blob_maintenance_turn_with_sample(maintenance_budget(64), Some(checkpoint))
        .expect("admit deferred deletion manifest");
    let read = store.database.begin_read().expect("deferred deletion read");
    assert!(
        deletion::variant_has_deletion_manifest_read(&read, first.variant_id)
            .expect("deferred deletion manifest")
    );
}

#[test]
fn blob_expired_pending_removal_is_atomic_hidden_and_lease_independent() {
    let source_root = BlobTestRoot::new("expired-pending-source");
    let target_root = BlobTestRoot::new("expired-pending-target");
    let mut services = blob_services(0xe2);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("expired pending source store");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("expired pending target store");
    let plaintext = b"expired pending source never promotes or remains schedulable".to_vec();
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof_with_lifetime(
        &source,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Immediate,
        Some(100),
    );
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("expired pending transfer plan");
    let transfer = BlobTransferId::new(proof.blob.envelope_id());
    let variant = proof.completion.variant_id();
    let checkpoint = CustodySample {
        clock_id: [0xe3; 16],
        tick_ms: 100,
    };
    let admission = VerifiedFiniteBlobAdmission::for_test(
        proof.blob.envelope_id(),
        u64::try_from(proof.sealed.len()).expect("expired pending source length"),
        proof.blob.item_id(),
        proof.blob.blob_id(),
        proof.blob.priority(),
        100,
        50,
        checkpoint,
    );
    let policy = target
        .control_policy_snapshot()
        .expect("expired pending policy");
    assert_eq!(
        target
            .stage_verified_blob_source_with_lifetime(
                &policy,
                &proof.blob,
                &proof.sealed,
                &plan,
                Some(admission),
            )
            .expect("stage expired pending source"),
        BlobSourceStageOutcome::Inserted
    );
    let lease = target
        .test_acquire_blob_lease(variant, lease::BlobLeaseKind::InternalChunkWork)
        .expect("expired pending bounded lease");

    let remove = |sample: CustodySample| -> Result<(), StoreError> {
        let write = target
            .database
            .begin_write()
            .expect("expired pending writer");
        apply_expired_pending_source_write(
            &write,
            services.authority,
            target.blob_depot_owner_binding,
            transfer,
            Some(sample),
            target.blob_lifecycle_limits,
            false,
            None,
        )?;
        Ok(write.commit()?)
    };
    let before_early_removal = blob_current_admission_digest(&target);
    assert!(matches!(
        remove(CustodySample {
            clock_id: checkpoint.clock_id,
            tick_ms: 149,
        }),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "Blob pending expiry candidate is not provably expired"
        )))
    ));
    assert_eq!(
        blob_current_admission_digest(&target),
        before_early_removal,
        "a live pending source must roll back the complete removal unit"
    );
    remove(CustodySample {
        clock_id: checkpoint.clock_id,
        tick_ms: 150,
    })
    .expect("remove exact-expiry pending source");
    assert!(
        target
            .pending_blob_source(transfer)
            .expect("expired pending exact lookup")
            .is_none()
    );
    assert!(
        target
            .pending_blob_source_inventory_with_policy(&policy)
            .expect("expired pending inventory")
            .is_empty()
    );
    {
        let read = target
            .database
            .begin_read()
            .expect("expired pending retirement read");
        assert!(
            !deletion::variant_has_deletion_manifest_read(&read, variant)
                .expect("expired pending manifest lookup"),
            "pending logical removal must not wait for or combine with DeletePending"
        );
    }
    drop(lease);
    drop(target);
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("reopen expired pending target");
    assert!(target.pending_blob_source(transfer).unwrap().is_none());
    set_maintenance_next_class(
        &target,
        lifecycle::BlobMaintenanceClass::UnreferencedLocalImportStaging,
    );
    target
        .run_blob_maintenance_turn_with_sample(maintenance_budget(64), Some(checkpoint))
        .expect("admit pending deferred deletion manifest");
    let read = target
        .database
        .begin_read()
        .expect("pending deferred deletion read");
    assert!(
        deletion::variant_has_deletion_manifest_read(&read, variant)
            .expect("pending deferred deletion manifest")
    );
}

#[test]
fn blob_exact_expiry_is_withheld_at_live_pending_and_delivery_boundaries() {
    let target_root = BlobTestRoot::new("expiry-visibility-target");
    let mut services = blob_services(0xe4);
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("expiry visibility target");
    let checkpoint = CustodySample {
        clock_id: [0xe5; 16],
        tick_ms: 100,
    };

    let live_plaintext = b"finite live visibility stops at the exact boundary".to_vec();
    let live_prepared = prepared_blob(&live_plaintext);
    let (live, live_operation, _) = publish_blob(
        &target,
        &mut services,
        &live_prepared,
        &live_plaintext,
        1,
        b"expiry-visibility-live",
    );
    rewrite_live_blob_as_finite_for_retirement_test(
        &target,
        &live,
        Some(&live_operation),
        100,
        50,
        checkpoint,
    );

    let pending_plaintext = b"finite pending visibility stops at the exact boundary".to_vec();
    let pending_prepared = prepared_blob(&pending_plaintext);
    let pending_proof = prepare_blob_proof_with_lifetime(
        &target,
        &mut services,
        &pending_prepared,
        &pending_plaintext,
        1,
        Priority::Immediate,
        Some(100),
    );
    let pending_plan = pending_proof
        .blob
        .transfer_plan(&pending_proof.manifest_bytes)
        .expect("expiry visibility pending plan");
    let pending_transfer = BlobTransferId::new(pending_proof.blob.envelope_id());
    let pending_admission = VerifiedFiniteBlobAdmission::for_test(
        pending_proof.blob.envelope_id(),
        u64::try_from(pending_proof.sealed.len()).expect("pending visibility source length"),
        pending_proof.blob.item_id(),
        pending_proof.blob.blob_id(),
        pending_proof.blob.priority(),
        100,
        50,
        checkpoint,
    );
    let policy = target
        .control_policy_snapshot()
        .expect("expiry visibility policy");
    assert_eq!(
        target
            .stage_verified_blob_source_with_lifetime(
                &policy,
                &pending_proof.blob,
                &pending_proof.sealed,
                &pending_plan,
                Some(pending_admission),
            )
            .expect("stage expiry visibility pending source"),
        BlobSourceStageOutcome::Inserted
    );
    let pending_carrier = {
        let mut depot = target.blob_depot().expect("expiry visibility source depot");
        CoreBlobStore::begin_blob_with_lineage(
            &mut depot,
            pending_plan.manifest(),
            pending_plan.physical_lineage(),
        )
        .expect("activate expiry visibility plan");
        pending_plan
            .build_carrier(&mut depot, 0)
            .expect("build expiry visibility carrier")
    };
    let pending_object = BlobCarrierObjectId::new(pending_carrier.object_id().wire_bytes())
        .expect("expiry visibility carrier object");
    let pending_total =
        u64::try_from(pending_carrier.bytes().len()).expect("expiry visibility carrier length");
    let pending_first_range_len = pending_carrier
        .bytes()
        .len()
        .min(MAX_BLOB_NETWORK_RANGE_BYTES);
    assert!(matches!(
        target
            .append_blob_carrier_prefix_with_policy(
                &policy,
                pending_transfer,
                pending_object,
                pending_total,
                0,
                &pending_carrier.bytes()[..pending_first_range_len],
            )
            .expect("append pre-expiry carrier range"),
        BlobCarrierAppendOutcome::Appended(_)
    ));
    let subscription = target
        .create_blob_subscription_with_policy(
            &policy,
            &BlobSubscriptionKey::new(b"expiry-visibility-subscription".to_vec())
                .expect("expiry visibility subscription key"),
            BlobSubscriptionSpec {
                topic: blob_topic(),
                scope: blob_scope(),
                include_descendant_scopes: false,
            },
        )
        .expect("expiry visibility subscription");
    assert!(target.get_blob(live.transfer_id).unwrap().is_some());
    assert!(
        target
            .pending_blob_source(pending_transfer)
            .unwrap()
            .is_some()
    );
    let admitted_read_plan = target
        .prepare_blob_read_with_policy(
            &policy,
            &live.header.topic,
            &live.header.scope,
            live.blob_id,
        )
        .expect("pre-expiry read plan");
    let admitted_delivery_plan = target
        .prepare_blob_subscription_poll_with_policy(&policy, subscription.id, 2, 16)
        .expect("pre-expiry subscription plan");
    assert!(!admitted_delivery_plan.candidates().is_empty());

    let local_plaintext = b"finite local commit stops at the exact boundary".to_vec();
    let local_prepared = prepared_blob(&local_plaintext);
    let local_proof = prepare_blob_proof_with_lifetime(
        &target,
        &mut services,
        &local_prepared,
        &local_plaintext,
        1,
        Priority::Immediate,
        Some(100),
    );
    let local_operation = BlobOperationKey::new(b"expiry-visibility-local-commit".to_vec())
        .expect("expiry visibility local operation");
    let local_intent = BlobPublicationIntent::new_with_ttl(
        services.publisher.identity(),
        blob_topic(),
        blob_scope(),
        Priority::Immediate,
        local_prepared.id(),
        Some(100),
    )
    .expect("expiry visibility local intent");
    let local_request = BlobOperationRequest::new(&local_operation, &local_intent);
    let local_age = custody::LowerBoundAgeCheckpoint {
        cumulative_age_ms: 50,
        checkpoint: Some(checkpoint),
        continuity_generation: custody::lower_bound_continuity_read(
            &target
                .database
                .begin_read()
                .expect("local commit continuity read"),
        )
        .expect("read local commit continuity")
        .expect("local commit continuity")
        .generation,
        continuity_lost: false,
    };

    let promotion_plaintext = b"finite pending promotion stops at the exact boundary".to_vec();
    let promotion_prepared = prepared_blob(&promotion_plaintext);
    let promotion_proof = prepare_blob_proof_with_lifetime(
        &target,
        &mut services,
        &promotion_prepared,
        &promotion_plaintext,
        1,
        Priority::Immediate,
        Some(100),
    );
    let promotion_plan = promotion_proof
        .blob
        .transfer_plan(&promotion_proof.manifest_bytes)
        .expect("expiry visibility promotion plan");
    let promotion_transfer = BlobTransferId::new(promotion_proof.blob.envelope_id());
    let promotion_admission = VerifiedFiniteBlobAdmission::for_test(
        promotion_proof.blob.envelope_id(),
        u64::try_from(promotion_proof.sealed.len()).expect("promotion visibility source length"),
        promotion_proof.blob.item_id(),
        promotion_proof.blob.blob_id(),
        promotion_proof.blob.priority(),
        100,
        50,
        checkpoint,
    );
    assert_eq!(
        target
            .stage_verified_blob_source_with_lifetime(
                &policy,
                &promotion_proof.blob,
                &promotion_proof.sealed,
                &promotion_plan,
                Some(promotion_admission),
            )
            .expect("stage expiry visibility promotion source"),
        BlobSourceStageOutcome::Inserted
    );
    let promotion_carriers = {
        let mut depot = target
            .blob_depot()
            .expect("expiry visibility promotion carrier depot");
        CoreBlobStore::begin_blob_with_lineage(
            &mut depot,
            promotion_plan.manifest(),
            promotion_plan.physical_lineage(),
        )
        .expect("activate expiry visibility promotion plan");
        (0..promotion_plan.manifest().chunk_count())
            .map(|index| {
                promotion_plan
                    .build_carrier(&mut depot, index)
                    .expect("build expiry visibility promotion carrier")
            })
            .collect::<Vec<_>>()
    };
    for carrier in &promotion_carriers {
        let object = BlobCarrierObjectId::new(carrier.object_id().wire_bytes())
            .expect("expiry visibility promotion carrier object");
        let total = u64::try_from(carrier.bytes().len())
            .expect("expiry visibility promotion carrier length");
        for (range_index, range) in carrier
            .bytes()
            .chunks(MAX_BLOB_NETWORK_RANGE_BYTES)
            .enumerate()
        {
            let offset = u64::try_from(range_index * MAX_BLOB_NETWORK_RANGE_BYTES)
                .expect("expiry visibility promotion carrier offset");
            target
                .append_blob_carrier_prefix_with_policy(
                    &policy,
                    promotion_transfer,
                    object,
                    total,
                    offset,
                    range,
                )
                .expect("append expiry visibility promotion carrier");
        }
        target
            .commit_complete_blob_carrier_with_policy(
                &policy,
                promotion_transfer,
                object,
                &promotion_plan,
            )
            .expect("commit expiry visibility promotion carrier");
    }
    let promotion_completion = target
        .completed_pending_blob_with_policy(
            &policy,
            promotion_transfer,
            &promotion_proof.blob,
            &promotion_proof.manifest_bytes,
            &promotion_plan,
        )
        .expect("complete pre-expiry promotion source");
    let promotion_content_completion = {
        let depot = target
            .blob_depot_for_authenticated_read(&promotion_completion)
            .expect("pre-expiry promotion content depot");
        let mut service = services
            .reader
            .blob_service_with_store(&blob_scope(), &blob_topic(), 1, depot)
            .expect("pre-expiry promotion content service");
        service
            .verify_blob_content_completion(&promotion_proof.blob, &promotion_proof.manifest_bytes)
            .expect("verify pre-expiry promotion content")
    };
    let promotion_lineage = services
        .reader
        .verify_current_blob_lineage(&promotion_proof.blob)
        .expect("verify pre-expiry promotion lineage");

    let write = target
        .database
        .begin_write()
        .expect("advance expiry visibility continuity");
    custody::observe_continuity_write(
        &write,
        CustodySample {
            clock_id: checkpoint.clock_id,
            tick_ms: 150,
        },
    )
    .expect("observe exact expiry boundary");
    write.commit().expect("commit exact expiry continuity");

    assert!(matches!(
        target.get_blob(live.transfer_id),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(matches!(
        target.blob_by_semantic_id(live.semantic_id),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(matches!(
        target.prepare_blob_read_with_policy(
            &policy,
            &live.header.topic,
            &live.header.scope,
            live.blob_id,
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(matches!(
        target.require_blob_read_plan_with_policy(&policy, &admitted_read_plan),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(matches!(
        target.commit_blob_subscription_poll_with_policy(
            &policy,
            &admitted_delivery_plan,
            &all_blob_subscription_candidates_deliverable(&admitted_delivery_plan),
        ),
        Err(StoreError::BlobSubscriptionPlanChanged)
    ));
    assert!(
        target
            .blob_inventory()
            .expect("expired inventory")
            .is_empty()
    );
    assert!(
        target
            .blob_source_projection(live.transfer_id)
            .expect("expired live source projection")
            .is_none()
    );
    assert!(
        target
            .pending_blob_source(pending_transfer)
            .expect("expired pending exact lookup")
            .is_none()
    );
    assert!(
        target
            .blob_source_projection(pending_transfer)
            .expect("expired pending source projection")
            .is_none()
    );
    assert!(
        target
            .completed_blob_sender_inventory_with_policy(&policy)
            .expect("expired completed sender inventory")
            .is_empty()
    );
    assert!(
        target
            .pending_blob_source_inventory_with_policy(&policy)
            .expect("expired pending sender inventory")
            .is_empty()
    );
    assert!(
        target
            .pending_blob_transfer_progress_with_policy(&policy)
            .expect("expired pending transfer progress")
            .pending
            .is_empty()
    );
    assert!(
        target
            .next_pending_blob_source_with_policy(&policy, None)
            .expect("expired next pending source")
            .is_none()
    );
    assert!(
        target
            .prepare_blob_subscription_poll_with_policy(&policy, subscription.id, 2, 16)
            .expect("expired subscription poll")
            .candidates()
            .is_empty()
    );
    let before_rejected_units = blob_current_admission_digest(&target);
    assert!(matches!(
        target.commit_reserved_local_finite_blob_once_with_policy(
            &local_proof.policy,
            &local_request,
            &local_proof.reservation,
            &local_proof.blob,
            &local_proof.sealed,
            &local_proof.completion,
            local_age,
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(matches!(
        target.apply_verified_blob_with_policy(
            &policy,
            &promotion_plan,
            &promotion_lineage,
            &promotion_completion,
            &promotion_content_completion,
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(
        target
            .blob_carrier_prefix_status(pending_transfer, pending_object)
            .expect("expired carrier status")
            .is_none()
    );
    assert!(
        target
            .complete_blob_carrier_bytes(pending_transfer, pending_object)
            .expect("expired complete carrier bytes")
            .is_none()
    );
    assert!(matches!(
        target.pending_blob_carrier_work_with_policy(&policy, pending_transfer, &pending_plan,),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(matches!(
        target.append_blob_carrier_prefix_with_policy(
            &policy,
            pending_transfer,
            pending_object,
            pending_total,
            0,
            &pending_carrier.bytes()[..pending_first_range_len],
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(matches!(
        target.commit_complete_blob_carrier_with_policy(
            &policy,
            pending_transfer,
            pending_object,
            &pending_plan,
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(matches!(
        target.completed_pending_blob_with_policy(
            &policy,
            pending_transfer,
            &pending_proof.blob,
            &pending_proof.manifest_bytes,
            &pending_plan,
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert_eq!(
        blob_current_admission_digest(&target),
        before_rejected_units,
        "expired carrier units must fail without durable mutation"
    );

    let indeterminate_plaintext = b"finite live visibility stops after continuity loss".to_vec();
    let indeterminate_prepared = prepared_blob(&indeterminate_plaintext);
    let (indeterminate, indeterminate_operation, _) = publish_blob(
        &target,
        &mut services,
        &indeterminate_prepared,
        &indeterminate_plaintext,
        1,
        b"expiry-visibility-indeterminate",
    );
    let indeterminate_checkpoint = CustodySample {
        clock_id: checkpoint.clock_id,
        tick_ms: 150,
    };
    rewrite_live_blob_as_finite_for_retirement_test(
        &target,
        &indeterminate,
        Some(&indeterminate_operation),
        100,
        50,
        indeterminate_checkpoint,
    );
    assert!(
        target
            .get_blob(indeterminate.transfer_id)
            .expect("continuous finite source")
            .is_some()
    );
    let write = target
        .database
        .begin_write()
        .expect("indeterminate continuity write");
    custody::observe_continuity_write(
        &write,
        CustodySample {
            clock_id: [0xe6; 16],
            tick_ms: 1,
        },
    )
    .expect("lose finite continuity");
    write.commit().expect("commit continuity loss");
    assert!(matches!(
        target.get_blob(indeterminate.transfer_id),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(
        target
            .blob_source_projection(indeterminate.transfer_id)
            .expect("indeterminate source projection")
            .is_none(),
        "continuity loss must withhold a not-yet-provably-expired source"
    );
}

#[test]
fn blob_v5_deadline_scheduler_retires_live_then_pending_at_exact_tick() {
    // Mutations caught: the runtime wake deadline must come from the
    // dedicated v5 index, and the alternating bounded selector must
    // commit Expired retirement/removal rather than falling back to the
    // arbitrary transfer scan or pressure eviction semantics.
    let root = BlobTestRoot::new("v5-deadline-scheduler");
    let mut services = blob_services(0xe7);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("v5 deadline store");
    let checkpoint = CustodySample {
        clock_id: [0xe8; 16],
        tick_ms: 100,
    };
    let continuity = {
        let write = store
            .database
            .begin_write()
            .expect("v5 deadline continuity writer");
        let continuity =
            custody::observe_continuity_write(&write, checkpoint).expect("v5 deadline continuity");
        pressure::synchronize_reanchor_state_write(&write).expect("v5 deadline pressure target");
        write.commit().expect("commit v5 deadline continuity");
        continuity
    };

    let live_plaintext = b"v5 deadline live root".to_vec();
    let live_prepared = prepared_blob(&live_plaintext);
    let live_proof = prepare_blob_proof_with_lifetime(
        &store,
        &mut services,
        &live_prepared,
        &live_plaintext,
        1,
        Priority::Immediate,
        Some(100),
    );
    let live_operation =
        BlobOperationKey::new(b"v5-deadline-live".to_vec()).expect("live operation");
    let live_intent = BlobPublicationIntent::new_with_ttl(
        services.publisher.identity(),
        blob_topic(),
        blob_scope(),
        Priority::Immediate,
        live_prepared.id(),
        Some(100),
    )
    .expect("live finite intent");
    let live = store
        .commit_reserved_local_finite_blob_once_with_policy(
            &live_proof.policy,
            &BlobOperationRequest::new(&live_operation, &live_intent),
            &live_proof.reservation,
            &live_proof.blob,
            &live_proof.sealed,
            &live_proof.completion,
            custody::LowerBoundAgeCheckpoint {
                cumulative_age_ms: 50,
                checkpoint: Some(checkpoint),
                continuity_generation: continuity.generation(),
                continuity_lost: false,
            },
        )
        .expect("commit v5 finite live root")
        .blob()
        .clone();

    let pending_plaintext = b"v5 deadline pending root".to_vec();
    let pending_prepared = prepared_blob(&pending_plaintext);
    let pending_proof = prepare_blob_proof_with_lifetime(
        &store,
        &mut services,
        &pending_prepared,
        &pending_plaintext,
        1,
        Priority::Immediate,
        Some(100),
    );
    let pending_plan = pending_proof
        .blob
        .transfer_plan(&pending_proof.manifest_bytes)
        .expect("v5 pending plan");
    let pending_transfer = BlobTransferId::new(pending_proof.blob.envelope_id());
    assert_eq!(
        store
            .stage_verified_blob_source_with_lifetime(
                &live_proof.policy,
                &pending_proof.blob,
                &pending_proof.sealed,
                &pending_plan,
                Some(VerifiedFiniteBlobAdmission::for_test(
                    pending_proof.blob.envelope_id(),
                    u64::try_from(pending_proof.sealed.len()).expect("v5 pending source length"),
                    pending_proof.blob.item_id(),
                    pending_proof.blob.blob_id(),
                    pending_proof.blob.priority(),
                    100,
                    50,
                    checkpoint,
                )),
            )
            .expect("stage v5 finite pending root"),
        BlobSourceStageOutcome::Inserted
    );

    let deadline = CustodySample {
        clock_id: checkpoint.clock_id,
        tick_ms: 150,
    };
    assert_eq!(
        store
            .nearest_blob_retention_deadline(checkpoint)
            .expect("nearest v5 TTL deadline"),
        Some(deadline)
    );

    // Advance the shared continuity authority before measuring the exact
    // bounded unit, so the one-short probes cannot commit clock state.
    {
        let write = store.database.begin_write().unwrap();
        custody::observe_continuity_write(&write, deadline).unwrap();
        synchronize_blob_policy_generation_write(&write).unwrap();
        write.commit().unwrap();
    }

    let measure_expiry_unit = || {
        let write = store.database.begin_write().unwrap();
        let cursor = lifecycle::load_maintenance_cursor(&write).unwrap();
        let measured = apply_one_blob_ttl_expiry_write(
            &write,
            store.blob_lifecycle_limits,
            store.mission_authority,
            store.blob_depot_owner_binding,
            BlobMaintenanceBudget::new(512, 1, 2 * 1024 * 1024).unwrap(),
            cursor.class,
        )
        .unwrap()
        .expect("due TTL unit");
        assert!(measured.2, "measurement budget must fit the whole unit");
        drop(write);
        (measured.0, measured.1)
    };

    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
    );
    let (live_rows, live_bytes) = measure_expiry_unit();
    assert!(live_rows > 1 && live_bytes > 1);
    let before_live_short = blob_current_admission_digest(&store);
    for short in [
        BlobMaintenanceBudget::new(live_rows - 1, 1, live_bytes).unwrap(),
        BlobMaintenanceBudget::new(live_rows, 1, live_bytes - 1).unwrap(),
    ] {
        let deferred = store
            .run_blob_maintenance_turn(short)
            .expect("defer one-short live expiry");
        assert!(deferred.class_has_more_work);
        assert_eq!(blob_current_admission_digest(&store), before_live_short);
    }
    let live_progress = store
        .run_blob_maintenance_turn(maintenance_budget(64))
        .expect("retire due v5 live root");
    assert_eq!(
        live_progress.class,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources
    );
    assert!(matches!(
        store.get_blob(live.transfer_id),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert_eq!(
        store
            .nearest_blob_retention_deadline(deadline)
            .expect("remaining v5 TTL deadline"),
        Some(deadline)
    );

    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
    );
    let (pending_rows, pending_bytes) = measure_expiry_unit();
    assert!(pending_rows > 1 && pending_bytes > 1);
    let before_pending_short = blob_current_admission_digest(&store);
    for short in [
        BlobMaintenanceBudget::new(pending_rows - 1, 1, pending_bytes).unwrap(),
        BlobMaintenanceBudget::new(pending_rows, 1, pending_bytes - 1).unwrap(),
    ] {
        let deferred = store
            .run_blob_maintenance_turn(short)
            .expect("defer one-short pending expiry");
        assert!(deferred.class_has_more_work);
        assert_eq!(blob_current_admission_digest(&store), before_pending_short);
    }
    let pending_progress = store
        .run_blob_maintenance_turn(maintenance_budget(64))
        .expect("remove due v5 pending root");
    assert_eq!(
        pending_progress.class,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources
    );
    assert!(
        store
            .pending_blob_source(pending_transfer)
            .expect("removed v5 pending root")
            .is_none()
    );
    let read = store.database.begin_read().expect("v5 retirement read");
    let current_continuity = custody::lower_bound_continuity_read(&read)
        .expect("read v5 deadline continuity")
        .expect("v5 deadline continuity exists");
    assert_eq!(
        lifecycle::nearest_ttl_deadline_read(&read, current_continuity)
            .expect("drained v5 TTL index"),
        None
    );
    assert!(
        store
            .nearest_blob_retention_deadline(deadline)
            .expect("retained retirement wake deadline")
            .is_some_and(|retained| retained.tick_ms > deadline.tick_ms),
        "the public scheduler must move from TTL work to retained evidence cleanup"
    );
    let encoded = read
        .open_table(BLOB_PUBLICATIONS)
        .expect("v5 retirement publications")
        .get(live.transfer_id.as_bytes().as_slice())
        .expect("v5 retirement lookup")
        .expect("v5 retained retirement")
        .value()
        .to_vec();
    assert!(matches!(
        lifecycle::publication_retirement(&encoded).expect("decode v5 retirement"),
        Some((lifecycle::RetirementReason::Expired, _, _))
    ));
    drop(read);
    drop(store);
    Store::open_for_mission(&root.database, services.authority)
        .expect("reopen drained v5 deadline store");
}

#[test]
fn blob_v5_read_only_inspection_accepts_lagging_clean_pressure_target_byte_stably() {
    // Mutations caught: classifying a shared custody observation as Blob
    // corruption before the next Blob writer can establish its fenced
    // pass, or letting read-only inspection repair durable state.
    let root = BlobTestRoot::new("v5-read-only-pressure-lag");
    let services = blob_services(0xe9);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("v5 pressure-lag store");
    let write = store.database.begin_write().unwrap();
    custody::observe_continuity_write(
        &write,
        CustodySample {
            clock_id: [0xea; 16],
            tick_ms: 10,
        },
    )
    .expect("advance shared custody outside Blob");
    write.commit().unwrap();
    drop(store);
    let before = blob_current_admission_digest_path(&root.database);
    Store::inspect_existing(&root.database)
        .expect("read-only inspect accepts unsynchronized Blob pressure");
    assert_eq!(blob_current_admission_digest_path(&root.database), before);

    let sync_root = BlobTestRoot::new("v5-pressure-sync-budget");
    let store = Store::open_for_mission(&sync_root.database, services.authority)
        .expect("policy sync budget store");
    let write = store.database.begin_write().expect("advance sync custody");
    custody::observe_continuity_write(
        &write,
        CustodySample {
            clock_id: [0xeb; 16],
            tick_ms: 10,
        },
    )
    .expect("advance policy sync custody");
    write.commit().expect("commit policy sync custody");
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
    );
    let (exact_rows, exact_bytes) = {
        let write = store.database.begin_write().expect("sync charge write");
        let plan =
            plan_blob_policy_generation_sync_write(&write).expect("plan lagging policy sync");
        assert!(plan.needed());
        let (mut charge, cursor_fits) = begin_policy_maintenance_charge(
            &write,
            maintenance_budget(u64::MAX),
            lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
        )
        .expect("charge sync dispatcher");
        assert!(cursor_fits);
        assert!(
            charge_blob_policy_generation_sync_write(&write, plan, &mut charge)
                .expect("charge lagging policy sync")
        );
        (charge.rows, charge.bytes)
    };
    assert_eq!(
        exact_rows, 8,
        "two dispatcher rows plus six pressure sync rows"
    );
    let before_sync = blob_complete_logical_digest(&store);
    let short = store
        .run_blob_maintenance_turn(
            lifecycle::BlobMaintenanceBudget::new(exact_rows - 1, 1, exact_bytes)
                .expect("row-short sync budget"),
        )
        .expect("row-short sync refusal");
    assert!(short.rows_examined < exact_rows);
    assert_eq!(blob_complete_logical_digest(&store), before_sync);
    let short = store
        .run_blob_maintenance_turn(
            lifecycle::BlobMaintenanceBudget::new(exact_rows, 1, exact_bytes - 1)
                .expect("byte-short sync budget"),
        )
        .expect("byte-short sync refusal");
    assert!(short.bytes_examined < exact_bytes);
    assert_eq!(blob_complete_logical_digest(&store), before_sync);
    let exact = store
        .run_blob_maintenance_turn(
            lifecycle::BlobMaintenanceBudget::new(exact_rows, 1, exact_bytes)
                .expect("exact sync budget"),
        )
        .expect("exact lagging policy sync");
    assert_eq!(
        (exact.rows_examined, exact.bytes_examined),
        (exact_rows, exact_bytes)
    );
    assert_ne!(blob_complete_logical_digest(&store), before_sync);

    // A second independent custody advance can race a pass that is
    // already dirty.  Read-only inspection must accept that structurally
    // valid lag without repairing it, pressure remains gated, and the
    // next writable open restarts both fenced phases at the new target.
    let dirty_root = BlobTestRoot::new("v5-read-only-dirty-pressure-lag");
    let mut dirty_services = blob_services(0xec);
    let dirty_store = Store::open_for_mission(&dirty_root.database, dirty_services.authority)
        .expect("dirty pressure-lag store");
    let first_checkpoint = CustodySample {
        clock_id: [0xec; 16],
        tick_ms: 10,
    };
    let first_continuity = {
        let write = dirty_store.database.begin_write().unwrap();
        let continuity = custody::observe_continuity_write(&write, first_checkpoint).unwrap();
        pressure::synchronize_reanchor_state_write(&write).unwrap();
        write.commit().unwrap();
        continuity
    };
    let plaintext = b"finite root retained across dirty read-only lag".to_vec();
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof_with_lifetime(
        &dirty_store,
        &mut dirty_services,
        &prepared,
        &plaintext,
        1,
        Priority::Immediate,
        Some(1_000),
    );
    let plan = proof.blob.transfer_plan(&proof.manifest_bytes).unwrap();
    dirty_store
        .stage_verified_blob_source_with_lifetime(
            &proof.policy,
            &proof.blob,
            &proof.sealed,
            &plan,
            Some(VerifiedFiniteBlobAdmission::for_test(
                proof.blob.envelope_id(),
                u64::try_from(proof.sealed.len()).unwrap(),
                proof.blob.item_id(),
                proof.blob.blob_id(),
                proof.blob.priority(),
                1_000,
                0,
                first_checkpoint,
            )),
        )
        .expect("stage dirty-lag finite root");
    let second_generation = {
        let write = dirty_store.database.begin_write().unwrap();
        let continuity = custody::observe_continuity_write(
            &write,
            CustodySample {
                clock_id: [0xed; 16],
                tick_ms: 20,
            },
        )
        .unwrap();
        assert!(continuity.generation() > first_continuity.generation());
        write.commit().unwrap();
        continuity.generation()
    };
    set_maintenance_next_class(
        &dirty_store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
    );
    dirty_store
        .run_blob_maintenance_turn(maintenance_budget(64))
        .expect("establish dirty fenced pass");
    {
        let read = dirty_store.database.begin_read().unwrap();
        let metadata = read.open_table(pressure::BLOB_PRESSURE_METADATA).unwrap();
        assert_eq!(
            metadata
                .get("reanchor_target_generation")
                .unwrap()
                .unwrap()
                .value(),
            second_generation
        );
        assert_eq!(metadata.get("reanchor_dirty").unwrap().unwrap().value(), 1);
    }
    let current_generation = {
        let write = dirty_store.database.begin_write().unwrap();
        let continuity = custody::observe_continuity_write(
            &write,
            CustodySample {
                clock_id: [0xee; 16],
                tick_ms: 30,
            },
        )
        .unwrap();
        assert!(continuity.generation() > second_generation);
        write.commit().unwrap();
        continuity.generation()
    };
    {
        let write = dirty_store.database.begin_write().unwrap();
        assert!(!pressure::pressure_ready_write(&write).unwrap());
    }
    drop(dirty_store);
    let before_dirty_inspect = blob_current_admission_digest_path(&dirty_root.database);
    Store::inspect_existing(&dirty_root.database)
        .expect("read-only inspect accepts a lagging dirty fenced pass");
    assert_eq!(
        blob_current_admission_digest_path(&dirty_root.database),
        before_dirty_inspect
    );
    let dirty_store = Store::open_for_mission(&dirty_root.database, dirty_services.authority)
        .expect("writable open restarts dirty fenced pass");
    let read = dirty_store.database.begin_read().unwrap();
    let metadata = read.open_table(pressure::BLOB_PRESSURE_METADATA).unwrap();
    assert_eq!(
        metadata
            .get("reanchor_target_generation")
            .unwrap()
            .unwrap()
            .value(),
        current_generation
    );
    assert_eq!(metadata.get("reanchor_dirty").unwrap().unwrap().value(), 1);
    drop(metadata);
    drop(read);
    let write = dirty_store.database.begin_write().unwrap();
    assert!(!pressure::pressure_ready_write(&write).unwrap());
}
