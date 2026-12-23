use super::*;

fn assert_blob_lifecycle_reference(
    store: &Store,
    variant: BlobVariantId,
    owner_tag: u8,
    transfer: BlobTransferId,
    expected: bool,
) {
    let mut key = Vec::with_capacity(65);
    key.extend_from_slice(variant.as_bytes());
    key.push(owner_tag);
    key.extend_from_slice(transfer.as_bytes());
    let read = store
        .database
        .begin_read()
        .expect("lifecycle reference read");
    let present = read
        .open_table(lifecycle::BLOB_VARIANT_REFERENCES)
        .expect("lifecycle reference table")
        .get(key.as_slice())
        .expect("lifecycle reference lookup")
        .map(|value| value.value().to_vec());
    assert_eq!(present.as_deref(), expected.then_some(&[][..]));
}

#[test]
fn blob_lifecycle_admission_review_replay_without_live_root_fails_closed() {
    let root = BlobTestRoot::new("lifecycle-review-replay-root");
    let mut services = blob_services(0xe0);
    let plaintext = b"replay authority cannot stand in for a live publication".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("replay-root store");
    let proof = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 1);
    let (outcome, _, _) = commit_blob_proof(&store, &services, &proof, b"review-replay-root");
    assert!(outcome.inserted());
    let transfer = BlobTransferId::new(proof.blob.envelope_id());
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("replay-root transfer plan");

    let write = store
        .database
        .begin_write()
        .expect("remove live publication root");
    let removed = write
        .open_table(BLOB_PUBLICATIONS)
        .expect("publication table")
        .remove(transfer.as_bytes().as_slice())
        .expect("remove publication root")
        .map(|value| value.value().to_vec());
    assert!(removed.is_some());
    write.commit().expect("commit missing publication root");
    let before = blob_current_admission_digest(&store);

    let error = store
        .stage_verified_blob_source_with_policy(&proof.policy, &proof.blob, &proof.sealed, &plan)
        .expect_err("replay authority without its live root must fail closed");
    assert_blob_schema_invariant(&error);
    assert_eq!(blob_current_admission_digest(&store), before);
}

#[test]
fn blob_lifecycle_admission_review_local_retries_require_each_causal_point() {
    for (index, corruption) in [
        BlobCausalPointCorruption::ConflictingAcceptedDot,
        BlobCausalPointCorruption::LaggingPublisherHighWater,
        BlobCausalPointCorruption::MissingFrontier,
    ]
    .into_iter()
    .enumerate()
    {
        let root = BlobTestRoot::new(&format!("lifecycle-review-local-causal-{index}"));
        let mut services = blob_services(0xe1 + u8::try_from(index).expect("case index"));
        let plaintext = format!("local causal retry case {index}").into_bytes();
        let prepared = prepared_blob(&plaintext);
        let store = Store::open_for_mission(&root.database, services.authority)
            .expect("local causal store");
        let proof = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 1);
        let (outcome, operation, intent) = commit_blob_proof(
            &store,
            &services,
            &proof,
            format!("review-local-causal-{index}").as_bytes(),
        );
        let stored = outcome.blob().clone();
        corrupt_blob_causal_point(&store, &stored, corruption);
        let before = blob_current_admission_digest(&store);

        let exact_request = BlobOperationRequest::new(&operation, &intent);
        let exact_error = store
            .commit_reserved_blob_once_with_policy(
                &proof.policy,
                &exact_request,
                &proof.reservation,
                &proof.blob,
                &proof.sealed,
                &proof.completion,
            )
            .expect_err("exact operation retry requires durable causal points");
        assert_blob_schema_invariant(&exact_error);
        assert_eq!(blob_current_admission_digest(&store), before);

        let bound_operation =
            BlobOperationKey::new(format!("review-local-bound-causal-{index}").into_bytes())
                .expect("bound-existing operation");
        let bound_request = BlobOperationRequest::new(&bound_operation, &intent);
        let bound_error = store
            .commit_reserved_blob_once_with_policy(
                &proof.policy,
                &bound_request,
                &proof.reservation,
                &proof.blob,
                &proof.sealed,
                &proof.completion,
            )
            .expect_err("same-publication binding requires durable causal points");
        assert_blob_schema_invariant(&bound_error);
        assert_eq!(blob_current_admission_digest(&store), before);
        assert!(
            store
                .blob_for_operation(&bound_operation)
                .expect("bound operation lookup")
                .is_none()
        );
    }
}

#[test]
fn blob_lifecycle_admission_review_accepted_stage_requires_causal_points() {
    let root = BlobTestRoot::new("lifecycle-review-stage-causal");
    let mut services = blob_services(0xe4);
    let plaintext = b"accepted stage duplicate causal evidence".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("accepted-stage store");
    let proof = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 1);
    let (outcome, _, _) = commit_blob_proof(&store, &services, &proof, b"review-stage-causal");
    let stored = outcome.blob().clone();
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("accepted-stage transfer plan");
    corrupt_blob_causal_point(
        &store,
        &stored,
        BlobCausalPointCorruption::ConflictingAcceptedDot,
    );
    let before = blob_current_admission_digest(&store);

    let error = store
        .stage_verified_blob_source_with_policy(&proof.policy, &proof.blob, &proof.sealed, &plan)
        .expect_err("accepted stage duplicate requires causal authority");
    assert_blob_schema_invariant(&error);
    assert_eq!(blob_current_admission_digest(&store), before);
}

#[test]
fn blob_lifecycle_admission_review_accepted_promotion_requires_causal_points() {
    let root = BlobTestRoot::new("lifecycle-review-promotion-causal");
    let mut services = blob_services(0xe5);
    let plaintext = b"accepted promotion duplicate causal evidence".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("accepted-promotion store");
    let proof = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 1);
    let (outcome, _, _) = commit_blob_proof(&store, &services, &proof, b"review-promotion-causal");
    let stored = outcome.blob().clone();
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("accepted-promotion transfer plan");
    let content_completion = {
        let mut depot = store.blob_depot().expect("accepted-promotion depot");
        CoreBlobStore::begin_blob_with_lineage(
            &mut depot,
            plan.manifest(),
            plan.physical_lineage(),
        )
        .expect("activate accepted-promotion depot");
        let mut service = services
            .reader
            .blob_service_with_store(&blob_scope(), &blob_topic(), 1, depot)
            .expect("accepted-promotion reader service");
        service
            .verify_blob_content_completion(&proof.blob, &proof.manifest_bytes)
            .expect("accepted-promotion content completion")
    };
    let lineage = services
        .reader
        .verify_current_blob_lineage(&proof.blob)
        .expect("accepted-promotion lineage");
    corrupt_blob_causal_point(&store, &stored, BlobCausalPointCorruption::MissingFrontier);
    let before = blob_current_admission_digest(&store);

    let error = store
        .apply_verified_blob_with_policy(
            &proof.policy,
            &plan,
            &lineage,
            &proof.completion,
            &content_completion,
        )
        .expect_err("accepted promotion duplicate requires causal authority");
    assert_blob_schema_invariant(&error);
    assert_eq!(blob_current_admission_digest(&store), before);
}

#[test]
fn blob_lifecycle_admission_local_publication_retry_shared_variant_and_restart() {
    let root = BlobTestRoot::new("lifecycle-admission-local");
    let mut services = blob_services(0xd1);
    let plaintext = vec![0x41; SELECTED_BLOB_CHUNK_SIZE as usize + 29];
    let prepared = prepared_blob(&plaintext);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("lifecycle local store");

    let first_proof = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 1);
    let (first, first_operation, first_intent) =
        commit_blob_proof(&store, &services, &first_proof, b"lifecycle-local-first");
    assert!(matches!(first, BlobOnceOutcome::Inserted { .. }));
    let first_blob = first.blob().clone();
    let first_stats = store.blob_stats().expect("first lifecycle authority");
    assert_eq!(first_stats.lineage_fences, 1);
    assert_eq!(first_stats.replay_fences, 1);
    assert_eq!(first_stats.publication_lifecycle_rows, 1);
    assert_eq!(first_stats.variant_references, 1);
    assert_blob_lifecycle_reference(
        &store,
        first_blob.variant_id,
        1,
        first_blob.transfer_id,
        true,
    );

    let first_request = BlobOperationRequest::new(&first_operation, &first_intent);
    let retry = store
        .commit_reserved_blob_once_with_policy(
            &first_proof.policy,
            &first_request,
            &first_proof.reservation,
            &first_proof.blob,
            &first_proof.sealed,
            &first_proof.completion,
        )
        .expect("exact local retry");
    assert!(matches!(retry, BlobOnceOutcome::Existing { .. }));
    assert_eq!(
        store.blob_stats().expect("retry lifecycle authority"),
        first_stats
    );

    let second_proof = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 1);
    let (second, _, _) =
        commit_blob_proof(&store, &services, &second_proof, b"lifecycle-local-second");
    assert!(matches!(second, BlobOnceOutcome::Inserted { .. }));
    let second_blob = second.blob().clone();
    assert_eq!(second_blob.variant_id, first_blob.variant_id);
    assert_ne!(second_blob.transfer_id, first_blob.transfer_id);
    let shared_stats = store.blob_stats().expect("shared lifecycle authority");
    assert_eq!(shared_stats.lineage_fences, 1);
    assert_eq!(shared_stats.replay_fences, 2);
    assert_eq!(shared_stats.publication_lifecycle_rows, 2);
    assert_eq!(shared_stats.variant_references, 2);
    assert_blob_lifecycle_reference(
        &store,
        second_blob.variant_id,
        1,
        second_blob.transfer_id,
        true,
    );
    drop(store);

    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen local lifecycle store");
    assert_eq!(
        reopened.blob_stats().expect("reopened lifecycle authority"),
        shared_stats
    );
    assert_eq!(
        reopened
            .blob_for_operation(&first_operation)
            .expect("reopened exact operation")
            .expect("reopened publication")
            .transfer_id,
        first_blob.transfer_id
    );
}

#[test]
fn blob_lifecycle_admission_injected_failure_preserves_complete_before_image() {
    let root = BlobTestRoot::new("lifecycle-admission-rollback");
    let mut services = blob_services(0xd6);
    let plaintext = b"atomic admission before-image".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("atomic admission store");
    let proof = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 1);
    let operation =
        BlobOperationKey::new(b"lifecycle-admission-rollback".to_vec()).expect("operation");
    let intent = BlobPublicationIntent::new(
        services.publisher.identity(),
        blob_topic(),
        blob_scope(),
        Priority::Immediate,
        proof.blob.blob_id(),
    )
    .expect("Blob intent");
    let request = BlobOperationRequest::new(&operation, &intent);
    let before_stats = store.blob_stats().expect("before-image lifecycle stats");
    let before_digest = blob_current_admission_digest(&store);

    TEST_BLOB_ADMISSION_PRE_COMMIT_FAULT.set(true);
    let result = store.commit_reserved_blob_once_with_policy(
        &proof.policy,
        &request,
        &proof.reservation,
        &proof.blob,
        &proof.sealed,
        &proof.completion,
    );
    TEST_BLOB_ADMISSION_PRE_COMMIT_FAULT.set(false);

    assert!(
        matches!(
            &result,
            Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
                "injected Blob admission pre-commit failure"
            )))
        ),
        "unexpected injected admission result: {result:?}"
    );
    assert_eq!(
        blob_current_admission_digest(&store),
        before_digest,
        "all authority and application rows roll back together"
    );
    assert_eq!(
        store.blob_stats().expect("after-failure lifecycle stats"),
        before_stats
    );
    assert!(
        store
            .blob_for_operation(&operation)
            .expect("failed operation lookup")
            .is_none()
    );
    assert!(
        store
            .get_blob(BlobTransferId::new(proof.blob.envelope_id()))
            .expect("failed publication lookup")
            .is_none()
    );
    drop(store);

    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("restart after injected admission failure");
    assert_eq!(
        reopened
            .blob_stats()
            .expect("restarted before-image lifecycle stats"),
        before_stats
    );
}

#[test]
fn blob_lifecycle_local_publication_promotes_exact_pending_source_atomically() {
    for (index, inject_failure) in [false, true].into_iter().enumerate() {
        let root = BlobTestRoot::new(&format!("lifecycle-local-pending-{index}"));
        let mut services = blob_services(0x76 + u8::try_from(index).expect("case index"));
        let plaintext = vec![0x51 + u8::try_from(index).expect("case index"); 333];
        let prepared = prepared_blob(&plaintext);
        let store = Store::open_for_mission(&root.database, services.authority)
            .expect("local pending store");
        let proof = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 1);
        let plan = proof
            .blob
            .transfer_plan(&proof.manifest_bytes)
            .expect("local pending plan");
        let transfer = BlobTransferId::new(proof.blob.envelope_id());
        assert_eq!(
            store
                .stage_verified_blob_source_with_policy(
                    &proof.policy,
                    &proof.blob,
                    &proof.sealed,
                    &plan,
                )
                .expect("stage exact local pending source"),
            BlobSourceStageOutcome::Inserted
        );
        let (carrier_object, carrier_total, carrier_prefix) = {
            let mut depot = store.blob_depot().expect("local pending depot");
            CoreBlobStore::begin_blob_with_lineage(
                &mut depot,
                plan.manifest(),
                plan.physical_lineage(),
            )
            .expect("activate local pending plan");
            let carrier = plan
                .build_carrier(&mut depot, 0)
                .expect("build local pending carrier");
            let object = BlobCarrierObjectId::new(carrier.object_id().wire_bytes())
                .expect("typed local pending carrier");
            let total = u64::try_from(carrier.bytes().len()).expect("carrier total");
            let prefix = carrier
                .bytes()
                .chunks(MAX_BLOB_NETWORK_RANGE_BYTES)
                .next()
                .expect("nonempty local pending carrier")
                .to_vec();
            (object, total, prefix)
        };
        assert!(matches!(
            store
                .append_blob_carrier_prefix_with_policy(
                    &proof.policy,
                    transfer,
                    carrier_object,
                    carrier_total,
                    0,
                    &carrier_prefix,
                )
                .expect("append local pending carrier prefix"),
            BlobCarrierAppendOutcome::Appended(_)
        ));
        let before_stats = store.blob_stats().expect("staged local pending stats");
        let before_digest = blob_current_admission_digest(&store);
        assert_eq!(before_stats.pending_sources, 1);
        assert_eq!(before_stats.carrier_prefixes, 1);
        assert_blob_lifecycle_reference(&store, proof.completion.variant_id, 2, transfer, true);

        let operation = BlobOperationKey::new(format!("local-pending-{index}").into_bytes())
            .expect("local pending operation");
        let intent = BlobPublicationIntent::new(
            services.publisher.identity(),
            blob_topic(),
            blob_scope(),
            Priority::Immediate,
            proof.blob.blob_id(),
        )
        .expect("local pending intent");
        let request = BlobOperationRequest::new(&operation, &intent);
        TEST_BLOB_ADMISSION_PRE_COMMIT_FAULT.set(inject_failure);
        let result = store.commit_reserved_blob_once_with_policy(
            &proof.policy,
            &request,
            &proof.reservation,
            &proof.blob,
            &proof.sealed,
            &proof.completion,
        );
        TEST_BLOB_ADMISSION_PRE_COMMIT_FAULT.set(false);

        if inject_failure {
            assert_blob_schema_invariant(&result.expect_err("injected local pending failure"));
            assert_eq!(blob_current_admission_digest(&store), before_digest);
            assert_eq!(
                store.blob_stats().expect("rolled-back pending stats"),
                before_stats
            );
            assert!(
                store
                    .pending_blob_source(transfer)
                    .expect("rolled-back pending lookup")
                    .is_some()
            );
            assert!(
                store
                    .blob_carrier_prefix_status(transfer, carrier_object)
                    .expect("rolled-back prefix lookup")
                    .is_some()
            );
            assert_blob_lifecycle_reference(&store, proof.completion.variant_id, 2, transfer, true);
            assert_blob_lifecycle_reference(
                &store,
                proof.completion.variant_id,
                1,
                transfer,
                false,
            );
        } else {
            assert!(
                result
                    .expect("publish exact local pending source")
                    .inserted()
            );
            let stats = store.blob_stats().expect("promoted local pending stats");
            assert_eq!(stats.pending_sources, 0);
            assert_eq!(stats.carrier_prefixes, 0);
            assert_eq!(stats.network_staging_bytes, 0);
            assert!(
                store
                    .pending_blob_source(transfer)
                    .expect("promoted pending lookup")
                    .is_none()
            );
            assert!(
                store
                    .blob_carrier_prefix_status(transfer, carrier_object)
                    .expect("promoted prefix lookup")
                    .is_none()
            );
            assert_blob_lifecycle_reference(
                &store,
                proof.completion.variant_id,
                2,
                transfer,
                false,
            );
            assert_blob_lifecycle_reference(&store, proof.completion.variant_id, 1, transfer, true);
        }
        drop(store);
        Store::open_for_mission(&root.database, services.authority)
            .expect("immediate reopen after local pending commit attempt");
    }
}

#[test]
fn blob_lifecycle_admission_pending_retry_abort_promotion_and_conflicts() {
    let source_root = BlobTestRoot::new("lifecycle-admission-network-source");
    let target_root = BlobTestRoot::new("lifecycle-admission-network-target");
    let mut services = blob_services(0xd2);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("lifecycle source store");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("lifecycle target store");
    let plaintext = vec![0x52; SELECTED_BLOB_CHUNK_SIZE as usize + 37];
    let prepared = prepared_blob(&plaintext);

    let first = prepare_blob_proof(&source, &mut services, &prepared, &plaintext, 1);
    let (first_source_publication, _, _) =
        commit_blob_proof(&source, &services, &first, b"lifecycle-source-first");
    assert!(first_source_publication.inserted());
    let second = prepare_blob_proof(&source, &mut services, &prepared, &plaintext, 1);
    let (second_source_publication, _, _) =
        commit_blob_proof(&source, &services, &second, b"lifecycle-source-second");
    assert!(second_source_publication.inserted());
    let first_plan = first
        .blob
        .transfer_plan(&first.manifest_bytes)
        .expect("first lifecycle transfer plan");
    let second_plan = second
        .blob
        .transfer_plan(&second.manifest_bytes)
        .expect("second lifecycle transfer plan");
    let first_transfer = BlobTransferId::new(first.blob.envelope_id());
    let second_transfer = BlobTransferId::new(second.blob.envelope_id());
    let variant = BlobVariantId::for_content(
        first_plan.manifest().id(),
        first_plan.manifest().content_group(),
        first_plan.manifest().content_epoch(),
    );
    let policy = target.control_policy_snapshot().expect("target policy");

    assert_eq!(
        target
            .stage_verified_blob_source_with_policy(
                &policy,
                &first.blob,
                &first.sealed,
                &first_plan,
            )
            .expect("stage first pending source"),
        BlobSourceStageOutcome::Inserted
    );
    let first_pending_stats = target.blob_stats().expect("first pending lifecycle");
    assert_eq!(first_pending_stats.lineage_fences, 1);
    assert_eq!(first_pending_stats.replay_fences, 0);
    assert_eq!(first_pending_stats.publication_lifecycle_rows, 0);
    assert_eq!(first_pending_stats.variant_references, 1);
    assert_blob_lifecycle_reference(&target, variant, 2, first_transfer, true);
    assert_eq!(
        target
            .stage_verified_blob_source_with_policy(
                &policy,
                &first.blob,
                &first.sealed,
                &first_plan,
            )
            .expect("retry first pending source"),
        BlobSourceStageOutcome::Duplicate
    );
    assert_eq!(
        target.blob_stats().expect("pending retry lifecycle"),
        first_pending_stats
    );

    assert_eq!(
        target
            .stage_verified_blob_source_with_policy(
                &policy,
                &second.blob,
                &second.sealed,
                &second_plan,
            )
            .expect("stage shared pending source"),
        BlobSourceStageOutcome::Inserted
    );
    assert_eq!(
        target
            .blob_stats()
            .expect("shared pending lifecycle")
            .variant_references,
        2
    );
    assert_blob_lifecycle_reference(&target, variant, 2, second_transfer, true);
    assert!(
        target
            .abort_pending_blob_source(second_transfer)
            .expect("abort exact pending source")
    );
    let after_abort = target.blob_stats().expect("pending abort lifecycle");
    assert_eq!(after_abort.lineage_fences, 1);
    assert_eq!(after_abort.variant_references, 1);
    assert_blob_lifecycle_reference(&target, variant, 2, second_transfer, false);

    transfer_all_blob_carriers(&source, &target, &policy, &first_plan);
    let depot_completion = target
        .completed_pending_blob_with_policy(
            &policy,
            first_transfer,
            &first.blob,
            &first.manifest_bytes,
            &first_plan,
        )
        .expect("pending completion");
    let content_completion = {
        let depot = target
            .blob_depot_for_authenticated_read(&depot_completion)
            .expect("authenticated target depot");
        let mut service = services
            .reader
            .blob_service_with_store(&blob_scope(), &blob_topic(), 1, depot)
            .expect("target content verifier");
        service
            .verify_blob_content_completion(&first.blob, &first.manifest_bytes)
            .expect("fresh target content completion")
    };
    let lineage = services
        .reader
        .verify_current_blob_lineage(&first.blob)
        .expect("current target lineage");
    let promoted = target
        .apply_verified_blob_with_policy(
            &policy,
            &first_plan,
            &lineage,
            &depot_completion,
            &content_completion,
        )
        .expect("promote pending source");
    assert!(matches!(promoted, ApplyOutcome::Inserted { .. }));
    let promoted_stats = target.blob_stats().expect("promoted lifecycle");
    assert_eq!(promoted_stats.lineage_fences, 1);
    assert_eq!(promoted_stats.replay_fences, 1);
    assert_eq!(promoted_stats.publication_lifecycle_rows, 1);
    assert_eq!(promoted_stats.variant_references, 1);
    assert_blob_lifecycle_reference(&target, variant, 2, first_transfer, false);
    assert_blob_lifecycle_reference(&target, variant, 1, first_transfer, true);
    assert!(matches!(
        target
            .apply_verified_blob_with_policy(
                &policy,
                &first_plan,
                &lineage,
                &depot_completion,
                &content_completion,
            )
            .expect("duplicate promotion"),
        ApplyOutcome::Duplicate { .. }
    ));
    assert_eq!(
        target.blob_stats().expect("duplicate promotion lifecycle"),
        promoted_stats
    );

    let resealed = services
        .publisher
        .seal_blob_manifest(first.blob.header(), &first.manifest_bytes)
        .expect("re-seal exact Blob semantics")
        .bytes;
    let reroute = services
        .reader
        .verify_blob(&resealed)
        .expect("verify re-sealed route");
    let (represented, represented_manifest) = match services
        .reader
        .verify_blob_content(reroute, &resealed)
        .expect("verify re-sealed content")
    {
        BlobContentVerification::ContentVerified {
            blob,
            manifest_bytes,
        } => (blob, manifest_bytes),
        BlobContentVerification::RouteOnly(_) => panic!("member unexpectedly route-only"),
    };
    assert_eq!(represented.item_id(), first.blob.item_id());
    assert_ne!(represented.envelope_id(), first.blob.envelope_id());
    let represented_plan = represented
        .transfer_plan(&represented_manifest)
        .expect("represented transfer plan");
    let representation_error = target
        .stage_verified_blob_source_with_policy(&policy, &represented, &resealed, &represented_plan)
        .expect_err("same semantic publication with another source must fail");
    assert_eq!(
        representation_error.to_string(),
        "Blob source representation conflicts with permanent replay authority"
    );

    let equivocation_plaintext = b"same publisher dot with different Blob semantics";
    let equivocation_prepared = prepared_blob(equivocation_plaintext);
    let equivocation_finished = finish_variant(
        &source,
        &services.publisher,
        &equivocation_prepared,
        equivocation_plaintext,
        1,
    )
    .expect("finish equivocation variant");
    let equivocation_header = first
        .reservation
        .header(
            Priority::Immediate,
            equivocation_finished.route_commitment(),
            u64::try_from(equivocation_finished.manifest_bytes().len())
                .expect("equivocation manifest length"),
            1,
        )
        .expect("equivocation header");
    let equivocation_sealed = services
        .publisher
        .seal_blob_manifest(&equivocation_header, equivocation_finished.manifest_bytes())
        .expect("seal equivocation source")
        .bytes;
    let equivocation_route = services
        .reader
        .verify_blob(&equivocation_sealed)
        .expect("verify equivocation route");
    let (equivocation_blob, equivocation_manifest) = match services
        .reader
        .verify_blob_content(equivocation_route, &equivocation_sealed)
        .expect("verify equivocation content")
    {
        BlobContentVerification::ContentVerified {
            blob,
            manifest_bytes,
        } => (blob, manifest_bytes),
        BlobContentVerification::RouteOnly(_) => panic!("member unexpectedly route-only"),
    };
    assert_ne!(equivocation_blob.item_id(), first.blob.item_id());
    assert_eq!(
        equivocation_blob.header().stamp.dot,
        first.blob.header().stamp.dot
    );
    let equivocation_plan = equivocation_blob
        .transfer_plan(&equivocation_manifest)
        .expect("equivocation transfer plan");
    assert!(matches!(
        target.stage_verified_blob_source_with_policy(
            &policy,
            &equivocation_blob,
            &equivocation_sealed,
            &equivocation_plan,
        ),
        Err(StoreError::CausalEquivocation { .. })
    ));
    assert_eq!(
        target.blob_stats().expect("conflict lifecycle"),
        promoted_stats
    );
    drop(target);

    let reopened = Store::open_for_mission(&target_root.database, services.authority)
        .expect("reopen promoted lifecycle store");
    assert_eq!(
        reopened.blob_stats().expect("reopened promoted lifecycle"),
        promoted_stats
    );
    assert_blob_lifecycle_reference(&reopened, variant, 1, first_transfer, true);
}

#[test]
fn blob_lifecycle_admission_separate_caps_are_atomic_and_matching_fences_remain_usable() {
    let lineage_source_root = BlobTestRoot::new("lifecycle-lineage-cap-source");
    let lineage_target_root = BlobTestRoot::new("lifecycle-lineage-cap-target");
    let mut lineage_services = blob_services(0xd3);
    let lineage_source =
        Store::open_for_mission(&lineage_source_root.database, lineage_services.authority)
            .expect("lineage source");
    let lineage_limits =
        BlobLifecycleLimits::new(1, 97, 4, 4 * 185, 4).expect("lineage lifecycle limits");
    let lineage_target = Store::open_with_all_limits_for_mission(
        &lineage_target_root.database,
        StoreLimits::default(),
        BlobDepotLimits::default(),
        EventOperationLimits::DEFAULT,
        lineage_limits,
        lineage_services.authority,
    )
    .expect("lineage target");
    let first_plaintext = b"first permanent lineage";
    let first_prepared = prepared_blob(first_plaintext);
    let first = prepare_blob_proof(
        &lineage_source,
        &mut lineage_services,
        &first_prepared,
        first_plaintext,
        1,
    );
    let first_plan = first
        .blob
        .transfer_plan(&first.manifest_bytes)
        .expect("first lineage plan");
    let lineage_policy = lineage_target
        .control_policy_snapshot()
        .expect("lineage policy");
    assert_eq!(
        lineage_target
            .stage_verified_blob_source_with_policy(
                &lineage_policy,
                &first.blob,
                &first.sealed,
                &first_plan,
            )
            .expect("fill lineage fence"),
        BlobSourceStageOutcome::Inserted
    );
    let first_transfer = BlobTransferId::new(first.blob.envelope_id());
    assert!(
        lineage_target
            .abort_pending_blob_source(first_transfer)
            .expect("abort first lineage root")
    );
    let fenced = lineage_target
        .blob_stats()
        .expect("lineage fence retained without root");
    assert_eq!(fenced.lineage_fences, 1);
    assert_eq!(fenced.variant_references, 0);
    assert_eq!(
        lineage_target
            .stage_verified_blob_source_with_policy(
                &lineage_policy,
                &first.blob,
                &first.sealed,
                &first_plan,
            )
            .expect("matching lineage remains usable at capacity"),
        BlobSourceStageOutcome::Inserted
    );
    assert!(
        lineage_target
            .abort_pending_blob_source(first_transfer)
            .expect("abort matching lineage retry")
    );
    assert_eq!(
        lineage_target
            .blob_stats()
            .expect("matching lineage cleanup"),
        fenced
    );
    let second_plaintext = b"new lineage beyond its permanent cap";
    let second_prepared = prepared_blob(second_plaintext);
    let second = prepare_blob_proof(
        &lineage_source,
        &mut lineage_services,
        &second_prepared,
        second_plaintext,
        1,
    );
    let second_plan = second
        .blob
        .transfer_plan(&second.manifest_bytes)
        .expect("second lineage plan");
    assert!(matches!(
        lineage_target.stage_verified_blob_source_with_policy(
            &lineage_policy,
            &second.blob,
            &second.sealed,
            &second_plan,
        ),
        Err(StoreError::Blob(
            BlobStoreError::LineageFenceCapacity { .. }
        ))
    ));
    assert_eq!(
        lineage_target
            .blob_stats()
            .expect("lineage capacity is non-mutating"),
        fenced
    );

    let replay_root = BlobTestRoot::new("lifecycle-replay-cap");
    let mut replay_services = blob_services(0xd4);
    let replay_limits =
        BlobLifecycleLimits::new(4, 4 * 97, 1, 185, 4).expect("replay lifecycle limits");
    let replay_store = Store::open_with_all_limits_for_mission(
        &replay_root.database,
        StoreLimits::default(),
        BlobDepotLimits::default(),
        EventOperationLimits::DEFAULT,
        replay_limits,
        replay_services.authority,
    )
    .expect("replay store");
    let replay_plaintext = b"shared variant at replay capacity";
    let replay_prepared = prepared_blob(replay_plaintext);
    let replay_first = prepare_blob_proof(
        &replay_store,
        &mut replay_services,
        &replay_prepared,
        replay_plaintext,
        1,
    );
    let (first_outcome, first_operation, first_intent) = commit_blob_proof(
        &replay_store,
        &replay_services,
        &replay_first,
        b"replay-cap-first",
    );
    assert!(first_outcome.inserted());
    let full_replay_stats = replay_store.blob_stats().expect("full replay stats");
    let first_request = BlobOperationRequest::new(&first_operation, &first_intent);
    assert!(matches!(
        replay_store
            .commit_reserved_blob_once_with_policy(
                &replay_first.policy,
                &first_request,
                &replay_first.reservation,
                &replay_first.blob,
                &replay_first.sealed,
                &replay_first.completion,
            )
            .expect("matching replay remains usable at capacity"),
        BlobOnceOutcome::Existing { .. }
    ));
    let replay_second = prepare_blob_proof(
        &replay_store,
        &mut replay_services,
        &replay_prepared,
        replay_plaintext,
        1,
    );
    let second_operation =
        BlobOperationKey::new(b"replay-cap-second".to_vec()).expect("second operation");
    let second_intent = BlobPublicationIntent::new(
        replay_services.publisher.identity(),
        blob_topic(),
        blob_scope(),
        Priority::Immediate,
        replay_prepared.id(),
    )
    .expect("second replay intent");
    let second_request = BlobOperationRequest::new(&second_operation, &second_intent);
    assert!(matches!(
        replay_store.commit_reserved_blob_once_with_policy(
            &replay_second.policy,
            &second_request,
            &replay_second.reservation,
            &replay_second.blob,
            &replay_second.sealed,
            &replay_second.completion,
        ),
        Err(StoreError::Blob(BlobStoreError::ReplayFenceCapacity { .. }))
    ));
    assert_eq!(
        replay_store
            .blob_stats()
            .expect("replay capacity is non-mutating"),
        full_replay_stats
    );
    assert!(
        replay_store
            .blob_for_operation(&second_operation)
            .expect("second operation lookup")
            .is_none()
    );

    let publication_root = BlobTestRoot::new("lifecycle-publication-cap");
    let mut publication_services = blob_services(0xd5);
    let publication_limits =
        BlobLifecycleLimits::new(4, 4 * 97, 4, 4 * 185, 1).expect("publication lifecycle limits");
    let publication_store = Store::open_with_all_limits_for_mission(
        &publication_root.database,
        StoreLimits::default(),
        BlobDepotLimits::default(),
        EventOperationLimits::DEFAULT,
        publication_limits,
        publication_services.authority,
    )
    .expect("publication store");
    let publication_plaintext = b"shared variant at publication capacity";
    let publication_prepared = prepared_blob(publication_plaintext);
    let publication_first = prepare_blob_proof(
        &publication_store,
        &mut publication_services,
        &publication_prepared,
        publication_plaintext,
        1,
    );
    let (publication_outcome, _, _) = commit_blob_proof(
        &publication_store,
        &publication_services,
        &publication_first,
        b"publication-cap-first",
    );
    assert!(publication_outcome.inserted());
    let full_publication_stats = publication_store
        .blob_stats()
        .expect("full publication stats");
    let publication_second = prepare_blob_proof(
        &publication_store,
        &mut publication_services,
        &publication_prepared,
        publication_plaintext,
        1,
    );
    let publication_operation =
        BlobOperationKey::new(b"publication-cap-second".to_vec()).expect("publication operation");
    let publication_intent = BlobPublicationIntent::new(
        publication_services.publisher.identity(),
        blob_topic(),
        blob_scope(),
        Priority::Immediate,
        publication_prepared.id(),
    )
    .expect("publication intent");
    let publication_request =
        BlobOperationRequest::new(&publication_operation, &publication_intent);
    assert!(matches!(
        publication_store.commit_reserved_blob_once_with_policy(
            &publication_second.policy,
            &publication_request,
            &publication_second.reservation,
            &publication_second.blob,
            &publication_second.sealed,
            &publication_second.completion,
        ),
        Err(StoreError::Blob(
            BlobStoreError::PublicationLifecycleCapacity { .. }
        ))
    ));
    assert_eq!(
        publication_store
            .blob_stats()
            .expect("publication capacity is non-mutating"),
        full_publication_stats
    );
    assert!(
        publication_store
            .blob_for_operation(&publication_operation)
            .expect("publication operation lookup")
            .is_none()
    );
}
