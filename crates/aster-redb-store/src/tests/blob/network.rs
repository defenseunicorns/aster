use super::*;

#[test]
fn pending_carrier_work_for_multiple_sources_is_redb_only_and_read_only() {
    let source_root = BlobTestRoot::new("pending-work-source");
    let target_root = BlobTestRoot::new("pending-work-target");
    let mut services = blob_services(0xb0);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("pending-work source store");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("pending-work target store");
    let policy = target
        .control_policy_snapshot()
        .expect("pending-work policy");
    for index in 0..8u8 {
        let plaintext = vec![0x80 | index; 64 + usize::from(index)];
        let prepared = prepared_blob(&plaintext);
        publish_blob(
            &target,
            &mut services,
            &prepared,
            &plaintext,
            1,
            format!("pending-work-completed-{index}").as_bytes(),
        );
        publish_blob(
            &source,
            &mut services,
            &prepared,
            &plaintext,
            1,
            format!("pending-work-source-history-{index}").as_bytes(),
        );
    }
    let mut pending = Vec::new();
    for plaintext in [
        vec![0x31; SELECTED_BLOB_CHUNK_SIZE as usize + 7],
        vec![0x52; 2 * SELECTED_BLOB_CHUNK_SIZE as usize + 11],
    ] {
        let prepared = prepared_blob(&plaintext);
        let proof = prepare_blob_proof(&source, &mut services, &prepared, &plaintext, 1);
        let plan = proof
            .blob
            .transfer_plan(&proof.manifest_bytes)
            .expect("pending-work transfer plan");
        let transfer = BlobTransferId::new(proof.blob.envelope_id());
        assert_eq!(
            target
                .stage_verified_blob_source_with_policy(&policy, &proof.blob, &proof.sealed, &plan,)
                .expect("stage pending-work source"),
            BlobSourceStageOutcome::Inserted
        );
        let (published, _, _) = commit_blob_proof(
            &source,
            &services,
            &proof,
            format!("pending-work-source-{}", pending.len()).as_bytes(),
        );
        assert!(published.inserted());
        pending.push((transfer, plan));
    }

    let pending_visits_before = test_pending_blob_source_rows_visited();
    let mut pending_only = Vec::new();
    target
        .visit_pending_blob_sources(None, |source| pending_only.push(source.transfer_id))
        .expect("visit pending-only projections");
    pending_only.sort_unstable();
    assert_eq!(pending_only, {
        let mut expected = pending
            .iter()
            .map(|(transfer, _)| *transfer)
            .collect::<Vec<_>>();
        expected.sort_unstable();
        expected
    });
    assert_eq!(
        test_pending_blob_source_rows_visited() - pending_visits_before,
        u64::try_from(pending.len()).expect("pending row count"),
        "completed sources leaked into the pending-only visitor"
    );

    let before_io = depot::test_depot_io_counts(&target);
    let before_stats = target.blob_stats().expect("pending-work initial stats");
    let mut ordered_sources = pending
        .iter()
        .map(|(transfer, _)| *transfer)
        .collect::<Vec<_>>();
    ordered_sources.sort_unstable();
    assert_eq!(
        target
            .next_pending_blob_source_with_policy(&policy, None)
            .expect("select first pending source")
            .map(|source| source.transfer_id),
        ordered_sources.first().copied()
    );
    assert_eq!(
        target
            .next_pending_blob_source_with_policy(&policy, ordered_sources.first().copied())
            .expect("select successor pending source")
            .map(|source| source.transfer_id),
        ordered_sources.get(1).copied()
    );
    assert_eq!(
        target
            .next_pending_blob_source_with_policy(&policy, ordered_sources.get(1).copied())
            .expect("wrap pending source selection")
            .map(|source| source.transfer_id),
        ordered_sources.first().copied()
    );
    for (transfer, plan) in &pending {
        let work = target
            .pending_blob_carrier_work_with_policy(&policy, *transfer, plan)
            .expect("enumerate exact pending carrier work");
        assert_eq!(
            u64::try_from(work.len()).expect("pending work count"),
            plan.manifest().chunk_count()
        );
        assert_eq!(
            target
                .pending_blob_remaining_count_with_policy(&policy, *transfer, plan)
                .expect("count exact pending carrier work"),
            plan.manifest().chunk_count()
        );
    }
    assert_eq!(
        depot::test_depot_io_counts(&target),
        before_io,
        "pending work queries cannot open, audit, or mutate the physical depot"
    );
    assert_eq!(
        target.blob_stats().expect("pending-work final stats"),
        before_stats,
        "pending work queries are durable-state neutral"
    );
}

#[test]
fn pending_transfer_progress_counts_durable_prefixes_and_committed_carriers_across_reopen() {
    // Break caught: a status implementation that counts only prefix rows
    // reports progress falling back to zero after a complete carrier moves
    // into the durable depot.
    let source_root = BlobTestRoot::new("transfer-progress-source");
    let target_root = BlobTestRoot::new("transfer-progress-target");
    let mut services = blob_services(0xb1);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("transfer-progress source store");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("transfer-progress target store");
    let policy = target
        .control_policy_snapshot()
        .expect("transfer-progress policy");
    let plaintext = vec![0x63; SELECTED_BLOB_CHUNK_SIZE as usize + 7];
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof(&source, &mut services, &prepared, &plaintext, 1);
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("transfer-progress plan");
    let transfer = BlobTransferId::new(proof.blob.envelope_id());
    target
        .stage_verified_blob_source_with_policy(&policy, &proof.blob, &proof.sealed, &plan)
        .expect("stage transfer-progress source");

    let waiting = target
        .pending_blob_transfer_progress_with_policy(&policy)
        .expect("waiting transfer progress");
    assert_eq!(waiting.pending.len(), 1);
    assert_eq!(waiting.pending[0].source.transfer_id, transfer);
    assert_eq!(waiting.pending[0].total_carriers, 2);
    assert_eq!(waiting.pending[0].durable_carriers, 0);
    assert_eq!(waiting.pending[0].durable_carrier_bytes, 0);
    assert!(waiting.pending[0].total_carrier_bytes > 0);

    let mut source_depot = source.blob_depot().expect("source transfer depot");
    CoreBlobStore::begin_blob_with_lineage(
        &mut source_depot,
        plan.manifest(),
        plan.physical_lineage(),
    )
    .expect("activate source transfer plan");
    let carrier = plan
        .build_carrier(&mut source_depot, 0)
        .expect("build first transfer carrier");
    let object =
        BlobCarrierObjectId::new(carrier.object_id().wire_bytes()).expect("typed first carrier");
    let total_len = u64::try_from(carrier.bytes().len()).expect("first carrier length");
    let first_range_len = carrier.bytes().len().min(MAX_BLOB_NETWORK_RANGE_BYTES);
    pressure::reset_transition_full_scan_rows_for_test();
    target
        .append_blob_carrier_prefix_with_policy(
            &policy,
            transfer,
            object,
            total_len,
            0,
            &carrier.bytes()[..first_range_len],
        )
        .expect("append first transfer range");
    assert_eq!(
        pressure::transition_full_scan_rows_for_test(),
        0,
        "carrier-prefix transition must not enumerate unrelated Blob state",
    );

    let partial = target
        .pending_blob_transfer_progress_with_policy(&policy)
        .expect("partial transfer progress");
    assert_eq!(partial.pending[0].durable_carriers, 0);
    assert_eq!(
        partial.pending[0].durable_carrier_bytes,
        u64::try_from(first_range_len).expect("first range length")
    );

    for (range_index, range) in carrier
        .bytes()
        .chunks(MAX_BLOB_NETWORK_RANGE_BYTES)
        .enumerate()
        .skip(1)
    {
        let offset =
            u64::try_from(range_index * MAX_BLOB_NETWORK_RANGE_BYTES).expect("carrier offset");
        target
            .append_blob_carrier_prefix_with_policy(
                &policy, transfer, object, total_len, offset, range,
            )
            .expect("append remaining transfer range");
    }
    target
        .commit_complete_blob_carrier_with_policy(&policy, transfer, object, &plan)
        .expect("commit first transfer carrier");

    let committed = target
        .pending_blob_transfer_progress_with_policy(&policy)
        .expect("committed transfer progress");
    assert_eq!(committed.pending[0].durable_carriers, 1);
    assert_eq!(committed.pending[0].durable_carrier_bytes, total_len);
    drop(target);

    let reopened = Store::open_for_mission(&target_root.database, services.authority)
        .expect("reopen transfer-progress target");
    assert_eq!(
        reopened
            .pending_blob_transfer_progress_with_policy(&policy)
            .expect("reopened transfer progress"),
        committed
    );
}

#[test]
fn carrier_cursor_read_and_cas_are_global_audit_free() {
    let root = BlobTestRoot::new("carrier-cursor-hot-path");
    let services = blob_services(0xaf);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("carrier cursor store");
    let peer = services.publisher.identity();
    let source = BlobTransferId::new([0x41; 32]);
    let mut object = [0x52; BLOB_CARRIER_OBJECT_ID_BYTES];
    object[0] = 2;
    let cursor = BlobCarrierFetchCursor::new(
        source,
        BlobCarrierObjectId::new(object).expect("typed carrier cursor object"),
    );

    let audits = test_blob_network_global_audits();
    assert_eq!(
        store
            .blob_carrier_fetch_cursor(peer)
            .expect("absent cursor read"),
        None
    );
    assert_eq!(
        test_blob_network_global_audits(),
        audits,
        "an unavailable range that does not call CAS cannot trigger a global audit"
    );

    assert!(
        store
            .compare_and_advance_blob_carrier_fetch_cursor(peer, None, cursor)
            .expect("insert exact cursor")
    );
    assert_eq!(
        test_blob_network_global_audits(),
        audits,
        "cursor CAS cannot trigger a global Blob-network audit"
    );
    assert_eq!(
        store
            .blob_carrier_fetch_cursor(peer)
            .expect("load inserted cursor"),
        Some(cursor)
    );
    assert!(
        store
            .compare_and_advance_blob_carrier_fetch_cursor(peer, None, cursor)
            .expect("idempotent cursor replay")
    );
    assert_eq!(test_blob_network_global_audits(), audits);
}

#[test]
fn carrier_commit_serializes_abort_after_its_exact_snapshot() {
    let source_root = BlobTestRoot::new("carrier-commit-abort-source");
    let target_root = BlobTestRoot::new("carrier-commit-abort-target");
    let mut services = blob_services(0xae);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("commit-abort source store");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("commit-abort target store");
    let plaintext = vec![0x6e; SELECTED_BLOB_CHUNK_SIZE as usize];
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof(&source, &mut services, &prepared, &plaintext, 1);
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("commit-abort transfer plan");
    let policy = target
        .control_policy_snapshot()
        .expect("commit-abort policy");
    let transfer = BlobTransferId::new(proof.blob.envelope_id());
    target
        .stage_verified_blob_source_with_policy(&policy, &proof.blob, &proof.sealed, &plan)
        .expect("stage commit-abort source");
    let carrier = {
        let mut depot = source.blob_depot().expect("source carrier depot");
        CoreBlobStore::begin_blob_with_lineage(
            &mut depot,
            plan.manifest(),
            plan.physical_lineage(),
        )
        .expect("activate source carrier plan");
        plan.build_carrier(&mut depot, 0)
            .expect("build commit-abort carrier")
    };
    let object = BlobCarrierObjectId::new(carrier.object_id().wire_bytes())
        .expect("commit-abort carrier id");
    let total_len = u64::try_from(carrier.bytes().len()).expect("carrier length");
    let mut offset = 0u64;
    for range in carrier.bytes().chunks(MAX_BLOB_NETWORK_RANGE_BYTES) {
        target
            .append_blob_carrier_prefix_with_policy(
                &policy, transfer, object, total_len, offset, range,
            )
            .expect("stage complete carrier prefix");
        offset += u64::try_from(range.len()).expect("carrier range length");
    }

    let (reached_send, reached_receive) = std::sync::mpsc::sync_channel(0);
    let (release_send, release_receive) = std::sync::mpsc::sync_channel(0);
    target.set_blob_carrier_commit_post_snapshot_gate(reached_send, release_receive);
    let abort_started = std::sync::Barrier::new(2);
    let (abort_done_send, abort_done_receive) = std::sync::mpsc::channel();
    let audits = test_blob_network_global_audits();
    std::thread::scope(|scope| {
        let commit = scope.spawn(|| {
            target.commit_complete_blob_carrier_with_policy(&policy, transfer, object, &plan)
        });
        reached_receive
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("commit reached its depot-locked exact snapshot");
        let abort = scope.spawn(|| {
            abort_started.wait();
            let result = target.abort_pending_blob_source(transfer);
            abort_done_send
                .send(())
                .expect("report completed abort attempt");
            result
        });
        abort_started.wait();
        assert!(matches!(
            abort_done_receive.recv_timeout(std::time::Duration::from_millis(100)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        release_send
            .send(())
            .expect("release depot-locked carrier commit");
        assert_eq!(
            commit
                .join()
                .expect("join carrier commit")
                .expect("commit carrier before abort"),
            BlobCarrierCommitOutcome::Committed
        );
        assert!(
            abort
                .join()
                .expect("join pending abort")
                .expect("abort after carrier commit")
        );
    });
    assert_eq!(
        test_blob_network_global_audits(),
        audits,
        "commit/abort serialization cannot invoke a global network audit"
    );
    assert!(
        target
            .pending_blob_source(transfer)
            .expect("pending source after abort")
            .is_none()
    );
}

#[test]
fn network_blob_stages_transfers_promotes_serves_and_reopens() {
    let source_root = BlobTestRoot::new("network-source");
    let target_root = BlobTestRoot::new("network-target");
    let mut services = blob_services(0xb1);
    let source =
        Store::open_for_mission(&source_root.database, services.authority).expect("source store");
    let target =
        Store::open_for_mission(&target_root.database, services.authority).expect("target store");
    let plaintext = vec![0x5a; SELECTED_BLOB_CHUNK_SIZE as usize + 31];
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof(&source, &mut services, &prepared, &plaintext, 1);
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("authenticated transfer plan");
    let policy = target.control_policy_snapshot().expect("target policy");
    let stage_audits = test_blob_network_global_audits();
    assert_eq!(
        target
            .stage_verified_blob_source_with_policy(&policy, &proof.blob, &proof.sealed, &plan,)
            .expect("stage source"),
        BlobSourceStageOutcome::Inserted
    );
    assert_eq!(
        test_blob_network_global_audits(),
        stage_audits,
        "source staging cannot perform a global Blob-network audit"
    );
    let before = target
        .blob_source_projection(BlobTransferId::new(proof.blob.envelope_id()))
        .expect("pending projection")
        .expect("pending source");
    assert_eq!(before.retention, BlobSourceRetention::Pending);
    assert!(
        target
            .get_blob(before.source.transfer_id)
            .expect("not visible")
            .is_none()
    );

    let first = plan.carrier_id(0).expect("first carrier");
    let first = BlobCarrierObjectId::new(first.wire_bytes()).expect("first object");
    let first_total = plan
        .carrier_total_len(first.as_bytes())
        .expect("first carrier total");
    let hostile = BlobCarrierObjectId::new([2; BLOB_CARRIER_OBJECT_ID_BYTES])
        .expect("syntactic hostile object");
    assert!(matches!(
        target.append_blob_carrier_prefix_with_policy(
            &policy,
            before.source.transfer_id,
            hostile,
            1,
            0,
            &[0],
        ),
        Err(StoreError::Blob(BlobStoreError::InvalidCarrierObjectId))
    ));
    let before_noncanonical = target.blob_stats().expect("pre-append staging stats");
    assert!(matches!(
        target.append_blob_carrier_prefix_with_policy(
            &policy,
            before.source.transfer_id,
            first,
            first_total,
            0,
            &[0],
        ),
        Err(StoreError::Blob(BlobStoreError::InvalidCarrierRange(_)))
    ));
    assert!(
        target
            .blob_carrier_prefix_status(before.source.transfer_id, first)
            .expect("noncanonical prefix status")
            .is_none()
    );
    assert_eq!(
        target.blob_stats().expect("post-rejection staging stats"),
        before_noncanonical
    );
    let mut malformed_durable_prefix = Vec::new();
    malformed_durable_prefix.push(BLOB_CARRIER_PREFIX_VERSION);
    malformed_durable_prefix.extend_from_slice(before.source.transfer_id.as_bytes());
    malformed_durable_prefix.extend_from_slice(&first_total.to_be_bytes());
    malformed_durable_prefix.extend_from_slice(&1u32.to_be_bytes());
    malformed_durable_prefix.push(0);
    assert!(matches!(
        decode_blob_carrier_prefix(&malformed_durable_prefix),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(_)))
    ));
    assert!(matches!(
        target.append_blob_carrier_prefix_with_policy(
            &policy,
            before.source.transfer_id,
            first,
            first_total + 1,
            0,
            &[0],
        ),
        Err(StoreError::Blob(BlobStoreError::InvalidCarrierRange(_)))
    ));

    transfer_all_blob_carriers(&source, &target, &policy, &plan);
    assert_eq!(
        target
            .pending_blob_remaining_count_with_policy(&policy, before.source.transfer_id, &plan,)
            .expect("remaining carriers"),
        0
    );
    let before_completion_io = depot::test_depot_io_counts(&target);
    let depot_completion = target
        .completed_pending_blob_with_policy(
            &policy,
            before.source.transfer_id,
            &proof.blob,
            &proof.manifest_bytes,
            &plan,
        )
        .expect("target pending depot completion");
    let after_completion_io = depot::test_depot_io_counts(&target);
    assert_eq!(
        after_completion_io.full_open_audits, before_completion_io.full_open_audits,
        "pending completion mint cannot perform a global depot audit"
    );
    assert_eq!(
        after_completion_io.root_creations, before_completion_io.root_creations,
        "pending completion mint cannot create a depot root"
    );
    let content_completion = {
        let depot = target
            .blob_depot_for_authenticated_read(&depot_completion)
            .expect("target authenticated content depot");
        let mut service = services
            .reader
            .blob_service_with_store(&blob_scope(), &blob_topic(), 1, depot)
            .expect("target reader service");
        service
            .verify_blob_content_completion(&proof.blob, &proof.manifest_bytes)
            .expect("fresh full content proof")
    };
    let lineage = services
        .reader
        .verify_current_blob_lineage(&proof.blob)
        .expect("current lineages");
    let apply_audits = test_blob_network_global_audits();
    let applied = target
        .apply_verified_blob_with_policy(
            &policy,
            &plan,
            &lineage,
            &depot_completion,
            &content_completion,
        )
        .expect("promote Blob");
    assert_eq!(
        test_blob_network_global_audits(),
        apply_audits,
        "source promotion cannot perform a global Blob-network audit"
    );
    assert!(matches!(applied, ApplyOutcome::Inserted { .. }));
    let after = target
        .blob_source_projection(before.source.transfer_id)
        .expect("completed projection")
        .expect("completed source");
    assert!(matches!(
        after.retention,
        BlobSourceRetention::Completed { .. }
    ));
    assert_eq!(
        after.source.metadata_fingerprint, before.source.metadata_fingerprint,
        "pending-to-completed projection is state-neutral"
    );
    assert!(
        target
            .pending_blob_source(before.source.transfer_id)
            .expect("pending gone")
            .is_none()
    );
    assert!(matches!(
        target
            .apply_verified_blob_with_policy(
                &policy,
                &plan,
                &lineage,
                &depot_completion,
                &content_completion,
            )
            .expect("duplicate promotion"),
        ApplyOutcome::Duplicate { .. }
    ));
    let before_malformed_io = depot::test_depot_io_counts(&target);
    let malformed = target
        .read_completed_blob_carrier_range_with_policy(
            &policy,
            &depot_completion,
            &lineage,
            before.source.transfer_id,
            first,
            1,
            1,
            &plan,
        )
        .expect_err("noncanonical carrier range must fail before depot open");
    assert!(matches!(
        malformed,
        StoreError::Blob(BlobStoreError::InvalidCarrierRange(_))
    ));
    assert_eq!(
        depot::test_depot_io_counts(&target),
        before_malformed_io,
        "malformed range tuple cannot open or mutate the depot"
    );
    let before_range_io = depot::test_depot_io_counts(&target);
    let before_range_source_work = test_blob_read_work_counts();
    let range = target
        .read_completed_blob_carrier_range_with_policy(
            &policy,
            &depot_completion,
            &lineage,
            before.source.transfer_id,
            first,
            0,
            MAX_BLOB_NETWORK_RANGE_BYTES,
            &plan,
        )
        .expect("serve range")
        .expect("completed carrier");
    assert!(!range.1.is_empty());
    let after_range_io = depot::test_depot_io_counts(&target);
    assert_eq!(
        after_range_io.full_open_audits,
        before_range_io.full_open_audits
    );
    assert_eq!(
        after_range_io.begin_write_transactions,
        before_range_io.begin_write_transactions
    );
    assert_eq!(
        after_range_io.root_creations,
        before_range_io.root_creations
    );
    assert_eq!(
        after_range_io.authenticated_read_opens,
        before_range_io.authenticated_read_opens + 1
    );
    assert_eq!(
        test_blob_read_work_counts().1,
        before_range_source_work.1,
        "carrier range pre/post checks cannot clone source-envelope bytes"
    );

    let accepted_blob = target
        .get_blob(before.source.transfer_id)
        .expect("load accepted range source")
        .expect("accepted range source");
    let accepted = accepted_blob.acceptance_marker;
    let (reached_send, reached_receive) = std::sync::mpsc::sync_channel(0);
    let (release_send, release_receive) = std::sync::mpsc::sync_channel(0);
    target.set_blob_carrier_range_post_read_gate(reached_send, release_receive);
    let before_fault_io = depot::test_depot_io_counts(&target);
    let postcheck_error = std::thread::scope(|scope| {
        let served = scope.spawn(|| {
            target.read_completed_blob_carrier_range_with_policy(
                &policy,
                &depot_completion,
                &lineage,
                before.source.transfer_id,
                first,
                0,
                MAX_BLOB_NETWORK_RANGE_BYTES,
                &plan,
            )
        });
        reached_receive
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("range reached its final source postcheck");
        let mutation = (|| -> Result<(), StoreError> {
            let write = target.database.begin_write()?;
            write.open_table(BLOB_ACCEPTANCE_MARKERS)?.insert(
                before.source.transfer_id.as_bytes().as_slice(),
                accepted
                    .checked_add(1)
                    .ok_or(StoreError::AcceptanceMarkerExhausted)?,
            )?;
            write.commit()?;
            Ok(())
        })();
        release_send
            .send(())
            .expect("release final source postcheck");
        mutation.expect("commit post-read source mutation");
        served
            .join()
            .expect("join post-read range")
            .expect_err("exact post-read source drift must fail closed")
    });
    assert!(matches!(
        postcheck_error,
        StoreError::Blob(BlobStoreError::CompletionMismatch)
    ));
    let restore = target
        .database
        .begin_write()
        .expect("begin acceptance marker restoration");
    restore
        .open_table(BLOB_ACCEPTANCE_MARKERS)
        .expect("open marker table for restoration")
        .insert(before.source.transfer_id.as_bytes().as_slice(), accepted)
        .expect("restore acceptance marker");
    restore
        .commit()
        .expect("commit acceptance marker restoration");
    let after_fault_io = depot::test_depot_io_counts(&target);
    assert_eq!(
        after_fault_io.full_open_audits,
        before_fault_io.full_open_audits
    );
    assert_eq!(
        after_fault_io.begin_write_transactions,
        before_fault_io.begin_write_transactions
    );
    assert_eq!(
        after_fault_io.root_creations,
        before_fault_io.root_creations
    );
    assert_eq!(
        after_fault_io.authenticated_read_opens,
        before_fault_io.authenticated_read_opens + 1
    );

    let expiry_checkpoint = CustodySample {
        clock_id: [0xba; 16],
        tick_ms: 100,
    };
    rewrite_live_blob_as_finite_for_retirement_test(
        &target,
        &accepted_blob,
        None,
        100,
        50,
        expiry_checkpoint,
    );
    let (reached_send, reached_receive) = std::sync::mpsc::sync_channel(0);
    let (release_send, release_receive) = std::sync::mpsc::sync_channel(0);
    target.set_blob_carrier_range_post_read_gate(reached_send, release_receive);
    let admitted_range = std::thread::scope(|scope| {
        let served = scope.spawn(|| {
            target.read_completed_blob_carrier_range_with_policy(
                &policy,
                &depot_completion,
                &lineage,
                before.source.transfer_id,
                first,
                0,
                MAX_BLOB_NETWORK_RANGE_BYTES,
                &plan,
            )
        });
        reached_receive
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("range reached its admitted post-read boundary");
        let write = target
            .database
            .begin_write()
            .expect("admitted range retirement write");
        custody::observe_continuity_write(
            &write,
            CustodySample {
                clock_id: expiry_checkpoint.clock_id,
                tick_ms: 150,
            },
        )
        .expect("advance admitted range to exact expiry");
        let mut charge = MaintenanceCharge {
            budget: maintenance_budget(64),
            rows: 0,
            bytes: 0,
            identities: BTreeMap::new(),
        };
        let mut remaining_operations = MAX_BLOB_OPERATIONS;
        let retirement = plan_blob_publication_retirement_write(
            &write,
            target.blob_lifecycle_limits,
            before.source.transfer_id,
            lifecycle::RetirementReason::Expired,
            PublicationPressurePreflight::Required,
            Some(CustodySample {
                clock_id: expiry_checkpoint.clock_id,
                tick_ms: 150,
            }),
            &mut charge,
            &mut remaining_operations,
        )
        .expect("plan admitted range retirement")
        .expect("admitted range retirement plan");
        apply_blob_publication_retirement_plan_write(
            &write,
            target.blob_lifecycle_limits,
            retirement,
            PublicationPressureApply::RefreshVariant,
        )
        .expect("apply admitted range retirement");
        write.commit().expect("commit admitted range retirement");
        release_send
            .send(())
            .expect("release admitted range post-read boundary");
        served
            .join()
            .expect("join admitted range")
            .expect("admitted range may finish after retirement")
            .expect("admitted range bytes remain available")
    });
    assert_eq!(admitted_range, range);
    assert!(matches!(
        target.read_completed_blob_carrier_range_with_policy(
            &policy,
            &depot_completion,
            &lineage,
            before.source.transfer_id,
            first,
            0,
            MAX_BLOB_NETWORK_RANGE_BYTES,
            &plan,
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    drop(target);
    let reopened =
        Store::open_for_mission(&target_root.database, services.authority).expect("reopen target");
    assert_eq!(
        reopened
            .completed_blob_sender_inventory_with_policy(&policy)
            .expect("reopened sender inventory")
            .len(),
        0
    );
}

#[test]
fn pending_blob_audit_binds_exact_manifest_route_and_carriers_on_all_open_paths() {
    for terminal in [false, true] {
        let source_root = BlobTestRoot::new(if terminal {
            "pending-plan-terminal-source"
        } else {
            "pending-plan-live-source"
        });
        let target_root = BlobTestRoot::new(if terminal {
            "pending-plan-terminal-target"
        } else {
            "pending-plan-live-target"
        });
        let mut services = blob_services(if terminal { 0xc3 } else { 0xc2 });
        let source = Store::open_for_mission(&source_root.database, services.authority)
            .expect("pending-plan source");
        let mut target = Store::open_for_mission(&target_root.database, services.authority)
            .expect("pending-plan target");
        let plaintext = vec![0xc2; SELECTED_BLOB_CHUNK_SIZE as usize + 29];
        let prepared = prepared_blob(&plaintext);
        let proof = prepare_blob_proof(&source, &mut services, &prepared, &plaintext, 1);
        let plan = proof
            .blob
            .transfer_plan(&proof.manifest_bytes)
            .expect("pending-plan transfer plan");
        let policy = target
            .control_policy_snapshot()
            .expect("pending-plan policy");
        target
            .stage_verified_blob_source_with_policy(&policy, &proof.blob, &proof.sealed, &plan)
            .expect("stage exact pending plan");
        let variant = BlobVariantId::for_content(
            plan.manifest().id(),
            plan.manifest().content_group(),
            plan.manifest().content_epoch(),
        );
        if terminal {
            let intent = ZeroizationIntent::new(
                b"pending-plan mission descriptor".to_vec(),
                b"pending-plan identity descriptor".to_vec(),
            )
            .expect("pending-plan terminal intent");
            target
                .begin_zeroization(&intent)
                .expect("enter pending-plan terminal state");
        }
        drop(target);

        let database =
            Database::open(&target_root.database).expect("raw pending-plan corruption database");
        let write = database
            .begin_write()
            .expect("pending-plan corruption write");
        depot::corrupt_expected_chunk_ciphertext_digest_for_test(&write, variant, 0)
            .expect("mutate one self-consistent expected record");
        write.commit().expect("commit pending-plan corruption");
        drop(database);
        let database_before = blob_database_digest(&target_root.database);
        let depot_before = depot_file_snapshot(&target_root.depot());

        let error = Store::inspect_existing(&target_root.database)
            .expect_err("read-only audit rejects changed canonical plan");
        assert_blob_schema_invariant(&error);
        if terminal {
            let cleanup = Store::open_for_zeroization(&target_root.database)
                .expect("open terminal cleanup handle");
            let error = cleanup
                .inspect_preserved()
                .expect_err("terminal preserved audit rejects changed canonical plan");
            assert_blob_schema_invariant(&error);
        } else {
            let error = match Store::open_for_mission(&target_root.database, services.authority) {
                Ok(_) => panic!("writable audit rejects changed canonical plan"),
                Err(error) => error,
            };
            assert_blob_schema_invariant(&error);
        }
        assert_eq!(
            blob_database_digest(&target_root.database),
            database_before,
            "rejected exact-plan audit must not repair durable rows"
        );
        assert_eq!(
            depot_file_snapshot(&target_root.depot()),
            depot_before,
            "rejected exact-plan audit must not alter depot artifacts"
        );
    }
}

#[test]
fn pending_blob_audit_rejects_self_consistent_missing_depot_plan_without_repair() {
    let source_root = BlobTestRoot::new("pending-missing-plan-source");
    let target_root = BlobTestRoot::new("pending-missing-plan-target");
    let mut services = blob_services(0xc4);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("missing-plan source");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("missing-plan target");
    let plaintext = vec![0xc4; SELECTED_BLOB_CHUNK_SIZE as usize + 11];
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof(&source, &mut services, &prepared, &plaintext, 1);
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("missing-plan transfer plan");
    let policy = target
        .control_policy_snapshot()
        .expect("missing-plan policy");
    target
        .stage_verified_blob_source_with_policy(&policy, &proof.blob, &proof.sealed, &plan)
        .expect("stage missing-plan fixture");
    let variant = BlobVariantId::for_content(
        plan.manifest().id(),
        plan.manifest().content_group(),
        plan.manifest().content_epoch(),
    );
    drop(target);

    let database = Database::open(&target_root.database).expect("raw missing-plan database");
    let write = database
        .begin_write()
        .expect("missing-plan corruption write");
    let chunk_keys = {
        let chunks = write.open_table(BLOB_CHUNKS).expect("missing-plan chunks");
        chunks
            .iter()
            .expect("missing-plan chunk rows")
            .map(|row| row.expect("missing-plan chunk row").0.value().to_vec())
            .filter(|key| key.starts_with(variant.as_bytes()))
            .collect::<Vec<_>>()
    };
    {
        let mut chunks = write
            .open_table(BLOB_CHUNKS)
            .expect("remove missing-plan chunks");
        for key in chunk_keys {
            chunks
                .remove(key.as_slice())
                .expect("remove expected chunk row");
        }
    }
    write
        .open_table(BLOB_IMPORTS)
        .expect("missing-plan imports")
        .remove(variant.as_bytes().as_slice())
        .expect("remove missing-plan import");
    {
        let mut metadata = write
            .open_table(BLOB_DEPOT_METADATA)
            .expect("missing-plan depot metadata");
        metadata
            .insert(DEPOT_VARIANT_COUNT, 0)
            .expect("zero missing-plan variant counter");
        metadata
            .insert(DEPOT_RESERVED_FILE_BYTES, 0)
            .expect("zero missing-plan reservation counter");
    }
    write.commit().expect("commit self-consistent missing plan");
    drop(database);
    let database_before = blob_database_digest(&target_root.database);
    let depot_before = depot_file_snapshot(&target_root.depot());

    let error = Store::inspect_existing(&target_root.database)
        .expect_err("read-only audit rejects missing pending plan");
    assert_blob_schema_invariant(&error);
    let error = match Store::open_for_mission(&target_root.database, services.authority) {
        Ok(_) => panic!("writable audit rejects missing pending plan"),
        Err(error) => error,
    };
    assert_blob_schema_invariant(&error);
    assert_eq!(
        blob_database_digest(&target_root.database),
        database_before,
        "missing-plan rejection must not recreate depot rows"
    );
    assert_eq!(depot_file_snapshot(&target_root.depot()), depot_before);
}

#[test]
fn pending_and_completed_blob_namespaces_are_exclusive_without_repair() {
    let source_root = BlobTestRoot::new("pending-completed-source");
    let target_root = BlobTestRoot::new("pending-completed-target");
    let mut services = blob_services(0xc5);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("pending-completed source");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("pending-completed target");
    let plaintext = vec![0xc5; SELECTED_BLOB_CHUNK_SIZE as usize + 7];
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof(&source, &mut services, &prepared, &plaintext, 1);
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("pending-completed transfer plan");
    let policy = target
        .control_policy_snapshot()
        .expect("pending-completed policy");
    target
        .stage_verified_blob_source_with_policy(&policy, &proof.blob, &proof.sealed, &plan)
        .expect("stage pending-completed fixture");
    let transfer = BlobTransferId::new(proof.blob.envelope_id());
    let pending_encoded = {
        let read = target
            .database
            .begin_read()
            .expect("pending-completed source read");
        read.open_table(BLOB_PENDING_SOURCES)
            .expect("pending-completed sources")
            .get(transfer.as_bytes().as_slice())
            .expect("pending-completed source lookup")
            .expect("pending-completed source row")
            .value()
            .to_vec()
    };
    transfer_all_blob_carriers(&source, &target, &policy, &plan);
    let depot_completion = target
        .blob_depot()
        .and_then(|mut depot| depot.completed_blob(&proof.blob, &proof.manifest_bytes))
        .expect("pending-completed depot completion");
    let content_completion = {
        let mut depot = target
            .blob_depot()
            .expect("pending-completed content depot");
        CoreBlobStore::begin_blob_with_lineage(
            &mut depot,
            plan.manifest(),
            plan.physical_lineage(),
        )
        .expect("activate pending-completed content plan");
        let mut service = services
            .reader
            .blob_service_with_store(&blob_scope(), &blob_topic(), 1, depot)
            .expect("pending-completed reader service");
        service
            .verify_blob_content_completion(&proof.blob, &proof.manifest_bytes)
            .expect("pending-completed content proof")
    };
    let lineage = services
        .reader
        .verify_current_blob_lineage(&proof.blob)
        .expect("pending-completed lineage");
    assert!(matches!(
        target
            .apply_verified_blob_with_policy(
                &policy,
                &plan,
                &lineage,
                &depot_completion,
                &content_completion,
            )
            .expect("promote pending-completed fixture"),
        ApplyOutcome::Inserted { .. }
    ));
    drop(target);

    let database = Database::open(&target_root.database).expect("raw pending-completed database");
    let write = database
        .begin_write()
        .expect("pending-completed corruption write");
    write
        .open_table(BLOB_PENDING_SOURCES)
        .expect("pending-completed pending table")
        .insert(transfer.as_bytes().as_slice(), pending_encoded.as_slice())
        .expect("restore duplicate pending row");
    let staging_bytes = staging_entry_bytes(transfer.as_bytes().len(), pending_encoded.len())
        .expect("pending-completed staging bytes");
    {
        let mut metadata = write
            .open_table(BLOB_NETWORK_METADATA)
            .expect("pending-completed network metadata");
        metadata
            .insert(BLOB_NETWORK_STAGING_ROWS, 1)
            .expect("pending-completed row counter");
        metadata
            .insert(BLOB_NETWORK_STAGING_BYTES, staging_bytes)
            .expect("pending-completed byte counter");
    }
    write
        .commit()
        .expect("commit pending-completed namespace collision");
    drop(database);
    let database_before = blob_database_digest(&target_root.database);
    let depot_before = depot_file_snapshot(&target_root.depot());

    let error = Store::inspect_existing(&target_root.database)
        .expect_err("read-only audit rejects pending-completed collision");
    assert_blob_schema_invariant(&error);
    let error = match Store::open_for_mission(&target_root.database, services.authority) {
        Ok(_) => panic!("writable audit rejects pending-completed collision"),
        Err(error) => error,
    };
    assert_blob_schema_invariant(&error);
    assert_eq!(blob_database_digest(&target_root.database), database_before);
    assert_eq!(depot_file_snapshot(&target_root.depot()), depot_before);
}

#[test]
fn legacy_metadata_v1_blob_is_rejected_when_current_lifecycle_authority_requires_lineage() {
    let root = BlobTestRoot::new("legacy-metadata-v1-network-omit");
    let mut services = blob_services(0xb1);
    let plaintext = b"legacy local Blob remains readable".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("legacy source store");
    let (stored, _, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"legacy-metadata-v1",
    );
    drop(store);

    let database = Database::open(&root.database).expect("raw legacy database");
    let write = database.begin_write().expect("legacy metadata write");
    let mut publications = write
        .open_table(BLOB_PUBLICATIONS)
        .expect("legacy publications");
    let encoded = publications
        .get(stored.transfer_id.as_bytes().as_slice())
        .expect("legacy metadata read")
        .expect("legacy metadata row")
        .value()
        .to_vec();
    assert_eq!(&encoded[..2], &[5, 1]);
    assert_eq!(encoded[2], BLOB_METADATA_VERSION);
    assert_eq!(encoded[163], 1, "current metadata must carry both lineages");
    let mut legacy = Vec::with_capacity(encoded.len() - 65);
    legacy.extend_from_slice(&encoded[..2]);
    legacy.push(BLOB_METADATA_VERSION_V1);
    legacy.extend_from_slice(&encoded[3..163]);
    legacy.extend_from_slice(&encoded[231..]);
    publications
        .insert(stored.transfer_id.as_bytes().as_slice(), legacy.as_slice())
        .expect("write legacy metadata-v1 row");
    drop(publications);
    write.commit().expect("commit legacy metadata-v1 row");
    drop(database);

    let before = blob_current_admission_digest_path(&root.database);
    assert!(matches!(
        Store::inspect_existing(&root.database),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(_)))
    ));
    assert!(matches!(
        Store::open_for_mission(&root.database, services.authority),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(_)))
    ));
    assert_eq!(blob_current_admission_digest_path(&root.database), before);
}

#[test]
fn network_blob_reservation_deduplicates_and_terminal_abort_retains_bounded_staging() {
    let source_root = BlobTestRoot::new("network-reservation-source");
    let target_root = BlobTestRoot::new("network-reservation-target");
    let mut services = blob_services(0xb2);
    let source =
        Store::open_for_mission(&source_root.database, services.authority).expect("source store");
    let plaintext = vec![0x61; SELECTED_BLOB_CHUNK_SIZE as usize];
    let prepared = prepared_blob(&plaintext);
    let first = prepare_blob_proof(&source, &mut services, &prepared, &plaintext, 1);
    let second = prepare_blob_proof(&source, &mut services, &prepared, &plaintext, 1);
    let first_plan = first
        .blob
        .transfer_plan(&first.manifest_bytes)
        .expect("first plan");
    let second_plan = second
        .blob
        .transfer_plan(&second.manifest_bytes)
        .expect("second plan");
    let reserved_limit = source
        .blob_stats()
        .expect("source stats")
        .reserved_file_bytes;
    let competing_plaintext = vec![0x62; SELECTED_BLOB_CHUNK_SIZE as usize];
    let competing_prepared = prepared_blob(&competing_plaintext);
    let competing = prepare_blob_proof(
        &source,
        &mut services,
        &competing_prepared,
        &competing_plaintext,
        1,
    );
    let competing_plan = competing
        .blob
        .transfer_plan(&competing.manifest_bytes)
        .expect("competing plan");
    let target = Store::open_with_limits_and_blob_depot_limits_for_mission(
        &target_root.database,
        StoreLimits::default(),
        BlobDepotLimits::new(reserved_limit, 16, 4).expect("target depot limits"),
        services.authority,
    )
    .expect("target store");
    let policy = target.control_policy_snapshot().expect("target policy");
    target
        .stage_verified_blob_source_with_policy(&policy, &first.blob, &first.sealed, &first_plan)
        .expect("first stage");
    let reserved = target
        .blob_stats()
        .expect("first reservation")
        .reserved_file_bytes;
    target
        .stage_verified_blob_source_with_policy(&policy, &second.blob, &second.sealed, &second_plan)
        .expect("shared-variant stage");
    assert_eq!(
        target
            .blob_stats()
            .expect("deduplicated reservation")
            .reserved_file_bytes,
        reserved
    );
    let before_competing = target.blob_stats().expect("before competing reservation");
    assert!(matches!(
        target.stage_verified_blob_source_with_policy(
            &policy,
            &competing.blob,
            &competing.sealed,
            &competing_plan,
        ),
        Err(StoreError::Blob(
            BlobStoreError::DepotByteLimitExceeded { .. }
        ))
    ));
    assert_eq!(
        target
            .blob_stats()
            .expect("competing plan made no mutation"),
        before_competing
    );
    assert!(
        target
            .pending_blob_source(BlobTransferId::new(competing.blob.envelope_id()))
            .expect("competing source absent")
            .is_none()
    );
    drop(target);
    let target = Store::open_with_limits_and_blob_depot_limits_for_mission(
        &target_root.database,
        StoreLimits::default(),
        BlobDepotLimits::new(reserved_limit, 16, 4).expect("retry limits"),
        services.authority,
    )
    .expect("reopen after competing rejection");
    assert_eq!(
        target.blob_stats().expect("reopened competing rejection"),
        before_competing
    );
    assert!(
        target
            .pending_blob_source(BlobTransferId::new(first.blob.envelope_id()))
            .expect("reopened first shared source")
            .is_some()
    );
    assert!(
        target
            .pending_blob_source(BlobTransferId::new(second.blob.envelope_id()))
            .expect("reopened second shared source")
            .is_some()
    );
    assert!(
        target
            .pending_blob_source(BlobTransferId::new(competing.blob.envelope_id()))
            .expect("reopened competing source absent")
            .is_none()
    );
    let abort_audits = test_blob_network_global_audits();
    assert!(
        target
            .abort_pending_blob_source(BlobTransferId::new(first.blob.envelope_id()))
            .expect("abort first shared source")
    );
    assert_eq!(test_blob_network_global_audits(), abort_audits);
    assert_eq!(
        target
            .blob_stats()
            .expect("shared reservation retained")
            .reserved_file_bytes,
        reserved
    );
    let final_abort_audits = test_blob_network_global_audits();
    assert!(
        target
            .abort_pending_blob_source(BlobTransferId::new(second.blob.envelope_id()))
            .expect("abort final source")
    );
    assert_eq!(test_blob_network_global_audits(), final_abort_audits);
    assert_eq!(
        target
            .blob_stats()
            .expect("abandoned reservation retained")
            .reserved_file_bytes,
        reserved
    );
    drop(target);
    let reopened = Store::open_with_limits_and_blob_depot_limits_for_mission(
        &target_root.database,
        StoreLimits::default(),
        BlobDepotLimits::new(reserved_limit, 16, 4).expect("reopen limits"),
        services.authority,
    )
    .expect("reopen bounded abandoned target");
    let stats = reopened.blob_stats().expect("reopened stats");
    assert_eq!(stats.reserved_file_bytes, reserved);
    assert_eq!(stats.pending_sources, 0);
    for transfer in [
        BlobTransferId::new(first.blob.envelope_id()),
        BlobTransferId::new(second.blob.envelope_id()),
    ] {
        assert!(
            reopened
                .blob_source_projection(transfer)
                .expect("abandoned source projection")
                .is_none(),
            "quota-charged depot staging is not a pending or completed source"
        );
        assert!(
            reopened
                .get_blob(transfer)
                .expect("abandoned source visibility")
                .is_none(),
            "quota-charged depot staging cannot gain semantic visibility"
        );
    }
    assert_eq!(
        stats.variants, 1,
        "the bounded variant slot remains charged to its lineage fence"
    );
}

#[test]
fn network_blob_same_epoch_physical_lineage_requires_epoch_advance() {
    let old_source_root = BlobTestRoot::new("same-epoch-old-source");
    let new_source_root = BlobTestRoot::new("same-epoch-new-source");
    let target_root = BlobTestRoot::new("same-epoch-target");
    let mut services = blob_services(0xb3);
    let old_source =
        Store::open_for_mission(&old_source_root.database, services.authority).expect("old source");
    let target =
        Store::open_for_mission(&target_root.database, services.authority).expect("target");
    let plaintext = b"same immutable Blob across same-epoch replacement".to_vec();
    let prepared = prepared_blob(&plaintext);
    let old = prepare_blob_proof(&old_source, &mut services, &prepared, &plaintext, 1);
    let old_plan = old
        .blob
        .transfer_plan(&old.manifest_bytes)
        .expect("old plan");
    let policy = target.control_policy_snapshot().expect("target policy");
    target
        .stage_verified_blob_source_with_policy(&policy, &old.blob, &old.sealed, &old_plan)
        .expect("stage old lineage");
    transfer_all_blob_carriers(&old_source, &target, &policy, &old_plan);
    let old_stats = target.blob_stats().expect("old target stats");
    let old_transfer = BlobTransferId::new(old.blob.envelope_id());
    let old_variant = BlobVariantId::for_content(
        old_plan.manifest().id(),
        old_plan.manifest().content_group(),
        old_plan.manifest().content_epoch(),
    );
    assert!(target_root.chunk_path(old_variant, 0).is_file());
    assert!(
        target
            .abort_pending_blob_source(old_transfer)
            .expect("abort old lineage")
    );
    assert!(
        target_root.chunk_path(old_variant, 0).is_file(),
        "abandoned ciphertext remains charged until bounded GC finalization"
    );
    let retired_stats = target.blob_stats().expect("retired lineage stats");
    assert_eq!(retired_stats.variants, 1);
    assert_eq!(
        retired_stats.finalized_variants,
        old_stats.finalized_variants
    );
    assert_eq!(retired_stats.committed_chunks, old_stats.committed_chunks);
    assert_eq!(
        retired_stats.committed_file_bytes,
        old_stats.committed_file_bytes
    );
    assert_eq!(
        retired_stats.reserved_file_bytes,
        old_stats.reserved_file_bytes
    );
    assert_eq!(retired_stats.pending_sources, 0);
    assert!(retired_stats.network_staging_bytes < old_stats.network_staging_bytes);
    drop(target);

    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("reopen retired lineage target");
    assert_eq!(
        target.blob_stats().expect("reopened retired lineage"),
        retired_stats
    );
    assert_eq!(
        target
            .stage_verified_blob_source_with_policy(&policy, &old.blob, &old.sealed, &old_plan,)
            .expect("retry exact retired lineage"),
        BlobSourceStageOutcome::Inserted
    );
    assert!(
        target
            .abort_pending_blob_source(old_transfer)
            .expect("retire exact retry")
    );
    assert_eq!(
        target.blob_stats().expect("exact retry retired"),
        retired_stats
    );

    let registry = services
        .provisioner
        .export_rekey_registry()
        .expect("same-epoch registry");
    let (control, _) = services
        .publisher
        .seal_chained_scope_rekey_control_from_registry(
            &registry,
            0,
            blob_scope(),
            1,
            vec![
                ScopeRekeyRecipient::member(services.publisher.identity(), vec![blob_topic()])
                    .expect("publisher recipient"),
                ScopeRekeyRecipient::member(services.reader.identity(), vec![blob_topic()])
                    .expect("reader recipient"),
            ],
            1,
            None,
        )
        .expect("same-epoch control");
    for provider in [&mut services.publisher, &mut services.reader] {
        let verified = provider
            .verify_control(&control)
            .expect("verify same-epoch control");
        let ready = provider
            .prepare_committed_control_activation(&verified, &control)
            .expect("prepare same-epoch control");
        provider
            .activate_committed_control(ready, false)
            .expect("activate same-epoch control");
    }

    let new_source =
        Store::open_for_mission(&new_source_root.database, services.authority).expect("new source");
    let replacement = prepare_blob_proof(&new_source, &mut services, &prepared, &plaintext, 1);
    assert_eq!(replacement.blob.blob_id(), old.blob.blob_id());
    assert_ne!(
        replacement.blob.physical_lineage(),
        old.blob.physical_lineage()
    );
    let replacement_plan = replacement
        .blob
        .transfer_plan(&replacement.manifest_bytes)
        .expect("replacement plan");
    assert!(matches!(
        target.stage_verified_blob_source_with_policy(
            &policy,
            &replacement.blob,
            &replacement.sealed,
            &replacement_plan,
        ),
        Err(StoreError::Blob(BlobStoreError::PhysicalLineageConflict))
    ));
    assert_eq!(
        target.blob_stats().expect("unchanged target"),
        retired_stats
    );
    assert!(
        target
            .pending_blob_source(old_transfer)
            .expect("old source retired")
            .is_none()
    );
    assert!(
        target
            .pending_blob_source(BlobTransferId::new(replacement.blob.envelope_id()))
            .expect("replacement absent")
            .is_none()
    );
    drop(target);
    let mut reopened = Store::open_for_mission(&target_root.database, services.authority)
        .expect("reopen unchanged target");
    assert_eq!(
        reopened.blob_stats().expect("reopened stats"),
        retired_stats
    );

    let same_epoch_verified = services
        .reader
        .verify_control(&control)
        .expect("verify same-epoch control for store");
    reopened
        .ingest_verified_control(&same_epoch_verified, &control)
        .expect("commit same-epoch control");
    let (epoch_two_control, _) = services
        .publisher
        .seal_chained_scope_rekey_control_from_registry(
            &registry,
            0,
            blob_scope(),
            2,
            vec![
                ScopeRekeyRecipient::member(services.publisher.identity(), vec![blob_topic()])
                    .expect("epoch-two publisher recipient"),
                ScopeRekeyRecipient::member(services.reader.identity(), vec![blob_topic()])
                    .expect("epoch-two reader recipient"),
            ],
            2,
            Some(same_epoch_verified.envelope_id()),
        )
        .expect("epoch-two control");
    let epoch_two_verified = services
        .reader
        .verify_control(&epoch_two_control)
        .expect("verify epoch-two control");
    reopened
        .ingest_verified_control(&epoch_two_verified, &epoch_two_control)
        .expect("commit epoch-two control");
    for provider in [&mut services.publisher, &mut services.reader] {
        let verified = provider
            .verify_control(&epoch_two_control)
            .expect("verify committed epoch-two control");
        let ready = provider
            .prepare_committed_control_activation(&verified, &epoch_two_control)
            .expect("prepare committed epoch-two control");
        provider
            .activate_committed_control(ready, false)
            .expect("activate committed epoch-two control");
    }

    let epoch_two_source_root = BlobTestRoot::new("epoch-two-lineage-source");
    let epoch_two_source =
        Store::open_for_mission(&epoch_two_source_root.database, services.authority)
            .expect("epoch-two source");
    let epoch_two = prepare_blob_proof(&epoch_two_source, &mut services, &prepared, &plaintext, 2);
    let epoch_two_plan = epoch_two
        .blob
        .transfer_plan(&epoch_two.manifest_bytes)
        .expect("epoch-two plan");
    let epoch_two_policy = reopened
        .control_policy_snapshot()
        .expect("epoch-two target policy");
    assert_eq!(
        reopened
            .stage_verified_blob_source_with_policy(
                &epoch_two_policy,
                &epoch_two.blob,
                &epoch_two.sealed,
                &epoch_two_plan,
            )
            .expect("numeric epoch advance"),
        BlobSourceStageOutcome::Inserted
    );
    assert_eq!(
        reopened
            .blob_stats()
            .expect("epoch-two variant accounting")
            .variants,
        2,
        "the retired epoch-one fence and active epoch-two variant share the cap"
    );
    assert!(
        reopened
            .abort_pending_blob_source(BlobTransferId::new(epoch_two.blob.envelope_id()))
            .expect("retire epoch-two source")
    );
    let terminal_stats = reopened
        .blob_stats()
        .expect("two retired lineage reservations");
    assert_eq!(terminal_stats.variants, 2);
    assert_eq!(terminal_stats.pending_sources, 0);
    let intent = ZeroizationIntent::new(
        b"lineage-fence mission descriptor".to_vec(),
        b"lineage-fence identity descriptor".to_vec(),
    )
    .expect("terminal lineage-fence intent");
    reopened
        .begin_zeroization(&intent)
        .expect("enter terminal state with lineage fences");
    drop(reopened);
    let cleanup = Store::open_for_zeroization(&target_root.database)
        .expect("open terminal lineage-fence inspection");
    assert_eq!(
        cleanup
            .inspect_preserved()
            .expect("terminal audit preserves lineage fences")
            .blob_stats,
        terminal_stats
    );
}

#[test]
fn network_blob_promotion_capacity_failure_keeps_retryable_pending_state() {
    let source_root = BlobTestRoot::new("promotion-capacity-source");
    let target_root = BlobTestRoot::new("promotion-capacity-target");
    let mut services = blob_services(0xb4);
    let source =
        Store::open_for_mission(&source_root.database, services.authority).expect("source");
    let tight = StoreLimits::new(1, 1).expect("tight ordinary limits");
    let target = Store::open_with_limits_and_blob_depot_limits_for_mission(
        &target_root.database,
        tight,
        BlobDepotLimits::default(),
        services.authority,
    )
    .expect("tight target");
    let plaintext = vec![0x74; 512];
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof(&source, &mut services, &prepared, &plaintext, 1);
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("plan");
    let policy = target.control_policy_snapshot().expect("target policy");
    target
        .stage_verified_blob_source_with_policy(&policy, &proof.blob, &proof.sealed, &plan)
        .expect("stage under dedicated network quota");
    transfer_all_blob_carriers(&source, &target, &policy, &plan);
    let depot_completion = target
        .blob_depot()
        .and_then(|mut depot| depot.completed_blob(&proof.blob, &proof.manifest_bytes))
        .expect("depot complete");
    let content_completion = {
        let mut depot = target.blob_depot().expect("content depot");
        CoreBlobStore::begin_blob_with_lineage(
            &mut depot,
            plan.manifest(),
            plan.physical_lineage(),
        )
        .expect("activate content depot");
        let mut service = services
            .reader
            .blob_service_with_store(&blob_scope(), &blob_topic(), 1, depot)
            .expect("reader service");
        service
            .verify_blob_content_completion(&proof.blob, &proof.manifest_bytes)
            .expect("content completion")
    };
    let lineage = services
        .reader
        .verify_current_blob_lineage(&proof.blob)
        .expect("current lineage");
    let transfer = BlobTransferId::new(proof.blob.envelope_id());
    let before = target.blob_stats().expect("before capacity failure");
    let before_io = depot::test_depot_io_counts(&target);
    assert!(matches!(
        target.apply_verified_blob_with_policy(
            &policy,
            &plan,
            &lineage,
            &depot_completion,
            &content_completion,
        ),
        Err(StoreError::ItemLimitExceeded { .. })
            | Err(StoreError::PayloadByteLimitExceeded { .. })
    ));
    assert_eq!(
        depot::test_depot_io_counts(&target).full_completion_rechecks,
        before_io.full_completion_rechecks,
        "capacity-deferred promotion cannot rescan completed Blob files"
    );
    assert_eq!(target.blob_stats().expect("no mutation"), before);
    assert!(target.get_blob(transfer).expect("no publication").is_none());
    assert!(
        target
            .pending_blob_source(transfer)
            .expect("pending retained")
            .is_some()
    );
    drop(target);

    let reopened = Store::open_with_limits_and_blob_depot_limits_for_mission(
        &target_root.database,
        tight,
        BlobDepotLimits::default(),
        services.authority,
    )
    .expect("reopen tight target");
    assert_eq!(reopened.blob_stats().expect("reopened no mutation"), before);
    assert!(
        reopened
            .pending_blob_source(transfer)
            .expect("retryable pending")
            .is_some()
    );
    reopened
        .blob_depot()
        .and_then(|mut depot| depot.completed_blob(&proof.blob, &proof.manifest_bytes))
        .expect("depot completion survives reopen");
}

#[test]
fn network_blob_promotion_frontier_capacity_is_typed_and_transactional() {
    let source_root = BlobTestRoot::new("promotion-frontier-source");
    let target_root = BlobTestRoot::new("promotion-frontier-target");
    let mut services = blob_services(0xb5);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("frontier source");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("frontier target");
    let plaintext = vec![0x75; 512];
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof(&source, &mut services, &prepared, &plaintext, 1);
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("frontier plan");
    let policy = target.control_policy_snapshot().expect("frontier policy");
    target
        .stage_verified_blob_source_with_policy(&policy, &proof.blob, &proof.sealed, &plan)
        .expect("frontier stage");
    transfer_all_blob_carriers(&source, &target, &policy, &plan);
    let depot_completion = target
        .blob_depot()
        .and_then(|mut depot| depot.completed_blob(&proof.blob, &proof.manifest_bytes))
        .expect("frontier depot completion");
    let content_completion = {
        let mut depot = target.blob_depot().expect("frontier content depot");
        CoreBlobStore::begin_blob_with_lineage(
            &mut depot,
            plan.manifest(),
            plan.physical_lineage(),
        )
        .expect("activate frontier content depot");
        let mut service = services
            .reader
            .blob_service_with_store(&blob_scope(), &blob_topic(), 1, depot)
            .expect("frontier reader service");
        service
            .verify_blob_content_completion(&proof.blob, &proof.manifest_bytes)
            .expect("frontier content completion")
    };
    let lineage = services
        .reader
        .verify_current_blob_lineage(&proof.blob)
        .expect("frontier current lineage");

    let incoming_publisher = services.publisher.identity();
    let write = target
        .database
        .begin_write()
        .expect("begin Blob frontier seed");
    let mut frontier = write.open_table(CAUSAL_FRONTIER).expect("Blob frontier");
    let mut inserted = 0usize;
    let mut candidate = 0u64;
    while inserted < MAX_CAUSAL_CONTEXT_ENTRIES {
        let mut publisher = [0xbd; 32];
        publisher[24..].copy_from_slice(&candidate.to_be_bytes());
        candidate += 1;
        if publisher == incoming_publisher {
            continue;
        }
        let key = causal_frontier_key(&blob_topic(), &blob_scope(), publisher)
            .expect("Blob frontier key");
        frontier
            .insert(key.as_slice(), 1)
            .expect("seed Blob frontier");
        inserted += 1;
    }
    drop(frontier);
    write.commit().expect("commit Blob frontier seed");

    let transfer = BlobTransferId::new(proof.blob.envelope_id());
    let before = target.blob_stats().expect("before frontier rejection");
    assert!(matches!(
        target.apply_verified_blob_with_policy(
            &policy,
            &plan,
            &lineage,
            &depot_completion,
            &content_completion,
        ),
        Err(StoreError::Blob(
            BlobStoreError::CausalFrontierLimitExceeded {
                current: MAX_CAUSAL_CONTEXT_ENTRIES,
                limit: MAX_CAUSAL_CONTEXT_ENTRIES,
            }
        ))
    ));
    assert_eq!(target.blob_stats().expect("frontier no mutation"), before);
    assert!(
        target
            .get_blob(transfer)
            .expect("frontier invisible")
            .is_none()
    );
    assert!(
        target
            .pending_blob_source(transfer)
            .expect("frontier pending retained")
            .is_some()
    );
}
