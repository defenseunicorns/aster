use super::*;

#[test]
fn blob_capacity_failure_fast_path_preserves_all_routine_cursors_exactly() {
    // Break caught: admission-pressure work must not borrow, reset, or
    // restore any routine fairness cursor as an implementation shortcut.
    let root = BlobTestRoot::new("capacity-gc-cursor-neutral");
    let services = blob_services(0xb3);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("capacity GC store");
    install_unreferenced_variant(
        &store,
        &services,
        &vec![0x61; SELECTED_BLOB_CHUNK_SIZE as usize + 5],
        1,
        true,
    );
    let before = blob_maintenance_cursor_rows(&store);
    let progress = store
        .run_blob_capacity_gc(
            BlobMaintenanceBudget::new(64, 8, 8 * 1024 * 1024).expect("capacity GC budget"),
            Some(CustodySample {
                clock_id: [0x23; 16],
                tick_ms: 9,
            }),
        )
        .expect("capacity GC");
    assert_eq!(progress.manifests_admitted, 1);
    assert_eq!(progress.manifests_finalized, 1);
    assert!(progress.rows_examined <= 64);
    assert!(progress.files_examined <= 8);
    assert!(progress.bytes_examined <= 8 * 1024 * 1024);
    assert_eq!(blob_maintenance_cursor_rows(&store), before);

    let no_work_before = blob_maintenance_cursor_rows(&store);
    let no_work = store
        .run_blob_capacity_gc(maintenance_budget(4), None)
        .expect("no-work capacity GC");
    assert_eq!(no_work.manifests_admitted, 0);
    assert_eq!(no_work.manifests_finalized, 0);
    assert_eq!(blob_maintenance_cursor_rows(&store), no_work_before);

    let locked_root = BlobTestRoot::new("capacity-gc-cursor-neutral-locked");
    let locked_services = blob_services(0xb7);
    let locked = Store::open_for_mission(&locked_root.database, locked_services.authority)
        .expect("locked capacity GC store");
    install_unreferenced_variant(
        &locked,
        &locked_services,
        b"locked cursor-neutral target",
        1,
        true,
    );
    let locked_before = blob_maintenance_cursor_rows(&locked);
    let depot_guard = locked.blob_depot_lock.write().expect("depot guard");
    let blocked = locked
        .run_blob_capacity_gc(maintenance_budget(8), None)
        .expect("lock contention is bounded no-progress");
    drop(depot_guard);
    assert_eq!(blocked.manifests_admitted, 0);
    assert_eq!(blocked.manifests_finalized, 0);
    assert_eq!(blob_maintenance_cursor_rows(&locked), locked_before);

    let error_root = BlobTestRoot::new("capacity-gc-cursor-neutral-error");
    let mut error_services = blob_services(0xb8);
    let error_store = Store::open_for_mission(&error_root.database, error_services.authority)
        .expect("error capacity GC store");
    let plaintext = b"malformed live reference for cursor-neutral error".to_vec();
    let prepared = prepared_blob(&plaintext);
    let (stored, _, _) = publish_blob(
        &error_store,
        &mut error_services,
        &prepared,
        &plaintext,
        1,
        b"capacity-cursor-error",
    );
    let write = error_store
        .database
        .begin_write()
        .expect("error fixture write");
    write
        .open_table(BLOB_PUBLICATIONS)
        .expect("error fixture publications")
        .remove(stored.transfer_id.as_bytes().as_slice())
        .expect("remove exact publication");
    write.commit().expect("commit error fixture");
    let error_before = blob_maintenance_cursor_rows(&error_store);
    assert!(
        error_store
            .run_blob_capacity_gc(maintenance_budget(8), None)
            .is_err()
    );
    assert_eq!(blob_maintenance_cursor_rows(&error_store), error_before);
}

#[test]
fn blob_capacity_gc_advances_retry_turn_without_routine_cursor_mutation() {
    // Break caught: after exponential backoff exceeds the next physical
    // unit, capacity-only scans must advance the deletion turn or every
    // later capacity retry remains deferred forever.
    let root = BlobTestRoot::new("capacity-gc-retry-turn-liveness");
    let services = blob_services(0xde);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("capacity retry store");
    let variant = install_unreferenced_variant(
        &store,
        &services,
        b"capacity-only retry turn liveness",
        1,
        true,
    );
    store
        .test_admit_blob_deletion_manifest(variant)
        .expect("admit capacity retry manifest");
    let routine_cursors = blob_maintenance_cursor_rows(&store);
    let budget = maintenance_budget(2);

    for expected_attempts in 1..=2 {
        depot::inject_test_fault(
            &root.path,
            depot::DepotFaultPoint::ManifestChunkBeforeUnlink,
        );
        let progress = store
            .run_blob_capacity_gc(budget, None)
            .expect("record capacity-only transient failure");
        assert!(progress.rows_examined <= budget.rows());
        assert!(progress.files_examined <= budget.files());
        assert!(progress.bytes_examined <= budget.bytes());
        let manifest = deletion_manifest_for_test(&store, variant);
        assert_eq!(manifest.retry.attempts, expected_attempts);
        assert_eq!(blob_maintenance_cursor_rows(&store), routine_cursors);
    }

    let deferred = store.blob_gc_status(None).expect("deferred retry status");
    assert_eq!(deferred.maintenance_turn, 2);
    assert_eq!(deferred.next_retry_turn, Some(4));
    assert_eq!(deferred.retry_state, BlobGcRetryState::Deferred);

    let skipped = store
        .run_blob_capacity_gc(budget, None)
        .expect("bounded capacity scan advances deferred retry turn");
    assert!(skipped.rows_examined <= budget.rows());
    assert_eq!(skipped.files_examined, 0);
    assert_eq!(
        deletion_manifest_for_test(&store, variant).retry.attempts,
        2
    );
    assert_eq!(blob_maintenance_cursor_rows(&store), routine_cursors);

    let retried = store
        .run_blob_capacity_gc(budget, None)
        .expect("capacity retry becomes eligible without routine maintenance");
    assert_eq!(
        store
            .blob_gc_status(None)
            .expect("successful capacity retry status")
            .maintenance_turn,
        4
    );
    assert!(retried.rows_examined <= budget.rows());
    assert_eq!(retried.files_examined, 1);
    let succeeded = deletion_manifest_for_test(&store, variant);
    assert_eq!(succeeded.retry, deletion::BlobDeletionRetry::default());
    assert_eq!(succeeded.totals.queued, 0);
    assert_eq!(succeeded.totals.deleted, 1);
    assert_eq!(blob_maintenance_cursor_rows(&store), routine_cursors);
}

#[test]
fn blob_capacity_admission_pages_past_live_prefixes_without_routine_cursor_mutation() {
    // Break caught: capacity admission must carry only a private in-memory
    // position across bounded pages instead of stopping after the first
    // page of live imports or borrowing a routine durable cursor.
    let root = BlobTestRoot::new("capacity-gc-pages-live-prefixes");
    let mut services = blob_services(0xb6);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("capacity pagination store");
    let target = install_unreferenced_variant(
        &store,
        &services,
        b"capacity pagination reclaimable target",
        1,
        true,
    );
    let mut lower_live = 0usize;
    for index in 0..128u16 {
        let plaintext = format!("capacity live prefix {index:03}").into_bytes();
        let prepared = prepared_blob(&plaintext);
        let (stored, _, _) = publish_blob(
            &store,
            &mut services,
            &prepared,
            &plaintext,
            1,
            format!("capacity-prefix-{index:03}").as_bytes(),
        );
        if stored.variant_id < target {
            lower_live += 1;
            if lower_live == 8 {
                break;
            }
        }
    }
    assert_eq!(lower_live, 8, "fixture needs two bounded live prefixes");

    let before = blob_maintenance_cursor_rows(&store);
    reset_capacity_admission_pages_for_test();
    let progress = store
        .run_blob_capacity_gc(
            BlobMaintenanceBudget::new(128, 8, 16 * 1024 * 1024)
                .expect("capacity pagination budget"),
            None,
        )
        .expect("capacity pagination GC");
    assert_eq!(progress.manifests_admitted, 1);
    assert_eq!(progress.manifests_finalized, 1);
    assert!(
        take_capacity_admission_pages_for_test() >= 2,
        "reclaimable work must be reached through multiple bounded pages"
    );
    assert_eq!(blob_maintenance_cursor_rows(&store), before);
}

#[test]
fn blob_gc_never_recovers_lineage_or_replay_fence_capacity() {
    // Break caught: bulk reclamation removes depot charge, never permanent
    // signed-identity or accepted-publication replay authority.
    let root = BlobTestRoot::new("capacity-gc-keeps-security-fences");
    let mut services = blob_services(0xb4);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("security-fence GC store");
    let live_plaintext = b"live publication retains replay authority".to_vec();
    let live_prepared = prepared_blob(&live_plaintext);
    publish_blob(
        &store,
        &mut services,
        &live_prepared,
        &live_plaintext,
        1,
        b"gc-retained-replay-fence",
    );
    install_unreferenced_variant(
        &store,
        &services,
        b"unreferenced content with retained lineage authority",
        1,
        true,
    );
    let before = store.blob_gc_status(None).expect("before fence status");
    assert!(before.lineage_fence_rows > 0);
    assert!(before.replay_fence_rows > 0);
    store
        .run_blob_capacity_gc(
            BlobMaintenanceBudget::new(64, 8, 8 * 1024 * 1024).expect("security-fence GC budget"),
            None,
        )
        .expect("security-fence capacity GC");
    let after = store.blob_gc_status(None).expect("after fence status");
    assert_eq!(after.lineage_fence_rows, before.lineage_fence_rows);
    assert_eq!(after.lineage_fence_bytes, before.lineage_fence_bytes);
    assert_eq!(after.replay_fence_rows, before.replay_fence_rows);
    assert_eq!(after.replay_fence_bytes, before.replay_fence_bytes);
}
