use super::*;

#[test]
fn blob_gc_status_reports_sanitized_pending_files_bytes_retries() {
    // Break caught: deletion manifests that still own physical charge must
    // be visible without exposing a variant, lineage, or filesystem path.
    let root = BlobTestRoot::new("gc-status-pending");
    let services = blob_services(0xb1);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("GC status store");
    let variant = install_unreferenced_variant(
        &store,
        &services,
        &vec![0x51; SELECTED_BLOB_CHUNK_SIZE as usize + 9],
        1,
        true,
    );
    store
        .test_admit_blob_deletion_manifest(variant)
        .expect("admit GC status manifest");
    let read = store.database.begin_read().expect("select retry fixture");
    let deletion::BlobDeletionSelection::Work(work) =
        deletion::select_physical_work_read(&read, None, u64::MAX, u64::MAX)
            .expect("select retry work")
    else {
        panic!("pending manifest must select physical work");
    };
    drop(read);
    let write = store.database.begin_write().expect("record retry fixture");
    let turn = deletion::advance_blob_deletion_maintenance_turn(&write)
        .expect("advance retry fixture turn");
    deletion::record_physical_failure_write(
        &write,
        &work,
        turn,
        deletion::BlobDeletionFailureCategory::ChunkUnlink,
    )
    .expect("record sanitized retry");
    write.commit().expect("commit retry fixture");

    let status = store
        .blob_gc_status(Some(CustodySample {
            clock_id: [0x11; 16],
            tick_ms: 40,
        }))
        .expect("GC status");
    assert_eq!(status.deletion_pending_files, 2);
    assert!(status.deletion_pending_bytes > 0);
    assert_eq!(status.retry_attempts, 1);
    assert_eq!(status.next_retry_turn, Some(2));
    assert_eq!(status.retry_state, BlobGcRetryState::Ready);
    assert_eq!(
        status.last_failure,
        Some(BlobGcFailureCategory::ChunkUnlink)
    );
    assert_eq!(status.oldest_pending_age_ms, Some(0));
}

#[test]
fn blob_gc_status_reports_security_fence_and_publication_lifecycle_usage_and_caps() {
    // Break caught: status must not describe reclaimable bulk bytes while
    // omitting the permanent security authorities that GC cannot recover.
    let root = BlobTestRoot::new("gc-status-security-capacity");
    let services = blob_services(0xb2);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("GC capacity status store");
    let status = store.blob_gc_status(None).expect("empty GC status");
    let limits = store.blob_lifecycle_limits();
    assert_eq!(status.lineage_fence_rows, 0);
    assert_eq!(status.lineage_fence_row_cap, limits.max_lineage_rows());
    assert_eq!(status.lineage_fence_byte_cap, limits.max_lineage_bytes());
    assert_eq!(status.replay_fence_rows, 0);
    assert_eq!(status.replay_fence_row_cap, limits.max_replay_rows());
    assert_eq!(status.replay_fence_byte_cap, limits.max_replay_bytes());
    assert_eq!(status.publication_lifecycle_rows, 0);
    assert_eq!(
        status.publication_lifecycle_row_cap,
        limits.max_publication_rows()
    );
}

#[test]
fn blob_gc_last_failure_uses_newest_failure_turn_and_deterministic_ties() {
    let root = BlobTestRoot::new("gc-status-last-failure");
    let services = blob_services(0xbb);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("last-failure store");
    let first = install_unreferenced_variant(&store, &services, b"failure first", 1, true);
    let second = install_unreferenced_variant(&store, &services, b"failure second", 1, true);
    for variant in [first, second] {
        store
            .test_admit_blob_deletion_manifest(variant)
            .expect("admit failure manifest");
    }
    let write = store.database.begin_write().expect("failure fixture write");
    deletion::set_blob_deletion_phase_for_test(
        &write,
        first,
        deletion::BlobDeletionPhase::DeletingChunks,
        deletion::BlobDeletionRetry::default()
            .after_failure(10, deletion::BlobDeletionFailureCategory::ChunkUnlink)
            .expect("first failure"),
    )
    .expect("set first failure");
    deletion::set_blob_deletion_phase_for_test(
        &write,
        second,
        deletion::BlobDeletionPhase::DeletingChunks,
        deletion::BlobDeletionRetry::default()
            .after_failure(
                20,
                deletion::BlobDeletionFailureCategory::DepotDirectorySync,
            )
            .expect("second failure"),
    )
    .expect("set second failure");
    write.commit().expect("commit failure fixture");
    assert_eq!(
        store
            .blob_gc_status(None)
            .expect("newest failure status")
            .last_failure,
        Some(BlobGcFailureCategory::DepotDirectorySync)
    );
    drop(store);

    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen last-failure store");
    assert_eq!(
        reopened
            .blob_gc_status(None)
            .expect("restarted newest failure status")
            .last_failure,
        Some(BlobGcFailureCategory::DepotDirectorySync)
    );

    let (low, high) = if first < second {
        (first, second)
    } else {
        (second, first)
    };
    let write = reopened.database.begin_write().expect("failure tie write");
    deletion::set_blob_deletion_phase_for_test(
        &write,
        low,
        deletion::BlobDeletionPhase::DeletingChunks,
        deletion::BlobDeletionRetry::default()
            .after_failure(
                30,
                deletion::BlobDeletionFailureCategory::VariantDirectoryAccess,
            )
            .expect("low tie failure"),
    )
    .expect("set low tie failure");
    deletion::set_blob_deletion_phase_for_test(
        &write,
        high,
        deletion::BlobDeletionPhase::DeletingChunks,
        deletion::BlobDeletionRetry::default()
            .after_failure(
                30,
                deletion::BlobDeletionFailureCategory::VariantDirectoryRemove,
            )
            .expect("high tie failure"),
    )
    .expect("set high tie failure");
    write.commit().expect("commit failure tie");
    assert_eq!(
        reopened
            .blob_gc_status(None)
            .expect("failure tie status")
            .last_failure,
        Some(BlobGcFailureCategory::VariantDirectoryRemove)
    );
}
