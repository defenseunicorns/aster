use super::*;

#[test]
fn terminal_upload_defers_cleanup_while_writer_owns_pack() {
    let fixture = fixture(
        "terminal-live-writer",
        0x83,
        BlobDepotLimits::new(1_000_000, 4, 1).unwrap(),
    );
    let req = request(&fixture, b"terminal-live-writer", 4096);
    let (reservation, checkpoint, _) = reserve_profile5(&fixture, &req);
    let writer = fixture
        .store
        .open_blob_upload_writer(&reservation, &checkpoint)
        .unwrap();
    let before = upload_pack_root_snapshot(&fixture.root);
    terminal_upload_turns(&fixture, Some(terminal_upload_sample()), 128);
    assert_eq!(before, upload_pack_root_snapshot(&fixture.root));
    assert!(
        fixture
            .store
            .resume_blob_upload(&req.owner)
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        try_reserve_profile5_on(
            &fixture.store,
            &fixture.publisher,
            &fixture.reader,
            &request(&fixture, b"blocked-while-writing", 4096)
        ),
        Err(StoreError::Blob(
            BlobStoreError::DepotVariantLimitExceeded { .. }
        ))
    ));
    drop(writer);
    terminal_upload_turns(&fixture, None, 128);
    assert!(
        fixture
            .store
            .resume_blob_upload(&req.owner)
            .unwrap()
            .is_none()
    );
    let mut replacement = request(&fixture, b"replacement-after-writer-drop", 4096);
    replacement.ttl_ms = Some(180_000);
    reserve_profile5(&fixture, &replacement);
    terminal_upload_turns(&fixture, None, 128);
    assert!(
        fixture
            .store
            .resume_blob_upload(&replacement.owner)
            .unwrap()
            .is_some()
    );
}

#[test]
fn terminal_upload_cleanup_recovers_after_each_existing_fault_boundary() {
    for fault in [
        crate::blob::pack::BlobPackFaultPoint::CleanupEntryRemoved,
        crate::blob::pack::BlobPackFaultPoint::CleanupDurable,
    ] {
        let mut fixture = fixture(
            "terminal-cleanup-crash",
            0x85,
            BlobDepotLimits::new(1_000_000, 4, 1).unwrap(),
        );
        let req = request(&fixture, b"cleanup-crash", 4096);
        reserve_profile5(&fixture, &req);
        let root = PinnedBlobPackRoot::open(&fixture.store).unwrap();
        crate::blob::pack::inject_test_fault(&root, fault);
        let budget =
            crate::blob::lifecycle::BlobMaintenanceBudget::new(4096, 1, 32 * 1024 * 1024).unwrap();
        let mut interrupted = false;
        for _ in 0..128 {
            if fixture
                .store
                .run_blob_maintenance_turn_with_sample(budget, Some(terminal_upload_sample()))
                .is_err()
            {
                interrupted = true;
                break;
            }
        }
        assert!(interrupted, "fault hook reached");
        assert!(
            fixture
                .store
                .resume_blob_upload(&req.owner)
                .unwrap()
                .is_some(),
            "physical cleanup retains credit until commit"
        );
        let authority = fixture.publisher.mission_authority_id();
        drop(fixture.store);
        Store::inspect_existing(fixture.root.database()).unwrap();
        fixture.store = Store::open_for_mission(fixture.root.database(), authority).unwrap();
        assert!(
            fixture
                .store
                .resume_blob_upload(&req.owner)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            cleanup_marker_count(&upload_pack_root_snapshot(&fixture.root)),
            0
        );
        let mut replacement = request(&fixture, b"after-cleanup-crash", 4096);
        replacement.ttl_ms = Some(180_000);
        reserve_profile5(&fixture, &replacement);
    }
}

#[test]
fn terminal_upload_retiring_one_reuse_owner_preserves_other_and_published_pack() {
    let fixture = fixture("terminal-reuse-roots", 0x86, BlobDepotLimits::DEFAULT);
    let (_, original) = promote_profile5_fixture(&fixture, b"original-reuse-root");
    let policy = fixture.store.control_policy_snapshot().unwrap();
    let mut owners = Vec::new();
    for (op, ttl) in [
        (b"short-reuse".as_slice(), 90_000),
        (b"long-reuse".as_slice(), 180_000),
    ] {
        let mut req = request(&fixture, op, 4096);
        req.ttl_ms = Some(ttl);
        let (reservation, checkpoint, open) = reserve_profile5(&fixture, &req);
        let completed =
            complete_profile5_pack(&fixture, &policy, &reservation, checkpoint, &open, 0x55);
        assert!(
            completed
                .profile5_completion()
                .unwrap()
                .reuses_existing_pack()
        );
        owners.push(req.owner);
    }
    terminal_upload_turns(&fixture, Some(terminal_upload_sample()), 128);
    assert!(
        fixture
            .store
            .resume_blob_upload(&owners[0])
            .unwrap()
            .is_none()
    );
    assert!(
        fixture
            .store
            .resume_blob_upload(&owners[1])
            .unwrap()
            .is_some()
    );
    drop(
        fixture
            .store
            .open_profile5_pack_application_read(original.variant_id)
            .unwrap(),
    );
    let read = fixture.store.database.begin_read().unwrap();
    assert_eq!(
        read.open_table(BLOB_UPLOAD_PACK_REFERENCES)
            .unwrap()
            .len()
            .unwrap(),
        1
    );
    assert!(
        !read
            .open_table(crate::blob::lifecycle::BLOB_RETIREMENT_RESOLVERS)
            .unwrap()
            .is_empty()
            .unwrap(),
        "actual retirement resolvers coexist with upload cursor"
    );
    drop(read);
    terminal_upload_turns(
        &fixture,
        Some(CustodySample {
            clock_id: [0x31; 16],
            tick_ms: 200_100,
        }),
        256,
    );
    assert!(
        fixture
            .store
            .resume_blob_upload(&owners[1])
            .unwrap()
            .is_none()
    );
}

#[test]
fn terminal_upload_insufficient_budget_does_not_stage_cleanup_or_advance_cursor() {
    let fixture = fixture("terminal-tiny-budget", 0x87, BlobDepotLimits::DEFAULT);
    let req = request(&fixture, b"tiny-budget", 4096);
    reserve_profile5(&fixture, &req);
    // Observe expiry before taking the mutation snapshot.
    let write = fixture.store.database.begin_write().unwrap();
    crate::custody::observe_continuity_write(&write, terminal_upload_sample()).unwrap();
    crate::blob::lifecycle::advance_maintenance_cursor(
        &write,
        crate::blob::lifecycle::BlobMaintenanceClass::UnreferencedCompletedVariants,
        None,
    )
    .unwrap();
    write.commit().unwrap();
    let before = upload_pack_root_snapshot(&fixture.root);
    let read = fixture.store.database.begin_read().unwrap();
    let cursor = crate::blob::lifecycle::load_maintenance_cursor_read(&read).unwrap();
    drop(read);
    for budget in [
        crate::blob::lifecycle::BlobMaintenanceBudget::new(1, 1, 32 * 1024 * 1024).unwrap(),
        crate::blob::lifecycle::BlobMaintenanceBudget::new(4096, 1, 1).unwrap(),
    ] {
        let progress = fixture.store.run_blob_maintenance_turn(budget).unwrap();
        assert_eq!(progress.files_examined, 0);
        assert!(progress.rows_examined <= budget.rows());
        assert!(progress.bytes_examined <= budget.bytes());
        assert_eq!(before, upload_pack_root_snapshot(&fixture.root));
        let read = fixture.store.database.begin_read().unwrap();
        assert_eq!(
            cursor,
            crate::blob::lifecycle::load_maintenance_cursor_read(&read).unwrap()
        );
    }
}

#[test]
fn terminal_upload_late_finalization_is_ordinary_after_cleanup_stages_and_finishes() {
    let fixture = fixture("terminal-late-finalization", 0x89, BlobDepotLimits::DEFAULT);
    let req = request(&fixture, b"late-finalization", 4096);
    let (reservation, initial, open) = reserve_profile5(&fixture, &req);
    let policy = fixture.store.control_policy_snapshot().unwrap();
    let mut writer = fixture
        .store
        .open_blob_upload_writer(&reservation, &initial)
        .unwrap();
    let sealer = fixture.publisher.blob_stream_segment_sealer(&open).unwrap();
    let (segment, leaves) = sealer
        .seal(
            BlobStreamPlainPartition::new(
                *open.open().stream_id().as_bytes(),
                open.open().digest(),
                open.open().content_epoch(),
                0,
                0,
                4096,
                vec![0x55; 4096],
            )
            .unwrap(),
        )
        .unwrap();
    writer.append(&segment, leaves).unwrap();
    let (plaintext, ciphertext) = writer.final_roots().unwrap();
    let commitment = BlobStreamFinalCommitment::new(
        &open,
        plaintext,
        ciphertext,
        1,
        Some(CustodySample {
            clock_id: [0x31; 16],
            tick_ms: 20,
        }),
    )
    .unwrap();
    let signed = fixture
        .publisher
        .seal_blob_stream_commitment(&commitment)
        .unwrap();
    let commitment = fixture
        .reader
        .verify_blob_stream_commitment(&open, &signed)
        .unwrap();
    let lineage = fixture.publisher.blob_stream_lineage(&open).unwrap();
    let completion = writer.finish_profile5(&commitment).unwrap();
    let root = PinnedBlobPackRoot::open(&fixture.store).unwrap();
    for _ in 0..64 {
        terminal_upload_turns(&fixture, Some(terminal_upload_sample()), 1);
        if crate::blob::pack::upload_cleanup_started(&root, &reservation.pack_identity()).unwrap() {
            break;
        }
    }
    assert!(
        crate::blob::pack::upload_cleanup_started(&root, &reservation.pack_identity()).unwrap()
    );
    for staged in [true, false] {
        if !staged {
            terminal_upload_turns(&fixture, None, 128);
        }
        let expected = |error: StoreError| {
            assert!(
                matches!(
                    error,
                    StoreError::Blob(
                        BlobStoreError::ExpiredOrRetired | BlobStoreError::ReservationChanged
                    )
                ),
                "late completion is an ordinary lost reservation: {error:?}"
            );
        };
        expected(
            fixture
                .store
                .open_blob_upload_writer(&reservation, &initial)
                .err()
                .unwrap(),
        );
        expected(
            fixture
                .store
                .checkpoint_blob_upload(
                    &policy,
                    &reservation,
                    initial.clone(),
                    completion.checkpoint().clone(),
                )
                .unwrap_err(),
        );
        expected(
            fixture
                .store
                .complete_profile5_upload_pack(
                    &policy,
                    &reservation,
                    initial.clone(),
                    completion.clone(),
                    &commitment,
                    lineage,
                )
                .unwrap_err(),
        );
    }
    // A fully completed upload can also lose the race immediately before
    // publication; do not open its removed pack before checking ownership.
    let req = request(&fixture, b"late-promotion", 4096);
    let (reservation, initial, open) = reserve_profile5(&fixture, &req);
    let completed = complete_profile5_pack(&fixture, &policy, &reservation, initial, &open, 0x55);
    let publication = profile5_publication(&fixture, &open, &completed);
    for _ in 0..64 {
        terminal_upload_turns(&fixture, Some(terminal_upload_sample()), 1);
        if crate::blob::pack::upload_cleanup_started(&root, &reservation.pack_identity()).unwrap() {
            break;
        }
    }
    for staged in [true, false] {
        if !staged {
            terminal_upload_turns(&fixture, None, 128);
        }
        let error = fixture
            .store
            .commit_profile5_publication_once_with_policy(
                &policy,
                &reservation,
                &completed,
                &publication,
                publication.publication().final_custody(),
            )
            .unwrap_err();
        assert!(
            matches!(
                error,
                StoreError::Blob(
                    BlobStoreError::ExpiredOrRetired | BlobStoreError::ReservationChanged
                )
            ),
            "late promotion remains ordinary: {error:?}"
        );
    }
}
