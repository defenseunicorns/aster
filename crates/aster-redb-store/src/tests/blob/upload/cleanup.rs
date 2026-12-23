use super::*;

#[test]
fn upload_abort_removes_pack_before_releasing_credit_and_retry_converges() {
    // Break caught: deleting only the redb upload row leaks the deterministic
    // pack directory and makes the same immutable request impossible to retry.
    let fixture = fixture("abort-cleanup", 0x34, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"abort-cleanup", 1_024);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let (reservation, _) = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("reserve upload");
    append_real_upload_pack(&fixture, &reservation, &vec![0xa1; 1_024]);

    let pack_root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    crate::blob::pack::inject_test_fault(
        &pack_root,
        crate::blob::pack::BlobPackFaultPoint::CleanupDurable,
    );
    assert!(fixture.store.abort_blob_upload(&reservation).is_err());

    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    let cleanup_gap = upload_pack_root_snapshot(&fixture.root);
    assert_eq!(cleanup_marker_count(&cleanup_gap), 1);
    Store::inspect_existing(fixture.root.database())
        .expect("read-only open accepts aborted cleanup gap");
    assert_eq!(
        upload_pack_root_snapshot(&fixture.root),
        cleanup_gap,
        "read-only open must not remove the abort marker"
    );
    let reopened = Store::open_for_mission(fixture.root.database(), authority)
        .expect("cleanup marker converges aborted upload on reopen");
    assert!(
        reopened
            .resume_blob_upload(&request.owner)
            .expect("read converged abort")
            .is_none()
    );
    assert_eq!(
        cleanup_marker_count(&upload_pack_root_snapshot(&fixture.root)),
        0,
        "writable recovery must reclaim the abort marker before retry"
    );
    let (retry, initial) = reopened
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("deterministic retry removes stale cleanup marker");
    assert_eq!(retry.upload_id, reservation.upload_id);
    assert_eq!(initial.durable_plaintext_offset(), 0);
    let root = PinnedBlobPackRoot::open(&reopened).expect("retry pack root");
    BlobPackWriter::open_projected_upload_pinned(&root, &retry.pack_identity(), None)
        .expect("retry has exactly one usable initial pack");
}

#[test]
fn upload_row_absent_cleanup_marker_is_reclaimed_by_writable_open() {
    let fixture = fixture("orphan-cleanup-marker", 0x3b, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"orphan-cleanup-marker", 1_024);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let (reservation, _) = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("reserve upload");
    assert!(
        fixture
            .store
            .abort_blob_upload(&reservation)
            .expect("remove upload row and pack")
    );
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    crate::blob::pack::stage_upload_pack_cleanup(&root, &reservation.pack_identity())
        .expect("stage pre-existing row-absent cleanup marker");
    drop(root);
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    let before = upload_pack_root_snapshot(&fixture.root);
    assert_eq!(cleanup_marker_count(&before), 1);
    Store::inspect_existing(fixture.root.database())
        .expect("read-only open accepts row-absent cleanup marker");
    assert_eq!(upload_pack_root_snapshot(&fixture.root), before);
    drop(
        Store::open_for_mission(fixture.root.database(), authority)
            .expect("writable open reclaims row-absent cleanup marker"),
    );
    assert_eq!(
        cleanup_marker_count(&upload_pack_root_snapshot(&fixture.root)),
        0
    );
    drop(
        Store::open_for_mission(fixture.root.database(), authority)
            .expect("repeated cleanup marker recovery is idempotent"),
    );
    assert_eq!(
        cleanup_marker_count(&upload_pack_root_snapshot(&fixture.root)),
        0
    );
}

#[test]
fn upload_malformed_cleanup_marker_still_fails_closed_without_mutation() {
    let fixture = fixture("malformed-cleanup-marker", 0x3c, BlobDepotLimits::DEFAULT);
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    drop(root);
    let pack_root = fixture.root.0.join("blob-depot-v1").join("stream-packs-v2");
    fs::write(
        pack_root.join(format!(".aster-upload-cleanup-{}", "00".repeat(32))),
        [0x5a; 80],
    )
    .expect("write malformed cleanup marker");
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    let before = upload_pack_root_snapshot(&fixture.root);
    assert!(Store::inspect_existing(fixture.root.database()).is_err());
    assert_eq!(upload_pack_root_snapshot(&fixture.root), before);
    assert!(Store::open_for_mission(fixture.root.database(), authority).is_err());
    assert_eq!(upload_pack_root_snapshot(&fixture.root), before);
}

#[test]
fn upload_reclaim_validates_all_markers_before_mixed_malformed_cleanup() {
    // Break caught: reclaiming a valid marker before validating a later
    // malformed marker makes a failed writable open mutate physical state.
    let fixture = fixture("mixed-malformed-cleanup", 0x3d, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"mixed-malformed-cleanup", 1_024);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let (reservation, _) = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("reserve upload");
    assert!(
        fixture
            .store
            .abort_blob_upload(&reservation)
            .expect("remove upload row and pack")
    );
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    crate::blob::pack::stage_upload_pack_cleanup(&root, &reservation.pack_identity())
        .expect("stage valid row-absent cleanup marker");
    let pack_root = fixture.root.0.join("blob-depot-v1").join("stream-packs-v2");
    fs::write(
        pack_root.join(format!(".aster-upload-cleanup-{}", "ff".repeat(32))),
        [0x5a; 80],
    )
    .expect("write later malformed cleanup marker");
    let before_reclaim = upload_pack_tree_snapshot(&fixture.root);
    let reclaim_order = [
        crate::blob::pack::cleanup_marker_name_for_test(reservation.pack_identity()),
        format!(".aster-upload-cleanup-{}", "ff".repeat(32)),
    ];
    assert!(
        crate::blob::pack::reclaim_cleanup_markers_from_pinned_root_for_test(
            &root,
            &[],
            &reclaim_order,
        )
        .is_err()
    );
    assert_eq!(
        upload_pack_tree_snapshot(&fixture.root),
        before_reclaim,
        "failed reclamation must preserve every marker"
    );
    drop(root);
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    let before_open = upload_pack_tree_snapshot(&fixture.root);
    assert!(Store::inspect_existing(fixture.root.database()).is_err());
    assert_eq!(upload_pack_tree_snapshot(&fixture.root), before_open);
    assert!(Store::open_for_mission(fixture.root.database(), authority).is_err());
    assert_eq!(upload_pack_tree_snapshot(&fixture.root), before_open);
}

#[test]
fn upload_reclaim_validates_all_markers_before_mixed_identity_conflict() {
    // Break caught: reclaiming a row-absent marker before validating a
    // marker which conflicts with a durable row makes failure destructive.
    let fixture = fixture("mixed-conflicting-cleanup", 0x3e, BlobDepotLimits::DEFAULT);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let active_request = request(&fixture, b"active-conflicting-cleanup", 1_024);
    let (active, _) = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &active_request)
        .expect("reserve durable upload");
    let orphan_request = request(&fixture, b"orphan-before-conflict", 1_024);
    let (orphan, _) = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &orphan_request)
        .expect("reserve row-absent upload");
    assert!(
        fixture
            .store
            .abort_blob_upload(&orphan)
            .expect("remove orphan upload row and pack")
    );
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    crate::blob::pack::stage_upload_pack_cleanup(&root, &orphan.pack_identity())
        .expect("stage valid row-absent cleanup marker");
    let mut wrong_digest = *active.pack_identity().request_digest();
    wrong_digest[0] ^= 0x80;
    let conflicting = BlobPackIdentity::new(
        active.pack_identity().upload_id(),
        wrong_digest,
        active.pack_identity().total_len(),
    );
    crate::blob::pack::stage_upload_pack_cleanup(&root, &conflicting)
        .expect("stage cleanup marker conflicting with durable upload");
    let expected = [crate::blob::pack::ExpectedBlobUploadPack {
        identity: active.pack_identity(),
        checkpoint: None,
        may_be_absent: false,
        discard_candidate: false,
    }];
    let before_reclaim = upload_pack_tree_snapshot(&fixture.root);
    let reclaim_order = [
        crate::blob::pack::cleanup_marker_name_for_test(orphan.pack_identity()),
        crate::blob::pack::cleanup_marker_name_for_test(conflicting),
    ];
    assert!(
        crate::blob::pack::reclaim_cleanup_markers_from_pinned_root_for_test(
            &root,
            &expected,
            &reclaim_order,
        )
        .is_err()
    );
    assert_eq!(
        upload_pack_tree_snapshot(&fixture.root),
        before_reclaim,
        "identity conflict must preserve every marker"
    );
    drop(root);
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    let before_open = upload_pack_tree_snapshot(&fixture.root);
    assert!(Store::inspect_existing(fixture.root.database()).is_err());
    assert_eq!(upload_pack_tree_snapshot(&fixture.root), before_open);
    assert!(Store::open_for_mission(fixture.root.database(), authority).is_err());
    assert_eq!(upload_pack_tree_snapshot(&fixture.root), before_open);
}
