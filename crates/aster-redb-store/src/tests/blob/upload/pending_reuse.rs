use super::*;

#[test]
fn reused_pack_cleanup_preserves_pending_publication_across_reopen() {
    use crate::blob::pack::BlobPackFaultPoint;
    for fault in [
        None,
        Some(BlobPackFaultPoint::CleanupEntryRemoved),
        Some(BlobPackFaultPoint::CleanupDurable),
    ] {
        let fixture = fixture("reused-pack-cleanup", 0x65, BlobDepotLimits::DEFAULT);
        let policy = fixture.store.control_policy_snapshot().expect("policy");
        let first_request = request(&fixture, b"reused/first", 4096);
        let (first, initial, open) = reserve_profile5(&fixture, &first_request);
        let completed = complete_profile5_pack(&fixture, &policy, &first, initial, &open, 0x55);
        let publication = profile5_publication(&fixture, &open, &completed);
        fixture
            .store
            .commit_profile5_publication_once_with_policy(
                &policy,
                &first,
                &completed,
                &publication,
                publication.publication().final_custody(),
            )
            .expect("promote first publication");

        let second_request = request(&fixture, b"reused/second", 4096);
        let (second, initial, open) = reserve_profile5(&fixture, &second_request);
        if let Some(fault) = fault {
            let root = PinnedBlobPackRoot::open(&fixture.store).expect("root");
            crate::blob::pack::inject_test_fault(&root, fault);
        }
        let completion =
            try_complete_profile5_pack(&fixture, &policy, &second, initial, &open, 0x55);
        assert_eq!(completion.is_err(), fault.is_some());
        let (_, before) = fixture
            .store
            .resume_blob_upload(&second_request.owner)
            .unwrap()
            .expect("pending publication");
        assert!(before.profile5_completion().unwrap().reuses_existing_pack());
        assert_eq!(before.durable_plaintext_offset(), 4096);
        assert!(
            fixture
                .store
                .blob_for_owner_with_policy(&policy, &second_request.owner)
                .unwrap()
                .is_none()
        );
        let publication = profile5_publication(&fixture, &open, &before);
        let authority = fixture.publisher.mission_authority_id();
        drop(fixture.store);

        let snapshot = upload_pack_tree_snapshot(&fixture.root);
        Store::inspect_existing(fixture.root.database())
            .expect("inspect interrupted candidate cleanup");
        assert_eq!(upload_pack_tree_snapshot(&fixture.root), snapshot);
        let reopened = Store::open_for_mission(fixture.root.database(), authority)
            .expect("reopen preserves pending publication");
        let (reservation, checkpoint) = reopened
            .resume_blob_upload(&second_request.owner)
            .unwrap()
            .expect("resume exact publication");
        assert_eq!(checkpoint, before);
        let root = PinnedBlobPackRoot::open(&reopened).unwrap();
        assert!(!root.test_upload_path(&reservation.pack_identity()).exists());
        let outcome = reopened
            .commit_profile5_publication_once_with_policy(
                &policy,
                &reservation,
                &checkpoint,
                &publication,
                publication.publication().final_custody(),
            )
            .expect("promote recovered publication");
        assert!(outcome.inserted());
        drop(root);
        drop(reopened);
        Store::open_for_mission(fixture.root.database(), authority)
            .expect("reopen after promotion");
    }
}
fn review_pack_with_stream_id(
    fixture: &Fixture,
    publisher: &ReferenceEnvelopeSealer,
    operation: &[u8],
    fill: u8,
    stream_id: aster_mesh::BlobPublicationStreamId,
) -> RemoteProfile5Pack {
    const TOTAL_LEN: u64 = 4_096;
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let open = BlobStreamOpen::new(
        stream_id,
        publisher.identity(),
        operation.to_vec(),
        publisher.mission_authority_id(),
        1,
        VersionVector::default(),
        fixture.topic.clone(),
        fixture.scope.clone(),
        BlobMetadata::new(Some("image/tiff".into()), b"geo-v4".to_vec()).expect("remote metadata"),
        Priority::Immediate,
        None,
        None,
        TOTAL_LEN,
        1,
        policy.head().map_or(1, |(revision, _)| revision),
        publisher
            .blob_stream_authorization_digest(&fixture.scope, 1)
            .expect("remote stream authorization"),
        [fill; 32],
    )
    .expect("remote Profile-5 open");
    let authenticated_open = publisher
        .seal_blob_stream_open(&open)
        .expect("seal remote Profile-5 open");
    let open = fixture
        .reader
        .verify_blob_stream_open(&authenticated_open)
        .expect("verify remote Profile-5 open");
    let sealer = publisher
        .blob_stream_segment_sealer(&open)
        .expect("remote segment sealer");
    let (segment, leaves) = sealer
        .seal(
            BlobStreamPlainPartition::new(
                *open.open().stream_id().as_bytes(),
                open.open().digest(),
                open.open().content_epoch(),
                0,
                0,
                TOTAL_LEN,
                vec![fill; TOTAL_LEN as usize],
            )
            .expect("remote partition"),
        )
        .expect("seal remote segment");
    let mut frontier = BlobStreamFrontier::new();
    frontier
        .append(BlobStreamSubtree::leaf(0, leaves))
        .expect("append remote segment leaves");
    let roots = frontier.finish(TOTAL_LEN).expect("remote roots");
    let commitment = BlobStreamFinalCommitment::new(&open, roots.0, roots.1, 1, None)
        .expect("remote commitment");
    let authenticated_commitment = publisher
        .seal_blob_stream_commitment(&commitment)
        .expect("seal remote commitment");
    let commitment = fixture
        .reader
        .verify_blob_stream_commitment(&open, &authenticated_commitment)
        .expect("verify remote commitment");
    let lineage = publisher
        .blob_stream_lineage(&open)
        .expect("remote physical lineage");
    let publication = BlobStreamPublication::new(
        open.open().clone(),
        commitment.commitment().blob_id(),
        None,
        *lineage.physical().binding(),
    )
    .expect("remote semantic publication");
    let authenticated_publication = publisher
        .seal_blob_stream_publication(&publication)
        .expect("seal remote semantic publication");
    let publication = fixture
        .reader
        .verify_blob_stream_publication(&authenticated_publication)
        .expect("verify remote semantic publication");
    RemoteProfile5Pack {
        publication,
        open,
        commitment,
        segment,
        leaves,
    }
}

#[test]
fn conflicting_stream_id_does_not_poison_restart() {
    for interrupted_cleanup in [false, true] {
        let fixture = fixture("review-conflicting-id", 0x77, BlobDepotLimits::DEFAULT);
        let policy = fixture.store.control_policy_snapshot().unwrap();
        let first = remote_profile5_pack(&fixture, &fixture.publisher, b"review/first-id", 0x53);
        let (first_reservation, _, _) = fixture
            .store
            .reserve_received_profile5_upload_with_policy(&policy, &first.publication, &first.open)
            .unwrap();
        if interrupted_cleanup {
            let root = PinnedBlobPackRoot::open(&fixture.store).unwrap();
            crate::blob::pack::inject_test_fault(
                &root,
                crate::blob::pack::BlobPackFaultPoint::CleanupDurable,
            );
            fixture
                .store
                .abort_blob_upload(&first_reservation)
                .expect_err("stop after physical cleanup before DB removal");
        }
        let conflicting = review_pack_with_stream_id(
            &fixture,
            &fixture.other,
            b"review/other-id",
            0x54,
            first.open.open().stream_id(),
        );
        // Semantic publication ID remains canonical for the second publisher.
        // Only the independently authenticated physical pack reuses the first ID.
        let semantic = remote_profile5_pack(&fixture, &fixture.other, b"review/other-id", 0x54);
        let lineage = fixture
            .other
            .blob_stream_lineage(&conflicting.open)
            .unwrap();
        let publication = BlobStreamPublication::new(
            semantic.open.open().clone(),
            conflicting.commitment.commitment().blob_id(),
            None,
            *lineage.physical().binding(),
        )
        .unwrap();
        let authenticated = fixture
            .other
            .seal_blob_stream_publication(&publication)
            .unwrap();
        let publication = fixture
            .reader
            .verify_blob_stream_publication(&authenticated)
            .unwrap();
        let source = aster_mesh::BlobStreamPublicationSource::new(
            authenticated,
            conflicting.open.authenticated_bytes().to_vec(),
            conflicting.commitment.authenticated_bytes().to_vec(),
        )
        .unwrap();
        fixture
            .reader
            .verify_blob_stream_publication_source(&source.encode().unwrap())
            .expect("complete network source authenticates");
        let rejected = fixture.store.reserve_received_profile5_upload_with_policy(
            &policy,
            &publication,
            &conflicting.open,
        );
        assert!(rejected.is_err());
        println!(
            "conflicting incoming reservation rejected: {:?}",
            rejected.err()
        );
        let authority = fixture.publisher.mission_authority_id();
        drop(fixture.store);
        Store::open_for_mission(fixture.root.database(), authority)
            .expect("rejected incoming reservation must not poison restart");
    }
}

#[test]
fn pending_reuse_survives_restart_and_expiry_until_promoted_or_aborted() {
    for rebuild_index in [false, true] {
        for abort in [false, true] {
            let mut fixture = fixture("pending-reuse-restart", 0x78, BlobDepotLimits::DEFAULT);
            let (_, original) = promote_profile5_fixture(&fixture, b"reuse-original");
            let policy = fixture.store.control_policy_snapshot().unwrap();
            let mut second = request(&fixture, b"reuse-pending", 4096);
            second.ttl_ms = Some(180_000);
            let (reservation, initial, open) = reserve_profile5(&fixture, &second);
            let completed =
                complete_profile5_pack(&fixture, &policy, &reservation, initial, &open, 0x55);
            assert!(
                completed
                    .profile5_completion()
                    .unwrap()
                    .reuses_existing_pack()
            );
            let publication = profile5_publication(&fixture, &open, &completed);
            if rebuild_index {
                let write = fixture.store.database.begin_write().unwrap();
                write.delete_table(BLOB_UPLOAD_PACK_REFERENCES).unwrap();
                write.commit().unwrap();
            }
            let authority = fixture.publisher.mission_authority_id();
            drop(fixture.store);
            Store::inspect_existing(fixture.root.database())
                .expect("read-only old/current pending upload audit");
            fixture.store = Store::open_for_mission(fixture.root.database(), authority).unwrap();
            let (reservation, completed) = fixture
                .store
                .resume_blob_upload(&second.owner)
                .unwrap()
                .unwrap();
            let expired = CustodySample {
                clock_id: [0x31; 16],
                tick_ms: 100_100,
            };
            let budget =
                crate::blob::lifecycle::BlobMaintenanceBudget::new(4096, 8, 32 * 1024 * 1024)
                    .unwrap();
            for turn in 0..128 {
                fixture
                    .store
                    .run_blob_maintenance_turn_with_sample(budget, (turn == 0).then_some(expired))
                    .unwrap();
                fixture.store.run_blob_capacity_gc(budget, None).unwrap();
            }
            drop(
                fixture
                    .store
                    .open_profile5_pack_application_read(original.variant_id)
                    .expect("pending reuse protects original pack across reopen and expiry"),
            );
            if abort {
                fixture.store.abort_blob_upload(&reservation).unwrap();
            } else {
                fixture
                    .store
                    .commit_profile5_publication_once_with_policy(
                        &policy,
                        &reservation,
                        &completed,
                        &publication,
                        publication.publication().final_custody(),
                    )
                    .expect("promote pending reuse after original expires");
            }
            assert_eq!(
                fixture
                    .store
                    .database
                    .begin_read()
                    .unwrap()
                    .open_table(BLOB_UPLOAD_PACK_REFERENCES)
                    .unwrap()
                    .len()
                    .unwrap(),
                0
            );
            for _ in 0..128 {
                fixture.store.run_blob_maintenance_turn(budget).unwrap();
                fixture.store.run_blob_capacity_gc(budget, None).unwrap();
            }
            assert_eq!(
                fixture
                    .store
                    .open_profile5_pack_application_read(original.variant_id)
                    .is_ok(),
                !abort
            );
        }
    }
}

#[test]
fn pending_reuse_index_corruption_is_rejected_on_reopen() {
    let fixture = fixture("pending-reuse-index-audit", 0x7a, BlobDepotLimits::DEFAULT);
    promote_profile5_fixture(&fixture, b"reuse-original");
    let policy = fixture.store.control_policy_snapshot().unwrap();
    let second = request(&fixture, b"reuse-pending", 4096);
    let (reservation, initial, open) = reserve_profile5(&fixture, &second);
    complete_profile5_pack(&fixture, &policy, &reservation, initial, &open, 0x55);
    let write = fixture.store.database.begin_write().unwrap();
    write
        .open_table(BLOB_UPLOAD_PACK_REFERENCES)
        .unwrap()
        .retain(|_, _| false)
        .unwrap();
    write.commit().unwrap();
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    assert!(Store::inspect_existing(fixture.root.database()).is_err());
    assert!(Store::open_for_mission(fixture.root.database(), authority).is_err());
}
#[test]
fn reused_candidate_identity_cannot_be_reallocated() {
    let fixture = fixture(
        "independent-absent-candidate",
        0x7d,
        BlobDepotLimits::DEFAULT,
    );
    promote_profile5_fixture(&fixture, b"original-active");
    let policy = fixture.store.control_policy_snapshot().unwrap();
    let second = request(&fixture, b"completed-pending", 4096);
    let (reservation, initial, open) = reserve_profile5(&fixture, &second);
    let completed = complete_profile5_pack(&fixture, &policy, &reservation, initial, &open, 0x55);
    assert!(
        completed
            .profile5_completion()
            .unwrap()
            .reuses_existing_pack()
    );
    let conflicting = review_pack_with_stream_id(
        &fixture,
        &fixture.other,
        b"conflicting-physical-id",
        0x54,
        open.open().stream_id(),
    );
    let semantic = remote_profile5_pack(&fixture, &fixture.other, b"conflicting-physical-id", 0x54);
    let lineage = fixture
        .other
        .blob_stream_lineage(&conflicting.open)
        .unwrap();
    let publication = BlobStreamPublication::new(
        semantic.open.open().clone(),
        conflicting.commitment.commitment().blob_id(),
        None,
        *lineage.physical().binding(),
    )
    .unwrap();
    let authenticated = fixture
        .other
        .seal_blob_stream_publication(&publication)
        .unwrap();
    let publication = fixture
        .reader
        .verify_blob_stream_publication(&authenticated)
        .unwrap();
    let source = aster_mesh::BlobStreamPublicationSource::new(
        authenticated,
        conflicting.open.authenticated_bytes().to_vec(),
        conflicting.commitment.authenticated_bytes().to_vec(),
    )
    .unwrap();
    fixture
        .reader
        .verify_blob_stream_publication_source(&source.encode().unwrap())
        .unwrap();
    let accepted = fixture.store.reserve_received_profile5_upload_with_policy(
        &policy,
        &publication,
        &conflicting.open,
    );
    println!(
        "conflicting absent-candidate reservation accepted={}",
        accepted.is_ok()
    );
    let aborted = fixture.store.abort_blob_upload(&reservation);
    println!("original pending abort: {:?}", aborted);
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    let reopen = Store::open_for_mission(fixture.root.database(), authority);
    println!("reopen error: {:?}", reopen.as_ref().err());
    assert!(
        accepted.is_err(),
        "durably owned physical candidate identity was reallocated"
    );
    assert!(aborted.unwrap());
    assert!(reopen.is_ok(), "collision poisoned reopen");
}

#[test]
fn deleting_pack_identity_cannot_be_reallocated_after_unlink() {
    let fixture = fixture("deleting-pack-identity", 0x7f, BlobDepotLimits::DEFAULT);
    let (_, original) = promote_profile5_fixture(&fixture, b"deleting-original");
    let budget =
        crate::blob::lifecycle::BlobMaintenanceBudget::new(4096, 8, 32 * 1024 * 1024).unwrap();
    let mut identity = None;
    for turn in 0..128 {
        fixture
            .store
            .run_blob_maintenance_turn_with_sample(
                budget,
                (turn == 0).then_some(CustodySample {
                    clock_id: [0x31; 16],
                    tick_ms: 100_100,
                }),
            )
            .unwrap();
        let read = fixture.store.database.begin_read().unwrap();
        if let Some(pack) =
            crate::blob::pack_lifecycle::load_read(&read, original.variant_id, Arc::new(()))
                .unwrap()
            && pack.deletion_pending()
        {
            identity = Some(pack.completion().identity());
            break;
        }
    }
    let identity = identity.expect("pack entered durable deletion-pending state");
    // Model the supported crash boundary after unlink, before deletion's
    // redb finalization. Its lifecycle row still owns the physical ID.
    let root = PinnedBlobPackRoot::open(&fixture.store).unwrap();
    crate::blob::pack::remove_upload_pack(&root, &identity).unwrap();
    let conflicting = review_pack_with_stream_id(
        &fixture,
        &fixture.other,
        b"conflicting-deleting-id",
        0x54,
        identity.upload_id(),
    );
    let semantic = remote_profile5_pack(&fixture, &fixture.other, b"conflicting-deleting-id", 0x54);
    let lineage = fixture
        .other
        .blob_stream_lineage(&conflicting.open)
        .unwrap();
    let publication = BlobStreamPublication::new(
        semantic.open.open().clone(),
        conflicting.commitment.commitment().blob_id(),
        None,
        *lineage.physical().binding(),
    )
    .unwrap();
    let authenticated = fixture
        .other
        .seal_blob_stream_publication(&publication)
        .unwrap();
    let publication = fixture
        .reader
        .verify_blob_stream_publication(&authenticated)
        .unwrap();
    let source = aster_mesh::BlobStreamPublicationSource::new(
        authenticated,
        conflicting.open.authenticated_bytes().to_vec(),
        conflicting.commitment.authenticated_bytes().to_vec(),
    )
    .unwrap();
    fixture
        .reader
        .verify_blob_stream_publication_source(&source.encode().unwrap())
        .unwrap();
    let policy = fixture.store.control_policy_snapshot().unwrap();
    let accepted = fixture.store.reserve_received_profile5_upload_with_policy(
        &policy,
        &publication,
        &conflicting.open,
    );
    assert!(
        accepted.is_err(),
        "deletion-pending physical identity was reallocated"
    );
    let authority = fixture.publisher.mission_authority_id();
    drop(root);
    drop(fixture.store);
    Store::open_for_mission(fixture.root.database(), authority)
        .expect("collision must not poison deletion recovery");
}

#[test]
fn two_pending_roots_protect_pack_until_last_abort() {
    let mut fixture = fixture("independent-two-roots", 0x7e, BlobDepotLimits::DEFAULT);
    let (_, original) = promote_profile5_fixture(&fixture, b"original-two-roots");
    let policy = fixture.store.control_policy_snapshot().unwrap();
    let mut owners = Vec::new();
    for op in [b"pending-a".as_slice(), b"pending-b".as_slice()] {
        let mut req = request(&fixture, op, 4096);
        req.ttl_ms = Some(180_000);
        let (reservation, initial, open) = reserve_profile5(&fixture, &req);
        let completed =
            complete_profile5_pack(&fixture, &policy, &reservation, initial, &open, 0x55);
        assert!(
            completed
                .profile5_completion()
                .unwrap()
                .reuses_existing_pack()
        );
        owners.push(req.owner);
    }
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    fixture.store = Store::open_for_mission(fixture.root.database(), authority).unwrap();
    let budget =
        crate::blob::lifecycle::BlobMaintenanceBudget::new(4096, 8, 32 * 1024 * 1024).unwrap();
    for (index, owner) in owners.iter().enumerate() {
        let (reservation, _) = fixture.store.resume_blob_upload(owner).unwrap().unwrap();
        fixture.store.abort_blob_upload(&reservation).unwrap();
        for turn in 0..128 {
            fixture
                .store
                .run_blob_maintenance_turn_with_sample(
                    budget,
                    (turn == 0).then_some(CustodySample {
                        clock_id: [0x31; 16],
                        tick_ms: 100_100,
                    }),
                )
                .unwrap();
            fixture.store.run_blob_capacity_gc(budget, None).unwrap();
        }
        assert_eq!(
            fixture
                .store
                .open_profile5_pack_application_read(original.variant_id)
                .is_ok(),
            index == 0
        );
    }
}
#[test]
fn old_store_rebuilds_pending_index_after_interrupted_cleanup() {
    let mut fixture = fixture("independent-two-roots", 0x7e, BlobDepotLimits::DEFAULT);
    let (_, original) = promote_profile5_fixture(&fixture, b"original-two-roots");
    let policy = fixture.store.control_policy_snapshot().unwrap();
    let mut owners = Vec::new();
    for op in [b"pending-a".as_slice(), b"pending-b".as_slice()] {
        let mut req = request(&fixture, op, 4096);
        req.ttl_ms = Some(180_000);
        let (reservation, initial, open) = reserve_profile5(&fixture, &req);
        let completed =
            complete_profile5_pack(&fixture, &policy, &reservation, initial, &open, 0x55);
        assert!(
            completed
                .profile5_completion()
                .unwrap()
                .reuses_existing_pack()
        );
        owners.push(req.owner);
    }
    let write = fixture.store.database.begin_write().unwrap();
    write.delete_table(BLOB_UPLOAD_PACK_REFERENCES).unwrap();
    write.commit().unwrap();
    let (first, _) = fixture
        .store
        .resume_blob_upload(&owners[0])
        .unwrap()
        .unwrap();
    let pack_root = PinnedBlobPackRoot::open(&fixture.store).unwrap();
    crate::blob::pack::inject_test_fault(
        &pack_root,
        crate::blob::pack::BlobPackFaultPoint::CleanupDurable,
    );
    fixture.store.abort_blob_upload(&first).unwrap_err();
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    fixture.store = Store::open_for_mission(fixture.root.database(), authority).unwrap();
    let budget =
        crate::blob::lifecycle::BlobMaintenanceBudget::new(4096, 8, 32 * 1024 * 1024).unwrap();
    for (index, owner) in owners.iter().enumerate() {
        let reservation = fixture.store.resume_blob_upload(owner).unwrap();
        if index == 0 {
            assert!(reservation.is_none());
        }
        if let Some((reservation, _)) = reservation {
            fixture.store.abort_blob_upload(&reservation).unwrap();
        }
        for turn in 0..128 {
            fixture
                .store
                .run_blob_maintenance_turn_with_sample(
                    budget,
                    (turn == 0).then_some(CustodySample {
                        clock_id: [0x31; 16],
                        tick_ms: 100_100,
                    }),
                )
                .unwrap();
            fixture.store.run_blob_capacity_gc(budget, None).unwrap();
        }
        assert_eq!(
            fixture
                .store
                .open_profile5_pack_application_read(original.variant_id)
                .is_ok(),
            index == 0
        );
    }
}
