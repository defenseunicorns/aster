use super::*;

#[test]
fn upload_retry_and_checkpoint_reject_immutable_policy_mismatch() {
    // Break caught: retry and checkpoint must not accept a live
    // caller-supplied policy when the durable upload is bound to different
    // immutable policy bytes.
    let fixture = fixture("policy-mismatch", 0x30, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"policy-mismatch", 1_024);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("reserve upload");

    let owner_key = blob_operation_owner_key(&request.owner).expect("owner key");
    let write = fixture
        .store
        .database
        .begin_write()
        .expect("policy mismatch write");
    let encoded = write
        .open_table(crate::blob::BLOB_UPLOADS)
        .expect("uploads")
        .get(owner_key.as_slice())
        .expect("read upload")
        .expect("upload exists")
        .value()
        .to_vec();
    let mut upload = DurableBlobUpload::decode(
        Arc::clone(&fixture.store.blob_completion_authority),
        &encoded,
    )
    .expect("decode upload");
    upload.reservation.control_policy = ControlPolicySnapshot {
        authority: [0xee; 32],
        head: None,
    };
    write
        .open_table(crate::blob::BLOB_UPLOADS)
        .expect("uploads")
        .insert(
            owner_key.as_slice(),
            upload.encode().expect("encode upload").as_slice(),
        )
        .expect("replace upload");
    write.commit().expect("commit mismatch");

    let error = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect_err("retry must bind the immutable reservation policy");
    assert!(matches!(
        error,
        StoreError::Blob(BlobStoreError::ReservationChanged)
    ));

    let (corrupted, checkpoint) = fixture
        .store
        .resume_blob_upload(&request.owner)
        .expect("resume corrupted reservation")
        .expect("corrupted reservation remains durable");
    let durable = append_real_upload_pack(&fixture, &corrupted, &[0x42; 1_024]);
    let error = fixture
        .store
        .checkpoint_blob_upload(&policy, &corrupted, checkpoint, durable)
        .expect_err("checkpoint must bind the immutable reservation policy");
    assert!(matches!(
        error,
        StoreError::Blob(BlobStoreError::ReservationChanged)
    ));
}

#[test]
fn upload_checkpoint_capability_is_store_bound_but_restart_rebinds() {
    // Break caught: deterministic identity alone lets another Store project
    // a checkpoint that its pinned root never made durable.
    let fixture_a = fixture("checkpoint-store-a", 0x35, BlobDepotLimits::DEFAULT);
    let mut fixture_b = fixture("checkpoint-store-b", 0x35, BlobDepotLimits::DEFAULT);
    let request_a = request(&fixture_a, b"store-bound-checkpoint", 1_024);
    let request_b = request(&fixture_b, b"store-bound-checkpoint", 1_024);
    let policy_a = fixture_a.store.control_policy_snapshot().expect("policy A");
    let policy_b = fixture_b.store.control_policy_snapshot().expect("policy B");
    let (reservation_a, _) = fixture_a
        .store
        .reserve_blob_upload_with_policy(&policy_a, &request_a)
        .expect("reserve A");
    let foreign = append_real_upload_pack(&fixture_a, &reservation_a, &vec![0xb1; 1_024]);
    let (reservation_b, checkpoint_b) = fixture_b
        .store
        .reserve_blob_upload_with_policy(&policy_b, &request_b)
        .expect("reserve B");
    assert!(
        fixture_b
            .store
            .checkpoint_blob_upload(&policy_b, &reservation_b, checkpoint_b.clone(), foreign,)
            .is_err()
    );

    let local = append_real_upload_pack(&fixture_b, &reservation_b, &vec![0xb1; 1_024]);
    let projected = fixture_b
        .store
        .checkpoint_blob_upload(&policy_b, &reservation_b, checkpoint_b, local)
        .expect("project local checkpoint");
    let authority = fixture_b.publisher.mission_authority_id();
    drop(fixture_b.store);
    fixture_b.store = Store::open_for_mission(fixture_b.root.database(), authority)
        .expect("reopen local checkpoint");
    assert_eq!(
        fixture_b
            .store
            .resume_blob_upload(&request_b.owner)
            .expect("resume")
            .expect("upload")
            .1,
        projected
    );
}

#[test]
fn writer_rechecks_checkpoint_after_lock_handoff() {
    let fixture = fixture(
        "review-stale-writer-handoff",
        0x76,
        BlobDepotLimits::DEFAULT,
    );
    let policy = fixture.store.control_policy_snapshot().unwrap();
    let remote = remote_profile5_pack(&fixture, &fixture.publisher, b"review/stale-writer", 0x53);
    let (first, initial, _) = fixture
        .store
        .reserve_received_profile5_upload_with_policy(&policy, &remote.publication, &remote.open)
        .unwrap();
    let (second, stale, _) = fixture
        .store
        .reserve_received_profile5_upload_with_policy(&policy, &remote.publication, &remote.open)
        .unwrap();
    let root = PinnedBlobPackRoot::open(&fixture.store).unwrap();
    let mut writer = fixture
        .store
        .open_blob_upload_writer(&first, &initial)
        .unwrap();
    writer.append(&remote.segment, remote.leaves).unwrap();
    let projected = fixture
        .store
        .checkpoint_blob_upload(&policy, &first, initial, writer.checkpoint().unwrap())
        .unwrap();
    drop(writer); // The first attempt disconnects after acknowledging its durable checkpoint.
    let delayed = fixture.store.open_blob_upload_writer(&second, &stale);
    assert!(matches!(
        delayed,
        Err(StoreError::Blob(BlobStoreError::ReservationChanged))
    ));
    drop(delayed);
    let result = BlobPackReader::open_projected_upload_pinned(
        &root,
        &first.pack_identity(),
        projected.durable_pack_checkpoint().unwrap(),
    );
    assert!(
        result.is_ok(),
        "delayed duplicate damaged acknowledged checkpoint: {}",
        result.err().unwrap()
    );
    let resumed = fixture
        .store
        .open_blob_upload_writer(&first, &projected)
        .unwrap();
    assert_eq!(resumed.next_index(), 1);
}

#[test]
fn stale_physical_checkpoint_is_rejected_before_projection() {
    let fixture = fixture("stale-physical-checkpoint", 0x92, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"stale-physical-checkpoint", 4_096);
    let policy = fixture.store.control_policy_snapshot().unwrap();
    let (reservation, initial, open) = reserve_profile5(&fixture, &request);
    let sealer = fixture.publisher.blob_stream_segment_sealer(&open).unwrap();
    let seal = |fill| {
        sealer
            .seal(
                BlobStreamPlainPartition::new(
                    *open.open().stream_id().as_bytes(),
                    open.open().digest(),
                    open.open().content_epoch(),
                    0,
                    0,
                    open.open().total_len(),
                    vec![fill; open.open().total_len() as usize],
                )
                .unwrap(),
            )
            .unwrap()
    };

    let mut first = fixture
        .store
        .open_blob_upload_writer(&reservation, &initial)
        .unwrap();
    let (segment, leaves) = seal(0x41);
    first.append(&segment, leaves).unwrap();
    let stale = first.checkpoint().unwrap();
    drop(first);

    let mut second = fixture
        .store
        .open_blob_upload_writer(&reservation, &initial)
        .unwrap();
    let (segment, leaves) = seal(0x42);
    second.append(&segment, leaves).unwrap();
    let replacement = second.checkpoint().unwrap();
    assert_eq!(stale.generation(), replacement.generation());
    assert_ne!(stale, replacement);
    drop(second);

    let result = fixture
        .store
        .checkpoint_blob_upload(&policy, &reservation, initial, stale);
    assert!(
        matches!(
            result,
            Err(StoreError::Blob(BlobStoreError::ReservationChanged))
        ),
        "physically superseded checkpoint was accepted: {result:?}"
    );
}
