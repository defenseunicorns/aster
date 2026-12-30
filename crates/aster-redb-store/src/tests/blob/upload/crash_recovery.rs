use super::*;

#[test]
fn upload_crash_boundaries_reopen_to_one_authority() {
    // Break caught: capacity credit projected separately from canonical
    // import/chunk rows can be lost, duplicated, or spent by another import.
    let plaintext = vec![0x81; 1_024];
    let exact_bytes = crate::blob::depot::blob_upload_capacity(plaintext.len() as u64)
        .expect("upload capacity")
        .bytes;
    let mut fixture = fixture(
        "crash-boundaries",
        0x33,
        BlobDepotLimits::new(exact_bytes, 1, 1).expect("exact limits"),
    );
    let request = request(&fixture, b"credit-owner", plaintext.len() as u64);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let (reservation, initial) = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("reserve credit");
    let unrelated = prepare_blob(
        &mut Cursor::new(vec![0x82; plaintext.len()]),
        crate::SELECTED_BLOB_CHUNK_SIZE,
        BlobMetadata::new(Some("image/tiff".into()), b"geo-v4".to_vec()).expect("metadata"),
    )
    .expect("prepare unrelated");
    let mut unrelated_service = fixture
        .publisher
        .blob_service_with_store(
            &fixture.scope,
            &fixture.topic,
            1,
            fixture
                .store
                .blob_depot_for_local_publish()
                .expect("normal depot"),
        )
        .expect("unrelated service");
    assert!(unrelated_service.install_prepared(&unrelated).is_err());
    drop(unrelated_service);

    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    fixture.store = Store::open_with_limits_and_blob_depot_limits_for_mission(
        fixture.root.database(),
        StoreLimits::default(),
        BlobDepotLimits::new(exact_bytes, 1, 1).expect("reopen limits"),
        authority,
    )
    .expect("reopen reserved credit");
    let (restarted, checkpoint) = fixture
        .store
        .resume_blob_upload(&request.owner)
        .expect("resume credit")
        .expect("credit survives");
    assert_eq!(checkpoint, initial);
    assert!(fixture.store.blob_depot_for_upload(&reservation).is_err());

    let prepared = prepare_blob(
        &mut Cursor::new(&plaintext),
        crate::SELECTED_BLOB_CHUNK_SIZE,
        BlobMetadata::new(request.media_type.clone(), request.schema_id.clone()).expect("metadata"),
    )
    .expect("prepare matching");
    let mut service = fixture
        .publisher
        .blob_service_with_store(
            &fixture.scope,
            &fixture.topic,
            1,
            fixture
                .store
                .blob_depot_for_upload(&restarted)
                .expect("matching credit"),
        )
        .expect("matching service");
    let _manifest = service
        .install_prepared(&prepared)
        .expect("consume variant/chunk credit");
    drop(service);

    // Import and digest rows consume variant/chunk units atomically, while
    // the byte credit remains until the expected canonical record exists.
    drop(fixture.store);
    fixture.store = Store::open_with_limits_and_blob_depot_limits_for_mission(
        fixture.root.database(),
        StoreLimits::default(),
        BlobDepotLimits::new(exact_bytes, 1, 1).expect("second reopen limits"),
        authority,
    )
    .expect("reopen partial conversion");
    let (restarted, partial) = fixture
        .store
        .resume_blob_upload(&request.owner)
        .expect("resume partial")
        .expect("partial upload remains");
    assert_eq!(partial.credit_consumed_variants(), 1);
    assert_eq!(partial.credit_consumed_chunks(), 1);
    assert_eq!(partial.credit_consumed_bytes(), 0);
    assert_eq!(partial.credit_remaining_bytes(), exact_bytes);
    assert!(
        fixture
            .store
            .abort_blob_upload(&restarted)
            .expect("abort partial")
    );
    assert!(
        fixture
            .store
            .resume_blob_upload(&request.owner)
            .expect("resume aborted")
            .is_none()
    );
}

#[test]
fn upload_sync_and_projection_faults_reopen_without_invented_progress() {
    // Break caught: data/journal durability or redb projection failures can
    // otherwise advance one authority without the other.
    let mut fixture = fixture("sync-faults", 0x37, BlobDepotLimits::DEFAULT);
    let plaintext = vec![0xd1; 1_024];
    let request = request(&fixture, b"sync-faults", plaintext.len() as u64);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let (reservation, initial) = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("reserve upload");
    let identity = reservation.pack_identity();
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    let mut writer = BlobPackWriter::open_projected_upload_pinned(&root, &identity, None)
        .expect("open initial pack");
    let mut digest_writer =
        crate::blob::pack::BlobUploadDigestWriter::open_projected_upload_pinned(
            &root, &identity, None,
        )
        .expect("open initial digest artifact");
    let sealer = BlobStreamSegmentSealer::from_test_key(
        *identity.upload_id().as_bytes(),
        *identity.request_digest(),
        reservation.content_epoch(),
        [0xd2; 32],
        [0xd3; 12],
    );
    let (segment, leaves) = sealer
        .seal(
            BlobStreamPlainPartition::new(
                *identity.upload_id().as_bytes(),
                *identity.request_digest(),
                reservation.content_epoch(),
                0,
                0,
                plaintext.len() as u64,
                plaintext.clone(),
            )
            .expect("partition"),
        )
        .expect("segment");
    writer.append(&segment, leaves).expect("append");
    digest_writer
        .append(&plaintext)
        .expect("append canonical digest material");
    crate::blob::pack::inject_test_fault(&root, crate::blob::pack::BlobPackFaultPoint::DataSynced);
    assert!(writer.checkpoint_upload(&mut digest_writer).is_err());
    drop(writer);
    drop(digest_writer);
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    fixture.store = Store::open_for_mission(fixture.root.database(), authority)
        .expect("unprojected durable tail is a recoverable lifecycle window");
    let (restarted, exact) = fixture
        .store
        .resume_blob_upload(&request.owner)
        .expect("resume after physical lead")
        .expect("upload remains");
    assert_eq!(exact, initial, "redb must not invent physical progress");
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("reopened root");
    let mut writer = BlobPackWriter::open_projected_upload_pinned(
        &root,
        &identity,
        exact.durable_pack_checkpoint(),
    )
    .expect("truncate physical lead to projected boundary");
    assert_eq!(writer.plaintext_offset(), 0);
    let digest_writer = crate::blob::pack::BlobUploadDigestWriter::open_projected_upload_pinned(
        &root,
        &identity,
        exact.durable_pack_checkpoint(),
    )
    .expect("truncate digest lead to projected boundary");
    assert_eq!(digest_writer.plaintext_offset(), 0);
    drop(digest_writer);
    writer
        .append(&segment, leaves)
        .expect("append after recovery");
    let durable = writer.checkpoint().expect("durable checkpoint");
    drop(writer);

    inject_test_fault(&fixture.store, UploadFaultPoint::CheckpointBeforeCommit);
    assert!(
        fixture
            .store
            .checkpoint_blob_upload(&policy, &restarted, exact.clone(), durable)
            .is_err(),
        "injected failure leaves redb projection unchanged"
    );
    assert_eq!(
        fixture
            .store
            .resume_blob_upload(&request.owner)
            .expect("resume after projection fault")
            .expect("upload remains")
            .1,
        exact
    );
    drop(fixture.store);
    fixture.store = Store::open_for_mission(fixture.root.database(), authority)
        .expect("physical checkpoint lead converges on reopen");
    let (_, reopened) = fixture
        .store
        .resume_blob_upload(&request.owner)
        .expect("resume final")
        .expect("upload remains final");
    assert_eq!(reopened, initial);
}

#[test]
fn upload_reservation_pack_sync_before_row_converges_on_reopen() {
    let mut fixture = fixture("reservation-pack-lead", 0x38, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"reservation-pack-lead", 1_024);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    inject_test_fault(&fixture.store, UploadFaultPoint::ReservationPackSynced);
    assert!(
        fixture
            .store
            .reserve_blob_upload_with_policy(&policy, &request)
            .is_err(),
        "injected failure leaves only an orphan initial pack"
    );
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    let database_before = fs::read(fixture.root.database()).expect("database before RO");
    Store::inspect_existing(fixture.root.database())
        .expect("read-only open accepts the provable reservation crash window");
    assert_eq!(
        fs::read(fixture.root.database()).expect("database after RO"),
        database_before,
        "read-only convergence audit must not mutate redb"
    );
    fixture.store = Store::open_for_mission(fixture.root.database(), authority)
        .expect("writable reopen reclaims orphan reservation pack");
    assert!(
        fixture
            .store
            .resume_blob_upload(&request.owner)
            .expect("read reservation")
            .is_none()
    );
    let (reservation, initial) = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("retry creates one coherent row and pack");
    assert_eq!(initial.durable_plaintext_offset(), 0);
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("retry root");
    BlobPackWriter::open_projected_upload_pinned(
        &root,
        &reservation.pack_identity(),
        initial.durable_pack_checkpoint(),
    )
    .expect("retry pack matches projection");
}

#[test]
fn upload_reservation_intent_before_initial_pack_converges_on_reopen() {
    let mut fixture = fixture("reservation-intent-lead", 0x3a, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"reservation-intent-lead", 1_024);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    inject_test_fault(&fixture.store, UploadFaultPoint::ReservationIntentSynced);
    assert!(
        fixture
            .store
            .reserve_blob_upload_with_policy(&policy, &request)
            .is_err(),
        "injected failure leaves the intent marker before initial pack creation"
    );
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    Store::inspect_existing(fixture.root.database())
        .expect("read-only open accepts a durable intent without pack or row");
    fixture.store = Store::open_for_mission(fixture.root.database(), authority)
        .expect("writable reopen reclaims the incomplete intent");
    assert!(
        fixture
            .store
            .resume_blob_upload(&request.owner)
            .expect("read upload")
            .is_none()
    );
    fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("reservation retry succeeds after intent cleanup");
}

#[test]
fn upload_atomic_reservation_marker_temporary_converges_on_reopen() {
    let mut fixture = fixture(
        "reservation-marker-temporary",
        0x94,
        BlobDepotLimits::DEFAULT,
    );
    PinnedBlobPackRoot::open(&fixture.store).expect("initialize pack root");
    crate::blob::depot::inject_test_fault(
        &fixture.root.0,
        crate::blob::depot::DepotFaultPoint::TempSynced,
    );
    let request = request(&fixture, b"reservation-marker-temporary", 4_096);
    assert!(
        try_reserve_profile5_on(
            &fixture.store,
            &fixture.publisher,
            &fixture.reader,
            &request,
        )
        .is_err(),
        "injected crash boundary must retain the atomic temporary"
    );

    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    fixture.store = Store::open_for_mission(fixture.root.database(), authority)
        .expect("writable reopen reclaims atomic marker temporaries");
    assert!(
        fixture
            .store
            .resume_blob_upload(&request.owner)
            .unwrap()
            .is_none()
    );
}

#[test]
fn upload_atomic_upload_marker_temporary_converges_on_reopen() {
    let mut fixture = fixture("upload-marker-temporary", 0x95, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"upload-marker-temporary", 4_096);
    inject_test_fault(&fixture.store, UploadFaultPoint::ReservationIntentSynced);
    assert!(
        try_reserve_profile5_on(
            &fixture.store,
            &fixture.publisher,
            &fixture.reader,
            &request,
        )
        .is_err(),
        "first crash leaves the exact reservation marker"
    );
    crate::blob::depot::inject_test_fault(
        &fixture.root.0,
        crate::blob::depot::DepotFaultPoint::TempSynced,
    );
    assert!(
        try_reserve_profile5_on(
            &fixture.store,
            &fixture.publisher,
            &fixture.reader,
            &request,
        )
        .is_err(),
        "second crash leaves the upload marker temporary"
    );

    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    fixture.store = Store::open_for_mission(fixture.root.database(), authority)
        .expect("writable reopen reclaims upload marker temporaries");
    assert!(
        fixture
            .store
            .resume_blob_upload(&request.owner)
            .unwrap()
            .is_none()
    );
}

#[test]
fn upload_unexpected_pack_without_reservation_intent_still_fails_closed() {
    let fixture = fixture("unexpected-pack", 0x39, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"unexpected-pack", 1_024);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    inject_test_fault(&fixture.store, UploadFaultPoint::ReservationPackSynced);
    assert!(
        fixture
            .store
            .reserve_blob_upload_with_policy(&policy, &request)
            .is_err()
    );
    let digest = request_digest_for(&request).expect("request digest");
    let identity = BlobPackIdentity::new(
        upload_id_for(&request.owner, digest).expect("upload id"),
        digest,
        request.total_len,
    );
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    crate::blob::pack::finish_upload_pack_reservation(&root, &identity)
        .expect("remove reservation intent to model an unexpected pack");
    let pack_path = root.test_upload_path(&identity);
    let before = upload_artifact_snapshot(&pack_path);
    let authority = fixture.publisher.mission_authority_id();
    drop(root);
    drop(fixture.store);
    assert!(Store::inspect_existing(fixture.root.database()).is_err());
    assert_eq!(upload_artifact_snapshot(&pack_path), before);
    assert!(Store::open_for_mission(fixture.root.database(), authority).is_err());
    assert_eq!(upload_artifact_snapshot(&pack_path), before);
}
