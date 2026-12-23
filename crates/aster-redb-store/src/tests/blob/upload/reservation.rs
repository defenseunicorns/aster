use super::*;

#[test]
fn profile5_open_reservation_is_invisible_until_atomic_promotion() {
    let fixture = fixture("profile5-open-invisible", 0x2a, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"profile5/invisible", 4_096);
    let (reservation, checkpoint, verified) = reserve_profile5(&fixture, &request);
    assert_eq!(checkpoint.durable_plaintext_offset(), 0);
    assert_eq!(
        reservation.pack_identity().upload_id(),
        verified.open().stream_id()
    );
    assert_eq!(
        reservation.pack_identity().request_digest(),
        &verified.open().digest()
    );

    let read = fixture.store.database.begin_read().expect("read");
    assert!(
        read.open_table(BLOB_OPERATIONS)
            .expect("operations")
            .is_empty()
            .unwrap()
    );
    assert!(
        read.open_table(BLOB_PUBLICATIONS)
            .expect("publications")
            .is_empty()
            .unwrap()
    );
    assert!(
        read.open_table(crate::blob::ACCEPTED_DOTS)
            .expect("dots")
            .is_empty()
            .unwrap()
    );
    assert!(
        read.open_table(crate::blob::CAUSAL_FRONTIER)
            .expect("frontier")
            .is_empty()
            .unwrap()
    );
    assert_eq!(
        read.open_table(PUBLISHER_HIGH_WATER)
            .expect("high-water")
            .get(request.owner.publisher.as_slice())
            .expect("read high-water")
            .expect("reserved counter")
            .value(),
        verified.open().publisher_counter()
    );
}

#[test]
fn profile5_pack_promotion_updates_all_blob_indexes_atomically() {
    let fixture = fixture("profile5-pack-complete", 0x29, BlobDepotLimits::DEFAULT);
    let total_len = aster_mesh::BLOB_STREAM_SEGMENT_BYTES as u64 + 17;
    let request = request(&fixture, b"profile5/pack-complete", total_len);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let (reservation, initial, verified_open) = reserve_profile5(&fixture, &request);
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    let mut writer = BlobPackWriter::open_projected_upload_pinned(
        &root,
        &reservation.pack_identity(),
        initial.durable_pack_checkpoint(),
    )
    .expect("open upload pack");
    let sealer = fixture
        .publisher
        .blob_stream_segment_sealer(&verified_open)
        .expect("segment sealer");
    for (index, len) in [aster_mesh::BLOB_STREAM_SEGMENT_BYTES, 17]
        .into_iter()
        .enumerate()
    {
        let offset = index as u64 * aster_mesh::BLOB_STREAM_SEGMENT_BYTES as u64;
        let (segment, leaves) = sealer
            .seal(
                BlobStreamPlainPartition::new(
                    *verified_open.open().stream_id().as_bytes(),
                    verified_open.open().digest(),
                    verified_open.open().content_epoch(),
                    index as u64,
                    offset,
                    total_len,
                    vec![index as u8 + 1; len],
                )
                .expect("partition"),
            )
            .expect("seal segment");
        writer.append(&segment, leaves).expect("append segment");
    }
    let roots = writer.final_roots().expect("roots");
    let final_sample = CustodySample {
        clock_id: [0x31; 16],
        tick_ms: 20,
    };
    let commitment = aster_mesh::BlobStreamFinalCommitment::new(
        &verified_open,
        roots.0,
        roots.1,
        2,
        Some(final_sample),
    )
    .expect("commitment");
    let authenticated = fixture
        .publisher
        .seal_blob_stream_commitment(&commitment)
        .expect("sign commitment");
    let verified_commitment = fixture
        .reader
        .verify_blob_stream_commitment(&verified_open, &authenticated)
        .expect("verify commitment");
    let lineage = fixture
        .publisher
        .blob_stream_lineage(&verified_open)
        .expect("stream lineage");
    let completion = writer
        .finish_profile5(&verified_commitment)
        .expect("finish pack");
    let projected = fixture
        .store
        .checkpoint_blob_upload(
            &policy,
            &reservation,
            initial,
            completion.checkpoint().clone(),
        )
        .expect("project final checkpoint");
    let completed = fixture
        .store
        .complete_profile5_upload_pack(
            &policy,
            &reservation,
            projected,
            completion,
            &verified_commitment,
            lineage,
        )
        .expect("install completion");
    assert_eq!(
        completed
            .profile5_completion()
            .expect("completed profile-5 pack")
            .commitment(),
        &commitment
    );
    let expected_variant = crate::blob::blob_variant_id(
        commitment.blob_id(),
        &verified_open.open().content_group(),
        verified_open.open().content_epoch(),
    );

    let (_, retry, retry_open) = reserve_profile5(&fixture, &request);
    assert_eq!(retry_open, verified_open);
    assert_eq!(retry, completed);
    let read = fixture.store.database.begin_read().expect("read");
    assert!(
        read.open_table(BLOB_PUBLICATIONS)
            .expect("publications")
            .is_empty()
            .expect("publication count")
    );
    assert!(
        read.open_table(crate::blob::BLOB_CHUNKS)
            .expect("legacy chunks")
            .is_empty()
            .expect("chunk count")
    );
    let pack = crate::blob::pack_lifecycle::load_read(
        &read,
        expected_variant,
        Arc::clone(&fixture.store.blob_completion_authority),
    )
    .expect("read lifecycle pack")
    .expect("completed upload owns one lifecycle pack");
    assert_eq!(pack.variant_id(), expected_variant);
    assert_eq!(pack.open(), verified_open.open());
    assert_eq!(pack.commitment(), &commitment);
    assert!(pack.is_bound_to(&fixture.store.blob_completion_authority));
    drop(read);
    let publication = profile5_publication(&fixture, &verified_open, &completed);
    let Fixture {
        root,
        store,
        publisher,
        reader,
        ..
    } = fixture;
    drop(store);
    let reopened = Store::open_with_limits_and_blob_depot_limits_for_mission(
        root.database(),
        StoreLimits::default(),
        BlobDepotLimits::DEFAULT,
        publisher.mission_authority_id(),
    )
    .expect("reopen Store");
    let reopened_policy = reopened.control_policy_snapshot().expect("policy");
    let subscription = reopened
        .create_blob_subscription_with_policy(
            &reopened_policy,
            &BlobSubscriptionKey::new(b"native-profile5-promotion".to_vec())
                .expect("subscription key"),
            BlobSubscriptionSpec {
                topic: request.topic.clone(),
                scope: request.scope.clone(),
                include_descendant_scopes: false,
            },
        )
        .expect("create native Profile-5 subscription");
    let (restarted_reservation, restarted, restarted_open) =
        reserve_profile5_on(&reopened, &publisher, &reader, &request);
    assert_eq!(restarted_open, verified_open);
    assert_eq!(restarted, completed);
    let outcome = reopened
        .commit_profile5_publication_once_with_policy(
            &reopened_policy,
            &restarted_reservation,
            &restarted,
            &publication,
            publication.publication().final_custody(),
        )
        .expect("promote exact pack");
    let blob = match outcome {
        crate::blob::BlobOnceOutcome::Inserted { blob } => blob,
        _ => panic!("first pack promotion must insert"),
    };
    assert_eq!(blob.blob_id, commitment.blob_id());
    assert_eq!(blob.variant_id, expected_variant);
    let exact_retry = reopened
        .commit_profile5_publication_once_with_policy(
            &reopened.control_policy_snapshot().expect("retry policy"),
            &restarted_reservation,
            &restarted,
            &publication,
            publication.publication().final_custody(),
        )
        .expect("retry exact promoted pack");
    assert!(matches!(
        exact_retry,
        crate::blob::BlobOnceOutcome::Existing { blob: ref retried }
            if retried == &blob
    ));
    assert!(
        reopened
            .resume_blob_upload(&request.owner)
            .expect("resume after promotion")
            .is_none()
    );
    let read = reopened.database.begin_read().expect("read promoted pack");
    assert_eq!(
        read.open_table(BLOB_PUBLICATIONS)
            .expect("publications")
            .len()
            .expect("publication count"),
        1
    );
    assert!(
        read.open_table(crate::blob::BLOB_IMPORTS)
            .expect("legacy imports")
            .is_empty()
            .expect("import count")
    );
    assert!(
        read.open_table(crate::blob::BLOB_CHUNKS)
            .expect("legacy chunks")
            .is_empty()
            .expect("chunk count")
    );
    let promoted = crate::blob::pack_lifecycle::load_read(
        &read,
        expected_variant,
        Arc::clone(&reopened.blob_completion_authority),
    )
    .expect("load promoted pack")
    .expect("promoted pack row");
    assert!(promoted.lifecycle_owned());
    drop(read);
    let delivery_plan = reopened
        .prepare_blob_subscription_poll_with_policy(&reopened_policy, subscription.id, 1, 8)
        .expect("plan native Profile-5 delivery");
    assert_eq!(delivery_plan.candidates().len(), 1);
    let candidate = &delivery_plan.candidates()[0];
    assert_eq!(candidate.projection().semantic_id, blob.semantic_id);
    assert_eq!(candidate.projection().transfer_id, blob.transfer_id);
    assert_eq!(candidate.projection().blob_id, blob.blob_id);
    assert_eq!(candidate.acceptance_marker(), blob.acceptance_marker);
    let delivery_page = reopened
        .commit_blob_subscription_poll_with_policy(
            &reopened_policy,
            &delivery_plan,
            &BlobSubscriptionPollSelection {
                deliverable: vec![blob.semantic_id],
                inactive: Vec::new(),
            },
        )
        .expect("deliver native Profile-5 promotion");
    assert_eq!(delivery_page.deliveries.len(), 1);
    assert_eq!(delivery_page.deliveries[0].semantic_id, blob.semantic_id);
    assert_eq!(
        delivery_page.deliveries[0].acceptance_marker,
        blob.acceptance_marker
    );
    assert_eq!(
        reopened
            .acknowledge_blob_delivery_with_policy(
                &reopened_policy,
                subscription.id,
                blob.semantic_id,
                delivery_page.deliveries[0].token,
            )
            .expect("acknowledge native Profile-5 delivery"),
        BlobDeliveryAck::Acknowledged
    );
    let acknowledged_plan = reopened
        .prepare_blob_subscription_poll_with_policy(&reopened_policy, subscription.id, 1, 8)
        .expect("plan after native Profile-5 acknowledgement");
    let acknowledged_page = reopened
        .commit_blob_subscription_poll_with_policy(
            &reopened_policy,
            &acknowledged_plan,
            &BlobSubscriptionPollSelection {
                deliverable: vec![blob.semantic_id],
                inactive: Vec::new(),
            },
        )
        .expect("commit after native Profile-5 acknowledgement");
    assert!(acknowledged_page.deliveries.is_empty());
    let promoted_root = PinnedBlobPackRoot::open(&reopened).expect("promoted pack root");
    drop(
        BlobPackReader::open_completed_upload_pinned(
            &promoted_root,
            restarted.profile5_completion().expect("completion").pack(),
        )
        .expect("open exact promoted pack"),
    );
    drop(reopened);
    let reopened = Store::open_with_limits_and_blob_depot_limits_for_mission(
        root.database(),
        StoreLimits::default(),
        BlobDepotLimits::DEFAULT,
        publisher.mission_authority_id(),
    )
    .expect("reopen promoted Store");
    assert!(
        reopened
            .blob_for_owner_with_policy(
                &reopened.control_policy_snapshot().expect("policy"),
                &request.owner,
            )
            .expect("lookup promoted operation")
            .is_some()
    );
    let application_read = reopened
        .open_profile5_pack_application_read(expected_variant)
        .expect("lease canonical pack for application read");
    let transfer_read = reopened
        .open_profile5_pack_transfer_read(expected_variant)
        .expect("lease canonical pack for transfer");

    let maintenance_budget =
        crate::blob::lifecycle::BlobMaintenanceBudget::new(256, 8, 32 * 1024 * 1024)
            .expect("maintenance budget");
    let expired_sample = CustodySample {
        clock_id: [0x31; 16],
        tick_ms: 100_100,
    };
    let mut retired = false;
    for turn in 0..64 {
        reopened
            .run_blob_maintenance_turn_with_sample(
                maintenance_budget,
                (turn == 0).then_some(expired_sample),
            )
            .expect("retire finite pack");
        if matches!(
            reopened.blob_for_owner_with_policy(
                &reopened.control_policy_snapshot().expect("lookup policy"),
                &request.owner,
            ),
            Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
        ) {
            retired = true;
            break;
        }
    }
    assert!(retired, "finite Profile-5 publication must retire");
    assert!(matches!(
        reopened.test_admit_blob_deletion_manifest(expected_variant),
        Err(StoreError::Blob(BlobStoreError::VariantDeleting))
    ));
    drop(application_read);
    assert!(matches!(
        reopened.test_admit_blob_deletion_manifest(expected_variant),
        Err(StoreError::Blob(BlobStoreError::VariantDeleting))
    ));
    drop(transfer_read);
    reopened
        .test_admit_blob_deletion_manifest(expected_variant)
        .expect("admit retired pack deletion");
    let read = reopened.database.begin_read().expect("retired pack read");
    let retiring = crate::blob::pack_lifecycle::load_read(
        &read,
        expected_variant,
        Arc::clone(&reopened.blob_completion_authority),
    )
    .expect("load retiring pack")
    .expect("deletion retains pack authority");
    assert!(retiring.deletion_pending());
    assert!(
        read.open_table(crate::blob::deletion::BLOB_DELETION_MANIFESTS)
            .expect("deletion manifests")
            .get(expected_variant.as_bytes().as_slice())
            .expect("read deletion manifest")
            .is_some()
    );
    let charged_before_failure =
        crate::blob::depot::depot_admission_usage_read(&read).expect("retiring pack quota");
    drop(read);
    let pack_root = PinnedBlobPackRoot::open(&reopened).expect("retiring pack root");
    crate::blob::pack::inject_test_fault(
        &pack_root,
        crate::blob::pack::BlobPackFaultPoint::CleanupDurable,
    );
    drop(pack_root);
    let one_file_budget =
        crate::blob::lifecycle::BlobMaintenanceBudget::new(256, 1, 32 * 1024 * 1024)
            .expect("one-file maintenance budget");
    let failed = reopened
        .run_blob_capacity_gc(one_file_budget, None)
        .expect("record deletion failure");
    assert_eq!(failed.manifests_finalized, 0);
    let read = reopened
        .database
        .begin_read()
        .expect("failed deletion read");
    assert_eq!(
        crate::blob::depot::depot_admission_usage_read(&read).expect("failed deletion quota"),
        charged_before_failure,
        "failed physical deletion must not release pack quota"
    );
    drop(read);
    drop(reopened);
    let reopened = Store::open_with_limits_and_blob_depot_limits_for_mission(
        root.database(),
        StoreLimits::default(),
        BlobDepotLimits::DEFAULT,
        publisher.mission_authority_id(),
    )
    .expect("reopen after physical-delete crash gap");
    let read = reopened
        .database
        .begin_read()
        .expect("restart deletion read");
    assert_eq!(
        crate::blob::depot::depot_admission_usage_read(&read).expect("restart deletion quota"),
        charged_before_failure
    );
    drop(read);
    for _ in 0..8 {
        reopened
            .run_blob_capacity_gc(maintenance_budget, None)
            .expect("delete retired pack");
        let read = reopened
            .database
            .begin_read()
            .expect("deletion progress read");
        let removed = crate::blob::pack_lifecycle::load_read(
            &read,
            expected_variant,
            Arc::clone(&reopened.blob_completion_authority),
        )
        .expect("load deletion progress")
        .is_none();
        drop(read);
        if removed {
            return;
        }
    }
    panic!("retired Profile-5 pack was not physically finalized");
}

#[test]
fn profile5_open_retry_reuses_identity_and_counter() {
    let fixture = fixture("profile5-open-retry", 0x2b, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"profile5/retry", 8_192);
    let first = reserve_profile5(&fixture, &request);
    let second = reserve_profile5(&fixture, &request);
    assert_eq!(first.0, second.0);
    assert_eq!(first.1, second.1);
    assert_eq!(first.2, second.2);
    assert_eq!(
        first.2.authenticated_bytes(),
        second.2.authenticated_bytes(),
        "exact retry restores the byte-identical signed open"
    );
}

#[test]
fn profile5_open_operation_conflict_does_not_mutate_state() {
    let fixture = fixture("profile5-open-conflict", 0x2f, BlobDepotLimits::DEFAULT);
    let first_request = request(&fixture, b"profile5/conflict", 8_192);
    let first = reserve_profile5(&fixture, &first_request);
    let conflicting = request(&fixture, b"profile5/conflict", 16_384);
    assert!(
        matches!(
            try_reserve_profile5_on(
                &fixture.store,
                &fixture.publisher,
                &fixture.reader,
                &conflicting,
            ),
            Err(StoreError::Blob(BlobStoreError::OperationConflict))
        ),
        "same owner/operation with different immutable intent must conflict"
    );
    let read = fixture.store.database.begin_read().expect("conflict read");
    assert_eq!(
        read.open_table(crate::blob::BLOB_UPLOADS)
            .expect("uploads")
            .len()
            .expect("upload rows"),
        1
    );
    assert_eq!(
        read.open_table(PUBLISHER_HIGH_WATER)
            .expect("high-water")
            .get(first_request.owner.publisher.as_slice())
            .expect("read high-water")
            .expect("reserved counter")
            .value(),
        first.2.open().publisher_counter()
    );
}

#[test]
fn profile5_open_restart_restores_exact_authenticated_authority() {
    let fixture = fixture("profile5-open-restart", 0x2d, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"profile5/restart", 12_288);
    let first = reserve_profile5(&fixture, &request);
    let database = fixture.root.database();
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);

    let reopened = Store::open_for_mission(database, authority).expect("reopen store");
    let restored = reserve_profile5_on(&reopened, &fixture.publisher, &fixture.reader, &request);
    assert_eq!(restored.0, first.0);
    assert_eq!(restored.1, first.1);
    assert_eq!(restored.2, first.2);
    assert_eq!(
        restored.2.authenticated_bytes(),
        first.2.authenticated_bytes()
    );
}

#[test]
fn profile5_open_crash_before_commit_leaves_no_authority() {
    let fixture = fixture("profile5-open-crash", 0x2e, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"profile5/crash", 16_384);
    inject_test_fault(&fixture.store, UploadFaultPoint::ReservationPackSynced);
    assert!(
        try_reserve_profile5_on(
            &fixture.store,
            &fixture.publisher,
            &fixture.reader,
            &request,
        )
        .is_err()
    );
    {
        let read = fixture
            .store
            .database
            .begin_read()
            .expect("read failed reservation");
        assert!(
            read.open_table(crate::blob::BLOB_UPLOADS)
                .expect("uploads")
                .is_empty()
                .unwrap()
        );
        assert!(
            read.open_table(PUBLISHER_HIGH_WATER)
                .expect("high-water")
                .get(request.owner.publisher.as_slice())
                .expect("read high-water")
                .is_none()
        );
    }

    let database = fixture.root.database();
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    let reopened = Store::open_for_mission(database, authority).expect("recover store");
    let recovered = reserve_profile5_on(&reopened, &fixture.publisher, &fixture.reader, &request);
    assert_eq!(recovered.2.open().publisher_counter(), 1);
}

#[test]
fn profile5_reserved_counters_promote_out_of_order_after_event_commit() {
    let mut fixture = fixture("profile5-two-opens", 0x2c, BlobDepotLimits::DEFAULT);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let first_request = request(&fixture, b"profile5/first", 4_096);
    let second_request = request(&fixture, b"profile5/second", 4_096);
    let first = reserve_profile5(&fixture, &first_request);
    let second = reserve_profile5(&fixture, &second_request);
    assert_eq!(
        second.2.open().publisher_counter(),
        first.2.open().publisher_counter() + 1
    );
    assert_ne!(first.2.open().stream_id(), second.2.open().stream_id());
    assert_eq!(reserve_profile5(&fixture, &first_request).2, first.2);
    assert_eq!(reserve_profile5(&fixture, &second_request).2, second.2);

    let event_payload = b"cross-class allocation after native reservations";
    let event_reservation = fixture
        .store
        .reserve_event_with_policy(
            &policy,
            fixture.publisher.identity(),
            &fixture.topic,
            &fixture.scope,
        )
        .expect("reserve interleaved Event");
    assert_eq!(
        event_reservation.counter(),
        second.2.open().publisher_counter() + 1
    );
    let event_header = event_reservation
        .header(
            Priority::Immediate,
            b"profile5/interleaved-event".to_vec(),
            None,
            event_payload.len() as u64,
            false,
            1,
        )
        .expect("interleaved Event header");
    let sealed_event = fixture
        .publisher
        .seal_event(&event_header, event_payload)
        .expect("seal interleaved Event");
    let route = fixture
        .reader
        .verify_event(&sealed_event.bytes)
        .expect("verify interleaved Event route");
    let EventContentVerification::ContentVerified { event, .. } = fixture
        .reader
        .verify_event_content(route, &sealed_event.bytes)
        .expect("verify interleaved Event content")
    else {
        panic!("member fixture must open interleaved Event content")
    };
    fixture
        .store
        .commit_reserved_event_with_policy(&policy, &event_reservation, &event, &sealed_event.bytes)
        .expect("commit interleaved Event");

    let first_completed =
        complete_profile5_pack(&fixture, &policy, &first.0, first.1, &first.2, 0x41);
    let second_completed =
        complete_profile5_pack(&fixture, &policy, &second.0, second.1, &second.2, 0x42);
    let first_publication = profile5_publication(&fixture, &first.2, &first_completed);
    let second_publication = profile5_publication(&fixture, &second.2, &second_completed);
    let sample = first_publication.publication().final_custody();
    assert_eq!(sample, second_publication.publication().final_custody());
    let second_blob = match fixture
        .store
        .commit_profile5_publication_once_with_policy(
            &policy,
            &second.0,
            &second_completed,
            &second_publication,
            sample,
        )
        .expect("promote newer reserved counter first")
    {
        crate::blob::BlobOnceOutcome::Inserted { blob } => blob,
        _ => panic!("newer reserved counter must insert"),
    };
    {
        let read = fixture
            .store
            .database
            .begin_read()
            .expect("newer promotion causal read");
        assert_eq!(
            read.open_table(PUBLISHER_HIGH_WATER)
                .expect("publisher high-water")
                .get(fixture.publisher.identity().as_slice())
                .expect("read publisher high-water")
                .expect("publisher high-water exists")
                .value(),
            3
        );
    }
    let first_blob = match fixture
        .store
        .commit_profile5_publication_once_with_policy(
            &policy,
            &first.0,
            &first_completed,
            &first_publication,
            sample,
        )
        .expect("promote older reserved counter after newer durable work")
    {
        crate::blob::BlobOnceOutcome::Inserted { blob } => blob,
        _ => panic!("older reserved counter must insert"),
    };
    assert_eq!(first_blob.header.stamp.dot.counter, 1);
    assert_eq!(second_blob.header.stamp.dot.counter, 2);
    assert_eq!(
        fixture
            .store
            .get_blob(first_blob.transfer_id)
            .expect("lookup older reserved promotion"),
        Some(first_blob.clone())
    );
    assert_eq!(
        fixture
            .store
            .get_blob(second_blob.transfer_id)
            .expect("lookup newer reserved promotion"),
        Some(second_blob.clone())
    );

    let read = fixture
        .store
        .database
        .begin_read()
        .expect("causal audit read");
    assert_eq!(
        read.open_table(PUBLISHER_HIGH_WATER)
            .expect("publisher high-water")
            .get(fixture.publisher.identity().as_slice())
            .expect("read publisher high-water")
            .expect("publisher high-water exists")
            .value(),
        3
    );
    assert_eq!(
        read.open_table(crate::blob::ACCEPTED_DOTS)
            .expect("accepted dots")
            .len()
            .expect("accepted dot count"),
        3
    );
    assert!(
        read.open_table(crate::blob::CAUSAL_FRONTIER)
            .expect("causal frontier")
            .iter()
            .expect("frontier rows")
            .any(|row| row.expect("frontier row").1.value() == 3),
        "older Profile-5 promotions must not regress the causal high-water"
    );
}
