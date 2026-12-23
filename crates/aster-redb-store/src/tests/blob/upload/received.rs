use super::*;

#[test]
fn received_profile5_reuse_preserves_capacity_and_exact_operation() {
    let mut fixture = fixture("received-reuse-admission", 0x72, BlobDepotLimits::DEFAULT);
    let policy = fixture.store.control_policy_snapshot().unwrap();
    let first = remote_profile5_pack(&fixture, &fixture.publisher, b"reuse/first", 0x53);
    let (reservation, initial, _) = fixture
        .store
        .reserve_received_profile5_upload_with_policy(&policy, &first.publication, &first.open)
        .unwrap();
    let stored = promote_received_profile5_pack(
        &fixture,
        &fixture.publisher,
        &policy,
        &reservation,
        initial,
        &first,
    );
    let second = remote_profile5_pack(&fixture, &fixture.other, b"reuse/second", 0x53);
    let source_for = |publication: &VerifiedBlobStreamPublication| {
        let encoded = aster_mesh::BlobStreamPublicationSource::new(
            publication.authenticated_bytes().to_vec(),
            second.open.authenticated_bytes().to_vec(),
            second.commitment.authenticated_bytes().to_vec(),
        )
        .unwrap()
        .encode()
        .unwrap();
        fixture
            .reader
            .verify_blob_stream_publication_source(&encoded)
            .unwrap()
    };
    let source = source_for(&second.publication);
    let mut changed_open = second.publication.publication().open().encode();
    let last = changed_open.len() - 1;
    changed_open[last] ^= 1;
    let changed_publication = aster_mesh::BlobStreamPublication::new(
        BlobStreamOpen::decode(&changed_open).unwrap(),
        second.publication.publication().blob_id(),
        None,
        *second.publication.publication().physical_lineage(),
    )
    .unwrap();
    let changed_publication = fixture
        .reader
        .verify_blob_stream_publication(
            &fixture
                .other
                .seal_blob_stream_publication(&changed_publication)
                .unwrap(),
        )
        .unwrap();
    let changed_source = source_for(&changed_publication);
    let before = fixture.store.blob_stats().unwrap();
    // No spare room for a second file: reuse must not reserve one.
    fixture.store.blob_depot_limits =
        BlobDepotLimits::new(before.reserved_file_bytes, 1, 1).unwrap();
    let retained = fixture
        .store
        .open_profile5_pack_transfer_read(stored.variant_id)
        .unwrap();
    let outcome = fixture
        .store
        .commit_received_existing_profile5_pack_with_policy(&policy, &source, &retained, None)
        .unwrap();
    assert!(outcome.inserted());
    let after = fixture.store.blob_stats().unwrap();
    assert_eq!(after.reserved_file_bytes, before.reserved_file_bytes);
    assert_eq!(after.variants, before.variants);
    let retry = fixture
        .store
        .commit_received_existing_profile5_pack_with_policy(&policy, &source, &retained, None)
        .unwrap();
    assert!(!retry.inserted());
    assert_eq!(retry.blob().transfer_id, outcome.blob().transfer_id);
    let conflicting = fixture
        .store
        .commit_received_existing_profile5_pack_with_policy(
            &policy,
            &changed_source,
            &retained,
            None,
        );
    assert!(
        matches!(
            conflicting,
            Err(StoreError::Blob(BlobStoreError::OperationConflict))
        ),
        "a different signed publication cannot replay the same operation"
    );
    assert_eq!(fixture.store.blob_stats().unwrap(), after);
    let foreign = self::fixture("received-reuse-foreign", 0x72, BlobDepotLimits::DEFAULT);
    assert!(matches!(
        foreign
            .store
            .commit_received_existing_profile5_pack_with_policy(
                &foreign.store.control_policy_snapshot().unwrap(),
                &source,
                &retained,
                None,
            ),
        Err(StoreError::Blob(BlobStoreError::CompletionMismatch))
    ));
}

#[test]
fn received_profile5_same_operation_is_qualified_by_remote_publisher() {
    let fixture = fixture(
        "profile5-two-remote-same-operation",
        0x35,
        BlobDepotLimits::DEFAULT,
    );
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let operation = b"profile5/shared-remote-operation";
    let first_pack = remote_profile5_pack(&fixture, &fixture.publisher, operation, 0x51);
    let second_pack = remote_profile5_pack(&fixture, &fixture.other, operation, 0x52);
    let first = fixture
        .store
        .reserve_received_profile5_upload_with_policy(
            &policy,
            &first_pack.publication,
            &first_pack.open,
        )
        .expect("reserve first remote publication");
    let second = fixture
        .store
        .reserve_received_profile5_upload_with_policy(
            &policy,
            &second_pack.publication,
            &second_pack.open,
        )
        .expect("reserve second remote publication");
    assert_ne!(first.0.request().owner, second.0.request().owner);
    assert_eq!(
        first.0.request().owner.operation,
        second.0.request().owner.operation
    );
    assert_eq!(
        fixture
            .store
            .reserve_received_profile5_upload_with_policy(
                &policy,
                &first_pack.publication,
                &first_pack.open,
            )
            .expect("retry first remote publication"),
        first
    );
    assert_eq!(
        fixture
            .store
            .reserve_received_profile5_upload_with_policy(
                &policy,
                &second_pack.publication,
                &second_pack.open,
            )
            .expect("retry second remote publication"),
        second
    );

    let second_blob = promote_received_profile5_pack(
        &fixture,
        &fixture.other,
        &policy,
        &second.0,
        second.1,
        &second_pack,
    );
    let first_blob = promote_received_profile5_pack(
        &fixture,
        &fixture.publisher,
        &policy,
        &first.0,
        first.1,
        &first_pack,
    );
    assert_ne!(first_blob.transfer_id, second_blob.transfer_id);
    assert_eq!(
        fixture
            .store
            .blob_for_owner_with_policy(&policy, &first.0.request().owner)
            .expect("first remote owner lookup")
            .expect("first remote publication")
            .transfer_id,
        first_blob.transfer_id
    );
    assert_eq!(
        fixture
            .store
            .blob_for_owner_with_policy(&policy, &second.0.request().owner)
            .expect("second remote owner lookup")
            .expect("second remote publication")
            .transfer_id,
        second_blob.transfer_id
    );

    let database = fixture.root.database();
    let authority = fixture.publisher.mission_authority_id();
    let first_owner = first.0.request().owner.clone();
    let second_owner = second.0.request().owner.clone();
    drop(fixture.store);
    let reopened = Store::open_for_mission(database, authority).expect("reopen remote store");
    let reopened_policy = reopened.control_policy_snapshot().expect("reopened policy");
    assert_eq!(
        reopened
            .blob_for_owner_with_policy(&reopened_policy, &first_owner)
            .expect("reopened first remote lookup")
            .expect("reopened first remote publication")
            .transfer_id,
        first_blob.transfer_id
    );
    assert_eq!(
        reopened
            .blob_for_owner_with_policy(&reopened_policy, &second_owner)
            .expect("reopened second remote lookup")
            .expect("reopened second remote publication")
            .transfer_id,
        second_blob.transfer_id
    );
}

#[test]
fn profile5_same_operation_is_independent_for_local_and_remote_publishers() {
    let fixture = fixture(
        "profile5-local-remote-same-operation",
        0x36,
        BlobDepotLimits::DEFAULT,
    );
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let operation = b"profile5/shared-local-remote-operation";
    let local_request = request(&fixture, operation, 4_096);
    let local = reserve_profile5(&fixture, &local_request);
    let remote_pack = remote_profile5_pack(&fixture, &fixture.other, operation, 0x62);
    let remote = fixture
        .store
        .reserve_received_profile5_upload_with_policy(
            &policy,
            &remote_pack.publication,
            &remote_pack.open,
        )
        .expect("reserve colliding remote publication");
    assert_ne!(local.0.request().owner, remote.0.request().owner);
    assert_eq!(
        local.0.request().owner.operation,
        remote.0.request().owner.operation
    );

    let remote_blob = promote_received_profile5_pack(
        &fixture,
        &fixture.other,
        &policy,
        &remote.0,
        remote.1,
        &remote_pack,
    );
    let local_completed =
        complete_profile5_pack(&fixture, &policy, &local.0, local.1, &local.2, 0x61);
    let local_publication = profile5_publication(&fixture, &local.2, &local_completed);
    let local_blob = match fixture
        .store
        .commit_profile5_publication_once_with_policy(
            &policy,
            &local.0,
            &local_completed,
            &local_publication,
            local_publication.publication().final_custody(),
        )
        .expect("promote local Profile-5 publication")
    {
        crate::blob::BlobOnceOutcome::Inserted { blob } => blob,
        _ => panic!("new local Profile-5 publication must insert"),
    };
    assert_ne!(local_blob.transfer_id, remote_blob.transfer_id);
    for (owner, expected) in [
        (&local.0.request().owner, local_blob.transfer_id),
        (&remote.0.request().owner, remote_blob.transfer_id),
    ] {
        assert_eq!(
            fixture
                .store
                .blob_for_owner_with_policy(&policy, owner)
                .expect("qualified local/remote lookup")
                .expect("qualified local/remote publication")
                .transfer_id,
            expected
        );
    }

    let database = fixture.root.database();
    let authority = fixture.publisher.mission_authority_id();
    let local_owner = local.0.request().owner.clone();
    let remote_owner = remote.0.request().owner.clone();
    drop(fixture.store);
    let reopened = Store::open_for_mission(database, authority).expect("reopen mixed store");
    let reopened_policy = reopened.control_policy_snapshot().expect("reopened policy");
    assert_eq!(
        reopened
            .blob_for_owner_with_policy(&reopened_policy, &local_owner)
            .expect("reopened local lookup")
            .expect("reopened local publication")
            .transfer_id,
        local_blob.transfer_id
    );
    assert_eq!(
        reopened
            .blob_for_owner_with_policy(&reopened_policy, &remote_owner)
            .expect("reopened remote lookup")
            .expect("reopened remote publication")
            .transfer_id,
        remote_blob.transfer_id
    );
}

#[test]
fn regression_duplicate_received_profile5_attempts_cannot_corrupt_the_shared_pack() {
    let fixture = fixture(
        "duplicate-received-profile5-writers",
        0x72,
        BlobDepotLimits::DEFAULT,
    );
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let remote = remote_profile5_pack(
        &fixture,
        &fixture.publisher,
        b"duplicate-received-profile5-writers",
        0x53,
    );
    let (first, first_checkpoint, _) = fixture
        .store
        .reserve_received_profile5_upload_with_policy(&policy, &remote.publication, &remote.open)
        .expect("reserve first receiver");
    let (second, second_checkpoint, _) = fixture
        .store
        .reserve_received_profile5_upload_with_policy(&policy, &remote.publication, &remote.open)
        .expect("resume duplicate receiver");
    assert_eq!(first.pack_identity(), second.pack_identity());
    assert_eq!(first_checkpoint, second_checkpoint);

    let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    let mut first_writer = BlobPackWriter::open_projected_upload_pinned(
        &root,
        &first.pack_identity(),
        first_checkpoint.durable_pack_checkpoint(),
    )
    .expect("open first writer");
    first_writer
        .append(&remote.segment, remote.leaves)
        .expect("append first receiver segment");

    // A duplicate attempt reopens the same durable checkpoint while the
    // first writer owns uncheckpointed bytes. It must not truncate them.
    assert!(matches!(
        BlobPackWriter::open_projected_upload_pinned(
            &root,
            &second.pack_identity(),
            second_checkpoint.durable_pack_checkpoint(),
        ),
        Err(BlobPackError::Invalid(
            "another Blob pack writer already owns this pack"
        ))
    ));

    let completion = first_writer
        .finish_profile5(&remote.commitment)
        .expect("finish first receiver");
    let mut reader = BlobPackReader::open_completed_upload_pinned(&root, &completion)
        .expect("open completed pack");
    assert!(
        reader
            .next_record()
            .expect("completed pack must contain a valid first record")
            .is_some()
    );
}
