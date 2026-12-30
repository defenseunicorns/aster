use super::*;

struct UploadPackPlainReader {
    root: PinnedBlobPackRoot,
    identity: BlobPackIdentity,
    checkpoint: BlobPackCheckpoint,
    pack: BlobPackReader,
    opener: BlobStreamSegmentOpener,
    plaintext: Cursor<Vec<u8>>,
    position: u64,
    total_len: u64,
}

impl Read for UploadPackPlainReader {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let read = self.plaintext.read(output)?;
            if read != 0 || output.is_empty() {
                self.position = self
                    .position
                    .checked_add(read as u64)
                    .ok_or_else(|| std::io::Error::other("upload pack position overflow"))?;
                return Ok(read);
            }
            let Some(segment) = self.pack.next_segment().map_err(std::io::Error::other)? else {
                return Ok(0);
            };
            let (plaintext, _) = self.opener.open(&segment).map_err(std::io::Error::other)?;
            self.plaintext = Cursor::new(plaintext.to_vec());
        }
    }
}

impl Seek for UploadPackPlainReader {
    fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
        let target = match position {
            SeekFrom::Start(position) => Some(position),
            SeekFrom::End(delta) => self.total_len.checked_add_signed(delta),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
        }
        .filter(|position| *position <= self.total_len)
        .ok_or_else(|| std::io::Error::other("upload pack seek is out of bounds"))?;
        if target == self.position {
            return Ok(target);
        }
        self.pack = BlobPackReader::open_projected_upload_pinned(
            &self.root,
            &self.identity,
            &self.checkpoint,
        )
        .map_err(std::io::Error::other)?;
        self.plaintext = Cursor::new(Vec::new());
        self.position = 0;
        while self.position < target {
            let segment = self
                .pack
                .next_segment()
                .map_err(std::io::Error::other)?
                .ok_or_else(|| std::io::Error::other("upload pack ended during seek"))?;
            let (plaintext, _) = self.opener.open(&segment).map_err(std::io::Error::other)?;
            let segment_len = plaintext.len() as u64;
            if self.position + segment_len <= target {
                self.position += segment_len;
                continue;
            }
            let within = target - self.position;
            self.plaintext = Cursor::new(plaintext.to_vec());
            self.plaintext.set_position(within);
            self.position = target;
        }
        Ok(target)
    }
}

fn upload_pack_plain_reader(
    fixture: &Fixture,
    reservation: &BlobUploadReservation,
    checkpoint: &BlobUploadCheckpoint,
) -> UploadPackPlainReader {
    let identity = reservation.pack_identity();
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    let durable = checkpoint
        .durable_pack_checkpoint()
        .expect("projected durable upload pack");
    let pack = BlobPackReader::open_projected_upload_pinned(&root, &identity, durable)
        .expect("open projected upload pack reader");
    UploadPackPlainReader {
        root,
        identity,
        checkpoint: durable.clone(),
        pack,
        opener: BlobStreamSegmentOpener::from_test_key(
            *identity.upload_id().as_bytes(),
            *identity.request_digest(),
            reservation.content_epoch(),
            [0x91; 32],
            [0x92; 12],
        ),
        plaintext: Cursor::new(Vec::new()),
        position: 0,
        total_len: identity.total_len(),
    }
}

#[test]
fn upload_capacity_charges_the_exact_canonical_digest_artifact() {
    let fixture = fixture("digest-capacity", 0x30, BlobDepotLimits::DEFAULT);
    let total_len = u64::from(aster_mesh::SELECTED_BLOB_CHUNK_SIZE) * 2 + 1;
    let request = request(&fixture, b"digest-capacity", total_len);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let (reservation, _) = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("reserve upload");
    let pack_bytes =
        crate::blob::pack::reserved_upload_pack_bytes(total_len).expect("pack reservation");
    let digest_bytes = 86 + 3 * 32;
    assert_eq!(
        reservation.staging_charge_bytes(),
        pack_bytes + digest_bytes,
        "every durable sidecar byte must be reserved before creation"
    );
}

#[test]
fn legacy_upload_capacity_upgrade_is_atomic_under_pressure_and_reopen() {
    let mut fixture = fixture("legacy-digest-capacity", 0x2f, BlobDepotLimits::DEFAULT);
    let total_len = u64::from(aster_mesh::SELECTED_BLOB_CHUNK_SIZE) * 2 + 1;
    let request = request(&fixture, b"legacy-digest-capacity", total_len);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("seed current upload");
    let owner_key = blob_operation_owner_key(&request.owner).expect("owner key");
    let write = fixture.store.database.begin_write().expect("write");
    let encoded = {
        let uploads = write
            .open_table(crate::blob::BLOB_UPLOADS)
            .expect("uploads");
        uploads
            .get(owner_key.as_slice())
            .expect("read upload")
            .expect("upload row")
            .value()
            .to_vec()
    };
    let mut upload = DurableBlobUpload::decode(
        Arc::clone(&fixture.store.blob_completion_authority),
        &encoded,
    )
    .expect("decode upload");
    upload.format_version = LEGACY_UPLOAD_VERSION;
    upload.reservation.staging_charge_bytes =
        crate::blob::depot::legacy_blob_upload_staging_charge(total_len).expect("legacy staging");
    upload.reservation.total_capacity =
        crate::blob::depot::legacy_blob_upload_capacity(total_len).expect("legacy capacity");
    write
        .open_table(crate::blob::BLOB_UPLOADS)
        .expect("uploads")
        .insert(
            owner_key.as_slice(),
            upload.encode().expect("encode legacy").as_slice(),
        )
        .expect("downgrade upload");
    write.commit().expect("commit legacy row");

    let authority = fixture.publisher.mission_authority_id();
    let legacy_bytes = upload.reservation.total_capacity.bytes;
    let current_bytes = crate::blob::depot::blob_upload_capacity(total_len)
        .expect("current capacity")
        .bytes;
    drop(fixture.store);
    fixture.store = Store::open_with_limits_and_blob_depot_limits_for_mission(
        fixture.root.database(),
        StoreLimits::default(),
        BlobDepotLimits::new(legacy_bytes, 16, 2).expect("legacy exact limit"),
        authority,
    )
    .expect("reopen legacy upload");
    let database_before = fs::read(fixture.root.database()).expect("database snapshot");
    let artifacts_before = upload_pack_tree_snapshot(&fixture.root);
    let error = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect_err("upgrade must fail under exact legacy pressure");
    assert!(matches!(
        error,
        StoreError::Blob(BlobStoreError::DepotByteLimitExceeded { .. })
    ));
    assert_eq!(
        fs::read(fixture.root.database()).expect("database after pressure"),
        database_before
    );
    assert_eq!(upload_pack_tree_snapshot(&fixture.root), artifacts_before);

    drop(fixture.store);
    fixture.store = Store::open_with_limits_and_blob_depot_limits_for_mission(
        fixture.root.database(),
        StoreLimits::default(),
        BlobDepotLimits::new(current_bytes, 16, 2).expect("upgraded exact limit"),
        authority,
    )
    .expect("reopen for upgrade");
    let (upgraded, _) = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("atomically upgrade legacy row");
    assert_eq!(upgraded.reserved_bytes(), current_bytes);
    assert_eq!(
        upgraded.staging_charge_bytes(),
        crate::blob::depot::blob_upload_staging_charge(total_len).expect("current staging")
    );
}

#[test]
fn upload_capacity_remains_charged_through_canonical_promotion() {
    // One selected 1-KiB chunk occupies plaintext + the canonical 153-byte
    // file header + 16-byte AEAD tag.
    let plaintext = vec![0x71; 1_024];
    let canonical_bytes = 1_024 + 153 + 16;
    let pack_bytes = crate::blob::pack::reserved_upload_pack_bytes(plaintext.len() as u64)
        .expect("pack reservation");
    let digest_sidecar_bytes =
        crate::blob::pack::upload_digest_reserved_bytes(plaintext.len() as u64)
            .expect("digest sidecar reservation");
    assert_eq!(digest_sidecar_bytes, 118);
    let staging_bytes = pack_bytes + digest_sidecar_bytes;
    let exact_bytes = staging_bytes + canonical_bytes;
    let mut fixture = fixture(
        "promotion",
        0x32,
        BlobDepotLimits::new(exact_bytes, 1, 1).expect("exact limits"),
    );
    let mut request = request(&fixture, b"exact-limit", plaintext.len() as u64);
    request.ttl_ms = None;
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let (reservation, _) = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("reserve exact capacity");
    assert_eq!(reservation.reserved_bytes(), exact_bytes);
    let durable = append_real_upload_pack(&fixture, &reservation, &plaintext);
    let initial = fixture
        .store
        .resume_blob_upload(&request.owner)
        .expect("load upload")
        .expect("reserved upload")
        .1;
    let projected = fixture
        .store
        .checkpoint_blob_upload(&policy, &reservation, initial, durable)
        .expect("project real upload pack");

    let mut prepared_source = upload_pack_plain_reader(&fixture, &reservation, &projected);
    let prepared = prepare_blob(
        &mut prepared_source,
        crate::SELECTED_BLOB_CHUNK_SIZE,
        BlobMetadata::new(request.media_type.clone(), request.schema_id.clone()).expect("metadata"),
    )
    .expect("prepare upload");
    let mut encryption_source = upload_pack_plain_reader(&fixture, &reservation, &projected);
    let mut service = fixture
        .publisher
        .blob_service_with_store(
            &fixture.scope,
            &fixture.topic,
            1,
            fixture
                .store
                .blob_depot_for_upload(&reservation)
                .expect("upload-bound depot"),
        )
        .expect("upload service");
    let manifest = service
        .install_prepared(&prepared)
        .expect("install prepared");
    let progress = service
        .encrypt_some(&mut encryption_source, &manifest, u64::MAX)
        .expect("encrypt exact upload");
    assert!(progress.complete);
    let finished = service.finish_manifest(&manifest).expect("finish manifest");
    drop(service);

    let (_, converted) = fixture
        .store
        .resume_blob_upload(&request.owner)
        .expect("resume converted")
        .expect("converted upload remains provisional");
    assert_eq!(converted.credit_remaining_bytes(), staging_bytes);
    assert_eq!(converted.credit_remaining_chunks(), 0);
    assert_eq!(converted.credit_remaining_variants(), 0);
    assert_eq!(converted.credit_consumed_bytes(), canonical_bytes);

    let intent = BlobPublicationIntent::new_with_ttl(
        request.owner.publisher,
        request.topic.clone(),
        request.scope.clone(),
        request.priority,
        prepared.id(),
        request.ttl_ms,
    )
    .expect("publication intent");
    let operation = BlobOperationRequest::new(&request.owner.operation, &intent);
    let publication_reservation = fixture
        .store
        .reserve_blob_with_policy(
            &policy,
            request.owner.publisher,
            &request.topic,
            &request.scope,
        )
        .expect("publication reservation");
    assert_eq!(publication_reservation.counter(), 1);
    let header = publication_reservation
        .header(
            request.priority,
            finished.route_commitment(),
            u64::try_from(finished.manifest_bytes().len()).expect("manifest length"),
            reservation.content_epoch(),
        )
        .expect("publication header");
    let sealed = fixture
        .publisher
        .seal_blob_manifest(&header, finished.manifest_bytes())
        .expect("seal manifest")
        .bytes;
    let route = fixture.reader.verify_blob(&sealed).expect("verify route");
    let (blob, manifest_bytes) = match fixture
        .reader
        .verify_blob_content(route, &sealed)
        .expect("verify content")
    {
        BlobContentVerification::ContentVerified {
            blob,
            manifest_bytes,
        } => (blob, manifest_bytes),
        BlobContentVerification::RouteOnly(_) => panic!("member unexpectedly route-only"),
    };
    let completion = fixture
        .store
        .completed_local_blob(&blob, &manifest_bytes)
        .expect("completed upload proof");
    let outcome = fixture
        .store
        .commit_reserved_blob_once_with_policy(
            &policy,
            &operation,
            &publication_reservation,
            &blob,
            &sealed,
            &completion,
        )
        .expect("canonical promotion");
    assert!(outcome.inserted());
    let pack_root = PinnedBlobPackRoot::open(&fixture.store).expect("post-commit pack root");
    crate::blob::pack::inject_test_fault(
        &pack_root,
        crate::blob::pack::BlobPackFaultPoint::CleanupDurable,
    );
    fixture
        .store
        .complete_blob_upload(&reservation, outcome.blob().transfer_id)
        .expect_err("inject crash after durable pack removal");
    assert!(
        fixture
            .store
            .resume_blob_upload(&request.owner)
            .expect("resume cleanup gap")
            .is_some(),
        "redb authority remains charged across cleanup crash"
    );
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    let cleanup_gap = upload_pack_root_snapshot(&fixture.root);
    assert_eq!(cleanup_marker_count(&cleanup_gap), 1);
    Store::inspect_existing(fixture.root.database())
        .expect("read-only open accepts completed cleanup gap");
    assert_eq!(
        upload_pack_root_snapshot(&fixture.root),
        cleanup_gap,
        "read-only open must not remove the completion marker"
    );
    let reopened = Store::open_with_limits_and_blob_depot_limits_for_mission(
        fixture.root.database(),
        StoreLimits::default(),
        BlobDepotLimits::new(exact_bytes, 1, 1).expect("cleanup-gap reopen limits"),
        authority,
    )
    .expect("cleanup marker converges completed upload on reopen");
    assert!(
        reopened
            .resume_blob_upload(&request.owner)
            .expect("read converged completion")
            .is_none(),
        "canonical authority remains while provisional charge is released"
    );
    assert_eq!(
        cleanup_marker_count(&upload_pack_root_snapshot(&fixture.root)),
        0,
        "writable recovery must reclaim the completion marker without retry"
    );
    drop(reopened);
    Store::open_with_limits_and_blob_depot_limits_for_mission(
        fixture.root.database(),
        StoreLimits::default(),
        BlobDepotLimits::new(exact_bytes, 1, 1).expect("repeat-open limits"),
        authority,
    )
    .expect("repeated completion recovery is idempotent");
    assert_eq!(
        cleanup_marker_count(&upload_pack_root_snapshot(&fixture.root)),
        0
    );
}

#[test]
fn upload_audit_reconstructs_consumed_credit_from_canonical_rows() {
    // Break caught: an overstated consumed byte total reduces admission usage
    // unless audit derives it from the bound import and chunk rows.
    let fixture = fixture("audit-consumed", 0x36, BlobDepotLimits::DEFAULT);
    let plaintext = vec![0xc1; 1_024];
    let request = request(&fixture, b"audit-consumed", plaintext.len() as u64);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let (reservation, _) = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("reserve upload");
    let prepared = prepare_blob(
        &mut Cursor::new(&plaintext),
        crate::SELECTED_BLOB_CHUNK_SIZE,
        BlobMetadata::new(request.media_type.clone(), request.schema_id.clone()).expect("metadata"),
    )
    .expect("prepare");
    let mut service = fixture
        .publisher
        .blob_service_with_store(
            &fixture.scope,
            &fixture.topic,
            1,
            fixture
                .store
                .blob_depot_for_upload(&reservation)
                .expect("upload depot"),
        )
        .expect("service");
    service
        .install_prepared(&prepared)
        .expect("install prepared");
    drop(service);

    let owner_key = blob_operation_owner_key(&request.owner).expect("owner key");
    let write = fixture.store.database.begin_write().expect("corrupt write");
    let encoded = write
        .open_table(crate::blob::BLOB_UPLOADS)
        .expect("uploads")
        .get(owner_key.as_slice())
        .expect("row read")
        .expect("upload row")
        .value()
        .to_vec();
    let mut upload = DurableBlobUpload::decode(
        Arc::clone(&fixture.store.blob_completion_authority),
        &encoded,
    )
    .expect("decode upload");
    upload.consumed.bytes += 1;
    write
        .open_table(crate::blob::BLOB_UPLOADS)
        .expect("uploads")
        .insert(
            owner_key.as_slice(),
            upload.encode().expect("encode").as_slice(),
        )
        .expect("corrupt upload");
    write.commit().expect("commit corruption");
    let authority = fixture.publisher.mission_authority_id();
    let path = fixture.root.database();
    drop(fixture.store);
    assert!(Store::open_for_mission(path, authority).is_err());
}
