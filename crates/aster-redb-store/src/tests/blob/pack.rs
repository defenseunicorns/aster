use super::*;
use aster_mesh::{
    BLOB_STREAM_SEGMENT_BYTES, BlobMetadata, BlobStreamFinalCommitment, BlobStreamPlainPartition,
    BlobStreamSegmentSealer, Priority, ProvisioningAccess, ReferenceEnvelopeSealer,
    ReferenceProvisioner, Scope, Topic, VerifiedBlobStreamOpen, VersionVector,
};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

struct TempRoot(PathBuf);
impl TempRoot {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "aster-pack-test-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).expect("create temp root");
        Self(path)
    }
}
impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open(total_len: u64) -> BlobStreamOpen {
    BlobStreamOpen::new(
        BlobPublicationStreamId::from_bytes([0x11; 32]).expect("stream"),
        [0x21; 32],
        b"pack-test".to_vec(),
        [0x31; 32],
        1,
        VersionVector::default(),
        Topic::new("imagery").expect("topic"),
        Scope::new("mission/alpha").expect("scope"),
        BlobMetadata::new(Some("image/tiff".into()), Vec::new()).expect("metadata"),
        Priority::Immediate,
        None,
        None,
        total_len,
        1,
        1,
        [0x41; 32],
        [0x51; 32],
    )
    .expect("open")
}

fn segments(
    open: &BlobStreamOpen,
    count: u64,
) -> Vec<(EncryptedBlobStreamSegment, BlobStreamSegmentLeaves)> {
    let sealer = BlobStreamSegmentSealer::from_test_key(
        *open.stream_id().as_bytes(),
        open.digest(),
        open.content_epoch(),
        [0x61; 32],
        [0x71; 12],
    );
    (0..count)
        .map(|index| {
            let offset = index * BLOB_STREAM_SEGMENT_BYTES as u64;
            let len = (open.total_len() - offset).min(BLOB_STREAM_SEGMENT_BYTES as u64) as usize;
            sealer
                .seal(
                    BlobStreamPlainPartition::new(
                        *open.stream_id().as_bytes(),
                        open.digest(),
                        open.content_epoch(),
                        index,
                        offset,
                        open.total_len(),
                        vec![index as u8 + 1; len],
                    )
                    .expect("partition"),
                )
                .expect("seal")
        })
        .collect()
}

fn authenticated_open(
    total_len: u64,
) -> (
    BlobStreamOpen,
    VerifiedBlobStreamOpen,
    ReferenceEnvelopeSealer,
    ReferenceEnvelopeSealer,
) {
    let topic = Topic::new("imagery").expect("topic");
    let scope = Scope::new("mission/alpha").expect("scope");
    let access =
        ProvisioningAccess::member(scope.clone(), vec![1], vec![topic.clone()]).expect("access");
    let mut provisioner = ReferenceProvisioner::from_seed([0x91; 32]).expect("provisioner");
    let publisher = provisioner
        .issue_control_authority(std::slice::from_ref(&access))
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("publisher");
    let reader = provisioner
        .issue_node(&[access])
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("reader");
    let open = BlobStreamOpen::new(
        BlobPublicationStreamId::from_bytes([0x11; 32]).expect("stream"),
        publisher.identity(),
        b"pack-test".to_vec(),
        publisher.mission_authority_id(),
        1,
        VersionVector::default(),
        topic,
        scope.clone(),
        BlobMetadata::new(Some("image/tiff".into()), Vec::new()).expect("metadata"),
        Priority::Immediate,
        None,
        None,
        total_len,
        1,
        1,
        publisher
            .blob_stream_authorization_digest(&scope, 1)
            .expect("authorization"),
        [0x51; 32],
    )
    .expect("open");
    let authenticated = publisher.seal_blob_stream_open(&open).expect("sign open");
    let verified = reader
        .verify_blob_stream_open(&authenticated)
        .expect("verify open");
    (open, verified, publisher, reader)
}

#[test]
fn canonical_sha256_snapshot_round_trips_and_rejects_impossible_state() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<Sha256>();
    for len in [0_usize, 1, 63, 64, 65, 64 * 1024 + 19] {
        let bytes = (0..len)
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let snapshot = sha256_state(&hasher);
        let restored = restore_sha256_state(&snapshot, len as u64).expect("restore state");
        assert_eq!(restored.finalize(), Sha256::digest(&bytes));
    }

    let mut hasher = Sha256::new();
    hasher.update(b"partial-state");
    let snapshot = sha256_state(&hasher);
    assert!(restore_sha256_state(&snapshot, 12).is_err());
    let mut impossible_buffer = snapshot;
    impossible_buffer[40] = 64;
    assert!(restore_sha256_state(&impossible_buffer, 13).is_err());
    let mut noncanonical_tail = snapshot;
    noncanonical_tail[104] = 1;
    assert!(restore_sha256_state(&noncanonical_tail, 13).is_err());
}

#[test]
fn upload_digest_resume_separates_normal_v3_from_one_time_legacy_rebuild() {
    let root = TempRoot::new();
    let total_len = 2 * BLOB_STREAM_SEGMENT_BYTES as u64;
    let open = open(total_len);
    let identity = BlobPackIdentity::from_stream(&open);
    let segments = segments(&open, 2);
    let mut writer = BlobPackWriter::create(&root.0, &open).expect("create pack");
    let mut digests =
        BlobUploadDigestWriter::open_pack_root(BlobPackRoot::Path(root.0.clone()), identity, None)
            .expect("create digest artifact");
    let plaintext = vec![1_u8; BLOB_STREAM_SEGMENT_BYTES];
    writer
        .append(&segments[0].0, segments[0].1)
        .expect("append first segment");
    digests.append(&plaintext).expect("digest first segment");
    let projected = writer
        .checkpoint_upload(&mut digests)
        .expect("combined checkpoint");
    assert_eq!(projected.format_version, CHECKPOINT_VERSION);
    drop(digests);

    let normal = BlobUploadDigestWriter::open_pack_root(
        BlobPackRoot::Path(root.0.clone()),
        identity,
        Some(&projected),
    )
    .expect("resume v3 artifact");
    assert_eq!(
        normal
            .migration_rebuild_bytes(projected.plaintext_offset())
            .expect("normal resume count"),
        0,
        "normal v3 resume must never replay staged plaintext"
    );
    drop(normal);

    let legacy = writer
        .checkpoint()
        .expect("legacy checkpoint without sidecar");
    assert_eq!(legacy.format_version, PACK_VERSION);
    let mut migrated = BlobUploadDigestWriter::open_pack_root(
        BlobPackRoot::Path(root.0.clone()),
        identity,
        Some(&legacy),
    )
    .expect("open pre-sidecar checkpoint");
    assert_eq!(
        migrated
            .migration_rebuild_bytes(legacy.plaintext_offset())
            .expect("legacy rebuild count"),
        BLOB_STREAM_SEGMENT_BYTES as u64,
        "legacy migration replays exactly the durable prefix once"
    );
    migrated.append(&plaintext).expect("rebuild legacy digests");
    let migrated_digest = migrated
        .checkpoint(legacy.plaintext_offset())
        .expect("checkpoint migrated artifact");
    drop(migrated);
    let mut migrated_projection = legacy.clone();
    migrated_projection.upload_digests = Some(migrated_digest);
    let normal_after_migration = BlobUploadDigestWriter::open_pack_root(
        BlobPackRoot::Path(root.0.clone()),
        identity,
        Some(&migrated_projection),
    )
    .expect("resume migrated artifact");
    assert_eq!(
        normal_after_migration
            .migration_rebuild_bytes(migrated_projection.plaintext_offset())
            .expect("post-migration resume count"),
        0
    );
    drop(normal_after_migration);

    let digest_path = root.0.join(UPLOAD_DIGEST_FILE);
    let mut bytes = fs::read(&digest_path).expect("read digest artifact");
    *bytes.last_mut().expect("nonempty artifact") ^= 0x40;
    fs::write(&digest_path, &bytes).expect("corrupt digest artifact");
    let len_before = fs::metadata(&digest_path).expect("artifact metadata").len();
    let error = match BlobUploadDigestWriter::open_pack_root(
        BlobPackRoot::Path(root.0.clone()),
        identity,
        Some(&migrated_projection),
    ) {
        Ok(_) => panic!("corrupt artifact resumed"),
        Err(error) => error,
    };
    assert!(matches!(error, BlobPackError::Invalid(_)));
    assert_eq!(
        fs::metadata(&digest_path)
            .expect("artifact after failure")
            .len(),
        len_before,
        "validation failure must precede truncation"
    );
}

#[test]
fn upload_digest_v2_resume_recreates_a_torn_unprojected_sidecar() {
    let root = TempRoot::new();
    let total_len = BLOB_STREAM_SEGMENT_BYTES as u64;
    let open = open(total_len);
    let identity = BlobPackIdentity::from_stream(&open);
    let mut writer = BlobPackWriter::create(&root.0, &open).expect("create pack");
    let (segment, leaves) = segments(&open, 1).remove(0);
    writer.append(&segment, leaves).expect("append segment");
    let legacy = writer.checkpoint().expect("v2 checkpoint");
    assert_eq!(legacy.format_version, PACK_VERSION);

    fs::write(root.0.join(UPLOAD_DIGEST_FILE), b"ASTR")
        .expect("leave a torn pre-projection sidecar");
    let digests = BlobUploadDigestWriter::open_pack_root(
        BlobPackRoot::Path(root.0.clone()),
        identity,
        Some(&legacy),
    )
    .expect("genuine v2 state recovers a torn unprojected sidecar");
    assert_eq!(
        digests
            .migration_rebuild_bytes(legacy.plaintext_offset())
            .expect("legacy rebuild size"),
        total_len
    );
    assert_eq!(
        fs::metadata(root.0.join(UPLOAD_DIGEST_FILE))
            .expect("recreated sidecar")
            .len(),
        UPLOAD_DIGEST_HEADER_LEN
    );
}

#[test]
fn upload_digest_atomic_creation_ignores_a_partial_private_temp() {
    let root = TempRoot::new();
    let open = open(4_096);
    let identity = BlobPackIdentity::from_stream(&open);
    drop(BlobPackWriter::create(&root.0, &open).expect("create pack"));
    let partial = root.0.join(format!("{PACK_TEMP_PREFIX}digest-crash"));
    fs::write(&partial, b"ASTR").expect("partial private temp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&partial, fs::Permissions::from_mode(0o600))
            .expect("make temp private");
    }
    drop(
        BlobUploadDigestWriter::open_pack_root(BlobPackRoot::Path(root.0.clone()), identity, None)
            .expect("partial temp is non-authoritative"),
    );
    assert_eq!(
        fs::metadata(root.0.join(UPLOAD_DIGEST_FILE))
            .expect("installed sidecar")
            .len(),
        UPLOAD_DIGEST_HEADER_LEN
    );
    assert!(
        partial.exists(),
        "crash temp remains safely non-authoritative"
    );
}

#[test]
fn checkpoint_v3_rejects_missing_digest_projection() {
    let open = open(0);
    let mut checkpoint = BlobPackCheckpoint {
        format_version: CHECKPOINT_VERSION,
        generation: 1,
        open_digest: open.digest(),
        stream_id: open.stream_id(),
        total_len: 0,
        next_index: 0,
        plaintext_offset: 0,
        pack_len: PACK_HEADER_LEN,
        frontier: BlobStreamFrontier::new().checkpoint(),
        upload_digests: None,
        authority: None,
    };
    let encoded = checkpoint.encode();
    assert!(BlobPackCheckpoint::decode(&encoded).is_err());

    checkpoint.total_len = 1;
    let encoded = checkpoint.encode();
    assert!(BlobPackCheckpoint::decode(&encoded).is_err());
}

#[test]
fn blob_pack_discards_uncheckpointed_tail_and_restores_frontier() {
    let root = TempRoot::new();
    let total_len = BLOB_STREAM_SEGMENT_BYTES as u64 * 2 + 17;
    let open = open(total_len);
    let segments = segments(&open, 3);
    let mut writer = BlobPackWriter::create(&root.0, &open).expect("create");
    writer
        .append(&segments[0].0, segments[0].1)
        .expect("append 0");
    let durable = writer.checkpoint().expect("checkpoint");
    writer
        .append(&segments[1].0, segments[1].1)
        .expect("append 1");
    drop(writer);

    let mut resumed = BlobPackWriter::resume(&root.0, &open).expect("resume");
    assert_eq!(resumed.next_index, 1);
    assert_eq!(resumed.pack_len, durable.pack_len());
    resumed
        .append(&segments[1].0, segments[1].1)
        .expect("reappend 1");
    resumed
        .append(&segments[2].0, segments[2].1)
        .expect("append 2");
    let roots = resumed.finish().expect("finish");

    let mut expected = BlobStreamFrontier::new();
    for (index, (_, leaves)) in segments.iter().enumerate() {
        expected
            .append(BlobStreamSubtree::leaf(index as u64, *leaves))
            .expect("frontier");
    }
    assert_eq!(roots, expected.finish(total_len).expect("expected roots"));
    let mut reader = BlobPackReader::open(&root.0, &open).expect("reader");
    for index in 0..3 {
        assert_eq!(
            reader
                .next_segment()
                .expect("read")
                .expect("segment")
                .index(),
            index
        );
    }
    assert!(reader.next_segment().expect("eof").is_none());
    let mut resumed_reader =
        BlobPackReader::open_at_payload_offset(&root.0, &open, 1, durable.payload_len())
            .expect("resume reader");
    assert_eq!(
        resumed_reader
            .next_segment()
            .expect("read resumed")
            .expect("resumed segment")
            .index(),
        1
    );
}

#[test]
fn blob_pack_raw_reader_preserves_the_canonical_record() {
    let root = TempRoot::new();
    let open = open(BLOB_STREAM_SEGMENT_BYTES as u64);
    let segments = segments(&open, 1);
    let mut writer = BlobPackWriter::create(&root.0, &open).expect("create");
    writer
        .append(&segments[0].0, segments[0].1)
        .expect("append");
    writer.finish().expect("finish");

    let encoded = segments[0].0.encode();
    let mut expected = Vec::with_capacity(4 + encoded.len());
    expected.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
    expected.extend_from_slice(&encoded);
    let mut reader = BlobPackReader::open(&root.0, &open).expect("reader");
    let record = reader.next_record().expect("read").expect("record");
    assert_eq!(record.as_bytes(), expected);
    assert!(reader.next_record().expect("eof").is_none());
}

#[test]
fn completed_profile5_pack_is_exactly_the_uploaded_pack() {
    let root = TempRoot::new();
    let total_len = BLOB_STREAM_SEGMENT_BYTES as u64 + 17;
    let (open, verified, publisher, reader) = authenticated_open(total_len);
    let segments = segments(&open, 2);
    let mut writer = BlobPackWriter::create(&root.0, &open).expect("create pack");
    for (segment, leaves) in &segments {
        writer.append(segment, *leaves).expect("append segment");
    }
    writer.checkpoint().expect("checkpoint uploaded pack");
    let pack_before = fs::read(root.0.join(PACK_FILE)).expect("read uploaded pack");
    let roots = writer.final_roots().expect("final roots");
    let commitment =
        BlobStreamFinalCommitment::new(&verified, roots.0, roots.1, segments.len() as u64, None)
            .expect("final commitment");
    let authenticated_commitment = publisher
        .seal_blob_stream_commitment(&commitment)
        .expect("sign commitment");
    let verified_commitment = reader
        .verify_blob_stream_commitment(&verified, &authenticated_commitment)
        .expect("verify commitment");

    let completion = writer
        .finish_profile5(&verified_commitment)
        .expect("complete pack");
    assert_eq!(
        fs::read(root.0.join(PACK_FILE)).expect("read completed pack"),
        pack_before,
        "completion must not rewrite or convert encrypted segment bytes"
    );
    assert_eq!(completion.segment_count(), 2);
    assert_eq!(completion.plaintext_root(), &roots.0);
    assert_eq!(completion.ciphertext_root(), &roots.1);
    assert_eq!(completion.blob_id(), commitment.blob_id());

    let mut completed =
        BlobPackReader::open_completed(&root.0, &completion).expect("open completed pack");
    for (segment, _) in &segments {
        let record = completed
            .next_record()
            .expect("read record")
            .expect("record");
        assert_eq!(&record.as_bytes()[4..], segment.encode());
    }
    assert!(completed.next_record().expect("completed eof").is_none());
}

#[test]
fn blob_pack_reader_observes_encoded_and_decoded_capacity_overlap() {
    let root = TempRoot::new();
    let open = open(BLOB_STREAM_SEGMENT_BYTES as u64);
    let segments = segments(&open, 1);
    let mut writer = BlobPackWriter::create(&root.0, &open).expect("create");
    writer
        .append(&segments[0].0, segments[0].1)
        .expect("append");
    writer.finish().expect("finish");

    let mut observed = Vec::new();
    let mut reader = BlobPackReader::open(&root.0, &open).expect("reader");
    let segment = reader
        .next_segment_observing_owned_bytes(|bytes| observed.push(bytes))
        .expect("read")
        .expect("segment");
    assert_eq!(observed.len(), 2);
    assert_eq!(observed[1], segment.owned_bytes());
    assert!(observed[0] > observed[1]);
    assert!(observed[0] >= 2 * BLOB_STREAM_SEGMENT_BYTES);
}

#[test]
fn blob_pack_uses_older_complete_checkpoint_when_newest_is_corrupt() {
    let root = TempRoot::new();
    let total_len = BLOB_STREAM_SEGMENT_BYTES as u64 * 2;
    let open = open(total_len);
    let segments = segments(&open, 2);
    let mut writer = BlobPackWriter::create(&root.0, &open).expect("create");
    writer
        .append(&segments[0].0, segments[0].1)
        .expect("append 0");
    let older = writer.checkpoint().expect("older checkpoint");
    writer
        .append(&segments[1].0, segments[1].1)
        .expect("append 1");
    let newest = writer.checkpoint().expect("newest checkpoint");
    assert!(newest.generation() > older.generation());
    drop(writer);
    let newest_path = root.0.join(if newest.generation().is_multiple_of(2) {
        CHECKPOINT_ZERO
    } else {
        CHECKPOINT_ONE
    });
    let mut bytes = fs::read(&newest_path).expect("read newest");
    bytes[32] ^= 1;
    fs::write(newest_path, bytes).expect("corrupt newest");
    let resumed = BlobPackWriter::resume(&root.0, &open).expect("resume older");
    assert_eq!(resumed.generation, older.generation());
    assert_eq!(resumed.next_index, older.next_index());
    assert_eq!(resumed.pack_len, older.pack_len());
}

#[test]
fn blob_pack_resumes_from_store_projected_checkpoint_not_newest_journal() {
    let root = TempRoot::new();
    let total_len = BLOB_STREAM_SEGMENT_BYTES as u64 * 2;
    let open = open(total_len);
    let segments = segments(&open, 2);
    let mut writer = BlobPackWriter::create(&root.0, &open).expect("create");
    writer
        .append(&segments[0].0, segments[0].1)
        .expect("append 0");
    let projected = writer.checkpoint().expect("projected checkpoint");
    writer
        .append(&segments[1].0, segments[1].1)
        .expect("append 1");
    let unprojected = writer.checkpoint().expect("unprojected checkpoint");
    assert!(unprojected.generation() > projected.generation());
    drop(writer);

    let mut resumed = BlobPackWriter::open_projected(
        &root.0,
        &open,
        projected.generation(),
        projected.next_index(),
        projected.plaintext_offset(),
        projected.pack_len(),
        projected.payload_len(),
    )
    .expect("resume projected");
    assert_eq!(resumed.generation, projected.generation());
    assert_eq!(resumed.next_index, 1);
    assert_eq!(resumed.pack_len, projected.pack_len());
    resumed
        .append(&segments[1].0, segments[1].1)
        .expect("replace unprojected segment");
}

#[test]
fn blob_pack_resumes_empty_projection_over_existing_unprojected_pack() {
    let root = TempRoot::new();
    let total_len = BLOB_STREAM_SEGMENT_BYTES as u64;
    let open = open(total_len);
    let segments = segments(&open, 1);
    let mut writer = BlobPackWriter::create(&root.0, &open).expect("create");
    writer
        .append(&segments[0].0, segments[0].1)
        .expect("append 0");
    writer.checkpoint().expect("unprojected checkpoint");
    drop(writer);

    let mut resumed =
        BlobPackWriter::open_projected(&root.0, &open, 0, 0, 0, 0, 0).expect("resume empty");
    assert_eq!(resumed.next_index, 0);
    assert_eq!(resumed.plaintext_offset, 0);
    assert_eq!(resumed.pack_len, PACK_HEADER_LEN);
    resumed
        .append(&segments[0].0, segments[0].1)
        .expect("replace unprojected segment");
}
