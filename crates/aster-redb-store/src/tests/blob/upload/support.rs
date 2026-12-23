use super::*;

pub(super) type UploadPackTreeSnapshot = Option<Vec<(String, Option<Vec<u8>>)>>;

static NEXT_ROOT: AtomicU64 = AtomicU64::new(1);

pub(super) struct TestRoot(pub(super) PathBuf);

impl TestRoot {
    pub(super) fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "aster-upload-{label}-{}-{}",
            std::process::id(),
            NEXT_ROOT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).expect("create upload test root");
        Self(path)
    }

    pub(super) fn database(&self) -> PathBuf {
        self.0.join("state.redb")
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(super) struct Fixture {
    pub(super) root: TestRoot,
    pub(super) store: Store,
    pub(super) publisher: ReferenceEnvelopeSealer,
    pub(super) other: ReferenceEnvelopeSealer,
    pub(super) reader: ReferenceEnvelopeSealer,
    pub(super) topic: Topic,
    pub(super) scope: Scope,
}

pub(super) fn fixture(label: &str, seed: u8, limits: BlobDepotLimits) -> Fixture {
    let topic = Topic::new("upload-imagery").expect("topic");
    let scope = Scope::new("mission/upload-imagery").expect("scope");
    let access = ProvisioningAccess::member(scope.clone(), vec![1], vec![topic.clone()])
        .expect("member access");
    let mut provisioner = ReferenceProvisioner::from_seed([seed; 32]).expect("provisioner");
    let publisher = provisioner
        .issue_control_authority(std::slice::from_ref(&access))
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("publisher");
    let other = provisioner
        .issue_node(std::slice::from_ref(&access))
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("other publisher");
    let reader = provisioner
        .issue_node(&[access])
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("reader");
    let root = TestRoot::new(label);
    let store = Store::open_with_limits_and_blob_depot_limits_for_mission(
        root.database(),
        StoreLimits::default(),
        limits,
        publisher.mission_authority_id(),
    )
    .expect("store");
    Fixture {
        root,
        store,
        publisher,
        other,
        reader,
        topic,
        scope,
    }
}

pub(super) fn request(fixture: &Fixture, operation: &[u8], total_len: u64) -> BlobUploadRequest {
    BlobUploadRequest {
        owner: BlobOperationOwner::new(
            fixture.publisher.identity(),
            BlobOperationKey::new(operation.to_vec()).expect("operation"),
        ),
        topic: fixture.topic.clone(),
        scope: fixture.scope.clone(),
        priority: Priority::Immediate,
        ttl_ms: Some(90_000),
        media_type: Some("image/tiff".into()),
        schema_id: b"geo-v4".to_vec(),
        total_len,
    }
}

pub(super) fn reserve_profile5(
    fixture: &Fixture,
    request: &BlobUploadRequest,
) -> (
    BlobUploadReservation,
    BlobUploadCheckpoint,
    VerifiedBlobStreamOpen,
) {
    reserve_profile5_on(&fixture.store, &fixture.publisher, &fixture.reader, request)
}

pub(super) fn reserve_profile5_on(
    store: &Store,
    publisher: &ReferenceEnvelopeSealer,
    reader: &ReferenceEnvelopeSealer,
    request: &BlobUploadRequest,
) -> (
    BlobUploadReservation,
    BlobUploadCheckpoint,
    VerifiedBlobStreamOpen,
) {
    try_reserve_profile5_on(store, publisher, reader, request).expect("reserve Profile-5 upload")
}

pub(super) fn try_reserve_profile5_on(
    store: &Store,
    publisher: &ReferenceEnvelopeSealer,
    reader: &ReferenceEnvelopeSealer,
    request: &BlobUploadRequest,
) -> Result<
    (
        BlobUploadReservation,
        BlobUploadCheckpoint,
        VerifiedBlobStreamOpen,
    ),
    StoreError,
> {
    let policy = store.control_policy_snapshot().expect("policy");
    let initial = CustodySample {
        clock_id: [0x31; 16],
        tick_ms: 10,
    };
    store.reserve_profile5_upload_with_policy(
        &policy,
        request,
        request.ttl_ms.map(|_| initial),
        |reservation, existing| {
            if let Some(existing) = existing {
                let verified = reader
                    .verify_blob_stream_open(existing)
                    .map_err(|_| schema_error())?;
                return Ok((verified, existing.to_vec()));
            }
            let revision = policy.head().map_or(1, |(revision, _)| revision);
            let authorization = publisher
                .blob_stream_authorization_digest(&request.scope, 1)
                .expect("stream authorization");
            let open = BlobStreamOpen::new(
                local_blob_publication_stream_id(
                    request.owner.publisher,
                    request.owner.operation.as_bytes(),
                ),
                request.owner.publisher,
                request.owner.operation.as_bytes().to_vec(),
                publisher.mission_authority_id(),
                reservation.counter(),
                reservation.context().clone(),
                request.topic.clone(),
                request.scope.clone(),
                BlobMetadata::new(request.media_type.clone(), request.schema_id.clone())
                    .expect("metadata"),
                request.priority,
                request.ttl_ms,
                request.ttl_ms.map(|_| initial),
                request.total_len,
                1,
                revision,
                authorization,
                [0x71; 32],
            )
            .expect("Profile-5 open");
            let authenticated = publisher
                .seal_blob_stream_open(&open)
                .map_err(|_| schema_error())?;
            let verified = reader
                .verify_blob_stream_open(&authenticated)
                .map_err(|_| schema_error())?;
            Ok((verified, authenticated))
        },
    )
}

pub(super) fn complete_profile5_pack(
    fixture: &Fixture,
    policy: &ControlPolicySnapshot,
    reservation: &BlobUploadReservation,
    initial: BlobUploadCheckpoint,
    verified_open: &VerifiedBlobStreamOpen,
    fill: u8,
) -> BlobUploadCheckpoint {
    try_complete_profile5_pack(fixture, policy, reservation, initial, verified_open, fill)
        .expect("install completion")
}

pub(super) fn try_complete_profile5_pack(
    fixture: &Fixture,
    policy: &ControlPolicySnapshot,
    reservation: &BlobUploadReservation,
    initial: BlobUploadCheckpoint,
    verified_open: &VerifiedBlobStreamOpen,
    fill: u8,
) -> Result<BlobUploadCheckpoint, StoreError> {
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    let mut writer = BlobPackWriter::open_projected_upload_pinned(
        &root,
        &reservation.pack_identity(),
        initial.durable_pack_checkpoint(),
    )
    .expect("open upload pack");
    let sealer = fixture
        .publisher
        .blob_stream_segment_sealer(verified_open)
        .expect("segment sealer");
    let total_len = verified_open.open().total_len();
    let plaintext_len = usize::try_from(total_len).expect("test pack length");
    let (segment, leaves) = sealer
        .seal(
            BlobStreamPlainPartition::new(
                *verified_open.open().stream_id().as_bytes(),
                verified_open.open().digest(),
                verified_open.open().content_epoch(),
                0,
                0,
                total_len,
                vec![fill; plaintext_len],
            )
            .expect("partition"),
        )
        .expect("seal segment");
    writer.append(&segment, leaves).expect("append segment");
    let roots = writer.final_roots().expect("roots");
    let commitment = BlobStreamFinalCommitment::new(
        verified_open,
        roots.0,
        roots.1,
        1,
        Some(CustodySample {
            clock_id: [0x31; 16],
            tick_ms: 20,
        }),
    )
    .expect("commitment");
    let authenticated = fixture
        .publisher
        .seal_blob_stream_commitment(&commitment)
        .expect("sign commitment");
    let verified_commitment = fixture
        .reader
        .verify_blob_stream_commitment(verified_open, &authenticated)
        .expect("verify commitment");
    let completion = writer
        .finish_profile5(&verified_commitment)
        .expect("finish pack");
    let projected = fixture
        .store
        .checkpoint_blob_upload(
            policy,
            reservation,
            initial,
            completion.checkpoint().clone(),
        )
        .expect("project final checkpoint");
    fixture.store.complete_profile5_upload_pack(
        policy,
        reservation,
        projected,
        completion,
        &verified_commitment,
        fixture
            .publisher
            .blob_stream_lineage(verified_open)
            .expect("stream lineage"),
    )
}

pub(super) fn profile5_publication(
    fixture: &Fixture,
    open: &VerifiedBlobStreamOpen,
    completed: &BlobUploadCheckpoint,
) -> VerifiedBlobStreamPublication {
    let completion = completed
        .profile5_completion()
        .expect("completed Profile-5 pack");
    let lineage = fixture
        .publisher
        .blob_stream_lineage(open)
        .expect("Profile-5 lineage");
    let publication = BlobStreamPublication::new(
        open.open().clone(),
        completion.commitment().blob_id(),
        completion.commitment().final_custody(),
        *lineage.physical().binding(),
    )
    .expect("semantic Profile-5 publication");
    let authenticated = fixture
        .publisher
        .seal_blob_stream_publication(&publication)
        .expect("seal semantic Profile-5 publication");
    fixture
        .reader
        .verify_blob_stream_publication(&authenticated)
        .expect("verify semantic Profile-5 publication")
}

pub(super) struct RemoteProfile5Pack {
    pub(super) publication: VerifiedBlobStreamPublication,
    pub(super) open: VerifiedBlobStreamOpen,
    pub(super) commitment: VerifiedBlobStreamFinalCommitment,
    pub(super) segment: EncryptedBlobStreamSegment,
    pub(super) leaves: BlobStreamSegmentLeaves,
}

pub(super) fn remote_profile5_pack(
    fixture: &Fixture,
    publisher: &ReferenceEnvelopeSealer,
    operation: &[u8],
    fill: u8,
) -> RemoteProfile5Pack {
    const TOTAL_LEN: u64 = 4_096;
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let open = BlobStreamOpen::new(
        local_blob_publication_stream_id(publisher.identity(), operation),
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

fn complete_received_profile5_pack(
    fixture: &Fixture,
    publisher: &ReferenceEnvelopeSealer,
    policy: &ControlPolicySnapshot,
    reservation: &BlobUploadReservation,
    initial: BlobUploadCheckpoint,
    pack: &RemoteProfile5Pack,
) -> BlobUploadCheckpoint {
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("remote pack root");
    let mut writer = BlobPackWriter::open_projected_upload_pinned(
        &root,
        &reservation.pack_identity(),
        initial.durable_pack_checkpoint(),
    )
    .expect("open remote upload pack");
    writer
        .append(&pack.segment, pack.leaves)
        .expect("append remote segment");
    let completion = writer
        .finish_profile5(&pack.commitment)
        .expect("finish remote pack");
    let projected = fixture
        .store
        .checkpoint_blob_upload(
            policy,
            reservation,
            initial,
            completion.checkpoint().clone(),
        )
        .expect("project remote final checkpoint");
    fixture
        .store
        .complete_profile5_upload_pack(
            policy,
            reservation,
            projected,
            completion,
            &pack.commitment,
            publisher
                .blob_stream_lineage(&pack.open)
                .expect("remote stream lineage"),
        )
        .expect("install remote completion")
}

pub(super) fn promote_received_profile5_pack(
    fixture: &Fixture,
    publisher: &ReferenceEnvelopeSealer,
    policy: &ControlPolicySnapshot,
    reservation: &BlobUploadReservation,
    checkpoint: BlobUploadCheckpoint,
    pack: &RemoteProfile5Pack,
) -> StoredBlob {
    let completed =
        complete_received_profile5_pack(fixture, publisher, policy, reservation, checkpoint, pack);
    match fixture
        .store
        .commit_received_durable_profile5_upload_once_with_policy(
            policy,
            reservation,
            &completed,
            &pack.publication,
        )
        .expect("promote received Profile-5 pack")
    {
        crate::blob::BlobOnceOutcome::Inserted { blob } => blob,
        _ => panic!("new received Profile-5 pack must insert"),
    }
}

pub(super) fn append_real_upload_pack(
    fixture: &Fixture,
    reservation: &BlobUploadReservation,
    plaintext: &[u8],
) -> BlobPackCheckpoint {
    let identity = reservation.pack_identity();
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    let mut writer = BlobPackWriter::open_projected_upload_pinned(&root, &identity, None)
        .expect("open initial upload pack");
    let sealer = BlobStreamSegmentSealer::from_test_key(
        *identity.upload_id().as_bytes(),
        *identity.request_digest(),
        reservation.content_epoch(),
        [0x91; 32],
        [0x92; 12],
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
                plaintext.to_vec(),
            )
            .expect("upload partition"),
        )
        .expect("seal upload segment");
    writer.append(&segment, leaves).expect("append upload pack");
    writer.checkpoint().expect("checkpoint upload pack")
}

pub(super) fn upload_artifact_snapshot(path: &PathBuf) -> Option<Vec<(String, Vec<u8>)>> {
    if !path.exists() {
        return None;
    }
    let mut rows = fs::read_dir(path)
        .expect("read upload artifact directory")
        .map(|entry| {
            let entry = entry.expect("upload artifact entry");
            let name = entry
                .file_name()
                .into_string()
                .expect("UTF-8 artifact name");
            let bytes = fs::read(entry.path()).expect("read upload artifact");
            (name, bytes)
        })
        .collect::<Vec<_>>();
    rows.sort_by(|left, right| left.0.cmp(&right.0));
    Some(rows)
}

pub(super) fn upload_pack_root_snapshot(root: &TestRoot) -> UploadPackTreeSnapshot {
    let path = root.0.join("blob-depot-v1").join("stream-packs-v2");
    if !path.exists() {
        return None;
    }
    let mut rows = fs::read_dir(path)
        .expect("read upload pack root")
        .map(|entry| {
            let entry = entry.expect("upload pack root entry");
            let name = entry
                .file_name()
                .into_string()
                .expect("UTF-8 pack root artifact name");
            let bytes = entry
                .file_type()
                .expect("pack root artifact type")
                .is_file()
                .then(|| fs::read(entry.path()).expect("read pack root artifact"));
            (name, bytes)
        })
        .collect::<Vec<_>>();
    rows.sort_by(|left, right| left.0.cmp(&right.0));
    Some(rows)
}

pub(super) fn upload_pack_tree_snapshot(root: &TestRoot) -> UploadPackTreeSnapshot {
    fn visit(base: &Path, directory: &Path, rows: &mut Vec<(String, Option<Vec<u8>>)>) {
        for entry in fs::read_dir(directory).expect("read upload pack tree") {
            let entry = entry.expect("upload pack tree entry");
            let path = entry.path();
            let relative = path
                .strip_prefix(base)
                .expect("upload pack path is below root")
                .to_str()
                .expect("UTF-8 upload pack path")
                .to_owned();
            let file_type = entry.file_type().expect("upload pack tree entry type");
            if file_type.is_dir() {
                rows.push((relative, None));
                visit(base, &path, rows);
            } else {
                assert!(file_type.is_file(), "upload pack tree contains only files");
                rows.push((
                    relative,
                    Some(fs::read(path).expect("read upload pack tree file")),
                ));
            }
        }
    }

    let path = root.0.join("blob-depot-v1").join("stream-packs-v2");
    if !path.exists() {
        return None;
    }
    let mut rows = Vec::new();
    visit(&path, &path, &mut rows);
    rows.sort_by(|left, right| left.0.cmp(&right.0));
    Some(rows)
}

pub(super) fn cleanup_marker_count(snapshot: &UploadPackTreeSnapshot) -> usize {
    snapshot.as_ref().map_or(0, |rows| {
        rows.iter()
            .filter(|(name, _)| name.starts_with(".aster-upload-cleanup-"))
            .count()
    })
}

pub(super) fn promote_profile5_fixture(
    fixture: &Fixture,
    operation: &[u8],
) -> (BlobUploadRequest, StoredBlob) {
    let request = request(fixture, operation, 4_096);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let (reservation, initial, open) = reserve_profile5(fixture, &request);
    let completed = complete_profile5_pack(fixture, &policy, &reservation, initial, &open, 0x55);
    let publication = profile5_publication(fixture, &open, &completed);
    let outcome = fixture
        .store
        .commit_profile5_publication_once_with_policy(
            &policy,
            &reservation,
            &completed,
            &publication,
            publication.publication().final_custody(),
        )
        .expect("promote Profile-5 fixture");
    (request, outcome.blob().clone())
}

pub(super) fn terminal_upload_turns(
    fixture: &Fixture,
    sample: Option<CustodySample>,
    turns: usize,
) {
    let budget = crate::blob::lifecycle::BlobMaintenanceBudget::new(64, 1, 128 * 1024).unwrap();
    for _ in 0..turns {
        let progress = fixture
            .store
            .run_blob_maintenance_turn_with_sample(budget, sample)
            .unwrap();
        assert!(progress.rows_examined <= budget.rows());
        assert!(progress.files_examined <= 1);
        assert!(progress.bytes_examined <= budget.bytes());
    }
}

pub(super) fn terminal_upload_sample() -> CustodySample {
    CustodySample {
        clock_id: [0x31; 16],
        tick_ms: 100_100,
    }
}
