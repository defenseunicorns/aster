use super::*;

static NEXT_BLOB_ROOT: AtomicU64 = AtomicU64::new(1);

pub(super) struct BlobTestRoot {
    pub(super) path: PathBuf,
    pub(super) database: PathBuf,
}

impl BlobTestRoot {
    pub(super) fn new(label: &str) -> Self {
        let sequence = NEXT_BLOB_ROOT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aster-redb-blob-{label}-{}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir(&path).expect("create Blob test state root");
        let database = path.join("state.redb");
        Self { path, database }
    }

    pub(super) fn depot(&self) -> PathBuf {
        self.path.join("blob-depot-v1")
    }

    pub(super) fn chunk_path(&self, variant: BlobVariantId, index: u64) -> PathBuf {
        self.depot()
            .join(test_hex32(variant.as_bytes()))
            .join(format!("{index:020}.chunk"))
    }
}

impl Drop for BlobTestRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub(super) struct BlobServices {
    pub(super) provisioner: ReferenceProvisioner,
    pub(super) publisher: ReferenceEnvelopeSealer,
    pub(super) reader: ReferenceEnvelopeSealer,
    pub(super) authority: NodeId,
}

pub(super) fn blob_topic() -> Topic {
    Topic::new("selected-blob").expect("Blob topic")
}

pub(super) fn blob_scope() -> Scope {
    Scope::new("mission/selected-blob").expect("Blob scope")
}

pub(super) fn test_hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(64);
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

pub(super) fn blob_services(seed: u8) -> BlobServices {
    let mut provisioner = ReferenceProvisioner::from_seed([seed; 32]).expect("provisioner");
    let access = ProvisioningAccess::member(blob_scope(), vec![1, 2, 3], vec![blob_topic()])
        .expect("Blob member access");
    let publisher = provisioner
        .issue_control_authority(std::slice::from_ref(&access))
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("Blob publisher");
    let reader = provisioner
        .issue_node(&[access])
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("Blob reader");
    let authority = publisher.mission_authority_id();
    BlobServices {
        provisioner,
        publisher,
        reader,
        authority,
    }
}

pub(super) fn prepared_blob(bytes: &[u8]) -> aster_mesh::PreparedBlob {
    prepare_blob(
        &mut Cursor::new(bytes),
        SELECTED_BLOB_CHUNK_SIZE,
        CoreBlobMetadata::new(Some("application/octet-stream".into()), vec![7, 9])
            .expect("Blob identity metadata"),
    )
    .expect("prepare Blob")
}

pub(super) fn finish_variant(
    store: &Store,
    publisher: &ReferenceEnvelopeSealer,
    prepared: &aster_mesh::PreparedBlob,
    plaintext: &[u8],
    epoch: u64,
) -> Result<FinishedBlob, String> {
    let depot = store.blob_depot().map_err(|error| error.to_string())?;
    let mut service = publisher
        .blob_service_with_store(&blob_scope(), &blob_topic(), epoch, depot)
        .map_err(|error| format!("open Blob service: {error}"))?;
    let manifest = service
        .install_prepared(prepared)
        .map_err(|error| format!("install prepared Blob: {error}"))?;
    let progress = service
        .encrypt_some(&mut Cursor::new(plaintext), &manifest, u64::MAX)
        .map_err(|error| format!("encrypt Blob chunks: {error}"))?;
    if !progress.complete {
        return Err("Blob encryption stopped before completion".into());
    }
    service
        .finish_manifest(&manifest)
        .map_err(|error| format!("finish Blob manifest: {error}"))
}

pub(super) struct BlobProof {
    pub(super) policy: ControlPolicySnapshot,
    pub(super) reservation: BlobReservation,
    pub(super) blob: ContentVerifiedBlobEnvelope,
    pub(super) manifest_bytes: Vec<u8>,
    pub(super) sealed: Vec<u8>,
    pub(super) completion: BlobDepotCompletion,
}

pub(super) fn prepare_blob_proof(
    store: &Store,
    services: &mut BlobServices,
    prepared: &aster_mesh::PreparedBlob,
    plaintext: &[u8],
    epoch: u64,
) -> BlobProof {
    prepare_blob_proof_with_priority(
        store,
        services,
        prepared,
        plaintext,
        epoch,
        Priority::Immediate,
    )
}

pub(super) fn prepare_blob_proof_with_priority(
    store: &Store,
    services: &mut BlobServices,
    prepared: &aster_mesh::PreparedBlob,
    plaintext: &[u8],
    epoch: u64,
    priority: Priority,
) -> BlobProof {
    prepare_blob_proof_with_lifetime(store, services, prepared, plaintext, epoch, priority, None)
}

pub(super) fn prepare_blob_proof_with_lifetime(
    store: &Store,
    services: &mut BlobServices,
    prepared: &aster_mesh::PreparedBlob,
    plaintext: &[u8],
    epoch: u64,
    priority: Priority,
    ttl_ms: Option<u64>,
) -> BlobProof {
    let policy = store.control_policy_snapshot().expect("Blob policy");
    let reservation = store
        .reserve_blob_with_lifetime_policy(
            &policy,
            services.publisher.identity(),
            &blob_topic(),
            &blob_scope(),
            ttl_ms,
        )
        .expect("Blob reservation");
    let finished = finish_variant(store, &services.publisher, prepared, plaintext, epoch)
        .expect("finish Blob depot variant");
    let header = reservation
        .header(
            priority,
            finished.route_commitment(),
            u64::try_from(finished.manifest_bytes().len()).expect("manifest length"),
            epoch,
        )
        .expect("Blob header");
    let sealed = services
        .publisher
        .seal_blob_manifest(&header, finished.manifest_bytes())
        .expect("seal Blob manifest")
        .bytes;
    let route = services
        .reader
        .verify_blob(&sealed)
        .expect("verify Blob route");
    let (blob, manifest_bytes) = match services
        .reader
        .verify_blob_content(route, &sealed)
        .expect("verify Blob content")
    {
        BlobContentVerification::ContentVerified {
            blob,
            manifest_bytes,
        } => (blob, manifest_bytes),
        BlobContentVerification::RouteOnly(_) => panic!("member unexpectedly route-only"),
    };
    let completion = store
        .blob_depot()
        .and_then(|mut depot| depot.completed_blob(&blob, &manifest_bytes))
        .expect("complete exact Blob depot variant");
    BlobProof {
        policy,
        reservation,
        blob,
        manifest_bytes,
        sealed,
        completion,
    }
}

pub(super) fn publish_blob(
    store: &Store,
    services: &mut BlobServices,
    prepared: &aster_mesh::PreparedBlob,
    plaintext: &[u8],
    epoch: u64,
    operation_bytes: &[u8],
) -> (StoredBlob, BlobOperationKey, BlobPublicationIntent) {
    let operation = BlobOperationKey::new(operation_bytes.to_vec()).expect("operation key");
    let intent = BlobPublicationIntent::new(
        services.publisher.identity(),
        blob_topic(),
        blob_scope(),
        Priority::Immediate,
        prepared.id(),
    )
    .expect("Blob intent");
    let request = BlobOperationRequest::new(&operation, &intent);
    let policy = store.control_policy_snapshot().expect("Blob policy");
    assert_eq!(
        store
            .blob_for_operation_with_policy(&policy, &request)
            .expect("operation preflight"),
        None
    );
    let proof = prepare_blob_proof(store, services, prepared, plaintext, epoch);
    assert_eq!(proof.policy, policy);
    let outcome = store
        .commit_reserved_blob_once_with_policy(
            &policy,
            &request,
            &proof.reservation,
            &proof.blob,
            &proof.sealed,
            &proof.completion,
        )
        .expect("commit Blob publication");
    assert!(outcome.inserted());
    (outcome.blob().clone(), operation, intent)
}

pub(super) fn rewrite_live_blob_as_finite_for_retirement_test(
    store: &Store,
    stored: &StoredBlob,
    operation: Option<&BlobOperationKey>,
    ttl_ms: u64,
    cumulative_age_ms: u64,
    checkpoint: CustodySample,
) -> BlobPublicationIntent {
    rewrite_live_blob_as_finite_with_provenance_for_test(
        store,
        stored,
        operation,
        ttl_ms,
        cumulative_age_ms,
        checkpoint,
        BlobFiniteProvenance::Local,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn rewrite_live_blob_as_finite_with_provenance_for_test(
    store: &Store,
    stored: &StoredBlob,
    operation: Option<&BlobOperationKey>,
    ttl_ms: u64,
    cumulative_age_ms: u64,
    checkpoint: CustodySample,
    provenance: BlobFiniteProvenance,
) -> BlobPublicationIntent {
    // This fixture introduces custody continuity after the durable
    // publication already exists. Drain the production reanchor pass so
    // the direct finite rewrite starts from a clean v5 pressure image.
    {
        let write = store
            .database
            .begin_write()
            .expect("finite retirement continuity writer");
        custody::observe_continuity_write(&write, checkpoint)
            .expect("finite retirement continuity");
        pressure::synchronize_reanchor_state_write(&write)
            .expect("start finite retirement pressure reanchor");
        write.commit().expect("commit finite retirement continuity");
    }
    let mut pressure_ready = false;
    for _ in 0..=MAX_BLOB_OPERATIONS {
        let write = store
            .database
            .begin_write()
            .expect("finite retirement pressure readiness writer");
        let ready =
            pressure::pressure_ready_write(&write).expect("finite retirement pressure readiness");
        drop(write);
        if ready {
            pressure_ready = true;
            break;
        }
        store
            .run_blob_maintenance_turn_with_sample(maintenance_budget(64), Some(checkpoint))
            .expect("drain finite retirement pressure reanchor");
    }
    assert!(
        pressure_ready,
        "finite retirement fixture must finish the bounded pressure reanchor"
    );
    let intent = BlobPublicationIntent::new_with_ttl(
        stored.header.stamp.dot.publisher,
        stored.header.topic.clone(),
        stored.header.scope.clone(),
        stored.header.priority,
        stored.blob_id,
        Some(ttl_ms),
    )
    .expect("finite retirement intent");
    let write = store
        .database
        .begin_write()
        .expect("finite retirement fixture writer");
    let continuity = custody::observe_continuity_write(&write, checkpoint)
        .expect("finite retirement continuity");
    let current = write
        .open_table(BLOB_PUBLICATIONS)
        .expect("finite retirement publications")
        .get(stored.transfer_id.as_bytes().as_slice())
        .expect("finite retirement publication lookup")
        .expect("finite retirement publication")
        .value()
        .to_vec();
    let mut metadata = decode_blob_metadata(&current).expect("finite retirement metadata");
    let old_lifetime = metadata.lifetime;
    metadata.header.ttl_ms = Some(ttl_ms);
    metadata.lifetime = BlobLifetime::Finite {
        ttl_ms,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms,
            checkpoint: Some(checkpoint),
            continuity_generation: continuity.generation(),
            continuity_lost: false,
        },
        provenance,
    };
    lifecycle::replace_policy_ttl_deadline_write(
        &write,
        stored.transfer_id,
        lifecycle::TtlDeadlineKind::LivePublication,
        Some(old_lifetime),
        Some(metadata.lifetime),
        store.blob_lifecycle_limits,
    )
    .expect("replace finite retirement TTL deadline");
    let payload = encode_blob_metadata(metadata).expect("finite retirement metadata encode");
    let replacement = lifecycle::replace_live_publication_payload(&current, &payload)
        .expect("finite retirement publication replacement");
    write
        .open_table(BLOB_PUBLICATIONS)
        .expect("finite retirement publications")
        .insert(
            stored.transfer_id.as_bytes().as_slice(),
            replacement.as_slice(),
        )
        .expect("rewrite finite retirement publication");
    if let Some(operation) = operation {
        let operation_owner =
            BlobOperationOwner::new(stored.header.stamp.dot.publisher, operation.clone());
        let operation_key =
            blob_operation_owner_key(&operation_owner).expect("finite operation owner key");
        let active_operation = lifecycle::active_operation_record(
            &write,
            &encode_blob_operation_record(BlobOperationRecord {
                transfer_id: stored.transfer_id,
                intent_digest: intent.digest(),
            }),
        )
        .expect("finite retirement operation encode");
        write
            .open_table(BLOB_OPERATIONS)
            .expect("finite retirement operations")
            .insert(operation_key.as_slice(), active_operation.as_slice())
            .expect("rewrite finite retirement operation");
    }
    pressure::rekey_publication_lifetime_write(&write, stored.transfer_id)
        .expect("rekey finite retirement pressure authority");
    write.commit().expect("commit finite retirement fixture");
    intent
}

pub(super) fn transfer_all_blob_carriers(
    source: &Store,
    target: &Store,
    policy: &ControlPolicySnapshot,
    plan: &VerifiedBlobTransferPlan,
) {
    let transfer = BlobTransferId::new(plan.source_envelope().into_bytes());
    let mut source_depot = source.blob_depot().expect("source depot");
    CoreBlobStore::begin_blob_with_lineage(
        &mut source_depot,
        plan.manifest(),
        plan.physical_lineage(),
    )
    .expect("activate source plan");
    for index in 0..plan.manifest().chunk_count() {
        let carrier = plan
            .build_carrier(&mut source_depot, index)
            .expect("build exact carrier");
        let object =
            BlobCarrierObjectId::new(carrier.object_id().wire_bytes()).expect("typed carrier id");
        let total = u64::try_from(carrier.bytes().len()).expect("carrier total");
        let mut offset = 0u64;
        for range in carrier.bytes().chunks(MAX_BLOB_NETWORK_RANGE_BYTES) {
            let audits = test_blob_network_global_audits();
            target
                .append_blob_carrier_prefix_with_policy(
                    policy, transfer, object, total, offset, range,
                )
                .expect("append exact carrier range");
            assert_eq!(
                test_blob_network_global_audits(),
                audits,
                "one carrier append cannot perform a global Blob-network audit"
            );
            offset += u64::try_from(range.len()).expect("range length");
        }
        let audits = test_blob_network_global_audits();
        target
            .commit_complete_blob_carrier_with_policy(policy, transfer, object, plan)
            .expect("commit exact carrier");
        assert_eq!(
            test_blob_network_global_audits(),
            audits,
            "one carrier commit cannot perform a global Blob-network audit"
        );
    }
}

pub(super) fn assert_depot_integrity(error: &StoreError) {
    assert!(
        matches!(error, StoreError::Blob(BlobStoreError::DepotIntegrity(_))),
        "expected depot integrity error, got {error:?}"
    );
}

pub(super) fn assert_blob_schema_invariant(error: &StoreError) {
    assert!(
        matches!(error, StoreError::Blob(BlobStoreError::SchemaInvariant(_))),
        "expected Blob schema invariant, got {error:?}"
    );
}

pub(super) fn file_digest(path: &Path) -> [u8; 32] {
    Sha256::digest(std::fs::read(path).expect("read digest fixture")).into()
}

pub(super) fn blob_database_digest(path: &Path) -> [u8; 32] {
    let database = redb::Builder::new()
        .open_read_only(path)
        .expect("read-only Blob digest database");
    let read = database.begin_read().expect("Blob digest transaction");
    blob_database_digest_read(&read)
}

fn blob_database_digest_read(read: &redb::ReadTransaction) -> [u8; 32] {
    blob_database_digest_read_for_test(read)
}
pub(super) fn blob_current_admission_digest(store: &Store) -> [u8; 32] {
    let read = store
        .database
        .begin_read()
        .expect("current Blob admission digest transaction");
    blob_current_admission_digest_read(&read)
}

pub(super) fn blob_current_admission_digest_path(path: &Path) -> [u8; 32] {
    let database = redb::Builder::new()
        .open_read_only(path)
        .expect("read-only current Blob admission database");
    let read = database
        .begin_read()
        .expect("current Blob admission digest transaction");
    blob_current_admission_digest_read(&read)
}

fn blob_current_admission_digest_read(read: &redb::ReadTransaction) -> [u8; 32] {
    blob_current_admission_digest_read_for_test(read, true)
}
pub(super) fn blob_lifecycle_tables_present(path: &Path) -> BTreeSet<String> {
    let database = redb::Builder::new()
        .open_read_only(path)
        .expect("read lifecycle table names");
    database
        .begin_read()
        .expect("lifecycle table-name transaction")
        .list_tables()
        .expect("lifecycle table names")
        .map(|table| table.name().to_owned())
        .filter(|name| {
            [
                lifecycle::BLOB_LIFECYCLE_METADATA.name(),
                lifecycle::BLOB_VARIANT_REFERENCES.name(),
                lifecycle::BLOB_LINEAGE_FENCES.name(),
                lifecycle::BLOB_REPLAY_FENCES.name(),
                lifecycle::BLOB_MAINTENANCE_CURSORS.name(),
                lifecycle::BLOB_OPERATION_OWNERS.name(),
                lifecycle::BLOB_DELIVERY_OWNERS.name(),
                lifecycle::BLOB_RETENTION_DEADLINES.name(),
                lifecycle::BLOB_TTL_DEADLINES.name(),
                lifecycle::BLOB_TTL_EXPIRY_CURSORS.name(),
                lifecycle::BLOB_RETIREMENT_RESOLVERS.name(),
            ]
            .contains(&name.as_str())
        })
        .collect()
}

pub(super) fn with_blob_lifecycle_predecessor_setup<T>(setup: impl FnOnce() -> T) -> T {
    lifecycle::TEST_BLOB_LIFECYCLE_MIGRATION_DISABLED.set(true);
    let output = setup();
    lifecycle::TEST_BLOB_LIFECYCLE_MIGRATION_DISABLED.set(false);
    output
}

pub(super) fn downgrade_blob_metadata_to_v2_for_test(encoded: &[u8]) -> Vec<u8> {
    assert_eq!(encoded.first().copied(), Some(BLOB_METADATA_VERSION));
    let mut lifetime_offset = 1 + 5 * 32;
    match encoded.get(lifetime_offset).copied() {
        Some(0) => lifetime_offset += 1,
        Some(1) => lifetime_offset += 1 + 2 * 32,
        _ => panic!("current Blob metadata lineage flag"),
    }
    let lifetime_len = usize::from(u16::from_be_bytes(
        encoded[lifetime_offset..lifetime_offset + 2]
            .try_into()
            .expect("lifetime length"),
    ));
    assert_eq!(
        &encoded[lifetime_offset + 2..lifetime_offset + 2 + lifetime_len],
        &[0],
        "historical predecessor fixtures can only erase durable lifetime state",
    );
    let mut predecessor = Vec::with_capacity(encoded.len() - 3);
    predecessor.extend_from_slice(&encoded[..lifetime_offset]);
    predecessor[0] = BLOB_METADATA_VERSION_V2;
    predecessor.extend_from_slice(&encoded[lifetime_offset + 2 + lifetime_len..]);
    predecessor
}

pub(super) fn downgrade_blob_publication_for_test(encoded: &[u8], wrapper: u8) -> Vec<u8> {
    let payload_offset = match encoded.get(1).copied() {
        Some(lifecycle::PUBLICATION_STATE_LIVE_TAG) => 2,
        Some(lifecycle::PUBLICATION_STATE_RETIRED_TAG) => {
            match lifecycle::retired_publication_payload(encoded)
                .expect("retired publication payload")
            {
                Some((_, payload)) => encoded.len() - payload.len(),
                None => {
                    let mut compact = encoded.to_vec();
                    compact[0] = wrapper;
                    return compact;
                }
            }
        }
        _ => panic!("current publication state"),
    };
    let payload = downgrade_blob_metadata_to_v2_for_test(&encoded[payload_offset..]);
    let mut predecessor = encoded[..payload_offset].to_vec();
    predecessor[0] = wrapper;
    predecessor.extend_from_slice(&payload);
    predecessor
}

pub(super) fn downgrade_pending_sources_to_v2_for_test(write: &redb::WriteTransaction) {
    let rows = write
        .open_table(BLOB_PENDING_SOURCES)
        .expect("current pending sources")
        .iter()
        .expect("current pending rows")
        .map(|row| {
            let (key, value) = row.expect("current pending row");
            (key.value().to_vec(), value.value().to_vec())
        })
        .collect::<Vec<_>>();
    let mut table = write
        .open_table(BLOB_PENDING_SOURCES)
        .expect("rewrite pending predecessors");
    let mut removed_bytes = 0u64;
    for (key, encoded) in rows {
        assert_eq!(encoded.first().copied(), Some(PENDING_BLOB_SOURCE_VERSION));
        let metadata_length_offset = 1 + 8 + 2 * 32;
        let metadata_offset = metadata_length_offset + 4;
        let metadata_len = usize::try_from(u32::from_be_bytes(
            encoded[metadata_length_offset..metadata_offset]
                .try_into()
                .expect("pending metadata length"),
        ))
        .expect("pending metadata length fits usize");
        let metadata = downgrade_blob_metadata_to_v2_for_test(
            &encoded[metadata_offset..metadata_offset + metadata_len],
        );
        let mut predecessor = encoded[..metadata_length_offset].to_vec();
        predecessor[0] = PENDING_BLOB_SOURCE_VERSION_V2;
        predecessor.extend_from_slice(
            &u32::try_from(metadata.len())
                .expect("predecessor metadata length")
                .to_be_bytes(),
        );
        predecessor.extend_from_slice(&metadata);
        predecessor.extend_from_slice(&encoded[metadata_offset + metadata_len + 32..]);
        removed_bytes = removed_bytes
            .checked_add(
                u64::try_from(encoded.len() - predecessor.len())
                    .expect("pending predecessor byte delta fits u64"),
            )
            .expect("pending predecessor byte delta does not overflow");
        table
            .insert(key.as_slice(), predecessor.as_slice())
            .expect("write pending predecessor");
    }
    drop(table);
    if removed_bytes != 0 {
        let mut metadata = write
            .open_table(BLOB_NETWORK_METADATA)
            .expect("network metadata for pending predecessor");
        let staging_bytes = metadata
            .get(BLOB_NETWORK_STAGING_BYTES)
            .expect("read predecessor staging bytes")
            .expect("predecessor staging bytes exist")
            .value();
        metadata
            .insert(
                BLOB_NETWORK_STAGING_BYTES,
                staging_bytes
                    .checked_sub(removed_bytes)
                    .expect("pending predecessor staging bytes cover downgrade"),
            )
            .expect("update predecessor staging bytes");
    }
}

pub(super) fn downgrade_pressure_pending_roots_to_v3_for_test(write: &redb::WriteTransaction) {
    let rows = write
        .open_table(pressure::BLOB_PRESSURE_PENDING_ROOTS)
        .expect("current pressure pending roots")
        .iter()
        .expect("current pressure pending-root rows")
        .map(|row| {
            let (key, value) = row.expect("current pressure pending-root row");
            (key.value().to_vec(), value.value().to_vec())
        })
        .collect::<Vec<_>>();
    let mut table = write
        .open_table(pressure::BLOB_PRESSURE_PENDING_ROOTS)
        .expect("rewrite pressure-v3 pending roots");
    for (key, encoded) in rows {
        let root =
            pressure::decode_pending_root(&encoded).expect("decode current pressure pending root");
        let predecessor = pressure::encode_pending_root_for_generation(
            &root,
            pressure::PressurePendingRootEncodingGeneration::PressureV3,
        )
        .expect("encode pressure-v3 pending root");
        assert_eq!(encoded.len() - predecessor.len(), 32);
        table
            .insert(key.as_slice(), predecessor.as_slice())
            .expect("write pressure-v3 pending root");
    }
}

pub(super) fn downgrade_blob_policy_to_v4_for_test(path: &Path) {
    let database = Database::open(path).expect("raw Blob policy-v4 database");
    let write = database.begin_write().expect("raw Blob policy-v4 write");
    pressure::downgrade_pressure_v5_to_v4_for_test(&write).expect("downgrade pressure-v5 to v4");
    lifecycle::downgrade_lifecycle_v5_to_v4_for_test(&write).expect("downgrade lifecycle-v5 to v4");
    write.commit().expect("commit Blob policy-v4 predecessor");
}

pub(super) fn strip_blob_lifecycle_schema_for_test(path: &Path) {
    let database = Database::open(path).expect("raw lifecycle predecessor database");
    let write = database
        .begin_write()
        .expect("raw lifecycle predecessor write");
    if write
        .list_tables()
        .expect("predecessor pressure table names")
        .any(|table| table.name() == pressure::BLOB_PRESSURE_REANCHOR_CURSORS.name())
    {
        lifecycle::TEST_BLOB_LIFECYCLE_MIGRATION_DISABLED.set(true);
        let downgrade = pressure::downgrade_pressure_v5_to_v4_for_test(&write);
        lifecycle::TEST_BLOB_LIFECYCLE_MIGRATION_DISABLED.set(false);
        downgrade.expect("downgrade pressure before stripping lifecycle");
    }
    let existing = write
        .list_tables()
        .expect("predecessor table names")
        .map(|table| table.name().to_owned())
        .collect::<BTreeSet<_>>();
    if existing.contains(lifecycle::BLOB_LIFECYCLE_METADATA.name()) {
        write
            .delete_table(lifecycle::BLOB_LIFECYCLE_METADATA)
            .expect("delete lifecycle metadata");
    }
    if existing.contains(lifecycle::BLOB_VARIANT_REFERENCES.name()) {
        write
            .delete_table(lifecycle::BLOB_VARIANT_REFERENCES)
            .expect("delete lifecycle references");
    }
    if existing.contains(lifecycle::BLOB_LINEAGE_FENCES.name()) {
        write
            .delete_table(lifecycle::BLOB_LINEAGE_FENCES)
            .expect("delete lifecycle lineage fences");
    }
    if existing.contains(lifecycle::BLOB_REPLAY_FENCES.name()) {
        write
            .delete_table(lifecycle::BLOB_REPLAY_FENCES)
            .expect("delete lifecycle replay fences");
    }
    if existing.contains(lifecycle::BLOB_MAINTENANCE_CURSORS.name()) {
        write
            .delete_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
            .expect("delete lifecycle cursors");
    }
    if existing.contains(lifecycle::BLOB_TTL_DEADLINES.name()) {
        write
            .delete_table(lifecycle::BLOB_TTL_DEADLINES)
            .expect("delete lifecycle TTL deadlines");
    }
    if existing.contains(lifecycle::BLOB_TTL_EXPIRY_CURSORS.name()) {
        write
            .delete_table(lifecycle::BLOB_TTL_EXPIRY_CURSORS)
            .expect("delete lifecycle TTL cursors");
    }
    if existing.contains(lifecycle::BLOB_OPERATION_OWNERS.name()) {
        write
            .delete_table(lifecycle::BLOB_OPERATION_OWNERS)
            .expect("delete lifecycle operation owners");
    }
    if existing.contains(lifecycle::BLOB_DELIVERY_OWNERS.name()) {
        write
            .delete_table(lifecycle::BLOB_DELIVERY_OWNERS)
            .expect("delete lifecycle delivery owners");
    }
    if existing.contains(lifecycle::BLOB_RETENTION_DEADLINES.name()) {
        write
            .delete_table(lifecycle::BLOB_RETENTION_DEADLINES)
            .expect("delete lifecycle retention deadlines");
    }
    if existing.contains(lifecycle::BLOB_RETIREMENT_RESOLVERS.name()) {
        write
            .delete_table(lifecycle::BLOB_RETIREMENT_RESOLVERS)
            .expect("delete lifecycle retirement resolvers");
    }

    let publications = write
        .open_table(BLOB_PUBLICATIONS)
        .expect("predecessor publications");
    let publication_rows = publications
        .iter()
        .expect("predecessor publication rows")
        .map(|row| {
            let (key, value) = row.expect("predecessor publication row");
            (key.value().to_vec(), value.value().to_vec())
        })
        .collect::<Vec<_>>();
    drop(publications);
    let mut publications = write
        .open_table(BLOB_PUBLICATIONS)
        .expect("rewrite predecessor publications");
    for (key, value) in publication_rows {
        if value.first().copied() == Some(BLOB_METADATA_VERSION) {
            let predecessor = downgrade_blob_metadata_to_v2_for_test(&value);
            publications
                .insert(key.as_slice(), predecessor.as_slice())
                .expect("downgrade raw predecessor publication");
        } else if value.len() >= 3
            && matches!(value[0], 3..=5)
            && value[1] == 1
            && matches!(value[2], 1..=3)
        {
            let predecessor = downgrade_blob_metadata_to_v2_for_test(&value[2..]);
            publications
                .insert(key.as_slice(), predecessor.as_slice())
                .expect("unwrap predecessor publication");
        }
    }
    drop(publications);

    let operations = write
        .open_table(BLOB_OPERATIONS)
        .expect("predecessor operations");
    let operation_rows = operations
        .iter()
        .expect("predecessor operation rows")
        .map(|row| {
            let (key, value) = row.expect("predecessor operation row");
            (key.value().to_vec(), value.value().to_vec())
        })
        .collect::<Vec<_>>();
    drop(operations);
    let mut operations = write
        .open_table(BLOB_OPERATIONS)
        .expect("rewrite predecessor operations");
    for (key, value) in operation_rows {
        if value.len() >= 3 && value[0] == 2 && value[1] == 1 && value[2] == 1 {
            operations
                .insert(key.as_slice(), &value[2..])
                .expect("unwrap predecessor operation");
        }
    }
    drop(operations);
    downgrade_pending_sources_to_v2_for_test(&write);
    downgrade_pressure_pending_roots_to_v3_for_test(&write);
    write
        .open_table(pressure::BLOB_PRESSURE_METADATA)
        .expect("predecessor pressure metadata")
        .insert(
            pressure::PRESSURE_SCHEMA_VERSION_FIELD,
            pressure::PREVIOUS_PRESSURE_SCHEMA_VERSION,
        )
        .expect("downgrade predecessor pressure schema");
    write.commit().expect("commit lifecycle predecessor");
}

pub(super) fn downgrade_blob_lifecycle_to_v3_for_test(path: &Path) {
    downgrade_blob_policy_to_v4_for_test(path);
    let database = Database::open(path).expect("raw lifecycle-v3 database");
    let write = database.begin_write().expect("raw lifecycle-v3 write");
    let rows = write
        .open_table(BLOB_PUBLICATIONS)
        .expect("current publications")
        .iter()
        .expect("current publication rows")
        .map(|row| {
            let (key, value) = row.expect("current publication row");
            (key.value().to_vec(), value.value().to_vec())
        })
        .collect::<Vec<_>>();
    {
        let mut publications = write
            .open_table(BLOB_PUBLICATIONS)
            .expect("rewrite lifecycle-v3 publications");
        for (key, value) in rows {
            let predecessor = downgrade_blob_publication_for_test(
                &value,
                lifecycle::PREDECESSOR_PUBLICATION_RECORD_VERSION,
            );
            publications
                .insert(key.as_slice(), predecessor.as_slice())
                .expect("write lifecycle-v3 publication");
        }
    }
    downgrade_pending_sources_to_v2_for_test(&write);
    downgrade_pressure_pending_roots_to_v3_for_test(&write);
    write
        .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
        .expect("lifecycle-v3 metadata")
        .insert("schema_version", 3)
        .expect("lifecycle-v3 version");
    write
        .open_table(pressure::BLOB_PRESSURE_METADATA)
        .expect("pressure-v3 metadata")
        .insert(
            pressure::PRESSURE_SCHEMA_VERSION_FIELD,
            pressure::PREVIOUS_PRESSURE_SCHEMA_VERSION,
        )
        .expect("pressure-v3 version");
    write.commit().expect("commit lifecycle-v3 predecessor");
}

pub(super) fn downgrade_blob_lifecycle_to_v2_for_test(path: &Path) {
    downgrade_blob_policy_to_v4_for_test(path);
    let database = Database::open(path).expect("raw lifecycle-v2 database");
    let write = database.begin_write().expect("raw lifecycle-v2 write");
    let deadline_rows = write
        .open_table(lifecycle::BLOB_RETENTION_DEADLINES)
        .expect("lifecycle-v3 deadlines")
        .iter()
        .expect("lifecycle-v3 deadline rows")
        .map(|row| {
            let (key, value) = row.expect("lifecycle-v3 deadline row");
            let key: [u8; 57] = key.value().try_into().expect("lifecycle-v3 deadline key");
            assert!(matches!(key[16], 1 | 2));
            assert!(value.value().is_empty());
            let mut predecessor = [0u8; 57];
            predecessor[..16].copy_from_slice(&key[..16]);
            predecessor[16..24].copy_from_slice(&key[17..25]);
            predecessor[24] = key[16];
            predecessor[25..].copy_from_slice(&key[25..]);
            (key, predecessor)
        })
        .collect::<Vec<_>>();
    {
        let mut deadlines = write
            .open_table(lifecycle::BLOB_RETENTION_DEADLINES)
            .expect("rewrite lifecycle-v2 deadlines");
        for (current, predecessor) in deadline_rows {
            deadlines
                .remove(current.as_slice())
                .expect("remove lifecycle-v3 deadline");
            deadlines
                .insert(predecessor.as_slice(), &[][..])
                .expect("insert lifecycle-v2 deadline");
        }
    }
    let publications = write
        .open_table(BLOB_PUBLICATIONS)
        .expect("current publications")
        .iter()
        .expect("current publication rows")
        .map(|row| {
            let (key, value) = row.expect("current publication row");
            (key.value().to_vec(), value.value().to_vec())
        })
        .collect::<Vec<_>>();
    {
        let mut table = write
            .open_table(BLOB_PUBLICATIONS)
            .expect("rewrite lifecycle-v2 publications");
        for (key, value) in publications {
            let predecessor = downgrade_blob_publication_for_test(
                &value,
                lifecycle::PREDECESSOR_PUBLICATION_RECORD_VERSION,
            );
            table
                .insert(key.as_slice(), predecessor.as_slice())
                .expect("write lifecycle-v2 publication");
        }
    }
    downgrade_pending_sources_to_v2_for_test(&write);
    downgrade_pressure_pending_roots_to_v3_for_test(&write);
    write
        .delete_table(lifecycle::BLOB_RETIREMENT_RESOLVERS)
        .expect("delete lifecycle-v3 retirement resolvers");
    {
        let mut metadata = write
            .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
            .expect("lifecycle-v2 metadata");
        metadata
            .insert("schema_version", 2)
            .expect("lifecycle-v2 version");
        metadata
            .remove("retirement_resolver_rows")
            .expect("remove lifecycle-v3 resolver counter");
    }
    write
        .open_table(pressure::BLOB_PRESSURE_METADATA)
        .expect("lifecycle-v2 pressure metadata")
        .insert(
            pressure::PRESSURE_SCHEMA_VERSION_FIELD,
            pressure::PREVIOUS_PRESSURE_SCHEMA_VERSION,
        )
        .expect("lifecycle-v2 pressure schema");
    write.commit().expect("commit lifecycle-v2 predecessor");
}

pub(super) fn commit_blob_proof(
    store: &Store,
    services: &BlobServices,
    proof: &BlobProof,
    operation_bytes: &[u8],
) -> (BlobOnceOutcome, BlobOperationKey, BlobPublicationIntent) {
    let operation = BlobOperationKey::new(operation_bytes.to_vec()).expect("operation key");
    let intent = BlobPublicationIntent::new(
        services.publisher.identity(),
        blob_topic(),
        blob_scope(),
        proof.blob.header().priority,
        proof.blob.blob_id(),
    )
    .expect("Blob intent");
    let request = BlobOperationRequest::new(&operation, &intent);
    let outcome = store
        .commit_reserved_blob_once_with_policy(
            &proof.policy,
            &request,
            &proof.reservation,
            &proof.blob,
            &proof.sealed,
            &proof.completion,
        )
        .expect("commit Blob proof");
    (outcome, operation, intent)
}

#[derive(Clone, Copy)]
pub(super) enum BlobCausalPointCorruption {
    ConflictingAcceptedDot,
    LaggingPublisherHighWater,
    MissingFrontier,
}

pub(super) fn corrupt_blob_causal_point(
    store: &Store,
    blob: &StoredBlob,
    corruption: BlobCausalPointCorruption,
) {
    let dot = blob.header.stamp.dot;
    let write = store
        .database
        .begin_write()
        .expect("causal point corruption transaction");
    match corruption {
        BlobCausalPointCorruption::ConflictingAcceptedDot => {
            let conflicting = [0xa7; 32];
            assert_ne!(conflicting, *blob.semantic_id.as_bytes());
            write
                .open_table(ACCEPTED_DOTS)
                .expect("accepted-dot table")
                .insert(accepted_dot_key(dot).as_slice(), conflicting.as_slice())
                .expect("conflict accepted dot");
        }
        BlobCausalPointCorruption::LaggingPublisherHighWater => {
            assert_ne!(dot.counter, 0);
            write
                .open_table(PUBLISHER_HIGH_WATER)
                .expect("publisher high-water table")
                .insert(dot.publisher.as_slice(), dot.counter - 1)
                .expect("lag publisher high-water");
        }
        BlobCausalPointCorruption::MissingFrontier => {
            let key = causal_frontier_key(&blob.header.topic, &blob.header.scope, dot.publisher)
                .expect("causal frontier key");
            write
                .open_table(CAUSAL_FRONTIER)
                .expect("causal frontier table")
                .remove(key.as_slice())
                .expect("remove causal frontier")
                .expect("causal frontier row");
        }
    }
    write.commit().expect("commit causal point corruption");
}

pub(super) fn depot_file_snapshot(root: &Path) -> BTreeMap<PathBuf, (u8, Vec<u8>)> {
    const DIRECTORY: u8 = 1;
    const FILE: u8 = 2;
    const SYMLINK: u8 = 3;
    const OTHER: u8 = 4;

    fn visit(base: &Path, current: &Path, output: &mut BTreeMap<PathBuf, (u8, Vec<u8>)>) {
        for entry in std::fs::read_dir(current).expect("read depot snapshot") {
            let entry = entry.expect("depot snapshot entry");
            let path = entry.path();
            let relative = path
                .strip_prefix(base)
                .expect("depot snapshot relative path")
                .to_path_buf();
            let file_type = entry.file_type().expect("depot snapshot type");
            if file_type.is_dir() {
                output.insert(relative, (DIRECTORY, Vec::new()));
                visit(base, &path, output);
            } else if file_type.is_file() {
                output.insert(
                    relative,
                    (FILE, std::fs::read(path).expect("depot snapshot bytes")),
                );
            } else if file_type.is_symlink() {
                output.insert(
                    relative,
                    (
                        SYMLINK,
                        std::fs::read_link(&path)
                            .expect("depot snapshot symlink target")
                            .as_os_str()
                            .as_encoded_bytes()
                            .to_vec(),
                    ),
                );
            } else {
                output.insert(relative, (OTHER, Vec::new()));
            }
        }
    }

    let mut output = BTreeMap::new();
    if root.exists() {
        output.insert(PathBuf::from("."), (DIRECTORY, Vec::new()));
        visit(root, root, &mut output);
    }
    output
}

pub(super) struct RetiredStoreFixture {
    pub(super) transfer: BlobTransferId,
    pub(super) operation_storage_key: Vec<u8>,
    pub(super) operation_digest: [u8; 32],
    pub(super) retirement_reason: lifecycle::RetirementReason,
    pub(super) intent_digest: [u8; 32],
    pub(super) publication_deadline: CustodySample,
    pub(super) operation_deadline: CustodySample,
    pub(super) replay_key: [u8; 40],
}

pub(super) fn seed_retired_store_fixture(
    root: &BlobTestRoot,
    services: &mut BlobServices,
) -> RetiredStoreFixture {
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("initialize retired-row store");
    let plaintext = b"canonical production retired-row fixture".to_vec();
    let prepared = prepared_blob(&plaintext);
    let (stored, operation, _) = publish_blob(
        &store,
        services,
        &prepared,
        &plaintext,
        1,
        b"retired-store-operation",
    );
    let transfer = stored.transfer_id;
    let operation_storage_key = blob_operation_owner_key(&BlobOperationOwner::new(
        stored.header.stamp.dot.publisher,
        operation.clone(),
    ))
    .expect("retired operation owner key");
    let operation_digest: [u8; 32] = Sha256::digest(&operation_storage_key).into();
    let clock_id = [0x82; 16];
    let sample = CustodySample {
        clock_id,
        tick_ms: 100,
    };
    let write = store
        .database
        .begin_write()
        .expect("fixture revocation write");
    let encoded =
        encode_revocation_index(services.authority, 1, ControlTransferId::new([0x81; 32]));
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("fixture revocations")
        .insert(services.publisher.identity().as_slice(), encoded.as_slice())
        .expect("revoke fixture publisher");
    write.commit().expect("commit fixture revocation");
    drive_maintenance_class_until(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
        Some(sample),
        |store| {
            let read = store.database.begin_read().expect("fixture progress read");
            let publication = read
                .open_table(BLOB_PUBLICATIONS)
                .expect("fixture progress publications")
                .get(transfer.as_bytes().as_slice())
                .expect("read fixture progress publication")
                .expect("fixture progress publication exists")
                .value()
                .to_vec();
            lifecycle::publication_retirement(&publication)
                .expect("decode fixture progress publication")
                .is_some()
        },
    )
    .expect("retire canonical fixture publication");
    let read = store.database.begin_read().expect("retired fixture read");
    let publication = read
        .open_table(BLOB_PUBLICATIONS)
        .expect("fixture publications")
        .get(transfer.as_bytes().as_slice())
        .expect("read fixture publication")
        .expect("fixture publication exists")
        .value()
        .to_vec();
    let operation_record = read
        .open_table(BLOB_OPERATIONS)
        .expect("fixture operations")
        .get(operation_storage_key.as_slice())
        .expect("read fixture operation")
        .expect("fixture operation exists")
        .value()
        .to_vec();
    drop(read);
    let (retirement_reason, _, publication_age) = lifecycle::publication_retirement(&publication)
        .expect("decode publication retirement")
        .expect("publication is retired");
    let (operation_reason, _, retired_operation_digest, intent_digest, operation_age) =
        lifecycle::operation_retirement(&operation_record)
            .expect("decode operation retirement")
            .expect("operation is retired");
    assert_eq!(operation_reason, retirement_reason);
    assert_eq!(retired_operation_digest, operation_digest);
    let publication_deadline = publication_age
        .project(Some(sample))
        .expect("project publication deadline")
        .deadline
        .expect("publication deadline");
    let operation_deadline = operation_age
        .project(Some(sample))
        .expect("project operation deadline")
        .deadline
        .expect("operation deadline");
    let write = store
        .database
        .begin_write()
        .expect("remove fixture revocation");
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("fixture revocations")
        .remove(services.publisher.identity().as_slice())
        .expect("remove fixture revocation");
    write.commit().expect("commit fixture revocation removal");
    drop(store);

    RetiredStoreFixture {
        transfer,
        operation_storage_key,
        operation_digest,
        retirement_reason,
        intent_digest,
        publication_deadline,
        operation_deadline,
        replay_key: accepted_dot_key(stored.header.stamp.dot),
    }
}

pub(super) fn all_blob_subscription_candidates_deliverable(
    plan: &BlobSubscriptionPollPlan,
) -> BlobSubscriptionPollSelection {
    BlobSubscriptionPollSelection {
        deliverable: plan
            .candidates()
            .iter()
            .map(|candidate| candidate.projection().semantic_id)
            .collect(),
        inactive: Vec::new(),
    }
}

pub(super) fn install_unreferenced_variant(
    store: &Store,
    services: &BlobServices,
    plaintext: &[u8],
    epoch: u64,
    finalized: bool,
) -> BlobVariantId {
    let prepared = prepared_blob(plaintext);
    let depot = store.blob_depot().expect("maintenance test depot");
    let mut service = services
        .publisher
        .blob_service_with_store(&blob_scope(), &blob_topic(), epoch, depot)
        .expect("maintenance test Blob service");
    let manifest = service
        .install_prepared(&prepared)
        .expect("install maintenance test import");
    let variant = BlobVariantId::for_content(
        manifest.id(),
        manifest.content_group(),
        manifest.content_epoch(),
    );
    if finalized {
        let progress = service
            .encrypt_some(&mut Cursor::new(plaintext), &manifest, u64::MAX)
            .expect("encrypt maintenance test import");
        assert!(progress.complete);
        service
            .finish_manifest(&manifest)
            .expect("finalize maintenance test import");
    }
    variant
}

pub(super) fn stage_pending_source_for_maintenance(
    source: &Store,
    target: &Store,
    services: &mut BlobServices,
    plaintext: &[u8],
    epoch: u64,
    with_prefix: bool,
) -> BlobTransferId {
    let prepared = prepared_blob(plaintext);
    let proof = prepare_blob_proof(source, services, &prepared, plaintext, epoch);
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("maintenance pending plan");
    let transfer = BlobTransferId::new(proof.blob.envelope_id());
    let policy = target
        .control_policy_snapshot()
        .expect("maintenance target policy");
    assert_eq!(
        target
            .stage_verified_blob_source_with_policy(&policy, &proof.blob, &proof.sealed, &plan,)
            .expect("stage maintenance pending source"),
        BlobSourceStageOutcome::Inserted
    );
    if with_prefix {
        let mut source_depot = source.blob_depot().expect("maintenance source depot");
        CoreBlobStore::begin_blob_with_lineage(
            &mut source_depot,
            plan.manifest(),
            plan.physical_lineage(),
        )
        .expect("activate maintenance source plan");
        let carrier = plan
            .build_carrier(&mut source_depot, 0)
            .expect("build maintenance carrier");
        let object = BlobCarrierObjectId::new(carrier.object_id().wire_bytes())
            .expect("typed maintenance carrier");
        let total_len = u64::try_from(carrier.bytes().len()).expect("carrier length");
        let first = carrier
            .bytes()
            .chunks(MAX_BLOB_NETWORK_RANGE_BYTES)
            .next()
            .expect("nonempty carrier");
        target
            .append_blob_carrier_prefix_with_policy(&policy, transfer, object, total_len, 0, first)
            .expect("append maintenance carrier prefix");
    }
    transfer
}

pub(super) fn maintenance_budget(rows: u64) -> lifecycle::BlobMaintenanceBudget {
    lifecycle::BlobMaintenanceBudget::new(rows, 1, 2 * 1024 * 1024)
        .expect("nonzero maintenance budget")
}

pub(super) fn maintenance_cursor_value(position: Option<&[u8]>) -> Vec<u8> {
    let mut value = vec![1, u8::from(position.is_some())];
    if let Some(position) = position {
        value.extend_from_slice(position);
    }
    value
}

pub(super) fn set_maintenance_next_class(store: &Store, class: lifecycle::BlobMaintenanceClass) {
    let write = store
        .database
        .begin_write()
        .expect("maintenance next-class transaction");
    write
        .open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
        .expect("maintenance cursors")
        .insert(0, [1, class.cursor_key()].as_slice())
        .expect("set maintenance next class");
    write.commit().expect("commit maintenance next class");
}

pub(super) fn drive_maintenance_class_until(
    store: &Store,
    class: lifecycle::BlobMaintenanceClass,
    first_sample: Option<CustodySample>,
    mut complete: impl FnMut(&Store) -> bool,
) -> Result<BlobMaintenanceProgress, StoreError> {
    // A new continuity generation is one bounded synchronization unit,
    // followed by bounded fenced reanchor units for the roots captured by
    // that pass before the selected expiry/invalidation unit. Keep the
    // fixture honest about that dispatcher contract instead of assuming
    // one call performs them all.
    let root_count = {
        let read = store
            .database
            .begin_read()
            .expect("maintenance driver root-count read");
        read.open_table(pressure::BLOB_PRESSURE_PUBLICATION_ROOTS)
            .expect("maintenance driver publication roots")
            .len()
            .expect("maintenance driver publication-root count")
            .checked_add(
                read.open_table(pressure::BLOB_PRESSURE_PENDING_ROOTS)
                    .expect("maintenance driver pending roots")
                    .len()
                    .expect("maintenance driver pending-root count"),
            )
            .expect("maintenance driver root count")
    };
    // One generation-sync unit, at most one unit per captured root, two
    // pressure phase-completion units, two TTL phase-completion units,
    // and the intended class unit.
    let max_turns = root_count
        .checked_add(6)
        .expect("maintenance driver turn bound");
    let mut sample = first_sample;
    for _ in 0..max_turns {
        set_maintenance_next_class(store, class);
        let progress =
            store.run_blob_maintenance_turn_with_sample(maintenance_budget(128), sample.take())?;
        if complete(store) {
            return Ok(progress);
        }
    }
    panic!(
        "maintenance fixture did not reach its intended bounded unit in {max_turns} turns; policy state: {:?}",
        blob_policy_maintenance_state_for_test(store)
    );
}

fn blob_policy_maintenance_state_for_test(store: &Store) -> (bool, bool, bool) {
    let write = store
        .database
        .begin_write()
        .expect("maintenance policy-ready transaction");
    let sync_needed = plan_blob_policy_generation_sync_write(&write)
        .expect("maintenance policy sync plan")
        .needed();
    let pressure_ready =
        pressure::pressure_ready_write(&write).expect("maintenance pressure readiness");
    let ttl_turn_pending = if sync_needed {
        true
    } else {
        custody::lower_bound_continuity_write(&write)
            .expect("maintenance continuity")
            .is_some_and(|continuity| {
                lifecycle::plan_ttl_expiry_turn_write(
                    &write,
                    continuity.generation,
                    continuity.sample,
                )
                .expect("maintenance TTL expiry plan")
                .is_some()
            })
    };
    drop(write);
    (sync_needed, pressure_ready, ttl_turn_pending)
}

fn blob_policy_ready_for_maintenance_test(store: &Store) -> bool {
    blob_policy_maintenance_state_for_test(store) == (false, true, false)
}

pub(super) fn synchronize_blob_policy_for_maintenance_test(store: &Store) {
    if blob_policy_ready_for_maintenance_test(store) {
        return;
    }
    drive_maintenance_class_until(
        store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
        None,
        blob_policy_ready_for_maintenance_test,
    )
    .expect("synchronize Blob policy before maintenance fixture");
}

pub(super) fn retired_publication_age_for_test(
    store: &Store,
    transfer: BlobTransferId,
) -> Option<lifecycle::RetirementAge> {
    let read = store
        .database
        .begin_read()
        .expect("retired publication read");
    let encoded = read
        .open_table(BLOB_PUBLICATIONS)
        .expect("retired publications")
        .get(transfer.as_bytes().as_slice())
        .expect("retired publication lookup")?
        .value()
        .to_vec();
    lifecycle::publication_retirement(&encoded)
        .expect("decode retired publication")
        .map(|(_, _, age)| age)
}

pub(super) fn set_maintenance_cursor(
    store: &Store,
    class: lifecycle::BlobMaintenanceClass,
    position: Option<&[u8]>,
) {
    let write = store
        .database
        .begin_write()
        .expect("maintenance cursor transaction");
    let mut cursors = write
        .open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
        .expect("maintenance cursors");
    cursors
        .insert(0, [1, class.cursor_key()].as_slice())
        .expect("set maintenance next class");
    cursors
        .insert(
            class.cursor_key(),
            maintenance_cursor_value(position).as_slice(),
        )
        .expect("set maintenance class cursor");
    drop(cursors);
    write.commit().expect("commit maintenance cursor");
}

pub(super) fn deletion_manifest_for_test(
    store: &Store,
    variant: BlobVariantId,
) -> deletion::BlobDeletionManifest {
    let read = store.database.begin_read().expect("read deletion manifest");
    deletion::inspect_blob_deletion_read(&read, Some(store.blob_depot_owner_binding))
        .expect("audit deletion manifest")
        .manifests
        .get(&variant)
        .cloned()
        .expect("exact deletion manifest")
}

pub(super) fn run_physical_deletion_turn(store: &Store) -> BlobMaintenanceProgress {
    set_maintenance_next_class(
        store,
        lifecycle::BlobMaintenanceClass::ManifestBackedPhysicalDeletion,
    );
    store
        .run_blob_maintenance_turn(maintenance_budget(64))
        .expect("physical deletion maintenance turn")
}

pub(super) fn run_physical_deletion_turn_result(
    store: &Store,
) -> Result<BlobMaintenanceProgress, StoreError> {
    set_maintenance_next_class(
        store,
        lifecycle::BlobMaintenanceClass::ManifestBackedPhysicalDeletion,
    );
    store.run_blob_maintenance_turn(maintenance_budget(64))
}

pub(super) fn blob_maintenance_cursor_rows(store: &Store) -> Vec<(u8, Vec<u8>)> {
    let read = store
        .database
        .begin_read()
        .expect("read maintenance cursors");
    read.open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
        .expect("maintenance cursors")
        .iter()
        .expect("maintenance cursor rows")
        .map(|row| {
            let (key, value) = row.expect("maintenance cursor row");
            (key.value(), value.value().to_vec())
        })
        .collect()
}

pub(super) fn blob_complete_logical_digest(store: &Store) -> [u8; 32] {
    blob_complete_logical_digest_for_test(store, false, false)
}
