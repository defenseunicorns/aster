// Clean Room — Privileged
// Initial design: frozen contract and production-only interfaces.
// Persisted-schema fixtures do not exercise network signature verification.

use super::*;
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const MISSION: NodeId = [0x63; 32];
const PUBLISHER: NodeId = [0x29; 32];
const CHILD_ROOT: &str = "ASTER_INDEPENDENT_PROVENANCE_CHILD_ROOT";
const CHILD_OLD: &str = "ASTER_INDEPENDENT_PROVENANCE_CHILD_OLD";
const LIMIT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RowKind {
    Pending,
    Live,
    Retired,
}

impl RowKind {
    fn id(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Live => "live",
            Self::Retired => "retired",
        }
    }

    fn table(self) -> TableDefinition<'static, &'static [u8], &'static [u8]> {
        match self {
            Self::Pending => BLOB_PENDING_SOURCES,
            Self::Live | Self::Retired => BLOB_PUBLICATIONS,
        }
    }
}

struct OwnedCase(PathBuf);

impl OwnedCase {
    fn new(id: &str) -> Self {
        let parent =
            std::env::var_os("TMPDIR").expect("TMPDIR must name the configured scratch root");
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).unwrap();
        let nonce = nonce.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let root = PathBuf::from(parent).join(format!("aster-independent-{id}-{nonce}"));
        private_directory(&root);
        Self(root)
    }

    fn database(&self) -> PathBuf {
        self.0.join("store.redb")
    }
}

impl Drop for OwnedCase {
    fn drop(&mut self) {
        // This exact child was created by this instance. Never remove its parent.
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn private_directory(path: &Path) {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).unwrap();
}

fn private_file(path: &Path, contents: &[u8]) {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).unwrap();
    file.write_all(contents).unwrap();
    file.sync_all().unwrap();
}

// Names, directory presence and exact file contents, not inode/mtime claims.
fn image(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn visit(root: &Path, dir: &Path, output: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            assert!(!kind.is_symlink());
            let relative = path.strip_prefix(root).unwrap().to_path_buf();
            if kind.is_dir() {
                output.insert(relative, None);
                visit(root, &path, output);
            } else {
                assert!(kind.is_file());
                output.insert(relative, Some(fs::read(path).unwrap()));
            }
        }
    }
    let mut output = BTreeMap::new();
    visit(root, root, &mut output);
    output
}

fn schema_rejected<T>(result: Result<T, StoreError>) {
    assert!(matches!(
        result,
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(_)))
    ));
}

fn same_image(root: &Path, before: &BTreeMap<PathBuf, Option<Vec<u8>>>) {
    // Do not print synthetic secret buffers if preservation fails.
    assert!(image(root) == *before);
}

fn sample() -> aster_mesh::CustodySample {
    aster_mesh::CustodySample {
        clock_id: [0x47; 16],
        tick_ms: 53,
    }
}

fn network_lifetime(age: custody::LowerBoundAgeCheckpoint) -> BlobLifetime {
    BlobLifetime::Finite {
        ttl_ms: 60_000,
        age,
        provenance: BlobFiniteProvenance::NetworkV1 {
            semantic_version: 9,
            profile_id: 5,
        },
    }
}

fn domain_hash(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update((domain.len() as u64).to_be_bytes());
    hash.update(domain);
    hash.update(bytes);
    hash.finalize().into()
}

// Complete canonical empty-content import. There is no fake verified crypto
// capability: this fixture exercises persisted-schema admission, not signature
// verification. The core content preparer establishes the empty Blob identity;
// full Store inspection checks the canonical manifest digest through the pending
// plan before promotion, and again accepts each final fixture before corruption.
fn empty_import(
    blob: BlobId,
    variant: BlobVariantId,
    group: [u8; 32],
    lineage: [u8; 32],
    manifest_digest: [u8; 32],
    schema: &[u8],
) -> Vec<u8> {
    let mut bytes = vec![2]; // Current depot import representation.
    bytes.extend_from_slice(variant.as_bytes());
    bytes.extend_from_slice(blob.as_bytes());
    bytes.extend_from_slice(&group);
    bytes.extend_from_slice(&1u64.to_be_bytes()); // Epoch.
    bytes.extend_from_slice(&0u64.to_be_bytes()); // Empty content.
    bytes.extend_from_slice(&SELECTED_BLOB_CHUNK_SIZE.to_be_bytes());
    bytes.extend_from_slice(&0u64.to_be_bytes());
    bytes.extend_from_slice(&Sha256::digest([]));
    bytes.push(1);
    bytes.extend_from_slice(&lineage);
    bytes.push(1);
    bytes.extend_from_slice(&manifest_digest);
    bytes.extend_from_slice(&u16::MAX.to_be_bytes()); // No media type.
    bytes.extend_from_slice(&u16::try_from(schema.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(schema);
    bytes
}

fn empty_manifest(blob: BlobId, group: [u8; 32], schema: &[u8]) -> Vec<u8> {
    let mut bytes = b"ASTRBM01".to_vec();
    for value in [1u16, 1, 1] {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    bytes.extend_from_slice(blob.as_bytes());
    bytes.extend_from_slice(&0u64.to_be_bytes());
    bytes.extend_from_slice(&SELECTED_BLOB_CHUNK_SIZE.to_be_bytes());
    bytes.extend_from_slice(&0u64.to_be_bytes());
    bytes.extend_from_slice(&group);
    bytes.extend_from_slice(&1u64.to_be_bytes());
    bytes.push(0); // No media type.
    bytes.extend_from_slice(&u16::try_from(schema.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(schema);
    bytes.extend_from_slice(&Sha256::digest([]));
    bytes
}

fn seed_current(case: &OwnedCase, kind: RowKind) -> BlobTransferId {
    let store = Store::open_for_mission(case.database(), MISSION).unwrap();
    // Establish the actual production owner marker, including exact backing binding.
    drop(BlobDepot::open_network_mutation(&store, true).unwrap());
    let schema = format!("independent-admission/{}", kind.id()).into_bytes();
    let prepared_content = aster_mesh::prepare_blob(
        &mut Cursor::new(Vec::<u8>::new()),
        SELECTED_BLOB_CHUNK_SIZE,
        aster_mesh::BlobMetadata::new(None, schema.clone()).unwrap(),
    )
    .unwrap();
    let blob_id = prepared_content.id();
    let group = [0x71; 32];
    let route_lineage = [0x35; 32];
    let physical_lineage = [0x59; 32];
    let variant_id = BlobVariantId::for_content(blob_id, &group, 1);
    let manifest = empty_manifest(blob_id, group, &schema);
    let manifest_digest = domain_hash(b"aster/blob-manifest/v1", &manifest);
    let mut route_input = 1u16.to_be_bytes().to_vec();
    route_input.extend_from_slice(blob_id.as_bytes());
    route_input.extend_from_slice(&0u64.to_be_bytes());
    let route = BlobRouteCommitment::from_parts(
        blob_id,
        0,
        domain_hash(b"aster/blob-route-empty/v1", &route_input),
    )
    .unwrap();
    // Opaque exact source bytes: schema admission verifies their hash/binding,
    // not a signature. No network-authority constructor is bypassed or exposed.
    let sealed = format!("independent exact source / {}", kind.id()).into_bytes();
    let transfer_id = BlobTransferId::new(Sha256::digest(&sealed).into());
    let semantic_id = BlobSemanticId::new(domain_hash(b"independent/publication", &sealed));
    let topic = Topic::new("independent-admission").unwrap();
    let scope = Scope::new("independent-scope").unwrap();
    let policy = store.control_policy_snapshot().unwrap();
    let reservation = store
        .reserve_blob_with_lifetime_policy(&policy, PUBLISHER, &topic, &scope, Some(60_000))
        .unwrap();
    let header = reservation
        .header(Priority::Routine, route, manifest.len() as u64, 1)
        .unwrap();
    let write = store.database.begin_write().unwrap();
    let continuity = custody::observe_continuity_write(&write, sample()).unwrap();
    synchronize_blob_policy_generation_write(&write).unwrap();
    let lifetime = network_lifetime(custody::LowerBoundAgeCheckpoint {
        cumulative_age_ms: 17,
        checkpoint: Some(continuity.sample()),
        continuity_generation: continuity.generation(),
        continuity_lost: false,
    });
    let metadata = BlobMetadata {
        transfer_id,
        semantic_id,
        blob_id,
        variant_id,
        manifest_digest,
        route_lineage: Some(route_lineage),
        physical_lineage: Some(physical_lineage),
        lifetime,
        header: header.clone(),
    };
    let import = empty_import(
        blob_id,
        variant_id,
        group,
        physical_lineage,
        manifest_digest,
        &schema,
    );
    write
        .open_table(BLOB_IMPORTS)
        .unwrap()
        .insert(variant_id.as_bytes().as_slice(), import.as_slice())
        .unwrap();
    write
        .open_table(BLOB_DEPOT_METADATA)
        .unwrap()
        .insert(DEPOT_VARIANT_COUNT, 1u64)
        .unwrap();
    let owner_binding = depot::require_depot_owner_binding_write(
        &write,
        &store.path,
        store.backing_identity,
        store.blob_depot_owner_token,
    )
    .unwrap();
    lifecycle::ensure_lineage_fence(
        &write,
        store.blob_lifecycle_limits,
        variant_id,
        physical_lineage,
        owner_binding,
    )
    .unwrap();
    let pending = PendingBlobSourceRecord {
        pending_acceptance_order: pressure::allocate_pending_acceptance_order_write(&write)
            .unwrap(),
        authenticated_source_binding: pending_blob_authenticated_source_binding(&metadata, &sealed)
            .unwrap(),
        metadata: metadata.clone(),
        route_lineage,
        physical_lineage,
        carriers: Vec::new(),
        sealed: sealed.clone(),
    };
    let encoded = encode_pending_blob_source(&pending).unwrap();
    assert_eq!(encoded[0], 3);
    require_pending_authenticated_source_binding(&decode_pending_blob_source(&encoded).unwrap())
        .unwrap();
    lifecycle::replace_policy_ttl_deadline_write(
        &write,
        transfer_id,
        lifecycle::TtlDeadlineKind::PendingSource,
        None,
        Some(lifetime),
        store.blob_lifecycle_limits,
    )
    .unwrap();
    write
        .open_table(BLOB_PENDING_SOURCES)
        .unwrap()
        .insert(transfer_id.as_bytes().as_slice(), encoded.as_slice())
        .unwrap();
    lifecycle::insert_variant_reference(
        &write,
        variant_id,
        lifecycle::VariantReferenceOwner::PendingSource,
        transfer_id,
    )
    .unwrap();
    update_blob_network_staging_usage(
        &write,
        BlobNetworkStagingUsage {
            rows: 1,
            bytes: staging_entry_bytes(32, encoded.len()).unwrap(),
        },
    )
    .unwrap();
    pressure::insert_pending_source_write(&write, transfer_id, &pending).unwrap();
    write.commit().unwrap();
    inspect_readable(&store.database, &store.path, store.backing_identity).unwrap();

    if kind != RowKind::Pending {
        let operation =
            BlobOperationKey::new(format!("independent-operation/{}", kind.id()).into_bytes())
                .unwrap();
        let intent = BlobPublicationIntent::new_with_ttl(
            PUBLISHER,
            topic,
            scope,
            Priority::Routine,
            blob_id,
            Some(60_000),
        )
        .unwrap();
        let request = BlobOperationRequest::new(&operation, &intent);
        let prepared = PreparedBlobPublication {
            mission_authority: MISSION,
            transfer_id,
            semantic_id,
            blob_id,
            variant_id,
            manifest_digest,
            route_lineage,
            physical_lineage,
            header,
            lifetime,
            sealed,
            encoded_metadata: encode_blob_metadata(metadata).unwrap(),
        };
        validate_blob_reservation(&reservation, &prepared).unwrap();
        validate_blob_publication_intent(&intent, &prepared).unwrap();
        store
            .commit_prepared_blob_once_with_lifetime_write(
                store.database.begin_write().unwrap(),
                &policy,
                &request,
                &reservation,
                prepared,
                None,
                false,
            )
            .unwrap();
    }
    if kind == RowKind::Retired {
        let write = store.database.begin_write().unwrap();
        let mut charge = MaintenanceCharge::new(
            BlobMaintenanceBudget::new(100_000, 100, 64 * 1024 * 1024).unwrap(),
            0,
            0,
        );
        // The fixture is still current: retire it through the eviction path,
        // not the invalidation path, which requires a changed policy header.
        let mut remaining_operations = MAX_BLOB_OPERATIONS;
        let plan = plan_blob_publication_retirement_write(
            &write,
            store.blob_lifecycle_limits,
            transfer_id,
            lifecycle::RetirementReason::Evicted,
            PublicationPressurePreflight::Required,
            Some(sample()),
            &mut charge,
            &mut remaining_operations,
        )
        .unwrap()
        .expect("the complete current fixture must admit retirement");
        apply_blob_publication_retirement_plan_write(
            &write,
            store.blob_lifecycle_limits,
            plan,
            PublicationPressureApply::RefreshVariant,
        )
        .unwrap();
        write.commit().unwrap();
    }
    drop(store);
    prove_current(case, kind, transfer_id);
    transfer_id
}

fn prove_current(case: &OwnedCase, kind: RowKind, transfer: BlobTransferId) {
    let store = Store::open_for_mission(case.database(), MISSION).unwrap();
    {
        let read = store.database.begin_read().unwrap();
        let table = read.open_table(kind.table()).unwrap();
        let row = table.get(transfer.as_bytes().as_slice()).unwrap().unwrap();
        match kind {
            RowKind::Pending => {
                assert_eq!(row.value()[0], 3);
                let pending = decode_pending_blob_source(row.value()).unwrap();
                require_pending_authenticated_source_binding(&pending).unwrap();
            }
            RowKind::Live => {
                assert_eq!(row.value()[0], 5);
                assert!(!lifecycle::publication_record_is_retired(row.value()).unwrap());
                assert_eq!(lifecycle::publication_payload(row.value()).unwrap()[0], 3);
                decode_blob_metadata(row.value()).unwrap();
            }
            RowKind::Retired => {
                assert_eq!(row.value()[0], 5);
                assert!(lifecycle::publication_record_is_retired(row.value()).unwrap());
                assert!(decode_retired_blob_metadata(row.value()).unwrap().is_some());
            }
        }
    }
    drop(store);
    let before = image(&case.0);
    Store::inspect_existing(case.database()).unwrap();
    Store::require_numbered_publication_compatible(case.database()).unwrap();
    Store::require_normal_operation_compatible(case.database()).unwrap();
    let status = Store::inspect_zeroization_state(case.database()).unwrap();
    assert_eq!(status.state(), StoreZeroizationState::Live);
    assert!(status.intent().is_none());
    same_image(&case.0, &before);
    assert_eq!(
        Store::recover_zeroization_state(case.database())
            .unwrap()
            .state(),
        StoreZeroizationState::Live
    );
    let cleanup = Store::open_for_zeroization(case.database()).unwrap();
    cleanup.inspect_preserved().unwrap();
    assert!(cleanup.zeroization_intent().is_none());
    drop(cleanup);
}

// Patches exactly the two low provenance bytes in a validated current row.
// The pending authenticated binding is deliberately not rewritten.
fn retire_pair(database: &redb::Database, kind: RowKind) {
    let mut write = database.begin_write().unwrap();
    write.set_durability(redb::Durability::Immediate).unwrap();
    {
        let mut table = write.open_table(kind.table()).unwrap();
        let (key, mut row) = {
            let mut rows = table.iter().unwrap();
            let (key, value) = rows.next().unwrap().unwrap();
            assert!(rows.next().is_none());
            (key.value().to_vec(), value.value().to_vec())
        };
        let metadata = match kind {
            RowKind::Pending => decode_pending_blob_source(&row).unwrap().metadata,
            RowKind::Live => decode_blob_metadata(&row).unwrap(),
            RowKind::Retired => decode_retired_blob_metadata(&row).unwrap().unwrap().0,
        };
        let lifetime = encode_blob_lifetime(metadata.lifetime).unwrap();
        assert_eq!(&lifetime[lifetime.len() - 4..], &[0, 9, 0, 5]);
        let positions = row
            .windows(lifetime.len())
            .enumerate()
            .filter_map(|(i, bytes)| (bytes == lifetime).then_some(i))
            .collect::<Vec<_>>();
        assert_eq!(positions.len(), 1);
        let end = positions[0] + lifetime.len();
        let before = row.clone();
        row[end - 3] = 8;
        row[end - 1] = 4;
        let changed = row
            .iter()
            .zip(&before)
            .enumerate()
            .filter_map(|(i, (a, b))| (a != b).then_some(i))
            .collect::<Vec<_>>();
        assert_eq!(changed, vec![end - 3, end - 1]);
        table.insert(key.as_slice(), row.as_slice()).unwrap();
    }
    write.commit().unwrap();
}

fn add_recovery_and_secret_sentinels(case: &OwnedCase) -> PathBuf {
    let packs = case.0.join("blob-depot-v1").join("stream-packs-v2");
    if !packs.exists() {
        private_directory(&packs);
    }
    let candidate = packs.join(".aster-blob-tmp-independent-admission");
    private_file(&candidate, b"uncommitted owned pack write");
    private_file(
        &case.0.join("mission.synthetic"),
        b"synthetic mission artifact; not provisioning material",
    );
    private_file(
        &case.0.join("identity.synthetic"),
        b"synthetic identity artifact; not a key",
    );
    candidate
}

fn reject_all_entries(case: &OwnedCase, dirty: bool) {
    let before = image(&case.0);
    schema_rejected(Store::open_for_mission(case.database(), MISSION));
    same_image(&case.0, &before);
    schema_rejected(Store::open(case.database()));
    same_image(&case.0, &before);
    schema_rejected(Store::require_numbered_publication_compatible(
        case.database(),
    ));
    same_image(&case.0, &before);
    schema_rejected(Store::require_normal_operation_compatible(case.database()));
    same_image(&case.0, &before);
    let full = Store::inspect_existing(case.database());
    let status = Store::inspect_zeroization_state(case.database());
    if dirty {
        assert!(matches!(
            full,
            Err(StoreError::Backend(redb::Error::RepairAborted))
        ));
        assert!(
            status
                .as_ref()
                .err()
                .is_some_and(StoreError::is_read_only_repair_required)
        );
    } else {
        schema_rejected(full);
        schema_rejected(status);
    }
    same_image(&case.0, &before);
    schema_rejected(Store::recover_zeroization_state(case.database()));
    same_image(&case.0, &before);
    schema_rejected(Store::open_for_zeroization(case.database()));
    same_image(&case.0, &before);
}

fn codec_control() -> (BlobLifetime, Vec<u8>) {
    let lifetime = BlobLifetime::Finite {
        ttl_ms: 0x0102_0304_0506_0708,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 0x0000_0000_0000_0910,
            checkpoint: Some(aster_mesh::CustodySample {
                clock_id: [0x31; 16],
                tick_ms: 0x1112_1314_1516_1718,
            }),
            continuity_generation: 0x2122_2324_2526_2728,
            continuity_lost: true,
        },
        provenance: BlobFiniteProvenance::NetworkV1 {
            semantic_version: 9,
            profile_id: 5,
        },
    };
    let bytes = vec![
        2, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 9, 0x10, 1, 0x31, 0x31, 0x31, 0x31, 0x31,
        0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x11, 0x12, 0x13, 0x14,
        0x15, 0x16, 0x17, 0x18, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 1, 0, 9, 0, 5,
    ];
    (lifetime, bytes)
}

#[test]
fn cleanup_admission_does_not_audit_current_pending_payload() {
    for terminal in [false, true] {
        let case = OwnedCase::new(if terminal {
            "terminal-payload"
        } else {
            "live-payload"
        });
        let transfer = seed_current(&case, RowKind::Pending);
        let intent = ZeroizationIntent::new(
            b"mission.synthetic".to_vec(),
            b"identity.synthetic".to_vec(),
        )
        .unwrap();
        if terminal {
            let mut cleanup = Store::open_for_zeroization(case.database()).unwrap();
            cleanup.begin_zeroization(&intent).unwrap();
        }
        let expected_state = if terminal {
            StoreZeroizationState::CleanupPending
        } else {
            StoreZeroizationState::Live
        };
        assert_eq!(
            Store::inspect_zeroization_state(case.database())
                .unwrap()
                .state(),
            expected_state
        );
        let corrupted = {
            let database = redb::Database::open(case.database()).unwrap();
            let write = database.begin_write().unwrap();
            let mut row = {
                let table = write.open_table(BLOB_PENDING_SOURCES).unwrap();
                let value = table.get(transfer.as_bytes().as_slice()).unwrap().unwrap();
                let row = value.value().to_vec();
                let pending = decode_pending_blob_source(&row).unwrap();
                require_pending_authenticated_source_binding(&pending).unwrap();
                assert!(matches!(
                    pending.metadata.lifetime,
                    BlobLifetime::Finite {
                        provenance: BlobFiniteProvenance::NetworkV1 {
                            semantic_version: 9,
                            profile_id: 5
                        },
                        ..
                    }
                ));
                row
            };
            *row.last_mut().unwrap() ^= 1;
            schema_rejected(decode_pending_blob_source(&row));
            write
                .open_table(BLOB_PENDING_SOURCES)
                .unwrap()
                .insert(transfer.as_bytes().as_slice(), row.as_slice())
                .unwrap();
            write.commit().unwrap();
            row
        };
        if !terminal {
            schema_rejected(Store::inspect_existing(case.database()));
        }
        let before = image(&case.0);
        assert_eq!(
            Store::inspect_zeroization_state(case.database())
                .unwrap()
                .state(),
            expected_state
        );
        same_image(&case.0, &before);
        assert_eq!(
            Store::recover_zeroization_state(case.database())
                .unwrap()
                .state(),
            expected_state
        );
        let mut cleanup = Store::open_for_zeroization(case.database()).unwrap();
        assert_eq!(cleanup.zeroization_state(), expected_state);
        {
            let read = cleanup.database.begin_read().unwrap();
            let table = read.open_table(BLOB_PENDING_SOURCES).unwrap();
            let row = table.get(transfer.as_bytes().as_slice()).unwrap().unwrap();
            assert!(row.value() == corrupted.as_slice());
        }
        if !terminal {
            cleanup.begin_zeroization(&intent).unwrap();
        }
        cleanup.mark_mission_destroyed().unwrap();
        cleanup.mark_identity_destroyed().unwrap();
        cleanup.finalize_zeroization().unwrap();
        assert_eq!(cleanup.zeroization_state(), StoreZeroizationState::Complete);
    }
}

#[test]
fn current_lifetime_bytes_remain_exact() {
    let (network, expected) = codec_control();
    assert_eq!(encode_blob_lifetime(network).unwrap(), expected);
    assert_eq!(decode_blob_lifetime(&expected).unwrap(), network);
    let BlobLifetime::Finite { ttl_ms, age, .. } = network else {
        unreachable!()
    };
    let local = BlobLifetime::Finite {
        ttl_ms,
        age,
        provenance: BlobFiniteProvenance::Local,
    };
    let mut local_bytes = expected[..expected.len() - 4].to_vec();
    local_bytes[0] = 1;
    assert_eq!(encode_blob_lifetime(local).unwrap(), local_bytes);
    assert_eq!(decode_blob_lifetime(&local_bytes).unwrap(), local);
    assert_eq!(encode_blob_lifetime(BlobLifetime::Durable).unwrap(), [0]);
    assert_eq!(decode_blob_lifetime(&[0]).unwrap(), BlobLifetime::Durable);
}

#[test]
fn noncurrent_network_pairs_are_typed_codec_errors() {
    let (control, control_bytes) = codec_control();
    assert_eq!(decode_blob_lifetime(&control_bytes).unwrap(), control);
    let BlobLifetime::Finite { ttl_ms, age, .. } = control else {
        unreachable!()
    };
    for (semantic_version, profile_id) in [(8u16, 4u16), (8, 5), (9, 4), (10, 5), (9, 6), (0, 0)] {
        let unsupported = BlobLifetime::Finite {
            ttl_ms,
            age,
            provenance: BlobFiniteProvenance::NetworkV1 {
                semantic_version,
                profile_id,
            },
        };
        schema_rejected(encode_blob_lifetime(unsupported));
        let mut bytes = control_bytes.clone();
        let end = bytes.len();
        bytes[end - 4..end - 2].copy_from_slice(&semantic_version.to_be_bytes());
        bytes[end - 2..].copy_from_slice(&profile_id.to_be_bytes());
        schema_rejected(decode_blob_lifetime(&bytes));
    }
}

#[test]
fn unsupported_primary_rows_reject_before_any_owned_file_changes() {
    for kind in [RowKind::Pending, RowKind::Live, RowKind::Retired] {
        let case = OwnedCase::new(&format!("clean-{}", kind.id()));
        seed_current(&case, kind);
        let database = redb::Database::open(case.database()).unwrap();
        retire_pair(&database, kind);
        drop(database);
        add_recovery_and_secret_sentinels(&case);
        reject_all_entries(&case, false);
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn leave_dirty_original(case: &OwnedCase, old: bool) {
    let test_module = module_path!().split_once("::").unwrap().1;
    let mut child = ChildGuard(
        Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg(format!("{test_module}::dirty_original_child"))
            .arg("--nocapture")
            .arg("--test-threads=1")
            .env(CHILD_ROOT, &case.0)
            .env(CHILD_OLD, if old { "yes" } else { "no" })
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let ready = case.0.join("child.ready");
    let release = case.0.join("child.release");
    let deadline = Instant::now() + LIMIT;
    while !ready.exists() {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "child exited before its ready handshake"
        );
        assert!(
            Instant::now() < deadline,
            "bounded child-ready handshake expired"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    private_file(&release, b"exit without destructors");
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(
            Instant::now() < deadline,
            "bounded child-exit handshake expired"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    fs::remove_file(ready).unwrap();
    fs::remove_file(release).unwrap();
}

#[test]
fn dirty_original_child() {
    let Some(root) = std::env::var_os(CHILD_ROOT) else {
        return;
    };
    let root = PathBuf::from(root);
    let store = Store::open_for_mission(root.join("store.redb"), MISSION).unwrap();
    if std::env::var(CHILD_OLD).unwrap() == "yes" {
        retire_pair(&store.database, RowKind::Retired);
    } else {
        let mut write = store.database.begin_write().unwrap();
        write.set_durability(redb::Durability::Immediate).unwrap();
        write.commit().unwrap();
    }
    private_file(
        &root.join("child.ready"),
        b"committed while writer remains open",
    );
    let deadline = Instant::now() + LIMIT;
    while !root.join("child.release").exists() {
        assert!(
            Instant::now() < deadline,
            "bounded parent-release handshake expired"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    // Deliberate no-destructor process termination. This is not a power-loss test.
    std::process::exit(0);
}

#[test]
fn dirty_current_recovers_but_dirty_unsupported_original_is_preserved() {
    for old in [false, true] {
        let case = OwnedCase::new(if old {
            "dirty-unsupported"
        } else {
            "dirty-current"
        });
        let transfer = seed_current(&case, RowKind::Retired);
        leave_dirty_original(&case, old);
        let before = image(&case.0);
        let inspection = Store::inspect_existing(case.database());
        assert!(
            inspection
                .as_ref()
                .err()
                .is_some_and(StoreError::is_read_only_repair_required)
        );
        same_image(&case.0, &before);
        let candidate = add_recovery_and_secret_sentinels(&case);
        if old {
            reject_all_entries(&case, true);
        } else {
            drop(Store::open_for_mission(case.database(), MISSION).unwrap());
            assert!(!candidate.exists());
            assert!(case.0.join("mission.synthetic").is_file());
            assert!(case.0.join("identity.synthetic").is_file());
            prove_current(&case, RowKind::Retired, transfer);
        }
    }
}

#[test]
fn current_cleanup_reclaims_owned_temporary_and_resumes_terminal_state() {
    let case = OwnedCase::new("current-terminal");
    seed_current(&case, RowKind::Live);
    let candidate = add_recovery_and_secret_sentinels(&case);
    drop(Store::open_for_mission(case.database(), MISSION).unwrap());
    assert!(!candidate.exists());
    let intent = ZeroizationIntent::new(
        b"mission.synthetic".to_vec(),
        b"identity.synthetic".to_vec(),
    )
    .unwrap();
    let mut cleanup = Store::open_for_zeroization(case.database()).unwrap();
    cleanup.begin_zeroization(&intent).unwrap();
    assert_eq!(
        cleanup.zeroization_state(),
        StoreZeroizationState::CleanupPending
    );
    cleanup.inspect_preserved().unwrap();
    drop(cleanup);
    let status = Store::recover_zeroization_state(case.database()).unwrap();
    assert_eq!(status.state(), StoreZeroizationState::CleanupPending);
    assert_eq!(status.intent(), Some(&intent));
    let mut cleanup = Store::open_for_zeroization(case.database()).unwrap();
    fs::remove_file(case.0.join("mission.synthetic")).unwrap();
    File::open(&case.0).unwrap().sync_all().unwrap();
    cleanup.mark_mission_destroyed().unwrap();
    fs::remove_file(case.0.join("identity.synthetic")).unwrap();
    File::open(&case.0).unwrap().sync_all().unwrap();
    cleanup.mark_identity_destroyed().unwrap();
    cleanup.finalize_zeroization().unwrap();
    assert_eq!(cleanup.zeroization_state(), StoreZeroizationState::Complete);
    cleanup.inspect_preserved().unwrap();
    drop(cleanup);
    assert_eq!(
        Store::inspect_zeroization_state(case.database())
            .unwrap()
            .state(),
        StoreZeroizationState::Complete
    );
    assert!(matches!(
        Store::open(case.database()),
        Err(StoreError::StoreZeroized(StoreZeroizationState::Complete))
    ));
}
