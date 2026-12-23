use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use aster_mesh::{BlobId, CustodySample};
use redb::{Database, ReadableDatabase, ReadableTableMetadata, TableHandle};

use super::*;
use crate::{BlobVariantId, MAX_SELECTED_BLOB_CHUNKS, Store};

static NEXT_DELETION_TEST: AtomicU64 = AtomicU64::new(1);

struct DeletionTestFile(PathBuf);

impl DeletionTestFile {
    fn new(label: &str) -> Self {
        let sequence = NEXT_DELETION_TEST.fetch_add(1, Ordering::Relaxed);
        Self(std::env::temp_dir().join(format!(
            "aster-redb-blob-deletion-{label}-{}-{sequence}.redb",
            std::process::id()
        )))
    }
}

impl Drop for DeletionTestFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn sample_manifest() -> BlobDeletionManifest {
    let blob_id = BlobId::from_bytes([0x22; 32]);
    let content_group = [0x33; 32];
    let checkpoint = CustodySample {
        clock_id: [0x71; 16],
        tick_ms: 900,
    };
    BlobDeletionManifest {
        variant_id: BlobVariantId::for_content(blob_id, &content_group, 7),
        blob_id,
        content_group,
        epoch: 7,
        physical_lineage: [0x44; 32],
        owner_binding: [0x55; 32],
        lineage_fence: vec![0x66; 65],
        original_import: vec![0x77; 128],
        finalized_root: Some([0x88; 32]),
        phase: BlobDeletionPhase::DeletingChunks,
        retry: BlobDeletionRetry::default(),
        age: BlobDeletionAge {
            cumulative_age_ms: 25,
            checkpoint: Some(checkpoint),
            continuity_generation: 3,
            continuity_lost: false,
        },
        totals: BlobDeletionTotals {
            chunks: 1,
            queued: 1,
            deleted: 0,
            charged_variants: 1,
            charged_files: 1,
            charged_reserved_bytes: 211,
            charged_committed_bytes: 211,
        },
        chunks: vec![BlobDeletionChunk {
            index: 0,
            state: BlobDeletionChunkState::DeleteQueued,
            original_chunk: vec![0x99; 186],
            charged_reserved_bytes: 211,
            charged_committed_bytes: 211,
        }],
    }
}

fn assert_schema_reason(error: &StoreError, expected: &'static str) {
    assert!(matches!(
        error,
        StoreError::Blob(BlobStoreError::SchemaInvariant(reason)) if *reason == expected
    ));
}

#[test]
fn blob_deletion_schema_migrates_empty_without_inventing_work() {
    let file = DeletionTestFile::new("empty-migration");
    drop(Store::open(&file.0).expect("create current store"));

    {
        let database = Database::open(&file.0).expect("open deletion predecessor");
        let write = database.begin_write().expect("begin deletion predecessor");
        write
            .delete_table(BLOB_DELETION_METADATA)
            .expect("delete deletion metadata");
        write
            .delete_table(BLOB_DELETION_MANIFESTS)
            .expect("delete deletion manifests");
        write
            .delete_table(BLOB_DELETION_CHUNKS)
            .expect("delete deletion chunks");
        write
            .delete_table(BLOB_DELETION_CONTINUITY)
            .expect("delete deletion continuity");
        write.commit().expect("commit whole-absent predecessor");
    }

    Store::inspect_existing(&file.0).expect("whole-absent deletion schema is inspectable");
    drop(Store::open(&file.0).expect("migrate empty deletion schema"));

    let database = redb::Builder::new()
        .open_read_only(&file.0)
        .expect("inspect migrated deletion schema");
    let read = database
        .begin_read()
        .expect("read migrated deletion schema");
    let metadata = read
        .open_table(BLOB_DELETION_METADATA)
        .expect("deletion metadata");
    assert_eq!(metadata.len().expect("metadata length"), 12);
    for (field, expected) in [
        (
            BLOB_DELETION_SCHEMA_VERSION_FIELD,
            BLOB_DELETION_SCHEMA_VERSION,
        ),
        (BLOB_DELETION_MAINTENANCE_TURN, 0),
        (BLOB_DELETION_MANIFEST_ROWS, 0),
        (BLOB_DELETION_MANIFEST_BYTES, 0),
        (BLOB_DELETION_CHUNK_ROWS, 0),
        (BLOB_DELETION_CHUNK_BYTES, 0),
        (BLOB_DELETION_QUEUED_CHUNKS, 0),
        (BLOB_DELETION_DELETED_CHUNKS, 0),
        (BLOB_DELETION_CHARGED_VARIANTS, 0),
        (BLOB_DELETION_CHARGED_FILES, 0),
        (BLOB_DELETION_CHARGED_RESERVED_BYTES, 0),
        (BLOB_DELETION_CHARGED_COMMITTED_BYTES, 0),
    ] {
        assert_eq!(
            metadata
                .get(field)
                .expect("read deletion metadata field")
                .map(|value| value.value()),
            Some(expected),
            "unexpected deletion metadata field {field}",
        );
    }
    assert_eq!(
        read.open_table(BLOB_DELETION_MANIFESTS)
            .expect("deletion manifests")
            .len()
            .expect("manifest length"),
        0
    );
    assert_eq!(
        read.open_table(BLOB_DELETION_CHUNKS)
            .expect("deletion chunks")
            .len()
            .expect("chunk length"),
        0
    );
    assert_eq!(
        read.open_table(BLOB_DELETION_CONTINUITY)
            .expect("deletion continuity")
            .len()
            .expect("continuity length"),
        0
    );
}

#[test]
fn blob_deletion_codecs_reject_noncanonical_phase_chunk_failure_and_totals() {
    let manifest = sample_manifest();
    let encoded = encode_manifest_record(&manifest).expect("encode canonical manifest");
    let encoded_chunks = manifest
        .chunks
        .iter()
        .map(|chunk| encode_chunk_record(chunk).expect("encode canonical chunk"))
        .collect::<Vec<_>>();
    assert_eq!(
        decode_manifest_record(&encoded, &encoded_chunks).expect("decode canonical manifest"),
        manifest
    );

    let mut staging = manifest.clone();
    staging.finalized_root = None;
    staging.totals = BlobDeletionTotals {
        chunks: 2,
        queued: 2,
        deleted: 0,
        charged_variants: 1,
        charged_files: 0,
        charged_reserved_bytes: 211,
        charged_committed_bytes: 0,
    };
    staging.chunks = vec![
        BlobDeletionChunk {
            index: 1,
            state: BlobDeletionChunkState::DeleteQueued,
            original_chunk: vec![0xa1; 90],
            charged_reserved_bytes: 211,
            charged_committed_bytes: 0,
        },
        BlobDeletionChunk {
            index: 3,
            state: BlobDeletionChunkState::DeleteQueued,
            original_chunk: vec![0xa2; 34],
            charged_reserved_bytes: 0,
            charged_committed_bytes: 0,
        },
    ];
    let staging_encoded = encode_manifest_record(&staging).expect("encode sparse staging manifest");
    let staging_chunks = staging
        .chunks
        .iter()
        .map(|chunk| encode_chunk_record(chunk).expect("encode staging chunk"))
        .collect::<Vec<_>>();
    assert_eq!(
        decode_manifest_record(&staging_encoded, &staging_chunks)
            .expect("decode sparse staging manifest"),
        staging,
    );

    let mut unknown_phase = encoded.clone();
    unknown_phase[MANIFEST_PHASE_OFFSET] = 0xff;
    assert!(decode_manifest_record(&unknown_phase, &encoded_chunks).is_err());

    let mut reserved_manifest = encoded.clone();
    reserved_manifest[MANIFEST_RESERVED_OFFSET] = 1;
    assert!(decode_manifest_record(&reserved_manifest, &encoded_chunks).is_err());

    let mut unknown_failure = encoded.clone();
    unknown_failure[MANIFEST_FAILURE_OFFSET] = 0xff;
    assert!(decode_manifest_record(&unknown_failure, &encoded_chunks).is_err());

    let mut wrong_totals = encoded.clone();
    wrong_totals[MANIFEST_QUEUED_COUNT_OFFSET..MANIFEST_QUEUED_COUNT_OFFSET + 8]
        .copy_from_slice(&0u64.to_be_bytes());
    assert!(decode_manifest_record(&wrong_totals, &encoded_chunks).is_err());

    let mut unknown_chunk_state = encoded_chunks[0].clone();
    unknown_chunk_state[CHUNK_STATE_OFFSET] = 0xff;
    assert!(decode_manifest_record(&encoded, &[unknown_chunk_state]).is_err());

    let mut reserved_chunk = encoded_chunks[0].clone();
    reserved_chunk[CHUNK_RESERVED_OFFSET] = 1;
    assert!(decode_manifest_record(&encoded, &[reserved_chunk]).is_err());

    let mut phase_mismatch = manifest.clone();
    phase_mismatch.phase = BlobDeletionPhase::DirectoryDeletePending;
    assert!(encode_manifest_record(&phase_mismatch).is_err());

    let mut over_limit = encoded;
    over_limit[MANIFEST_CHUNK_COUNT_OFFSET..MANIFEST_CHUNK_COUNT_OFFSET + 8]
        .copy_from_slice(&(MAX_SELECTED_BLOB_CHUNKS + 1).to_be_bytes());
    assert!(decode_manifest_header(&over_limit).is_err());

    let first_retry = BlobDeletionRetry::default()
        .after_failure(7, BlobDeletionFailureCategory::ChunkUnlink)
        .expect("schedule first retry from durable turn");
    assert_eq!(first_retry.attempts, 1);
    assert_eq!(first_retry.next_retry_turn, 8);
    let second_retry = first_retry
        .after_failure(8, BlobDeletionFailureCategory::ChunkDirectorySync)
        .expect("schedule bounded exponential retry");
    assert_eq!(second_retry.attempts, 2);
    assert_eq!(second_retry.next_retry_turn, 10);
}

#[test]
fn blob_deletion_partial_current_schema_fails_without_repair() {
    let file = DeletionTestFile::new("partial-current");
    drop(Store::open(&file.0).expect("create current deletion schema"));
    {
        let database = Database::open(&file.0).expect("open current deletion schema");
        let write = database.begin_write().expect("begin deletion corruption");
        write
            .delete_table(BLOB_DELETION_CHUNKS)
            .expect("remove one deletion table");
        write.commit().expect("commit partial deletion schema");
    }

    assert!(Store::inspect_existing(&file.0).is_err());
    assert!(Store::open(&file.0).is_err());

    let database = redb::Builder::new()
        .open_read_only(&file.0)
        .expect("inspect unrepaired partial deletion schema");
    let read = database.begin_read().expect("read partial deletion schema");
    let tables = read
        .list_tables()
        .expect("list partial deletion schema")
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    assert!(!tables.contains(BLOB_DELETION_CHUNKS.name()));
    assert!(tables.contains(BLOB_DELETION_METADATA.name()));
    assert!(tables.contains(BLOB_DELETION_MANIFESTS.name()));
    assert!(tables.contains(BLOB_DELETION_CONTINUITY.name()));
}

#[test]
fn blob_deletion_audit_bounds_corrupt_rows_before_large_evidence_allocation() {
    // Break caught: table cardinality and exact import bounds must reject
    // impossible authority before audit clones or decodes hostile 1 MiB rows.
    let oversized = vec![0xa5; MAX_IMPORT_EVIDENCE_BYTES];

    let file = DeletionTestFile::new("durable-cardinality-bound");
    drop(Store::open(&file.0).expect("create durable-bound store"));
    let database = Database::open(&file.0).expect("open durable-bound store");
    let write = database
        .begin_write()
        .expect("begin durable-bound corruption");
    write
        .open_table(BLOB_DELETION_MANIFESTS)
        .expect("durable-bound manifests")
        .insert(&[0x11; 32][..], oversized.as_slice())
        .expect("insert large unaccounted manifest");
    assert_schema_reason(
        &audit_blob_deletion_write(&write, None)
            .expect_err("durable row count must be checked before decoding"),
        "Blob deletion table cardinality disagrees with durable accounting",
    );

    for (label, manifest_row) in [("manifest", true), ("chunk", false)] {
        let file = DeletionTestFile::new(&format!("exact-{label}-bound"));
        drop(Store::open(&file.0).expect("create exact-bound store"));
        let database = Database::open(&file.0).expect("open exact-bound store");
        let write = database
            .begin_write()
            .expect("begin exact-bound corruption");
        let (rows_field, bytes_field, key_len) = if manifest_row {
            (
                BLOB_DELETION_MANIFEST_ROWS,
                BLOB_DELETION_MANIFEST_BYTES,
                32usize,
            )
        } else {
            (BLOB_DELETION_CHUNK_ROWS, BLOB_DELETION_CHUNK_BYTES, 40usize)
        };
        let encoded_bytes =
            u64::try_from(key_len + oversized.len()).expect("adversarial encoded bytes");
        {
            let mut metadata = write
                .open_table(BLOB_DELETION_METADATA)
                .expect("exact-bound metadata");
            metadata
                .insert(rows_field, 1)
                .expect("set exact-bound rows");
            metadata
                .insert(bytes_field, encoded_bytes)
                .expect("set exact-bound bytes");
        }
        if manifest_row {
            write
                .open_table(BLOB_DELETION_MANIFESTS)
                .expect("exact-bound manifests")
                .insert(&[0x22; 32][..], oversized.as_slice())
                .expect("insert exact-bound manifest");
        } else {
            write
                .open_table(BLOB_DELETION_CHUNKS)
                .expect("exact-bound chunks")
                .insert(&[0x33; 40][..], oversized.as_slice())
                .expect("insert exact-bound chunk");
        }
        assert_schema_reason(
            &audit_blob_deletion_write(&write, None)
                .expect_err("exact import bounds must precede decoding"),
            if manifest_row {
                "Blob deletion manifest rows exceed their exact import bound"
            } else {
                "Blob deletion chunk rows exceed their exact import bound"
            },
        );
    }
}

#[test]
fn blob_deletion_age_lower_bound_advances_same_domain_and_survives_domain_loss() {
    let file = DeletionTestFile::new("age-continuity");
    drop(Store::open(&file.0).expect("create deletion continuity schema"));
    let clock_a = [0xa1; 16];
    let first_sample = CustodySample {
        clock_id: clock_a,
        tick_ms: 100,
    };

    let database = Database::open(&file.0).expect("open deletion continuity database");
    let write = database.begin_write().expect("begin first age observation");
    let first = observe_blob_deletion_continuity_write(&write, first_sample)
        .expect("anchor first deletion clock");
    assert_eq!(first.generation, 1);
    let age = BlobDeletionAge {
        cumulative_age_ms: 40,
        checkpoint: Some(first_sample),
        continuity_generation: first.generation,
        continuity_lost: false,
    };
    write.commit().expect("commit first deletion clock");

    let write = database
        .begin_write()
        .expect("begin same-domain observation");
    let same_domain = observe_blob_deletion_continuity_write(
        &write,
        CustodySample {
            clock_id: clock_a,
            tick_ms: 175,
        },
    )
    .expect("advance same deletion clock");
    assert_eq!(same_domain.generation, 1);
    let advanced = project_blob_deletion_age(age, Some(same_domain), Some(same_domain.last_sample))
        .expect("project same-domain deletion age");
    assert_eq!(advanced.cumulative_age_ms, 115);
    assert!(!advanced.continuity_lost);
    write.commit().expect("commit same-domain deletion clock");

    let write = database.begin_write().expect("begin regressed observation");
    let regressed = observe_blob_deletion_continuity_write(
        &write,
        CustodySample {
            clock_id: clock_a,
            tick_ms: 10,
        },
    )
    .expect("reanchor regressed deletion clock");
    assert_eq!(regressed.generation, 2);
    let after_regression =
        project_blob_deletion_age(advanced, Some(regressed), Some(regressed.last_sample))
            .expect("preserve age across clock regression");
    assert_eq!(after_regression.cumulative_age_ms, 115);
    assert!(after_regression.continuity_lost);
    write.commit().expect("commit regressed deletion clock");

    drop(database);
    let reopened = Database::open(&file.0).expect("reopen deletion continuity database");
    let write = reopened
        .begin_write()
        .expect("begin new-domain observation");
    let new_domain = observe_blob_deletion_continuity_write(
        &write,
        CustodySample {
            clock_id: [0xb2; 16],
            tick_ms: 5,
        },
    )
    .expect("reanchor new deletion clock domain");
    assert_eq!(new_domain.generation, 3);
    let after_domain_loss = project_blob_deletion_age(
        after_regression,
        Some(new_domain),
        Some(new_domain.last_sample),
    )
    .expect("preserve lower bound across domain loss");
    assert_eq!(after_domain_loss.cumulative_age_ms, 115);
    assert!(after_domain_loss.continuity_lost);
    assert_eq!(after_domain_loss.checkpoint, Some(new_domain.last_sample));

    let overflowed = project_blob_deletion_age(
        BlobDeletionAge {
            cumulative_age_ms: u64::MAX - 4,
            checkpoint: Some(CustodySample {
                clock_id: new_domain.last_sample.clock_id,
                tick_ms: 0,
            }),
            continuity_generation: new_domain.generation,
            continuity_lost: false,
        },
        Some(new_domain),
        Some(CustodySample {
            clock_id: new_domain.last_sample.clock_id,
            tick_ms: 5,
        }),
    )
    .expect("saturate deletion age overflow");
    assert_eq!(overflowed.cumulative_age_ms, u64::MAX);
    assert!(overflowed.continuity_lost);

    let exhausted = BlobDeletionContinuity {
        generation: u64::MAX,
        last_sample: new_domain.last_sample,
    };
    let exhausted_encoded = encode_continuity(exhausted);
    write
        .open_table(BLOB_DELETION_CONTINUITY)
        .expect("exhausted continuity table")
        .insert(CONTINUITY_KEY, exhausted_encoded.as_slice())
        .expect("install exhausted continuity generation");
    assert!(
        observe_blob_deletion_continuity_write(
            &write,
            CustodySample {
                clock_id: [0xc3; 16],
                tick_ms: 0,
            },
        )
        .is_err(),
        "continuity generation overflow must fail closed",
    );
    assert_eq!(
        advance_blob_deletion_maintenance_turn(&write)
            .expect("advance durable deletion maintenance turn"),
        1
    );
    write.commit().expect("commit new deletion clock domain");
}

#[test]
fn blob_deletion_continuity_v2_v3_decode_and_upgrade_canonically_to_v4() {
    let previous = BlobDeletionContinuity {
        generation: 1,
        last_sample: CustodySample {
            clock_id: [0x81; 16],
            tick_ms: 40,
        },
    };
    let current = BlobDeletionContinuity {
        generation: 2,
        last_sample: CustodySample {
            clock_id: [0x82; 16],
            tick_ms: 9,
        },
    };
    let transition = BlobDeletionContinuityTransition {
        previous,
        anchor: CustodySample {
            clock_id: current.last_sample.clock_id,
            tick_ms: 3,
        },
        after: Some(BlobVariantId::from_bytes([0x55; 32])),
        remaining: 2,
    };
    let expected = BlobDeletionContinuityState {
        current,
        transition: Some(transition),
        pending: None,
        deferred: 0,
    };
    let mut encoded = Vec::new();
    encoded.push(PREVIOUS_CONTINUITY_STATE_VERSION);
    encoded.extend_from_slice(&current.generation.to_be_bytes());
    encoded.extend_from_slice(&current.last_sample.clock_id);
    encoded.extend_from_slice(&current.last_sample.tick_ms.to_be_bytes());
    encoded.push(1);
    encoded.extend_from_slice(&previous.generation.to_be_bytes());
    encoded.extend_from_slice(&previous.last_sample.clock_id);
    encoded.extend_from_slice(&previous.last_sample.tick_ms.to_be_bytes());
    encoded.extend_from_slice(&transition.anchor.clock_id);
    encoded.extend_from_slice(&transition.anchor.tick_ms.to_be_bytes());
    encoded.extend_from_slice(&transition.remaining.to_be_bytes());
    encoded.push(1);
    encoded.extend_from_slice(transition.after.expect("v2 cursor").as_bytes().as_slice());

    assert_eq!(
        decode_continuity_state(&encoded).expect("decode v2 continuity"),
        expected
    );
    let upgraded = encode_continuity_state(expected).expect("encode v4 continuity");
    assert_eq!(upgraded[0], CONTINUITY_STATE_VERSION);
    assert_eq!(
        decode_continuity_state(&upgraded).expect("decode upgraded continuity"),
        expected
    );

    let pending = BlobDeletionPendingContinuity {
        current: BlobDeletionContinuity {
            generation: 3,
            last_sample: CustodySample {
                clock_id: [0x83; 16],
                tick_ms: 17,
            },
        },
        anchor: CustodySample {
            clock_id: [0x83; 16],
            tick_ms: 11,
        },
        remaining: 4,
    };
    let expected_v3 = BlobDeletionContinuityState {
        current,
        transition: Some(transition),
        pending: Some(pending),
        deferred: 0,
    };
    let mut encoded_v3 = encoded;
    encoded_v3[0] = PENDING_CONTINUITY_STATE_VERSION;
    encoded_v3.push(1);
    encoded_v3.extend_from_slice(&pending.current.generation.to_be_bytes());
    encoded_v3.extend_from_slice(&pending.current.last_sample.clock_id);
    encoded_v3.extend_from_slice(&pending.current.last_sample.tick_ms.to_be_bytes());
    encoded_v3.extend_from_slice(&pending.anchor.clock_id);
    encoded_v3.extend_from_slice(&pending.anchor.tick_ms.to_be_bytes());
    encoded_v3.extend_from_slice(&pending.remaining.to_be_bytes());
    let decoded_v3 = decode_continuity_state(&encoded_v3).expect("decode v3 continuity");
    assert_eq!(decoded_v3, expected_v3);
    let upgraded_v3 = encode_continuity_state(decoded_v3).expect("upgrade v3 continuity to v4");
    assert_eq!(upgraded_v3[0], CONTINUITY_STATE_VERSION);
    assert_eq!(
        decode_continuity_state(&upgraded_v3).expect("decode upgraded v3 continuity"),
        expected_v3
    );

    let expected_v4 = BlobDeletionContinuityState {
        deferred: 5,
        ..expected_v3
    };
    let encoded_v4 = encode_continuity_state(expected_v4).expect("encode v4 continuity");
    assert_eq!(encoded_v4[0], CONTINUITY_STATE_VERSION);
    assert_eq!(
        decode_continuity_state(&encoded_v4).expect("decode v4 continuity"),
        expected_v4
    );
    assert!(decode_continuity_state(&encoded_v4[..encoded_v4.len() - 1]).is_err());
    let mut trailing_v4 = encoded_v4;
    trailing_v4.push(0);
    assert!(decode_continuity_state(&trailing_v4).is_err());
}

#[test]
fn blob_deletion_age_transition_accounts_concurrent_admission_and_finalization() {
    let file = DeletionTestFile::new("age-transition-membership");
    drop(Store::open(&file.0).expect("create deletion continuity schema"));
    let database = Database::open(&file.0).expect("open deletion continuity database");
    let write = database.begin_write().expect("begin transition membership");
    let previous = BlobDeletionContinuity {
        generation: 1,
        last_sample: CustodySample {
            clock_id: [0xc1; 16],
            tick_ms: 40,
        },
    };
    let current = BlobDeletionContinuity {
        generation: 2,
        last_sample: CustodySample {
            clock_id: [0xc2; 16],
            tick_ms: 5,
        },
    };
    let pending = BlobDeletionPendingContinuity {
        current: BlobDeletionContinuity {
            generation: 3,
            last_sample: CustodySample {
                clock_id: [0xc3; 16],
                tick_ms: 7,
            },
        },
        anchor: CustodySample {
            clock_id: [0xc3; 16],
            tick_ms: 2,
        },
        remaining: 2,
    };
    store_blob_deletion_continuity_state(
        &write,
        BlobDeletionContinuityState {
            current,
            transition: Some(BlobDeletionContinuityTransition {
                previous,
                anchor: current.last_sample,
                after: Some(BlobVariantId::from_bytes([0xfe; 32])),
                remaining: 2,
            }),
            pending: Some(pending),
            deferred: 0,
        },
    )
    .expect("store active transition");
    let variant = BlobVariantId::from_bytes([0x01; 32]);
    let unanchored = BlobDeletionAge {
        cumulative_age_ms: 0,
        checkpoint: None,
        continuity_generation: 0,
        continuity_lost: true,
    };
    account_admitted_manifest_in_continuity_transition(&write, variant, unanchored)
        .expect("account concurrent admission");
    let after_admission = blob_deletion_continuity_state_write(&write)
        .expect("read transition after admission")
        .expect("transition state");
    assert_eq!(after_admission.transition.expect("active").remaining, 3);
    assert_eq!(after_admission.transition.expect("active").after, None);
    assert_eq!(after_admission.pending.expect("pending").remaining, 3);

    account_finalized_manifest_in_continuity_transition(&write, variant, unanchored)
        .expect("account concurrent finalization");
    let after_finalization = blob_deletion_continuity_state_write(&write)
        .expect("read transition after finalization")
        .expect("transition state");
    assert_eq!(after_finalization.transition.expect("active").remaining, 2);
    assert_eq!(after_finalization.transition.expect("active").after, None);
    assert_eq!(after_finalization.pending.expect("pending").remaining, 2);

    let deferred = BlobDeletionAge {
        cumulative_age_ms: 0,
        checkpoint: None,
        continuity_generation: pending.current.generation,
        continuity_lost: true,
    };
    account_admitted_manifest_in_continuity_transition(&write, variant, deferred)
        .expect("account admission beyond the queued domain");
    let after_deferred_admission = blob_deletion_continuity_state_write(&write)
        .expect("read transition after deferred admission")
        .expect("transition state");
    assert_eq!(
        after_deferred_admission
            .transition
            .expect("active")
            .remaining,
        2
    );
    assert_eq!(
        after_deferred_admission.transition.expect("active").after,
        None
    );
    assert_eq!(
        after_deferred_admission.pending.expect("pending").remaining,
        2
    );
    assert_eq!(after_deferred_admission.deferred, 1);

    account_finalized_manifest_in_continuity_transition(&write, variant, deferred)
        .expect("account finalization beyond the queued domain");
    let after_deferred_finalization = blob_deletion_continuity_state_write(&write)
        .expect("read transition after deferred finalization")
        .expect("transition state");
    assert_eq!(
        after_deferred_finalization
            .transition
            .expect("active")
            .remaining,
        2
    );
    assert_eq!(
        after_deferred_finalization
            .pending
            .expect("pending")
            .remaining,
        2
    );
    assert_eq!(after_deferred_finalization.deferred, 0);
}
