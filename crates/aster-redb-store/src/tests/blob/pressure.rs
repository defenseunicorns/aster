use std::cmp::Ordering;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use aster_mesh::{BlobId, Priority, Scope, Topic};
use redb::{ReadableDatabase, ReadableTable};

use super::{
    BLOB_PRESSURE_METADATA, BLOB_PRESSURE_PENDING_ROOTS, BLOB_PRESSURE_PUBLICATION_ROOTS,
    BLOB_PRESSURE_REANCHOR_CURSORS, NEXT_PENDING_ACCEPTANCE_ORDER, PRESSURE_EXPIRY_DURABLE,
    PRESSURE_RECORD_VERSION, PRESSURE_SCHEMA_VERSION, PRESSURE_SCHEMA_VERSION_FIELD,
    PRESSURE_V4_SCHEMA_VERSION, PressureExpiry, PressureFraction, PressurePendingRoot,
    PressurePendingRootEncodingGeneration, PressurePublicationKey, PressurePublicationRoot,
    PressureReanchorCursor, PressureReanchorRoot, PressureVariantSummary, REANCHOR_DIRTY,
    REANCHOR_NEXT_PHASE, REANCHOR_TARGET_GENERATION, compare_pressure_fraction,
    decode_content_publication_key, decode_pending_index_key, decode_pending_root,
    decode_pending_root_for_generation, decode_publication_key, decode_publication_root,
    decode_variant_index_key, decode_variant_summary, encode_content_publication_key,
    encode_pending_index_key, encode_pending_root, encode_pending_root_for_generation,
    encode_publication_key, encode_publication_root, encode_reanchor_cursor,
    encode_variant_index_key, encode_variant_summary, encode_variant_summary_for_generation,
    finish_reanchor_turn_write, plan_reanchor_turn_write, pressure_ready_write,
    synchronize_reanchor_state_write,
};
use crate::StoreError;
use crate::blob::{BlobSemanticId, BlobTransferId, BlobVariantId};

static NEXT_PRESSURE_DATABASE: AtomicU64 = AtomicU64::new(1);

fn pressure_database(label: &str) -> (std::path::PathBuf, redb::Database) {
    let ordinal = NEXT_PRESSURE_DATABASE.fetch_add(1, AtomicOrdering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "aster-pressure-{label}-{}-{ordinal}.redb",
        std::process::id()
    ));
    let database = redb::Database::create(&path).expect("pressure test database");
    // Direct index fixtures model the exact neutral predecessor unless a
    // test explicitly replaces this row with a complete v5 gate image.
    let write = database.begin_write().expect("pressure fixture writer");
    write
        .open_table(BLOB_PRESSURE_METADATA)
        .expect("pressure fixture metadata")
        .insert(PRESSURE_SCHEMA_VERSION_FIELD, PRESSURE_V4_SCHEMA_VERSION)
        .expect("pressure fixture schema");
    write
        .open_table(BLOB_PRESSURE_PUBLICATION_ROOTS)
        .expect("pressure fixture publication roots");
    write
        .open_table(BLOB_PRESSURE_PENDING_ROOTS)
        .expect("pressure fixture pending roots");
    write
        .open_table(super::BLOB_PRESSURE_VARIANT_SUMMARIES)
        .expect("pressure fixture variant summaries");
    write
        .open_table(super::BLOB_PRESSURE_PUBLICATIONS)
        .expect("pressure fixture publications");
    write
        .open_table(super::BLOB_PRESSURE_CONTENT_PUBLICATIONS)
        .expect("pressure fixture content publications");
    write
        .open_table(super::BLOB_PRESSURE_PENDING_SOURCES)
        .expect("pressure fixture pending sources");
    write
        .open_table(super::BLOB_PRESSURE_VARIANTS)
        .expect("pressure fixture variants");
    write.commit().expect("commit pressure fixture schema");
    (path, database)
}

fn publication_root() -> PressurePublicationRoot {
    PressurePublicationRoot {
        variant_id: BlobVariantId::from_bytes([0x22; 32]),
        semantic_id: BlobSemanticId::new([0x33; 32]),
        priority: Priority::Immediate,
        acceptance_order: 0x0102_0304_0506_0708,
        expiry: PressureExpiry::Durable,
        topic: Topic::new("ops").expect("topic"),
        scope: Scope::new("alpha/bravo").expect("scope"),
        blob_id: BlobId::from_bytes([0x44; 32]),
    }
}

#[test]
fn finite_lifetime_pressure_expiry_and_shared_root_dominance_are_exact() {
    let finite = crate::blob::BlobLifetime::Finite {
        ttl_ms: 1_000,
        age: crate::custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 250,
            checkpoint: Some(aster_mesh::CustodySample {
                clock_id: [0x21; 16],
                tick_ms: 4_000,
            }),
            continuity_generation: 1,
            continuity_lost: false,
        },
        provenance: crate::blob::BlobFiniteProvenance::Local,
    };
    // Mutation caught: pressure ranking must use the authoritative
    // checkpoint plus remaining lower-bound lifetime, not raw TTL.
    assert_eq!(
        super::lifetime_expiry(finite).unwrap(),
        PressureExpiry::Finite(4_750)
    );
    assert_eq!(
        super::latest_expiry(PressureExpiry::Finite(4_750), PressureExpiry::Finite(9_000),),
        PressureExpiry::Finite(9_000)
    );
    // Mutation caught: one durable shared root dominates every finite
    // final-reference expiry in the variant summary.
    assert_eq!(
        super::latest_expiry(PressureExpiry::Finite(9_000), PressureExpiry::Durable),
        PressureExpiry::Durable
    );
}

#[test]
fn pressure_publication_key_keeps_expiry_inactive_until_task_four() {
    let minimum = PressurePublicationKey {
        priority: Priority::Routine,
        expiry: PressureExpiry::Durable,
        acceptance_order: 1,
        transfer_id: BlobTransferId::new([0; 32]),
    };
    let maximum = PressurePublicationKey {
        priority: Priority::Flash,
        expiry: PressureExpiry::Finite(u64::MAX),
        acceptance_order: u64::MAX,
        transfer_id: BlobTransferId::new([0xff; 32]),
    };

    let minimum_bytes = encode_publication_key(minimum);
    assert_eq!(
        minimum_bytes,
        [
            vec![2, 0, 1, 2],
            vec![0; 8],
            vec![0, 0, 0, 0, 0, 0, 0, 1],
            vec![0; 32],
        ]
        .concat()
    );
    let maximum_bytes = encode_publication_key(maximum);
    assert_eq!(
        maximum_bytes,
        [vec![2, 3, 1, 2], vec![0; 8], vec![0xff; 8], vec![0xff; 32],].concat()
    );
    assert_eq!(minimum_bytes.len(), maximum_bytes.len());
    assert_eq!(decode_publication_key(&minimum_bytes).unwrap(), minimum);
    assert_eq!(
        decode_publication_key(&maximum_bytes).unwrap(),
        PressurePublicationKey {
            expiry: PressureExpiry::Durable,
            ..maximum
        }
    );
    assert!(decode_publication_key(&minimum_bytes[..minimum_bytes.len() - 1]).is_err());
    let mut unknown = minimum_bytes;
    unknown[0] = PRESSURE_RECORD_VERSION.wrapping_add(1);
    assert!(decode_publication_key(&unknown).is_err());
}

#[test]
fn pressure_index_encoding_activates_expiry_only_for_exact_v5_schema() {
    // Mutations caught: keeping ordinary v5 mutations on the neutral v4
    // key encoding, or enabling expiry ordering for a predecessor image.
    let (path, database) = pressure_database("schema-selected-expiry-index");
    let key = PressurePublicationKey {
        priority: Priority::Routine,
        expiry: PressureExpiry::Finite(900),
        acceptance_order: 7,
        transfer_id: BlobTransferId::new([0x7a; 32]),
    };
    let write = database.begin_write().expect("pressure schema writer");
    {
        let mut metadata = write.open_table(BLOB_PRESSURE_METADATA).unwrap();
        metadata
            .insert(PRESSURE_SCHEMA_VERSION_FIELD, PRESSURE_V4_SCHEMA_VERSION)
            .unwrap();
        metadata.insert(NEXT_PENDING_ACCEPTANCE_ORDER, 1).unwrap();
    }
    assert_eq!(
        decode_publication_key(&super::publication_index_key_write(&write, key).unwrap())
            .unwrap()
            .expiry,
        PressureExpiry::Durable
    );
    write
        .open_table(BLOB_PRESSURE_METADATA)
        .unwrap()
        .insert(PRESSURE_SCHEMA_VERSION_FIELD, PRESSURE_SCHEMA_VERSION)
        .unwrap();
    assert_eq!(
        decode_publication_key(&super::publication_index_key_write(&write, key).unwrap())
            .unwrap()
            .expiry,
        PressureExpiry::Finite(900)
    );
    drop(write);
    drop(database);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn pressure_v5_dirty_gate_returns_no_candidate_before_index_access() {
    // Mutation caught: pressure selection must not inspect or mutate a
    // partially re-anchored index and report a false recovery candidate.
    let (path, database) = pressure_database("dirty-selection-gate");
    let write = database.begin_write().unwrap();
    {
        let mut metadata = write.open_table(BLOB_PRESSURE_METADATA).unwrap();
        for (field, value) in [
            (PRESSURE_SCHEMA_VERSION_FIELD, PRESSURE_SCHEMA_VERSION),
            (NEXT_PENDING_ACCEPTANCE_ORDER, 1),
            (super::REANCHOR_TARGET_GENERATION, 0),
            (super::REANCHOR_DIRTY, 1),
            (super::REANCHOR_NEXT_PHASE, 1),
        ] {
            metadata.insert(field, value).unwrap();
        }
    }
    write.commit().unwrap();
    let read = database.begin_read().unwrap();
    let demand = super::BlobCapacityRecoveryDemand::new(
        super::BlobCapacityPartition::AggregateItems,
        Priority::Immediate,
        1,
    )
    .unwrap();
    let selection = super::select_pressure_candidate_read(
        &read,
        demand,
        super::BlobPressureRecoveryBudget::new(1, 1, 1, 1, 1).unwrap(),
    )
    .expect("dirty pressure gate");
    assert_eq!(selection.candidate(), None);
    assert!(selection.proven());
    assert_eq!(selection.rows_examined(), 0);
    drop(read);
    drop(database);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn durable_selection_charges_finite_index_rows_without_opening_their_roots() {
    // Mutation caught: durable-only selection used to open every skipped
    // finite root without charging it, and variant selection rescanned both
    // complete root tables once per skipped variant.  Finite index rows are
    // bounded scan work, but must not consume the first eligible candidate.
    let (path, database) = pressure_database("durable-selection-bounded-finite-prefix");
    let write = database.begin_write().unwrap();
    {
        let mut metadata = write.open_table(BLOB_PRESSURE_METADATA).unwrap();
        metadata
            .insert(PRESSURE_SCHEMA_VERSION_FIELD, PRESSURE_SCHEMA_VERSION)
            .unwrap();
        metadata.insert(NEXT_PENDING_ACCEPTANCE_ORDER, 1).unwrap();
        metadata.insert(REANCHOR_TARGET_GENERATION, 0).unwrap();
        metadata.insert(REANCHOR_DIRTY, 0).unwrap();
        metadata.insert(REANCHOR_NEXT_PHASE, 1).unwrap();
    }
    write
        .open_table(BLOB_PRESSURE_REANCHOR_CURSORS)
        .expect("current pressure fixture reanchor cursors");
    let topic = Topic::new("bounded-durable-selection").unwrap();
    let scope = Scope::new("mission/bounded-durable-selection").unwrap();
    let blob_id = BlobId::from_bytes([0xf0; 32]);
    for ordinal in 0u8..9 {
        let expiry = if ordinal == 8 {
            PressureExpiry::Durable
        } else {
            PressureExpiry::Finite(100 + u64::from(ordinal))
        };
        let transfer = BlobTransferId::new([0x10 + ordinal; 32]);
        let variant = BlobVariantId::from_bytes([0x30 + ordinal; 32]);
        let publication = PressurePublicationRoot {
            variant_id: variant,
            semantic_id: BlobSemanticId::new([0x50 + ordinal; 32]),
            priority: Priority::Routine,
            acceptance_order: 1 + u64::from(ordinal),
            expiry,
            topic: topic.clone(),
            scope: scope.clone(),
            blob_id,
        };
        let encoded = super::encode_publication_root(&publication).unwrap();
        write
            .open_table(super::BLOB_PRESSURE_PUBLICATION_ROOTS)
            .unwrap()
            .insert(transfer.as_bytes().as_slice(), encoded.as_slice())
            .unwrap();
        let key = super::encode_publication_key_for_generation(
            super::PressurePublicationKey {
                priority: publication.priority,
                expiry,
                acceptance_order: publication.acceptance_order,
                transfer_id: transfer,
            },
            true,
        );
        write
            .open_table(super::BLOB_PRESSURE_PUBLICATIONS)
            .unwrap()
            .insert(key.as_slice(), &[] as &[u8])
            .unwrap();
        let content_key =
            super::encode_content_publication_key_for_generation(&publication, transfer, true)
                .unwrap();
        write
            .open_table(super::BLOB_PRESSURE_CONTENT_PUBLICATIONS)
            .unwrap()
            .insert(content_key.as_slice(), &[] as &[u8])
            .unwrap();
        if expiry == PressureExpiry::Durable {
            write
                .open_table(super::BLOB_PRESSURE_DURABLE_PUBLICATIONS)
                .unwrap()
                .insert(key.as_slice(), &[] as &[u8])
                .unwrap();
            write
                .open_table(super::BLOB_PRESSURE_DURABLE_CONTENT_PUBLICATIONS)
                .unwrap()
                .insert(content_key.as_slice(), &[] as &[u8])
                .unwrap();
        }

        let pending_transfer = BlobTransferId::new([0x70 + ordinal; 32]);
        let pending = PressurePendingRoot {
            variant_id: BlobVariantId::from_bytes([0x90 + ordinal; 32]),
            authenticated_source_binding: [0xb0 + ordinal; 32],
            priority: Priority::Routine,
            acceptance_order: 1 + u64::from(ordinal),
            completion: PressureFraction::new(1, 2).unwrap(),
            expiry,
            topic: topic.clone(),
            scope: scope.clone(),
            blob_id,
        };
        let encoded = super::encode_pending_root(&pending).unwrap();
        write
            .open_table(super::BLOB_PRESSURE_PENDING_ROOTS)
            .unwrap()
            .insert(pending_transfer.as_bytes().as_slice(), encoded.as_slice())
            .unwrap();
        let key = super::encode_pending_index_key_for_generation(pending, pending_transfer, true);
        write
            .open_table(super::BLOB_PRESSURE_PENDING_SOURCES)
            .unwrap()
            .insert(&key, &[] as &[u8])
            .unwrap();
        if expiry == PressureExpiry::Durable {
            write
                .open_table(super::BLOB_PRESSURE_DURABLE_PENDING_SOURCES)
                .unwrap()
                .insert(&key, &[] as &[u8])
                .unwrap();
        }

        let summary = PressureVariantSummary {
            effective_priority: Priority::Routine,
            minimum_root_acceptance_order: 1 + u64::from(ordinal),
            committed_progress: PressureFraction::new(1, 2).unwrap(),
            finalized: false,
            publication_roots: 1,
            pending_roots: 0,
            final_reference_expiry: expiry,
            has_finite_roots: expiry != PressureExpiry::Durable,
        };
        let encoded = super::encode_variant_summary_for_generation(summary, true);
        write
            .open_table(super::BLOB_PRESSURE_VARIANT_SUMMARIES)
            .unwrap()
            .insert(variant.as_bytes().as_slice(), encoded.as_slice())
            .unwrap();
        let key = super::encode_variant_index_key_for_generation(summary, variant, true, true);
        write
            .open_table(super::BLOB_PRESSURE_VARIANTS)
            .unwrap()
            .insert(&key, &[] as &[u8])
            .unwrap();
        if expiry == PressureExpiry::Durable {
            write
                .open_table(super::BLOB_PRESSURE_DURABLE_VARIANTS)
                .unwrap()
                .insert(&key, &[] as &[u8])
                .unwrap();
        }
    }
    write.commit().unwrap();

    let budget = super::BlobPressureRecoveryBudget::new(2, 64 * 1024, 1, 1, 1).unwrap();
    let expected = [
        (
            super::BlobCapacityPartition::AggregateItems,
            super::PressureCandidate::Publication(BlobTransferId::new([0x18; 32])),
        ),
        (
            super::BlobCapacityPartition::ContentPublications(
                super::PressureContentIdentity::new(&topic, &scope, blob_id).unwrap(),
            ),
            super::PressureCandidate::Publication(BlobTransferId::new([0x18; 32])),
        ),
        (
            super::BlobCapacityPartition::NetworkStagingRows,
            super::PressureCandidate::PendingSource(BlobTransferId::new([0x78; 32])),
        ),
        (
            super::BlobCapacityPartition::DepotVariants,
            super::PressureCandidate::Variant(BlobVariantId::from_bytes([0x38; 32])),
        ),
    ];
    let read = database.begin_read().unwrap();
    for (partition, candidate) in expected {
        let selection = super::select_durable_pressure_candidate_read(
            &read,
            super::BlobCapacityRecoveryDemand::new(partition, Priority::Immediate, 1).unwrap(),
            budget,
        )
        .unwrap();
        assert!(selection.proven());
        assert_eq!(selection.candidate(), Some(candidate));
        assert_eq!(selection.rows_examined(), 2);
    }
    drop(read);

    let durable_variant = BlobVariantId::from_bytes([0x38; 32]);
    let write = database.begin_write().unwrap();
    let summaries = write
        .open_table(super::BLOB_PRESSURE_VARIANT_SUMMARIES)
        .unwrap();
    let encoded = summaries
        .get(durable_variant.as_bytes().as_slice())
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    drop(summaries);
    let contradictory = PressureVariantSummary {
        has_finite_roots: true,
        ..super::decode_variant_summary(&encoded).unwrap()
    };
    let encoded = super::encode_variant_summary_for_generation(contradictory, true);
    write
        .open_table(super::BLOB_PRESSURE_VARIANT_SUMMARIES)
        .unwrap()
        .insert(durable_variant.as_bytes().as_slice(), encoded.as_slice())
        .unwrap();
    write.commit().unwrap();
    let read = database.begin_read().unwrap();
    assert!(
        super::select_durable_pressure_candidate_read(
            &read,
            super::BlobCapacityRecoveryDemand::new(
                super::BlobCapacityPartition::DepotVariants,
                Priority::Immediate,
                1,
            )
            .unwrap(),
            budget,
        )
        .is_err(),
        "a selected durable index must authenticate its aggregate against the summary",
    );
    drop(read);
    drop(database);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn pressure_v5_reanchor_pass_uses_fenced_alternating_root_scans() {
    // Mutations caught: clearing dirty after an unfenced/partial pass,
    // repeatedly favoring publication roots, or scanning a target-normalized
    // root inserted beyond the captured high-water.
    let (path, database) = pressure_database("reanchor-fenced-alternating-pass");
    let write = database.begin_write().unwrap();
    write
        .open_table(crate::custody::CUSTODY_CONTINUITY)
        .unwrap();
    crate::custody::observe_continuity_write(
        &write,
        aster_mesh::CustodySample {
            clock_id: [0xa1; 16],
            tick_ms: 10,
        },
    )
    .unwrap();
    {
        let mut metadata = write.open_table(BLOB_PRESSURE_METADATA).unwrap();
        metadata
            .insert(PRESSURE_SCHEMA_VERSION_FIELD, PRESSURE_SCHEMA_VERSION)
            .unwrap();
        metadata.insert(NEXT_PENDING_ACCEPTANCE_ORDER, 1).unwrap();
        metadata.insert(REANCHOR_TARGET_GENERATION, 0).unwrap();
        metadata.insert(REANCHOR_DIRTY, 0).unwrap();
        metadata.insert(REANCHOR_NEXT_PHASE, 1).unwrap();
    }
    {
        let empty = encode_reanchor_cursor(PressureReanchorCursor::EmptyComplete);
        let mut cursors = write.open_table(BLOB_PRESSURE_REANCHOR_CURSORS).unwrap();
        cursors.insert(1, empty.as_slice()).unwrap();
        cursors.insert(2, empty.as_slice()).unwrap();
    }
    let root = PressurePublicationRoot {
        variant_id: BlobVariantId::from_bytes([0xb1; 32]),
        semantic_id: BlobSemanticId::new([0xb2; 32]),
        priority: Priority::default(),
        acceptance_order: 1,
        expiry: PressureExpiry::Finite(50),
        topic: Topic::new("ttl-reanchor").unwrap(),
        scope: Scope::new("mission/ttl-reanchor").unwrap(),
        blob_id: BlobId::from_bytes([0xb3; 32]),
    };
    let encoded_root = encode_publication_root(&root).unwrap();
    for transfer in [
        BlobTransferId::new([0x10; 32]),
        BlobTransferId::new([0x20; 32]),
    ] {
        write
            .open_table(BLOB_PRESSURE_PUBLICATION_ROOTS)
            .unwrap()
            .insert(transfer.as_bytes().as_slice(), encoded_root.as_slice())
            .unwrap();
    }
    let pending_root = PressurePendingRoot {
        variant_id: BlobVariantId::from_bytes([0xc1; 32]),
        authenticated_source_binding: [0xc2; 32],
        priority: Priority::default(),
        acceptance_order: 1,
        completion: PressureFraction::new(0, 1).unwrap(),
        expiry: PressureExpiry::Finite(40),
        topic: Topic::new("ttl-reanchor").unwrap(),
        scope: Scope::new("mission/ttl-reanchor").unwrap(),
        blob_id: BlobId::from_bytes([0xc3; 32]),
    };
    write
        .open_table(BLOB_PRESSURE_PENDING_ROOTS)
        .unwrap()
        .insert(
            BlobTransferId::new([0x30; 32]).as_bytes().as_slice(),
            encode_pending_root(&pending_root).unwrap().as_slice(),
        )
        .unwrap();

    synchronize_reanchor_state_write(&write).unwrap();
    let first = plan_reanchor_turn_write(&write)
        .unwrap()
        .expect("live root");
    assert_eq!(first.root, PressureReanchorRoot::Publication);
    assert_eq!(first.transfer, Some(BlobTransferId::new([0x10; 32])));
    let (exact_rows, exact_bytes) = {
        let mut charge = crate::blob::MaintenanceCharge::new(
            crate::blob::lifecycle::BlobMaintenanceBudget::new(u64::MAX, 1, u64::MAX).unwrap(),
            0,
            0,
        );
        assert!(super::charge_reanchor_turn_write(&write, first, &mut charge).unwrap());
        assert_eq!(
            charge.rows, 6,
            "two cursors, schema/dirty/phase metadata, and the selected root"
        );
        assert!(
            !charge
                .identities
                .contains_key(&crate::blob::MaintenanceRowIdentity::new(
                    "aster.blob-pressure-metadata.v1",
                    REANCHOR_TARGET_GENERATION.as_bytes(),
                ))
        );
        (charge.rows, charge.bytes)
    };
    for budget in [
        crate::blob::lifecycle::BlobMaintenanceBudget::new(exact_rows - 1, 1, exact_bytes).unwrap(),
        crate::blob::lifecycle::BlobMaintenanceBudget::new(exact_rows, 1, exact_bytes - 1).unwrap(),
    ] {
        let mut charge = crate::blob::MaintenanceCharge::new(budget, 0, 0);
        assert!(!super::charge_reanchor_turn_write(&write, first, &mut charge).unwrap());
        assert_eq!(plan_reanchor_turn_write(&write).unwrap(), Some(first));
    }
    finish_reanchor_turn_write(&write, first).unwrap();

    write
        .open_table(BLOB_PRESSURE_PUBLICATION_ROOTS)
        .unwrap()
        .insert(
            BlobTransferId::new([0x40; 32]).as_bytes().as_slice(),
            encoded_root.as_slice(),
        )
        .unwrap();
    let second = plan_reanchor_turn_write(&write)
        .unwrap()
        .expect("pending root");
    assert_eq!(second.root, PressureReanchorRoot::Pending);
    assert_eq!(second.transfer, Some(BlobTransferId::new([0x30; 32])));
    finish_reanchor_turn_write(&write, second).unwrap();
    write
        .open_table(BLOB_PRESSURE_PUBLICATION_ROOTS)
        .unwrap()
        .remove(BlobTransferId::new([0x20; 32]).as_bytes().as_slice())
        .unwrap();
    let final_progress = plan_reanchor_turn_write(&write)
        .unwrap()
        .expect("final fenced scan completion");
    assert_eq!(final_progress.root, PressureReanchorRoot::Publication);
    assert_eq!(final_progress.transfer, None);
    assert!(
        !pressure_ready_write(&write).unwrap(),
        "planning final EOF must not clear the persisted dirty gate"
    );
    finish_reanchor_turn_write(&write, final_progress).unwrap();
    assert!(plan_reanchor_turn_write(&write).unwrap().is_none());
    assert!(pressure_ready_write(&write).unwrap());
    drop(write);
    drop(database);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn pressure_values_round_trip_and_reject_partial_or_unknown_encodings() {
    let root = publication_root();
    let encoded_root = encode_publication_root(&root).expect("encode root");
    assert_eq!(decode_publication_root(&encoded_root).unwrap(), root);
    assert!(decode_publication_root(&encoded_root[..encoded_root.len() - 1]).is_err());
    let mut unknown_root = encoded_root;
    unknown_root[0] = PRESSURE_RECORD_VERSION.wrapping_add(1);
    assert!(decode_publication_root(&unknown_root).is_err());

    let summary = PressureVariantSummary {
        effective_priority: Priority::Priority,
        minimum_root_acceptance_order: u64::MAX,
        committed_progress: PressureFraction::new(u64::MAX - 1, u64::MAX).unwrap(),
        finalized: false,
        publication_roots: super::PRESSURE_VARIANT_HAS_FINITE_ROOT_MASK - 1,
        pending_roots: 1,
        final_reference_expiry: PressureExpiry::Durable,
        has_finite_roots: true,
    };
    let encoded_summary = encode_variant_summary(summary);
    assert_eq!(
        decode_variant_summary(&encoded_summary).unwrap(),
        PressureVariantSummary {
            has_finite_roots: false,
            ..summary
        }
    );
    assert_eq!(
        &encoded_summary[27..35],
        &(summary.publication_roots).to_be_bytes()
    );
    let encoded_current = encode_variant_summary_for_generation(summary, true);
    assert_eq!(decode_variant_summary(&encoded_current).unwrap(), summary);
    assert_eq!(encoded_current[27] & 0x80, 0x80);
    assert!(decode_variant_summary(&encoded_summary[..encoded_summary.len() - 1]).is_err());
    let mut unknown_summary = encoded_summary;
    unknown_summary[0] = PRESSURE_RECORD_VERSION.wrapping_add(1);
    assert!(decode_variant_summary(&unknown_summary).is_err());

    let pending = PressurePendingRoot {
        variant_id: BlobVariantId::from_bytes([0x55; 32]),
        authenticated_source_binding: [0x56; 32],
        priority: Priority::Routine,
        acceptance_order: u64::MAX,
        completion: PressureFraction::new(u64::MAX - 1, u64::MAX).unwrap(),
        expiry: PressureExpiry::Durable,
        topic: Topic::new("pending").unwrap(),
        scope: Scope::new("scope").unwrap(),
        blob_id: BlobId::from_bytes([0x66; 32]),
    };
    let encoded_pending = encode_pending_root(&pending).expect("encode pending root");
    assert_eq!(decode_pending_root(&encoded_pending).unwrap(), pending);
    assert!(decode_pending_root(&encoded_pending[..encoded_pending.len() - 1]).is_err());
    let mut unknown_pending = encoded_pending.clone();
    unknown_pending[0] = PRESSURE_RECORD_VERSION.wrapping_add(1);
    assert!(decode_pending_root(&unknown_pending).is_err());

    let historical = encode_pending_root_for_generation(
        &pending,
        PressurePendingRootEncodingGeneration::PressureV3,
    )
    .expect("encode exact pressure-v3 pending root");
    assert_eq!(
        historical,
        [
            vec![PRESSURE_RECORD_VERSION],
            pending.variant_id.as_bytes().to_vec(),
            vec![pending.priority as u8],
            pending.acceptance_order.to_be_bytes().to_vec(),
            pending.completion.numerator.to_be_bytes().to_vec(),
            pending.completion.denominator.to_be_bytes().to_vec(),
            vec![PRESSURE_EXPIRY_DURABLE],
            0u64.to_be_bytes().to_vec(),
            7u16.to_be_bytes().to_vec(),
            b"pending".to_vec(),
            5u16.to_be_bytes().to_vec(),
            b"scope".to_vec(),
            pending.blob_id.as_bytes().to_vec(),
        ]
        .concat(),
        "pressure-v3 pending roots have no authenticated binding bytes"
    );
    let mut historical_pending = pending.clone();
    historical_pending.authenticated_source_binding = [0; 32];
    assert_eq!(
        decode_pending_root_for_generation(
            &historical,
            PressurePendingRootEncodingGeneration::PressureV3,
        )
        .unwrap(),
        historical_pending
    );
    assert!(decode_pending_root(&historical).is_err());
    assert!(
        decode_pending_root_for_generation(
            &encoded_pending,
            PressurePendingRootEncodingGeneration::PressureV3,
        )
        .is_err()
    );
}

#[test]
fn pressure_pending_and_variant_indexes_encode_complete_exact_ordering() {
    let minimum_pending = PressurePendingRoot {
        variant_id: BlobVariantId::from_bytes([0; 32]),
        authenticated_source_binding: [0; 32],
        priority: Priority::Routine,
        acceptance_order: 1,
        completion: PressureFraction::new(0, 1).unwrap(),
        expiry: PressureExpiry::ExpiredFinite,
        topic: Topic::new("minimum").unwrap(),
        scope: Scope::new("minimum").unwrap(),
        blob_id: BlobId::from_bytes([0; 32]),
    };
    let minimum_pending_key =
        encode_pending_index_key(minimum_pending.clone(), BlobTransferId::new([0; 32]));
    assert_eq!(
        minimum_pending_key.as_slice(),
        [
            vec![2, 0, 0, 2],
            vec![0; 8],
            vec![0; 8],
            vec![0, 0, 0, 0, 0, 0, 0, 1],
            vec![0, 0, 0, 0, 0, 0, 0, 1],
            vec![0; 32],
        ]
        .concat()
    );
    let decoded_minimum = decode_pending_index_key(&minimum_pending_key).unwrap();
    assert_eq!(decoded_minimum.priority, minimum_pending.priority);
    assert_eq!(decoded_minimum.completion, minimum_pending.completion);
    assert_eq!(decoded_minimum.acceptance_order, 1);
    assert_eq!(decoded_minimum.transfer_id, BlobTransferId::new([0; 32]));
    let maximum_pending = PressurePendingRoot {
        variant_id: BlobVariantId::from_bytes([0xff; 32]),
        authenticated_source_binding: [0xff; 32],
        priority: Priority::Flash,
        acceptance_order: u64::MAX,
        completion: PressureFraction::new(u64::MAX, u64::MAX).unwrap(),
        expiry: PressureExpiry::Durable,
        topic: Topic::new("maximum").unwrap(),
        scope: Scope::new("maximum").unwrap(),
        blob_id: BlobId::from_bytes([0xff; 32]),
    };
    let maximum_transfer = BlobTransferId::new([0xff; 32]);
    let maximum_pending_key = encode_pending_index_key(maximum_pending.clone(), maximum_transfer);
    assert_eq!(
        maximum_pending_key.as_slice(),
        [
            vec![2, 3, 0, 2],
            vec![0; 8],
            vec![0xff; 8],
            vec![0xff; 8],
            vec![0xff; 8],
            vec![0xff; 32],
        ]
        .concat()
    );
    let decoded_pending = decode_pending_index_key(&maximum_pending_key).unwrap();
    assert_eq!(decoded_pending.transfer_id, maximum_transfer);
    assert_eq!(decoded_pending.priority, maximum_pending.priority);
    assert_eq!(
        decoded_pending.acceptance_order,
        maximum_pending.acceptance_order
    );
    assert_eq!(decoded_pending.completion, maximum_pending.completion);
    assert_eq!(decoded_pending.expiry, maximum_pending.expiry);
    assert!(
        decode_pending_index_key(&maximum_pending_key[..maximum_pending_key.len() - 1]).is_err()
    );
    let mut malformed_pending = maximum_pending_key;
    malformed_pending[0] = PRESSURE_RECORD_VERSION.wrapping_add(1);
    assert!(decode_pending_index_key(&malformed_pending).is_err());
    let mut zero_denominator = maximum_pending_key;
    zero_denominator[20..28].fill(0);
    assert!(decode_pending_index_key(&zero_denominator).is_err());
    let mut durable_with_deadline = maximum_pending_key;
    durable_with_deadline[11] = 1;
    assert!(decode_pending_index_key(&durable_with_deadline).is_err());
    let mut zero_order = minimum_pending_key;
    zero_order[28..36].fill(0);
    assert!(decode_pending_index_key(&zero_order).is_err());

    let maximum_variant = BlobVariantId::from_bytes([0xff; 32]);
    let maximum_summary = PressureVariantSummary {
        effective_priority: Priority::Flash,
        minimum_root_acceptance_order: u64::MAX,
        committed_progress: PressureFraction::new(u64::MAX, u64::MAX).unwrap(),
        finalized: true,
        publication_roots: super::PRESSURE_VARIANT_HAS_FINITE_ROOT_MASK - 1,
        pending_roots: u64::MAX,
        final_reference_expiry: PressureExpiry::Durable,
        has_finite_roots: true,
    };
    let maximum_variant_key = encode_variant_index_key(maximum_summary, maximum_variant);
    assert_eq!(
        maximum_variant_key.as_slice(),
        [
            vec![2, 3, 1, 2],
            vec![0; 8],
            vec![0xff; 8],
            vec![0xff; 8],
            vec![0xff; 8],
            vec![0xff; 32],
            vec![0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            vec![0xff; 8],
        ]
        .concat()
    );
    assert_eq!(
        decode_variant_index_key(&maximum_variant_key).unwrap(),
        (
            PressureVariantSummary {
                has_finite_roots: false,
                ..maximum_summary
            },
            maximum_variant,
        )
    );
    assert!(
        decode_variant_index_key(&maximum_variant_key[..maximum_variant_key.len() - 1]).is_err()
    );
    let mut malformed_variant = maximum_variant_key;
    malformed_variant[0] = PRESSURE_RECORD_VERSION.wrapping_add(1);
    assert!(decode_variant_index_key(&malformed_variant).is_err());
    let mut invalid_finalization = maximum_variant_key;
    invalid_finalization[2] = 2;
    assert!(decode_variant_index_key(&invalid_finalization).is_err());
    let mut variant_zero_denominator = maximum_variant_key;
    variant_zero_denominator[20..28].fill(0);
    assert!(decode_variant_index_key(&variant_zero_denominator).is_err());
    let mut variant_durable_with_deadline = maximum_variant_key;
    variant_durable_with_deadline[11] = 1;
    assert!(decode_variant_index_key(&variant_durable_with_deadline).is_err());
    let mut variant_zero_order = maximum_variant_key;
    variant_zero_order[28..36].fill(0);
    assert!(decode_variant_index_key(&variant_zero_order).is_err());
    let mut variant_without_roots = maximum_variant_key;
    variant_without_roots[68..84].fill(0);
    assert!(decode_variant_index_key(&variant_without_roots).is_err());
    let minimum_summary = PressureVariantSummary {
        effective_priority: Priority::Routine,
        minimum_root_acceptance_order: 1,
        committed_progress: PressureFraction::new(0, 1).unwrap(),
        finalized: false,
        publication_roots: 0,
        pending_roots: 1,
        final_reference_expiry: PressureExpiry::ExpiredFinite,
        has_finite_roots: true,
    };
    let minimum_variant_key =
        encode_variant_index_key(minimum_summary, BlobVariantId::from_bytes([0; 32]));
    assert_eq!(
        minimum_variant_key.as_slice(),
        [
            vec![2, 0, 0, 2],
            vec![0; 8],
            vec![0; 8],
            vec![0, 0, 0, 0, 0, 0, 0, 1],
            vec![0, 0, 0, 0, 0, 0, 0, 1],
            vec![0; 32],
            vec![0; 8],
            vec![0, 0, 0, 0, 0, 0, 0, 1],
        ]
        .concat()
    );
    assert_eq!(
        decode_variant_index_key(&minimum_variant_key).unwrap(),
        (
            PressureVariantSummary {
                final_reference_expiry: PressureExpiry::Durable,
                has_finite_roots: false,
                ..minimum_summary
            },
            BlobVariantId::from_bytes([0; 32]),
        )
    );
    assert_eq!(
        <super::PressureVariantIndexKey as redb::Key>::compare(
            &minimum_variant_key,
            &maximum_variant_key,
        ),
        Ordering::Less,
    );

    let lower = PressurePendingRoot {
        completion: PressureFraction::new(u64::MAX - 2, u64::MAX - 1).unwrap(),
        acceptance_order: 9,
        ..maximum_pending.clone()
    };
    let higher = PressurePendingRoot {
        completion: PressureFraction::new(u64::MAX - 1, u64::MAX).unwrap(),
        acceptance_order: 1,
        ..maximum_pending
    };
    assert_eq!(
        <super::PressurePendingIndexKey as redb::Key>::compare(
            &encode_pending_index_key(lower, BlobTransferId::new([0x77; 32])),
            &encode_pending_index_key(higher, BlobTransferId::new([0x78; 32])),
        ),
        Ordering::Less,
    );
}

#[test]
fn pressure_index_comparators_keep_equivalent_fraction_bytes_distinct() {
    let pending = PressurePendingRoot {
        variant_id: BlobVariantId::from_bytes([0x11; 32]),
        authenticated_source_binding: [0x12; 32],
        priority: Priority::Routine,
        acceptance_order: 7,
        completion: PressureFraction::new(1, 2).unwrap(),
        expiry: PressureExpiry::Durable,
        topic: Topic::new("topic").unwrap(),
        scope: Scope::new("scope").unwrap(),
        blob_id: BlobId::from_bytes([0x22; 32]),
    };
    let transfer = BlobTransferId::new([0x33; 32]);
    let reduced_pending = encode_pending_index_key(pending.clone(), transfer);
    let equivalent_pending = encode_pending_index_key(
        PressurePendingRoot {
            completion: PressureFraction::new(2, 4).unwrap(),
            ..pending.clone()
        },
        transfer,
    );
    assert_eq!(
        <super::PressurePendingIndexKey as redb::Key>::compare(
            &reduced_pending,
            &equivalent_pending,
        ),
        Ordering::Less,
    );
    let earlier_order = encode_pending_index_key(
        PressurePendingRoot {
            acceptance_order: 6,
            completion: PressureFraction::new(2, 4).unwrap(),
            ..pending.clone()
        },
        BlobTransferId::new([0xff; 32]),
    );
    assert_eq!(
        <super::PressurePendingIndexKey as redb::Key>::compare(&earlier_order, &reduced_pending,),
        Ordering::Less,
        "semantic acceptance order must precede the raw-fraction tie-break",
    );
    let earlier_identity = encode_pending_index_key(
        PressurePendingRoot {
            completion: PressureFraction::new(2, 4).unwrap(),
            ..pending
        },
        BlobTransferId::new([0x22; 32]),
    );
    assert_eq!(
        <super::PressurePendingIndexKey as redb::Key>::compare(&earlier_identity, &reduced_pending,),
        Ordering::Less,
        "candidate identity must precede the raw-fraction tie-break",
    );

    let variant = BlobVariantId::from_bytes([0x44; 32]);
    let summary = PressureVariantSummary {
        effective_priority: Priority::Routine,
        minimum_root_acceptance_order: 7,
        committed_progress: PressureFraction::new(1, 2).unwrap(),
        finalized: false,
        publication_roots: 0,
        pending_roots: 1,
        final_reference_expiry: PressureExpiry::Durable,
        has_finite_roots: false,
    };
    let reduced_variant = encode_variant_index_key(summary, variant);
    let equivalent_variant = encode_variant_index_key(
        PressureVariantSummary {
            committed_progress: PressureFraction::new(2, 4).unwrap(),
            ..summary
        },
        variant,
    );
    assert_eq!(
        <super::PressureVariantIndexKey as redb::Key>::compare(
            &reduced_variant,
            &equivalent_variant,
        ),
        Ordering::Less,
    );
    let earlier_variant_identity = encode_variant_index_key(
        PressureVariantSummary {
            committed_progress: PressureFraction::new(2, 4).unwrap(),
            ..summary
        },
        BlobVariantId::from_bytes([0x33; 32]),
    );
    assert_eq!(
        <super::PressureVariantIndexKey as redb::Key>::compare(
            &earlier_variant_identity,
            &reduced_variant,
        ),
        Ordering::Less,
        "variant identity must precede the raw-fraction tie-break",
    );
}

#[test]
fn pressure_content_key_retains_and_validates_complete_identity() {
    let minimum = PressurePublicationRoot {
        variant_id: BlobVariantId::from_bytes([0; 32]),
        semantic_id: BlobSemanticId::new([0; 32]),
        priority: Priority::Routine,
        acceptance_order: 1,
        expiry: PressureExpiry::Durable,
        topic: Topic::new("-").unwrap(),
        scope: Scope::new("-").unwrap(),
        blob_id: BlobId::from_bytes([0; 32]),
    };
    let minimum_transfer = BlobTransferId::new([0; 32]);
    let minimum_key = encode_content_publication_key(&minimum, minimum_transfer).unwrap();
    assert_eq!(
        minimum_key,
        [
            vec![2],
            vec![
                15, 100, 135, 151, 250, 42, 136, 95, 239, 94, 144, 174, 168, 53, 15, 160, 229, 46,
                40, 122, 143, 158, 69, 237, 125, 96, 244, 158, 177, 96, 166, 189,
            ],
            vec![0, 1, b'-', 0, 1, b'-'],
            vec![0; 32],
            vec![0, 1, 2],
            vec![0; 8],
            vec![0, 0, 0, 0, 0, 0, 0, 1],
            vec![0; 32],
        ]
        .concat()
    );
    let maximum_name = "z".repeat(128);
    let maximum = PressurePublicationRoot {
        variant_id: BlobVariantId::from_bytes([0xff; 32]),
        semantic_id: BlobSemanticId::new([0xff; 32]),
        priority: Priority::Flash,
        acceptance_order: u64::MAX,
        expiry: PressureExpiry::Finite(u64::MAX),
        topic: Topic::new(maximum_name.clone()).unwrap(),
        scope: Scope::new(maximum_name).unwrap(),
        blob_id: BlobId::from_bytes([0xff; 32]),
    };
    let maximum_transfer = BlobTransferId::new([0xff; 32]);
    let maximum_key = encode_content_publication_key(&maximum, maximum_transfer).unwrap();
    assert_eq!(
        maximum_key,
        [
            vec![2],
            vec![
                167, 122, 171, 102, 27, 246, 210, 76, 79, 242, 211, 146, 78, 208, 106, 13, 156,
                238, 0, 106, 209, 184, 115, 21, 139, 204, 41, 29, 12, 38, 68, 171,
            ],
            vec![0, 128],
            vec![b'z'; 128],
            vec![0, 128],
            vec![b'z'; 128],
            vec![0xff; 32],
            vec![3, 1, 2],
            vec![0; 8],
            vec![0xff; 8],
            vec![0xff; 32],
        ]
        .concat()
    );
    assert_eq!(
        decode_content_publication_key(&minimum_key)
            .unwrap()
            .publication,
        PressurePublicationKey {
            priority: Priority::Routine,
            expiry: PressureExpiry::Durable,
            acceptance_order: 1,
            transfer_id: minimum_transfer,
        }
    );
    assert_eq!(
        decode_content_publication_key(&maximum_key)
            .unwrap()
            .publication
            .transfer_id,
        maximum_transfer
    );
    assert!(decode_content_publication_key(&minimum_key[..minimum_key.len() - 1]).is_err());
    let mut malformed = minimum_key;
    malformed[0] = PRESSURE_RECORD_VERSION.wrapping_add(1);
    assert!(decode_content_publication_key(&malformed).is_err());
    let mut invalid_completion =
        encode_content_publication_key(&minimum, minimum_transfer).expect("minimum content key");
    invalid_completion[72] = 0;
    assert!(decode_content_publication_key(&invalid_completion).is_err());
    let mut zero_order =
        encode_content_publication_key(&minimum, minimum_transfer).expect("minimum content key");
    zero_order[82..90].fill(0);
    assert!(decode_content_publication_key(&zero_order).is_err());
    let mut contradictory_identity =
        encode_content_publication_key(&maximum, maximum_transfer).unwrap();
    contradictory_identity[35] ^= 1;
    assert!(decode_content_publication_key(&contradictory_identity).is_err());
}

#[test]
fn pressure_fraction_comparison_is_exact_beyond_f64_precision() {
    let lower = PressureFraction::new(u64::MAX - 2, u64::MAX - 1).unwrap();
    let higher = PressureFraction::new(u64::MAX - 1, u64::MAX).unwrap();
    assert_eq!(
        lower.numerator() as f64 / lower.denominator() as f64,
        higher.numerator() as f64 / higher.denominator() as f64
    );
    assert_eq!(compare_pressure_fraction(lower, higher), Ordering::Less);
    assert_eq!(compare_pressure_fraction(higher, lower), Ordering::Greater);
    assert_eq!(compare_pressure_fraction(lower, lower), Ordering::Equal);

    assert!(PressureFraction::new(0, 0).is_err());
    assert!(PressureFraction::new(2, 1).is_err());
    let near_max = PressureFraction::new(u64::MAX - 1, u64::MAX).unwrap();
    assert_eq!(
        compare_pressure_fraction(near_max, PressureFraction::ONE),
        Ordering::Less
    );
}

#[test]
fn pressure_recovery_demand_is_fixed_size_and_binds_full_content_identity() {
    // Break caught: retaining only the content digest permits a digest
    // bucket row for another topic/scope/Blob identity to be selected.
    assert!(!std::mem::needs_drop::<super::BlobCapacityRecoveryDemand>());
    let identity = super::PressureContentIdentity::new(
        &Topic::new("selected-blob").unwrap(),
        &Scope::new("mission/selected-blob").unwrap(),
        BlobId::from_bytes([0x44; 32]),
    )
    .unwrap();
    assert!(identity.matches(
        &Topic::new("selected-blob").unwrap(),
        &Scope::new("mission/selected-blob").unwrap(),
        BlobId::from_bytes([0x44; 32]),
    ));
    assert!(!identity.matches(
        &Topic::new("selected-blob-other").unwrap(),
        &Scope::new("mission/selected-blob").unwrap(),
        BlobId::from_bytes([0x44; 32]),
    ));

    let demand = super::BlobCapacityRecoveryDemand::new(
        super::BlobCapacityPartition::ContentPublications(identity),
        Priority::Immediate,
        3,
    )
    .unwrap();
    assert_eq!(demand.incoming_priority(), Priority::Immediate);
    assert_eq!(demand.deficit(), 3);
    assert!(matches!(
        demand.partition(),
        super::BlobCapacityPartition::ContentPublications(actual) if actual == identity
    ));
    assert!(
        super::BlobCapacityRecoveryDemand::new(
            super::BlobCapacityPartition::AggregateItems,
            Priority::Immediate,
            0,
        )
        .is_err()
    );
}

#[test]
fn pressure_capacity_failures_map_first_partition_and_exact_deficit() {
    // Break caught: treating every capacity error as a generic depot
    // shortage can evict from the wrong partition or overclaim recovery.
    let content = super::PressureContentIdentity::new(
        &Topic::new("selected-blob").unwrap(),
        &Scope::new("mission/selected-blob").unwrap(),
        BlobId::from_bytes([0x71; 32]),
    )
    .unwrap();
    let context = super::BlobCapacityRecoveryContext::new(Priority::Immediate)
        .with_content(content)
        .with_depot_units(3, 1);
    let cases = [
        (
            StoreError::ItemLimitExceeded {
                current: 9,
                limit: 9,
            },
            super::BlobCapacityPartition::AggregateItems,
            1,
        ),
        (
            StoreError::PayloadByteLimitExceeded {
                current: 90,
                incoming: 15,
                limit: 100,
            },
            super::BlobCapacityPartition::AggregateBytes,
            5,
        ),
        (
            StoreError::Blob(super::BlobStoreError::PublicationLimitExceeded {
                current: 1_024,
                limit: 1_024,
            }),
            super::BlobCapacityPartition::ContentPublications(content),
            1,
        ),
        (
            StoreError::Blob(super::BlobStoreError::NetworkStagingRowLimitExceeded {
                current: 9_999,
                incoming: 3,
                limit: 10_000,
            }),
            super::BlobCapacityPartition::NetworkStagingRows,
            2,
        ),
        (
            StoreError::Blob(super::BlobStoreError::NetworkStagingByteLimitExceeded {
                current: 100,
                incoming: 25,
                limit: 110,
            }),
            super::BlobCapacityPartition::NetworkStagingBytes,
            15,
        ),
        (
            StoreError::Blob(super::BlobStoreError::DepotByteLimitExceeded {
                current: 100,
                incoming: 25,
                limit: 110,
            }),
            super::BlobCapacityPartition::DepotBytes,
            15,
        ),
        (
            StoreError::Blob(super::BlobStoreError::DepotChunkLimitExceeded {
                current: 99,
                limit: 100,
            }),
            super::BlobCapacityPartition::DepotChunks,
            2,
        ),
        (
            StoreError::Blob(super::BlobStoreError::DepotVariantLimitExceeded {
                current: 4,
                limit: 4,
            }),
            super::BlobCapacityPartition::DepotVariants,
            1,
        ),
        (
            StoreError::Blob(super::BlobStoreError::OperationByteLimitExceeded {
                current: 500,
                incoming: 20,
                limit: 510,
            }),
            super::BlobCapacityPartition::Operation,
            10,
        ),
        (
            StoreError::Blob(super::BlobStoreError::PublicationLifecycleCapacity {
                required_rows: 12,
                max_rows: 10,
            }),
            super::BlobCapacityPartition::PublicationLifecycle,
            2,
        ),
    ];
    for (error, partition, deficit) in cases {
        let demand = super::capacity_recovery_demand(&error, context)
            .unwrap()
            .expect("eligible typed capacity failure");
        assert_eq!(demand.partition(), partition);
        assert_eq!(demand.deficit(), deficit);
        assert_eq!(demand.incoming_priority(), Priority::Immediate);
    }

    let cleanup_only = [
        StoreError::Blob(super::BlobStoreError::CausalFrontierLimitExceeded {
            current: 64,
            limit: 64,
        }),
        StoreError::Blob(super::BlobStoreError::LineageFenceCapacity {
            required_rows: 2,
            required_bytes: 2,
            max_rows: 1,
            max_bytes: 1,
        }),
        StoreError::Blob(super::BlobStoreError::ReplayFenceCapacity {
            required_rows: 2,
            required_bytes: 2,
            max_rows: 1,
            max_bytes: 1,
        }),
        StoreError::Blob(super::BlobStoreError::LeaseCapacity),
    ];
    for error in cleanup_only {
        assert_eq!(
            super::capacity_recovery_demand(&error, context).unwrap(),
            None
        );
    }
}

#[test]
fn pressure_publication_selection_is_strict_partition_specific_and_content_exact() {
    // Break caught: a global scan, <= priority predicate, or digest-only
    // content lookup can evict protected or unrelated publications.
    let (path, database) = pressure_database("publication-selection");
    let low_transfer = BlobTransferId::new([0x11; 32]);
    let equal_transfer = BlobTransferId::new([0x22; 32]);
    let other_transfer = BlobTransferId::new([0x33; 32]);
    let low = PressurePublicationRoot {
        variant_id: BlobVariantId::from_bytes([0x41; 32]),
        semantic_id: BlobSemanticId::new([0x51; 32]),
        priority: Priority::Routine,
        acceptance_order: 2,
        expiry: PressureExpiry::Durable,
        topic: Topic::new("selected-blob").unwrap(),
        scope: Scope::new("mission/selected-blob").unwrap(),
        blob_id: BlobId::from_bytes([0x61; 32]),
    };
    let equal = PressurePublicationRoot {
        variant_id: BlobVariantId::from_bytes([0x42; 32]),
        semantic_id: BlobSemanticId::new([0x52; 32]),
        priority: Priority::Immediate,
        acceptance_order: 1,
        expiry: PressureExpiry::Durable,
        topic: low.topic.clone(),
        scope: low.scope.clone(),
        blob_id: low.blob_id,
    };
    let other = PressurePublicationRoot {
        variant_id: BlobVariantId::from_bytes([0x43; 32]),
        semantic_id: BlobSemanticId::new([0x53; 32]),
        priority: Priority::Routine,
        acceptance_order: 1,
        expiry: PressureExpiry::Durable,
        topic: Topic::new("other-topic").unwrap(),
        scope: low.scope.clone(),
        blob_id: low.blob_id,
    };
    {
        let write = database.begin_write().unwrap();
        let mut roots = write
            .open_table(super::BLOB_PRESSURE_PUBLICATION_ROOTS)
            .unwrap();
        let mut global = write.open_table(super::BLOB_PRESSURE_PUBLICATIONS).unwrap();
        let mut content = write
            .open_table(super::BLOB_PRESSURE_CONTENT_PUBLICATIONS)
            .unwrap();
        for (transfer, root) in [
            (low_transfer, &low),
            (equal_transfer, &equal),
            (other_transfer, &other),
        ] {
            let encoded = super::encode_publication_root(root).unwrap();
            roots
                .insert(transfer.as_bytes().as_slice(), encoded.as_slice())
                .unwrap();
            let key = super::encode_publication_key(super::PressurePublicationKey {
                priority: root.priority,
                expiry: root.expiry,
                acceptance_order: root.acceptance_order,
                transfer_id: transfer,
            });
            global.insert(key.as_slice(), &[] as &[u8]).unwrap();
            let key = super::encode_content_publication_key(root, transfer).unwrap();
            content.insert(key.as_slice(), &[] as &[u8]).unwrap();
        }
        drop(content);
        drop(global);
        drop(roots);
        write.commit().unwrap();
    }

    let budget = super::BlobPressureRecoveryBudget::new(8, 4_096, 2, 2, 1).unwrap();
    let read = database.begin_read().unwrap();
    let global = super::select_pressure_candidate_read(
        &read,
        super::BlobCapacityRecoveryDemand::new(
            super::BlobCapacityPartition::AggregateItems,
            Priority::Immediate,
            1,
        )
        .unwrap(),
        budget,
    )
    .unwrap();
    assert!(global.proven());
    assert_eq!(
        global.candidate(),
        Some(super::PressureCandidate::Publication(other_transfer))
    );

    let protected = super::select_pressure_candidate_read(
        &read,
        super::BlobCapacityRecoveryDemand::new(
            super::BlobCapacityPartition::AggregateItems,
            Priority::Routine,
            1,
        )
        .unwrap(),
        budget,
    )
    .unwrap();
    assert!(protected.proven());
    assert_eq!(protected.candidate(), None);

    let identity =
        super::PressureContentIdentity::new(&low.topic, &low.scope, low.blob_id).unwrap();
    let content = super::select_pressure_candidate_read(
        &read,
        super::BlobCapacityRecoveryDemand::new(
            super::BlobCapacityPartition::ContentPublications(identity),
            Priority::Immediate,
            1,
        )
        .unwrap(),
        budget,
    )
    .unwrap();
    assert_eq!(
        content.candidate(),
        Some(super::PressureCandidate::Publication(low_transfer))
    );

    let cleanup_only = super::select_pressure_candidate_read(
        &read,
        super::BlobCapacityRecoveryDemand::new(
            super::BlobCapacityPartition::Operation,
            Priority::Flash,
            1,
        )
        .unwrap(),
        budget,
    )
    .unwrap();
    assert!(cleanup_only.proven());
    assert_eq!(cleanup_only.candidate(), None);
    assert_eq!(cleanup_only.rows_examined(), 0);
    drop(read);
    drop(database);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn pressure_real_indexes_persist_expiry_without_activating_selection() {
    // Task 3 retains authoritative finite expiry in roots and summaries,
    // while the pre-Task-4 selector continues to use acceptance/progress.
    let (path, database) = pressure_database("expiry-persisted-selection-inactive");
    let durable_transfer = BlobTransferId::new([0x91; 32]);
    let finite_transfer = BlobTransferId::new([0x92; 32]);
    let durable_variant = BlobVariantId::from_bytes([0xa1; 32]);
    let finite_variant = BlobVariantId::from_bytes([0xa2; 32]);
    let topic = Topic::new("durable-order").unwrap();
    let scope = Scope::new("mission/durable-order").unwrap();
    let blob_id = BlobId::from_bytes([0xb1; 32]);
    let durable_publication = PressurePublicationRoot {
        variant_id: durable_variant,
        semantic_id: BlobSemanticId::new([0xc1; 32]),
        priority: Priority::Routine,
        acceptance_order: 1,
        expiry: PressureExpiry::Durable,
        topic: topic.clone(),
        scope: scope.clone(),
        blob_id,
    };
    let finite_publication = PressurePublicationRoot {
        variant_id: finite_variant,
        semantic_id: BlobSemanticId::new([0xc2; 32]),
        priority: Priority::Routine,
        acceptance_order: 9,
        expiry: PressureExpiry::ExpiredFinite,
        topic: topic.clone(),
        scope: scope.clone(),
        blob_id,
    };
    let durable_pending = PressurePendingRoot {
        variant_id: durable_variant,
        authenticated_source_binding: [0xd1; 32],
        priority: Priority::Routine,
        acceptance_order: 1,
        completion: PressureFraction::new(1, 2).unwrap(),
        expiry: PressureExpiry::Durable,
        topic: topic.clone(),
        scope: scope.clone(),
        blob_id,
    };
    let finite_pending = PressurePendingRoot {
        variant_id: finite_variant,
        authenticated_source_binding: [0xd2; 32],
        priority: Priority::Routine,
        acceptance_order: 9,
        completion: PressureFraction::new(1, 2).unwrap(),
        expiry: PressureExpiry::ExpiredFinite,
        topic,
        scope,
        blob_id,
    };
    let durable_summary = PressureVariantSummary {
        effective_priority: Priority::Routine,
        minimum_root_acceptance_order: 1,
        committed_progress: PressureFraction::new(1, 2).unwrap(),
        finalized: false,
        publication_roots: 0,
        pending_roots: 1,
        final_reference_expiry: PressureExpiry::Durable,
        has_finite_roots: false,
    };
    let finite_summary = PressureVariantSummary {
        effective_priority: Priority::Routine,
        minimum_root_acceptance_order: 9,
        committed_progress: PressureFraction::new(1, 2).unwrap(),
        finalized: false,
        publication_roots: 0,
        pending_roots: 1,
        final_reference_expiry: PressureExpiry::ExpiredFinite,
        has_finite_roots: true,
    };
    {
        let write = database.begin_write().unwrap();
        let mut publication_roots = write
            .open_table(super::BLOB_PRESSURE_PUBLICATION_ROOTS)
            .unwrap();
        let mut publications = write.open_table(super::BLOB_PRESSURE_PUBLICATIONS).unwrap();
        let mut pending_roots = write
            .open_table(super::BLOB_PRESSURE_PENDING_ROOTS)
            .unwrap();
        let mut pending = write
            .open_table(super::BLOB_PRESSURE_PENDING_SOURCES)
            .unwrap();
        let mut summaries = write
            .open_table(super::BLOB_PRESSURE_VARIANT_SUMMARIES)
            .unwrap();
        let mut variants = write.open_table(super::BLOB_PRESSURE_VARIANTS).unwrap();
        for (transfer, root) in [
            (durable_transfer, &durable_publication),
            (finite_transfer, &finite_publication),
        ] {
            let encoded = super::encode_publication_root(root).unwrap();
            publication_roots
                .insert(transfer.as_bytes().as_slice(), encoded.as_slice())
                .unwrap();
            publications
                .insert(
                    super::encode_publication_key(super::PressurePublicationKey {
                        priority: root.priority,
                        expiry: root.expiry,
                        acceptance_order: root.acceptance_order,
                        transfer_id: transfer,
                    })
                    .as_slice(),
                    &[] as &[u8],
                )
                .unwrap();
        }
        for (transfer, root) in [
            (durable_transfer, &durable_pending),
            (finite_transfer, &finite_pending),
        ] {
            let encoded = super::encode_pending_root(root).unwrap();
            pending_roots
                .insert(transfer.as_bytes().as_slice(), encoded.as_slice())
                .unwrap();
            pending
                .insert(
                    &super::encode_pending_index_key(root.clone(), transfer),
                    &[] as &[u8],
                )
                .unwrap();
        }
        for (variant, summary) in [
            (durable_variant, durable_summary),
            (finite_variant, finite_summary),
        ] {
            let encoded = super::encode_variant_summary(summary);
            summaries
                .insert(variant.as_bytes().as_slice(), encoded.as_slice())
                .unwrap();
            variants
                .insert(
                    &super::encode_variant_index_key(summary, variant),
                    &[] as &[u8],
                )
                .unwrap();
        }
        drop(variants);
        drop(summaries);
        drop(pending);
        drop(pending_roots);
        drop(publications);
        drop(publication_roots);
        write.commit().unwrap();
    }
    let budget = super::BlobPressureRecoveryBudget::new(8, 8_192, 2, 2, 1).unwrap();
    let read = database.begin_read().unwrap();
    for (partition, expected) in [
        (
            super::BlobCapacityPartition::AggregateItems,
            super::PressureCandidate::Publication(durable_transfer),
        ),
        (
            super::BlobCapacityPartition::NetworkStagingRows,
            super::PressureCandidate::PendingSource(durable_transfer),
        ),
        (
            super::BlobCapacityPartition::DepotVariants,
            super::PressureCandidate::Variant(durable_variant),
        ),
    ] {
        let selected = super::select_pressure_candidate_read(
            &read,
            super::BlobCapacityRecoveryDemand::new(partition, Priority::Immediate, 1).unwrap(),
            budget,
        )
        .unwrap();
        assert!(selected.proven());
        assert_eq!(selected.candidate(), Some(expected));
    }
    assert_eq!(
        super::decode_publication_root(
            read.open_table(super::BLOB_PRESSURE_PUBLICATION_ROOTS)
                .unwrap()
                .get(finite_transfer.as_bytes().as_slice())
                .unwrap()
                .unwrap()
                .value(),
        )
        .unwrap()
        .expiry,
        PressureExpiry::ExpiredFinite
    );
    assert_eq!(
        super::decode_variant_summary(
            read.open_table(super::BLOB_PRESSURE_VARIANT_SUMMARIES)
                .unwrap()
                .get(finite_variant.as_bytes().as_slice())
                .unwrap()
                .unwrap()
                .value(),
        )
        .unwrap()
        .final_reference_expiry,
        PressureExpiry::ExpiredFinite
    );
    drop(read);
    drop(database);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn pressure_expiry_encoding_orders_expired_live_finite_then_durable() {
    let mut expired = [0u8; 9];
    let mut live = [0u8; 9];
    let mut durable = [0u8; 9];
    super::encode_fixed_expiry(PressureExpiry::ExpiredFinite, &mut expired);
    super::encode_fixed_expiry(PressureExpiry::Finite(17), &mut live);
    super::encode_fixed_expiry(PressureExpiry::Durable, &mut durable);

    assert!(expired < live);
    assert!(live < durable);
    assert_eq!(
        super::decode_fixed_expiry(&expired).unwrap(),
        PressureExpiry::ExpiredFinite
    );
    assert_eq!(
        super::decode_fixed_expiry(&live).unwrap(),
        PressureExpiry::Finite(17)
    );
    assert_eq!(
        super::decode_fixed_expiry(&durable).unwrap(),
        PressureExpiry::Durable
    );
}

#[test]
fn pressure_real_publication_index_ignores_deadline_until_task_four() {
    // All candidates tie on priority and acceptance order, so the
    // pre-Task-4 selector uses exact transfer identity, not deadline.
    let (path, database) = pressure_database("real-publication-finite-and-identity");
    let topic = Topic::new("finite-publication-order").unwrap();
    let scope = Scope::new("mission/finite-publication-order").unwrap();
    let blob_id = BlobId::from_bytes([0xd2; 32]);
    let cases = [(0x31, 10), (0x32, 10), (0x20, 20)];
    {
        let write = database.begin_write().unwrap();
        let mut roots = write
            .open_table(super::BLOB_PRESSURE_PUBLICATION_ROOTS)
            .unwrap();
        let mut index = write.open_table(super::BLOB_PRESSURE_PUBLICATIONS).unwrap();
        for (identity, deadline) in cases {
            let transfer = BlobTransferId::new([identity; 32]);
            let root = PressurePublicationRoot {
                variant_id: BlobVariantId::from_bytes([identity + 0x40; 32]),
                semantic_id: BlobSemanticId::new([identity + 0x60; 32]),
                priority: Priority::Routine,
                acceptance_order: 7,
                expiry: PressureExpiry::Finite(deadline),
                topic: topic.clone(),
                scope: scope.clone(),
                blob_id,
            };
            roots
                .insert(
                    transfer.as_bytes().as_slice(),
                    super::encode_publication_root(&root).unwrap().as_slice(),
                )
                .unwrap();
            index
                .insert(
                    super::encode_publication_key(super::PressurePublicationKey {
                        priority: root.priority,
                        expiry: root.expiry,
                        acceptance_order: root.acceptance_order,
                        transfer_id: transfer,
                    })
                    .as_slice(),
                    &[] as &[u8],
                )
                .unwrap();
        }
        drop(index);
        drop(roots);
        write.commit().unwrap();
    }

    let budget = super::BlobPressureRecoveryBudget::new(16, 16 * 1024, 3, 3, 1).unwrap();
    for expected in [0x20, 0x31, 0x32] {
        let read = database.begin_read().unwrap();
        let selection = super::select_pressure_candidate_read(
            &read,
            super::BlobCapacityRecoveryDemand::new(
                super::BlobCapacityPartition::AggregateItems,
                Priority::Immediate,
                1,
            )
            .unwrap(),
            budget,
        )
        .unwrap();
        assert_eq!(
            selection.candidate(),
            Some(super::PressureCandidate::Publication(BlobTransferId::new(
                [expected; 32]
            )))
        );
        drop(read);

        let write = database.begin_write().unwrap();
        let transfer = BlobTransferId::new([expected; 32]);
        let encoded = write
            .open_table(super::BLOB_PRESSURE_PUBLICATION_ROOTS)
            .unwrap()
            .remove(transfer.as_bytes().as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        let root = super::decode_publication_root(&encoded).unwrap();
        write
            .open_table(super::BLOB_PRESSURE_PUBLICATIONS)
            .unwrap()
            .remove(
                super::encode_publication_key(super::PressurePublicationKey {
                    priority: root.priority,
                    expiry: root.expiry,
                    acceptance_order: root.acceptance_order,
                    transfer_id: transfer,
                })
                .as_slice(),
            )
            .unwrap()
            .unwrap();
        write.commit().unwrap();
    }
    drop(database);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn pressure_real_pending_and_variant_indexes_obey_progress_order_and_exact_ties() {
    let (path, database) = pressure_database("real-progress-and-ties");
    let topic = Topic::new("progress-order").unwrap();
    let scope = Scope::new("mission/progress-order").unwrap();
    let blob_id = BlobId::from_bytes([0xd1; 32]);
    let pending_cases = [
        (0x14, 9, PressureFraction::new(0, 2).unwrap()),
        (0x13, 2, PressureFraction::new(0, 2).unwrap()),
        (0x12, 2, PressureFraction::new(0, 2).unwrap()),
        (0x11, 1, PressureFraction::new(1, 2).unwrap()),
    ];
    let variant_cases = [
        (0x24, false, 9, PressureFraction::new(0, 2).unwrap()),
        (0x23, false, 2, PressureFraction::new(0, 2).unwrap()),
        (0x22, false, 2, PressureFraction::new(0, 2).unwrap()),
        (0x21, false, 1, PressureFraction::new(1, 2).unwrap()),
        (0x20, true, 1, PressureFraction::ONE),
    ];
    {
        let write = database.begin_write().unwrap();
        let mut pending_roots = write
            .open_table(super::BLOB_PRESSURE_PENDING_ROOTS)
            .unwrap();
        let mut pending_index = write
            .open_table(super::BLOB_PRESSURE_PENDING_SOURCES)
            .unwrap();
        for (identity, order, completion) in pending_cases {
            let transfer = BlobTransferId::new([identity; 32]);
            let root = PressurePendingRoot {
                variant_id: BlobVariantId::from_bytes([identity; 32]),
                authenticated_source_binding: [identity.wrapping_add(1); 32],
                priority: Priority::Routine,
                acceptance_order: order,
                completion,
                expiry: PressureExpiry::Durable,
                topic: topic.clone(),
                scope: scope.clone(),
                blob_id,
            };
            let encoded = super::encode_pending_root(&root).unwrap();
            pending_roots
                .insert(transfer.as_bytes().as_slice(), encoded.as_slice())
                .unwrap();
            pending_index
                .insert(
                    &super::encode_pending_index_key(root, transfer),
                    &[] as &[u8],
                )
                .unwrap();
        }
        let mut summaries = write
            .open_table(super::BLOB_PRESSURE_VARIANT_SUMMARIES)
            .unwrap();
        let mut variant_index = write.open_table(super::BLOB_PRESSURE_VARIANTS).unwrap();
        for (identity, finalized, order, completion) in variant_cases {
            let variant = BlobVariantId::from_bytes([identity; 32]);
            let summary = PressureVariantSummary {
                effective_priority: Priority::Routine,
                minimum_root_acceptance_order: order,
                committed_progress: completion,
                finalized,
                publication_roots: u64::from(finalized),
                pending_roots: u64::from(!finalized),
                final_reference_expiry: PressureExpiry::Durable,
                has_finite_roots: false,
            };
            let encoded = super::encode_variant_summary(summary);
            summaries
                .insert(variant.as_bytes().as_slice(), encoded.as_slice())
                .unwrap();
            variant_index
                .insert(
                    &super::encode_variant_index_key(summary, variant),
                    &[] as &[u8],
                )
                .unwrap();
        }
        drop(variant_index);
        drop(summaries);
        drop(pending_index);
        drop(pending_roots);
        write.commit().unwrap();
    }

    let budget = super::BlobPressureRecoveryBudget::new(64, 64 * 1024, 8, 8, 1).unwrap();
    for expected in [0x12, 0x13, 0x14, 0x11] {
        let read = database.begin_read().unwrap();
        let selection = super::select_pressure_candidate_read(
            &read,
            super::BlobCapacityRecoveryDemand::new(
                super::BlobCapacityPartition::NetworkStagingRows,
                Priority::Immediate,
                1,
            )
            .unwrap(),
            budget,
        )
        .unwrap();
        assert_eq!(
            selection.candidate(),
            Some(super::PressureCandidate::PendingSource(
                BlobTransferId::new([expected; 32])
            ))
        );
        drop(read);
        let write = database.begin_write().unwrap();
        let transfer = BlobTransferId::new([expected; 32]);
        let encoded = write
            .open_table(super::BLOB_PRESSURE_PENDING_ROOTS)
            .unwrap()
            .remove(transfer.as_bytes().as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        let root = super::decode_pending_root(&encoded).unwrap();
        write
            .open_table(super::BLOB_PRESSURE_PENDING_SOURCES)
            .unwrap()
            .remove(&super::encode_pending_index_key(root, transfer))
            .unwrap()
            .unwrap();
        write.commit().unwrap();
    }

    for expected in [0x22, 0x23, 0x24, 0x21, 0x20] {
        let read = database.begin_read().unwrap();
        let selection = super::select_pressure_candidate_read(
            &read,
            super::BlobCapacityRecoveryDemand::new(
                super::BlobCapacityPartition::DepotVariants,
                Priority::Immediate,
                1,
            )
            .unwrap(),
            budget,
        )
        .unwrap();
        assert_eq!(
            selection.candidate(),
            Some(super::PressureCandidate::Variant(
                BlobVariantId::from_bytes([expected; 32])
            ))
        );
        drop(read);
        let write = database.begin_write().unwrap();
        let variant = BlobVariantId::from_bytes([expected; 32]);
        let encoded = write
            .open_table(super::BLOB_PRESSURE_VARIANT_SUMMARIES)
            .unwrap()
            .remove(variant.as_bytes().as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        let summary = super::decode_variant_summary(&encoded).unwrap();
        write
            .open_table(super::BLOB_PRESSURE_VARIANTS)
            .unwrap()
            .remove(&super::encode_variant_index_key(summary, variant))
            .unwrap()
            .unwrap();
        write.commit().unwrap();
    }
    drop(database);
    std::fs::remove_file(path).unwrap();
}
