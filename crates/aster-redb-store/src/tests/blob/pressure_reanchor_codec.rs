use super::*;

#[test]
fn pressure_v5_reanchor_cursors_are_fenced_independent_and_canonical() {
    let end = BlobTransferId::new([0x70; 32]);
    let position = BlobTransferId::new([0x60; 32]);
    let active = PressureReanchorCursor::Active {
        end_transfer: end,
        position: Some(position),
    };
    let complete = PressureReanchorCursor::Complete { end_transfer: end };

    assert_eq!(
        decode_reanchor_cursor(&encode_reanchor_cursor(active)).unwrap(),
        active
    );
    assert_eq!(
        decode_reanchor_cursor(&encode_reanchor_cursor(complete)).unwrap(),
        complete
    );
    assert!(decode_reanchor_cursor(&[1, 1]).is_err());
    assert!(
        decode_reanchor_cursor(&encode_reanchor_cursor(PressureReanchorCursor::Active {
            end_transfer: position,
            position: Some(end),
        }))
        .is_err()
    );

    assert_eq!(PRESSURE_V4_SCHEMA_VERSION, 4);
    assert_eq!(PRESSURE_SCHEMA_VERSION, 5);
    assert_eq!(pressure_v5_metadata_fields().len(), 5);
    assert!(pressure_v5_metadata_fields().contains(&REANCHOR_TARGET_GENERATION));
    assert!(pressure_v5_metadata_fields().contains(&REANCHOR_DIRTY));
    assert!(pressure_v5_metadata_fields().contains(&REANCHOR_NEXT_PHASE));
}

#[test]
fn pressure_v5_image_is_clean_with_valid_continuity_and_canonical_dirty_without_it() {
    // Mutations caught: marking every finite migration dirty unnecessarily
    // gates a fully projected image, while missing continuity must retain a
    // fenced dirty pass instead of pretending the image is clean.
    let transfer = BlobTransferId::new([0x81; 32]);
    let root = PressurePublicationRoot {
        variant_id: BlobVariantId::from_bytes([0x82; 32]),
        semantic_id: BlobSemanticId::new([0x83; 32]),
        priority: Priority::Routine,
        acceptance_order: 1,
        expiry: PressureExpiry::Finite(900),
        topic: Topic::new("ttl-reanchor").expect("topic"),
        scope: Scope::new("mission/ttl-reanchor").expect("scope"),
        blob_id: BlobId::from_bytes([0x84; 32]),
    };
    let mut image = PressureImage::default();
    image.publication_roots.insert(
        transfer.as_bytes().to_vec(),
        encode_publication_root(&root).expect("publication root"),
    );
    let continuity = crate::custody::LowerBoundContinuity {
        generation: 7,
        sample: aster_mesh::CustodySample {
            clock_id: [0x85; 16],
            tick_ms: 100,
        },
    };

    prepare_reanchor_image_from_continuity(&mut image, Some(continuity))
        .expect("valid-continuity image");
    assert_eq!(image.reanchor_target_generation, continuity.generation);
    assert!(!image.reanchor_dirty);
    assert_eq!(
        decode_reanchor_cursor(&image.reanchor_live_cursor).unwrap(),
        PressureReanchorCursor::EmptyComplete
    );
    assert_eq!(
        decode_reanchor_cursor(&image.reanchor_pending_cursor).unwrap(),
        PressureReanchorCursor::EmptyComplete
    );

    prepare_reanchor_image_from_continuity(&mut image, None).expect("missing-continuity image");
    assert_eq!(image.reanchor_target_generation, 0);
    assert!(image.reanchor_dirty);
    assert!(matches!(
        decode_reanchor_cursor(&image.reanchor_live_cursor).unwrap(),
        PressureReanchorCursor::Active { end_transfer, position: None }
            if end_transfer == transfer
    ));
    assert_eq!(
        decode_reanchor_cursor(&image.reanchor_pending_cursor).unwrap(),
        PressureReanchorCursor::EmptyComplete
    );
}

#[test]
fn pressure_v5_dirty_audit_rejects_generation_mismatch_and_completed_pass() {
    // Mutations caught: dirty previously bypassed all target/cursor
    // invariants, allowing a mismatched generation or a fully completed
    // pass to remain pressure-eligible forever.
    let path = std::env::temp_dir().join(format!(
        "aster-pressure-v5-dirty-audit-{}.redb",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let database = redb::Database::create(&path).expect("dirty audit database");
    let write = database.begin_write().expect("dirty audit writer");
    {
        let mut metadata = write
            .open_table(BLOB_PRESSURE_METADATA)
            .expect("pressure metadata");
        for (field, value) in [
            (PRESSURE_SCHEMA_VERSION_FIELD, PRESSURE_SCHEMA_VERSION),
            (NEXT_PENDING_ACCEPTANCE_ORDER, 1),
            (REANCHOR_TARGET_GENERATION, 9),
            (REANCHOR_DIRTY, 1),
            (REANCHOR_NEXT_PHASE, 1),
        ] {
            metadata.insert(field, value).expect("metadata row");
        }
    }
    let empty = encode_reanchor_cursor(PressureReanchorCursor::EmptyComplete);
    {
        let mut cursors = write
            .open_table(BLOB_PRESSURE_REANCHOR_CURSORS)
            .expect("reanchor cursors");
        cursors.insert(1, empty.as_slice()).expect("live cursor");
        cursors.insert(2, empty.as_slice()).expect("pending cursor");
    }
    let continuity = crate::custody::LowerBoundContinuity {
        generation: 7,
        sample: aster_mesh::CustodySample {
            clock_id: [0x86; 16],
            tick_ms: 100,
        },
    };
    assert!(
        audit_reanchor_state(
            &write.open_table(BLOB_PRESSURE_METADATA).unwrap(),
            &write.open_table(BLOB_PRESSURE_REANCHOR_CURSORS).unwrap(),
            Some(continuity),
            false,
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .is_err(),
        "dirty target must equal current continuity generation"
    );
    write
        .open_table(BLOB_PRESSURE_METADATA)
        .unwrap()
        .insert(REANCHOR_TARGET_GENERATION, continuity.generation)
        .unwrap();
    assert!(
        audit_reanchor_state(
            &write.open_table(BLOB_PRESSURE_METADATA).unwrap(),
            &write.open_table(BLOB_PRESSURE_REANCHOR_CURSORS).unwrap(),
            Some(continuity),
            false,
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .is_err(),
        "a completed dirty pass must clear atomically"
    );
    drop(write);
    drop(database);
    std::fs::remove_file(path).expect("remove dirty audit database");
}

#[test]
fn pressure_v5_reanchor_audit_rejects_clean_or_cursor_skipped_stale_finite_roots() {
    let path = std::env::temp_dir().join(format!(
        "aster-pressure-v5-root-generation-audit-{}.redb",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let database = redb::Database::create(&path).unwrap();
    let write = database.begin_write().unwrap();
    {
        let mut metadata = write.open_table(BLOB_PRESSURE_METADATA).unwrap();
        for (field, value) in [
            (PRESSURE_SCHEMA_VERSION_FIELD, PRESSURE_SCHEMA_VERSION),
            (NEXT_PENDING_ACCEPTANCE_ORDER, 1),
            (REANCHOR_TARGET_GENERATION, 7),
            (REANCHOR_DIRTY, 0),
            (REANCHOR_NEXT_PHASE, 1),
        ] {
            metadata.insert(field, value).unwrap();
        }
    }
    let empty = encode_reanchor_cursor(PressureReanchorCursor::EmptyComplete);
    {
        let mut cursors = write.open_table(BLOB_PRESSURE_REANCHOR_CURSORS).unwrap();
        cursors.insert(1, empty.as_slice()).unwrap();
        cursors.insert(2, empty.as_slice()).unwrap();
    }
    let continuity = crate::custody::LowerBoundContinuity {
        generation: 8,
        sample: aster_mesh::CustodySample {
            clock_id: [0x96; 16],
            tick_ms: 100,
        },
    };
    let mut finite_live = BTreeMap::from([(vec![0x30; 32], 6)]);
    let finite_pending = BTreeMap::new();
    assert!(
        audit_reanchor_state(
            &write.open_table(BLOB_PRESSURE_METADATA).unwrap(),
            &write.open_table(BLOB_PRESSURE_REANCHOR_CURSORS).unwrap(),
            Some(continuity),
            true,
            &finite_live,
            &finite_pending,
        )
        .is_err()
    );
    finite_live.insert(vec![0x30; 32], 7);
    audit_reanchor_state(
        &write.open_table(BLOB_PRESSURE_METADATA).unwrap(),
        &write.open_table(BLOB_PRESSURE_REANCHOR_CURSORS).unwrap(),
        Some(continuity),
        true,
        &finite_live,
        &finite_pending,
    )
    .expect("clean lag is valid only when every finite root matches target");

    write
        .open_table(BLOB_PRESSURE_METADATA)
        .unwrap()
        .insert(REANCHOR_DIRTY, 1)
        .unwrap();
    let live = encode_reanchor_cursor(PressureReanchorCursor::Active {
        end_transfer: BlobTransferId::new([0x80; 32]),
        position: Some(BlobTransferId::new([0x40; 32])),
    });
    write
        .open_table(BLOB_PRESSURE_REANCHOR_CURSORS)
        .unwrap()
        .insert(1, live.as_slice())
        .unwrap();
    for (key, valid) in [
        (vec![0x30; 32], false),
        (vec![0x50; 32], true),
        (vec![0x90; 32], false),
    ] {
        finite_live = BTreeMap::from([(key, 6)]);
        assert_eq!(
            audit_reanchor_state(
                &write.open_table(BLOB_PRESSURE_METADATA).unwrap(),
                &write.open_table(BLOB_PRESSURE_REANCHOR_CURSORS).unwrap(),
                Some(continuity),
                true,
                &finite_live,
                &finite_pending,
            )
            .is_ok(),
            valid,
        );
    }
    drop(write);
    drop(database);
    std::fs::remove_file(path).unwrap();
}
