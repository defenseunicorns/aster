use super::*;

#[test]
fn blob_deletion_manifest_audit_reproduces_exact_variant_chunks_root_and_charge() {
    let root = BlobTestRoot::new("deletion-exact-audit");
    let services = blob_services(0xa1);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("deletion audit store");
    let plaintext = vec![0x41; SELECTED_BLOB_CHUNK_SIZE as usize + 7];
    let prepared = prepared_blob(&plaintext);
    finish_variant(&store, &services.publisher, &prepared, &plaintext, 1)
        .expect("finish unreferenced deletion variant");
    let stats = store.blob_stats().expect("pre-deletion depot stats");
    let variant = {
        let read = store.database.begin_read().expect("read deletion import");
        let imports = read.open_table(BLOB_IMPORTS).expect("deletion imports");
        let (key, _) = imports
            .iter()
            .expect("deletion import rows")
            .next()
            .expect("one deletion import")
            .expect("deletion import row");
        BlobVariantId::from_bytes(key.value().try_into().expect("variant key"))
    };
    let chunk_files_before = (0..2)
        .map(|index| {
            std::fs::read(root.chunk_path(variant, index))
                .expect("read protected deletion chunk before audit")
        })
        .collect::<Vec<_>>();

    let write = store
        .database
        .begin_write()
        .expect("begin deletion audit fixture");
    let staged = deletion::move_finalized_variant_to_manifest_for_test(&write, variant)
        .expect("move exact variant into deletion authority");
    let audited = deletion::audit_blob_deletion_write(&write, Some(store.blob_depot_owner_binding))
        .expect("audit exact deletion authority");
    let reproduced = audited
        .manifests
        .get(&variant)
        .expect("audited deletion manifest");
    assert_eq!(reproduced, &staged);
    assert_eq!(reproduced.totals.chunks, 2);
    assert_eq!(reproduced.totals.queued, 2);
    assert_eq!(reproduced.totals.deleted, 0);
    assert_eq!(reproduced.totals.charged_variants, 1);
    assert_eq!(reproduced.totals.charged_files, 2);
    assert!(reproduced.finalized_root.is_some());
    assert_eq!(audited.stats.manifests, 1);
    assert_eq!(audited.stats.chunks, 2);
    assert_eq!(
        audited.stats.charged_committed_bytes,
        stats.committed_file_bytes
    );
    assert_eq!(
        audited.stats.charged_reserved_bytes,
        stats.reserved_file_bytes
    );
    depot::audit_depot_write(
        &write,
        &store.path,
        store.backing_identity,
        store.blob_depot_owner_token,
        stats,
    )
    .expect("queued deletion files pass manifest-first physical audit");
    for (index, before) in chunk_files_before.iter().enumerate() {
        assert_eq!(
            std::fs::read(root.chunk_path(variant, u64::try_from(index).expect("chunk index"),))
                .expect("protected queued deletion chunk survives generic cleanup"),
            *before,
        );
    }
    write.commit().expect("commit exact deletion fixture");
}

#[test]
fn blob_delete_pending_fences_every_root_attachment_path() {
    let root = BlobTestRoot::new("delete-pending-root-fence");
    let services = blob_services(0xad);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("delete-pending root-fence store");
    let plaintext = b"unreferenced root-fence variant".to_vec();
    let prepared = prepared_blob(&plaintext);
    finish_variant(&store, &services.publisher, &prepared, &plaintext, 1)
        .expect("finish root-fence variant");
    let variant = {
        let read = store.database.begin_read().expect("read root-fence import");
        let imports = read.open_table(BLOB_IMPORTS).expect("root-fence imports");
        let (key, _) = imports
            .iter()
            .expect("root-fence import rows")
            .next()
            .expect("one root-fence import")
            .expect("root-fence import row");
        BlobVariantId::from_bytes(key.value().try_into().expect("variant key"))
    };
    let write = store
        .database
        .begin_write()
        .expect("begin root-fence deletion fixture");
    deletion::move_finalized_variant_to_manifest_for_test(&write, variant)
        .expect("admit durable delete-pending fixture");
    let transfer = BlobTransferId::new([0x5e; 32]);
    for result in [
        lifecycle::insert_variant_reference(
            &write,
            variant,
            lifecycle::VariantReferenceOwner::Publication,
            transfer,
        ),
        lifecycle::insert_variant_reference(
            &write,
            variant,
            lifecycle::VariantReferenceOwner::PendingSource,
            transfer,
        ),
        lifecycle::move_variant_reference(
            &write,
            variant,
            transfer,
            lifecycle::VariantReferenceOwner::PendingSource,
            lifecycle::VariantReferenceOwner::Publication,
        ),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::Blob(BlobStoreError::VariantDeleting))
        ));
    }
    write.commit().expect("commit delete-pending fixture");
}

#[test]
fn blob_delete_pending_remains_uncancellable_through_every_deletion_phase() {
    let root = BlobTestRoot::new("delete-pending-all-phases");
    let mut services = blob_services(0xac);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("delete-pending phase store");
    let plaintext = b"delete-pending phase fixture".to_vec();
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 1);
    let variant = proof.completion.variant_id();
    let transfer = BlobTransferId::new([0x6d; 32]);
    let write = store.database.begin_write().expect("begin phase fixture");
    deletion::move_finalized_variant_to_manifest_for_test(&write, variant)
        .expect("admit phase fixture");
    write.commit().expect("commit phase fixture");

    for (index, (phase, retry)) in [
        (
            deletion::BlobDeletionPhase::DeletingChunks,
            deletion::BlobDeletionRetry::default(),
        ),
        (
            deletion::BlobDeletionPhase::DeletingChunks,
            deletion::BlobDeletionRetry {
                category: Some(deletion::BlobDeletionFailureCategory::ChunkUnlink),
                attempts: 1,
                next_retry_turn: 2,
            },
        ),
        (
            deletion::BlobDeletionPhase::DirectoryDeletePending,
            deletion::BlobDeletionRetry::default(),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let write = store
            .database
            .begin_write()
            .expect("begin phase transition");
        deletion::set_blob_deletion_phase_for_test(&write, variant, phase, retry)
            .expect("set exact deletion phase");
        assert!(matches!(
            lifecycle::insert_variant_reference(
                &write,
                variant,
                lifecycle::VariantReferenceOwner::Publication,
                transfer,
            ),
            Err(StoreError::Blob(BlobStoreError::VariantDeleting))
        ));
        write.commit().expect("commit phase transition");
        assert!(matches!(
            store.blob_depot_for_authenticated_read(&proof.completion),
            Err(StoreError::Blob(BlobStoreError::VariantDeleting))
        ));
        let operation = BlobOperationKey::new(format!("delete-pending-phase-{index}").into_bytes())
            .expect("phase operation key");
        let (mut depot, _attempt) = store
            .blob_depot_for_local_publish_with_operation(&operation, false)
            .expect("phase local-import attempt");
        assert!(matches!(
            CoreBlobStore::begin_blob_with_lineage(
                &mut depot,
                proof.blob.manifest(),
                proof.blob.physical_lineage(),
            ),
            Err(StoreError::Blob(BlobStoreError::VariantDeleting))
        ));
    }
}

#[test]
fn blob_deletion_depot_audit_accepts_absent_sparse_expected_only_staging_directory() {
    // Break caught: an expected-only staging row reserves quota but proves
    // no committed file ever existed, so GC may audit it without a variant
    // directory even when the retained row indices are sparse.
    let root = BlobTestRoot::new("deletion-sparse-expected-only");
    let source_root = BlobTestRoot::new("deletion-sparse-expected-only-source");
    let mut services = blob_services(0xa2);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("sparse expected-only target");
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("sparse expected-only source");
    let plaintext = vec![0x42; SELECTED_BLOB_CHUNK_SIZE as usize * 2 + 9];
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof(&source, &mut services, &prepared, &plaintext, 1);
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("sparse expected-only plan");
    let variant = BlobVariantId::for_content(
        plan.manifest().id(),
        plan.manifest().content_group(),
        plan.manifest().content_epoch(),
    );
    {
        let mut depot = store.blob_depot().expect("sparse expected-only depot");
        CoreBlobStore::begin_blob_with_lineage(
            &mut depot,
            plan.manifest(),
            plan.physical_lineage(),
        )
        .expect("begin sparse expected-only import");
        CoreBlobStore::put_expected_chunk_record(
            &mut depot,
            plan.manifest().id(),
            1,
            plan.chunk_records()[1],
        )
        .expect("stage only the middle expected chunk");
    }
    let variant_directory = root.depot().join(test_hex32(variant.as_bytes()));
    std::fs::remove_dir(&variant_directory).expect("remove empty expected-only staging directory");
    assert!(!variant_directory.exists());
    let stats = store.blob_stats().expect("sparse expected-only stats");
    let write = store
        .database
        .begin_write()
        .expect("begin sparse expected-only deletion fixture");
    let manifest = deletion::move_variant_to_manifest_for_test(&write, variant)
        .expect("move sparse expected-only staging into deletion authority");
    assert_eq!(manifest.totals.chunks, 1);
    assert_eq!(manifest.chunks[0].index, 1);
    assert_eq!(manifest.totals.charged_files, 0);
    depot::audit_depot_write(
        &write,
        &store.path,
        store.backing_identity,
        store.blob_depot_owner_token,
        stats,
    )
    .expect("absent directory is canonical for sparse expected-only staging");
    write
        .commit()
        .expect("commit sparse expected-only deletion fixture");
}

#[test]
fn blob_deletion_audit_rejects_manifest_storage_or_accounting_mismatch() {
    for (index, corruption) in [
        "root",
        "accounting",
        "deleted-file-present",
        "live-reference",
    ]
    .into_iter()
    .enumerate()
    {
        let root = BlobTestRoot::new(&format!("deletion-{corruption}"));
        let services = blob_services(0xb1 + u8::try_from(index).expect("fixture seed"));
        let store = Store::open_for_mission(&root.database, services.authority)
            .expect("deletion corruption store");
        let plaintext = vec![0x51 + u8::try_from(index).expect("fixture byte"); 4_097];
        let prepared = prepared_blob(&plaintext);
        finish_variant(&store, &services.publisher, &prepared, &plaintext, 1)
            .expect("finish deletion corruption variant");
        let stats = store.blob_stats().expect("deletion corruption stats");
        let variant = {
            let read = store.database.begin_read().expect("read corruption import");
            let imports = read.open_table(BLOB_IMPORTS).expect("corruption imports");
            let (key, _) = imports
                .iter()
                .expect("corruption import rows")
                .next()
                .expect("one corruption import")
                .expect("corruption import row");
            BlobVariantId::from_bytes(key.value().try_into().expect("variant key"))
        };
        let write = store
            .database
            .begin_write()
            .expect("begin deletion corruption fixture");
        deletion::move_finalized_variant_to_manifest_for_test(&write, variant)
            .expect("move corruption variant into deletion authority");
        deletion::corrupt_blob_deletion_for_test(&write, variant, corruption)
            .expect("apply typed deletion corruption");

        if corruption == "deleted-file-present" {
            deletion::audit_blob_deletion_write(&write, Some(store.blob_depot_owner_binding))
                .expect("storage-only corruption remains structurally canonical");
            assert_depot_integrity(
                &depot::audit_depot_write(
                    &write,
                    &store.path,
                    store.backing_identity,
                    store.blob_depot_owner_token,
                    stats,
                )
                .expect_err("durably deleted manifest file must be absent"),
            );
        } else {
            assert_blob_schema_invariant(
                &deletion::audit_blob_deletion_write(&write, Some(store.blob_depot_owner_binding))
                    .expect_err("manifest, root, or accounting mismatch must fail closed"),
            );
        }
    }
}

#[test]
fn blob_deletion_age_audit_requires_exact_durable_continuity() {
    // Break caught: durable deletion age cannot claim a checkpoint from a
    // missing/future/currently mismatched clock authority. Older-generation
    // checkpoints remain conservative after an A->B->A clock sequence.
    let clock_a = [0xd1; 16];
    let clock_b = [0xd2; 16];
    for (index, label, age, continuity, valid) in [
        (
            0u8,
            "missing",
            deletion::BlobDeletionAge {
                cumulative_age_ms: 7,
                checkpoint: Some(CustodySample {
                    clock_id: clock_a,
                    tick_ms: 10,
                }),
                continuity_generation: 1,
                continuity_lost: false,
            },
            None,
            false,
        ),
        (
            1,
            "future-generation",
            deletion::BlobDeletionAge {
                cumulative_age_ms: 7,
                checkpoint: Some(CustodySample {
                    clock_id: clock_a,
                    tick_ms: 10,
                }),
                continuity_generation: 2,
                continuity_lost: false,
            },
            Some(deletion::BlobDeletionContinuity {
                generation: 1,
                last_sample: CustodySample {
                    clock_id: clock_a,
                    tick_ms: 20,
                },
            }),
            false,
        ),
        (
            2,
            "current-clock-mismatch",
            deletion::BlobDeletionAge {
                cumulative_age_ms: 7,
                checkpoint: Some(CustodySample {
                    clock_id: clock_a,
                    tick_ms: 10,
                }),
                continuity_generation: 1,
                continuity_lost: false,
            },
            Some(deletion::BlobDeletionContinuity {
                generation: 1,
                last_sample: CustodySample {
                    clock_id: clock_b,
                    tick_ms: 20,
                },
            }),
            false,
        ),
        (
            3,
            "current-tick-regression",
            deletion::BlobDeletionAge {
                cumulative_age_ms: 7,
                checkpoint: Some(CustodySample {
                    clock_id: clock_a,
                    tick_ms: 21,
                }),
                continuity_generation: 1,
                continuity_lost: false,
            },
            Some(deletion::BlobDeletionContinuity {
                generation: 1,
                last_sample: CustodySample {
                    clock_id: clock_a,
                    tick_ms: 20,
                },
            }),
            false,
        ),
        (
            4,
            "old-generation-a-b-a",
            deletion::BlobDeletionAge {
                cumulative_age_ms: 7,
                checkpoint: Some(CustodySample {
                    clock_id: clock_a,
                    tick_ms: 21,
                }),
                continuity_generation: 1,
                continuity_lost: true,
            },
            Some(deletion::BlobDeletionContinuity {
                generation: 3,
                last_sample: CustodySample {
                    clock_id: clock_a,
                    tick_ms: 5,
                },
            }),
            true,
        ),
    ] {
        let root = BlobTestRoot::new(&format!("deletion-age-{label}"));
        let services = blob_services(0xd3 + index);
        let store = Store::open_for_mission(&root.database, services.authority)
            .expect("deletion-age store");
        let plaintext = vec![0x71 + index; 4_097];
        let prepared = prepared_blob(&plaintext);
        finish_variant(&store, &services.publisher, &prepared, &plaintext, 1)
            .expect("finish deletion-age variant");
        let variant = {
            let read = store
                .database
                .begin_read()
                .expect("read deletion-age import");
            let imports = read.open_table(BLOB_IMPORTS).expect("deletion-age imports");
            let (key, _) = imports
                .iter()
                .expect("deletion-age import rows")
                .next()
                .expect("one deletion-age import")
                .expect("deletion-age import row");
            BlobVariantId::from_bytes(key.value().try_into().expect("variant key"))
        };
        let write = store
            .database
            .begin_write()
            .expect("begin deletion-age fixture");
        deletion::move_finalized_variant_to_manifest_for_test(&write, variant)
            .expect("move deletion-age variant");
        deletion::set_blob_deletion_age_for_test(&write, variant, age, continuity)
            .expect("set deletion-age continuity fixture");
        let result =
            deletion::audit_blob_deletion_write(&write, Some(store.blob_depot_owner_binding));
        if valid {
            result.expect("old-generation checkpoint remains conservative");
        } else {
            assert_blob_schema_invariant(
                &result.expect_err("invalid deletion-age continuity must fail closed"),
            );
        }
    }
}

#[test]
fn blob_post_gc_restart_preserves_lineage_acceptance_and_conflict() {
    let root = BlobTestRoot::new("deletion-permanent-fence");
    let services = blob_services(0xc1);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("permanent-fence store");
    let plaintext = vec![0x61; 4_097];
    let prepared = prepared_blob(&plaintext);
    finish_variant(&store, &services.publisher, &prepared, &plaintext, 1)
        .expect("finish permanent-fence variant");
    let variant = {
        let read = store.database.begin_read().expect("read fence import");
        let imports = read.open_table(BLOB_IMPORTS).expect("fence imports");
        let (key, _) = imports
            .iter()
            .expect("fence import rows")
            .next()
            .expect("one fence import")
            .expect("fence import row");
        BlobVariantId::from_bytes(key.value().try_into().expect("variant key"))
    };
    let before = store.blob_gc_status(None).expect("before production GC");
    let progress = store
        .run_blob_capacity_gc(
            BlobMaintenanceBudget::new(128, 16, 16 * 1024 * 1024).expect("production GC budget"),
            Some(CustodySample {
                clock_id: [0x61; 16],
                tick_ms: 1,
            }),
        )
        .expect("production manifest admission and physical GC");
    assert_eq!(progress.manifests_admitted, 1);
    assert_eq!(progress.manifests_finalized, 1);
    assert!(progress.rows_examined <= 128);
    assert!(progress.files_examined <= 16);
    assert!(progress.bytes_examined <= 16 * 1024 * 1024);
    let after = store.blob_gc_status(None).expect("after production GC");
    assert_eq!(after.lineage_fence_rows, before.lineage_fence_rows);
    assert_eq!(after.lineage_fence_bytes, before.lineage_fence_bytes);
    assert!(!root.depot().join(test_hex32(variant.as_bytes())).exists());
    drop(store);

    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("canonical permanent fence survives finalized reclamation");
    let stats = reopened.blob_stats().expect("permanent-fence stats");
    assert_eq!(stats.variants, 0);
    assert_eq!(stats.committed_chunks, 0);
    assert_eq!(stats.lineage_fences, 1);
    {
        let read = reopened
            .database
            .begin_read()
            .expect("read permanent fence");
        let fences = read
            .open_table(lifecycle::BLOB_LINEAGE_FENCES)
            .expect("permanent lineage fences");
        let encoded = fences
            .get(variant.as_bytes().as_slice())
            .expect("read retained fence")
            .expect("retained fence exists");
        assert!(
            lifecycle::LineageFence::decode(encoded.value())
                .expect("decode reclaimed lineage fence")
                .bulk_reclamation_observed()
        );
    }

    let depot = reopened.blob_depot().expect("matching reimport depot");
    let mut service = services
        .publisher
        .blob_service_with_store(&blob_scope(), &blob_topic(), 1, depot)
        .expect("matching reimport service");
    service
        .install_prepared(&prepared)
        .expect("matching reimport coexists with reclaimed fence");
    let read = reopened
        .database
        .begin_read()
        .expect("read reimported fence");
    let fences = read
        .open_table(lifecycle::BLOB_LINEAGE_FENCES)
        .expect("reimported lineage fences");
    let encoded = fences
        .get(variant.as_bytes().as_slice())
        .expect("read reimported fence")
        .expect("reimported fence exists");
    assert!(
        lifecycle::LineageFence::decode(encoded.value())
            .expect("decode reimported lineage fence")
            .bulk_reclamation_observed(),
        "matching reimport must not clear reclamation authorization",
    );
    let import = read
        .open_table(BLOB_IMPORTS)
        .expect("reimported imports")
        .get(variant.as_bytes().as_slice())
        .expect("read reimported import")
        .expect("reimported import exists")
        .value()
        .to_vec();
    let mut conflicting_lineage =
        depot::maintenance_import_projection(variant.as_bytes().as_slice(), &import)
            .expect("decode reimported import")
            .physical_lineage;
    conflicting_lineage[0] ^= 1;
    drop(read);
    let write = reopened
        .database
        .begin_write()
        .expect("conflicting lineage check");
    assert!(matches!(
        lifecycle::ensure_lineage_fence(
            &write,
            reopened.blob_lifecycle_limits,
            variant,
            conflicting_lineage,
            reopened.blob_depot_owner_binding,
        ),
        Err(StoreError::Blob(BlobStoreError::PhysicalLineageConflict))
    ));
}

#[test]
fn blob_deletion_audit_rejects_fabricated_non_reclaimed_orphan_lineage_fence() {
    // Break caught: canonical encoding and owner binding alone must not
    // authorize a lineage fence after its import authority disappears.
    let root = BlobTestRoot::new("deletion-fabricated-orphan-fence");
    let services = blob_services(0xc2);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("fabricated-orphan store");
    let plaintext = vec![0x62; 4_097];
    let prepared = prepared_blob(&plaintext);
    finish_variant(&store, &services.publisher, &prepared, &plaintext, 1)
        .expect("finish fabricated-orphan variant");
    let variant = {
        let read = store.database.begin_read().expect("read orphan import");
        let imports = read.open_table(BLOB_IMPORTS).expect("orphan imports");
        let (key, _) = imports
            .iter()
            .expect("orphan import rows")
            .next()
            .expect("one orphan import")
            .expect("orphan import row");
        BlobVariantId::from_bytes(key.value().try_into().expect("variant key"))
    };
    drop(store);

    std::fs::remove_file(root.chunk_path(variant, 0)).expect("remove orphan chunk file");
    std::fs::remove_dir(root.depot().join(test_hex32(variant.as_bytes())))
        .expect("remove orphan variant directory");
    {
        let database = Database::open(&root.database).expect("open orphan metadata");
        let write = database.begin_write().expect("begin orphan metadata");
        write
            .open_table(BLOB_IMPORTS)
            .expect("orphan imports")
            .remove(variant.as_bytes().as_slice())
            .expect("remove orphan import")
            .expect("orphan import exists");
        write
            .open_table(BLOB_CHUNKS)
            .expect("orphan chunks")
            .remove(depot::test_chunk_key(variant, 0).as_slice())
            .expect("remove orphan chunk")
            .expect("orphan chunk exists");
        let mut metadata = write
            .open_table(BLOB_DEPOT_METADATA)
            .expect("orphan depot metadata");
        for field in [
            DEPOT_VARIANT_COUNT,
            DEPOT_COMMITTED_CHUNK_COUNT,
            DEPOT_COMMITTED_FILE_BYTES,
            DEPOT_RESERVED_FILE_BYTES,
        ] {
            metadata.insert(field, 0).expect("clear orphan charge");
        }
        drop(metadata);
        write.commit().expect("commit fabricated orphan fixture");
    }

    match Store::open_for_mission(&root.database, services.authority) {
        Ok(_) => panic!("unmarked orphan lineage fence must fail closed"),
        Err(error) => assert_blob_schema_invariant(&error),
    }
}
