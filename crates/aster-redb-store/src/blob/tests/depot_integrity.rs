use super::*;

fn directory_entry_count(path: &Path) -> usize {
    std::fs::read_dir(path)
        .expect("read depot directory")
        .count()
}

#[test]
fn read_plan_preflight_rejects_orphan_content_index_without_depot_work() {
    let root = BlobTestRoot::new("orphan-content-preflight");
    let mut services = blob_services(0x5f);
    let plaintext = vec![0x5f; 2_049];
    let prepared = prepared_blob(&plaintext);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("orphan-content store");
    let (stored, _, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"orphan-content",
    );
    let key = blob_content_key(
        &stored.header.topic,
        &stored.header.scope,
        stored.blob_id,
        stored.semantic_id,
    )
    .expect("orphan content-index key");
    let policy = store
        .control_policy_snapshot()
        .expect("orphan content policy");
    let before_io = depot::test_depot_io_counts(&store);
    let write = store
        .database
        .begin_write()
        .expect("truncated content-index mutation write");
    write
        .open_table(BLOB_CONTENT_INDEX)
        .expect("truncated content-index table")
        .insert(key.as_slice(), [0xf6].as_slice())
        .expect("truncate content-index value");
    write.commit().expect("commit truncated content index");
    let truncated_index = store
        .prepare_blob_read_with_policy(
            &policy,
            &stored.header.topic,
            &stored.header.scope,
            stored.blob_id,
        )
        .expect_err("truncated content index cannot produce a read plan");
    assert!(matches!(
        truncated_index,
        StoreError::Blob(BlobStoreError::SchemaInvariant(_))
    ));

    let write = store
        .database
        .begin_write()
        .expect("orphan content-index mutation write");
    write
        .open_table(BLOB_CONTENT_INDEX)
        .expect("orphan content-index table")
        .insert(key.as_slice(), [0xf6; 32].as_slice())
        .expect("orphan content-index mutation");
    write.commit().expect("commit orphan content index");
    let orphan_index = store
        .prepare_blob_read_with_policy(
            &policy,
            &stored.header.topic,
            &stored.header.scope,
            stored.blob_id,
        )
        .expect_err("orphan content index cannot produce an empty or partial plan");
    assert!(matches!(
        orphan_index,
        StoreError::Blob(BlobStoreError::SchemaInvariant(_))
    ));

    let write = store
        .database
        .begin_write()
        .expect("truncated publication mutation write");
    write
        .open_table(BLOB_CONTENT_INDEX)
        .expect("restore content-index table")
        .insert(key.as_slice(), stored.transfer_id.as_bytes().as_slice())
        .expect("restore content-index transfer");
    write
        .open_table(BLOB_PUBLICATIONS)
        .expect("truncated publication table")
        .insert(stored.transfer_id.as_bytes().as_slice(), [0u8].as_slice())
        .expect("truncate publication metadata");
    write.commit().expect("commit truncated publication row");
    let truncated_publication = store
        .prepare_blob_read_with_policy(
            &policy,
            &stored.header.topic,
            &stored.header.scope,
            stored.blob_id,
        )
        .expect_err("truncated publication cannot produce a read plan");
    assert!(matches!(
        truncated_publication,
        StoreError::Blob(BlobStoreError::SchemaInvariant(_))
    ));
    assert_eq!(
        depot::test_depot_io_counts(&store),
        before_io,
        "read-plan preflight cannot open or mutate the depot"
    );
}

#[test]
fn projection_read_plan_bounds_prefix_work_and_exact_loads_one_source() {
    let root = BlobTestRoot::new("projection-read-plan-work");
    let mut services = blob_services(0x5e);
    let plaintext = vec![0x5e; 2_049];
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("projection read-plan store");
    let (stored, _, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"projection-read-plan",
    );
    let base_metadata = {
        let read = store.database.begin_read().expect("read base metadata");
        let table = read
            .open_table(BLOB_PUBLICATIONS)
            .expect("base publication table");
        let value = table
            .get(stored.transfer_id.as_bytes().as_slice())
            .expect("base publication lookup")
            .expect("base publication");
        decode_blob_metadata(value.value()).expect("decode base publication")
    };

    let write = store
        .database
        .begin_write()
        .expect("projection fixture write");
    {
        let mut publications = write
            .open_table(BLOB_PUBLICATIONS)
            .expect("projection publication table");
        let mut bytes = write
            .open_table(BLOB_BYTES)
            .expect("projection bytes table");
        let mut markers = write
            .open_table(BLOB_ACCEPTANCE_MARKERS)
            .expect("projection marker table");
        let mut content = write
            .open_table(BLOB_CONTENT_INDEX)
            .expect("projection content table");
        for index in 0..(MAX_BLOB_PUBLICATIONS_PER_CONTENT - 1) {
            let mut transfer_digest = Sha256::new();
            transfer_digest.update(b"aster/test/projection-transfer");
            transfer_digest.update((index as u64).to_be_bytes());
            let transfer = BlobTransferId::new(transfer_digest.finalize().into());
            let mut semantic_digest = Sha256::new();
            semantic_digest.update(b"aster/test/projection-semantic");
            semantic_digest.update((index as u64).to_be_bytes());
            let semantic = BlobSemanticId::new(semantic_digest.finalize().into());
            let mut metadata = base_metadata.clone();
            metadata.transfer_id = transfer;
            metadata.semantic_id = semantic;
            metadata.header.stamp.dot.counter = u64::try_from(index)
                .expect("fixture index")
                .checked_add(10_000)
                .expect("fixture counter");
            let encoded = encode_blob_metadata(metadata).expect("encode projection fixture");
            publications
                .insert(transfer.as_bytes().as_slice(), encoded.as_slice())
                .expect("insert projection publication");
            bytes
                .insert(transfer.as_bytes().as_slice(), [0x5e].as_slice())
                .expect("insert projection bytes");
            markers
                .insert(
                    transfer.as_bytes().as_slice(),
                    u64::try_from(index)
                        .expect("fixture marker index")
                        .checked_add(2)
                        .expect("fixture marker"),
                )
                .expect("insert projection marker");
            let key = blob_content_key(
                &stored.header.topic,
                &stored.header.scope,
                stored.blob_id,
                semantic,
            )
            .expect("projection content key");
            content
                .insert(key.as_slice(), transfer.as_bytes().as_slice())
                .expect("insert projection content row");
        }
        let unrelated_blob = BlobId::from_bytes([0xfe; 32]);
        for index in 0..4_096u64 {
            let mut semantic_bytes = [0u8; 32];
            semantic_bytes[24..].copy_from_slice(&index.to_be_bytes());
            let key = blob_content_key(
                &stored.header.topic,
                &stored.header.scope,
                unrelated_blob,
                BlobSemanticId::new(semantic_bytes),
            )
            .expect("unrelated content key");
            content
                .insert(key.as_slice(), [0xa5; 32].as_slice())
                .expect("insert unrelated content row");
        }
    }
    {
        let unrelated_topic = Topic::new("unrelated-blob-domain").expect("unrelated topic");
        let unrelated_scope = Scope::new("mission/unrelated-blob-domain").expect("unrelated scope");
        let mut key = event_domain_prefix(&unrelated_topic, &unrelated_scope)
            .expect("unrelated frontier prefix");
        key.extend_from_slice(&[0xdd; 32]);
        write
            .open_table(CAUSAL_FRONTIER)
            .expect("unrelated frontier table")
            .insert(key.as_slice(), 1)
            .expect("insert unrelated frontier row");
    }
    write.commit().expect("commit projection fixture");

    let policy = store
        .control_policy_snapshot()
        .expect("projection read policy");
    let frontier_before = test_blob_frontier_rows_visited();
    store
        .reserve_blob_with_policy(
            &policy,
            services.publisher.identity(),
            &stored.header.topic,
            &stored.header.scope,
        )
        .expect("bounded target-domain frontier reserve");
    assert_eq!(
        test_blob_frontier_rows_visited() - frontier_before,
        1,
        "unrelated causal-frontier domains were visited"
    );
    let before = test_blob_read_work_counts();
    let plan = store
        .prepare_blob_read_with_policy(
            &policy,
            &stored.header.topic,
            &stored.header.scope,
            stored.blob_id,
        )
        .expect("projection-only read plan");
    let after_plan = test_blob_read_work_counts();
    assert_eq!(plan.candidates().len(), MAX_BLOB_PUBLICATIONS_PER_CONTENT);
    assert_eq!(
        after_plan.0 - before.0,
        MAX_BLOB_PUBLICATIONS_PER_CONTENT as u64
    );
    assert_eq!(after_plan.1, before.1, "plan cloned source bytes");

    store
        .require_blob_read_plan_with_policy(&policy, &plan)
        .expect("projection-only plan recheck");
    let after_recheck = test_blob_read_work_counts();
    assert_eq!(
        after_recheck.0 - after_plan.0,
        MAX_BLOB_PUBLICATIONS_PER_CONTENT as u64
    );
    assert_eq!(after_recheck.1, before.1, "recheck cloned source bytes");

    store
        .load_blob_read_candidate_with_policy(&policy, plan.current().expect("selected projection"))
        .expect("exact-load selected source");
    let after_selected = test_blob_read_work_counts();
    assert_eq!(after_selected.1 - before.1, 1);

    let capacity_before = test_blob_capacity_content_rows_visited();
    let read = store
        .database
        .begin_read()
        .expect("capacity preflight read");
    let capacity = require_blob_apply_capacity_read(&read, store.limits, &base_metadata, 1)
        .expect_err("content publication cap");
    assert!(matches!(
        capacity,
        StoreError::Blob(BlobStoreError::PublicationLimitExceeded { .. })
    ));
    assert_eq!(
        test_blob_capacity_content_rows_visited() - capacity_before,
        MAX_BLOB_PUBLICATIONS_PER_CONTENT as u64,
        "unrelated content-index rows were visited by capacity preflight"
    );
}

#[test]
fn unmarked_crash_boundary_artifacts_are_reclaimed_before_exact_retry() {
    for (label, point) in [
        ("after-temp-sync", depot::DepotFaultPoint::TempSynced),
        ("after-rename", depot::DepotFaultPoint::Renamed),
        (
            "after-directory-sync",
            depot::DepotFaultPoint::DirectorySynced,
        ),
    ] {
        let root = BlobTestRoot::new(label);
        let services = blob_services(0x62);
        let plaintext = vec![0x33; 4_097];
        let prepared = prepared_blob(&plaintext);
        let store =
            Store::open_for_mission(&root.database, services.authority).expect("fault store");
        depot::inject_test_fault(&root.path, point);
        assert!(
            finish_variant(&store, &services.publisher, &prepared, &plaintext, 1).is_err(),
            "{point:?} must interrupt before the redb marker"
        );
        let variant = {
            let read = store.database.begin_read().expect("fault import read");
            let imports = read.open_table(BLOB_IMPORTS).expect("imports");
            let row = imports
                .iter()
                .expect("iterate imports")
                .next()
                .expect("import")
                .expect("import row");
            BlobVariantId::from_bytes(row.0.value().try_into().expect("variant id"))
        };
        let variant_path = root.depot().join(test_hex32(variant.as_bytes()));
        assert!(directory_entry_count(&variant_path) > 0);
        let interrupted = store.blob_stats().expect("interrupted stats");
        assert_eq!(interrupted.variants, 1);
        assert_eq!(interrupted.committed_chunks, 0);
        drop(store);

        let reopened =
            Store::open_for_mission(&root.database, services.authority).expect("reclaim open");
        assert_eq!(directory_entry_count(&variant_path), 0);
        let finished = finish_variant(&reopened, &services.publisher, &prepared, &plaintext, 1)
            .expect("retry interrupted variant");
        assert_eq!(finished.id(), prepared.id());
        let recovered = reopened.blob_stats().expect("recovered stats");
        assert_eq!(recovered.variants, 1);
        assert_eq!(recovered.finalized_variants, 1);
        assert_eq!(recovered.committed_chunks, 1);
    }
}

#[test]
fn marked_missing_truncated_and_hash_mismatched_chunks_fail_without_repair() {
    for (index, mode) in ["missing", "truncated", "hash-mismatch"]
        .into_iter()
        .enumerate()
    {
        let root = BlobTestRoot::new(mode);
        let mut services = blob_services(0x70 + u8::try_from(index).expect("seed"));
        let plaintext = vec![0x90 + u8::try_from(index).expect("byte"); 8_191];
        let prepared = prepared_blob(&plaintext);
        let store =
            Store::open_for_mission(&root.database, services.authority).expect("corruption store");
        let (stored, _, _) = publish_blob(
            &store,
            &mut services,
            &prepared,
            &plaintext,
            1,
            mode.as_bytes(),
        );
        let chunk = root.chunk_path(stored.variant_id, 0);
        let original = std::fs::read(&chunk).expect("marked chunk");
        drop(store);

        let expected = match mode {
            "missing" => {
                std::fs::remove_file(&chunk).expect("remove marked chunk");
                None
            }
            "truncated" => {
                let file = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&chunk)
                    .expect("open marked chunk");
                file.set_len(u64::try_from(original.len() - 1).expect("truncated length"))
                    .expect("truncate marked chunk");
                Some(std::fs::read(&chunk).expect("truncated bytes"))
            }
            "hash-mismatch" => {
                let mut corrupt = original.clone();
                *corrupt.last_mut().expect("ciphertext byte") ^= 1;
                std::fs::write(&chunk, &corrupt).expect("corrupt marked chunk");
                Some(corrupt)
            }
            _ => unreachable!(),
        };

        let inspect_error = Store::inspect_existing(&root.database)
            .expect_err("strict inspection must reject marked corruption");
        assert_depot_integrity(&inspect_error);
        let reopen_error = match Store::open_for_mission(&root.database, services.authority) {
            Ok(_) => panic!("writable reopen must reject marked corruption"),
            Err(error) => error,
        };
        assert_depot_integrity(&reopen_error);
        match expected {
            None => assert!(!chunk.exists(), "missing marker target must stay missing"),
            Some(bytes) => assert_eq!(
                std::fs::read(&chunk).expect("corrupt chunk remains"),
                bytes,
                "marked corruption must never be repaired silently"
            ),
        }
    }
}

#[test]
fn completion_rejects_forged_final_digest_with_wrong_committed_records() {
    let genuine_root = BlobTestRoot::new("genuine-manifest");
    let forged_root = BlobTestRoot::new("forged-completion");
    let mut services = blob_services(0x7b);
    let plaintext = vec![0x7b; 4_321];
    let prepared = prepared_blob(&plaintext);
    let genuine =
        Store::open_for_mission(&genuine_root.database, services.authority).expect("genuine depot");
    let (manifest, finished) = {
        let depot = genuine.blob_depot().expect("genuine adapter");
        let mut service = services
            .publisher
            .blob_service_with_store(&blob_scope(), &blob_topic(), 1, depot)
            .expect("genuine service");
        let manifest = service
            .install_prepared(&prepared)
            .expect("genuine manifest");
        let progress = service
            .encrypt_some(&mut Cursor::new(&plaintext), &manifest, u64::MAX)
            .expect("genuine encryption");
        assert!(progress.complete);
        let finished = service
            .finish_manifest(&manifest)
            .expect("genuine finalization");
        (manifest, finished)
    };

    let forged =
        Store::open_for_mission(&forged_root.database, services.authority).expect("forged depot");
    let policy = forged.control_policy_snapshot().expect("forged policy");
    let reservation = forged
        .reserve_blob_with_policy(
            &policy,
            services.publisher.identity(),
            &blob_topic(),
            &blob_scope(),
        )
        .expect("forged reservation");
    let header = reservation
        .header(
            Priority::Immediate,
            finished.route_commitment(),
            u64::try_from(finished.manifest_bytes().len()).expect("manifest length"),
            1,
        )
        .expect("source header");
    let sealed = services
        .publisher
        .seal_blob_manifest(&header, finished.manifest_bytes())
        .expect("source seal");
    let route = services
        .reader
        .verify_blob(&sealed.bytes)
        .expect("source route");
    let (blob, manifest_bytes) = match services
        .reader
        .verify_blob_content(route, &sealed.bytes)
        .expect("source content")
    {
        BlobContentVerification::ContentVerified {
            blob,
            manifest_bytes,
        } => (blob, manifest_bytes),
        BlobContentVerification::RouteOnly(_) => panic!("member unexpectedly route-only"),
    };

    {
        let mut depot = forged.blob_depot().expect("forged adapter");
        CoreBlobStore::begin_blob_with_lineage(&mut depot, &manifest, blob.physical_lineage())
            .expect("begin forged import");
        let wrong_plaintext_digest = [0xa5; 32];
        let ciphertext = vec![0x5a; plaintext.len() + 16];
        let ciphertext_digest: [u8; 32] = Sha256::digest(&ciphertext).into();
        let record = aster_mesh::BlobChunkRecord::from_parts(
            wrong_plaintext_digest,
            ciphertext_digest,
            u32::try_from(plaintext.len()).expect("plaintext length"),
            u32::try_from(ciphertext.len()).expect("ciphertext length"),
        )
        .expect("forged internally consistent record");
        CoreBlobStore::put_plaintext_digest(&mut depot, manifest.id(), 0, wrong_plaintext_digest)
            .expect("stage forged digest");
        CoreBlobStore::commit_verified_chunk(&mut depot, manifest.id(), 0, record, &ciphertext)
            .expect("commit forged record");
        CoreBlobStore::finalize_blob(&mut depot, manifest.id(), *blob.manifest_digest())
            .expect("forge final digest through public storage mechanics");
    }

    let error = forged
        .blob_depot()
        .and_then(|mut depot| depot.completed_blob(&blob, &manifest_bytes))
        .expect_err("strong completion must reject wrong authenticated records");
    assert!(matches!(
        error,
        StoreError::Blob(BlobStoreError::CompletionMismatch)
    ));
    let stats = forged
        .blob_stats()
        .expect("forged depot remains inspectable");
    assert_eq!(stats.finalized_variants, 1);
    assert_eq!(stats.publications, 0);
}

#[test]
fn completion_capability_is_bound_to_one_exact_store_instance() {
    let first_root = BlobTestRoot::new("completion-instance-first");
    let second_root = BlobTestRoot::new("completion-instance-second");
    let empty_root = BlobTestRoot::new("completion-instance-empty");
    let mut services = blob_services(0x7d);
    let plaintext = vec![0x7d; SELECTED_BLOB_CHUNK_SIZE as usize + 2_048];
    let prepared = prepared_blob(&plaintext);
    let first =
        Store::open_for_mission(&first_root.database, services.authority).expect("first store");
    let second =
        Store::open_for_mission(&second_root.database, services.authority).expect("second store");
    let empty =
        Store::open_for_mission(&empty_root.database, services.authority).expect("empty store");
    let proof = prepare_blob_proof(&first, &mut services, &prepared, &plaintext, 1);
    let exact_metadata = BlobMetadata {
        transfer_id: BlobTransferId::new(proof.blob.envelope_id()),
        semantic_id: BlobSemanticId::new(proof.blob.item_id()),
        blob_id: proof.blob.blob_id(),
        variant_id: blob_variant_id(
            proof.blob.blob_id(),
            proof.blob.manifest().content_group(),
            proof.blob.manifest().content_epoch(),
        ),
        manifest_digest: *proof.blob.manifest_digest(),
        route_lineage: Some(*proof.blob.route_lineage().binding()),
        physical_lineage: Some(*proof.blob.physical_lineage().binding()),
        lifetime: BlobLifetime::Durable,
        header: proof.blob.header().clone(),
    };
    let exact_projection = blob_source_projection(
        &exact_metadata,
        u64::try_from(proof.sealed.len()).expect("sealed length"),
        depot::BlobSourceShape {
            total_len: proof.blob.manifest().total_len(),
            chunk_size: proof.blob.manifest().chunk_size(),
            chunk_count: proof.blob.manifest().chunk_count(),
        },
    )
    .expect("exact authenticated projection");
    assert!(
        exact_projection
            .matches_verified(&proof.blob, &proof.sealed)
            .expect("match exact verified source")
    );
    let mut forged_metadata = exact_metadata;
    forged_metadata.header.stamp.dot.counter = forged_metadata
        .header
        .stamp
        .dot
        .counter
        .checked_add(1)
        .expect("forged counter");
    let forged_projection = blob_source_projection(
        &forged_metadata,
        u64::try_from(proof.sealed.len()).expect("sealed length"),
        depot::BlobSourceShape {
            total_len: proof.blob.manifest().total_len(),
            chunk_size: proof.blob.manifest().chunk_size(),
            chunk_count: proof.blob.manifest().chunk_count(),
        },
    )
    .expect("forged durable projection");
    assert!(
        !forged_projection
            .matches_verified(&proof.blob, &proof.sealed)
            .expect("reject forged durable header")
    );
    let second_finished = finish_variant(&second, &services.publisher, &prepared, &plaintext, 1)
        .expect("install identical second-store variant");
    assert_eq!(
        second_finished.manifest_digest(),
        proof.blob.manifest_digest(),
        "both stores contain the same exact finalized variant"
    );
    first
        .blob_depot()
        .and_then(|mut depot| depot.recheck_completion(&proof.completion))
        .expect("completion remains exact in its issuing store");
    let before_mutators = depot::test_depot_io_counts(&first);
    {
        let mut read_only = first
            .blob_depot_for_authenticated_read(&proof.completion)
            .expect("open mutation-incapable authenticated depot");
        let record = CoreBlobStore::chunk_record(&mut read_only, prepared.id(), 0)
            .expect("read exact chunk record")
            .expect("committed first chunk record");
        assert!(CoreBlobStore::begin_blob(&mut read_only, proof.blob.manifest()).is_err());
        assert!(
            CoreBlobStore::begin_blob_with_lineage(
                &mut read_only,
                proof.blob.manifest(),
                proof.blob.physical_lineage(),
            )
            .is_err()
        );
        assert!(
            CoreBlobStore::put_plaintext_digest(&mut read_only, prepared.id(), 0, [0x55; 32],)
                .is_err()
        );
        assert!(
            CoreBlobStore::put_expected_chunk_record(&mut read_only, prepared.id(), 0, record,)
                .is_err()
        );
        assert!(
            CoreBlobStore::commit_verified_chunk(&mut read_only, prepared.id(), 0, record, &[],)
                .is_err()
        );
        assert!(
            CoreBlobStore::finalize_blob(
                &mut read_only,
                prepared.id(),
                *proof.blob.manifest_digest(),
            )
            .is_err()
        );
    }
    let after_mutators = depot::test_depot_io_counts(&first);
    assert_eq!(
        after_mutators.full_open_audits,
        before_mutators.full_open_audits
    );
    assert_eq!(
        after_mutators.begin_write_transactions,
        before_mutators.begin_write_transactions
    );
    assert_eq!(
        after_mutators.root_creations,
        before_mutators.root_creations
    );
    assert_eq!(
        after_mutators.authenticated_read_opens,
        before_mutators.authenticated_read_opens + 1
    );
    let before_range = first.blob_stats().expect("stats before bounded range");
    let before_io = depot::test_depot_io_counts(&first);
    {
        let mut service = services
            .publisher
            .blob_service_with_store(
                &blob_scope(),
                &blob_topic(),
                1,
                first
                    .blob_depot_for_authenticated_read(&proof.completion)
                    .expect("fresh authenticated range depot"),
            )
            .expect("fresh range service");
        let mut tail = [0u8; 1];
        let tail_stats = service
            .read_range_for_verified(
                &proof.blob,
                u64::try_from(plaintext.len() - 1).expect("tail offset"),
                &mut tail,
            )
            .expect("fresh redb tail range");
        assert_eq!(tail, [0x7d]);
        assert_eq!(tail_stats.plaintext_bytes, 1);
        assert_eq!(tail_stats.verified_chunks, 1);

        let mut crossing = [0u8; 16];
        let crossing_stats = service
            .read_range_for_verified(
                &proof.blob,
                u64::from(SELECTED_BLOB_CHUNK_SIZE) - 8,
                &mut crossing,
            )
            .expect("fresh redb cross-chunk range");
        assert_eq!(crossing, [0x7d; 16]);
        assert_eq!(crossing_stats.plaintext_bytes, 16);
        assert_eq!(crossing_stats.verified_chunks, 2);
    }
    let after_io = depot::test_depot_io_counts(&first);
    assert_eq!(after_io.full_open_audits, before_io.full_open_audits);
    assert_eq!(
        after_io.begin_write_transactions,
        before_io.begin_write_transactions
    );
    assert_eq!(after_io.root_creations, before_io.root_creations);
    assert_eq!(
        after_io.authenticated_read_opens,
        before_io.authenticated_read_opens + 1
    );
    assert_eq!(
        first.blob_stats().expect("stats after bounded range"),
        before_range,
        "exact range selection cannot manufacture or mutate durable depot state"
    );

    let mut rebound_to_empty = proof.completion.clone();
    rebound_to_empty.authority = Arc::clone(&empty.blob_completion_authority);
    rebound_to_empty.backing_identity = empty.backing_identity;
    let empty_before = depot::test_depot_io_counts(&empty);
    assert!(!empty_root.depot().exists());
    empty
        .blob_depot_for_authenticated_read(&rebound_to_empty)
        .err()
        .expect("authenticated read cannot create an absent depot root");
    let empty_after = depot::test_depot_io_counts(&empty);
    assert_eq!(empty_after.root_creations, empty_before.root_creations);
    assert_eq!(
        empty_after.begin_write_transactions,
        empty_before.begin_write_transactions
    );
    assert!(!empty_root.depot().exists());

    let policy = second.control_policy_snapshot().expect("second policy");
    let reservation = second
        .reserve_blob_with_policy(
            &policy,
            services.publisher.identity(),
            &blob_topic(),
            &blob_scope(),
        )
        .expect("second reservation");
    let operation =
        BlobOperationKey::new(b"cross-store-completion".to_vec()).expect("operation key");
    let intent = BlobPublicationIntent::new(
        services.publisher.identity(),
        blob_topic(),
        blob_scope(),
        Priority::Immediate,
        prepared.id(),
    )
    .expect("publication intent");
    let request = BlobOperationRequest::new(&operation, &intent);

    // Equalize the portable file-identity defense so this exercises the
    // private Store-instance token on Unix and non-Unix platforms alike.
    let mut replayed = proof.completion.clone();
    replayed.backing_identity = second.backing_identity;
    let error = second
        .blob_depot_for_authenticated_read(&replayed)
        .err()
        .expect("another Store instance cannot open an authenticated read depot");
    assert!(matches!(
        error,
        StoreError::Blob(BlobStoreError::CompletionMismatch)
    ));
    let error = second
        .blob_depot()
        .and_then(|mut depot| depot.recheck_completion(&replayed))
        .expect_err("another Store instance cannot recheck a completion capability");
    assert!(matches!(
        error,
        StoreError::Blob(BlobStoreError::CompletionMismatch)
    ));
    let error = second
        .commit_reserved_blob_once_with_policy(
            &policy,
            &request,
            &reservation,
            &proof.blob,
            &proof.sealed,
            &replayed,
        )
        .expect_err("another Store instance cannot replay a completion capability");
    assert!(matches!(
        error,
        StoreError::Blob(BlobStoreError::CompletionMismatch)
    ));
    let stats = second.blob_stats().expect("second stats after rejection");
    assert_eq!(stats.publications, 0);
    assert_eq!(stats.operations, 0);

    let write = first
        .database
        .begin_write()
        .expect("missing-range-chunk mutation write");
    depot::remove_completion_chunk_state_for_test(&write, proof.completion.variant_id(), 1)
        .expect("remove one requested completion chunk");
    write
        .commit()
        .expect("commit missing requested completion chunk");
    let before_missing = depot::test_depot_io_counts(&first);
    let missing = first
        .blob_depot_for_authenticated_read(&proof.completion)
        .and_then(|mut depot| depot.recheck_completion_range(&proof.completion, 1, 1))
        .expect_err("missing requested chunk must invalidate bounded completion");
    assert!(matches!(
        missing,
        StoreError::Blob(BlobStoreError::CompletionMismatch)
    ));
    let after_missing = depot::test_depot_io_counts(&first);
    assert_eq!(
        after_missing.full_open_audits,
        before_missing.full_open_audits
    );
    assert_eq!(
        after_missing.begin_write_transactions,
        before_missing.begin_write_transactions
    );
    assert_eq!(after_missing.root_creations, before_missing.root_creations);
    assert_eq!(
        after_missing.authenticated_read_opens,
        before_missing.authenticated_read_opens + 1
    );
}

#[test]
fn retained_completion_mints_are_linear_in_exact_variant_chunks() {
    let root = BlobTestRoot::new("retained-completion-linear");
    let mut services = blob_services(0x7e);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("retained completion store");
    let mut retained = Vec::new();
    for variant in 0..8u8 {
        let plaintext = vec![variant; SELECTED_BLOB_CHUNK_SIZE as usize + usize::from(variant) + 1];
        let prepared = prepared_blob(&plaintext);
        let proof = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 1);
        let operation = BlobOperationKey::new(format!("retained-{variant}").into_bytes())
            .expect("retained operation");
        let intent = BlobPublicationIntent::new(
            services.publisher.identity(),
            blob_topic(),
            blob_scope(),
            Priority::Immediate,
            prepared.id(),
        )
        .expect("retained intent");
        let outcome = store
            .commit_reserved_blob_once_with_policy(
                &proof.policy,
                &BlobOperationRequest::new(&operation, &intent),
                &proof.reservation,
                &proof.blob,
                &proof.sealed,
                &proof.completion,
            )
            .expect("commit retained variant");
        let projection = store
            .blob_source_projection(outcome.blob().transfer_id)
            .expect("retained projection lookup")
            .expect("retained projection");
        retained.push((proof, projection));
    }

    let before = depot::test_depot_io_counts(&store);
    let mut expected_rows = 0u64;
    for (proof, projection) in &retained {
        let completion = store
            .completed_retained_blob(
                &projection.source,
                projection.retention,
                &proof.blob,
                &proof.manifest_bytes,
                &proof.sealed,
            )
            .expect("mint retained completion");
        assert_eq!(completion.blob_id(), proof.blob.blob_id());
        expected_rows = expected_rows
            .checked_add(proof.blob.manifest().chunk_count())
            .expect("expected chunk rows");
    }
    let after = depot::test_depot_io_counts(&store);
    assert_eq!(after.full_open_audits, before.full_open_audits);
    assert_eq!(
        after.begin_write_transactions,
        before.begin_write_transactions
    );
    assert_eq!(after.root_creations, before.root_creations);
    assert_eq!(
        after.completion_chunk_rows_visited - before.completion_chunk_rows_visited,
        expected_rows,
        "unrelated variants leaked into exact completion proofs"
    );
}

#[test]
fn completion_capability_rejects_every_exact_import_identity_mutation() {
    let mut services = blob_services(0xa0);
    for field in [
        "whole_plaintext_sha256",
        "media_type",
        "schema_id",
        "total_len",
        "chunk_size",
        "physical_lineage",
        "finalized_manifest_digest",
        "chunk_count",
    ]
    .into_iter()
    {
        let root = BlobTestRoot::new(field);
        let plaintext = vec![0xa5; 2_048];
        let prepared = prepared_blob(&plaintext);
        let store =
            Store::open_for_mission(&root.database, services.authority).expect("case store");
        let proof = prepare_blob_proof(&store, &mut services, &prepared, &plaintext, 1);
        let write = store.database.begin_write().expect("import mutation write");
        depot::corrupt_completion_import_for_test(&write, proof.completion.variant_id(), field)
            .expect("mutate exact completion import");
        write.commit().expect("commit import mutation");

        let error = depot::verify_completion(&store, &proof.completion)
            .expect_err("old completion capability rejects changed import");
        assert!(
            matches!(error, StoreError::Blob(_)),
            "completion recheck must fail in the Blob domain for {field}: {error:?}"
        );
        assert!(
            store
                .blob_depot_for_authenticated_read(&proof.completion)
                .is_err(),
            "authenticated read open must reject mutated {field}"
        );
        assert!(
            store
                .blob_depot()
                .and_then(|mut depot| { depot.completed_blob(&proof.blob, &proof.manifest_bytes) })
                .is_err(),
            "completion mint must reject mutated {field}"
        );
    }
}

#[test]
fn accepted_publication_requires_its_exact_finalized_import_without_repair() {
    let root = BlobTestRoot::new("missing-publication-import");
    let mut services = blob_services(0x7c);
    let plaintext = vec![0x7c; 1_111];
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority).expect("store");
    let (stored, _, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"missing-import",
    );
    let variant_path = root.depot().join(test_hex32(stored.variant_id.as_bytes()));
    drop(store);

    let database = Database::open(&root.database).expect("raw import database");
    let write = database.begin_write().expect("raw import write");
    write
        .open_table(BLOB_IMPORTS)
        .expect("imports")
        .remove(stored.variant_id.as_bytes().as_slice())
        .expect("remove import");
    let chunk_keys = write
        .open_table(BLOB_CHUNKS)
        .expect("chunks")
        .iter()
        .expect("iterate chunks")
        .map(|row| row.map(|(key, _)| key.value().to_vec()))
        .collect::<Result<Vec<_>, _>>()
        .expect("chunk keys");
    {
        let mut chunks = write.open_table(BLOB_CHUNKS).expect("chunks");
        for key in chunk_keys {
            chunks.remove(key.as_slice()).expect("remove chunk marker");
        }
    }
    {
        let mut depot = write
            .open_table(BLOB_DEPOT_METADATA)
            .expect("depot metadata");
        depot.insert(DEPOT_VARIANT_COUNT, 0).expect("variant count");
        depot
            .insert(DEPOT_COMMITTED_CHUNK_COUNT, 0)
            .expect("chunk count");
        depot
            .insert(DEPOT_COMMITTED_FILE_BYTES, 0)
            .expect("byte count");
        depot
            .insert(DEPOT_RESERVED_FILE_BYTES, 0)
            .expect("reserved byte count");
    }
    write.commit().expect("commit coherent depot deletion");
    drop(database);
    std::fs::remove_dir_all(&variant_path).expect("remove physical variant");

    for error in [
        Store::inspect_existing(&root.database)
            .expect_err("inspection rejects missing publication import"),
        match Store::open_for_mission(&root.database, services.authority) {
            Ok(_) => panic!("reopen rejects missing publication import"),
            Err(error) => error,
        },
    ] {
        assert!(matches!(
            error,
            StoreError::Blob(BlobStoreError::SchemaInvariant(
                "accepted Blob publication is missing its depot import"
            ))
        ));
    }
    assert!(
        !variant_path.exists(),
        "failed reopen must not manufacture an accepted publication import"
    );
}

#[test]
fn accepted_publication_rejects_mismatched_finalized_import_digest() {
    let root = BlobTestRoot::new("mismatched-import-digest");
    let mut services = blob_services(0x83);
    let plaintext = vec![0x83; 1_234];
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority).expect("store");
    let (stored, _, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"digest-import",
    );
    drop(store);
    let database = Database::open(&root.database).expect("raw import database");
    let write = database.begin_write().expect("raw import write");
    let mut encoded = write
        .open_table(BLOB_IMPORTS)
        .expect("imports")
        .get(stored.variant_id.as_bytes().as_slice())
        .expect("import read")
        .expect("import row")
        .value()
        .to_vec();
    const FINALIZED_FLAG_OFFSET: usize = 157;
    const FINALIZED_DIGEST_OFFSET: usize = FINALIZED_FLAG_OFFSET + 1;
    assert_eq!(encoded[FINALIZED_FLAG_OFFSET], 1);
    encoded[FINALIZED_DIGEST_OFFSET] ^= 1;
    write
        .open_table(BLOB_IMPORTS)
        .expect("imports")
        .insert(stored.variant_id.as_bytes().as_slice(), encoded.as_slice())
        .expect("replace final digest");
    write.commit().expect("commit final digest mismatch");
    drop(database);

    for error in [
        Store::inspect_existing(&root.database)
            .expect_err("inspection rejects mismatched import digest"),
        match Store::open_for_mission(&root.database, services.authority) {
            Ok(_) => panic!("reopen rejects mismatched import digest"),
            Err(error) => error,
        },
    ] {
        assert!(matches!(
            error,
            StoreError::Blob(BlobStoreError::SchemaInvariant(
                "accepted Blob publication differs from its finalized depot import"
            ))
        ));
    }
    let database = redb::Builder::new()
        .open_read_only(&root.database)
        .expect("read corrupt import");
    let read = database.begin_read().expect("read transaction");
    assert_eq!(
        read.open_table(BLOB_IMPORTS)
            .expect("imports")
            .get(stored.variant_id.as_bytes().as_slice())
            .expect("import read")
            .expect("import row")
            .value(),
        encoded.as_slice(),
        "failed reopen must not rewrite a mismatched final digest"
    );
}

#[test]
fn own_dot_observing_blob_context_is_rejected_as_durable_corruption() {
    let root = BlobTestRoot::new("own-dot-context");
    let mut services = blob_services(0x7d);
    let plaintext = vec![0x7d; 999];
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority).expect("store");
    let (stored, _, _) = publish_blob(&store, &mut services, &prepared, &plaintext, 1, b"own-dot");
    drop(store);

    let database = Database::open(&root.database).expect("raw metadata database");
    let write = database.begin_write().expect("raw metadata write");
    let mut encoded = write
        .open_table(BLOB_PUBLICATIONS)
        .expect("publications")
        .get(stored.transfer_id.as_bytes().as_slice())
        .expect("publication read")
        .expect("publication row")
        .value()
        .to_vec();
    assert_eq!(&encoded[encoded.len() - 4..], &[0, 0, 0, 0]);
    let context_offset = encoded.len() - 4;
    encoded[context_offset..].copy_from_slice(&1u32.to_be_bytes());
    encoded.extend_from_slice(&stored.header.stamp.dot.publisher);
    encoded.extend_from_slice(&stored.header.stamp.dot.counter.to_be_bytes());
    write
        .open_table(BLOB_PUBLICATIONS)
        .expect("publications")
        .insert(stored.transfer_id.as_bytes().as_slice(), encoded.as_slice())
        .expect("corrupt context");
    write.commit().expect("commit context corruption");
    drop(database);

    assert!(matches!(
        Store::inspect_existing(&root.database),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "decoded Blob metadata is internally inconsistent"
        )))
    ));
    assert!(matches!(
        Store::open_for_mission(&root.database, services.authority),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "decoded Blob metadata is internally inconsistent"
        )))
    ));
}

#[test]
fn unbound_interrupted_import_cannot_be_rebound_or_physically_reclaimed() {
    let root = BlobTestRoot::new("unbound-interrupted");
    let services = blob_services(0x7e);
    let other = blob_services(0x7f);
    let plaintext = vec![0x7e; 3_333];
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority).expect("store");
    depot::inject_test_fault(&root.path, depot::DepotFaultPoint::TempSynced);
    assert!(finish_variant(&store, &services.publisher, &prepared, &plaintext, 1).is_err());
    drop(store);
    let variant = std::fs::read_dir(root.depot())
        .expect("depot root")
        .map(|entry| entry.expect("depot entry"))
        .find(|entry| entry.file_type().expect("depot entry type").is_dir())
        .expect("variant directory");
    let artifact = std::fs::read_dir(variant.path())
        .expect("variant directory")
        .next()
        .expect("interrupted artifact")
        .expect("artifact entry")
        .path();
    let artifact_bytes = std::fs::read(&artifact).expect("artifact bytes");

    let database = Database::open(&root.database).expect("raw unbind database");
    let write = database.begin_write().expect("raw unbind write");
    write
        .open_table(SEMANTIC_DOMAIN)
        .expect("semantic domain")
        .remove(MISSION_AUTHORITY_ID)
        .expect("remove mission binding");
    write.commit().expect("commit unbound fixture");
    drop(database);

    assert!(matches!(
        Store::open_for_mission(&root.database, other.authority),
        Err(StoreError::SemanticInvariant(
            "unbound store contains mission-scoped Event, State, Record, Blob, or control state"
        ))
    ));
    assert_eq!(
        std::fs::read(&artifact).expect("unbound artifact remains"),
        artifact_bytes,
        "mission preflight must reject before depot cleanup"
    );
    assert_eq!(
        inspect_mission_binding_read_only(&root.database)
            .expect_err("unbound Blob rows remain unbindable")
            .to_string(),
        StoreError::SemanticInvariant(
            "unbound store contains mission-scoped Event, State, Record, Blob, or control state"
        )
        .to_string()
    );
}

#[test]
fn structural_audit_rejects_content_publication_cap_plus_one_without_repair() {
    let root = BlobTestRoot::new("content-cap-corruption");
    let mut services = blob_services(0xba);
    let plaintext = b"one physical variant, too many synthetic publications".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("content cap store");
    let (stored, _, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"content-cap-base",
    );
    let base_stats = store.blob_stats().expect("base content stats");
    drop(store);

    let database = Database::open(&root.database).expect("raw content-cap database");
    let write = database
        .begin_write()
        .expect("content-cap corruption write");
    let base = write
        .open_table(BLOB_PUBLICATIONS)
        .expect("publications")
        .get(stored.transfer_id.as_bytes().as_slice())
        .expect("base metadata read")
        .map(|value| decode_blob_metadata(value.value()))
        .transpose()
        .expect("decode base metadata")
        .expect("base metadata");
    let mut total_bytes = base_stats.total_sealed_bytes;
    for counter in
        2..=u64::try_from(MAX_BLOB_PUBLICATIONS_PER_CONTENT + 1).expect("content cap counter")
    {
        let sealed = format!("synthetic-over-cap-source-{counter}").into_bytes();
        let transfer_id = BlobTransferId::new(Sha256::digest(&sealed).into());
        let semantic_id = BlobSemanticId::new(
            Sha256::digest(format!("synthetic-over-cap-semantic-{counter}")).into(),
        );
        let mut metadata = base.clone();
        metadata.transfer_id = transfer_id;
        metadata.semantic_id = semantic_id;
        metadata.header.stamp.dot.counter = counter;
        metadata.header.stamp.context = VersionVector::default();
        let encoded = encode_blob_metadata(metadata).expect("encode synthetic metadata");
        let encoded = lifecycle::live_publication_record(&write, &encoded)
            .expect("wrap current synthetic publication");
        write
            .open_table(BLOB_PUBLICATIONS)
            .expect("publications")
            .insert(transfer_id.as_bytes().as_slice(), encoded.as_slice())
            .expect("insert synthetic metadata");
        write
            .open_table(BLOB_BYTES)
            .expect("source bytes")
            .insert(transfer_id.as_bytes().as_slice(), sealed.as_slice())
            .expect("insert synthetic source");
        write
            .open_table(BLOB_ACCEPTANCE_MARKERS)
            .expect("markers")
            .insert(transfer_id.as_bytes().as_slice(), counter)
            .expect("insert synthetic marker");
        write
            .open_table(BLOB_SEMANTIC_ITEMS)
            .expect("semantic index")
            .insert(
                semantic_id.as_bytes().as_slice(),
                transfer_id.as_bytes().as_slice(),
            )
            .expect("insert synthetic semantic");
        let content_key = blob_content_key(
            &base.header.topic,
            &base.header.scope,
            base.blob_id,
            semantic_id,
        )
        .expect("synthetic content key");
        write
            .open_table(BLOB_CONTENT_INDEX)
            .expect("content index")
            .insert(content_key.as_slice(), transfer_id.as_bytes().as_slice())
            .expect("insert synthetic content");
        let dot_key = accepted_dot_key(Dot {
            publisher: base.header.stamp.dot.publisher,
            counter,
        });
        write
            .open_table(ACCEPTED_DOTS)
            .expect("accepted dots")
            .insert(dot_key.as_slice(), semantic_id.as_bytes().as_slice())
            .expect("insert synthetic dot");
        total_bytes = total_bytes
            .checked_add(u64::try_from(sealed.len()).expect("synthetic source length"))
            .expect("synthetic byte accounting");
    }
    let over_cap =
        u64::try_from(MAX_BLOB_PUBLICATIONS_PER_CONTENT + 1).expect("over-cap publication count");
    write
        .open_table(PUBLISHER_HIGH_WATER)
        .expect("publisher high water")
        .insert(base.header.stamp.dot.publisher.as_slice(), over_cap)
        .expect("update publisher high water");
    let frontier_key = causal_frontier_key(
        &base.header.topic,
        &base.header.scope,
        base.header.stamp.dot.publisher,
    )
    .expect("frontier key");
    write
        .open_table(CAUSAL_FRONTIER)
        .expect("causal frontier")
        .insert(frontier_key.as_slice(), over_cap)
        .expect("update frontier");
    {
        let mut metadata = write.open_table(METADATA).expect("global metadata");
        metadata
            .insert(BLOB_ITEM_COUNT, over_cap)
            .expect("update Blob count");
        metadata
            .insert(BLOB_TOTAL_BYTES, total_bytes)
            .expect("update Blob bytes");
        metadata
            .insert(LAST_BLOB_ACCEPTANCE_MARKER, over_cap)
            .expect("update Blob marker");
    }
    write.commit().expect("commit over-cap corruption");
    drop(database);

    let database_before = blob_database_digest(&root.database);
    assert!(matches!(
        Store::inspect_existing(&root.database),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "Blob content publication count exceeds its durable safety cap"
        )))
    ));
    assert!(matches!(
        Store::open_for_mission(&root.database, services.authority),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(
            "Blob content publication count exceeds its durable safety cap"
        )))
    ));
    assert_eq!(blob_database_digest(&root.database), database_before);
}

#[test]
fn import_profile_corruption_fails_read_and_write_audit_without_repair() {
    let cases = [
        ("oversized-media", Some(256), None, None),
        ("oversized-schema", None, Some(1_025), None),
        ("noncanonical-count", None, None, Some(2)),
    ];
    for (index, (label, media_len, schema_len, chunk_count)) in cases.into_iter().enumerate() {
        let root = BlobTestRoot::new(label);
        let mut services = blob_services(0x90 + u8::try_from(index).expect("case index"));
        let plaintext = vec![0x90; 777];
        let prepared = prepared_blob(&plaintext);
        let store =
            Store::open_for_mission(&root.database, services.authority).expect("case store");
        let (stored, _, _) = publish_blob(
            &store,
            &mut services,
            &prepared,
            &plaintext,
            1,
            label.as_bytes(),
        );
        let chunk_path = root.chunk_path(stored.variant_id, 0);
        let chunk_before = std::fs::read(&chunk_path).expect("marked chunk before corruption");
        drop(store);

        let database = Database::open(&root.database).expect("corruption database");
        let write = database.begin_write().expect("corruption write");
        depot::corrupt_import_profile_for_test(
            &write,
            stored.variant_id,
            media_len,
            schema_len,
            chunk_count,
        )
        .expect("corrupt import profile");
        write.commit().expect("commit import corruption");
        drop(database);

        let error = Store::inspect_existing(&root.database)
            .expect_err("read-only audit rejects corrupt import profile");
        assert_blob_schema_invariant(&error);
        match Store::open_for_mission(&root.database, services.authority) {
            Err(error) => assert_blob_schema_invariant(&error),
            Ok(_) => panic!("writable reopen rejects corrupt import profile"),
        }
        assert_eq!(
            std::fs::read(&chunk_path).expect("marked chunk after rejected opens"),
            chunk_before,
            "profile rejection must not repair or rewrite the marked artifact"
        );
    }
}

#[test]
fn incomplete_finalize_and_wrong_last_record_length_are_rejected_without_repair() {
    let root = BlobTestRoot::new("incomplete-finalize-last-length");
    let services = blob_services(0x94);
    let plaintext = vec![0x94; SELECTED_BLOB_CHUNK_SIZE as usize + 37];
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority).expect("store");
    let (manifest, physical_lineage) = {
        let depot = store.blob_depot().expect("depot");
        let mut service = services
            .publisher
            .blob_service_with_store(&blob_scope(), &blob_topic(), 1, depot)
            .expect("Blob service");
        let physical_lineage = service.physical_lineage();
        let manifest = service
            .install_prepared(&prepared)
            .expect("install prepared Blob");
        (manifest, physical_lineage)
    };
    let variant = BlobVariantId::for_content(
        manifest.id(),
        manifest.content_group(),
        manifest.content_epoch(),
    );
    {
        let mut depot = store.blob_depot().expect("active depot");
        CoreBlobStore::begin_blob_with_lineage(&mut depot, &manifest, physical_lineage)
            .expect("resume import");
        let finalize_error = CoreBlobStore::finalize_blob(&mut depot, manifest.id(), [0x94; 32])
            .expect_err("incomplete import cannot finalize");
        assert_depot_integrity(&finalize_error);
        assert_eq!(
            CoreBlobStore::finalized_manifest_digest(&mut depot, manifest.id())
                .expect("read finalization state"),
            None,
            "rejected finalization must not write its arbitrary digest"
        );

        let last = manifest.chunk_count() - 1;
        let plaintext_digest = CoreBlobStore::plaintext_digest(&mut depot, manifest.id(), last)
            .expect("read staged digest")
            .expect("last digest is staged");
        let expected =
            aster_mesh::BlobChunkRecord::from_parts(plaintext_digest, [0x49; 32], 37, 53)
                .expect("correct last-record lengths");
        CoreBlobStore::put_expected_chunk_record(&mut depot, manifest.id(), last, expected)
            .expect("stage correct last record");
    }
    drop(store);

    let database = Database::open(&root.database).expect("corruption database");
    let write = database.begin_write().expect("corruption write");
    depot::corrupt_expected_chunk_lengths_for_test(
        &write,
        variant,
        manifest.chunk_count() - 1,
        SELECTED_BLOB_CHUNK_SIZE,
        SELECTED_BLOB_CHUNK_SIZE + 16,
    )
    .expect("corrupt last-record lengths");
    write.commit().expect("commit chunk-record corruption");
    let read = database.begin_read().expect("corrupt row read");
    let key = depot::test_chunk_key(variant, manifest.chunk_count() - 1);
    let row_before = read
        .open_table(BLOB_CHUNKS)
        .expect("Blob chunks")
        .get(key.as_slice())
        .expect("read corrupt chunk")
        .expect("corrupt chunk exists")
        .value()
        .to_vec();
    drop(read);
    drop(database);

    let error = Store::inspect_existing(&root.database)
        .expect_err("read-only audit rejects wrong last-record length");
    assert_blob_schema_invariant(&error);
    match Store::open_for_mission(&root.database, services.authority) {
        Err(error) => assert_blob_schema_invariant(&error),
        Ok(_) => panic!("writable reopen rejects wrong last-record length"),
    }
    let database = Database::open(&root.database).expect("post-rejection database");
    let read = database.begin_read().expect("post-rejection read");
    let row_after = read
        .open_table(BLOB_CHUNKS)
        .expect("Blob chunks")
        .get(key.as_slice())
        .expect("read corrupt chunk after rejection")
        .expect("corrupt chunk remains")
        .value()
        .to_vec();
    assert_eq!(
        row_after, row_before,
        "audit rejection must not repair metadata"
    );
}

#[test]
fn physical_depot_byte_chunk_and_variant_caps_are_durable_and_atomic() {
    let byte_root = BlobTestRoot::new("depot-byte-cap");
    let byte_services = blob_services(0x84);
    let byte_plaintext = vec![0x84; 512];
    let byte_prepared = prepared_blob(&byte_plaintext);
    let byte_store = Store::open_with_limits_and_blob_depot_limits_for_mission(
        &byte_root.database,
        StoreLimits::default(),
        BlobDepotLimits::new(1, 10, 10).expect("byte limits"),
        byte_services.authority,
    )
    .expect("byte-cap store");
    assert!(
        finish_variant(
            &byte_store,
            &byte_services.publisher,
            &byte_prepared,
            &byte_plaintext,
            1,
        )
        .is_err()
    );
    let byte_stats = byte_store.blob_stats().expect("byte-cap stats");
    assert_eq!(byte_stats.variants, 1);
    assert_eq!(byte_stats.committed_chunks, 0);
    assert_eq!(byte_stats.committed_file_bytes, 0);
    drop(byte_store);
    let byte_reopen = Store::open_with_limits_and_blob_depot_limits_for_mission(
        &byte_root.database,
        StoreLimits::default(),
        BlobDepotLimits::new(1, 10, 10).expect("byte limits"),
        byte_services.authority,
    )
    .expect("byte-cap reopen");
    assert_eq!(
        byte_reopen.blob_stats().expect("reopened byte stats"),
        byte_stats
    );

    let chunk_root = BlobTestRoot::new("depot-chunk-cap");
    let chunk_services = blob_services(0x85);
    let chunk_plaintext = vec![0x85; SELECTED_BLOB_CHUNK_SIZE as usize + 1];
    let chunk_prepared = prepared_blob(&chunk_plaintext);
    let chunk_store = Store::open_with_limits_and_blob_depot_limits_for_mission(
        &chunk_root.database,
        StoreLimits::default(),
        BlobDepotLimits::new(u64::MAX, 1, 10).expect("chunk limits"),
        chunk_services.authority,
    )
    .expect("chunk-cap store");
    assert!(
        finish_variant(
            &chunk_store,
            &chunk_services.publisher,
            &chunk_prepared,
            &chunk_plaintext,
            1,
        )
        .is_err()
    );
    let chunk_stats = chunk_store.blob_stats().expect("chunk-cap stats");
    assert_eq!(chunk_stats.variants, 1);
    assert_eq!(chunk_stats.committed_chunks, 0);
    assert_eq!(chunk_stats.committed_file_bytes, 0);
    drop(chunk_store);
    let chunk_reopen = Store::open_with_limits_and_blob_depot_limits_for_mission(
        &chunk_root.database,
        StoreLimits::default(),
        BlobDepotLimits::new(u64::MAX, 1, 10).expect("chunk limits"),
        chunk_services.authority,
    )
    .expect("chunk-cap reopen");
    assert_eq!(
        chunk_reopen.blob_stats().expect("reopened chunk stats"),
        chunk_stats
    );

    let variant_root = BlobTestRoot::new("depot-variant-cap");
    let variant_services = blob_services(0x86);
    let variant_plaintext = vec![0x86; 1_024];
    let variant_prepared = prepared_blob(&variant_plaintext);
    let variant_store = Store::open_with_limits_and_blob_depot_limits_for_mission(
        &variant_root.database,
        StoreLimits::default(),
        BlobDepotLimits::new(u64::MAX, 10, 1).expect("variant limits"),
        variant_services.authority,
    )
    .expect("variant-cap store");
    finish_variant(
        &variant_store,
        &variant_services.publisher,
        &variant_prepared,
        &variant_plaintext,
        1,
    )
    .expect("first variant");
    let before_second = variant_store.blob_stats().expect("first variant stats");
    assert!(
        finish_variant(
            &variant_store,
            &variant_services.publisher,
            &variant_prepared,
            &variant_plaintext,
            2,
        )
        .is_err()
    );
    assert_eq!(
        variant_store.blob_stats().expect("variant-cap stats"),
        before_second
    );
}
