use super::*;

#[tokio::test]
async fn live_selected_blob_is_bounded_durable_idempotent_and_closes_admission() {
    use crate::application::{ApplicationErrorKind, BlobReadRequest};

    let root = root("live-selected-blob-actor");
    let state = root.join("state");
    fs::create_dir_all(&root).expect("live Blob root");
    let source_path = root.join("source.bin");
    let changed_path = root.join("changed.bin");
    let bytes = (0..(2 * aster_mesh::SELECTED_BLOB_CHUNK_SIZE as usize + 73))
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    let mut changed = bytes.clone();
    changed[17] ^= 0x80;
    fs::write(&source_path, &bytes).expect("write live Blob source");
    fs::write(&changed_path, changed).expect("write conflicting Blob source");
    let topic = Topic::new("opaque").expect("topic");
    let scope = Scope::new("test/runtime").expect("scope");
    let request = live_blob_request(b"runtime-live-blob-publish", &topic, &scope);
    let shared_variant_request =
        live_blob_request(b"runtime-live-blob-shared-variant", &topic, &scope);
    let mission = test_mission();
    let restart_mission = mission.clone();
    let running = start_node(NodeConfig {
        state: state.clone(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission,
        peers: Vec::new(),
        mutable_interests: Default::default(),
        sync_interval: Duration::from_millis(10),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start live selected Blob actor");
    let blobs = running.selected_blobs();
    assert_eq!(blobs.identity(), running.selected_events().identity());
    assert_eq!(
        blobs.mission_authority(),
        running.selected_events().mission_authority()
    );

    let published = blobs
        .publish(
            request.clone(),
            File::open(&source_path).expect("open live Blob source"),
        )
        .await
        .expect("publish Blob while live");
    assert!(published.inserted);
    assert_eq!(published.total_len, bytes.len() as u64);
    assert_eq!(published.priority, Priority::Priority);
    assert_eq!(
        published.media_type.as_deref(),
        Some("application/x-aster-runtime-test")
    );
    assert_eq!(published.schema_id, b"runtime/blob-v1");

    let retried = blobs
        .publish(
            request.clone(),
            File::open(&source_path).expect("reopen exact live Blob source"),
        )
        .await
        .expect("retry exact live Blob publication");
    assert_eq!(
        retried,
        crate::application::BlobPublishResult {
            inserted: false,
            ..published.clone()
        }
    );
    let conflict = blobs
        .publish(
            request.clone(),
            File::open(&changed_path).expect("open changed live Blob source"),
        )
        .await
        .expect_err("changed bytes under one Blob operation must conflict");
    assert_eq!(conflict.kind(), ApplicationErrorKind::Conflict);
    assert_eq!(conflict.operation(), "blob publish");

    let shared_variant = blobs
        .publish(
            shared_variant_request.clone(),
            File::open(&source_path).expect("reopen shared-variant Blob source"),
        )
        .await
        .expect("publish a distinct source over the same physical variant");
    assert!(shared_variant.inserted);
    assert_eq!(shared_variant.id, published.id);
    assert!(shared_variant.publisher_counter > published.publisher_counter);
    assert!(shared_variant.acceptance_marker > published.acceptance_marker);

    let read = BlobReadRequest {
        id: published.id,
        topic: topic.clone(),
        scope: scope.clone(),
    };
    assert_eq!(read_live_blob_pages(&blobs, read.clone()).await, bytes);

    let retained = blobs.clone();
    let receipt = running.shutdown().await.expect("graceful Blob shutdown");
    assert_eq!(receipt.contacts, 0);
    assert_eq!(receipt.contact_errors, 0);
    assert_eq!(receipt.direct_contacts, 0);
    assert_eq!(receipt.relay_contacts, 0);
    assert_eq!(receipt.unknown_path_contacts, 0);
    assert_eq!(receipt.carrier_path_transitions, 0);
    assert_eq!(receipt.carrier_path_transition_saturations, 0);
    assert_eq!(receipt.blobs, 2);
    assert_eq!(receipt.blob_acceptance_markers, 2);
    assert_eq!(receipt.blob_last_acceptance_marker, 2);
    assert!(receipt.blob_sealed_bytes > 0);
    assert_eq!(receipt.blob_operations, 2);
    assert!(receipt.blob_operation_bytes > 0);
    assert_eq!(receipt.blob_variants, 1);
    assert_eq!(receipt.blob_finalized_variants, 1);
    assert_eq!(
        receipt.blob_committed_chunks,
        bytes.len().div_ceil(aster_mesh::BLOB_STREAM_SEGMENT_BYTES) as u64
    );
    assert!(receipt.blob_committed_file_bytes >= bytes.len() as u64);
    assert!(
        receipt.blob_reserved_file_bytes >= receipt.blob_committed_file_bytes,
        "Profile-5 quota retains its conservative fixed pack reservation"
    );
    assert_eq!(receipt.pending_blobs, 0);
    assert_eq!(receipt.blob_carrier_prefixes, 0);
    assert_eq!(receipt.blob_carrier_fetch_cursors, 0);
    assert_eq!(receipt.blob_network_staging_bytes, 0);
    let closed = retained
        .read_page(crate::application::BlobReadPageRequest {
            blob: read.clone(),
            offset: 0,
            max_bytes: 1,
        })
        .await
        .expect_err("closed actor rejects retained Blob handle");
    assert_eq!(closed.kind(), ApplicationErrorKind::StateUnavailable);
    assert_eq!(closed.operation(), "blob read page");

    let stopped = inspect_store(&state).expect("inspect stopped live Blob state");
    assert_eq!(stopped.blobs, receipt.blobs);
    assert_eq!(
        stopped.blob_acceptance_markers,
        receipt.blob_acceptance_markers
    );
    assert_eq!(
        stopped.blob_last_acceptance_marker,
        receipt.blob_last_acceptance_marker
    );
    assert_eq!(stopped.blob_sealed_bytes, receipt.blob_sealed_bytes);
    assert_eq!(stopped.blob_operations, receipt.blob_operations);
    assert_eq!(stopped.blob_operation_bytes, receipt.blob_operation_bytes);
    assert_eq!(stopped.blob_variants, receipt.blob_variants);
    assert_eq!(
        stopped.blob_finalized_variants,
        receipt.blob_finalized_variants
    );
    assert_eq!(stopped.blob_committed_chunks, receipt.blob_committed_chunks);
    assert_eq!(
        stopped.blob_committed_file_bytes,
        receipt.blob_committed_file_bytes
    );
    assert_eq!(
        stopped.blob_reserved_file_bytes,
        receipt.blob_reserved_file_bytes
    );
    assert_eq!(stopped.pending_blobs, receipt.pending_blobs);
    assert_eq!(stopped.blob_carrier_prefixes, receipt.blob_carrier_prefixes);
    assert_eq!(
        stopped.blob_carrier_fetch_cursors,
        receipt.blob_carrier_fetch_cursors
    );
    assert_eq!(
        stopped.blob_network_staging_bytes,
        receipt.blob_network_staging_bytes
    );

    {
        let store = Store::open_for_mission(
            state.join(STORE_FILE),
            restart_mission.mission_authority_id(),
        )
        .expect("open stopped shared-variant Blob store");
        let startup = open_startup_event_verifier_and_cache(&store, &restart_mission)
            .expect("rebuild shared-variant startup cache");
        assert_eq!(startup.cache.blob_claim_count(), 2);
        assert_eq!(
            startup.cache.startup_blob_completion_audits(),
            0,
            "native Profile-5 packs use lifecycle-bound completion authentication, not legacy completion capabilities"
        );
    }

    let reopened = start_node(NodeConfig {
        state: state.clone(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: restart_mission,
        peers: Vec::new(),
        mutable_interests: Default::default(),
        sync_interval: Duration::from_millis(10),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("restart live selected Blob actor");
    let reopened_blobs = reopened.selected_blobs();
    assert_eq!(
        read_live_blob_pages(&reopened_blobs, read).await,
        bytes,
        "restart must reauthenticate and stream the exact Blob"
    );
    let restarted_retry = reopened_blobs
        .publish(
            request,
            File::open(&source_path).expect("reopen restart Blob source"),
        )
        .await
        .expect("restart-stable exact Blob retry");
    assert!(!restarted_retry.inserted);
    assert_eq!(restarted_retry.id, published.id);
    assert_eq!(
        restarted_retry.publisher_counter,
        published.publisher_counter
    );
    assert_eq!(
        restarted_retry.acceptance_marker,
        published.acceptance_marker
    );
    let restarted_shared = reopened_blobs
        .publish(
            shared_variant_request,
            File::open(&source_path).expect("reopen shared variant after restart"),
        )
        .await
        .expect("restart-stable shared-variant operation retry");
    assert!(!restarted_shared.inserted);
    assert_eq!(restarted_shared.id, shared_variant.id);
    assert_eq!(
        restarted_shared.publisher_counter,
        shared_variant.publisher_counter
    );
    assert_eq!(
        restarted_shared.acceptance_marker,
        shared_variant.acceptance_marker
    );
    let reopened_receipt = reopened
        .shutdown()
        .await
        .expect("shutdown restarted Blob actor");
    assert_eq!(reopened_receipt.blobs, receipt.blobs);
    assert_eq!(reopened_receipt.blob_operations, receipt.blob_operations);
    assert_eq!(reopened_receipt.blob_variants, receipt.blob_variants);
    assert_eq!(
        reopened_receipt.blob_committed_chunks,
        receipt.blob_committed_chunks
    );
    fs::remove_dir_all(root).expect("cleanup live Blob actor state");
}

#[tokio::test]
async fn live_blob_restart_rejects_full_header_tampering_before_admission() {
    const BLOB_PUBLICATIONS: redb::TableDefinition<&[u8], &[u8]> =
        redb::TableDefinition::new("aster.semantic-blob-publications.v1");

    #[derive(Clone, Copy, Debug)]
    enum HeaderTamper {
        VariantId,
        Counter,
        CausalContext,
        Priority,
        ContentLen,
        KeyEpoch,
        RouteChunkCount,
        RouteRoot,
    }

    fn tamper_header(mut encoded: Vec<u8>, tamper: HeaderTamper) -> Vec<u8> {
        // The store owns the private lifecycle-wrapper version and tests
        // its predecessor migration. This cross-crate adversarial test
        // needs only the canonical live wrapper and metadata payload
        // shape; keeping another version literal here would make a valid
        // store migration fail before any authenticated header tamper is
        // exercised.
        assert_eq!(encoded.get(1), Some(&1), "fixture has one live wrapper");
        assert!(
            matches!(encoded.get(2).copied(), Some(1..=3)),
            "fixture has one canonical metadata payload"
        );
        // Metadata: version + five 32-byte identities + lineage flag +
        // two 32-byte lineages, followed by the complete authenticated
        // header projection. Walk every variable-width field so this test
        // fails if the durable payload schema changes under these
        // adversaries.
        let payload = 2;
        let variant_id = payload + 1 + 3 * 32;
        let mut cursor = payload + 1 + 5 * 32;
        assert_eq!(encoded[cursor], 1, "fixture has both lineage bindings");
        cursor += 1 + 2 * 32;
        if encoded[payload] == 3 {
            let lifetime_len = usize::from(u16::from_be_bytes(
                encoded[cursor..cursor + 2]
                    .try_into()
                    .expect("canonical lifetime length"),
            ));
            cursor += 2 + lifetime_len;
        }
        let priority = cursor;
        cursor += 1;
        let publisher = cursor;
        cursor += 32;
        let counter = cursor;
        cursor += 8;
        let content_len = cursor;
        cursor += 8;
        let key_epoch = cursor;
        cursor += 8;
        let route_chunk_count = cursor;
        cursor += 8;
        let route_root = cursor;
        cursor += 32;
        for _ in 0..2 {
            let len = usize::from(u16::from_be_bytes(
                encoded[cursor..cursor + 2]
                    .try_into()
                    .expect("canonical name length"),
            ));
            cursor += 2 + len;
        }
        let context_len = cursor;
        let context_count = usize::try_from(u32::from_be_bytes(
            encoded[context_len..context_len + 4]
                .try_into()
                .expect("causal context length"),
        ))
        .expect("causal context length fits usize");
        let context_start = context_len + 4;
        assert_eq!(
            encoded.len(),
            context_start + context_count * 40,
            "fixture has one exact Blob metadata row"
        );

        match tamper {
            HeaderTamper::VariantId => {
                encoded[variant_id] ^= 0x80;
            }
            HeaderTamper::Counter => {
                let current = u64::from_be_bytes(
                    encoded[counter..counter + 8]
                        .try_into()
                        .expect("counter bytes"),
                );
                encoded[counter..counter + 8].copy_from_slice(
                    &current
                        .checked_add(1)
                        .expect("fixture counter has increment space")
                        .to_be_bytes(),
                );
            }
            HeaderTamper::CausalContext => {
                let dot_publisher: [u8; 32] = encoded[publisher..publisher + 32]
                    .try_into()
                    .expect("publisher bytes");
                let mut entries = encoded[context_start..]
                    .as_chunks::<40>()
                    .0
                    .iter()
                    .map(|entry| {
                        (
                            <[u8; 32]>::try_from(&entry[..32]).expect("context publisher bytes"),
                            u64::from_be_bytes(
                                entry[32..].try_into().expect("context counter bytes"),
                            ),
                        )
                    })
                    .collect::<Vec<_>>();
                let mut added = [0u8; 32];
                while added == dot_publisher
                    || entries.iter().any(|(publisher, _)| *publisher == added)
                {
                    added[0] = added[0]
                        .checked_add(1)
                        .expect("fixture leaves a distinct context publisher");
                }
                entries.push((added, 1));
                entries.sort_unstable_by_key(|(publisher, _)| *publisher);
                encoded.truncate(context_len);
                encoded.extend_from_slice(
                    &u32::try_from(entries.len())
                        .expect("bounded fixture context")
                        .to_be_bytes(),
                );
                for (publisher, counter) in entries {
                    encoded.extend_from_slice(&publisher);
                    encoded.extend_from_slice(&counter.to_be_bytes());
                }
            }
            HeaderTamper::Priority => {
                encoded[priority] = (encoded[priority] + 1) % 4;
            }
            HeaderTamper::ContentLen => {
                let current = u64::from_be_bytes(
                    encoded[content_len..content_len + 8]
                        .try_into()
                        .expect("content length bytes"),
                );
                encoded[content_len..content_len + 8].copy_from_slice(
                    &current
                        .checked_add(1)
                        .expect("fixture content length has increment space")
                        .to_be_bytes(),
                );
            }
            HeaderTamper::KeyEpoch => {
                let current = u64::from_be_bytes(
                    encoded[key_epoch..key_epoch + 8]
                        .try_into()
                        .expect("key epoch bytes"),
                );
                encoded[key_epoch..key_epoch + 8].copy_from_slice(
                    &current
                        .checked_add(1)
                        .expect("fixture key epoch has increment space")
                        .to_be_bytes(),
                );
            }
            HeaderTamper::RouteChunkCount => {
                let current = u64::from_be_bytes(
                    encoded[route_chunk_count..route_chunk_count + 8]
                        .try_into()
                        .expect("route chunk-count bytes"),
                );
                encoded[route_chunk_count..route_chunk_count + 8].copy_from_slice(
                    &current
                        .checked_add(1)
                        .expect("fixture chunk count has increment space")
                        .to_be_bytes(),
                );
            }
            HeaderTamper::RouteRoot => {
                encoded[route_root] ^= 0x80;
            }
        }
        encoded
    }

    let root = root("live-blob-header-tamper");
    let state = root.join("state");
    let source = root.join("source.bin");
    fs::create_dir_all(&root).expect("Blob header tamper root");
    fs::write(&source, b"full authenticated Blob header tamper fixture")
        .expect("Blob header tamper source");
    let mission = test_mission();
    let restart_mission = mission.clone();
    let running = start_node(NodeConfig {
        state: state.clone(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission,
        peers: Vec::new(),
        mutable_interests: Default::default(),
        sync_interval: Duration::from_millis(10),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start Blob header tamper fixture");
    running
        .selected_blobs()
        .publish(
            live_blob_request(
                b"blob-header-tamper-operation",
                &Topic::new("opaque").expect("topic"),
                &Scope::new("test/runtime").expect("scope"),
            ),
            File::open(&source).expect("open Blob header tamper source"),
        )
        .await
        .expect("publish Blob header tamper fixture");
    running
        .shutdown()
        .await
        .expect("stop Blob header tamper fixture");

    let (key, original) = {
        let database = redb::Database::open(state.join(STORE_FILE))
            .expect("open stopped Blob header tamper database");
        let read = database.begin_read().expect("read Blob header fixture");
        let publications = read
            .open_table(BLOB_PUBLICATIONS)
            .expect("open Blob publication table");
        let mut rows = publications.iter().expect("iterate Blob publications");
        let (key, value) = rows
            .next()
            .expect("one Blob publication")
            .expect("read Blob publication");
        assert!(rows.next().is_none(), "fixture has one Blob publication");
        (key.value().to_vec(), value.value().to_vec())
    };

    for tamper in [
        HeaderTamper::VariantId,
        HeaderTamper::Counter,
        HeaderTamper::CausalContext,
        HeaderTamper::Priority,
        HeaderTamper::ContentLen,
        HeaderTamper::KeyEpoch,
        HeaderTamper::RouteChunkCount,
        HeaderTamper::RouteRoot,
    ] {
        let encoded = tamper_header(original.clone(), tamper);
        let database = redb::Database::open(state.join(STORE_FILE))
            .expect("open stopped Blob header tamper database");
        let write = database.begin_write().expect("begin Blob header tamper");
        {
            let mut publications = write
                .open_table(BLOB_PUBLICATIONS)
                .expect("open Blob publication table");
            publications
                .insert(key.as_slice(), encoded.as_slice())
                .expect("write tampered Blob header");
        }
        write.commit().expect("commit Blob header tamper");
        drop(database);

        let error = start_node(NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: restart_mission.clone(),
            peers: Vec::new(),
            mutable_interests: Default::default(),
            sync_interval: Duration::from_millis(10),
            run_for: None,
            application: NodeApplication::Relay,
        })
        .await
        .err()
        .unwrap_or_else(|| panic!("{tamper:?} durable Blob header tamper reached readiness"));
        assert!(
            matches!(error, NodeError::Protocol(_) | NodeError::Store(_)),
            "unexpected {tamper:?} restart error: {error}"
        );
    }
    fs::remove_dir_all(root).expect("Blob header tamper cleanup");
}

#[tokio::test]
async fn live_selected_blob_rekey_retry_lineage_and_restart_are_exact() {
    use std::num::NonZeroU64;

    use crate::{
        application::{ApplicationErrorKind, BlobReadPageRequest, BlobReadRequest},
        control_admin::{RegistryGenerationWitness, ScopeRekeyRequest},
    };

    let root = root("live-selected-blob-rekey-restart");
    let state = root.join("state");
    fs::create_dir_all(&root).expect("live rekey Blob root");
    let a_path = root.join("a.bin");
    let b_path = root.join("b.bin");
    let a_bytes = (0..(aster_mesh::SELECTED_BLOB_CHUNK_SIZE as usize + 17))
        .map(|index| (index % 241) as u8)
        .collect::<Vec<_>>();
    let b_bytes = (0..(aster_mesh::SELECTED_BLOB_CHUNK_SIZE as usize + 33))
        .map(|index| (index.wrapping_mul(7) % 239) as u8)
        .collect::<Vec<_>>();
    fs::write(&a_path, &a_bytes).expect("write lineage-A Blob");
    fs::write(&b_path, &b_bytes).expect("write lineage-B Blob");
    let services = control_test_services([0xda; 32]);
    let restart_mission = services.authority.clone();
    let config = |mission| NodeConfig {
        state: state.clone(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission,
        peers: Vec::new(),
        mutable_interests: Default::default(),
        sync_interval: Duration::from_millis(10),
        run_for: None,
        application: NodeApplication::Relay,
    };
    let running = start_node(config(services.authority.clone()))
        .await
        .expect("start Blob rekey authority");
    let blobs = running.selected_blobs();
    let controls = running.selected_controls();
    let request_a = live_blob_request(b"blob-lineage-a", &services.topic, &services.scope);
    let published_a = blobs
        .publish(
            request_a.clone(),
            File::open(&a_path).expect("open lineage-A Blob"),
        )
        .await
        .expect("publish lineage-A Blob");

    let recipients = vec![
        ScopeRekeyRecipient::member(services.authority.identity(), vec![services.topic.clone()])
            .expect("authority Blob rekey recipient"),
        ScopeRekeyRecipient::member(services.member.identity(), vec![services.topic.clone()])
            .expect("member Blob rekey recipient"),
    ];
    let same_epoch = controls
        .publish_scope_rekey(
            ScopeRekeyRequest::new(
                services.registry.clone(),
                RegistryGenerationWitness::new(NonZeroU64::new(1).expect("nonzero")),
                services.scope.clone(),
                NonZeroU64::new(1).expect("nonzero"),
                recipients.clone(),
            )
            .expect("same-epoch Blob rekey request"),
        )
        .await
        .expect("publish same-epoch Blob rekey");
    assert!(same_epoch.emitted);

    let read_a = BlobReadRequest {
        id: published_a.id,
        topic: services.topic.clone(),
        scope: services.scope.clone(),
    };
    let denied_a = blobs
        .read_page(BlobReadPageRequest {
            blob: read_a,
            offset: 0,
            max_bytes: 1,
        })
        .await
        .expect_err("historical same-epoch lineage must be withheld");
    assert_eq!(denied_a.kind(), ApplicationErrorKind::UnauthorizedOrRevoked);
    let retry_a = blobs
        .publish(
            request_a,
            File::open(&a_path).expect("reopen lineage-A Blob"),
        )
        .await
        .expect("recover exact lineage-A operation");
    assert!(!retry_a.inserted);
    assert_eq!(retry_a.publisher_counter, published_a.publisher_counter);
    assert_eq!(retry_a.acceptance_marker, published_a.acceptance_marker);

    let conflicting_a = blobs
        .publish(
            live_blob_request(
                b"blob-lineage-a-under-replacement",
                &services.topic,
                &services.scope,
            ),
            File::open(&a_path).expect("reopen A under replacement lineage"),
        )
        .await
        .expect_err("same numeric epoch may not replace physical Blob lineage");
    assert_eq!(conflicting_a.kind(), ApplicationErrorKind::Conflict);
    assert_eq!(conflicting_a.operation(), "blob publish");

    let request_b = live_blob_request(b"blob-lineage-b", &services.topic, &services.scope);
    let published_b = blobs
        .publish(
            request_b.clone(),
            File::open(&b_path).expect("open lineage-B Blob"),
        )
        .await
        .expect("publish intermediate lineage-B Blob");
    assert!(published_b.inserted);

    let epoch_two = controls
        .publish_scope_rekey(
            ScopeRekeyRequest::new(
                services.registry_next.clone(),
                RegistryGenerationWitness::new(NonZeroU64::new(2).expect("nonzero")),
                services.scope.clone(),
                NonZeroU64::new(2).expect("nonzero"),
                recipients,
            )
            .expect("epoch-two Blob rekey request"),
        )
        .await
        .expect("publish epoch-two Blob rekey");
    assert!(epoch_two.emitted);

    let retry_b = blobs
        .publish(
            request_b.clone(),
            File::open(&b_path).expect("reopen intermediate lineage-B Blob"),
        )
        .await
        .expect("recover intermediate lineage-B operation");
    assert!(!retry_b.inserted);
    assert_eq!(retry_b.publisher_counter, published_b.publisher_counter);
    assert_eq!(retry_b.acceptance_marker, published_b.acceptance_marker);
    let read_b = BlobReadRequest {
        id: published_b.id,
        topic: services.topic.clone(),
        scope: services.scope.clone(),
    };
    assert_eq!(
        blobs
            .read_page(BlobReadPageRequest {
                blob: read_b.clone(),
                offset: 0,
                max_bytes: 1,
            })
            .await
            .expect_err("intermediate lineage remains withheld before replacement")
            .kind(),
        ApplicationErrorKind::UnauthorizedOrRevoked
    );

    let request_c = live_blob_request(b"blob-lineage-c", &services.topic, &services.scope);
    let published_c = blobs
        .publish(
            request_c,
            File::open(&b_path).expect("open lineage-C replacement Blob"),
        )
        .await
        .expect("epoch advance permits a new physical Blob lineage");
    assert!(published_c.inserted);
    assert_eq!(published_c.id, published_b.id);
    assert_eq!(read_live_blob_pages(&blobs, read_b.clone()).await, b_bytes);

    let receipt = running.shutdown().await.expect("shutdown Blob rekey actor");
    assert_eq!(receipt.controls, 2);
    assert_eq!(receipt.applied_controls, 2);
    assert_eq!(receipt.blobs, 3);
    assert_eq!(receipt.blob_acceptance_markers, 3);
    assert_eq!(receipt.blob_last_acceptance_marker, 3);
    assert_eq!(receipt.blob_operations, 3);
    assert_eq!(receipt.blob_variants, 3);
    assert_eq!(receipt.blob_finalized_variants, 3);
    assert_eq!(
        receipt.blob_committed_chunks,
        (a_bytes
            .len()
            .div_ceil(aster_mesh::BLOB_STREAM_SEGMENT_BYTES)
            + 2 * b_bytes
                .len()
                .div_ceil(aster_mesh::BLOB_STREAM_SEGMENT_BYTES)) as u64
    );

    {
        let store = Store::open_for_mission(
            state.join(STORE_FILE),
            restart_mission.mission_authority_id(),
        )
        .expect("open three-lineage Blob store for bounded startup proof");
        let startup = open_startup_event_verifier_and_cache(&store, &restart_mission)
            .expect("rebuild bounded three-lineage Blob cache");
        assert_eq!(startup.cache.blob_claim_count(), 3);
        assert_eq!(
            startup.cache.startup_blob_completion_audits(),
            0,
            "native Profile-5 packs use lifecycle-bound completion authentication, not legacy completion capabilities"
        );
        assert_eq!(
            startup.cache.startup_blob_replay_candidate_visits(),
            2,
            "incremental replay visits only B's same-epoch and C's next-epoch buckets"
        );
    }

    let reopened = start_node(config(restart_mission))
        .await
        .expect("restart three-lineage Blob actor");
    let reopened_blobs = reopened.selected_blobs();
    assert_eq!(
        read_live_blob_pages(&reopened_blobs, read_b).await,
        b_bytes,
        "restart must select only current lineage-C plaintext"
    );
    let restarted_b = reopened_blobs
        .publish(
            request_b,
            File::open(&b_path).expect("reopen intermediate B after restart"),
        )
        .await
        .expect("restart recovers intermediate provider operation");
    assert!(!restarted_b.inserted);
    assert_eq!(restarted_b.publisher_counter, published_b.publisher_counter);
    assert_eq!(restarted_b.acceptance_marker, published_b.acceptance_marker);
    let restarted_receipt = reopened
        .shutdown()
        .await
        .expect("shutdown restarted Blob actor");
    assert_eq!(restarted_receipt.blobs, receipt.blobs);
    assert_eq!(restarted_receipt.blob_operations, receipt.blob_operations);
    assert_eq!(restarted_receipt.blob_variants, receipt.blob_variants);
    assert_eq!(
        restarted_receipt.blob_committed_chunks,
        receipt.blob_committed_chunks
    );
    fs::remove_dir_all(root).expect("cleanup Blob rekey actor state");
}

#[tokio::test]
async fn live_selected_blob_converges_over_direct_iroh_and_restarts_peerless() {
    use crate::application::{ApplicationErrorKind, BlobReadPageRequest, BlobReadRequest};

    let root = root("live-selected-blob-direct-iroh");
    let source_state = root.join("source");
    let receiver_state = root.join("receiver");
    let source_path = root.join("source.bin");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&root)
        .expect("owner-only direct-Iroh Blob root");
    for state in [&source_state, &receiver_state] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(state)
            .expect("owner-only direct-Iroh Blob state");
    }
    // Exercise multiple profile-5 extents so QUIC settlement cannot race
    // with a buffered single-extent transfer.
    let bytes = (0usize..(1024 * 1024 + 211))
        .map(|index| (index.wrapping_mul(13) % 251) as u8)
        .collect::<Vec<_>>();
    fs::write(&source_path, &bytes).expect("direct-Iroh Blob source");
    let mut missions = issue_missions(2);
    let receiver_mission = missions.pop().expect("receiver mission");
    let source_mission = missions.pop().expect("source mission");
    let source_carrier = {
        let identity =
            NodeIdentity::load_or_create(&source_state).expect("source carrier identity");
        let id = identity.id();
        drop(identity);
        id
    };
    let receiver_carrier = {
        let identity =
            NodeIdentity::load_or_create(&receiver_state).expect("receiver carrier identity");
        let id = identity.id();
        drop(identity);
        id
    };
    let topic = Topic::new("opaque").expect("direct-Iroh Blob topic");
    let scope = Scope::new("test/runtime-contact").expect("direct-Iroh Blob scope");
    let request = live_blob_request(b"direct-iroh-blob", &topic, &scope);
    let offline = with_test_semantic_version(
        SEMANTIC_PROTOCOL_V9,
        Box::pin(start_node(NodeConfig {
            state: source_state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: source_mission.credentials.clone(),
            peers: Vec::new(),
            mutable_interests: Default::default(),
            sync_interval: Duration::from_millis(10),
            run_for: None,
            application: NodeApplication::Relay,
        })),
    )
    .await
    .expect("start peerless direct-Iroh Blob source");
    let published = offline
        .selected_blobs()
        .publish(
            request,
            File::open(&source_path).expect("open direct-Iroh Blob source"),
        )
        .await
        .expect("live publish before direct-Iroh contact");
    assert!(published.inserted);
    offline
        .shutdown()
        .await
        .expect("stop peerless direct-Iroh Blob source");

    let source_address = SocketAddr::from(([127, 0, 0, 1], 0));
    let receiver_address = source_address;
    let interests = MutableSourceInterests::default();
    store_blob_receive_fixture_at(&source_state, &source_mission.credentials, &topic, &scope);
    store_blob_receive_fixture_at(
        &receiver_state,
        &receiver_mission.credentials,
        &topic,
        &scope,
    );
    let source_config = NodeConfig {
        state: source_state.clone(),
        bind: source_address,
        mission: source_mission.credentials.clone(),
        peers: vec![MissionExpectedPeer {
            carrier: ExpectedPeer {
                id: receiver_carrier,
                address: receiver_address,
            },
            mission: receiver_mission.identity,
        }],
        mutable_interests: interests.clone(),
        sync_interval: Duration::from_millis(20),
        run_for: None,
        application: NodeApplication::Relay,
    };
    let receiver_config = NodeConfig {
        state: receiver_state.clone(),
        bind: receiver_address,
        mission: receiver_mission.credentials.clone(),
        peers: vec![MissionExpectedPeer {
            carrier: ExpectedPeer {
                id: source_carrier,
                address: source_address,
            },
            mission: source_mission.identity,
        }],
        mutable_interests: interests,
        sync_interval: Duration::from_millis(20),
        run_for: None,
        application: NodeApplication::Relay,
    };
    let progress = blob_progress_test::Observer::install(
        receiver_mission.identity,
        published.publisher,
        published.publisher_counter,
        *published.id.as_bytes(),
    );
    let (source_running, receiver_running) = with_test_semantic_version(
        SEMANTIC_PROTOCOL_V9,
        Box::pin(start_test_pair(
            source_config,
            receiver_config,
            source_carrier,
            receiver_carrier,
        )),
    )
    .await;
    let receiver_blobs = receiver_running.selected_blobs();
    let read = BlobReadRequest {
        id: published.id,
        topic: topic.clone(),
        scope: scope.clone(),
    };
    // A committed range resets the stall timer; contacts and duplicate
    // ranges do not. The absolute cap never moves, even under trickle progress.
    let receiver_status = receiver_running.selected_events();
    progress
        .wait(CONTACT_DEADLINE, Duration::from_secs(60), || async {
            match receiver_blobs
                .read_page(BlobReadPageRequest {
                    blob: read.clone(),
                    offset: 0,
                    max_bytes: 1,
                })
                .await
            {
                Ok(page) => {
                    assert_eq!(page.as_bytes(), &bytes[..1]);
                    Ok(None)
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        ApplicationErrorKind::NotFound
                            | ApplicationErrorKind::RequestRejected
                            | ApplicationErrorKind::UnauthorizedOrRevoked
                            | ApplicationErrorKind::PolicyUnsettled
                    ) =>
                {
                    let status = receiver_status
                        .status()
                        .await
                        .map_err(|error| format!("contact status: {error:?}"))?;
                    Ok(Some(format!(
                        "read={error:?}; authenticated_contacts={}; failed_contact_attempts={}",
                        status.authenticated_contacts, status.failed_contact_attempts
                    )))
                }
                Err(error) => Err(format!("Blob read: {error:?}")),
            }
        })
        .await
        .unwrap_or_else(|error| panic!("direct-Iroh Blob convergence: {error}"));
    assert_eq!(
        read_live_blob_pages(&receiver_blobs, read.clone()).await,
        bytes
    );

    let source_status = source_running.selected_events();
    let receiver_status = receiver_running.selected_events();
    timeout(Duration::from_secs(20), async {
        loop {
            let source = source_status.status().await.expect("source contact status");
            let receiver = receiver_status
                .status()
                .await
                .expect("receiver contact status");
            if source.authenticated_contacts > 0 && receiver.authenticated_contacts > 0 {
                assert_eq!(source.failed_contact_attempts, 0);
                assert_eq!(receiver.failed_contact_attempts, 0);
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("direct-Iroh contact accounting deadline");
    let (source_receipt, receiver_receipt) =
        tokio::join!(source_running.shutdown(), receiver_running.shutdown());
    let source_receipt = source_receipt.expect("direct-Iroh source shutdown");
    let receiver_receipt = receiver_receipt.expect("direct-Iroh receiver shutdown");
    for receipt in [&source_receipt, &receiver_receipt] {
        assert!(receipt.contacts > 0);
        assert_eq!(receipt.contact_errors, 0);
        assert_eq!(receipt.direct_contacts, receipt.contacts);
        assert_eq!(receipt.relay_contacts, 0);
        assert_eq!(receipt.unknown_path_contacts, 0);
    }
    assert_eq!(receiver_receipt.blob_ranges_fetched, 0);
    assert_eq!(receiver_receipt.blob_bytes_fetched, 0);
    assert_eq!(receiver_receipt.blobs, 1);
    assert_eq!(receiver_receipt.blob_finalized_variants, 1);

    let reopened = with_test_semantic_version(
        SEMANTIC_PROTOCOL_V9,
        Box::pin(start_node(NodeConfig {
            state: receiver_state,
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: receiver_mission.credentials,
            peers: Vec::new(),
            mutable_interests: Default::default(),
            sync_interval: Duration::from_millis(10),
            run_for: None,
            application: NodeApplication::Relay,
        })),
    )
    .await
    .expect("restart direct-Iroh receiver peerless");
    assert_eq!(
        read_live_blob_pages(&reopened.selected_blobs(), read).await,
        bytes
    );
    let restarted = reopened
        .shutdown()
        .await
        .expect("shutdown restarted direct-Iroh receiver");
    assert_eq!(restarted.blobs, receiver_receipt.blobs);
    assert_eq!(
        restarted.blob_committed_chunks,
        receiver_receipt.blob_committed_chunks
    );
    fs::remove_dir_all(root).expect("direct-Iroh Blob cleanup");
}
