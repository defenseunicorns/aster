use super::*;

#[derive(Default)]
struct NativeProfile5LifecycleScenario {
    ttl_ms: Option<u64>,
    fail_after_receives: Option<usize>,
    preseed_equivalent_pack: bool,
    completed_before_contact: bool,
    pressure_before_promotion: bool,
    restart_before_retry: bool,
    expire_before_promotion: bool,
    revoke_before_promotion: bool,
    cancel_pending_data: bool,
    sender_finalization_delay_ms: Option<u64>,
    source_clock_tick_ms: u64,
    fixture_override: Option<(&'static str, u8)>,
}

fn run_native_profile5_test(future: Pin<Box<dyn Future<Output = ()> + Send>>) {
    let joined = thread::Builder::new()
        .name("native-profile5-test".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build native Profile-5 test runtime")
                .block_on(future);
        })
        .expect("spawn native Profile-5 test thread")
        .join();
    if let Err(panic) = joined {
        std::panic::resume_unwind(panic);
    }
}

#[test]
fn lifecycle_native_profile5_pack_crosses_without_legacy_repack() {
    run_native_profile5_test(Box::pin(
        assert_lifecycle_native_profile5_pack_crosses_without_legacy_repack(
            NativeProfile5LifecycleScenario {
                source_clock_tick_ms: 100,
                ..Default::default()
            },
        ),
    ));
}

#[test]
fn finite_lifecycle_native_profile5_pack_crosses_with_custody() {
    run_native_profile5_test(Box::pin(
        assert_lifecycle_native_profile5_pack_crosses_without_legacy_repack(
            NativeProfile5LifecycleScenario {
                ttl_ms: Some(600_000),
                source_clock_tick_ms: 100,
                ..Default::default()
            },
        ),
    ));
}

#[test]
fn native_profile5_reuses_equivalent_target_pack_without_retransmit_on_retry() {
    run_native_profile5_test(Box::pin(
        assert_lifecycle_native_profile5_pack_crosses_without_legacy_repack(
            NativeProfile5LifecycleScenario {
                preseed_equivalent_pack: true,
                restart_before_retry: true,
                source_clock_tick_ms: 100,
                fixture_override: Some(("equivalent-target-pack", 0xee)),
                ..Default::default()
            },
        ),
    ));
}

#[test]
fn finite_native_profile5_reuses_equivalent_target_pack_and_refreshes_inbound_custody() {
    run_native_profile5_test(Box::pin(
        assert_lifecycle_native_profile5_pack_crosses_without_legacy_repack(
            NativeProfile5LifecycleScenario {
                ttl_ms: Some(600_000),
                preseed_equivalent_pack: true,
                restart_before_retry: true,
                source_clock_tick_ms: 100,
                fixture_override: Some(("finite-equivalent-target-pack", 0xef)),
                ..Default::default()
            },
        ),
    ));
}

#[test]
fn completed_native_profile5_upload_recovers_without_data() {
    for (suffix, seed, preseed, ttl) in [
        ("completed-dedup", 0xb0, true, None),
        ("completed-finite-dedup", 0xb1, true, Some(600_000)),
        ("completed-original", 0xb2, false, None),
        ("completed-finite-original", 0xb3, false, Some(600_000)),
    ] {
        run_native_profile5_test(Box::pin(
            assert_lifecycle_native_profile5_pack_crosses_without_legacy_repack(
                NativeProfile5LifecycleScenario {
                    preseed_equivalent_pack: preseed,
                    completed_before_contact: true,
                    ttl_ms: ttl,
                    source_clock_tick_ms: 100,
                    fixture_override: Some((suffix, seed)),
                    ..Default::default()
                },
            ),
        ));
    }
}

#[test]
fn native_profile5_reuse_holds_pack_lease_through_promotion() {
    for (suffix, seed, completed) in [
        ("retained-lease", 0xb7, false),
        ("completed-lease", 0xb8, true),
    ] {
        run_native_profile5_test(Box::pin(
            assert_lifecycle_native_profile5_pack_crosses_without_legacy_repack(
                NativeProfile5LifecycleScenario {
                    preseed_equivalent_pack: true,
                    completed_before_contact: completed,
                    pressure_before_promotion: true,
                    source_clock_tick_ms: 100,
                    fixture_override: Some((suffix, seed)),
                    ..Default::default()
                },
            ),
        ));
    }
}

#[test]
fn native_profile5_reuse_requires_finish_and_current_authority() {
    for (suffix, seed, fail, expire, revoke) in [
        ("reuse-finish", 0xb4, Some(3), false, false),
        ("reuse-expiry", 0xb5, None, true, false),
        ("reuse-revoke", 0xb6, None, false, true),
    ] {
        run_native_profile5_test(Box::pin(
            assert_lifecycle_native_profile5_pack_crosses_without_legacy_repack(
                NativeProfile5LifecycleScenario {
                    preseed_equivalent_pack: true,
                    ttl_ms: Some(if expire { 1_000 } else { 600_000 }),
                    fail_after_receives: fail,
                    expire_before_promotion: expire,
                    revoke_before_promotion: revoke,
                    source_clock_tick_ms: 100,
                    fixture_override: Some((suffix, seed)),
                    ..Default::default()
                },
            ),
        ));
    }
}

#[test]
fn interrupted_native_profile5_pack_resumes_on_fresh_adapter() {
    run_native_profile5_test(Box::pin(
        assert_lifecycle_native_profile5_pack_crosses_without_legacy_repack(
            NativeProfile5LifecycleScenario {
                fail_after_receives: Some(3),
                source_clock_tick_ms: 100,
                ..Default::default()
            },
        ),
    ));
}

#[test]
fn fully_checkpointed_native_profile5_pack_reconnect_sends_finish() {
    run_native_profile5_test(Box::pin(
        assert_lifecycle_native_profile5_pack_crosses_without_legacy_repack(
            NativeProfile5LifecycleScenario {
                fail_after_receives: Some(5),
                source_clock_tick_ms: 100,
                ..Default::default()
            },
        ),
    ));
}

#[test]
fn interrupted_finite_native_profile5_pack_resumes_after_store_restart() {
    run_native_profile5_test(Box::pin(
        assert_lifecycle_native_profile5_pack_crosses_without_legacy_repack(
            NativeProfile5LifecycleScenario {
                ttl_ms: Some(600_000),
                fail_after_receives: Some(4),
                source_clock_tick_ms: 100,
                ..Default::default()
            },
        ),
    ));
}

#[test]
fn finite_native_profile5_pack_expiring_during_transfer_stays_invisible() {
    run_native_profile5_test(Box::pin(
        assert_lifecycle_native_profile5_pack_crosses_without_legacy_repack(
            NativeProfile5LifecycleScenario {
                ttl_ms: Some(1_000),
                expire_before_promotion: true,
                source_clock_tick_ms: 100,
                ..Default::default()
            },
        ),
    ));
}

#[test]
fn revoked_native_profile5_pack_during_transfer_stays_invisible() {
    run_native_profile5_test(Box::pin(
        assert_lifecycle_native_profile5_pack_crosses_without_legacy_repack(
            NativeProfile5LifecycleScenario {
                revoke_before_promotion: true,
                source_clock_tick_ms: 100,
                ..Default::default()
            },
        ),
    ));
}

#[test]
fn native_profile5_sender_finalization_overrun_emits_nothing_and_retries() {
    run_native_profile5_test(Box::pin(
        assert_lifecycle_native_profile5_pack_crosses_without_legacy_repack(
            NativeProfile5LifecycleScenario {
                ttl_ms: Some(600_000),
                sender_finalization_delay_ms: Some(MAX_CUSTODY_FINALIZATION_CHARGE_MS + 1),
                source_clock_tick_ms: 100,
                fixture_override: Some(("sender-finalization-overrun", 0xe9)),
                ..Default::default()
            },
        ),
    ));
}

#[test]
fn native_profile5_sender_finalization_expiry_emits_nothing() {
    run_native_profile5_test(Box::pin(
        assert_lifecycle_native_profile5_pack_crosses_without_legacy_repack(
            NativeProfile5LifecycleScenario {
                ttl_ms: Some(80),
                sender_finalization_delay_ms: Some(60),
                source_clock_tick_ms: 30,
                fixture_override: Some(("sender-finalization-expiry", 0xeb)),
                ..Default::default()
            },
        ),
    ));
}

#[test]
fn cancelled_native_profile5_sender_closes_data_and_leaves_resumable_target() {
    run_native_profile5_test(Box::pin(
        assert_lifecycle_native_profile5_pack_crosses_without_legacy_repack(
            NativeProfile5LifecycleScenario {
                cancel_pending_data: true,
                source_clock_tick_ms: 100,
                fixture_override: Some(("sender-cancelled", 0xed)),
                ..Default::default()
            },
        ),
    ));
}

async fn assert_lifecycle_native_profile5_pack_crosses_without_legacy_repack(
    scenario: NativeProfile5LifecycleScenario,
) {
    let NativeProfile5LifecycleScenario {
        ttl_ms,
        fail_after_receives,
        preseed_equivalent_pack,
        completed_before_contact,
        pressure_before_promotion,
        restart_before_retry,
        expire_before_promotion,
        revoke_before_promotion,
        cancel_pending_data,
        sender_finalization_delay_ms,
        source_clock_tick_ms,
        fixture_override,
    } = scenario;
    let (suffix, services_seed) = fixture_override.unwrap_or_else(|| {
        match (
            ttl_ms.is_some(),
            fail_after_receives,
            expire_before_promotion,
            revoke_before_promotion,
        ) {
            (_, _, _, true) => ("revoked", 0xe7),
            (true, _, true, _) => ("finite-expired", 0xe6),
            (true, Some(_), false, _) => ("finite-resume", 0xe5),
            (true, _, false, _) => ("finite", 0xe2),
            (false, Some(3), _, _) => ("resume", 0xe3),
            (false, Some(5), _, _) => ("fully-checkpointed", 0xe4),
            (false, Some(_), _, _) => ("interrupted", 0xe8),
            (false, None, _, _) => ("durable", 0xe1),
        }
    });
    let services = control_test_services([services_seed; 32]);
    let source_state = root(&format!("native-profile5-pack-source-{suffix}"));
    let target_state = root(&format!("native-profile5-pack-target-{suffix}"));
    fs::create_dir_all(&source_state).expect("native source state");
    fs::create_dir_all(&target_state).expect("native target state");
    let authority = services.member.mission_authority_id();
    let source_store = Arc::new(
        Store::open_for_mission(source_state.join(STORE_FILE), authority)
            .expect("native source store"),
    );
    let mut target_store = Arc::new(
        Store::open_for_mission(target_state.join(STORE_FILE), authority)
            .expect("native target store"),
    );
    let plaintext = (0..(2 * BLOB_STREAM_SEGMENT_BYTES + 17))
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    let mut source_verifier = open_test_sealer(&services.member);
    let target_existing_variant = if preseed_equivalent_pack {
        let mut target_pack_sealer = open_test_sealer(&services.other);
        let existing = publish_test_profile5_pack_with_operation(
            &target_store,
            &mut target_pack_sealer,
            &services.topic,
            &services.scope,
            1,
            &plaintext,
            ttl_ms,
            b"runtime/native-profile5-equivalent-target",
        );
        Some(
            target_store
                .get_blob(existing)
                .expect("equivalent target publication lookup before contact")
                .expect("equivalent target publication exists before contact")
                .variant_id,
        )
    } else {
        None
    };
    let target_stats_before = target_store
        .blob_stats()
        .expect("native target baseline Blob stats");
    let publication = publish_test_profile5_pack(
        &source_store,
        &mut source_verifier,
        &services.topic,
        &services.scope,
        1,
        &plaintext,
        ttl_ms,
    );
    let retained = source_store
        .blob_source_projection(publication)
        .expect("native source projection")
        .expect("native source remains retained");
    let stored = source_store
        .get_blob(publication)
        .expect("native source lookup")
        .expect("native source exists");
    let mut source_session = source_store
        .open_profile5_pack_transfer_read(stored.variant_id)
        .expect("native source transfer lease");
    let verified_source = source_verifier
        .verify_blob_stream_publication_source(&stored.sealed)
        .expect("verify native publication source");
    if completed_before_contact {
        // Recreate the durable boundary left by the old receiver after pack
        // completion but before publication, then reconnect through production transport.
        let policy = target_store
            .control_policy_snapshot()
            .expect("completion policy");
        let (reservation, checkpoint, open) = target_store
            .reserve_received_profile5_upload_with_policy(
                &policy,
                verified_source.publication(),
                verified_source.physical_open(),
            )
            .expect("reserve completed receiver fixture");
        let mut writer = target_store
            .open_blob_upload_writer(&reservation, &checkpoint)
            .expect("completed receiver writer");
        let opener = source_verifier
            .blob_stream_segment_opener(&open)
            .expect("completed receiver segment opener");
        while let Some(segment) = source_session
            .next_segment()
            .expect("completed receiver segment")
        {
            let (_, leaves) = opener
                .open(&segment)
                .expect("verify completed receiver segment");
            writer
                .append(&segment, leaves)
                .expect("append completed receiver segment");
        }
        let completion = writer
            .finish_profile5(verified_source.physical_commitment())
            .expect("finish completed receiver pack");
        let checkpoint = target_store
            .checkpoint_blob_upload(
                &policy,
                &reservation,
                checkpoint,
                completion.checkpoint().clone(),
            )
            .expect("project completed receiver pack");
        let checkpoint = target_store
            .complete_profile5_upload_pack(
                &policy,
                &reservation,
                checkpoint,
                completion,
                verified_source.physical_commitment(),
                source_verifier
                    .blob_stream_lineage(&open)
                    .expect("completed receiver lineage"),
            )
            .expect("retain completed receiver authority");
        assert_eq!(
            checkpoint
                .profile5_completion()
                .unwrap()
                .reuses_existing_pack(),
            preseed_equivalent_pack
        );
        drop(target_store);
        target_store = Arc::new(
            Store::open_for_mission(target_state.join(STORE_FILE), authority)
                .expect("reopen receiver between completion and publication"),
        );
    }
    let mut mismatched_projection = retained.source.clone();
    mismatched_projection.total_len = mismatched_projection
        .total_len
        .checked_add(1)
        .expect("native projection mismatch length");
    assert!(
        blob_stream::CanonicalBlobSendSource::new_native(
            stored.clone(),
            mismatched_projection,
            retained.retention,
            verified_source.clone(),
            &source_session,
        )
        .is_err(),
        "native sender capability must reject a projection from another source shape"
    );
    let publication_stream_id = verified_source
        .publication()
        .publication()
        .open()
        .stream_id();
    let incoming_owner = aster_redb_store::BlobOperationOwner::new(
        verified_source
            .publication()
            .publication()
            .open()
            .publisher(),
        aster_redb_store::BlobOperationKey::new(
            verified_source
                .publication()
                .publication()
                .open()
                .operation_key()
                .to_vec(),
        )
        .expect("incoming native operation key"),
    );
    let expected_physical_open = verified_source
        .physical_open()
        .authenticated_bytes()
        .to_vec();
    let source = Arc::new(
        blob_stream::CanonicalBlobSendSource::new_native(
            stored,
            retained.source.clone(),
            retained.retention,
            verified_source,
            &source_session,
        )
        .expect("bind native source"),
    );
    drop(source_session);
    let offer = Arc::new(BlobStreamSourceOfferV1 {
        transfer_id: *source.publication().as_bytes(),
        topic: source.topic().clone(),
        scope: source.scope().clone(),
        key_epoch: source.key_epoch(),
        content_proof: source_verifier
            .mint_blob_peer_content_proof(source.scope(), source.topic(), source.key_epoch())
            .expect("native source peer proof")
            .wire_bytes(),
        source_len: u32::try_from(source.source_record().len()).expect("native source length"),
        source_digest: Sha256::digest(source.source_record()).into(),
        finite: ttl_ms.is_some(),
    });
    let mut receiver_job = [0_u8; 16];
    receiver_job.copy_from_slice(&offer.transfer_id[..16]);
    let pipeline_probe = (expire_before_promotion
        || revoke_before_promotion
        || fail_after_receives.is_some()
        || cancel_pending_data)
        .then(|| {
            crate::stream_pipeline::PipelineTestProbe::install(
                crate::stream_pipeline::StreamJobId::from_bytes(receiver_job),
            )
        });
    if cancel_pending_data {
        pipeline_probe
            .as_ref()
            .expect("cancelled native receiver pipeline probe")
            .hold_workers_for_test();
    }
    let initiator_bytes = services
        .member
        .fresh_bundle()
        .expect("native initiator bundle")
        .to_bytes()
        .expect("encode native initiator bundle");
    let responder_bytes = services
        .other
        .fresh_bundle()
        .expect("native responder bundle")
        .to_bytes()
        .expect("encode native responder bundle");
    let source_policy = source_store
        .control_policy_snapshot()
        .expect("native source policy");
    let mut target_policy = target_store
        .control_policy_snapshot()
        .expect("native target policy");
    let mut policy_visible = Vec::new();
    source_store
        .visit_retained_blob_sources(Some(&source_policy), |retained| {
            policy_visible.push(retained.clone());
        })
        .expect("enumerate policy-visible native sources");
    assert!(
        policy_visible
            .iter()
            .any(|candidate| candidate == &retained),
        "native source must be policy-visible before transfer: expected={retained:?}, actual={policy_visible:?}"
    );
    let mut target_verifier = open_test_sealer(&services.other);
    let target_route_cache = Arc::new(AuthenticatedEventRouteCache::empty(&target_verifier));
    let direction = EventDirection::ToSessionResponder;
    let resumed_after_interruption = if let Some(fail_after_receives) = fail_after_receives {
        let (mut failed_sender, mut failed_receiver, failed_profile_digest) =
            blob_stream::tests::mission_pair_from_bundles(&initiator_bytes, &responder_bytes);
        let failed_adapter =
            blob_stream::tests::SmallMtuTransportAdapter::with_receive_failure(fail_after_receives);
        let failed_source_live = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
        let failed_source_guard = ContactEmissionGuard {
            captured: failed_source_live
                .snapshot()
                .expect("failed source emission snapshot"),
            live: failed_source_live,
            custody_clock: NodeCustodyClock::injected([0xd1; 16], 75, 0),
        };
        let failed_target_live = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
        let failed_target_guard = ContactEmissionGuard {
            captured: failed_target_live
                .snapshot()
                .expect("failed target emission snapshot"),
            live: failed_target_live,
            custody_clock: NodeCustodyClock::injected([0xe5; 16], 7_500, 0),
        };
        let failed_transfer = Box::pin(async {
            let failed_send = Box::pin(CONTACT_EMISSION_GUARD.scope(
                failed_source_guard,
                blob_stream::send_canonical_blob_profile5(
                    &failed_adapter,
                    Arc::clone(&source_store),
                    &source_policy,
                    &source,
                    &mut failed_sender,
                    failed_profile_digest,
                    direction,
                    [0xe6; 32],
                ),
            ));
            let failed_receive = Box::pin(CONTACT_EVENT_ROUTE_CACHE.scope(
                Arc::clone(&target_route_cache),
                CONTACT_EMISSION_GUARD.scope(
                    failed_target_guard,
                    blob_stream::receive_canonical_blob_profile5(
                        &failed_adapter,
                        Arc::clone(&target_store),
                        &target_policy,
                        &mut target_verifier,
                        &mut failed_receiver,
                        failed_profile_digest,
                        direction,
                        [0xe6; 32],
                        &offer,
                    ),
                ),
            ));
            tokio::join!(failed_send, failed_receive)
        });
        let failed = blob_stream::tests::with_native_profile5_checkpoint_batch(
            BLOB_STREAM_SEGMENT_BYTES as u32,
            tokio::time::timeout(std::time::Duration::from_secs(15), failed_transfer),
        )
        .await
        .expect("interrupted native attempt terminates");
        assert!(
            failed.0.is_err() && failed.1.is_err(),
            "both peers must observe the interrupted adapter: {failed:?}"
        );
        if preseed_equivalent_pack {
            assert!(
                target_store
                    .blob_for_owner_with_policy(&target_policy, &incoming_owner)
                    .expect("failed FINISH owner lookup")
                    .is_none()
            );
            assert!(
                target_store
                    .resume_blob_upload(&incoming_owner)
                    .expect("failed FINISH upload lookup")
                    .is_none()
            );
            assert_eq!(
                target_store.blob_stats().expect("failed FINISH stats"),
                target_stats_before
            );
            0
        } else {
            let interrupted_probe = pipeline_probe
                .as_ref()
                .expect("interrupted native receiver pipeline probe");
            assert!(
                interrupted_probe.peak_active_workers() > 0,
                "interrupted native transfer must exercise map workers"
            );
            assert_eq!(
                interrupted_probe.active_workers(),
                0,
                "interrupted native transfer must leave no map worker alive"
            );
            assert_eq!(
                interrupted_probe.joined_workers(),
                interrupted_probe.worker_exits(),
                "interrupted native transfer must join every worker that exits"
            );
            assert!(
                target_store
                    .get_blob(publication)
                    .expect("interrupted target lookup")
                    .is_none(),
                "interrupted native pack must remain invisible"
            );
            let (_, checkpoint) = target_store
                .resume_blob_upload_by_publication_id(publication_stream_id)
                .expect("load interrupted native upload")
                .expect("interrupted native upload remains resumable");
            let resumed = checkpoint
                .durable_pack_checkpoint()
                .expect("interrupted native pack has durable progress")
                .payload_len();
            let wire_len = crate::stream_transfer::blob_pack_wire_len(plaintext.len() as u64)
                .expect("native pack wire length");
            if fail_after_receives == 5 {
                assert_eq!(resumed, wire_len);
            } else {
                assert!(resumed > 0 && resumed < wire_len);
            }
            let inspection_verifier = open_test_sealer(&services.other);
            let inspection_cache = Arc::clone(&target_route_cache);
            let mut target_node = SelectedBlobNode::from_runtime(
                services.other.clone(),
                Arc::clone(&target_store),
                inspection_verifier,
                target_store
                    .control_head()
                    .expect("interrupted target control head"),
                inspection_cache,
                NodeCustodyClock::injected([0xe5; 16], 7_500, 0),
            )
            .expect("open public Blob status for interrupted native pack");
            let inspection_request = crate::application::BlobPublicationInspectionRequest {
                publication_id: crate::application::BlobStreamPublicationId::from_bytes(
                    *publication_stream_id.as_bytes(),
                )
                .expect("native publication identity"),
                topic: services.topic.clone(),
                scope: services.scope.clone(),
            };
            let inspection = target_node
                .inspect_publication_for_source(
                    inspection_request.clone(),
                    services.member.identity(),
                )
                .expect("inspect interrupted native publication");
            assert!(
                target_node
                    .inspect_publication_for_source(
                        inspection_request,
                        services.excluded.identity(),
                    )
                    .expect("reject another source")
                    .is_none(),
                "receiver progress must bind to its authenticated source"
            );
            let progress = inspection.expect("authenticated source matches");
            assert_eq!(
                progress.attempt_ended_reason,
                Some(crate::application::BlobTransferAttemptEndReason::Transport)
            );
            let inspection = progress.publication;
            assert_eq!(
                inspection.phase,
                if fail_after_receives == 5 {
                    crate::application::BlobPublicationPhase::ReadyToFinalize
                } else {
                    crate::application::BlobPublicationPhase::Receiving
                }
            );
            assert!(inspection.durable_plaintext_bytes > 0);
            assert!(inspection.durable_transfer_bytes > 0);
            assert_eq!(inspection.blob_id, None);
            drop(target_node);
            if ttl_ms.is_some() {
                drop(checkpoint);
                drop(failed);
                drop(target_store);
                target_store = Arc::new(
                    Store::open_for_mission(target_state.join(STORE_FILE), authority)
                        .expect("reopen interrupted native target store"),
                );
                let (_, reopened_checkpoint) = target_store
                    .resume_blob_upload_by_publication_id(publication_stream_id)
                    .expect("load restarted native upload")
                    .expect("restarted native upload remains resumable");
                assert_eq!(
                    reopened_checkpoint
                        .durable_pack_checkpoint()
                        .expect("restarted native pack durable progress")
                        .payload_len(),
                    resumed
                );
            }
            resumed
        }
    } else {
        0
    };
    let (mut sender_session, mut receiver_session, profile_digest) =
        blob_stream::tests::mission_pair_from_bundles(&initiator_bytes, &responder_bytes);
    let (adapter, pending_data_control) = if cancel_pending_data {
        let (adapter, control) =
            blob_stream::tests::MemoryTransportAdapter::with_pending_data_send();
        (Arc::new(adapter), Some(control))
    } else {
        (
            Arc::new(blob_stream::tests::MemoryTransportAdapter::new()),
            None,
        )
    };
    let nonce = [0xe2; 32];
    let source_live = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
    let source_guard = ContactEmissionGuard {
        captured: source_live.snapshot().expect("source emission snapshot"),
        live: source_live,
        custody_clock: NodeCustodyClock::injected([0xd1; 16], source_clock_tick_ms, 0),
    };
    let target_live = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
    let target_clock = NodeCustodyClock::injected([0xe5; 16], 10_000, 0);
    let target_guard = ContactEmissionGuard {
        captured: target_live.snapshot().expect("target emission snapshot"),
        live: target_live,
        custody_clock: target_clock.clone(),
    };
    let promotion_hook_ran = Arc::new(AtomicBool::new(false));
    let promotion_hook: Option<Arc<dyn Fn() + Send + Sync>> = if expire_before_promotion {
        let expiry_clock = target_clock.clone();
        let hook_ran = Arc::clone(&promotion_hook_ran);
        let hook_store = Arc::clone(&target_store);
        let expected_wire_len = crate::stream_transfer::blob_pack_wire_len(plaintext.len() as u64)
            .expect("expiring native pack wire length");
        Some(Arc::new(move || {
            hook_ran.store(true, Ordering::SeqCst);
            if !preseed_equivalent_pack {
                let (_, checkpoint) = hook_store
                    .resume_blob_upload_by_publication_id(publication_stream_id)
                    .expect("load expiring native upload before promotion")
                    .expect("expiring native upload remains provisional before promotion");
                assert_eq!(
                    checkpoint
                        .durable_pack_checkpoint()
                        .expect("expiring native upload has durable pack progress")
                        .payload_len(),
                    expected_wire_len,
                    "expiry injection must run only after the complete pack is durable"
                );
            }
            hook_store
                .test_observe_blob_custody_sample(CustodySample {
                    clock_id: [0xe5; 16],
                    tick_ms: 11_000,
                })
                .expect("advance native receiver continuity during promotion race");
            expiry_clock
                .set_injected_tick(10_400)
                .expect("advance native receiver within direct receipt TTL");
        }))
    } else if revoke_before_promotion {
        let revoke_store = Arc::clone(&target_store);
        let publisher = services.member.identity();
        let hook_ran = Arc::clone(&promotion_hook_ran);
        let expected_wire_len = crate::stream_transfer::blob_pack_wire_len(plaintext.len() as u64)
            .expect("revoked native pack wire length");
        Some(Arc::new(move || {
            hook_ran.store(true, Ordering::SeqCst);
            if !preseed_equivalent_pack {
                let (_, checkpoint) = revoke_store
                    .resume_blob_upload_by_publication_id(publication_stream_id)
                    .expect("load revoked native upload before promotion")
                    .expect("revoked native upload remains provisional before promotion");
                assert_eq!(
                    checkpoint
                        .durable_pack_checkpoint()
                        .expect("revoked native upload has durable pack progress")
                        .payload_len(),
                    expected_wire_len,
                    "revocation injection must run only after the complete pack is durable"
                );
            }
            revoke_store
                .test_revoke_blob_publisher_for_reclamation(publisher)
                .expect("revoke native publisher before promotion");
        }))
    } else if pressure_before_promotion {
        let hook_store = Arc::clone(&target_store);
        let hook_ran = Arc::clone(&promotion_hook_ran);
        Some(Arc::new(move || {
            hook_ran.store(true, Ordering::SeqCst);
            let recovery = hook_store
                .run_durable_blob_pressure_recovery_after_cleanup(
                    &StoreError::ItemLimitExceeded {
                        current: 1,
                        limit: 1,
                    },
                    Priority::Flash,
                    None,
                    (0, 0),
                    blob_capacity_recovery_budget(),
                    None,
                )
                .expect("pressure at native reuse FINISH")
                .expect("typed pressure demand");
            assert!(
                recovery.evicted_transfer_ids().is_empty(),
                "the active reuse lease must protect the last retained publication"
            );
            assert!(!recovery.deficit_met());
        }))
    } else {
        None
    };

    let sender_adapter = Arc::clone(&adapter);
    let sender_store = Arc::clone(&source_store);
    let sender_source = Arc::clone(&source);
    let sender_inner = CONTACT_EMISSION_GUARD.scope(source_guard, async move {
        blob_stream::send_canonical_blob_profile5(
            sender_adapter.as_ref(),
            sender_store,
            &source_policy,
            sender_source.as_ref(),
            &mut sender_session,
            profile_digest,
            direction,
            nonce,
        )
        .await
    });
    let sender_handle = if let Some(delay_ms) = sender_finalization_delay_ms {
        tokio::spawn(
            TEST_BLOB_FINALIZATION_DELAY_MS
                .scope(std::cell::Cell::new(Some(delay_ms)), sender_inner),
        )
    } else {
        tokio::spawn(sender_inner)
    };
    let receiver_adapter = Arc::clone(&adapter);
    let receiver_store = Arc::clone(&target_store);
    let receiver_offer = Arc::clone(&offer);
    let receiver_route_cache = Arc::clone(&target_route_cache);
    let receiver_inner = CONTACT_EVENT_ROUTE_CACHE.scope(
        receiver_route_cache,
        CONTACT_EMISSION_GUARD.scope(target_guard, async move {
            let result = blob_stream::receive_canonical_blob_profile5(
                receiver_adapter.as_ref(),
                receiver_store,
                &target_policy,
                &mut target_verifier,
                &mut receiver_session,
                profile_digest,
                direction,
                nonce,
                receiver_offer.as_ref(),
            )
            .await;
            (result, target_verifier)
        }),
    );
    let receiver_handle = if let Some(hook) = promotion_hook {
        tokio::spawn(async move {
            blob_stream::tests::with_native_profile5_prepromotion_hook(hook, receiver_inner).await
        })
    } else {
        tokio::spawn(receiver_inner)
    };

    if let Some(control) = pending_data_control {
        control.wait_entered().await;
        let cancellation_probe = pipeline_probe
            .as_ref()
            .expect("cancelled native receiver pipeline probe");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while cancellation_probe.active_workers() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("native receiver map worker becomes active before cancellation");
        sender_handle.abort();
        let cancelled = sender_handle
            .await
            .expect_err("native sender task is cancelled");
        assert!(cancelled.is_cancelled());
        let (received, _) =
            tokio::time::timeout(std::time::Duration::from_secs(15), receiver_handle)
                .await
                .expect("receiver observes cancelled native DATA stream")
                .expect("join receiver after native sender cancellation");
        assert!(
            received.is_err(),
            "receiver must reject DATA EOF before authenticated FINISH"
        );
        assert!(
            adapter.data_frames_sent() >= 1,
            "the cancelled attempt must reach the native DATA lane"
        );
        assert_eq!(adapter.data_part_body_lengths().len(), 2);
        assert!(
            target_store
                .get_blob(publication)
                .expect("cancelled native target lookup")
                .is_none(),
            "cancelled native DATA must never become application-visible"
        );
        let (_, checkpoint) = target_store
            .resume_blob_upload_by_publication_id(publication_stream_id)
            .expect("load cancelled native upload")
            .expect("cancelled native upload remains resumable");
        assert!(
            checkpoint.durable_pack_checkpoint().is_none(),
            "the blocked first native DATA record must not initialize durable pack progress"
        );
        drop(checkpoint);
        assert!(cancellation_probe.peak_active_workers() > 0);
        assert_eq!(cancellation_probe.active_workers(), 0);
        assert_eq!(
            cancellation_probe.joined_workers(),
            cancellation_probe.worker_exits(),
            "cancellation must join every native receiver map worker"
        );

        drop(target_store);
        target_store = Arc::new(
            Store::open_for_mission(target_state.join(STORE_FILE), authority)
                .expect("reopen cancelled native target store"),
        );
        let inspection_verifier = open_test_sealer(&services.other);
        let inspection_cache = Arc::new(AuthenticatedEventRouteCache::empty(&inspection_verifier));
        let mut target_node = SelectedBlobNode::from_runtime(
            services.other.clone(),
            Arc::clone(&target_store),
            inspection_verifier,
            target_store
                .control_head()
                .expect("cancelled target control head"),
            inspection_cache,
            NodeCustodyClock::injected([0xe5; 16], 10_000, 0),
        )
        .expect("open public Blob status after cancellation restart");
        let inspection = target_node
            .inspect_publication(crate::application::BlobPublicationInspectionRequest {
                publication_id: crate::application::BlobStreamPublicationId::from_bytes(
                    *publication_stream_id.as_bytes(),
                )
                .expect("native publication identity"),
                topic: services.topic.clone(),
                scope: services.scope.clone(),
            })
            .expect("inspect cancelled native publication after restart");
        assert_eq!(
            inspection.phase,
            crate::application::BlobPublicationPhase::AwaitingData
        );
        assert_eq!(inspection.durable_plaintext_bytes, 0);
        assert_eq!(inspection.durable_transfer_bytes, 0);
        assert_eq!(inspection.blob_id, None);
        drop(target_node);
        drop(target_store);
        drop(source_store);
        fs::remove_dir_all(source_state).expect("cancelled sender source cleanup");
        fs::remove_dir_all(target_state).expect("cancelled sender target cleanup");
        return;
    }

    if sender_finalization_delay_ms.is_some() {
        let (sent, received) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(sender_handle, receiver_handle)
        })
        .await
        .expect("rejected native sender finalization remains bounded");
        let sent = sent.expect("join rejected native Profile-5 sender");
        let (received, returned_target_verifier) =
            received.expect("join rejected native Profile-5 receiver");
        target_verifier = returned_target_verifier;
        assert!(sent.is_err(), "sender must reject stale finite custody");
        assert!(
            received.is_err(),
            "receiver must observe the pre-emission sender rejection"
        );
        assert_eq!(
            adapter.data_frames_sent(),
            0,
            "sender finalization rejection must precede custody, OPEN, DATA, and FINISH emission"
        );
        assert!(
            adapter.data_part_body_lengths().is_empty(),
            "sender finalization rejection must precede native pack DATA emission"
        );
        assert!(
            target_store
                .resume_blob_upload_by_publication_id(publication_stream_id)
                .expect("lookup rejected sender-finalization upload")
                .is_none(),
            "pre-emission rejection must not reserve target upload state"
        );
        assert!(
            target_store
                .get_blob(publication)
                .expect("sender-finalization target lookup")
                .is_none(),
            "pre-emission rejection must not publish at the target"
        );
        assert_eq!(
            target_store
                .blob_stats()
                .expect("target stats after sender-finalization rejection"),
            target_stats_before,
            "pre-emission rejection must not consume target Blob capacity"
        );
        let source_after_rejection = source_store.get_blob(publication);
        if let Some(finalization_delay_ms) =
            sender_finalization_delay_ms.filter(|delay| *delay > MAX_CUSTODY_FINALIZATION_CHARGE_MS)
        {
            assert!(
                source_after_rejection
                    .expect("source lookup after finalization charge overrun")
                    .is_some(),
                "charge overrun must leave the source available for a fresh attempt"
            );
            let retry_adapter = blob_stream::tests::MemoryTransportAdapter::new();
            let (mut retry_sender_session, mut retry_receiver_session, retry_profile_digest) =
                blob_stream::tests::mission_pair_from_bundles(&initiator_bytes, &responder_bytes);
            let retry_source_live = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
            let retry_source_tick = source_clock_tick_ms
                .checked_add(finalization_delay_ms)
                .and_then(|tick| tick.checked_add(1))
                .expect("fresh retry source clock remains bounded");
            let retry_source_guard = ContactEmissionGuard {
                captured: retry_source_live
                    .snapshot()
                    .expect("fresh retry source emission snapshot"),
                live: retry_source_live,
                custody_clock: NodeCustodyClock::injected([0xd1; 16], retry_source_tick, 0),
            };
            let retry_target_live = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
            let retry_target_guard = ContactEmissionGuard {
                captured: retry_target_live
                    .snapshot()
                    .expect("fresh retry target emission snapshot"),
                live: retry_target_live,
                custody_clock: NodeCustodyClock::injected([0xe5; 16], 20_000, 0),
            };
            let retry_nonce = [0xec; 32];
            let (retry_sent, retry_received) =
                tokio::time::timeout(std::time::Duration::from_secs(15), async {
                    tokio::join!(
                        Box::pin(CONTACT_EMISSION_GUARD.scope(
                            retry_source_guard,
                            blob_stream::send_canonical_blob_profile5(
                                &retry_adapter,
                                Arc::clone(&source_store),
                                &source_policy,
                                &source,
                                &mut retry_sender_session,
                                retry_profile_digest,
                                direction,
                                retry_nonce,
                            ),
                        )),
                        Box::pin(CONTACT_EVENT_ROUTE_CACHE.scope(
                            Arc::clone(&target_route_cache),
                            CONTACT_EMISSION_GUARD.scope(
                                retry_target_guard,
                                blob_stream::receive_canonical_blob_profile5(
                                    &retry_adapter,
                                    Arc::clone(&target_store),
                                    &target_policy,
                                    &mut target_verifier,
                                    &mut retry_receiver_session,
                                    retry_profile_digest,
                                    direction,
                                    retry_nonce,
                                    &offer,
                                ),
                            ),
                        ))
                    )
                })
                .await
                .expect("fresh native custody retry remains bounded");
            let retry_sent = retry_sent.expect("fresh native custody retry sender");
            let retry_received = retry_received.expect("fresh native custody retry receiver");
            assert_eq!(retry_sent.roots, retry_received.roots);
            assert!(
                retry_adapter.data_frames_sent() > 0
                    && !retry_adapter.data_part_body_lengths().is_empty(),
                "fresh custody authorization must emit and promote the retained source"
            );
            assert!(
                target_store
                    .get_blob(publication)
                    .expect("fresh custody retry target lookup")
                    .is_some(),
                "fresh custody authorization must publish the same source at the target"
            );
        } else {
            assert!(
                source_after_rejection
                    .expect("source lookup after finalization expiry")
                    .is_some(),
                "carrier-adjacent expiry must suppress emission without deleting the durable source outside lifecycle maintenance"
            );
        }
        drop(target_store);
        drop(source_store);
        fs::remove_dir_all(source_state).expect("sender-finalization source cleanup");
        fs::remove_dir_all(target_state).expect("sender-finalization target cleanup");
        return;
    }

    if expire_before_promotion || revoke_before_promotion {
        let (received, _) =
            tokio::time::timeout(std::time::Duration::from_secs(15), receiver_handle)
                .await
                .expect("rejected native Profile-5 crossing remains bounded")
                .expect("join rejected native Profile-5 receiver");
        sender_handle.abort();
        let _ = sender_handle.await;
        assert!(
            received.is_err(),
            "receiver must reject stale promotion authority"
        );
        assert!(
            promotion_hook_ran.load(Ordering::SeqCst),
            "rejection must happen after the pre-promotion hook"
        );
        assert_eq!(
            adapter.data_part_body_lengths().is_empty(),
            preseed_equivalent_pack,
            "retained content must require no DATA even when promotion is rejected"
        );
        assert!(
            target_store
                .resume_blob_upload_by_publication_id(publication_stream_id)
                .expect("lookup rejected native upload")
                .is_none(),
            "terminal policy rejection must reclaim the provisional upload"
        );
        assert_eq!(
            target_store
                .blob_stats()
                .expect("native target Blob stats after rejected promotion"),
            target_stats_before,
            "terminal policy rejection must return all Blob capacity and disk artifacts"
        );
        assert!(
            target_store
                .get_blob(publication)
                .expect("rejected target lookup")
                .is_none(),
            "expired or revoked native pack must remain invisible"
        );
        assert_eq!(
            pipeline_probe
                .as_ref()
                .expect("rejected transfer pipeline probe")
                .active_workers(),
            0
        );
        drop(target_store);
        drop(source_store);
        fs::remove_dir_all(source_state).expect("rejected promotion source cleanup");
        fs::remove_dir_all(target_state).expect("rejected promotion target cleanup");
        return;
    }
    let (sent, received) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        tokio::join!(sender_handle, receiver_handle)
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "native Profile-5 crossing remains bounded: data_frames_sent={}, data_part_body_lengths={:?}",
            adapter.data_frames_sent(),
            adapter.data_part_body_lengths(),
        )
    });
    let sent = sent
        .expect("join native Profile-5 sender")
        .expect("native Profile-5 sender");
    let (received, returned_target_verifier) = received.expect("join native Profile-5 receiver");
    let received = received.expect("native Profile-5 receiver");
    target_verifier = returned_target_verifier;
    assert_eq!(
        target_route_cache
            .blob_attempt_end_reason(
                publication_stream_id,
                services.member.identity(),
                false,
                0,
                0,
            )
            .expect("read completed attempt state"),
        None,
        "durable progress or completion must clear the prior attempt result"
    );
    if pressure_before_promotion {
        assert!(promotion_hook_ran.load(Ordering::SeqCst));
    }
    assert_eq!(sent.roots, received.roots);
    assert_eq!(sent.wire_bytes, received.wire_bytes);
    if preseed_equivalent_pack || completed_before_contact {
        assert!(
            adapter.data_part_body_lengths().is_empty(),
            "a new publication over retained content must send no DATA on its first attempt"
        );
        assert_eq!(sent.attempt_bytes, 0);
        assert_eq!(received.attempt_bytes, 0);
        assert!(received.pipeline.is_none());
    }
    let resumed_after_interruption = if preseed_equivalent_pack || completed_before_contact {
        sent.wire_bytes
    } else {
        resumed_after_interruption
    };
    assert_eq!(sent.resumed_from, resumed_after_interruption);
    assert_eq!(received.resumed_from, resumed_after_interruption);
    let target_incoming_transfer = if preseed_equivalent_pack {
        target_store
            .blob_for_owner_with_policy(&target_policy, &incoming_owner)
            .expect("native target semantic owner lookup after promotion")
            .expect("native target semantic publication after promotion")
            .transfer_id
    } else {
        publication
    };
    let first_finite_lifetime = ttl_ms.map(|ttl_ms| {
        let evidence = target_store
            .test_blob_finite_lifetime_evidence(target_incoming_transfer)
            .expect("native finite lifetime after first promotion")
            .expect("native finite publication after first promotion");
        assert_eq!(evidence.0, ttl_ms);
        assert!(evidence.1 < ttl_ms);
        assert_eq!(
            evidence
                .2
                .expect("receiver-local finite checkpoint after first promotion")
                .clock_id,
            [0xe5; 16]
        );
        evidence
    });

    if ttl_ms.is_some() && fail_after_receives.is_none() {
        Box::pin(async {
            let digest_before_failed_retry = target_store.test_blob_logical_digest();
            let lifetime_before_failed_retry = target_store
                .test_blob_finite_lifetime_evidence(target_incoming_transfer)
                .expect("finite lifetime before failed native retry")
                .expect("finite publication before failed native retry");
            let failed_retry_adapter =
                blob_stream::tests::MemoryTransportAdapter::with_receive_failure(Some(3));
            let (
                mut failed_retry_sender_session,
                mut failed_retry_receiver_session,
                failed_retry_profile_digest,
            ) = blob_stream::tests::mission_pair_from_bundles(&initiator_bytes, &responder_bytes);
            let failed_retry_source_live =
                Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
            let failed_retry_source_guard = ContactEmissionGuard {
                captured: failed_retry_source_live
                    .snapshot()
                    .expect("failed retry source emission snapshot"),
                live: failed_retry_source_live,
                custody_clock: NodeCustodyClock::injected([0xd1; 16], 150, 0),
            };
            let failed_retry_target_live =
                Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
            let failed_retry_target_guard = ContactEmissionGuard {
                captured: failed_retry_target_live
                    .snapshot()
                    .expect("failed retry target emission snapshot"),
                live: failed_retry_target_live,
                custody_clock: NodeCustodyClock::injected([0xe5; 16], 15_000, 0),
            };
            let (failed_retry_sent, failed_retry_received) =
                tokio::time::timeout(std::time::Duration::from_secs(15), async {
                    tokio::join!(
                        Box::pin(CONTACT_EMISSION_GUARD.scope(
                            failed_retry_source_guard,
                            blob_stream::send_canonical_blob_profile5(
                                &failed_retry_adapter,
                                Arc::clone(&source_store),
                                &source_policy,
                                &source,
                                &mut failed_retry_sender_session,
                                failed_retry_profile_digest,
                                direction,
                                [0xe4; 32],
                            ),
                        )),
                        Box::pin(CONTACT_EVENT_ROUTE_CACHE.scope(
                            Arc::clone(&target_route_cache),
                            CONTACT_EMISSION_GUARD.scope(
                                failed_retry_target_guard,
                                blob_stream::receive_canonical_blob_profile5(
                                    &failed_retry_adapter,
                                    Arc::clone(&target_store),
                                    &target_policy,
                                    &mut target_verifier,
                                    &mut failed_retry_receiver_session,
                                    failed_retry_profile_digest,
                                    direction,
                                    [0xe4; 32],
                                    &offer,
                                ),
                            ),
                        ))
                    )
                })
                .await
                .expect("failed zero-DATA native retry remains bounded");
            assert!(failed_retry_sent.is_err() && failed_retry_received.is_err());
            assert!(
                failed_retry_adapter.data_part_body_lengths().is_empty(),
                "exact existing-pack retry must reach FINISH without retransmitting DATA"
            );
            assert_eq!(
                target_store.test_blob_logical_digest(),
                digest_before_failed_retry
            );
            assert_eq!(
                target_store
                    .test_blob_finite_lifetime_evidence(target_incoming_transfer)
                    .expect("finite lifetime after failed native retry")
                    .expect("finite publication after failed native retry"),
                lifetime_before_failed_retry,
                "unauthenticated FINISH must not mutate finite custody"
            );
        })
        .await;
    }

    if restart_before_retry {
        drop(target_store);
        target_store = Arc::new(
            Store::open_for_mission(target_state.join(STORE_FILE), authority)
                .expect("reopen promoted native target before retry"),
        );
        target_policy = target_store
            .control_policy_snapshot()
            .expect("reopened native target policy before retry");
    }

    let (retry_adapter, retry_sent, retry_received) = Box::pin(async {
        let retry_adapter = blob_stream::tests::MemoryTransportAdapter::new();
        let (mut retry_sender_session, mut retry_receiver_session, retry_profile_digest) =
            blob_stream::tests::mission_pair_from_bundles(&initiator_bytes, &responder_bytes);
        let retry_nonce = [0xe3; 32];
        let retry_source_live = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
        let retry_source_guard = ContactEmissionGuard {
            captured: retry_source_live
                .snapshot()
                .expect("retry source emission snapshot"),
            live: retry_source_live,
            custody_clock: NodeCustodyClock::injected([0xd1; 16], 200, 0),
        };
        let retry_target_live = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
        let retry_target_guard = ContactEmissionGuard {
            captured: retry_target_live
                .snapshot()
                .expect("retry target emission snapshot"),
            live: retry_target_live,
            custody_clock: NodeCustodyClock::injected([0xe5; 16], 20_000, 0),
        };
        let (retry_sent, retry_received) =
            tokio::time::timeout(std::time::Duration::from_secs(15), async {
                tokio::join!(
                    Box::pin(CONTACT_EMISSION_GUARD.scope(
                        retry_source_guard,
                        blob_stream::send_canonical_blob_profile5(
                            &retry_adapter,
                            Arc::clone(&source_store),
                            &source_policy,
                            &source,
                            &mut retry_sender_session,
                            retry_profile_digest,
                            direction,
                            retry_nonce,
                        ),
                    )),
                    Box::pin(CONTACT_EVENT_ROUTE_CACHE.scope(
                        Arc::clone(&target_route_cache),
                        CONTACT_EMISSION_GUARD.scope(
                            retry_target_guard,
                            blob_stream::receive_canonical_blob_profile5(
                                &retry_adapter,
                                Arc::clone(&target_store),
                                &target_policy,
                                &mut target_verifier,
                                &mut retry_receiver_session,
                                retry_profile_digest,
                                direction,
                                retry_nonce,
                                &offer,
                            ),
                        ),
                    ))
                )
            })
            .await
            .expect("promoted native Profile-5 retry remains bounded");
        let retry_sent = retry_sent.expect("promoted native Profile-5 retry sender");
        let retry_received = retry_received.expect("promoted native Profile-5 retry receiver");
        (retry_adapter, retry_sent, retry_received)
    })
    .await;
    assert_eq!(retry_sent.roots, retry_received.roots);
    assert_eq!(retry_sent.resumed_from, retry_sent.wire_bytes);
    assert_eq!(retry_sent.attempt_bytes, 0);
    assert_eq!(retry_received.resumed_from, retry_received.wire_bytes);
    assert_eq!(retry_received.attempt_bytes, 0);
    assert!(retry_received.pipeline.is_none());
    let retry_finite_lifetime = first_finite_lifetime.map(|first| {
        let retried = target_store
            .test_blob_finite_lifetime_evidence(target_incoming_transfer)
            .expect("native finite lifetime after exact retry")
            .expect("native finite publication after exact retry");
        assert_eq!(retried.0, first.0);
        assert!(
            retried.1 >= first.1.saturating_add(10_000),
            "receiver-local elapsed time must monotonically raise imported age: first={first:?}, retried={retried:?}"
        );
        assert_eq!(
            retried
                .2
                .expect("receiver-local finite checkpoint after exact retry")
                .clock_id,
            [0xe5; 16]
        );
        retried
    });

    let target_blob = target_store
        .get_blob(target_incoming_transfer)
        .expect("native target lookup")
        .expect("native target publication promoted");
    if let Some(existing_variant) = target_existing_variant {
        assert_ne!(
            target_blob.transfer_id, publication,
            "canonical substitution must retain the target's physical wrapper identity"
        );
        assert_eq!(target_blob.variant_id, existing_variant);
    }
    let inspection_verifier = open_test_sealer(&services.other);
    let inspection_cache = Arc::clone(&target_route_cache);
    let mut target_node = SelectedBlobNode::from_runtime(
        services.other.clone(),
        Arc::clone(&target_store),
        inspection_verifier,
        target_store
            .control_head()
            .expect("completed native target control head"),
        inspection_cache,
        NodeCustodyClock::injected([0xe5; 16], 20_000, 0),
    )
    .expect("open public Blob status for completed native pack");
    let inspection_request = crate::application::BlobPublicationInspectionRequest {
        publication_id: crate::application::BlobStreamPublicationId::from_bytes(
            *publication_stream_id.as_bytes(),
        )
        .expect("completed native publication identity"),
        topic: services.topic.clone(),
        scope: services.scope.clone(),
    };
    let inspection = target_node
        .inspect_publication_for_source(inspection_request.clone(), services.member.identity())
        .expect("inspect completed incoming native publication");
    assert!(
        target_node
            .inspect_publication_for_source(inspection_request, services.excluded.identity(),)
            .expect("reject another completed source")
            .is_none(),
        "available receiver progress must bind to its authenticated source"
    );
    let progress = inspection.expect("authenticated completed source matches");
    assert_eq!(progress.attempt_ended_reason, None);
    let inspection = progress.publication;
    assert_eq!(
        inspection.phase,
        crate::application::BlobPublicationPhase::Available
    );
    assert_eq!(inspection.plaintext_total_bytes, plaintext.len() as u64);
    assert_eq!(
        inspection.total_units,
        plaintext.len().div_ceil(BLOB_STREAM_SEGMENT_BYTES) as u64
    );
    assert_eq!(
        inspection.blob_id,
        Some(crate::application::BlobId::from_bytes(
            *target_blob.blob_id.as_bytes()
        ))
    );
    drop(target_node);
    let source_blob = source_store
        .get_blob(publication)
        .expect("native source lookup after crossing")
        .expect("native source publication remains present");
    let mut source_records = source_store
        .open_profile5_pack_transfer_read(source_blob.variant_id)
        .expect("open native source records");
    let mut target_records = target_store
        .open_profile5_pack_transfer_read(target_blob.variant_id)
        .expect("open native target records");
    let mut record_lengths = Vec::new();
    loop {
        let source_record = source_records
            .next_record()
            .expect("read native source record");
        let target_record = target_records
            .next_record()
            .expect("read native target record");
        match (source_record, target_record) {
            (Some(source_record), Some(target_record)) => {
                if !preseed_equivalent_pack {
                    assert_eq!(source_record.as_bytes(), target_record.as_bytes());
                }
                record_lengths.push(source_record.as_bytes().len());
            }
            (None, None) => break,
            _ => panic!("native source and target packs contain different record counts"),
        }
    }
    let mut wire_offset = 0_u64;
    let transmitted_record_lengths = record_lengths
        .iter()
        .copied()
        .filter(|record_len| {
            let transmit = wire_offset >= resumed_after_interruption;
            wire_offset = wire_offset.saturating_add(*record_len as u64);
            transmit
        })
        .collect::<Vec<_>>();
    assert_eq!(adapter.data_part_body_lengths(), transmitted_record_lengths);
    assert!(retry_adapter.data_part_body_lengths().is_empty());
    let mut target_pack = target_store
        .open_profile5_pack_application_read(target_blob.variant_id)
        .expect("native target application lease");
    let target_open = target_verifier
        .verify_blob_stream_open(target_pack.authenticated_open())
        .expect("verify target native open");
    let opener = target_verifier
        .blob_stream_segment_opener(&target_open)
        .expect("target native opener");
    let mut restored = Vec::with_capacity(plaintext.len());
    while let Some(segment) = target_pack
        .next_segment()
        .expect("read native target segment")
    {
        let (bytes, _) = opener.open(&segment).expect("open native target segment");
        restored.extend_from_slice(&bytes);
    }
    assert_eq!(restored, plaintext);
    drop(target_pack);
    drop(target_records);
    drop(target_store);
    let reopened_target = Store::open_for_mission(target_state.join(STORE_FILE), authority)
        .expect("reopen native target store");
    let reopened_policy = reopened_target
        .control_policy_snapshot()
        .expect("reopened native target policy");
    let restarted = if preseed_equivalent_pack {
        reopened_target
            .blob_for_owner_with_policy(&reopened_policy, &incoming_owner)
            .expect("restart native target semantic owner lookup")
            .expect("native target semantic publication survives restart")
    } else {
        reopened_target
            .get_blob(publication)
            .expect("restart native target lookup")
            .expect("native target publication survives restart")
    };
    let restarted_pack = reopened_target
        .open_profile5_pack_transfer_read(restarted.variant_id)
        .expect("native target pack survives restart");
    if preseed_equivalent_pack {
        assert_ne!(restarted_pack.authenticated_open(), expected_physical_open);
    } else {
        assert_eq!(restarted_pack.authenticated_open(), expected_physical_open);
    }
    if let Some(expected) = retry_finite_lifetime {
        assert_eq!(
            reopened_target
                .test_blob_finite_lifetime_evidence(restarted.transfer_id)
                .expect("reopened native finite lifetime")
                .expect("reopened native finite publication"),
            expected,
            "native finite age and receiver-local checkpoint must survive restart"
        );
    }
    drop(restarted_pack);
    drop(reopened_target);
    drop(source_store);
    fs::remove_dir_all(source_state).expect("native Profile-5 source cleanup");
    fs::remove_dir_all(target_state).expect("native Profile-5 target cleanup");
}
