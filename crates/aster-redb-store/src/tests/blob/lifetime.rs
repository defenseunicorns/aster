use super::*;

#[test]
fn blob_finite_lifetime_evaluator_is_conservative_and_fail_closed() {
    let checkpoint = CustodySample {
        clock_id: [0x31; 16],
        tick_ms: 10_000,
    };
    let finite = BlobLifetime::Finite {
        ttl_ms: 1_000,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 250,
            checkpoint: Some(checkpoint),
            continuity_generation: 7,
            continuity_lost: false,
        },
        provenance: BlobFiniteProvenance::NetworkV1 {
            semantic_version: 8,
            profile_id: RETAINED_BLOB_CUSTODY_PROFILE_ID,
        },
    };

    // Mutation caught: ignoring the same-domain delta would extend the
    // finite lifetime beyond its authenticated lower-bound age.
    assert_eq!(
        evaluate_blob_lifetime(
            finite,
            Some(custody::LowerBoundContinuity {
                generation: 7,
                sample: checkpoint,
            }),
            Some(CustodySample {
                clock_id: checkpoint.clock_id,
                tick_ms: 10_600,
            }),
        )
        .expect("same-domain evaluation"),
        BlobLifetimeEvaluation::FiniteLive {
            age_ms: 850,
            remaining_ms: 150,
            deadline: CustodySample {
                clock_id: checkpoint.clock_id,
                tick_ms: 10_750,
            },
        }
    );

    // Mutation caught: the exact TTL boundary is expired, not live with a
    // zero remaining duration.
    assert_eq!(
        evaluate_blob_lifetime(
            finite,
            Some(custody::LowerBoundContinuity {
                generation: 7,
                sample: checkpoint,
            }),
            Some(CustodySample {
                clock_id: checkpoint.clock_id,
                tick_ms: 10_750,
            }),
        )
        .expect("boundary evaluation"),
        BlobLifetimeEvaluation::FiniteExpired { age_ms: 1_000 }
    );

    // Mutation caught: a discontinuity must be sticky and may not be
    // interpreted as a fresh exact lifetime in the replacement domain.
    assert_eq!(
        evaluate_blob_lifetime(
            finite,
            Some(custody::LowerBoundContinuity {
                generation: 8,
                sample: CustodySample {
                    clock_id: [0x32; 16],
                    tick_ms: 5,
                },
            }),
            Some(CustodySample {
                clock_id: [0x32; 16],
                tick_ms: 9,
            }),
        )
        .expect("lost-domain evaluation"),
        BlobLifetimeEvaluation::FiniteIndeterminate {
            age_ms: 250,
            deadline: Some(CustodySample {
                clock_id: [0x32; 16],
                tick_ms: 759,
            }),
        }
    );

    // Mutation caught: saturating arithmetic would silently turn corrupt
    // state into an ordinary expiration instead of rejecting it.
    let overflow = BlobLifetime::Finite {
        ttl_ms: u64::MAX,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: u64::MAX - 1,
            checkpoint: Some(checkpoint),
            continuity_generation: 7,
            continuity_lost: false,
        },
        provenance: BlobFiniteProvenance::Local,
    };
    assert!(matches!(
        evaluate_blob_lifetime(
            overflow,
            Some(custody::LowerBoundContinuity {
                generation: 7,
                sample: checkpoint,
            }),
            Some(CustodySample {
                clock_id: checkpoint.clock_id,
                tick_ms: checkpoint.tick_ms + 2,
            }),
        ),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(_)))
    ));
}

#[test]
fn blob_lifetime_codec_binds_checkpoint_continuity_and_network_provenance() {
    let lifetime = BlobLifetime::Finite {
        ttl_ms: 0x0102_0304_0506_0708,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 9,
            checkpoint: Some(CustodySample {
                clock_id: [0x44; 16],
                tick_ms: 10,
            }),
            continuity_generation: 11,
            continuity_lost: true,
        },
        provenance: BlobFiniteProvenance::NetworkV1 {
            semantic_version: 8,
            profile_id: 4,
        },
    };
    let mut expected = vec![2];
    expected.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
    expected.extend_from_slice(&9u64.to_be_bytes());
    expected.push(1);
    expected.extend_from_slice(&[0x44; 16]);
    expected.extend_from_slice(&10u64.to_be_bytes());
    expected.extend_from_slice(&11u64.to_be_bytes());
    expected.push(1);
    expected.extend_from_slice(&8u16.to_be_bytes());
    expected.extend_from_slice(&4u16.to_be_bytes());

    // Mutation caught: changing field order, omitting sticky continuity,
    // or accepting an implicit profile changes this literal canonical form.
    assert_eq!(encode_blob_lifetime(lifetime).expect("encode"), expected);
    assert_eq!(decode_blob_lifetime(&expected).expect("decode"), lifetime);
    assert_eq!(encode_blob_lifetime(BlobLifetime::Durable).unwrap(), [0]);

    // Every bounded field boundary fails closed; no truncated checkpoint
    // or provenance shape can be reinterpreted as a shorter generation.
    for truncated_len in [0, 1, 8, 17, 18, 33, 42, 49, 50, 51, 54] {
        assert!(decode_blob_lifetime(&expected[..truncated_len]).is_err());
    }
    for (offset, replacement) in [(17, 2), (50, 2)] {
        let mut malformed = expected.clone();
        malformed[offset] = replacement;
        assert!(decode_blob_lifetime(&malformed).is_err());
    }
    let mut zero_clock = expected.clone();
    zero_clock[18..34].fill(0);
    assert!(decode_blob_lifetime(&zero_clock).is_err());
    let mut zero_generation = expected.clone();
    zero_generation[42..50].fill(0);
    assert!(decode_blob_lifetime(&zero_generation).is_err());
    let mut zero_ttl = expected.clone();
    zero_ttl[1..9].fill(0);
    assert!(decode_blob_lifetime(&zero_ttl).is_err());
    let no_checkpoint = encode_blob_lifetime(BlobLifetime::Finite {
        ttl_ms: 10,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 1,
            checkpoint: None,
            continuity_generation: 0,
            continuity_lost: true,
        },
        provenance: BlobFiniteProvenance::Local,
    })
    .unwrap();
    let mut bad_no_checkpoint_generation = no_checkpoint.clone();
    bad_no_checkpoint_generation[18..26].copy_from_slice(&1u64.to_be_bytes());
    assert!(decode_blob_lifetime(&bad_no_checkpoint_generation).is_err());
    let mut bad_no_checkpoint_continuity = no_checkpoint;
    bad_no_checkpoint_continuity[26] = 0;
    assert!(decode_blob_lifetime(&bad_no_checkpoint_continuity).is_err());

    // Mutation caught: surplus bytes and unsupported protocol provenance
    // must be corruption rather than forward-compatible reinterpretation.
    let mut surplus = expected.clone();
    surplus.push(0);
    assert!(decode_blob_lifetime(&surplus).is_err());
    let mut unsupported = expected;
    let semantic_offset = unsupported.len() - 4;
    unsupported[semantic_offset..semantic_offset + 2].copy_from_slice(&7u16.to_be_bytes());
    assert!(decode_blob_lifetime(&unsupported).is_err());
    assert!(
        encode_blob_lifetime(BlobLifetime::Finite {
            ttl_ms: 0,
            age: custody::LowerBoundAgeCheckpoint {
                cumulative_age_ms: 0,
                checkpoint: None,
                continuity_generation: 0,
                continuity_lost: true,
            },
            provenance: BlobFiniteProvenance::Local,
        })
        .is_err()
    );
}

#[test]
fn finite_admission_age_overflow_is_terminal() {
    // Mutation caught: treating authenticated age overflow as a retryable
    // conflict strands an already completed provisional Profile-5 pack.
    let receiver_sample = CustodySample {
        clock_id: [0x45; 16],
        tick_ms: 10,
    };
    let admission = VerifiedFiniteBlobAdmission::for_test(
        [0x46; 32],
        1,
        [0x47; 32],
        BlobId::from_bytes([0x48; 32]),
        Priority::Immediate,
        u64::MAX,
        u64::MAX - 1,
        receiver_sample,
    );

    assert!(matches!(
        admission.forwarding_age_at(CustodySample {
            clock_id: receiver_sample.clock_id,
            tick_ms: receiver_sample.tick_ms + 2,
        }),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
}

#[test]
fn blob_ttl_deadline_projection_reuses_exact_evaluator_across_restart_and_loss() {
    // Mutations caught: deadline indexing must not invent a second age
    // calculation, omit same-domain restart time, or schedule an old clock
    // after continuity loss.
    let transfer = BlobTransferId::new([0x45; 32]);
    let lifetime = BlobLifetime::Finite {
        ttl_ms: 1_000,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 100,
            checkpoint: Some(CustodySample {
                clock_id: [0x46; 16],
                tick_ms: 200,
            }),
            continuity_generation: 4,
            continuity_lost: false,
        },
        provenance: BlobFiniteProvenance::Local,
    };
    let same_domain = custody::LowerBoundContinuity {
        generation: 4,
        sample: CustodySample {
            clock_id: [0x46; 16],
            tick_ms: 250,
        },
    };
    let deadline = lifecycle::ttl_deadline_for_lifetime(
        transfer,
        lifecycle::TtlDeadlineKind::LivePublication,
        lifetime,
        Some(same_domain),
        Some(CustodySample {
            clock_id: [0x46; 16],
            tick_ms: 300,
        }),
    )
    .expect("same-domain projection")
    .expect("known deadline");
    assert_eq!(deadline.generation, 4);
    assert_eq!(deadline.deadline.tick_ms, 1_100);

    let later_domain = custody::LowerBoundContinuity {
        generation: 5,
        sample: CustodySample {
            clock_id: [0x47; 16],
            tick_ms: 10,
        },
    };
    let reanchored = lifecycle::ttl_deadline_for_lifetime(
        transfer,
        lifecycle::TtlDeadlineKind::LivePublication,
        lifetime,
        Some(later_domain),
        Some(CustodySample {
            clock_id: [0x47; 16],
            tick_ms: 30,
        }),
    )
    .expect("later-domain projection")
    .expect("later lower-bound deadline");
    assert_eq!(reanchored.generation, 5);
    assert_eq!(reanchored.deadline.clock_id, [0x47; 16]);
    assert_eq!(reanchored.deadline.tick_ms, 930);
    assert!(
        lifecycle::ttl_deadline_for_lifetime(
            transfer,
            lifecycle::TtlDeadlineKind::LivePublication,
            lifetime,
            None,
            None,
        )
        .expect("missing sample is conservative")
        .is_none()
    );
}

#[test]
fn finite_blob_metadata_and_pending_source_round_trip_exact_lifetime_state() {
    let sealed = b"finite pending source".to_vec();
    let transfer_id = BlobTransferId::new(Sha256::digest(&sealed).into());
    let blob_id = BlobId::from_bytes([0x51; 32]);
    let route = BlobRouteCommitment::from_parts(blob_id, 1, [0x52; 32]).expect("route");
    let lifetime = BlobLifetime::Finite {
        ttl_ms: 5_000,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 700,
            checkpoint: Some(CustodySample {
                clock_id: [0x53; 16],
                tick_ms: 9_000,
            }),
            continuity_generation: 4,
            continuity_lost: true,
        },
        provenance: BlobFiniteProvenance::NetworkV1 {
            semantic_version: 8,
            profile_id: RETAINED_BLOB_CUSTODY_PROFILE_ID,
        },
    };
    let metadata = BlobMetadata {
        transfer_id,
        semantic_id: BlobSemanticId::new([0x54; 32]),
        blob_id,
        variant_id: BlobVariantId::from_bytes([0x55; 32]),
        manifest_digest: [0x56; 32],
        route_lineage: Some([0x57; 32]),
        physical_lineage: Some([0x58; 32]),
        lifetime,
        header: EnvelopeHeader {
            class: SemanticDataClass::Blob,
            topic: Topic::new("finite-codec").unwrap(),
            scope: Scope::new("mission/finite-codec").unwrap(),
            priority: Priority::Immediate,
            stamp: CausalStamp {
                dot: Dot {
                    publisher: [0x59; 32],
                    counter: 1,
                },
                context: VersionVector::default(),
            },
            event_sequence: None,
            logical_key: blob_id.as_bytes().to_vec(),
            blob_route: Some(route),
            ttl_ms: Some(5_000),
            content_len: 42,
            tombstone: false,
            key_epoch: 1,
        },
    };
    let encoded = encode_blob_metadata(metadata.clone()).expect("finite metadata encode");
    assert_eq!(encoded[0], BLOB_METADATA_VERSION);
    // Mutation caught: dropping any lifetime field while moving between
    // active and pending state would make these exact round trips differ.
    assert_eq!(decode_blob_metadata(&encoded).unwrap(), metadata);

    let mut object = [0x5a; BLOB_CARRIER_OBJECT_ID_BYTES];
    object[0] = 2;
    let pending = PendingBlobSourceRecord {
        pending_acceptance_order: 9,
        metadata: metadata.clone(),
        route_lineage: metadata.route_lineage.unwrap(),
        physical_lineage: metadata.physical_lineage.unwrap(),
        authenticated_source_binding: pending_blob_authenticated_source_binding(&metadata, &sealed)
            .unwrap(),
        carriers: vec![PendingBlobCarrierRecord {
            object: BlobCarrierObjectId::new(object).unwrap(),
            total_len: 123,
            index: 0,
        }],
        sealed,
    };
    let pending_encoded = encode_pending_blob_source(&pending).expect("pending encode");
    assert_eq!(pending_encoded[0], PENDING_BLOB_SOURCE_VERSION);
    assert_eq!(
        decode_pending_blob_source(&pending_encoded).unwrap(),
        pending
    );

    // Mutation caught: header TTL and lifecycle authority cannot be
    // independently altered into a contradictory finite record.
    let mut contradictory = metadata;
    contradictory.header.ttl_ms = Some(4_999);
    assert!(encode_blob_metadata(contradictory).is_err());
}

#[test]
fn finite_send_authorization_checkpoints_age_and_rejects_lifetime_failures() {
    // Mutation caught: constructing a finite claim from a stale snapshot,
    // failing to durably charge local residence, or authorizing after a
    // clock-domain discontinuity would emit a younger/indeterminate age.
    let source_root = BlobTestRoot::new("finite-send-authorization-source");
    let target_root = BlobTestRoot::new("finite-send-authorization-target");
    let expired_root = BlobTestRoot::new("finite-send-authorization-expired");
    let mut services = blob_services(0x62);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("finite send source store");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("finite send target store");
    let plaintext = b"finite send authorization checkpoints exact age".to_vec();
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof_with_lifetime(
        &source,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Immediate,
        Some(5_000),
    );
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("finite send plan");
    let transfer = BlobTransferId::new(proof.blob.envelope_id());
    let policy = target
        .control_policy_snapshot()
        .expect("finite send target policy");
    let admitted = CustodySample {
        clock_id: [0x63; 16],
        tick_ms: 10_000,
    };
    target
        .test_stage_verified_finite_blob_source_with_policy(
            &policy,
            &proof.blob,
            &proof.sealed,
            &plan,
            700,
            admitted,
        )
        .expect("stage finite send source");
    let retained = target
        .blob_source_projection(transfer)
        .expect("finite send projection")
        .expect("finite send retained source");

    let first = target
        .test_authorize_finite_blob_send_with_policy(
            &policy,
            &retained.source,
            retained.retention,
            &proof.blob,
            &proof.sealed,
            CustodySample {
                clock_id: admitted.clock_id,
                tick_ms: 10_125,
            },
            [0x64; 32],
            7,
            aster_mesh::BlobCustodyDirectionV1::ToSessionResponder,
            40,
        )
        .expect("authorize first finite send")
        .expect("live finite send authority");
    let (first_claim, first_prepared) = first
        .into_claim(&proof.blob, &proof.sealed)
        .expect("construct first finite send claim");
    assert_eq!(first_claim.prior_cumulative_age_ms(), 825);
    assert_eq!(first_claim.forwarding_age_ms(), 865);
    assert!(
        target
            .finalize_finite_blob_send_with_policy(
                &policy,
                first_prepared,
                &proof.blob,
                &proof.sealed,
                CustodySample {
                    clock_id: admitted.clock_id,
                    tick_ms: 10_150,
                },
            )
            .expect("finalize first finite send within charge")
    );

    drop(target);
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("reopen finite send target");
    let policy = target
        .control_policy_snapshot()
        .expect("reopened finite send target policy");
    let second = target
        .test_authorize_finite_blob_send_with_policy(
            &policy,
            &target
                .blob_source_projection(transfer)
                .expect("checkpointed projection")
                .expect("checkpointed source")
                .source,
            retained.retention,
            &proof.blob,
            &proof.sealed,
            CustodySample {
                clock_id: admitted.clock_id,
                tick_ms: 10_200,
            },
            [0x65; 32],
            8,
            aster_mesh::BlobCustodyDirectionV1::ToSessionInitiator,
            40,
        )
        .expect("authorize repeated finite send")
        .expect("repeated finite send authority");
    let (second_claim, second_prepared) = second
        .into_claim(&proof.blob, &proof.sealed)
        .expect("construct repeated finite send claim");
    assert!(
        second_claim.prior_cumulative_age_ms() >= first_claim.prior_cumulative_age_ms(),
        "a later authorization must never authenticate a younger age"
    );
    assert!(
        !target
            .finalize_finite_blob_send_with_policy(
                &policy,
                second_prepared,
                &proof.blob,
                &proof.sealed,
                CustodySample {
                    clock_id: admitted.clock_id,
                    tick_ms: 10_250,
                },
            )
            .expect("abandon finite send after finalization overrun"),
        "elapsed finalization beyond the authenticated charge must abandon the frame"
    );
    let retry = target
        .test_authorize_finite_blob_send_with_policy(
            &policy,
            &target
                .blob_source_projection(transfer)
                .expect("overrun-checkpointed projection")
                .expect("overrun-checkpointed source")
                .source,
            retained.retention,
            &proof.blob,
            &proof.sealed,
            CustodySample {
                clock_id: admitted.clock_id,
                tick_ms: 10_250,
            },
            [0x65; 32],
            9,
            aster_mesh::BlobCustodyDirectionV1::ToSessionInitiator,
            40,
        )
        .expect("reauthorize finite send after overrun")
        .expect("fresh retry authority");
    let (_retry_claim, retry_prepared) = retry
        .into_claim(&proof.blob, &proof.sealed)
        .expect("construct fresh retry claim");
    assert!(
        target
            .finalize_finite_blob_send_with_policy(
                &policy,
                retry_prepared,
                &proof.blob,
                &proof.sealed,
                CustodySample {
                    clock_id: admitted.clock_id,
                    tick_ms: 10_250,
                },
            )
            .expect("finalize fresh retry within charge"),
        "overrun requires a new authorization and claim before retry"
    );

    let expired = Store::open_for_mission(&expired_root.database, services.authority)
        .expect("expired finite send target store");
    let expired_policy = expired
        .control_policy_snapshot()
        .expect("expired finite send target policy");
    expired
        .test_stage_verified_finite_blob_source_with_policy(
            &expired_policy,
            &proof.blob,
            &proof.sealed,
            &plan,
            700,
            admitted,
        )
        .expect("stage eventually expired finite send source");
    let expired_projection = expired
        .blob_source_projection(transfer)
        .expect("expired send projection")
        .expect("expired send retained source");
    assert!(
        expired
            .test_authorize_finite_blob_send_with_policy(
                &expired_policy,
                &expired_projection.source,
                expired_projection.retention,
                &proof.blob,
                &proof.sealed,
                CustodySample {
                    clock_id: admitted.clock_id,
                    tick_ms: 15_000,
                },
                [0x67; 32],
                10,
                aster_mesh::BlobCustodyDirectionV1::ToSessionResponder,
                40,
            )
            .expect("suppress expired finite send")
            .is_none(),
        "an expired source must not mint finite send authority"
    );

    let discontinuous_projection = target
        .blob_source_projection(transfer)
        .expect("pre-discontinuity projection")
        .expect("pre-discontinuity source");
    assert!(
        target
            .test_authorize_finite_blob_send_with_policy(
                &policy,
                &discontinuous_projection.source,
                discontinuous_projection.retention,
                &proof.blob,
                &proof.sealed,
                CustodySample {
                    clock_id: [0x66; 16],
                    tick_ms: 1,
                },
                [0x68; 32],
                11,
                aster_mesh::BlobCustodyDirectionV1::ToSessionResponder,
                40,
            )
            .expect("reject discontinuous finite send")
            .is_none(),
        "continuity loss must suppress finite emission"
    );
}

#[test]
fn verified_finite_projection_stages_promotes_merges_duplicate_and_reopens() {
    let source_root = BlobTestRoot::new("verified-finite-source");
    let target_root = BlobTestRoot::new("verified-finite-target");
    let mut services = blob_services(0x64);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("finite source store");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("finite target store");
    let plaintext = b"verified finite staging preserves authenticated age".to_vec();
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof_with_lifetime(
        &source,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Immediate,
        Some(5_000),
    );
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("finite transfer plan");
    let transfer = BlobTransferId::new(proof.blob.envelope_id());
    let receiver_sample = CustodySample {
        clock_id: [0x65; 16],
        tick_ms: 9_000,
    };
    let expired_duplicate_root = BlobTestRoot::new("verified-finite-expired-duplicate");
    let expired_duplicate =
        Store::open_for_mission(&expired_duplicate_root.database, services.authority)
            .expect("expired duplicate target");
    let expired_duplicate_policy = expired_duplicate
        .control_policy_snapshot()
        .expect("expired duplicate policy");
    let live_duplicate_admission = VerifiedFiniteBlobAdmission::for_test(
        proof.blob.envelope_id(),
        u64::try_from(proof.sealed.len()).expect("live duplicate source length"),
        proof.blob.item_id(),
        proof.blob.blob_id(),
        proof.blob.priority(),
        5_000,
        700,
        receiver_sample,
    );
    assert_eq!(
        expired_duplicate
            .stage_verified_blob_source_with_lifetime(
                &expired_duplicate_policy,
                &proof.blob,
                &proof.sealed,
                &plan,
                Some(live_duplicate_admission),
            )
            .expect("stage live duplicate fixture"),
        BlobSourceStageOutcome::Inserted
    );
    let expiry_proving_duplicate = VerifiedFiniteBlobAdmission::for_test(
        proof.blob.envelope_id(),
        u64::try_from(proof.sealed.len()).expect("expiry duplicate source length"),
        proof.blob.item_id(),
        proof.blob.blob_id(),
        proof.blob.priority(),
        5_000,
        5_000,
        CustodySample {
            clock_id: receiver_sample.clock_id,
            tick_ms: 9_100,
        },
    );
    assert_eq!(
        expired_duplicate
            .stage_verified_blob_source_with_lifetime(
                &expired_duplicate_policy,
                &proof.blob,
                &proof.sealed,
                &plan,
                Some(expiry_proving_duplicate),
            )
            .expect("merge expiry-proving pending duplicate"),
        BlobSourceStageOutcome::Duplicate
    );
    assert!(
        expired_duplicate
            .pending_blob_source(transfer)
            .expect("expired duplicate pending lookup")
            .is_none(),
        "an expiry-proving duplicate must atomically remove the pending root"
    );
    {
        let read = expired_duplicate
            .database
            .begin_read()
            .expect("expired duplicate authority read");
        assert!(
            read.open_table(pressure::BLOB_PRESSURE_PENDING_ROOTS)
                .expect("expired duplicate pressure roots")
                .get(transfer.as_bytes().as_slice())
                .expect("expired duplicate pressure lookup")
                .is_none()
        );
        assert!(
            read.open_table(lifecycle::BLOB_VARIANT_REFERENCES)
                .expect("expired duplicate references")
                .is_empty()
                .expect("expired duplicate reference count")
        );
        assert_eq!(
            read.open_table(lifecycle::BLOB_LINEAGE_FENCES)
                .expect("expired duplicate lineage fences")
                .len()
                .expect("expired duplicate lineage count"),
            1,
            "logical expiry preserves the permanent lineage witness"
        );
    }
    let admission = VerifiedFiniteBlobAdmission::for_test(
        proof.blob.envelope_id(),
        u64::try_from(proof.sealed.len()).expect("finite source length"),
        proof.blob.item_id(),
        proof.blob.blob_id(),
        proof.blob.priority(),
        5_000,
        700,
        receiver_sample,
    );
    let expected = BlobLifetime::Finite {
        ttl_ms: 5_000,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 700,
            checkpoint: Some(receiver_sample),
            continuity_generation: 1,
            continuity_lost: false,
        },
        provenance: BlobFiniteProvenance::NetworkV1 {
            semantic_version: 8,
            profile_id: RETAINED_BLOB_CUSTODY_PROFILE_ID,
        },
    };
    let policy = target
        .control_policy_snapshot()
        .expect("finite target policy");
    let before_expired_admission = blob_current_admission_digest(&target);
    let expired_admission = VerifiedFiniteBlobAdmission::for_test(
        proof.blob.envelope_id(),
        u64::try_from(proof.sealed.len()).expect("expired finite source length"),
        proof.blob.item_id(),
        proof.blob.blob_id(),
        proof.blob.priority(),
        5_000,
        5_000,
        receiver_sample,
    );
    assert!(matches!(
        target.stage_verified_blob_source_with_lifetime(
            &policy,
            &proof.blob,
            &proof.sealed,
            &plan,
            Some(expired_admission),
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert_eq!(
        blob_current_admission_digest(&target),
        before_expired_admission,
        "an exact-expired new source must not consume any durable Blob authority"
    );
    assert_eq!(
        target
            .stage_verified_blob_source_with_lifetime(
                &policy,
                &proof.blob,
                &proof.sealed,
                &plan,
                Some(admission),
            )
            .expect("stage finite source"),
        BlobSourceStageOutcome::Inserted
    );
    let pending_lifetime = |store: &Store| {
        let read = store.database.begin_read().expect("finite pending read");
        let encoded = read
            .open_table(BLOB_PENDING_SOURCES)
            .expect("finite pending table")
            .get(transfer.as_bytes().as_slice())
            .expect("finite pending lookup")
            .expect("finite pending row")
            .value()
            .to_vec();
        decode_pending_blob_source(&encoded)
            .expect("finite pending decode")
            .metadata
            .lifetime
    };
    // Mutation caught: staging or reopen cannot discard authenticated age,
    // exact TTL, or semantic-v8/profile-4 provenance.
    assert_eq!(pending_lifetime(&target), expected);
    let before_pending_duplicate_stats = target.blob_stats().expect("pending duplicate stats");
    let pending_later_sample = CustodySample {
        clock_id: receiver_sample.clock_id,
        tick_ms: 9_100,
    };
    let pending_later_admission = VerifiedFiniteBlobAdmission::for_test(
        proof.blob.envelope_id(),
        u64::try_from(proof.sealed.len()).expect("finite source length"),
        proof.blob.item_id(),
        proof.blob.blob_id(),
        proof.blob.priority(),
        5_000,
        1_200,
        pending_later_sample,
    );
    assert_eq!(
        target
            .stage_verified_blob_source_with_lifetime(
                &policy,
                &proof.blob,
                &proof.sealed,
                &plan,
                Some(pending_later_admission),
            )
            .expect("merge pending finite duplicate"),
        BlobSourceStageOutcome::Duplicate
    );
    let pending_merged = BlobLifetime::Finite {
        ttl_ms: 5_000,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 1_200,
            checkpoint: Some(pending_later_sample),
            continuity_generation: 1,
            continuity_lost: false,
        },
        provenance: BlobFiniteProvenance::NetworkV1 {
            semantic_version: 8,
            profile_id: RETAINED_BLOB_CUSTODY_PROFILE_ID,
        },
    };
    assert_eq!(pending_lifetime(&target), pending_merged);
    assert_eq!(
        target.blob_stats().expect("merged pending duplicate stats"),
        before_pending_duplicate_stats,
        "a pending duplicate may update authority but not staging rows/bytes/counters"
    );
    let younger_duplicate = VerifiedFiniteBlobAdmission::for_test(
        proof.blob.envelope_id(),
        u64::try_from(proof.sealed.len()).expect("younger duplicate source length"),
        proof.blob.item_id(),
        proof.blob.blob_id(),
        proof.blob.priority(),
        5_000,
        600,
        pending_later_sample,
    );
    assert_eq!(
        target
            .stage_verified_blob_source_with_lifetime(
                &policy,
                &proof.blob,
                &proof.sealed,
                &plan,
                Some(younger_duplicate),
            )
            .expect("merge younger pending finite duplicate"),
        BlobSourceStageOutcome::Duplicate
    );
    assert_eq!(
        pending_lifetime(&target),
        pending_merged,
        "a younger authenticated duplicate must never rejuvenate retained age"
    );
    assert_eq!(
        target.blob_stats().expect("younger duplicate stats"),
        before_pending_duplicate_stats,
        "a younger duplicate must not add staging rows or bytes"
    );
    {
        let read = target
            .database
            .begin_read()
            .expect("merged pending authority");
        let pending = decode_pending_blob_source(
            read.open_table(BLOB_PENDING_SOURCES)
                .unwrap()
                .get(transfer.as_bytes().as_slice())
                .unwrap()
                .unwrap()
                .value(),
        )
        .unwrap();
        let pressure = pressure::decode_pending_root(
            read.open_table(pressure::BLOB_PRESSURE_PENDING_ROOTS)
                .unwrap()
                .get(transfer.as_bytes().as_slice())
                .unwrap()
                .unwrap()
                .value(),
        )
        .unwrap();
        let binding =
            pending_blob_authenticated_source_binding(&pending.metadata, &pending.sealed).unwrap();
        assert_eq!(pending.authenticated_source_binding, binding);
        assert_eq!(pressure.authenticated_source_binding, binding);
        assert_eq!(pressure.expiry, pressure::PressureExpiry::Finite(12_900));
    }
    let before_pending_mismatch = blob_current_admission_digest(&target);
    let pending_mismatch = VerifiedFiniteBlobAdmission::for_test(
        proof.blob.envelope_id(),
        u64::try_from(proof.sealed.len()).expect("finite source length"),
        proof.blob.item_id(),
        proof.blob.blob_id(),
        proof.blob.priority(),
        4_999,
        4_000,
        CustodySample {
            clock_id: [0x69; 16],
            tick_ms: 400,
        },
    );
    assert!(matches!(
        target.stage_verified_blob_source_with_lifetime(
            &policy,
            &proof.blob,
            &proof.sealed,
            &plan,
            Some(pending_mismatch),
        ),
        Err(StoreError::Blob(BlobStoreError::PendingSourceConflict))
    ));
    assert_eq!(
        blob_current_admission_digest(&target),
        before_pending_mismatch,
        "an immutable pending-source mismatch must not mutate authority"
    );
    let (original_pending, original_pressure_root, original_staging_bytes) = {
        let read = target
            .database
            .begin_read()
            .expect("pending authority snapshot");
        let pending = read
            .open_table(BLOB_PENDING_SOURCES)
            .expect("pending authority table")
            .get(transfer.as_bytes().as_slice())
            .expect("pending authority lookup")
            .expect("pending authority row")
            .value()
            .to_vec();
        let pressure = read
            .open_table(pressure::BLOB_PRESSURE_PENDING_ROOTS)
            .expect("pending pressure authority table")
            .get(transfer.as_bytes().as_slice())
            .expect("pending pressure authority lookup")
            .expect("pending pressure authority row")
            .value()
            .to_vec();
        let staging_bytes = read
            .open_table(BLOB_NETWORK_METADATA)
            .expect("pending staging accounting")
            .get(BLOB_NETWORK_STAGING_BYTES)
            .expect("pending staging byte lookup")
            .expect("pending staging byte counter")
            .value();
        (pending, pressure, staging_bytes)
    };
    drop(target);

    // The same-size matrix covers every duplicated authenticated identity.
    // Case zero leaves the old binding in place; the remaining cases
    // simulate a writer recomputing the pending-row binding without the
    // independently stored pressure authority.
    for case in 0..7 {
        let tampered =
            mutate_current_pending_metadata_for_test(&original_pending, case != 0, |metadata| {
                match case {
                    0 | 1 => metadata.semantic_id = BlobSemanticId::new([0x91 + case; 32]),
                    2 => metadata.header.stamp.dot.publisher = [0x93; 32],
                    3 => metadata.header.stamp.dot.counter += 1,
                    4 => {
                        metadata.header.ttl_ms = Some(5_001);
                        let BlobLifetime::Finite { ttl_ms, .. } = &mut metadata.lifetime else {
                            panic!("finite pending lifetime");
                        };
                        *ttl_ms = 5_001;
                    }
                    5 => metadata.header.priority = Priority::Priority,
                    6 => metadata.manifest_digest = [0x97; 32],
                    _ => unreachable!(),
                }
            });
        assert_eq!(tampered.len(), original_pending.len());
        rewrite_pending_row_for_test(&target_root.database, transfer, &tampered);
        let corrupted = blob_database_digest(&target_root.database);
        assert_blob_schema_invariant(
            &Store::inspect_existing(&target_root.database)
                .expect_err("read-only pending identity tamper must fail"),
        );
        let writable = Store::open_for_mission(&target_root.database, services.authority)
            .err()
            .expect("writable pending identity tamper must fail");
        assert_blob_schema_invariant(&writable);
        assert_eq!(blob_database_digest(&target_root.database), corrupted);
        rewrite_pending_row_for_test(&target_root.database, transfer, &original_pending);
    }

    // A structurally complete predecessor-v2 pending row is not accepted
    // merely because its tags and byte accounting are self-consistent in
    // an otherwise-current lifecycle-v4 database.
    let predecessor_v2 = {
        let mut pending = decode_pending_blob_source(&original_pending).unwrap();
        pending.metadata.lifetime = BlobLifetime::Durable;
        pending.metadata.header.ttl_ms = None;
        let metadata = downgrade_blob_metadata_to_v2_for_test(
            &encode_blob_metadata(pending.metadata).unwrap(),
        );
        let metadata_length_offset = 1 + 8 + 2 * 32;
        let metadata_offset = metadata_length_offset + 4;
        let old_metadata_len = usize::try_from(u32::from_be_bytes(
            original_pending[metadata_length_offset..metadata_offset]
                .try_into()
                .unwrap(),
        ))
        .unwrap();
        let mut predecessor = original_pending[..metadata_length_offset].to_vec();
        predecessor[0] = PENDING_BLOB_SOURCE_VERSION_V2;
        predecessor.extend_from_slice(&u32::try_from(metadata.len()).unwrap().to_be_bytes());
        predecessor.extend_from_slice(&metadata);
        predecessor.extend_from_slice(&original_pending[metadata_offset + old_metadata_len + 32..]);
        predecessor
    };
    rewrite_pending_row_for_test(&target_root.database, transfer, &predecessor_v2);
    {
        let database = Database::open(&target_root.database).unwrap();
        let write = database.begin_write().unwrap();
        write
            .open_table(BLOB_NETWORK_METADATA)
            .unwrap()
            .insert(
                BLOB_NETWORK_STAGING_BYTES,
                original_staging_bytes
                    - u64::try_from(original_pending.len() - predecessor_v2.len()).unwrap(),
            )
            .unwrap();
        write.commit().unwrap();
    }
    let predecessor_v2_digest = blob_database_digest(&target_root.database);
    assert_blob_schema_invariant(
        &Store::inspect_existing(&target_root.database)
            .expect_err("current lifecycle must reject pending v2"),
    );
    let writable = Store::open_for_mission(&target_root.database, services.authority)
        .err()
        .expect("writable current lifecycle must reject pending v2");
    assert_blob_schema_invariant(&writable);
    assert_eq!(
        blob_database_digest(&target_root.database),
        predecessor_v2_digest
    );
    rewrite_pending_row_for_test(&target_root.database, transfer, &original_pending);
    {
        let database = Database::open(&target_root.database).unwrap();
        let write = database.begin_write().unwrap();
        write
            .open_table(BLOB_NETWORK_METADATA)
            .unwrap()
            .insert(BLOB_NETWORK_STAGING_BYTES, original_staging_bytes)
            .unwrap();
        write.commit().unwrap();
    }

    // Tampering only the independent authority copy is equally fatal.
    let mut pressure_root = pressure::decode_pending_root(&original_pressure_root).unwrap();
    pressure_root.authenticated_source_binding[0] ^= 0x80;
    let tampered_pressure = pressure::encode_pending_root(&pressure_root).unwrap();
    {
        let database = Database::open(&target_root.database).unwrap();
        let write = database.begin_write().unwrap();
        write
            .open_table(pressure::BLOB_PRESSURE_PENDING_ROOTS)
            .unwrap()
            .insert(transfer.as_bytes().as_slice(), tampered_pressure.as_slice())
            .unwrap();
        write.commit().unwrap();
    }
    let pressure_tamper_digest = blob_database_digest(&target_root.database);
    assert_blob_schema_invariant(
        &Store::inspect_existing(&target_root.database)
            .expect_err("read-only pressure binding tamper must fail"),
    );
    let writable = Store::open_for_mission(&target_root.database, services.authority)
        .err()
        .expect("writable pressure binding tamper must fail");
    assert_blob_schema_invariant(&writable);
    assert_eq!(
        blob_database_digest(&target_root.database),
        pressure_tamper_digest
    );
    {
        let database = Database::open(&target_root.database).unwrap();
        let write = database.begin_write().unwrap();
        write
            .open_table(pressure::BLOB_PRESSURE_PENDING_ROOTS)
            .unwrap()
            .insert(
                transfer.as_bytes().as_slice(),
                original_pressure_root.as_slice(),
            )
            .unwrap();
        write.commit().unwrap();
    }

    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("reopen finite pending source");
    assert_eq!(pending_lifetime(&target), pending_merged);

    transfer_all_blob_carriers(&source, &target, &policy, &plan);
    let depot_completion = target
        .completed_pending_blob_with_policy(
            &policy,
            transfer,
            &proof.blob,
            &proof.manifest_bytes,
            &plan,
        )
        .expect("complete finite pending source");
    let content_completion = {
        let depot = target
            .blob_depot_for_authenticated_read(&depot_completion)
            .expect("finite authenticated depot");
        let mut service = services
            .reader
            .blob_service_with_store(&blob_scope(), &blob_topic(), 1, depot)
            .expect("finite content verifier");
        service
            .verify_blob_content_completion(&proof.blob, &proof.manifest_bytes)
            .expect("finite content completion")
    };
    let lineage = services
        .reader
        .verify_current_blob_lineage(&proof.blob)
        .expect("finite current lineage");

    // Recheck the cross-indexed authority in the final promotion
    // transaction. A same-row metadata+binding rewrite must fail before
    // publication, pressure-index, frontier, or counter mutation.
    let promotion_tamper =
        mutate_current_pending_metadata_for_test(&original_pending, true, |metadata| {
            metadata.header.priority = Priority::Priority
        });
    {
        let write = target.database.begin_write().unwrap();
        write
            .open_table(BLOB_PENDING_SOURCES)
            .unwrap()
            .insert(transfer.as_bytes().as_slice(), promotion_tamper.as_slice())
            .unwrap();
        write.commit().unwrap();
    }
    let before_rejected_promotion = blob_current_admission_digest(&target);
    assert_blob_schema_invariant(
        &target
            .apply_verified_blob_with_policy(
                &policy,
                &plan,
                &lineage,
                &depot_completion,
                &content_completion,
            )
            .expect_err("tampered pending authority must not promote"),
    );
    assert_eq!(
        blob_current_admission_digest(&target),
        before_rejected_promotion
    );
    {
        let write = target.database.begin_write().unwrap();
        write
            .open_table(BLOB_PENDING_SOURCES)
            .unwrap()
            .insert(transfer.as_bytes().as_slice(), original_pending.as_slice())
            .unwrap();
        write.commit().unwrap();
    }
    assert!(matches!(
        target
            .apply_verified_blob_with_policy(
                &policy,
                &plan,
                &lineage,
                &depot_completion,
                &content_completion,
            )
            .expect("promote finite source"),
        ApplyOutcome::Inserted { .. }
    ));
    let publication_lifetime = |store: &Store| {
        let read = store
            .database
            .begin_read()
            .expect("finite publication read");
        let encoded = read
            .open_table(BLOB_PUBLICATIONS)
            .expect("finite publication table")
            .get(transfer.as_bytes().as_slice())
            .expect("finite publication lookup")
            .expect("finite publication row")
            .value()
            .to_vec();
        decode_blob_metadata(&encoded)
            .expect("finite publication decode")
            .lifetime
    };
    // Mutation caught: promotion must copy the pending lifetime exactly;
    // it cannot restart custody age at publication acceptance.
    assert_eq!(publication_lifetime(&target), pending_merged);
    {
        let write = target.database.begin_write().unwrap();
        pressure::require_publication_write(&write, transfer)
            .expect("promoted pressure root uses target generation");
    }

    let later_sample = CustodySample {
        clock_id: [0x67; 16],
        tick_ms: 200,
    };
    let later_admission = VerifiedFiniteBlobAdmission::for_test(
        proof.blob.envelope_id(),
        u64::try_from(proof.sealed.len()).expect("finite source length"),
        proof.blob.item_id(),
        proof.blob.blob_id(),
        proof.blob.priority(),
        5_000,
        1_700,
        later_sample,
    );
    let first_carrier = BlobCarrierObjectId::new(
        plan.carrier_id(0)
            .expect("accepted duplicate first carrier")
            .wire_bytes(),
    )
    .expect("accepted duplicate carrier object");
    let first_carrier_total = plan
        .carrier_total_len(first_carrier.as_bytes())
        .expect("accepted duplicate carrier total");
    let first_range_len = usize::try_from(
        first_carrier_total
            .min(u64::try_from(MAX_BLOB_NETWORK_RANGE_BYTES).expect("carrier range bound")),
    )
    .expect("accepted duplicate range length");
    let (reached_send, reached_receive) = std::sync::mpsc::sync_channel(0);
    let (release_send, release_receive) = std::sync::mpsc::sync_channel(0);
    target.set_blob_carrier_range_post_read_gate(reached_send, release_receive);
    let (duplicate_outcome, admitted_range) = std::thread::scope(|scope| {
        let served = scope.spawn(|| {
            target.read_completed_blob_carrier_range_with_policy(
                &policy,
                &depot_completion,
                &lineage,
                transfer,
                first_carrier,
                0,
                first_range_len,
                &plan,
            )
        });
        reached_receive
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("finite range reached admitted post-read boundary");
        let duplicate = target.stage_verified_blob_source_with_lifetime(
            &policy,
            &proof.blob,
            &proof.sealed,
            &plan,
            Some(later_admission),
        );
        release_send
            .send(())
            .expect("release finite admitted range");
        let served = served.join().expect("join finite admitted range");
        (duplicate, served)
    });
    assert_eq!(
        duplicate_outcome.expect("merge accepted finite duplicate"),
        BlobSourceStageOutcome::Duplicate
    );
    assert!(
        admitted_range
            .expect("admitted range survives lifetime merge")
            .is_some(),
        "an admitted range may finish after authenticated age advances"
    );
    let merged = BlobLifetime::Finite {
        ttl_ms: 5_000,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 1_700,
            checkpoint: Some(later_sample),
            continuity_generation: 2,
            continuity_lost: true,
        },
        provenance: BlobFiniteProvenance::NetworkV1 {
            semantic_version: 8,
            profile_id: RETAINED_BLOB_CUSTODY_PROFILE_ID,
        },
    };
    // Mutation caught: returning Duplicate before committing the accepted
    // branch would discard both the maximum age and sticky continuity loss.
    assert_eq!(publication_lifetime(&target), merged);
    assert!(matches!(
        target.get_blob(transfer),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert!(
        target
            .blob_source_projection(transfer)
            .expect("indeterminate merged duplicate projection")
            .is_none(),
        "an authority-updating duplicate must not restore application or transfer visibility"
    );
    assert!(matches!(
        target.read_completed_blob_carrier_range_with_policy(
            &policy,
            &depot_completion,
            &lineage,
            transfer,
            first_carrier,
            0,
            first_range_len,
            &plan,
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));

    let (lineage_key, original_lineage_fence) = {
        let write = target
            .database
            .begin_write()
            .expect("downstream rollback fixture");
        let lineage_key = proof.completion.variant_id().as_bytes().to_vec();
        let mut lineage_fence = write
            .open_table(lifecycle::BLOB_LINEAGE_FENCES)
            .unwrap()
            .get(lineage_key.as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        let original = lineage_fence.clone();
        lineage_fence[1] ^= 0x80;
        write
            .open_table(lifecycle::BLOB_LINEAGE_FENCES)
            .unwrap()
            .insert(lineage_key.as_slice(), lineage_fence.as_slice())
            .unwrap();
        write.commit().unwrap();
        (lineage_key, original)
    };
    let continuity_authority = |store: &Store| {
        let read = store.database.begin_read().expect("continuity snapshot");
        read.open_table(custody::CUSTODY_CONTINUITY)
            .unwrap()
            .iter()
            .unwrap()
            .map(|row| {
                let (key, value) = row.unwrap();
                (key.value().to_owned(), value.value().to_vec())
            })
            .collect::<Vec<_>>()
    };
    let before_mismatch = blob_current_admission_digest(&target);
    let before_continuity = continuity_authority(&target);
    let mismatch = VerifiedFiniteBlobAdmission::for_test(
        proof.blob.envelope_id(),
        u64::try_from(proof.sealed.len()).expect("finite source length"),
        proof.blob.item_id(),
        proof.blob.blob_id(),
        proof.blob.priority(),
        5_000,
        4_000,
        CustodySample {
            clock_id: [0x68; 16],
            tick_ms: 300,
        },
    );
    let downstream_error = target
        .stage_verified_blob_source_with_lifetime(
            &policy,
            &proof.blob,
            &proof.sealed,
            &plan,
            Some(mismatch),
        )
        .expect_err("downstream lineage binding contradiction must abort duplicate");
    assert!(matches!(
        downstream_error,
        StoreError::Blob(BlobStoreError::PhysicalLineageConflict)
    ));
    // Mutation caught: this valid accepted duplicate passes source
    // prevalidation and observes a new continuity sample before the
    // downstream reference audit fails. The whole transaction, including
    // the continuity observation, must roll back to the byte-identical
    // corrupted baseline.
    assert_eq!(blob_current_admission_digest(&target), before_mismatch);
    assert_eq!(continuity_authority(&target), before_continuity);
    {
        let write = target
            .database
            .begin_write()
            .expect("restore rollback fixture");
        write
            .open_table(lifecycle::BLOB_LINEAGE_FENCES)
            .unwrap()
            .insert(lineage_key.as_slice(), original_lineage_fence.as_slice())
            .unwrap();
        write.commit().unwrap();
    }
    drop(target);
    let reopened = Store::open_for_mission(&target_root.database, services.authority)
        .expect("reopen promoted finite source");
    assert_eq!(publication_lifetime(&reopened), merged);
    let accepted_expiry_admission = VerifiedFiniteBlobAdmission::for_test(
        proof.blob.envelope_id(),
        u64::try_from(proof.sealed.len()).expect("accepted expiry source length"),
        proof.blob.item_id(),
        proof.blob.blob_id(),
        proof.blob.priority(),
        5_000,
        5_000,
        CustodySample {
            clock_id: later_sample.clock_id,
            tick_ms: 300,
        },
    );
    assert_eq!(
        reopened
            .stage_verified_blob_source_with_lifetime(
                &policy,
                &proof.blob,
                &proof.sealed,
                &plan,
                Some(accepted_expiry_admission),
            )
            .expect("merge expiry-proving accepted duplicate"),
        BlobSourceStageOutcome::Duplicate
    );
    assert!(matches!(
        reopened.get_blob(transfer),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    let read = reopened
        .database
        .begin_read()
        .expect("accepted duplicate retirement read");
    let encoded = read
        .open_table(BLOB_PUBLICATIONS)
        .expect("accepted duplicate publications")
        .get(transfer.as_bytes().as_slice())
        .expect("accepted duplicate lookup")
        .expect("accepted duplicate retirement row")
        .value()
        .to_vec();
    assert!(matches!(
        lifecycle::publication_retirement(&encoded).expect("accepted duplicate retirement decode"),
        Some((lifecycle::RetirementReason::Expired, _, _))
    ));
    drop(read);
    let before_retained_replay = blob_current_admission_digest(&reopened);
    let retained_replay_admission = VerifiedFiniteBlobAdmission::for_test(
        proof.blob.envelope_id(),
        u64::try_from(proof.sealed.len()).expect("retained replay source length"),
        proof.blob.item_id(),
        proof.blob.blob_id(),
        proof.blob.priority(),
        5_000,
        5_000,
        CustodySample {
            clock_id: later_sample.clock_id,
            tick_ms: 300,
        },
    );
    assert_eq!(
        reopened
            .stage_verified_blob_source_with_lifetime(
                &policy,
                &proof.blob,
                &proof.sealed,
                &plan,
                Some(retained_replay_admission),
            )
            .expect("exact replay while retirement evidence is retained"),
        BlobSourceStageOutcome::Duplicate
    );
    assert_eq!(
        blob_current_admission_digest(&reopened),
        before_retained_replay,
        "a permanent exact replay must not mutate retained retirement authority"
    );

    set_maintenance_next_class(
        &reopened,
        lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords,
    );
    let retention_elapsed = CustodySample {
        clock_id: later_sample.clock_id,
        tick_ms: 300 + lifecycle::DEFAULT_BLOB_RETIREMENT_RETENTION_MS,
    };
    let expiry = reopened
        .run_blob_maintenance_turn_with_sample(
            contact_expiry_retirement_budget(BlobLifecycleLimits::default())
                .expect("bounded evidence-expiry budget"),
            Some(retention_elapsed),
        )
        .expect("expire retained publication evidence");
    assert!(expiry.rows_examined >= 6);
    assert!(
        reopened
            .database
            .begin_read()
            .expect("post-expiry publication read")
            .open_table(BLOB_PUBLICATIONS)
            .expect("post-expiry publication table")
            .get(transfer.as_bytes().as_slice())
            .expect("post-expiry publication lookup")
            .is_none(),
        "retained publication evidence must be absent for the permanent-fence replay case"
    );
    drop(reopened);

    let post_expiry = Store::open_for_mission(&target_root.database, services.authority)
        .expect("reopen after retained publication evidence expiry");
    let exact_post_expiry_admission = VerifiedFiniteBlobAdmission::for_test(
        proof.blob.envelope_id(),
        u64::try_from(proof.sealed.len()).expect("post-expiry replay source length"),
        proof.blob.item_id(),
        proof.blob.blob_id(),
        proof.blob.priority(),
        5_000,
        5_000,
        retention_elapsed,
    );
    let before_post_expiry_replay = blob_current_admission_digest(&post_expiry);
    assert_eq!(
        post_expiry
            .stage_verified_blob_source_with_lifetime(
                &policy,
                &proof.blob,
                &proof.sealed,
                &plan,
                Some(exact_post_expiry_admission),
            )
            .expect("exact replay after publication evidence expiry and reopen"),
        BlobSourceStageOutcome::Duplicate
    );
    assert_eq!(
        blob_current_admission_digest(&post_expiry),
        before_post_expiry_replay,
        "permanent replay authority must classify an exact replay without mutation"
    );

    let resealed = services
        .publisher
        .seal_blob_manifest(proof.blob.header(), &proof.manifest_bytes)
        .expect("re-seal finite replay representation")
        .bytes;
    let rerouted = services
        .reader
        .verify_blob(&resealed)
        .expect("verify finite replay representation route");
    let (represented, represented_manifest) = match services
        .reader
        .verify_blob_content(rerouted, &resealed)
        .expect("verify finite replay representation content")
    {
        BlobContentVerification::ContentVerified {
            blob,
            manifest_bytes,
        } => (blob, manifest_bytes),
        BlobContentVerification::RouteOnly(_) => panic!("member unexpectedly route-only"),
    };
    assert_eq!(represented.item_id(), proof.blob.item_id());
    assert_ne!(represented.envelope_id(), proof.blob.envelope_id());
    let represented_plan = represented
        .transfer_plan(&represented_manifest)
        .expect("finite represented replay plan");
    let represented_admission = VerifiedFiniteBlobAdmission::for_test(
        represented.envelope_id(),
        u64::try_from(resealed.len()).expect("represented replay source length"),
        represented.item_id(),
        represented.blob_id(),
        represented.priority(),
        5_000,
        5_000,
        retention_elapsed,
    );
    let before_representation_conflict = blob_current_admission_digest(&post_expiry);
    assert!(matches!(
        post_expiry.stage_verified_blob_source_with_lifetime(
            &policy,
            &represented,
            &resealed,
            &represented_plan,
            Some(represented_admission),
        ),
        Err(StoreError::Blob(
            BlobStoreError::SourceRepresentationConflict
        ))
    ));
    assert_eq!(
        blob_current_admission_digest(&post_expiry),
        before_representation_conflict,
        "a permanent representation conflict must not mutate authority"
    );

    let equivocation_plaintext = b"finite same-dot replay with different semantics";
    let equivocation_prepared = prepared_blob(equivocation_plaintext);
    let equivocation_finished = finish_variant(
        &source,
        &services.publisher,
        &equivocation_prepared,
        equivocation_plaintext,
        1,
    )
    .expect("finish finite replay equivocation variant");
    let equivocation_header = proof
        .reservation
        .header(
            Priority::Immediate,
            equivocation_finished.route_commitment(),
            u64::try_from(equivocation_finished.manifest_bytes().len())
                .expect("finite equivocation manifest length"),
            1,
        )
        .expect("finite equivocation header");
    assert_eq!(equivocation_header.ttl_ms, Some(5_000));
    let equivocation_sealed = services
        .publisher
        .seal_blob_manifest(&equivocation_header, equivocation_finished.manifest_bytes())
        .expect("seal finite replay equivocation")
        .bytes;
    let equivocation_route = services
        .reader
        .verify_blob(&equivocation_sealed)
        .expect("verify finite replay equivocation route");
    let (equivocation_blob, equivocation_manifest) = match services
        .reader
        .verify_blob_content(equivocation_route, &equivocation_sealed)
        .expect("verify finite replay equivocation content")
    {
        BlobContentVerification::ContentVerified {
            blob,
            manifest_bytes,
        } => (blob, manifest_bytes),
        BlobContentVerification::RouteOnly(_) => panic!("member unexpectedly route-only"),
    };
    assert_ne!(equivocation_blob.item_id(), proof.blob.item_id());
    assert_eq!(
        equivocation_blob.header().stamp.dot,
        proof.blob.header().stamp.dot
    );
    let equivocation_plan = equivocation_blob
        .transfer_plan(&equivocation_manifest)
        .expect("finite equivocation replay plan");
    let equivocation_admission = VerifiedFiniteBlobAdmission::for_test(
        equivocation_blob.envelope_id(),
        u64::try_from(equivocation_sealed.len()).expect("equivocation source length"),
        equivocation_blob.item_id(),
        equivocation_blob.blob_id(),
        equivocation_blob.priority(),
        5_000,
        5_000,
        retention_elapsed,
    );
    let before_equivocation = blob_current_admission_digest(&post_expiry);
    assert!(matches!(
        post_expiry.stage_verified_blob_source_with_lifetime(
            &policy,
            &equivocation_blob,
            &equivocation_sealed,
            &equivocation_plan,
            Some(equivocation_admission),
        ),
        Err(StoreError::CausalEquivocation { .. })
    ));
    assert_eq!(
        blob_current_admission_digest(&post_expiry),
        before_equivocation,
        "permanent publisher-dot equivocation must not mutate authority"
    );
}

#[test]
fn finite_blob_duplicate_merge_never_rejuvenates_and_keeps_loss_sticky() {
    let sample = CustodySample {
        clock_id: [0x61; 16],
        tick_ms: 1_500,
    };
    let provenance = BlobFiniteProvenance::NetworkV1 {
        semantic_version: 8,
        profile_id: 4,
    };
    let stored = BlobLifetime::Finite {
        ttl_ms: 10_000,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 2_000,
            checkpoint: Some(CustodySample {
                clock_id: sample.clock_id,
                tick_ms: 1_000,
            }),
            continuity_generation: 3,
            continuity_lost: true,
        },
        provenance,
    };
    let received = BlobLifetime::Finite {
        ttl_ms: 10_000,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 2_200,
            checkpoint: Some(sample),
            continuity_generation: 3,
            continuity_lost: false,
        },
        provenance,
    };
    let merged = merge_blob_lifetime(
        stored,
        received,
        Some(custody::LowerBoundContinuity {
            generation: 3,
            sample,
        }),
        Some(sample),
    )
    .expect("merge duplicate");
    // Mutation caught: choosing the received age alone would rejuvenate
    // the stored 2,500ms effective lower bound.
    assert!(matches!(
        merged,
        BlobLifetime::Finite { age, .. }
            if age.cumulative_age_ms == 2_500 && age.continuity_lost
    ));

    // Mutation caught: TTL/provenance mismatches must roll back instead of
    // merging two distinct authenticated lifetime identities.
    let mismatched = BlobLifetime::Finite {
        ttl_ms: 9_999,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 9_000,
            checkpoint: Some(sample),
            continuity_generation: 3,
            continuity_lost: false,
        },
        provenance,
    };
    assert!(merge_blob_lifetime(stored, mismatched, None, None).is_err());
}

#[test]
fn finite_carrier_commit_rechecks_expiry_before_prefix_retirement() {
    let source_root = BlobTestRoot::new("finite-carrier-commit-expiry-source");
    let target_root = BlobTestRoot::new("finite-carrier-commit-expiry-target");
    let mut services = blob_services(0xad);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("finite commit-expiry source store");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("finite commit-expiry target store");
    let plaintext = vec![0xad; SELECTED_BLOB_CHUNK_SIZE as usize];
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof_with_lifetime(
        &source,
        &mut services,
        &prepared,
        &plaintext,
        1,
        Priority::Immediate,
        Some(100),
    );
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("finite commit-expiry transfer plan");
    let policy = target
        .control_policy_snapshot()
        .expect("finite commit-expiry policy");
    let transfer = BlobTransferId::new(proof.blob.envelope_id());
    let checkpoint = CustodySample {
        clock_id: [0xac; 16],
        tick_ms: 100,
    };
    assert_eq!(
        target
            .test_stage_verified_finite_blob_source_with_policy(
                &policy,
                &proof.blob,
                &proof.sealed,
                &plan,
                50,
                checkpoint,
            )
            .expect("stage finite commit-expiry source"),
        BlobSourceStageOutcome::Inserted
    );
    let carrier = {
        let mut depot = source
            .blob_depot()
            .expect("finite commit-expiry source depot");
        CoreBlobStore::begin_blob_with_lineage(
            &mut depot,
            plan.manifest(),
            plan.physical_lineage(),
        )
        .expect("activate finite commit-expiry source plan");
        plan.build_carrier(&mut depot, 0)
            .expect("build finite commit-expiry carrier")
    };
    let object = BlobCarrierObjectId::new(carrier.object_id().wire_bytes())
        .expect("finite commit-expiry carrier id");
    let total_len = u64::try_from(carrier.bytes().len()).expect("carrier length");
    let mut offset = 0u64;
    for range in carrier.bytes().chunks(MAX_BLOB_NETWORK_RANGE_BYTES) {
        target
            .append_blob_carrier_prefix_with_policy(
                &policy, transfer, object, total_len, offset, range,
            )
            .expect("stage finite complete carrier prefix");
        offset += u64::try_from(range.len()).expect("carrier range length");
    }

    let (reached_send, reached_receive) = std::sync::mpsc::sync_channel(0);
    let (release_send, release_receive) = std::sync::mpsc::sync_channel(0);
    target.set_blob_carrier_commit_post_snapshot_gate(reached_send, release_receive);
    let (result, after_expiry) = std::thread::scope(|scope| {
        let commit = scope.spawn(|| {
            target.commit_complete_blob_carrier_with_policy(&policy, transfer, object, &plan)
        });
        reached_receive
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("finite commit reached its admitted snapshot");
        let write = target
            .database
            .begin_write()
            .expect("advance finite commit continuity");
        custody::observe_continuity_write(
            &write,
            CustodySample {
                clock_id: checkpoint.clock_id,
                tick_ms: 150,
            },
        )
        .expect("advance finite commit to exact expiry");
        write.commit().expect("commit finite carrier expiry");
        let after_expiry = {
            let read = target
                .database
                .begin_read()
                .expect("finite commit-expiry admitted-state read");
            let pending = read
                .open_table(BLOB_PENDING_SOURCES)
                .expect("finite commit-expiry pending table")
                .get(transfer.as_bytes().as_slice())
                .expect("finite commit-expiry pending lookup")
                .expect("finite commit-expiry pending row")
                .value()
                .to_vec();
            let prefix = read
                .open_table(BLOB_CARRIER_PREFIXES)
                .expect("finite commit-expiry prefix table")
                .get(blob_carrier_prefix_key(transfer, object).as_slice())
                .expect("finite commit-expiry prefix lookup")
                .expect("finite commit-expiry prefix row")
                .value()
                .to_vec();
            (pending, prefix)
        };
        release_send
            .send(())
            .expect("release finite commit after expiry");
        (
            commit.join().expect("join finite carrier commit"),
            after_expiry,
        )
    });
    assert!(matches!(
        result,
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    let read = target
        .database
        .begin_read()
        .expect("finite commit-expiry prefix read");
    let pending_after = read
        .open_table(BLOB_PENDING_SOURCES)
        .expect("finite commit-expiry pending table after")
        .get(transfer.as_bytes().as_slice())
        .expect("finite commit-expiry pending lookup after")
        .expect("finite commit-expiry pending row after")
        .value()
        .to_vec();
    let prefix_after = read
        .open_table(BLOB_CARRIER_PREFIXES)
        .expect("finite commit-expiry prefix table")
        .get(blob_carrier_prefix_key(transfer, object).as_slice())
        .expect("finite commit-expiry prefix lookup")
        .expect("failed completion must leave the durable prefix for retirement policy")
        .value()
        .to_vec();
    assert_eq!(
        (pending_after, prefix_after),
        after_expiry,
        "post-install expiry must preserve the exact pending authority and prefix"
    );
    drop(read);
    assert!(
        target
            .pending_blob_source(transfer)
            .expect("expired finite commit pending lookup")
            .is_none(),
        "expired pending authority must be immediately non-forwardable"
    );
}

fn mutate_current_pending_metadata_for_test(
    encoded: &[u8],
    rebind: bool,
    mutate: impl FnOnce(&mut BlobMetadata),
) -> Vec<u8> {
    let mut pending = decode_pending_blob_source(encoded).expect("current pending source");
    mutate(&mut pending.metadata);
    if rebind {
        pending.authenticated_source_binding =
            pending_blob_authenticated_source_binding(&pending.metadata, &pending.sealed)
                .expect("recompute test binding");
        return encode_pending_blob_source(&pending).expect("re-encode rebound pending source");
    }

    let metadata_length_offset = 1 + 8 + 2 * 32;
    let metadata_offset = metadata_length_offset + 4;
    let metadata_len = usize::try_from(u32::from_be_bytes(
        encoded[metadata_length_offset..metadata_offset]
            .try_into()
            .expect("pending metadata length"),
    ))
    .expect("pending metadata length fits usize");
    let metadata = encode_blob_metadata(pending.metadata).expect("encode tampered metadata");
    assert_eq!(metadata.len(), metadata_len, "tamper must remain same-size");
    let mut tampered = encoded.to_vec();
    tampered[metadata_offset..metadata_offset + metadata_len].copy_from_slice(&metadata);
    tampered
}

fn rewrite_pending_row_for_test(path: &Path, transfer: BlobTransferId, encoded: &[u8]) {
    let database = Database::open(path).expect("pending tamper database");
    let write = database.begin_write().expect("pending tamper write");
    write
        .open_table(BLOB_PENDING_SOURCES)
        .expect("pending tamper table")
        .insert(transfer.as_bytes().as_slice(), encoded)
        .expect("rewrite pending tamper row");
    write.commit().expect("commit pending tamper row");
}
