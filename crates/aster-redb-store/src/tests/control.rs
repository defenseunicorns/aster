use super::*;

#[test]
fn controls_apply_only_as_exact_contiguous_suffix_and_restart_replays_fresh_verification() {
    let file = TestFile::new("control-contiguous-restart");
    let mut services = control_services(0xb1);
    let first = services
        .authority
        .seal_chained_revocation_control([0x71; 32], 1, 1, None)
        .expect("first control");
    let first_verified = verify_control(&mut services.verifier, &first);
    let first_id = ControlTransferId::new(first_verified.envelope_id());
    let second = services
        .authority
        .seal_chained_revocation_control([0x72; 32], 1, 2, Some(first_verified.envelope_id()))
        .expect("second control");
    let second_verified = verify_control(&mut services.verifier, &second);
    let second_id = ControlTransferId::new(second_verified.envelope_id());
    let third = services
        .authority
        .seal_chained_revocation_control([0x73; 32], 1, 3, Some(second_verified.envelope_id()))
        .expect("third control");
    let third_verified = verify_control(&mut services.verifier, &third);
    let third_id = ControlTransferId::new(third_verified.envelope_id());

    {
        let store =
            Store::open_for_mission(&file.0, services.authority_id).expect("mission-bound store");
        let pending = store
            .ingest_verified_control(&third_verified, &third)
            .expect("retain out-of-order third");
        assert!(
            matches!(pending, ControlOutcome::Pending { transfer_id } if transfer_id == third_id)
        );
        assert!(pending.activated().is_empty());
        assert!(store.applied_controls().expect("applied prefix").is_empty());

        let ControlOutcome::Applied { activated, .. } = store
            .ingest_verified_control(&first_verified, &first)
            .expect("apply first")
        else {
            panic!("first link must apply");
        };
        assert_eq!(
            activated
                .iter()
                .map(|control| control.transfer_id)
                .collect::<Vec<_>>(),
            vec![first_id]
        );
        assert!(
            activated
                .iter()
                .all(|control| control.applied && control.priority() == Priority::Flash)
        );

        let duplicate = store
            .ingest_verified_control(&first_verified, &first)
            .expect("duplicate first");
        assert!(
            matches!(duplicate, ControlOutcome::Duplicate { transfer_id } if transfer_id == first_id)
        );
        assert!(duplicate.activated().is_empty());

        let ControlOutcome::Applied { activated, .. } = store
            .ingest_verified_control(&second_verified, &second)
            .expect("close pending gap")
        else {
            panic!("second must activate itself and third");
        };
        assert_eq!(
            activated
                .iter()
                .map(|control| control.transfer_id)
                .collect::<Vec<_>>(),
            vec![second_id, third_id]
        );
        assert_eq!(store.control_head().expect("head"), Some((3, third_id)));
        assert_eq!(store.control_inventory().expect("inventory").len(), 3);
        assert!(store.event_inventory().expect("Event inventory").is_empty());
        assert_eq!(
            store.control_stats().expect("control stats"),
            ControlStoreStats {
                controls: 3,
                applied: 3,
                pending: 0,
                total_sealed_bytes: (first.len() + second.len() + third.len()) as u64,
                publication_intent_bytes: 0,
                head_sequence: 3,
                revocations: 3,
                scope_epochs: 0,
                reservation_receipts: 0,
                scope_rekey_recipient_backfills_required: 0,
            }
        );
    }

    let reopened =
        Store::open_for_mission(&file.0, services.authority_id).expect("reopen audited store");
    let applied = reopened
        .applied_controls()
        .expect("restart applied controls");
    assert_eq!(
        applied
            .iter()
            .map(|control| control.transfer_id)
            .collect::<Vec<_>>(),
        vec![first_id, second_id, third_id]
    );
    let mut fresh_verifier = ReferenceEnvelopeSealer::open(
        ProvisioningBundle::from_bytes(&services.verifier_bundle).expect("restore verifier bundle"),
    )
    .expect("fresh verifier");
    for stored in applied {
        let verified = fresh_verifier
            .verify_control(&stored.sealed)
            .expect("fresh restart verification");
        assert_eq!(verified.envelope_id(), *stored.transfer_id.as_bytes());
        assert_eq!(verified.authority_id(), stored.authority);
        assert_eq!(verified.signer(), stored.signer);
        assert_eq!(verified.control_sequence(), stored.sequence);
        assert_eq!(
            verified.previous_control(),
            stored.previous_control.map(|id| *id.as_bytes())
        );
        let ready = fresh_verifier
            .prepare_committed_control_activation(&verified, &stored.sealed)
            .expect("prepare only audited applied row");
        fresh_verifier
            .activate_committed_control(ready, false)
            .expect("idempotent restart activation");
    }
    drop(reopened);
    let inspection = Store::inspect_existing(&file.0).expect("strict read-only inspection");
    assert_eq!(inspection.control_stats.applied, 3);
    assert_eq!(inspection.mission_authority, Some(services.authority_id));
}

#[test]
fn authenticated_pending_predecessor_and_rollback_poison_is_purged_without_losing_gap_closer() {
    let predecessor_file = TestFile::new("control-pending-predecessor-poison");
    let mut services = control_services(0xa7);
    let first = services
        .authority
        .seal_chained_revocation_control([0x61; 32], 1, 1, None)
        .expect("valid first control");
    let first_verified = verify_control(&mut services.verifier, &first);
    let first_id = ControlTransferId::new(first_verified.envelope_id());
    let poisoned = services
        .authority
        .seal_chained_revocation_control([0x62; 32], 1, 2, Some([0xee; 32]))
        .expect("authenticated wrong-predecessor control");
    let poisoned_verified = verify_control(&mut services.verifier, &poisoned);
    let poisoned_id = ControlTransferId::new(poisoned_verified.envelope_id());
    let dependent = services
        .authority
        .seal_chained_revocation_control([0x63; 32], 1, 3, Some(poisoned_verified.envelope_id()))
        .expect("dependent poisoned suffix");
    let dependent_verified = verify_control(&mut services.verifier, &dependent);
    let dependent_id = ControlTransferId::new(dependent_verified.envelope_id());
    {
        let store = Store::open_for_mission(&predecessor_file.0, services.authority_id)
            .expect("predecessor poison store");
        assert!(matches!(
            store
                .ingest_verified_control(&poisoned_verified, &poisoned)
                .expect("retain poisoned second"),
            ControlOutcome::Pending { .. }
        ));
        assert!(matches!(
            store
                .ingest_verified_control(&dependent_verified, &dependent)
                .expect("retain dependent third"),
            ControlOutcome::Pending { .. }
        ));
    }
    let store = Store::open_for_mission(&predecessor_file.0, services.authority_id)
        .expect("reopen predecessor poison");
    let ControlOutcome::Applied {
        activated,
        rejected,
        ..
    } = store
        .ingest_verified_control(&first_verified, &first)
        .expect("valid gap closer commits while poison is purged")
    else {
        panic!("valid first control must apply");
    };
    assert_eq!(
        activated
            .iter()
            .map(|control| control.transfer_id)
            .collect::<Vec<_>>(),
        vec![first_id]
    );
    assert_eq!(
        rejected,
        vec![
            RejectedControl {
                transfer_id: poisoned_id,
                signer: poisoned_verified.signer(),
                reason: ControlRejectionReason::PredecessorMismatch,
            },
            RejectedControl {
                transfer_id: dependent_id,
                signer: dependent_verified.signer(),
                reason: ControlRejectionReason::InvalidatedPredecessor(poisoned_id),
            },
        ]
    );
    assert_eq!(
        store.control_head().expect("stable head"),
        Some((1, first_id))
    );
    assert_eq!(
        store.control_stats().expect("purged accounting"),
        ControlStoreStats {
            controls: 1,
            applied: 1,
            pending: 0,
            total_sealed_bytes: first.len() as u64,
            publication_intent_bytes: 0,
            head_sequence: 1,
            revocations: 1,
            scope_epochs: 0,
            reservation_receipts: 0,
            scope_rekey_recipient_backfills_required: 0,
        }
    );
    assert!(
        store
            .get_control(poisoned_id)
            .expect("poison lookup")
            .is_none()
    );
    drop(store);
    Store::open_for_mission(&predecessor_file.0, services.authority_id)
        .expect("reopen audited predecessor cleanup");

    let rollback_file = TestFile::new("control-pending-effect-rollback");
    let mut rollback_services = control_services(0xa8);
    let subject = [0x64; 32];
    let newer = rollback_services
        .authority
        .seal_chained_revocation_control(subject, 2, 1, None)
        .expect("newer gap closer");
    let newer_verified = verify_control(&mut rollback_services.verifier, &newer);
    let newer_id = ControlTransferId::new(newer_verified.envelope_id());
    let rollback = rollback_services
        .authority
        .seal_chained_revocation_control(subject, 1, 2, Some(newer_verified.envelope_id()))
        .expect("rollback suffix");
    let rollback_verified = verify_control(&mut rollback_services.verifier, &rollback);
    let rollback_id = ControlTransferId::new(rollback_verified.envelope_id());
    {
        let store = Store::open_for_mission(&rollback_file.0, rollback_services.authority_id)
            .expect("rollback poison store");
        assert!(matches!(
            store
                .ingest_verified_control(&rollback_verified, &rollback)
                .expect("retain rollback pending"),
            ControlOutcome::Pending { .. }
        ));
    }
    let store = Store::open_for_mission(&rollback_file.0, rollback_services.authority_id)
        .expect("reopen rollback poison");
    let ControlOutcome::Applied {
        activated,
        rejected,
        ..
    } = store
        .ingest_verified_control(&newer_verified, &newer)
        .expect("newer revocation commits and purges rollback")
    else {
        panic!("newer revocation must apply");
    };
    assert_eq!(activated[0].transfer_id, newer_id);
    assert_eq!(
        rejected,
        vec![RejectedControl {
            transfer_id: rollback_id,
            signer: rollback_verified.signer(),
            reason: ControlRejectionReason::EffectRollback,
        }]
    );
    assert_eq!(store.control_stats().expect("rollback stats").pending, 0);
    assert_eq!(
        store.active_revocation(subject).expect("newer active"),
        Some((2, newer_id))
    );
    assert!(
        store
            .get_control(rollback_id)
            .expect("rollback lookup")
            .is_none()
    );
    drop(store);
    Store::open_for_mission(&rollback_file.0, rollback_services.authority_id)
        .expect("reopen audited rollback cleanup");
}

#[test]
fn rejected_sequence_fence_blocks_replayed_descendants_until_valid_alternate_applies() {
    let file = TestFile::new("control-rejected-sequence-fence");
    let mut services = control_services(0xa9);
    let rollback_subject = [0x71; 32];
    let first = services
        .authority
        .seal_chained_revocation_control(rollback_subject, 2, 1, None)
        .expect("newer first revocation");
    let first_verified = verify_control(&mut services.verifier, &first);
    let first_id = ControlTransferId::new(first_verified.envelope_id());
    let rejected = services
        .authority
        .seal_chained_revocation_control(rollback_subject, 1, 2, Some(first_verified.envelope_id()))
        .expect("authenticated rollback");
    let rejected_verified = verify_control(&mut services.verifier, &rejected);
    let rejected_id = ControlTransferId::new(rejected_verified.envelope_id());
    let descendant = services
        .authority
        .seal_chained_revocation_control([0x72; 32], 1, 3, Some(rejected_verified.envelope_id()))
        .expect("authenticated rejected descendant");
    let descendant_verified = verify_control(&mut services.verifier, &descendant);
    let descendant_id = ControlTransferId::new(descendant_verified.envelope_id());

    {
        let store = Store::open_for_mission(&file.0, services.authority_id).expect("store");
        store
            .ingest_verified_control(&first_verified, &first)
            .expect("apply first");
        assert!(matches!(
            store
                .ingest_verified_control(&descendant_verified, &descendant)
                .expect("retain out-of-order descendant"),
            ControlOutcome::Pending { transfer_id } if transfer_id == descendant_id
        ));
        let outcome = store
            .ingest_verified_control(&rejected_verified, &rejected)
            .expect("reject rollback and purge descendant");
        assert!(matches!(
            outcome,
            ControlOutcome::Rejected {
                transfer_id,
                reason: ControlRejectionReason::EffectRollback,
                ..
            } if transfer_id == rejected_id
        ));
        assert_eq!(store.control_stats().expect("purged stats").pending, 0);
    }

    let store = Store::open_for_mission(&file.0, services.authority_id)
        .expect("reopen with durable rejection fence");
    assert!(matches!(
        store
            .ingest_verified_control(&descendant_verified, &descendant)
            .expect("reject replayed descendant"),
        ControlOutcome::Rejected {
            transfer_id,
            reason: ControlRejectionReason::RejectedSequenceFence(2),
            ..
        } if transfer_id == descendant_id
    ));
    assert!(matches!(
        store
            .ingest_verified_control(&rejected_verified, &rejected)
            .expect("reject replayed bad link"),
        ControlOutcome::Rejected {
            transfer_id,
            reason: ControlRejectionReason::EffectRollback,
            ..
        } if transfer_id == rejected_id
    ));
    assert_eq!(
        store.control_stats().expect("replay-stable stats"),
        ControlStoreStats {
            controls: 1,
            applied: 1,
            pending: 0,
            total_sealed_bytes: first.len() as u64,
            publication_intent_bytes: 0,
            head_sequence: 1,
            revocations: 1,
            scope_epochs: 0,
            reservation_receipts: 0,
            scope_rekey_recipient_backfills_required: 0,
        }
    );

    let alternate = services
        .authority
        .seal_chained_revocation_control([0x73; 32], 1, 2, Some(first_verified.envelope_id()))
        .expect("valid alternate link");
    let alternate_verified = verify_control(&mut services.verifier, &alternate);
    let alternate_id = ControlTransferId::new(alternate_verified.envelope_id());
    assert!(matches!(
        store
            .ingest_verified_control(&alternate_verified, &alternate)
            .expect("valid alternate clears fence"),
        ControlOutcome::Applied { .. }
    ));
    let successor = services
        .authority
        .seal_chained_revocation_control([0x74; 32], 1, 3, Some(alternate_verified.envelope_id()))
        .expect("valid successor");
    let successor_verified = verify_control(&mut services.verifier, &successor);
    let successor_id = ControlTransferId::new(successor_verified.envelope_id());
    store
        .ingest_verified_control(&successor_verified, &successor)
        .expect("successor applies after fence clears");
    assert_eq!(
        store.control_head().expect("advanced head"),
        Some((3, successor_id))
    );
    assert_eq!(
        store
            .find_applied_control_effect(&StoredControlEffect::Revocation {
                subject: [0x73; 32],
                generation: 1,
            })
            .expect("alternate lookup"),
        Some(alternate_id)
    );
    drop(store);
    Store::open_for_mission(&file.0, services.authority_id)
        .expect("reopen after valid alternate cleared fence");
    assert_eq!(
        first_id,
        ControlTransferId::new(first_verified.envelope_id())
    );
}

#[test]
fn legacy_scope_epoch_is_historical_before_revocation_but_rejected_afterward() {
    let historical_file = TestFile::new("control-legacy-scope-before-revocation");
    let mut historical = control_services(0xaa);
    let legacy = historical
        .authority
        .seal_scope_epoch_control(&event_scope(), 1, 1, None)
        .expect("legacy scope epoch");
    let legacy_verified = verify_control(&mut historical.verifier, &legacy);
    let legacy_id = ControlTransferId::new(legacy_verified.envelope_id());
    let revocation = historical
        .authority
        .seal_chained_revocation_control([0x75; 32], 1, 2, Some(legacy_verified.envelope_id()))
        .expect("later revocation");
    let revocation_verified = verify_control(&mut historical.verifier, &revocation);
    {
        let store = Store::open_for_mission(&historical_file.0, historical.authority_id)
            .expect("historical store");
        store
            .ingest_verified_control(&legacy_verified, &legacy)
            .expect("pre-revocation legacy scope remains historical");
        store
            .ingest_verified_control(&revocation_verified, &revocation)
            .expect("later revocation applies");
        assert_eq!(
            store
                .active_scope_epoch(&event_scope())
                .expect("historical scope epoch"),
            Some((1, legacy_id))
        );
    }
    Store::open_for_mission(&historical_file.0, historical.authority_id)
        .expect("historical ordering reopens");

    let rejected_file = TestFile::new("control-legacy-scope-after-revocation");
    let mut rejected_services = control_services(0xab);
    let first = rejected_services
        .authority
        .seal_chained_revocation_control([0x76; 32], 1, 1, None)
        .expect("first revocation");
    let first_verified = verify_control(&mut rejected_services.verifier, &first);
    let legacy_after = rejected_services
        .authority
        .seal_scope_epoch_control(&event_scope(), 1, 2, Some(first_verified.envelope_id()))
        .expect("legacy post-revocation scope epoch");
    let legacy_after_verified = verify_control(&mut rejected_services.verifier, &legacy_after);
    let legacy_after_id = ControlTransferId::new(legacy_after_verified.envelope_id());
    let legacy_far = rejected_services
        .authority
        .seal_scope_epoch_control(&event_scope(), 1, 3, Some([0xee; 32]))
        .expect("out-of-order legacy post-revocation scope epoch");
    let legacy_far_verified = verify_control(&mut rejected_services.verifier, &legacy_far);
    let legacy_far_id = ControlTransferId::new(legacy_far_verified.envelope_id());
    let store = Store::open_for_mission(&rejected_file.0, rejected_services.authority_id)
        .expect("rejection store");
    store
        .ingest_verified_control(&first_verified, &first)
        .expect("apply first revocation");
    assert!(matches!(
        store
            .ingest_verified_control(&legacy_far_verified, &legacy_far)
            .expect("reject out-of-order legacy scope without recipient evidence"),
        ControlOutcome::Rejected {
            transfer_id,
            reason: ControlRejectionReason::LegacyRecipientSetUnavailable,
            ..
        } if transfer_id == legacy_far_id
    ));
    assert!(
        store
            .get_control(legacy_far_id)
            .expect("out-of-order legacy lookup")
            .is_none()
    );
    assert!(matches!(
        store
            .ingest_verified_control(&legacy_after_verified, &legacy_after)
            .expect("reject legacy scope without recipient evidence"),
        ControlOutcome::Rejected {
            transfer_id,
            reason: ControlRejectionReason::LegacyRecipientSetUnavailable,
            ..
        } if transfer_id == legacy_after_id
    ));
    assert!(
        store
            .active_scope_epoch(&event_scope())
            .expect("no unsafe scope activation")
            .is_none()
    );
    assert_eq!(store.control_stats().expect("rejection stats").controls, 1);
    drop(store);
    Store::open_for_mission(&rejected_file.0, rejected_services.authority_id)
        .expect("rejected legacy scope does not poison reopen");
}

#[test]
fn local_control_reservation_is_atomic_idempotent_and_cannot_survive_race_or_tamper() {
    let file = TestFile::new("control-local-reservation");
    let mut services = control_services(0xb2);
    let store = Store::open_for_mission(&file.0, services.authority_id).expect("store");
    let principal = services
        .authority
        .verified_control_principal()
        .expect("verified principal");
    let reservation = store.reserve_control(principal).expect("reserve first");
    let sealed = services
        .authority
        .seal_chained_revocation_control(
            [0x81; 32],
            1,
            reservation.sequence(),
            reservation.previous_control().map(|id| *id.as_bytes()),
        )
        .expect("seal reserved control");
    let verified = verify_control(&mut services.verifier, &sealed);
    let transfer_id = ControlTransferId::new(verified.envelope_id());
    assert!(matches!(
        store
            .commit_reserved_control(&reservation, &verified, &sealed)
            .expect("commit reserved control"),
        ControlOutcome::Applied { ref activated, .. }
            if activated.iter().map(|row| row.transfer_id).collect::<Vec<_>>() == vec![transfer_id]
    ));
    assert_eq!(
        store.control_stats().expect("stats").reservation_receipts,
        1
    );
    assert!(
        store
            .local_control_receipt_matches(transfer_id, principal)
            .expect("exact local receipt proof")
    );
    assert_eq!(
        store
            .find_applied_control_effect(&StoredControlEffect::Revocation {
                subject: [0x81; 32],
                generation: 1,
            })
            .expect("historical effect lookup"),
        Some(transfer_id)
    );
    assert!(matches!(
        store
            .commit_reserved_control(&reservation, &verified, &sealed)
            .expect("exact local replay"),
        ControlOutcome::Duplicate { transfer_id: id } if id == transfer_id
    ));

    let stale = store.reserve_control(principal).expect("stale reservation");
    let remote = services
        .authority
        .seal_chained_revocation_control(
            [0x82; 32],
            1,
            stale.sequence(),
            stale.previous_control().map(|id| *id.as_bytes()),
        )
        .expect("remote winner");
    let remote_verified = verify_control(&mut services.verifier, &remote);
    let remote_id = ControlTransferId::new(remote_verified.envelope_id());
    store
        .ingest_verified_control(&remote_verified, &remote)
        .expect("remote winner applies");
    assert!(
        !store
            .local_control_receipt_matches(remote_id, principal)
            .expect("remote input has no local receipt")
    );
    let loser = services
        .authority
        .seal_chained_revocation_control(
            [0x83; 32],
            1,
            stale.sequence(),
            stale.previous_control().map(|id| *id.as_bytes()),
        )
        .expect("stale loser");
    let loser_verified = verify_control(&mut services.verifier, &loser);
    assert!(matches!(
        store.commit_reserved_control(&stale, &loser_verified, &loser),
        Err(StoreError::ControlReservationChanged)
    ));
    assert_eq!(
        store
            .control_stats()
            .expect("stats after race")
            .reservation_receipts,
        1,
        "the rejected race cannot write a reservation receipt"
    );

    let mut tampered = remote.clone();
    *tampered.last_mut().expect("sealed control") ^= 1;
    assert!(matches!(
        store.ingest_verified_control(&remote_verified, &tampered),
        Err(StoreError::ControlVerification(_))
    ));

    let wrong = control_services(0xb3);
    let wrong_file = TestFile::new("control-wrong-authority");
    let wrong_store =
        Store::open_for_mission(&wrong_file.0, wrong.authority_id).expect("wrong store");
    assert!(matches!(
        wrong_store.ingest_verified_control(&remote_verified, &remote),
        Err(StoreError::MissionAuthorityMismatch { .. })
    ));
    assert_eq!(
        wrong_store.control_stats().expect("wrong stats").controls,
        0
    );
}

#[test]
fn revoked_signer_far_future_suffix_is_purged_and_recovery_survives_restart() {
    let file = TestFile::new("control-revoked-future");
    let mut provisioner = ReferenceProvisioner::from_seed([0xb4; 32]).expect("provisioner");
    let access =
        ProvisioningAccess::member(event_scope(), vec![1], vec![event_topic()]).expect("access");
    let old_bundle = provisioner
        .issue_control_authority(1, std::slice::from_ref(&access))
        .expect("old signer");
    let recovery_bundle = provisioner
        .issue_control_authority(2, std::slice::from_ref(&access))
        .expect("recovery signer");
    let verifier_bundle = provisioner.issue_node(3, &[access]).expect("verifier");
    let mut old = ReferenceEnvelopeSealer::open(old_bundle).expect("old signer service");
    let mut recovery = ReferenceEnvelopeSealer::open(recovery_bundle).expect("recovery service");
    let mut verifier = ReferenceEnvelopeSealer::open(verifier_bundle).expect("verifier service");
    let authority_id = recovery.mission_authority_id();
    let old_signer = old.identity();

    let first = recovery
        .seal_chained_revocation_control(old_signer, 1, 1, None)
        .expect("revoke old signer");
    let first_verified = verify_control(&mut verifier, &first);
    let first_id = ControlTransferId::new(first_verified.envelope_id());
    let valid_two = recovery
        .seal_chained_revocation_control([0x91; 32], 1, 2, Some(first_verified.envelope_id()))
        .expect("valid recovery link");
    let valid_two_verified = verify_control(&mut verifier, &valid_two);
    let valid_two_id = ControlTransferId::new(valid_two_verified.envelope_id());
    let poisoned = old
        .seal_chained_revocation_control([0x92; 32], 1, 1_000_000, Some([0xee; 32]))
        .expect("far-future poisoned link");
    let poisoned_verified = verify_control(&mut verifier, &poisoned);
    let poisoned_id = ControlTransferId::new(poisoned_verified.envelope_id());

    {
        let store = Store::open_for_mission(&file.0, authority_id).expect("store");
        assert!(matches!(
            store
                .ingest_verified_control(&poisoned_verified, &poisoned)
                .expect("retain poison pending"),
            ControlOutcome::Pending { .. }
        ));
        assert!(matches!(
            store
                .ingest_verified_control(&valid_two_verified, &valid_two)
                .expect("retain valid second pending"),
            ControlOutcome::Pending { .. }
        ));
    }
    let store = Store::open_for_mission(&file.0, authority_id).expect("restart with pending");
    let ControlOutcome::Applied {
        activated,
        rejected,
        ..
    } = store
        .ingest_verified_control(&first_verified, &first)
        .expect("commit revocation and recovery")
    else {
        panic!("revocation must activate recovery prefix");
    };
    assert_eq!(
        activated
            .iter()
            .map(|control| control.transfer_id)
            .collect::<Vec<_>>(),
        vec![first_id, valid_two_id]
    );
    assert_eq!(
        rejected,
        vec![RejectedControl {
            transfer_id: poisoned_id,
            signer: old_signer,
            reason: ControlRejectionReason::SignerRevoked(old_signer),
        }]
    );
    assert!(
        store
            .get_control(poisoned_id)
            .expect("poison query")
            .is_none()
    );
    assert!(
        store
            .is_control_principal_revoked(old_signer)
            .expect("old signer revocation")
    );
    assert_eq!(
        store
            .active_revocation(old_signer)
            .expect("active revocation source"),
        Some((1, first_id))
    );

    let rejected_three = old
        .seal_chained_revocation_control([0x93; 32], 1, 3, Some(valid_two_verified.envelope_id()))
        .expect("revoked signer candidate");
    let rejected_three_verified = verify_control(&mut verifier, &rejected_three);
    let outcome = store
        .ingest_verified_control(&rejected_three_verified, &rejected_three)
        .expect("attribute revoked input");
    assert!(matches!(outcome, ControlOutcome::Rejected { .. }));
    assert_eq!(
        outcome.rejected_input().map(|value| value.signer),
        Some(old_signer)
    );
    let old_principal = old
        .verified_control_principal()
        .expect("old cryptographic principal remains inspectable");
    assert!(matches!(
        store.reserve_control(old_principal),
        Err(StoreError::ControlSignerRevoked(node)) if node == old_signer
    ));
    assert_eq!(store.control_stats().expect("stats").controls, 2);
}

#[test]
fn control_fork_rollback_quota_and_forward_inverse_tamper_fail_atomically() {
    let file = TestFile::new("control-fork-rollback");
    let mut services = control_services(0xb5);
    let target = [0xa1; 32];
    let first = services
        .authority
        .seal_chained_revocation_control(target, 2, 1, None)
        .expect("first");
    let first_verified = verify_control(&mut services.verifier, &first);
    let first_id = ControlTransferId::new(first_verified.envelope_id());
    {
        let store = Store::open_for_mission(&file.0, services.authority_id).expect("store");
        store
            .ingest_verified_control(&first_verified, &first)
            .expect("apply first");
        let fork = services
            .authority
            .seal_chained_revocation_control([0xa2; 32], 1, 1, None)
            .expect("fork");
        let fork_verified = verify_control(&mut services.verifier, &fork);
        assert!(matches!(
            store.ingest_verified_control(&fork_verified, &fork),
            Err(StoreError::ControlFork)
        ));
        let wrong_predecessor = services
            .authority
            .seal_chained_revocation_control(target, 3, 2, Some([0xff; 32]))
            .expect("wrong predecessor candidate");
        let wrong_predecessor_verified = verify_control(&mut services.verifier, &wrong_predecessor);
        assert!(matches!(
            store
                .ingest_verified_control(&wrong_predecessor_verified, &wrong_predecessor)
                .expect("reject authenticated wrong predecessor"),
            ControlOutcome::Rejected {
                reason: ControlRejectionReason::PredecessorMismatch,
                ..
            }
        ));
        let rollback = services
            .authority
            .seal_chained_revocation_control(target, 1, 2, Some(first_verified.envelope_id()))
            .expect("rollback");
        let rollback_verified = verify_control(&mut services.verifier, &rollback);
        assert!(matches!(
            store
                .ingest_verified_control(&rollback_verified, &rollback)
                .expect("reject authenticated rollback"),
            ControlOutcome::Rejected {
                reason: ControlRejectionReason::EffectRollback,
                ..
            }
        ));
        assert_eq!(store.control_stats().expect("atomic stats").controls, 1);
        assert_eq!(store.control_head().expect("head"), Some((1, first_id)));
    }

    let database = Database::open(&file.0).expect("raw tamper open");
    let write = database.begin_write().expect("raw tamper write");
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("revocations")
        .remove(target.as_slice())
        .expect("remove inverse index");
    write.commit().expect("commit tamper");
    drop(database);
    assert!(matches!(
        Store::inspect_existing(&file.0),
        Err(StoreError::ControlInvariant(_))
    ));
    assert!(matches!(
        Store::open_for_mission(&file.0, services.authority_id),
        Err(StoreError::ControlInvariant(_))
    ));

    let quota_file = TestFile::new("control-aggregate-quota");
    let limits = StoreLimits::new(
        MAX_CONTROL_ITEMS + CUSTODY_EMERGENCY_ITEM_RESERVE + 1,
        u64::MAX,
    )
    .expect("limits");
    let quota = Store::open_with_limits_for_mission(&quota_file.0, limits, services.authority_id)
        .expect("quota store");
    quota
        .apply(item(0xf1), b"opaque")
        .expect("fill opaque quota");
    assert!(matches!(
        quota
            .ingest_verified_control(&first_verified, &first)
            .expect("control consumes the emergency reserve"),
        ControlOutcome::Applied { .. }
    ));
    assert_eq!(quota.control_stats().expect("quota stats").controls, 1);

    let reverse_file = TestFile::new("control-first-classified-ordinary-quota");
    let reverse =
        Store::open_with_limits_for_mission(&reverse_file.0, limits, services.authority_id)
            .expect("reverse quota store");
    assert!(matches!(
        reverse
            .ingest_verified_control(&first_verified, &first)
            .expect("control first"),
        ControlOutcome::Applied { .. }
    ));
    reverse
        .apply(item(0xf2), b"opaque")
        .expect("classified ordinary capacity is independent of admission order");
    assert_eq!(reverse.control_stats().expect("reverse stats").controls, 1);

    let byte_file = TestFile::new("control-byte-quota");
    let byte_limits =
        StoreLimits::new(10, (first.len() as u64).saturating_sub(1)).expect("byte limits");
    let byte_store =
        Store::open_with_limits_for_mission(&byte_file.0, byte_limits, services.authority_id)
            .expect("byte quota store");
    assert!(matches!(
        byte_store.ingest_verified_control(&first_verified, &first),
        Err(StoreError::PayloadByteLimitExceeded { .. })
    ));
    assert_eq!(byte_store.control_stats().expect("byte stats").controls, 0);

    let dedicated_file = TestFile::new("control-dedicated-quota");
    let dedicated =
        Store::open_for_mission(&dedicated_file.0, services.authority_id).expect("store");
    let prepared = PreparedControl::from_verified(&first_verified, &first).expect("prepared");
    {
        let write = dedicated
            .database
            .begin_write()
            .expect("item cap transaction");
        write
            .open_table(METADATA)
            .expect("metadata")
            .insert(CONTROL_ITEM_COUNT, MAX_CONTROL_ITEMS)
            .expect("stage item cap");
        assert!(matches!(
            insert_control(&write, &prepared, dedicated.limits(), 0),
            Err(StoreError::ControlItemLimitExceeded { .. })
        ));
        // Dropping this deliberately uncommitted transaction models an
        // admission failure: neither the synthetic counter nor a control
        // row may become durable.
    }
    assert_eq!(
        dedicated
            .control_stats()
            .expect("item cap rollback")
            .controls,
        0
    );
    {
        let write = dedicated
            .database
            .begin_write()
            .expect("byte cap transaction");
        write
            .open_table(METADATA)
            .expect("metadata")
            .insert(CONTROL_TOTAL_BYTES, MAX_CONTROL_BYTES)
            .expect("stage byte cap");
        assert!(matches!(
            insert_control(&write, &prepared, dedicated.limits(), 0),
            Err(StoreError::ControlByteLimitExceeded { .. })
        ));
    }
    assert_eq!(
        dedicated
            .control_stats()
            .expect("byte cap rollback")
            .controls,
        0
    );
}

#[test]
fn scope_epoch_rollback_is_rejected_without_changing_durable_effect_state() {
    let file = TestFile::new("control-scope-rollback");
    let mut services = control_services(0xb6);
    let recipients = vec![
        ScopeRekeyRecipient::member(services.authority.identity(), vec![event_topic()])
            .expect("authority recipient"),
        ScopeRekeyRecipient::member(services.verifier.identity(), vec![event_topic()])
            .expect("verifier recipient"),
    ];
    let (first, registry_generation) = services
        .authority
        .seal_chained_scope_rekey_control_from_registry(
            &services.registry,
            0,
            event_scope(),
            2,
            recipients.clone(),
            1,
            None,
        )
        .expect("scope epoch two");
    let first_verified = verify_control(&mut services.verifier, &first);
    let first_id = ControlTransferId::new(first_verified.envelope_id());
    let store = Store::open_for_mission(&file.0, services.authority_id).expect("store");
    store
        .ingest_verified_control(&first_verified, &first)
        .expect("apply scope epoch two");
    assert_eq!(
        store
            .active_scope_epoch(&event_scope())
            .expect("active epoch"),
        Some((2, first_id))
    );
    let remote_intent = ScopeRekeyPublicationIntent::new(
        services
            .authority
            .verified_control_principal()
            .expect("principal"),
        &services.registry,
        registry_generation,
        event_scope(),
        2,
        &recipients,
    )
    .expect("candidate retry intent");
    assert!(matches!(
        store.verify_scope_rekey_publication_intent(first_id, &remote_intent),
        Err(StoreError::ControlPublicationIntentUnknown { transfer_id })
            if transfer_id == first_id
    ));

    let (rollback, _) = services
        .authority
        .seal_chained_scope_rekey_control_from_registry(
            &services.registry,
            0,
            event_scope(),
            1,
            recipients,
            2,
            Some(first_verified.envelope_id()),
        )
        .expect("authenticated rollback candidate");
    let rollback_verified = verify_control(&mut services.verifier, &rollback);
    assert!(matches!(
        store
            .ingest_verified_control(&rollback_verified, &rollback)
            .expect("reject authenticated scope rollback"),
        ControlOutcome::Rejected {
            reason: ControlRejectionReason::EffectRollback,
            ..
        }
    ));
    assert_eq!(
        store
            .active_scope_epoch(&event_scope())
            .expect("stable epoch"),
        Some((2, first_id))
    );
    assert_eq!(store.control_stats().expect("stats").controls, 1);
}

#[test]
fn stale_revocation_policy_blocks_existing_operation_and_all_public_event_mutations() {
    let file = TestFile::new("event-policy-revocation");
    let mut services = control_services(0xc2);
    let store = Store::open_for_mission(&file.0, services.authority_id).expect("policy store");
    store
        .require_process_exclusive_lock()
        .expect("redb writer exclusion proof");
    let policy = store.control_policy_snapshot().expect("initial policy");
    let reservation = store
        .reserve_event_with_policy(
            &policy,
            services.authority.identity(),
            &event_topic(),
            &event_scope(),
        )
        .expect("policy-bound reservation");
    let payload = b"operation before policy change";
    let header = reservation
        .header(
            Priority::Immediate,
            b"policy-operation".to_vec(),
            None,
            payload.len() as u64,
            false,
            1,
        )
        .expect("reserved header");
    let sealed = services
        .authority
        .seal_event(&header, payload)
        .expect("seal local event");
    let event = content_event(&mut services.verifier, &sealed.bytes);
    let operation = EventOperationKey::new(b"policy/once".to_vec()).expect("operation key");
    let intent = event_publication_intent(&header, payload);
    let request =
        EventOperationRequest::new(&operation, &intent, payload, None).expect("operation request");
    assert!(matches!(
        store
            .commit_reserved_event_once_with_policy(
                &policy,
                &request,
                &reservation,
                &event,
                &sealed.bytes,
            )
            .expect("initial operation"),
        EventOnceOutcome::Inserted { .. }
    ));

    let unrelated = [0xe1; 32];
    let revoke = services
        .authority
        .seal_chained_revocation_control(unrelated, 1, 1, None)
        .expect("policy-changing revocation");
    let revoke_verified = verify_control(&mut services.verifier, &revoke);
    store
        .ingest_verified_control(&revoke_verified, &revoke)
        .expect("apply revocation");
    assert!(matches!(
        store.commit_reserved_event_once(&request, &reservation, &event, &sealed.bytes,),
        Err(StoreError::ControlPolicyChanged)
    ));
    assert!(matches!(
        store.transfer_inventory_with_policy(&policy),
        Err(StoreError::ControlPolicyChanged)
    ));
    assert_eq!(store.event_stats().expect("stable event stats").events, 1);

    let revoked_publisher = services.verifier.identity();
    let remote_payload = b"revoked publisher event";
    let remote_header = event_header(
        revoked_publisher,
        1,
        1,
        VersionVector::default(),
        b"revoked-source",
        remote_payload,
        None,
    );
    let remote = services
        .verifier
        .seal_event(&remote_header, remote_payload)
        .expect("seal before revocation");
    let remote_route = services
        .authority
        .verify_event(&remote.bytes)
        .expect("route verify remote");
    let remote_event = content_event(&mut services.authority, &remote.bytes);
    let revoke_publisher = services
        .authority
        .seal_chained_revocation_control(
            revoked_publisher,
            1,
            2,
            Some(revoke_verified.envelope_id()),
        )
        .expect("revoke publisher");
    let revoke_publisher_verified = verify_control(&mut services.verifier, &revoke_publisher);
    store
        .ingest_verified_control(&revoke_publisher_verified, &revoke_publisher)
        .expect("apply publisher revocation");
    let current = store
        .control_policy_snapshot()
        .expect("settled current policy");
    for result in [
        store.apply_verified_event(&remote_event, &remote.bytes),
        store.apply_verified_event_with_policy(&current, &remote_event, &remote.bytes),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::EventPublisherRevoked(node)) if node == revoked_publisher
        ));
    }
    for result in [
        store.cache_route_verified_event(&remote_route, &remote.bytes),
        store.cache_route_verified_event_with_policy(&current, &remote_route, &remote.bytes),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::EventPublisherRevoked(node)) if node == revoked_publisher
        ));
    }
    assert_eq!(store.event_stats().expect("no revoked mutation").events, 1);
    assert_eq!(
        store.event_stats().expect("no revoked cache").route_cached,
        0
    );
}

#[test]
fn stale_rekey_and_pending_policy_reject_event_bytes_indexes_and_operations_atomically() {
    let rekey_file = TestFile::new("event-policy-rekey");
    let mut services = control_services(0xc3);
    let store = Store::open_for_mission(&rekey_file.0, services.authority_id).expect("rekey store");
    let old_policy = store.control_policy_snapshot().expect("old policy");
    let payload = b"epoch-one event";
    let header = event_header(
        services.verifier.identity(),
        1,
        1,
        VersionVector::default(),
        b"old-epoch",
        payload,
        None,
    );
    let sealed = services
        .verifier
        .seal_event(&header, payload)
        .expect("seal epoch one");
    let route = services
        .authority
        .verify_event(&sealed.bytes)
        .expect("route verify");
    let event = content_event(&mut services.authority, &sealed.bytes);
    let recipients = vec![
        ScopeRekeyRecipient::member(services.authority.identity(), vec![event_topic()])
            .expect("authority recipient"),
        ScopeRekeyRecipient::member(services.verifier.identity(), vec![event_topic()])
            .expect("verifier recipient"),
    ];
    let (rekey, _) = services
        .authority
        .seal_chained_scope_rekey_control_from_registry(
            &services.registry,
            0,
            event_scope(),
            2,
            recipients,
            1,
            None,
        )
        .expect("seal rekey");
    let rekey_verified = verify_control(&mut services.verifier, &rekey);
    store
        .ingest_verified_control(&rekey_verified, &rekey)
        .expect("apply rekey");
    assert!(matches!(
        store.apply_verified_event_with_policy(&old_policy, &event, &sealed.bytes),
        Err(StoreError::ControlPolicyChanged)
    ));
    assert!(matches!(
        store.cache_route_verified_event_with_policy(&old_policy, &route, &sealed.bytes),
        Err(StoreError::ControlPolicyChanged)
    ));
    let current = store
        .control_policy_snapshot()
        .expect("current rekey policy");
    for result in [
        store.apply_verified_event(&event, &sealed.bytes),
        store.apply_verified_event_with_policy(&current, &event, &sealed.bytes),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::EventKeyEpochStale {
                current: 2,
                received: 1
            })
        ));
    }
    assert!(matches!(
        store.cache_route_verified_event(&route, &sealed.bytes),
        Err(StoreError::EventKeyEpochStale {
            current: 2,
            received: 1
        })
    ));
    assert_eq!(store.event_stats().expect("rekey atomic stats").events, 0);
    assert_eq!(
        store.event_stats().expect("rekey cache stats").route_cached,
        0
    );

    let pending_file = TestFile::new("event-policy-pending");
    let mut pending_services = control_services(0xc4);
    let pending_store = Store::open_for_mission(&pending_file.0, pending_services.authority_id)
        .expect("pending store");
    let pending_policy = pending_store
        .control_policy_snapshot()
        .expect("pre-pending policy");
    let reservation = pending_store
        .reserve_event_with_policy(
            &pending_policy,
            pending_services.authority.identity(),
            &event_topic(),
            &event_scope(),
        )
        .expect("pre-pending reservation");
    let local_payload = b"must not commit through pending control";
    let local_header = reservation
        .header(
            Priority::Immediate,
            b"pending-local".to_vec(),
            None,
            local_payload.len() as u64,
            false,
            1,
        )
        .expect("local header");
    let local = pending_services
        .authority
        .seal_event(&local_header, local_payload)
        .expect("local seal");
    let local_route = pending_services
        .verifier
        .verify_event(&local.bytes)
        .expect("local route capability");
    let local_event = content_event(&mut pending_services.verifier, &local.bytes);
    let operation = EventOperationKey::new(b"pending/once".to_vec()).expect("operation");
    let intent = event_publication_intent(&local_header, local_payload);
    let request = EventOperationRequest::new(&operation, &intent, local_payload, None)
        .expect("pending operation request");
    let pending_control = pending_services
        .authority
        .seal_chained_revocation_control([0xe2; 32], 1, 2, Some([0xe3; 32]))
        .expect("far pending control");
    let pending_verified = verify_control(&mut pending_services.verifier, &pending_control);
    assert!(matches!(
        pending_store
            .ingest_verified_control(&pending_verified, &pending_control)
            .expect("retain pending"),
        ControlOutcome::Pending { .. }
    ));
    assert!(matches!(
        pending_store.control_policy_snapshot(),
        Err(StoreError::ControlPolicyUnsettled { pending: 1 })
    ));
    assert!(matches!(
        pending_store.commit_reserved_event_once(
            &request,
            &reservation,
            &local_event,
            &local.bytes,
        ),
        Err(StoreError::ControlPolicyUnsettled { pending: 1 })
    ));
    for result in [
        pending_store.apply_verified_event(&local_event, &local.bytes),
        pending_store.apply_verified_event_with_policy(&pending_policy, &local_event, &local.bytes),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::ControlPolicyUnsettled { pending: 1 })
        ));
    }
    for result in [
        pending_store.cache_route_verified_event(&local_route, &local.bytes),
        pending_store.cache_route_verified_event_with_policy(
            &pending_policy,
            &local_route,
            &local.bytes,
        ),
    ] {
        assert!(matches!(
            result,
            Err(StoreError::ControlPolicyUnsettled { pending: 1 })
        ));
    }
    assert!(matches!(
        pending_store.get_transfer_with_policy(
            &pending_policy,
            EventTransferId::new(local_event.envelope_id()),
        ),
        Err(StoreError::ControlPolicyUnsettled { pending: 1 })
    ));
    assert!(matches!(
        pending_store.transfer_inventory_with_policy(&pending_policy),
        Err(StoreError::ControlPolicyUnsettled { pending: 1 })
    ));
    assert!(matches!(
        pending_store.events_after_with_policy(&pending_policy, 0, 0),
        Err(StoreError::ControlPolicyUnsettled { pending: 1 })
    ));
    assert!(
        pending_store
            .event_for_operation(&operation)
            .expect("operation state")
            .is_none()
    );
    assert_eq!(
        pending_store.event_stats().expect("pending stats").events,
        0
    );
    assert_eq!(
        pending_store
            .event_stats()
            .expect("pending cache stats")
            .route_cached,
        0
    );
}

#[test]
fn dropped_control_transaction_leaves_no_pending_effect_or_reservation_after_restart() {
    let file = TestFile::new("control-dropped-transaction");
    let mut services = control_services(0xb7);
    let sealed = services
        .authority
        .seal_chained_revocation_control([0xb7; 32], 1, 1, None)
        .expect("control");
    let verified = verify_control(&mut services.verifier, &sealed);
    let prepared = PreparedControl::from_verified(&verified, &sealed).expect("prepared");
    {
        let store = Store::open_for_mission(&file.0, services.authority_id).expect("store");
        let write = store.database.begin_write().expect("write");
        assert_eq!(
            insert_control(&write, &prepared, store.limits(), 0).expect("stage in transaction"),
            ControlInsert::Inserted
        );
        drop(write);
    }
    {
        let reopened =
            Store::open_for_mission(&file.0, services.authority_id).expect("reopen abort");
        assert_eq!(reopened.control_stats().expect("abort stats").controls, 0);
        assert!(
            reopened
                .control_inventory()
                .expect("abort inventory")
                .is_empty()
        );
        assert!(reopened.control_head().expect("abort head").is_none());
        reopened
            .ingest_verified_control(&verified, &sealed)
            .expect("real committed ingest");
    }
    let reopened = Store::open_for_mission(&file.0, services.authority_id).expect("reopen commit");
    assert_eq!(reopened.control_stats().expect("commit stats").applied, 1);
    assert!(
        reopened
            .is_control_principal_revoked([0xb7; 32])
            .expect("committed effect")
    );
}

#[test]
fn authority_revocation_purges_suffix_and_rejected_input_survives_other_activation() {
    let authority_file = TestFile::new("control-authority-revocation");
    let mut services = control_services(0xb8);
    let first = services
        .authority
        .seal_chained_revocation_control(services.authority_id, 1, 1, None)
        .expect("authority revocation");
    let first_verified = verify_control(&mut services.verifier, &first);
    let second = services
        .authority
        .seal_chained_revocation_control([0xb9; 32], 1, 2, Some(first_verified.envelope_id()))
        .expect("pending suffix");
    let second_verified = verify_control(&mut services.verifier, &second);
    let second_id = ControlTransferId::new(second_verified.envelope_id());
    let third = services
        .authority
        .seal_chained_revocation_control([0xba; 32], 1, 3, Some(second_verified.envelope_id()))
        .expect("dependent pending suffix");
    let third_verified = verify_control(&mut services.verifier, &third);
    let third_id = ControlTransferId::new(third_verified.envelope_id());
    let principal = services
        .authority
        .verified_control_principal()
        .expect("principal");
    let store = Store::open_for_mission(&authority_file.0, services.authority_id).expect("store");
    assert!(matches!(
        store
            .ingest_verified_control(&second_verified, &second)
            .expect("pending second"),
        ControlOutcome::Pending { .. }
    ));
    assert!(matches!(
        store
            .ingest_verified_control(&third_verified, &third)
            .expect("pending third"),
        ControlOutcome::Pending { .. }
    ));
    let ControlOutcome::Applied {
        activated,
        rejected,
        ..
    } = store
        .ingest_verified_control(&first_verified, &first)
        .expect("apply authority revocation")
    else {
        panic!("authority revocation must apply");
    };
    assert_eq!(activated.len(), 1);
    assert_eq!(
        rejected
            .iter()
            .map(|value| (value.transfer_id, value.reason))
            .collect::<Vec<_>>(),
        vec![
            (
                second_id,
                ControlRejectionReason::AuthorityRevoked(services.authority_id)
            ),
            (
                third_id,
                ControlRejectionReason::InvalidatedPredecessor(second_id)
            )
        ]
    );
    let directly_rejected = store
        .ingest_verified_control(&second_verified, &second)
        .expect("attribute post-revocation authority input");
    assert_eq!(
        directly_rejected.rejected_input(),
        Some(RejectedControl {
            transfer_id: second_id,
            signer: second_verified.signer(),
            reason: ControlRejectionReason::AuthorityRevoked(services.authority_id),
        })
    );
    assert!(matches!(
        store.reserve_control(principal),
        Err(StoreError::ControlAuthorityRevoked(authority))
            if authority == services.authority_id
    ));
    let member_payload = b"member traffic survives control-authority revocation";
    let member_header = event_header(
        services.verifier.identity(),
        1,
        1,
        VersionVector::default(),
        b"authority-revoked-member-event",
        member_payload,
        None,
    );
    let member_sealed = services
        .verifier
        .seal_event(&member_header, member_payload)
        .expect("seal nonrevoked member event");
    let member_event = content_event(&mut services.authority, &member_sealed.bytes);
    let authority_revoked_policy = store
        .control_policy_snapshot()
        .expect("authority-revoked settled policy");
    assert!(matches!(
        store
            .apply_verified_event_with_policy(
                &authority_revoked_policy,
                &member_event,
                &member_sealed.bytes,
            )
            .expect("nonrevoked Event remains accepted"),
        ApplyOutcome::Inserted { .. }
    ));

    let attribution_file = TestFile::new("control-rejected-attribution");
    let mut provisioner = ReferenceProvisioner::from_seed([0xba; 32]).expect("provisioner");
    let access =
        ProvisioningAccess::member(event_scope(), vec![1], vec![event_topic()]).expect("access");
    let old_bundle = provisioner
        .issue_control_authority(1, std::slice::from_ref(&access))
        .expect("old signer");
    let recovery_bundle = provisioner
        .issue_control_authority(2, std::slice::from_ref(&access))
        .expect("recovery signer");
    let verifier_bundle = provisioner.issue_node(3, &[access]).expect("verifier");
    let mut old = ReferenceEnvelopeSealer::open(old_bundle).expect("old");
    let mut recovery = ReferenceEnvelopeSealer::open(recovery_bundle).expect("recovery");
    let mut verifier = ReferenceEnvelopeSealer::open(verifier_bundle).expect("verifier");
    let old_signer = old.identity();
    let mission = recovery.mission_authority_id();
    let revoke = recovery
        .seal_chained_revocation_control(old_signer, 1, 1, None)
        .expect("revoke old");
    let revoke_verified = verify_control(&mut verifier, &revoke);
    let valid = recovery
        .seal_chained_revocation_control([0xbb; 32], 1, 2, Some(revoke_verified.envelope_id()))
        .expect("valid pending");
    let valid_verified = verify_control(&mut verifier, &valid);
    let valid_id = ControlTransferId::new(valid_verified.envelope_id());
    let rejected = old
        .seal_chained_revocation_control([0xbc; 32], 1, 3, Some(valid_verified.envelope_id()))
        .expect("rejected input");
    let rejected_verified = verify_control(&mut verifier, &rejected);
    let rejected_id = ControlTransferId::new(rejected_verified.envelope_id());
    let store = Store::open_for_mission(&attribution_file.0, mission).expect("store");
    store
        .ingest_verified_control(&revoke_verified, &revoke)
        .expect("apply signer revocation");
    let prepared = PreparedControl::from_verified(&valid_verified, &valid).expect("prepared");
    {
        let write = store.database.begin_write().expect("stage valid pending");
        assert_eq!(
            insert_control(&write, &prepared, store.limits(), 0).expect("insert pending"),
            ControlInsert::Inserted
        );
        write.commit().expect("commit pending only");
    }
    let outcome = store
        .ingest_verified_control(&rejected_verified, &rejected)
        .expect("rejected input also advances staged prefix");
    let ControlOutcome::Applied {
        activated,
        rejected,
        ..
    } = &outcome
    else {
        panic!("unrelated valid prefix must activate");
    };
    assert_eq!(
        activated
            .iter()
            .map(|value| value.transfer_id)
            .collect::<Vec<_>>(),
        vec![valid_id]
    );
    assert_eq!(
        rejected
            .iter()
            .map(|value| value.transfer_id)
            .collect::<Vec<_>>(),
        vec![rejected_id]
    );
    assert_eq!(
        outcome.rejected_input(),
        Some(RejectedControl {
            transfer_id: rejected_id,
            signer: old_signer,
            reason: ControlRejectionReason::SignerRevoked(old_signer),
        })
    );
    assert!(
        store
            .get_control(rejected_id)
            .expect("rejected query")
            .is_none()
    );
}

#[test]
fn control_read_only_and_reopen_audits_reject_partial_orphan_inflated_and_bad_receipt_state() {
    let base = TestFile::new("control-audit-base");
    let mut services = control_services(0xbd);
    let sealed = services
        .authority
        .seal_chained_revocation_control([0xbd; 32], 1, 1, None)
        .expect("control");
    let verified = verify_control(&mut services.verifier, &sealed);
    let transfer_id = ControlTransferId::new(verified.envelope_id());
    {
        let store = Store::open_for_mission(&base.0, services.authority_id).expect("store");
        store
            .ingest_verified_control(&verified, &sealed)
            .expect("apply control");
    }
    let reject = |file: &TestFile| {
        let before = std::fs::read(&file.0).expect("corrupted bytes");
        assert!(Store::inspect_existing(&file.0).is_err());
        assert_eq!(
            std::fs::read(&file.0).expect("read after inspection"),
            before,
            "strict inspection must remain read-only"
        );
        assert!(Store::open_for_mission(&file.0, services.authority_id).is_err());
    };

    let partial = TestFile::new("control-audit-partial");
    std::fs::copy(&base.0, &partial.0).expect("copy partial");
    {
        let database = Database::open(&partial.0).expect("partial database");
        let write = database.begin_write().expect("partial write");
        write
            .delete_table(CONTROL_PENDING)
            .expect("delete pending table");
        write.commit().expect("commit partial");
    }
    reject(&partial);

    let orphan = TestFile::new("control-audit-orphan");
    std::fs::copy(&base.0, &orphan.0).expect("copy orphan");
    {
        let database = Database::open(&orphan.0).expect("orphan database");
        let write = database.begin_write().expect("orphan write");
        write
            .open_table(CONTROL_SEQUENCE)
            .expect("sequence")
            .insert(99, [0xde; 32].as_slice())
            .expect("orphan sequence");
        write.commit().expect("commit orphan");
    }
    reject(&orphan);

    let inflated = TestFile::new("control-audit-head");
    std::fs::copy(&base.0, &inflated.0).expect("copy inflated");
    {
        let database = Database::open(&inflated.0).expect("inflated database");
        let write = database.begin_write().expect("inflated write");
        let encoded = encode_control_head(99, transfer_id);
        write
            .open_table(CONTROL_HEAD)
            .expect("head")
            .insert(CONTROL_HEAD_KEY, encoded.as_slice())
            .expect("inflate head");
        write.commit().expect("commit inflated head");
    }
    reject(&inflated);

    let bad_receipt = TestFile::new("control-audit-receipt");
    std::fs::copy(&base.0, &bad_receipt.0).expect("copy receipt");
    {
        let database = Database::open(&bad_receipt.0).expect("receipt database");
        let write = database.begin_write().expect("receipt write");
        let receipt = encode_control_reservation(&ControlReservation {
            authority: services.authority_id,
            signer: verified.signer(),
            previous_sequence: 0,
            sequence: 1,
            previous_control: None,
        });
        write
            .open_table(CONTROL_RESERVATIONS)
            .expect("reservations")
            .insert([0xdf; 32].as_slice(), receipt.as_slice())
            .expect("orphan receipt");
        write.commit().expect("commit receipt");
    }
    reject(&bad_receipt);

    let accounting = TestFile::new("control-audit-accounting");
    std::fs::copy(&base.0, &accounting.0).expect("copy accounting");
    write_metadata(&accounting.0, CONTROL_ITEM_COUNT, 99);
    reject(&accounting);

    let counters_without_schema = TestFile::new("control-audit-counters-without-schema");
    std::fs::copy(&base.0, &counters_without_schema.0).expect("copy counter orphan");
    {
        let database = Database::open(&counters_without_schema.0).expect("counter orphan database");
        let write = database.begin_write().expect("counter orphan write");
        write.delete_table(CONTROL_RECORDS).expect("records");
        write.delete_table(CONTROL_BYTES).expect("bytes");
        write.delete_table(CONTROL_SEQUENCE).expect("sequence");
        write.delete_table(CONTROL_PENDING).expect("pending");
        write.delete_table(CONTROL_APPLIED).expect("applied");
        write
            .delete_table(CONTROL_REVOCATIONS)
            .expect("revocations");
        write
            .delete_table(CONTROL_SCOPE_EPOCHS)
            .expect("scope epochs");
        write
            .delete_table(CONTROL_RESERVATIONS)
            .expect("reservations");
        write
            .delete_table(CONTROL_PUBLICATION_INTENTS)
            .expect("publication intents");
        write.delete_table(CONTROL_HEAD).expect("head");
        write.commit().expect("commit orphan counters");
    }
    reject(&counters_without_schema);
}
