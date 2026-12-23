use super::*;

fn downgrade_scope_rekey_recipient_metadata(store: &Store, transfer_id: ControlTransferId) {
    let write = store
        .database
        .begin_write()
        .expect("legacy downgrade write");
    let encoded = write
        .open_table(CONTROL_RECORDS)
        .expect("control records")
        .get(transfer_id.as_bytes().as_slice())
        .expect("read control row")
        .expect("retained control row")
        .value()
        .to_vec();
    let record = decode_control_record(&encoded).expect("decode current control row");
    let recipients = record
        .scope_rekey_recipients
        .as_ref()
        .expect("fresh rekey recipient metadata");
    let suffix_len = 1 + 2 + 32 * recipients.len();
    let mut legacy = encoded[..encoded.len() - suffix_len].to_vec();
    legacy[0] = LEGACY_CONTROL_METADATA_VERSION;
    write
        .open_table(CONTROL_RECORDS)
        .expect("control records")
        .insert(transfer_id.as_bytes().as_slice(), legacy.as_slice())
        .expect("write legacy control row");
    write.commit().expect("commit legacy downgrade");
}

#[test]
fn local_scope_rekey_intent_is_crash_idempotent_and_rejects_changed_retry_inputs() {
    let file = TestFile::new("control-rekey-intent");
    let mut services = control_services(0xc1);
    let principal = services
        .authority
        .verified_control_principal()
        .expect("control principal");
    let recipients = vec![
        ScopeRekeyRecipient::member(services.verifier.identity(), vec![event_topic()])
            .expect("verifier recipient"),
        ScopeRekeyRecipient::member(services.authority.identity(), vec![event_topic()])
            .expect("authority recipient"),
    ];
    let reservation = {
        let store = Store::open_for_mission(&file.0, services.authority_id).expect("intent store");
        store.reserve_control(principal).expect("reserve rekey")
    };
    let plan = services
        .authority
        .plan_scope_rekey_control_from_registry(
            &services.registry,
            0,
            event_scope(),
            2,
            recipients.clone(),
        )
        .expect("plan rekey");
    let registry_generation = plan.registry_generation();
    let (sealed, publication) = services
        .authority
        .seal_chained_scope_rekey_control_for_publication(
            &plan,
            reservation.sequence(),
            reservation.previous_control().map(|id| *id.as_bytes()),
        )
        .expect("seal rekey");
    let verified = verify_control(&mut services.verifier, &sealed);
    let transfer_id = ControlTransferId::new(verified.envelope_id());
    let intent = ScopeRekeyPublicationIntent::new(
        principal,
        &services.registry,
        registry_generation,
        event_scope(),
        2,
        &recipients,
    )
    .expect("canonical intent");

    {
        let store = Store::open_for_mission(&file.0, services.authority_id).expect("commit store");
        assert!(matches!(
            store.commit_reserved_control(&reservation, &verified, &sealed),
            Err(StoreError::MissingControlPublicationIntent)
        ));
        assert_eq!(store.control_stats().expect("unmutated stats").controls, 0);
        assert!(matches!(
            store
                .commit_reserved_scope_rekey_control(
                    &reservation,
                    &verified,
                    &sealed,
                    &publication,
                    &intent,
                )
                .expect("commit with intent"),
            ControlOutcome::Applied { .. }
        ));
        store
            .verify_scope_rekey_publication_intent(transfer_id, &intent)
            .expect("exact committed intent");
        store
            .verify_scope_rekey_publication_request(
                transfer_id,
                principal,
                &services.registry,
                event_scope(),
                2,
                &recipients,
            )
            .expect("exact request uses committed registry generation");
        let mut expected_nodes = recipients
            .iter()
            .map(ScopeRekeyRecipient::node)
            .collect::<Vec<_>>();
        expected_nodes.sort_unstable();
        assert_eq!(
            store
                .get_control(transfer_id)
                .expect("stored rekey")
                .expect("rekey row")
                .scope_rekey_recipients,
            Some(expected_nodes)
        );
    }

    let reopened = Store::open_for_mission(&file.0, services.authority_id).expect("crash reopen");
    assert!(matches!(
        reopened
            .commit_reserved_scope_rekey_control(
                &reservation,
                &verified,
                &sealed,
                &publication,
                &intent,
            )
            .expect("exact retry after lost response"),
        ControlOutcome::Duplicate { transfer_id: id } if id == transfer_id
    ));
    let mut reordered = recipients.clone();
    reordered.reverse();
    let reordered_intent = ScopeRekeyPublicationIntent::new(
        principal,
        &services.registry,
        registry_generation,
        event_scope(),
        2,
        &reordered,
    )
    .expect("reordered equivalent intent");
    assert_eq!(reordered_intent, intent);
    reopened
        .verify_scope_rekey_publication_intent(transfer_id, &reordered_intent)
        .expect("reordered intent remains exact");
    reopened
        .verify_scope_rekey_publication_request(
            transfer_id,
            principal,
            &services.registry,
            event_scope(),
            2,
            &reordered,
        )
        .expect("reordered request remains exact without provider authentication");

    let recipient = services.verifier.identity();
    let later_revocation = services
        .authority
        .seal_chained_revocation_control(recipient, 1, 2, Some(verified.envelope_id()))
        .expect("seal later recipient revocation");
    let later_revocation_verified = verify_control(&mut services.verifier, &later_revocation);
    assert!(matches!(
        reopened
            .ingest_verified_control(&later_revocation_verified, &later_revocation)
            .expect("apply later recipient revocation"),
        ControlOutcome::Applied { .. }
    ));
    assert!(matches!(
        reopened
            .commit_reserved_scope_rekey_control(
                &reservation,
                &verified,
                &sealed,
                &publication,
                &intent,
            )
            .expect("historical exact commit retry after recipient revocation"),
        ControlOutcome::Duplicate { transfer_id: id } if id == transfer_id
    ));

    let changed_recipients = vec![
        ScopeRekeyRecipient::route_only(services.verifier.identity()),
        ScopeRekeyRecipient::member(services.authority.identity(), vec![event_topic()])
            .expect("authority recipient"),
    ];
    let changed_recipient_intent = ScopeRekeyPublicationIntent::new(
        principal,
        &services.registry,
        registry_generation,
        event_scope(),
        2,
        &changed_recipients,
    )
    .expect("changed recipient intent");
    assert!(matches!(
        reopened.verify_scope_rekey_publication_intent(
            transfer_id,
            &changed_recipient_intent
        ),
        Err(StoreError::ControlPublicationIntentConflict { transfer_id: id })
            if id == transfer_id
    ));
    assert!(matches!(
        reopened.verify_scope_rekey_publication_request(
            transfer_id,
            principal,
            &services.registry,
            event_scope(),
            2,
            &changed_recipients,
        ),
        Err(StoreError::ControlPublicationIntentConflict { transfer_id: id })
            if id == transfer_id
    ));
    assert!(matches!(
        reopened.commit_reserved_scope_rekey_control(
            &reservation,
            &verified,
            &sealed,
            &publication,
            &changed_recipient_intent,
        ),
        Err(StoreError::InvalidControlPublicationIntent)
    ));

    let mut changed_registry = services.registry.clone();
    *changed_registry.last_mut().expect("registry byte") ^= 1;
    let changed_registry_intent = ScopeRekeyPublicationIntent::new(
        principal,
        &changed_registry,
        registry_generation,
        event_scope(),
        2,
        &recipients,
    )
    .expect("changed registry identity");
    assert!(matches!(
        reopened
            .verify_scope_rekey_publication_intent(transfer_id, &changed_registry_intent),
        Err(StoreError::ControlPublicationIntentConflict { transfer_id: id })
            if id == transfer_id
    ));
    assert!(matches!(
        reopened.verify_scope_rekey_publication_request(
            transfer_id,
            principal,
            &changed_registry,
            event_scope(),
            2,
            &recipients,
        ),
        Err(StoreError::ControlPublicationIntentConflict { transfer_id: id })
            if id == transfer_id
    ));
    assert_eq!(reopened.control_stats().expect("stable stats").controls, 2);
    drop(reopened);

    {
        let database = Database::open(&file.0).expect("raw intent store");
        let write = database.begin_write().expect("intent tamper transaction");
        write
            .open_table(CONTROL_PUBLICATION_INTENTS)
            .expect("intent table")
            .remove(transfer_id.as_bytes().as_slice())
            .expect("remove intent");
        write.commit().expect("commit intent tamper");
    }
    assert!(matches!(
        Store::inspect_existing(&file.0),
        Err(StoreError::ControlInvariant(_))
    ));
    assert!(matches!(
        Store::open_for_mission(&file.0, services.authority_id),
        Err(StoreError::ControlInvariant(_))
    ));
}

#[test]
fn scope_rekey_recipient_revocation_purges_pending_and_closes_local_commit_race() {
    let pending_file = TestFile::new("control-rekey-recipient-pending-revocation");
    let mut pending_services = control_services(0xc5);
    let revoked_recipient = pending_services.verifier.identity();
    let recipients = vec![
        ScopeRekeyRecipient::route_only(pending_services.authority.identity()),
        ScopeRekeyRecipient::content_only(revoked_recipient, vec![event_topic()])
            .expect("content-only recipient"),
    ];
    let revocation = pending_services
        .authority
        .seal_chained_revocation_control(revoked_recipient, 1, 1, None)
        .expect("recipient revocation");
    let revocation_verified = verify_control(&mut pending_services.verifier, &revocation);
    let revocation_id = ControlTransferId::new(revocation_verified.envelope_id());
    let plan = pending_services
        .authority
        .plan_scope_rekey_control_from_registry(
            &pending_services.registry,
            0,
            event_scope(),
            2,
            recipients.clone(),
        )
        .expect("plan pending rekey");
    let rekey = pending_services
        .authority
        .seal_chained_scope_rekey_control(&plan, 2, Some(revocation_verified.envelope_id()))
        .expect("seal pending rekey");
    let rekey_verified = verify_control(&mut pending_services.verifier, &rekey);
    let rekey_id = ControlTransferId::new(rekey_verified.envelope_id());
    let expected_nodes = plan.recipient_nodes().collect::<Vec<_>>();
    let pending_store =
        Store::open_for_mission(&pending_file.0, pending_services.authority_id).expect("store");
    assert!(matches!(
        pending_store
            .ingest_verified_control(&rekey_verified, &rekey)
            .expect("retain pre-revocation rekey"),
        ControlOutcome::Pending { transfer_id } if transfer_id == rekey_id
    ));
    assert_eq!(
        pending_store
            .get_control(rekey_id)
            .expect("pending lookup")
            .expect("pending row")
            .scope_rekey_recipients,
        Some(expected_nodes)
    );
    let ControlOutcome::Applied {
        activated,
        rejected,
        ..
    } = pending_store
        .ingest_verified_control(&revocation_verified, &revocation)
        .expect("activate recipient revocation")
    else {
        panic!("revocation must apply and reject the pending rekey");
    };
    assert_eq!(
        activated
            .iter()
            .map(|control| control.transfer_id)
            .collect::<Vec<_>>(),
        vec![revocation_id]
    );
    assert_eq!(
        rejected,
        vec![RejectedControl {
            transfer_id: rekey_id,
            signer: pending_services.authority.identity(),
            reason: ControlRejectionReason::ScopeRekeyRecipientRevoked(revoked_recipient),
        }]
    );
    assert!(
        pending_store
            .get_control(rekey_id)
            .expect("purged lookup")
            .is_none()
    );
    assert_eq!(
        pending_store.control_head().expect("revocation head"),
        Some((1, revocation_id))
    );
    assert_eq!(
        pending_store
            .control_stats()
            .expect("purged stats")
            .controls,
        1
    );

    let race_file = TestFile::new("control-rekey-recipient-commit-race");
    let mut race_services = control_services(0xc6);
    let race_recipient = race_services.verifier.identity();
    let race_recipients = vec![
        ScopeRekeyRecipient::route_only(race_services.authority.identity()),
        ScopeRekeyRecipient::content_only(race_recipient, vec![event_topic()])
            .expect("race content-only recipient"),
    ];
    let principal = race_services
        .authority
        .verified_control_principal()
        .expect("control principal");
    let race_store =
        Store::open_for_mission(&race_file.0, race_services.authority_id).expect("race store");
    let reservation = race_store
        .reserve_control(principal)
        .expect("reserve before race");
    let foreign_services = control_services(0xcb);
    let foreign_plan = foreign_services
        .authority
        .plan_scope_rekey_control_from_registry(
            &foreign_services.registry,
            0,
            event_scope(),
            2,
            vec![
                ScopeRekeyRecipient::member(
                    foreign_services.verifier.identity(),
                    vec![event_topic()],
                )
                .expect("foreign recipient"),
            ],
        )
        .expect("foreign registry plan");
    assert!(
        race_services
            .authority
            .seal_chained_scope_rekey_control_for_publication(
                &foreign_plan,
                reservation.sequence(),
                reservation.previous_control().map(|id| *id.as_bytes()),
            )
            .is_err()
    );
    assert_eq!(
        race_store
            .control_stats()
            .expect("foreign plan rejection stats"),
        ControlStoreStats::default()
    );
    assert_eq!(
        race_store
            .control_head()
            .expect("foreign plan rejection head"),
        None
    );
    let race_plan = race_services
        .authority
        .plan_scope_rekey_control_from_registry(
            &race_services.registry,
            0,
            event_scope(),
            2,
            race_recipients.clone(),
        )
        .expect("plan race rekey");
    let (race_rekey, race_publication) = race_services
        .authority
        .seal_chained_scope_rekey_control_for_publication(
            &race_plan,
            reservation.sequence(),
            reservation.previous_control().map(|id| *id.as_bytes()),
        )
        .expect("seal race rekey");
    let race_verified = verify_control(&mut race_services.verifier, &race_rekey);
    let race_rekey_id = ControlTransferId::new(race_verified.envelope_id());
    let intent = ScopeRekeyPublicationIntent::new(
        principal,
        &race_services.registry,
        race_plan.registry_generation(),
        event_scope(),
        2,
        &race_recipients,
    )
    .expect("race intent");
    let wrong_recipient_intent = ScopeRekeyPublicationIntent::new(
        principal,
        &race_services.registry,
        race_plan.registry_generation(),
        event_scope(),
        2,
        &[ScopeRekeyRecipient::route_only(
            race_services.authority.identity(),
        )],
    )
    .expect("wrong recipient intent");
    assert!(matches!(
        race_store.commit_reserved_scope_rekey_control(
            &reservation,
            &race_verified,
            &race_rekey,
            &race_publication,
            &wrong_recipient_intent,
        ),
        Err(StoreError::InvalidControlPublicationIntent)
    ));
    assert_eq!(
        race_store
            .control_stats()
            .expect("binding rollback")
            .controls,
        0
    );

    let changed_route_intent = ScopeRekeyPublicationIntent::new(
        principal,
        &race_services.registry,
        race_plan.registry_generation(),
        event_scope(),
        2,
        &[
            ScopeRekeyRecipient::route_only(race_services.authority.identity()),
            ScopeRekeyRecipient::member(race_recipient, vec![event_topic()])
                .expect("changed route recipient"),
        ],
    )
    .expect("same-node changed-route intent");
    let changed_topic_intent = ScopeRekeyPublicationIntent::new(
        principal,
        &race_services.registry,
        race_plan.registry_generation(),
        event_scope(),
        2,
        &[
            ScopeRekeyRecipient::route_only(race_services.authority.identity()),
            ScopeRekeyRecipient::content_only(race_recipient, vec![reaction_topic()])
                .expect("changed topic recipient"),
        ],
    )
    .expect("same-node changed-topic intent");
    let mut changed_registry = race_services.registry.clone();
    *changed_registry.last_mut().expect("registry byte") ^= 1;
    let changed_registry_intent = ScopeRekeyPublicationIntent::new(
        principal,
        &changed_registry,
        race_plan.registry_generation(),
        event_scope(),
        2,
        &race_recipients,
    )
    .expect("changed registry intent");
    let before_mismatches = race_store.control_stats().expect("pre-mismatch stats");
    for mismatched_intent in [
        &changed_route_intent,
        &changed_topic_intent,
        &changed_registry_intent,
    ] {
        assert!(matches!(
            race_store.commit_reserved_scope_rekey_control(
                &reservation,
                &race_verified,
                &race_rekey,
                &race_publication,
                mismatched_intent,
            ),
            Err(StoreError::InvalidControlPublicationIntent)
        ));
        assert_eq!(
            race_store.control_stats().expect("atomic mismatch stats"),
            before_mismatches
        );
    }

    let (other_rekey, _other_publication) = race_services
        .authority
        .seal_chained_scope_rekey_control_for_publication(
            &race_plan,
            reservation.sequence(),
            reservation.previous_control().map(|id| *id.as_bytes()),
        )
        .expect("seal distinct exact output");
    let other_verified = verify_control(&mut race_services.verifier, &other_rekey);
    assert!(matches!(
        race_store.commit_reserved_scope_rekey_control(
            &reservation,
            &other_verified,
            &other_rekey,
            &race_publication,
            &intent,
        ),
        Err(StoreError::InvalidControlPublicationIntent)
    ));
    assert_eq!(
        race_store
            .control_stats()
            .expect("exact-envelope mismatch stats"),
        before_mismatches
    );
    assert_eq!(race_store.control_head().expect("mismatch head"), None);
    assert!(
        race_store
            .get_control(race_rekey_id)
            .expect("mismatch original lookup")
            .is_none()
    );
    assert!(
        race_store
            .get_control(ControlTransferId::new(other_verified.envelope_id()))
            .expect("mismatch alternate lookup")
            .is_none()
    );

    let prepared = PreparedControl::from_verified(&race_verified, &race_rekey)
        .expect("prepared recipient-bearing rekey");
    let mut legacy_without_recipients = prepared.encoded.clone();
    legacy_without_recipients[0] = LEGACY_CONTROL_METADATA_VERSION;
    legacy_without_recipients.truncate(
        legacy_without_recipients.len() - (1 + 2 + 32 * race_plan.recipient_nodes().len()),
    );
    let legacy_record =
        decode_control_record(&legacy_without_recipients).expect("decode legacy scope row");
    assert!(!legacy_record.scope_rekey_recipient_metadata_authenticated);
    assert_eq!(legacy_record.scope_rekey_recipients, None);

    let raced_revocation = race_services
        .authority
        .seal_chained_revocation_control(race_recipient, 1, 1, None)
        .expect("racing revocation");
    let raced_revocation_verified = verify_control(&mut race_services.verifier, &raced_revocation);
    let raced_revocation_id = ControlTransferId::new(raced_revocation_verified.envelope_id());
    race_store
        .ingest_verified_control(&raced_revocation_verified, &raced_revocation)
        .expect("commit racing revocation");
    assert!(matches!(
        race_store.ensure_scope_rekey_recipients_active(
            &race_plan.recipient_nodes().collect::<Vec<_>>()
        ),
        Err(StoreError::ControlRecipientRevoked(node)) if node == race_recipient
    ));
    let stable_stats = race_store.control_stats().expect("pre-rejection stats");
    assert!(matches!(
        race_store.commit_reserved_scope_rekey_control(
            &reservation,
            &race_verified,
            &race_rekey,
            &race_publication,
            &intent,
        ),
        Err(StoreError::ControlRecipientRevoked(node)) if node == race_recipient
    ));
    assert_eq!(
        race_store.control_stats().expect("atomic rejection stats"),
        stable_stats
    );
    assert_eq!(
        race_store.control_head().expect("unchanged race head"),
        Some((1, raced_revocation_id))
    );
    assert!(
        race_store
            .get_control(race_rekey_id)
            .expect("race lookup")
            .is_none()
    );
}

#[test]
fn legacy_applied_and_pending_rekeys_require_authenticated_backfill_before_mutation() {
    let file = TestFile::new("control-legacy-rekey-recipient-backfill");
    let mut services = control_services(0xc7);
    let principal = services
        .authority
        .verified_control_principal()
        .expect("control principal");
    let recipients = vec![
        ScopeRekeyRecipient::route_only(services.authority.identity()),
        ScopeRekeyRecipient::content_only(services.verifier.identity(), vec![event_topic()])
            .expect("content-only recipient"),
    ];
    let store = Store::open_for_mission(&file.0, services.authority_id).expect("store");
    let reservation = store
        .reserve_control(principal)
        .expect("reserve applied rekey");
    let applied_plan = services
        .authority
        .plan_scope_rekey_control_from_registry(
            &services.registry,
            0,
            event_scope(),
            2,
            recipients.clone(),
        )
        .expect("plan applied rekey");
    let (applied, applied_publication) = services
        .authority
        .seal_chained_scope_rekey_control_for_publication(
            &applied_plan,
            reservation.sequence(),
            reservation.previous_control().map(|id| *id.as_bytes()),
        )
        .expect("seal applied rekey");
    let applied_verified = verify_control(&mut services.verifier, &applied);
    let applied_id = ControlTransferId::new(applied_verified.envelope_id());
    let intent = ScopeRekeyPublicationIntent::new(
        principal,
        &services.registry,
        applied_plan.registry_generation(),
        event_scope(),
        2,
        &recipients,
    )
    .expect("applied intent");
    assert!(matches!(
        store
            .commit_reserved_scope_rekey_control(
                &reservation,
                &applied_verified,
                &applied,
                &applied_publication,
                &intent,
            )
            .expect("commit applied rekey"),
        ControlOutcome::Applied { .. }
    ));

    let pending_plan = services
        .authority
        .plan_scope_rekey_control_from_registry(
            &services.registry,
            0,
            event_scope(),
            3,
            recipients.clone(),
        )
        .expect("plan pending rekey");
    let pending = services
        .authority
        .seal_chained_scope_rekey_control(&pending_plan, 3, Some(applied_verified.envelope_id()))
        .expect("seal pending rekey");
    let pending_verified = verify_control(&mut services.verifier, &pending);
    let pending_id = ControlTransferId::new(pending_verified.envelope_id());
    assert!(matches!(
        store
            .ingest_verified_control(&pending_verified, &pending)
            .expect("retain pending rekey"),
        ControlOutcome::Pending { transfer_id } if transfer_id == pending_id
    ));
    let dependent_plan = services
        .authority
        .plan_scope_rekey_control_from_registry(
            &services.registry,
            0,
            event_scope(),
            4,
            recipients.clone(),
        )
        .expect("plan dependent pending rekey");
    let dependent = services
        .authority
        .seal_chained_scope_rekey_control(&dependent_plan, 4, Some(pending_verified.envelope_id()))
        .expect("seal dependent pending rekey");
    let dependent_verified = verify_control(&mut services.verifier, &dependent);
    let dependent_id = ControlTransferId::new(dependent_verified.envelope_id());
    assert!(matches!(
        store
            .ingest_verified_control(&dependent_verified, &dependent)
            .expect("retain dependent pending rekey"),
        ControlOutcome::Pending { transfer_id } if transfer_id == dependent_id
    ));
    downgrade_scope_rekey_recipient_metadata(&store, applied_id);
    downgrade_scope_rekey_recipient_metadata(&store, pending_id);
    downgrade_scope_rekey_recipient_metadata(&store, dependent_id);
    drop(store);

    assert_eq!(
        Store::inspect_existing(&file.0)
            .expect("read-only legacy inspection")
            .control_stats
            .scope_rekey_recipient_backfills_required,
        3
    );
    let reopened = Store::open_for_mission(&file.0, services.authority_id)
        .expect("legacy applied and pending rows reopen for bounded migration");
    assert_eq!(
        reopened
            .control_stats()
            .expect("legacy control stats")
            .scope_rekey_recipient_backfills_required,
        3
    );
    assert!(matches!(
        reopened.reserve_control(principal),
        Err(StoreError::ControlRecipientMetadataMigrationRequired { remaining: 3 })
    ));
    let gap_closer = services
        .authority
        .seal_chained_revocation_control([0xc7; 32], 1, 2, Some(applied_verified.envelope_id()))
        .expect("seal migration-gated ingest");
    let gap_closer_verified = verify_control(&mut services.verifier, &gap_closer);
    let gated_stats = reopened.control_stats().expect("pre-ingest legacy stats");
    assert!(matches!(
        reopened.ingest_verified_control(&gap_closer_verified, &gap_closer),
        Err(StoreError::ControlRecipientMetadataMigrationRequired { remaining: 3 })
    ));
    assert_eq!(
        reopened.control_stats().expect("gated ingest is atomic"),
        gated_stats
    );
    assert!(matches!(
        reopened.verify_scope_rekey_publication_request(
            applied_id,
            principal,
            &services.registry,
            event_scope(),
            2,
            &recipients,
        ),
        Err(StoreError::ControlRecipientMetadataMigrationRequired { remaining: 3 })
    ));

    let backfills = reopened
        .scope_rekey_recipient_backfill_controls()
        .expect("bounded backfill rows");
    assert_eq!(
        backfills
            .iter()
            .map(|control| (control.sequence, control.transfer_id))
            .collect::<Vec<_>>(),
        vec![(1, applied_id), (3, pending_id), (4, dependent_id)]
    );
    assert!(backfills.iter().all(|control| {
        !control.scope_rekey_recipient_metadata_authenticated
            && control.scope_rekey_recipients.is_none()
    }));
    let verified_backfills = backfills
        .iter()
        .map(|stored| {
            services
                .verifier
                .verify_control(&stored.sealed)
                .expect("freshly authenticate legacy exact bytes")
        })
        .collect::<Vec<_>>();
    reopened
        .backfill_scope_rekey_recipients(&verified_backfills[0], &backfills[0].sealed)
        .expect("simulate one committed pre-batch migration row");
    drop(reopened);

    let reopened = Store::open_for_mission(&file.0, services.authority_id)
        .expect("reopen interrupted mixed-version migration");
    assert_eq!(
        reopened
            .control_stats()
            .expect("mixed-version migration stats")
            .scope_rekey_recipient_backfills_required,
        2
    );
    let authenticated_backfills = verified_backfills
        .iter()
        .zip(&backfills)
        .map(|(verified, stored)| (verified, stored.sealed.as_slice()))
        .collect::<Vec<_>>();
    reopened
        .backfill_scope_rekey_recipients_batch(&authenticated_backfills)
        .expect("one transaction migrates the remaining mixed-version batch");
    assert_eq!(
        reopened
            .control_stats()
            .expect("migrated stats")
            .scope_rekey_recipient_backfills_required,
        0
    );
    reopened
        .verify_scope_rekey_publication_request(
            applied_id,
            principal,
            &services.registry,
            event_scope(),
            2,
            &recipients,
        )
        .expect("historical exact match restored after migration");
    drop(reopened);

    let reopened =
        Store::open_for_mission(&file.0, services.authority_id).expect("reopen migrated store");
    assert_eq!(
        reopened
            .control_stats()
            .expect("reopened migrated stats")
            .scope_rekey_recipient_backfills_required,
        0
    );
    assert!(
        reopened
            .get_control(applied_id)
            .expect("applied migrated row")
            .expect("applied control")
            .scope_rekey_recipient_metadata_authenticated
    );
    assert!(
        reopened
            .get_control(pending_id)
            .expect("pending migrated row")
            .expect("pending control")
            .scope_rekey_recipient_metadata_authenticated
    );
    assert!(
        reopened
            .get_control(dependent_id)
            .expect("dependent pending migrated row")
            .expect("dependent pending control")
            .scope_rekey_recipient_metadata_authenticated
    );
}

#[test]
fn recipient_backfill_batch_purges_a_revoked_pending_suffix_once() {
    let file = TestFile::new("control-recipient-backfill-batch-purge");
    let mut services = control_services(0xc8);
    let revoked_recipient = services.verifier.identity();
    let recipients = vec![
        ScopeRekeyRecipient::route_only(services.authority.identity()),
        ScopeRekeyRecipient::content_only(revoked_recipient, vec![event_topic()])
            .expect("revoked content recipient"),
    ];
    let first_pending_plan = services
        .authority
        .plan_scope_rekey_control_from_registry(
            &services.registry,
            0,
            event_scope(),
            2,
            recipients.clone(),
        )
        .expect("first pending plan");
    let first_pending = services
        .authority
        .seal_chained_scope_rekey_control(&first_pending_plan, 3, Some([0x31; 32]))
        .expect("first pending rekey");
    let first_pending_verified = verify_control(&mut services.verifier, &first_pending);
    let first_pending_id = ControlTransferId::new(first_pending_verified.envelope_id());
    let dependent_plan = services
        .authority
        .plan_scope_rekey_control_from_registry(&services.registry, 0, event_scope(), 3, recipients)
        .expect("dependent pending plan");
    let dependent = services
        .authority
        .seal_chained_scope_rekey_control(
            &dependent_plan,
            4,
            Some(first_pending_verified.envelope_id()),
        )
        .expect("dependent pending rekey");
    let dependent_verified = verify_control(&mut services.verifier, &dependent);
    let dependent_id = ControlTransferId::new(dependent_verified.envelope_id());

    let store = Store::open_for_mission(&file.0, services.authority_id).expect("store");
    assert!(matches!(
        store
            .ingest_verified_control(&first_pending_verified, &first_pending)
            .expect("retain first pending rekey"),
        ControlOutcome::Pending { .. }
    ));
    assert!(matches!(
        store
            .ingest_verified_control(&dependent_verified, &dependent)
            .expect("retain dependent rekey"),
        ControlOutcome::Pending { .. }
    ));
    downgrade_scope_rekey_recipient_metadata(&store, first_pending_id);
    downgrade_scope_rekey_recipient_metadata(&store, dependent_id);

    // Recreate the only unsafe state an old implementation could leave:
    // an applied revocation plus metadata-v1 pending package rows whose
    // recipient identities were not yet available to the store. Sequence
    // two remains a gap, so old activation does not inspect the suffix.
    let revocation = services
        .authority
        .seal_chained_revocation_control(revoked_recipient, 1, 1, None)
        .expect("recipient revocation");
    let revocation_verified = verify_control(&mut services.verifier, &revocation);
    let revocation_id = ControlTransferId::new(revocation_verified.envelope_id());
    {
        let prepared =
            PreparedControl::from_verified(&revocation_verified, &revocation).expect("prepare");
        let write = store
            .database
            .begin_write()
            .expect("legacy activation write");
        assert_eq!(
            insert_control(&write, &prepared, store.limits(), 0).expect("insert legacy revocation"),
            ControlInsert::Inserted
        );
        let activation =
            activate_control_chain(&write, services.authority_id).expect("activate revocation");
        assert_eq!(
            activation
                .activated
                .iter()
                .map(|control| control.transfer_id)
                .collect::<Vec<_>>(),
            vec![revocation_id]
        );
        assert!(activation.rejected.is_empty());
        audit_control_tables(&write).expect("legacy snapshot remains structurally bounded");
        write.commit().expect("commit legacy unsafe fixture");
    }
    drop(store);

    let store = Store::open_for_mission(&file.0, services.authority_id)
        .expect("metadata-v1 rows remain migratable after revocation");
    let before = store.control_stats().expect("pre-batch stats");
    assert_eq!(before.applied, 1);
    assert_eq!(before.pending, 2);
    assert_eq!(before.scope_rekey_recipient_backfills_required, 2);
    let backfills = store
        .scope_rekey_recipient_backfill_controls()
        .expect("one-pass backfill source");
    let verified = backfills
        .iter()
        .map(|stored| {
            services
                .verifier
                .verify_control(&stored.sealed)
                .expect("authenticate legacy pending row")
        })
        .collect::<Vec<_>>();
    let batch = verified
        .iter()
        .zip(&backfills)
        .map(|(verified, stored)| (verified, stored.sealed.as_slice()))
        .collect::<Vec<_>>();
    store
        .backfill_scope_rekey_recipients_batch(&batch)
        .expect("first revoked recipient purges the complete supplied suffix");
    let after = store.control_stats().expect("post-batch stats");
    assert_eq!(after.controls, 1);
    assert_eq!(after.applied, 1);
    assert_eq!(after.pending, 0);
    assert_eq!(after.scope_rekey_recipient_backfills_required, 0);
    assert!(
        store
            .get_control(first_pending_id)
            .expect("first lookup")
            .is_none()
    );
    assert!(
        store
            .get_control(dependent_id)
            .expect("dependent lookup")
            .is_none()
    );
    drop(store);
    let inspection = Store::inspect_existing(&file.0).expect("reopen purged batch");
    assert_eq!(inspection.control_stats.controls, 1);
    assert_eq!(
        inspection.control_stats.total_sealed_bytes,
        revocation.len() as u64
    );
}

#[test]
fn maximal_scope_rekey_intent_is_quota_bound_and_rolls_back_every_control_row() {
    let mut provisioner = ReferenceProvisioner::from_seed([0xc4; 32]).expect("provisioner");
    let member_access = ProvisioningAccess::member(event_scope(), vec![1], vec![event_topic()])
        .expect("member access");
    let relay_access = ProvisioningAccess::relay(event_scope(), vec![1]).expect("relay access");
    let authority_bundle = provisioner
        .issue_control_authority(1, std::slice::from_ref(&member_access))
        .expect("authority bundle");
    let verifier_bundle = provisioner
        .issue_node(2, std::slice::from_ref(&member_access))
        .expect("verifier bundle");
    let mut authority = ReferenceEnvelopeSealer::open(authority_bundle).expect("authority sealer");
    let mut verifier = ReferenceEnvelopeSealer::open(verifier_bundle).expect("verifier sealer");
    for serial in 3..=MAX_CONTROL_INTENT_RECIPIENTS as u64 {
        let relay_bundle = provisioner
            .issue_node(serial, std::slice::from_ref(&relay_access))
            .expect("relay recipient");
        drop(relay_bundle);
    }
    let authority_recipient = authority.identity();
    let verifier_recipient = verifier.identity();
    let recipients = provisioner
        .rekey_registry_recipient_nodes()
        .map(|recipient| {
            if recipient == authority_recipient || recipient == verifier_recipient {
                ScopeRekeyRecipient::member(recipient, vec![event_topic()])
                    .expect("member recipient")
            } else {
                ScopeRekeyRecipient::route_only(recipient)
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(recipients.len(), MAX_CONTROL_INTENT_RECIPIENTS);
    let registry = provisioner
        .export_rekey_registry()
        .expect("signed registry");
    let principal = authority
        .verified_control_principal()
        .expect("control principal");
    let authority_id = authority.mission_authority_id();

    let file = TestFile::new("control-rekey-intent-quota");
    let reservation = {
        let store = Store::open_for_mission(&file.0, authority_id).expect("initial store");
        store.reserve_control(principal).expect("reserve rekey")
    };
    let plan = authority
        .plan_scope_rekey_control_from_registry(&registry, 0, event_scope(), 2, recipients.clone())
        .expect("plan maximal rekey");
    let registry_generation = plan.registry_generation();
    let (sealed, publication) = authority
        .seal_chained_scope_rekey_control_for_publication(
            &plan,
            reservation.sequence(),
            reservation.previous_control().map(|id| *id.as_bytes()),
        )
        .expect("seal maximal rekey");
    let verified = verify_control(&mut verifier, &sealed);
    let transfer_id = ControlTransferId::new(verified.envelope_id());
    let intent = ScopeRekeyPublicationIntent::new(
        principal,
        &registry,
        registry_generation,
        event_scope(),
        2,
        &recipients,
    )
    .expect("maximal canonical intent");
    let encoded_intent =
        encode_scope_rekey_publication_intent(&intent).expect("encode maximal intent");
    assert_eq!(intent.recipient_count(), MAX_CONTROL_INTENT_RECIPIENTS);
    assert!(!encoded_intent.is_empty());

    let sealed_len = u64::try_from(sealed.len()).expect("sealed length");
    let intent_len = u64::try_from(encoded_intent.len()).expect("intent length");
    let (reserved_items, reserved_bytes) =
        custody::custody_emergency_reserve(StoreLimits::default());
    assert_eq!(
        reserved_items,
        MAX_CONTROL_ITEMS + CUSTODY_EMERGENCY_ITEM_RESERVE
    );
    assert_eq!(
        reserved_bytes,
        MAX_CONTROL_BYTES + CUSTODY_EMERGENCY_BYTE_RESERVE
    );
    assert!(sealed_len + intent_len <= reserved_bytes);

    // Fill the entire one-item/one-byte ordinary ceiling with a row which
    // has no retirement lifecycle. The maximal authority transaction must
    // still fit wholly inside the dedicated Control reserve.
    let reserved_file = TestFile::new("control-rekey-full-ordinary-reserve");
    let reserved_limits =
        StoreLimits::new(reserved_items + 1, reserved_bytes + 1).expect("reserve-bound limits");
    let reserved_store =
        Store::open_with_limits_for_mission(&reserved_file.0, reserved_limits, authority_id)
            .expect("reserve-bound store");
    reserved_store
        .apply(item(0xc4), b"x")
        .expect("fill ordinary ceiling");
    let mut admitted_tombstones = 0u64;
    for counter in 1..=CUSTODY_EMERGENCY_ITEM_RESERVE {
        let mut header = event_header(
            authority.identity(),
            counter,
            counter,
            VersionVector::default(),
            counter.to_be_bytes().as_slice(),
            b"",
            Some(0),
        );
        header.tombstone = true;
        let sealed_tombstone = authority
            .seal_event(&header, b"")
            .expect("seal reserve tombstone");
        let route = verifier
            .verify_event(&sealed_tombstone.bytes)
            .expect("verify reserve tombstone");
        match reserved_store.cache_route_verified_event(&route, &sealed_tombstone.bytes) {
            Ok(RouteCacheOutcome::Inserted { .. }) => admitted_tombstones += 1,
            Err(StoreError::Custody(CustodyStoreError::ByteQuotaExceeded {
                current,
                incoming,
                limit: CUSTODY_EMERGENCY_BYTE_RESERVE,
            })) if current + incoming > CUSTODY_EMERGENCY_BYTE_RESERVE => break,
            _ => panic!("expected tombstone insertion or emergency byte-quota exhaustion"),
        }
    }
    assert!(admitted_tombstones > 0);
    assert!(admitted_tombstones < CUSTODY_EMERGENCY_ITEM_RESERVE);
    assert_eq!(
        reserved_store
            .database
            .begin_read()
            .expect("partition read")
            .open_table(custody::CUSTODY_ITEMS)
            .expect("partitioned custody items")
            .len()
            .expect("partitioned custody item count"),
        admitted_tombstones
    );
    assert!(matches!(
        reserved_store
            .commit_reserved_scope_rekey_control(
                &reservation,
                &verified,
                &sealed,
                &publication,
                &intent,
            )
            .expect("commit maximal authority in reserve"),
        ControlOutcome::Applied { .. }
    ));
    drop(reserved_store);
    Store::inspect_existing(&reserved_file.0).expect("inspect reserve-bound control");

    let aggregate_limit = sealed_len
        .checked_add(intent_len)
        .and_then(|total| total.checked_sub(1))
        .expect("one byte below combined usage");
    let limits = StoreLimits::new(1, aggregate_limit).expect("restrictive limits");
    let store =
        Store::open_with_limits_for_mission(&file.0, limits, authority_id).expect("quota store");
    assert!(matches!(
        store.commit_reserved_scope_rekey_control(
            &reservation,
            &verified,
            &sealed,
            &publication,
            &intent,
        ),
        Err(StoreError::PayloadByteLimitExceeded {
            current,
            incoming,
            limit,
        }) if current == 0
            && incoming == sealed_len + intent_len
            && limit == aggregate_limit
    ));
    assert_eq!(
        store.control_stats().expect("rolled-back stats"),
        ControlStoreStats::default()
    );
    assert!(
        store
            .get_control(transfer_id)
            .expect("rolled-back control lookup")
            .is_none()
    );
    assert_eq!(store.control_head().expect("rolled-back head"), None);
    assert!(matches!(
        store.verify_scope_rekey_publication_intent(transfer_id, &intent),
        Err(StoreError::ControlPublicationIntentUnknown { transfer_id: id })
            if id == transfer_id
    ));

    {
        let write = store
            .database
            .begin_write()
            .expect("dedicated-cap transaction");
        {
            let mut metadata = write.open_table(METADATA).expect("metadata");
            metadata
                .insert(
                    CONTROL_TOTAL_BYTES,
                    MAX_CONTROL_BYTES
                        .checked_sub(intent_len)
                        .and_then(|remaining| remaining.checked_add(1))
                        .expect("intent smaller than dedicated cap"),
                )
                .expect("stage dedicated usage");
        }
        assert!(matches!(
            admit_control_publication_intent(&write, encoded_intent.len(), StoreLimits::default()),
            Err(StoreError::ControlByteLimitExceeded { incoming, limit, .. })
                if incoming == intent_len && limit == MAX_CONTROL_BYTES
        ));
        // Dropping the transaction proves the synthetic cap state and any
        // attempted intent accounting cannot become durable.
    }
    assert_eq!(
        store.control_stats().expect("dedicated rollback stats"),
        ControlStoreStats::default()
    );
    drop(store);
    assert_eq!(
        Store::inspect_existing(&file.0)
            .expect("read-only rollback audit")
            .control_stats,
        ControlStoreStats::default()
    );
}
