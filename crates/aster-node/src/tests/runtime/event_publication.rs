use super::*;

#[test]
fn delayed_same_clock_send_uses_the_store_normalized_checkpoint() {
    let state = root("normalized-custody-send-checkpoint");
    fs::create_dir_all(&state).expect("state root");
    let services = control_test_services([0x62; 32]);
    let store = Arc::new(
        Store::open_for_mission(
            state.join(STORE_FILE),
            services.member.mission_authority_id(),
        )
        .expect("open mission store"),
    );
    let mut sealer = open_test_sealer(&services.member);
    let clock_id = [0x63; 16];
    let event = publish_test_custody_event(
        &store,
        &mut sealer,
        TestCustodyPublication {
            operation: b"normalized/send",
            topic: &services.topic,
            scope: &services.scope,
            priority: Priority::Priority,
            ttl_ms: Some(10_000),
            sample: CustodySample {
                clock_id,
                tick_ms: 0,
            },
            payload: b"normalized",
            tombstone: false,
        },
    );
    let revision = store
        .custody_policy_revision()
        .expect("custody policy revision");
    let key = CustodyObjectKey::event(event.transfer_id);
    let delayed = CustodyLeaseGuard::begin(
        store.clone(),
        services.other.identity(),
        key,
        CustodyPeerSelectorRevision::new(0),
        CustodySample {
            clock_id,
            tick_ms: 100,
        },
        revision,
    )
    .expect("begin delayed send");
    let advancing = store
        .begin_custody_send(
            services.excluded.identity(),
            key,
            CustodyPeerSelectorRevision::new(0),
            Some(CustodySample {
                clock_id,
                tick_ms: 101,
            }),
            0,
            revision,
        )
        .expect("advance the same clock on another contact");
    store
        .release_transfer_lease(advancing.id)
        .expect("release advancing lease");

    let authorization = delayed
        .require_send(
            CustodySample {
                clock_id,
                tick_ms: 100,
            },
            revision,
        )
        .expect("normalize delayed sample");
    assert_eq!(
        authorization.sample,
        Some(CustodySample {
            clock_id,
            tick_ms: 101,
        })
    );
    assert_eq!(authorization.age_ms, 101);
    drop(delayed);

    let normalized = CustodyLeaseGuard::begin(
        store.clone(),
        [0x64; 32],
        key,
        CustodyPeerSelectorRevision::new(0),
        CustodySample {
            clock_id,
            tick_ms: 100,
        },
        revision,
    )
    .expect("begin send from a delayed same-clock sample");
    assert_eq!(
        normalized.lease().expect("normalized lease").sample,
        CustodySample {
            clock_id,
            tick_ms: 101,
        }
    );
    assert_eq!(normalized.lease().expect("normalized lease").age_ms, 101);
    drop(normalized);
    drop(store);
    fs::remove_dir_all(state).expect("cleanup");
}

#[test]
fn future_event_epoch_is_inactive_before_scope_activation() {
    let state = root("future-event-epoch-inactive");
    fs::create_dir_all(&state).expect("state root");
    let scope = Scope::new("test/future-event-epoch").expect("scope");
    let topic = Topic::new("future-event").expect("topic");
    let access = ProvisioningAccess::member(scope.clone(), vec![1, 2], vec![topic.clone()])
        .expect("future epoch provisioning");
    let mut provisioner = ReferenceProvisioner::from_seed([0x5a; 32]).expect("provisioner");
    let bytes = provisioner
        .issue_node(&[access])
        .expect("issue future-capable member")
        .to_bytes()
        .expect("encode mission");
    let mission =
        UnprotectedReferenceMission::from_bytes(bytes).expect("parse future-capable mission");
    let mut sealer = open_test_sealer(&mission);
    let store = Store::open_for_mission(state.join(STORE_FILE), mission.mission_authority_id())
        .expect("open store");
    let reservation = store
        .reserve_event(sealer.identity(), &topic, &scope)
        .expect("reserve Event");
    let payload = b"not active yet";
    let header = reservation
        .header(
            Priority::Routine,
            b"future".to_vec(),
            None,
            payload.len() as u64,
            false,
            2,
        )
        .expect("future header");
    let sealed = sealer
        .seal_event(&header, payload)
        .expect("seal provisioned future epoch");
    let verified = sealer
        .verify_event(&sealed.bytes)
        .expect("verify future epoch source");
    assert!(event_is_inactive(&store, &verified).expect("inactive check"));
    let error = ensure_event_epoch_active(&store, &verified)
        .expect_err("future epoch must not be exposed before activation");
    assert!(
        error
            .to_string()
            .contains("is not the active scope epoch 1")
    );
    drop(store);
    fs::remove_dir_all(state).expect("cleanup");
}

#[test]
fn caller_supplied_id_survives_restart_and_duplicate_apply() {
    let root = root("opaque");
    let id = ItemId::new([0x55; 32]);
    assert!(put_opaque(&root, id, b"opaque").expect("first"));
    assert!(!put_opaque(&root, id, b"opaque").expect("duplicate"));
    let receipt = inspect_store(&root).expect("inspect");
    assert_eq!(receipt.ids, vec![id]);
    assert_eq!(receipt.items, 1);
    assert_eq!(receipt.acceptance_markers, 1);
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn existing_application_operation_is_freshly_verified_against_requested_contract() {
    let state = root("existing-application-contract");
    fs::create_dir_all(&state).expect("state root");
    let mission = demo_member_mission();
    let mut sealer =
        ReferenceEnvelopeSealer::open(mission.fresh_bundle().expect("fresh mission bundle"))
            .expect("application sealer");
    let store = Store::open_for_mission(state.join(STORE_FILE), sealer.mission_authority_id())
        .expect("mission-bound store");
    let operation = ping_operation_key().expect("Ping operation key");
    let policy = store.control_policy_snapshot().expect("settled policy");
    let custody_sample = CustodySample {
        clock_id: [0x51; 16],
        tick_ms: 1,
    };
    let (inserted, first) = {
        let (event, inserted) = publish_event_once(
            &store,
            &policy,
            &mut sealer,
            DemoEventPublish {
                operation: &operation,
                predecessor: None,
                custody_sample,
                logical_key: DEMO_PING_LOGICAL_KEY.to_vec(),
                payload: DEMO_PING_PAYLOAD,
            },
        )
        .expect("publish Ping");
        (inserted, event)
    };
    assert!(inserted);
    let (replayed, replay_inserted) = publish_event_once(
        &store,
        &policy,
        &mut sealer,
        DemoEventPublish {
            operation: &operation,
            predecessor: None,
            custody_sample,
            logical_key: DEMO_PING_LOGICAL_KEY.to_vec(),
            payload: DEMO_PING_PAYLOAD,
        },
    )
    .expect("authenticate durable operation replay");
    assert!(!replay_inserted);
    assert_eq!(replayed, first);

    let error = publish_event_once(
        &store,
        &policy,
        &mut sealer,
        DemoEventPublish {
            operation: &operation,
            predecessor: None,
            custody_sample,
            logical_key: DEMO_PING_LOGICAL_KEY.to_vec(),
            payload: b"ASTER_SAMPLE_PING_TAMPERED",
        },
    )
    .expect_err("durable operation with another payload must fail closed");
    assert!(
        matches!(error, NodeError::Protocol(message) if message.contains(
            "differs from the requested application Event"
        ))
    );
    assert_eq!(store.event_count().expect("Event count"), 1);
    fs::remove_dir_all(state).expect("cleanup");
}

#[test]
fn existing_application_operation_remains_exact_retry_across_authorized_rekey() {
    let state = root("existing-application-rekey");
    fs::create_dir_all(&state).expect("state root");
    let services = control_test_services([0xc4; 32]);
    let mut member = open_test_sealer(&services.member);
    let store = Store::open_for_mission(state.join(STORE_FILE), member.mission_authority_id())
        .expect("member store");
    let operation =
        EventOperationKey::new(b"application/rekey/retry".to_vec()).expect("operation key");
    let policy = store.control_policy_snapshot().expect("epoch-one policy");
    let request = || SelectedEventPublish {
        operation: &operation,
        predecessor: None,
        topic: &services.topic,
        scope: &services.scope,
        priority: Priority::Priority,
        ttl_ms: None,
        custody_sample: None,
        logical_key: b"asset",
        payload: b"ready",
        tombstone: false,
    };
    let (first, inserted) = publish_selected_event_once(&store, &policy, &mut member, request())
        .expect("publish epoch-one Event");
    assert!(inserted);
    assert_eq!(first.header.key_epoch, 1);

    let recipients = vec![
        ScopeRekeyRecipient::member(services.authority.identity(), vec![services.topic.clone()])
            .expect("authority recipient"),
        ScopeRekeyRecipient::member(services.member.identity(), vec![services.topic.clone()])
            .expect("member recipient"),
    ];
    let mut authority = open_test_sealer(&services.authority);
    let (sealed_rekey, _) = authority
        .seal_chained_scope_rekey_control_from_registry(
            &services.registry,
            0,
            services.scope.clone(),
            2,
            recipients,
            1,
            None,
        )
        .expect("seal epoch-two rekey");
    let verified_rekey = member
        .verify_control(&sealed_rekey)
        .expect("verify epoch-two rekey");
    let outcome = store
        .ingest_verified_control(&verified_rekey, &sealed_rekey)
        .expect("commit epoch-two rekey");
    assert_eq!(outcome.activated().len(), 1);
    activate_committed_controls(&store, &mut member, outcome.activated(), None)
        .expect("activate epoch-two rekey");
    assert_eq!(
        store
            .active_scope_epoch(&services.scope)
            .expect("active epoch")
            .map(|(epoch, _)| epoch),
        Some(2)
    );

    let policy = store.control_policy_snapshot().expect("epoch-two policy");
    let (retried, inserted) = publish_selected_event_once(&store, &policy, &mut member, request())
        .expect("retry original operation after rekey");
    assert!(!inserted);
    assert_eq!(retried, first);
    assert_eq!(store.event_count().expect("Event count"), 1);
    fs::remove_dir_all(state).expect("cleanup");
}

#[test]
fn revoked_publisher_cannot_replay_an_existing_application_operation() {
    let state = root("revoked-existing-application-operation");
    fs::create_dir_all(&state).expect("state root");
    let services = control_test_services([0xc5; 32]);
    let mut member = open_test_sealer(&services.member);
    let store = Store::open_for_mission(state.join(STORE_FILE), member.mission_authority_id())
        .expect("member store");
    let operation =
        EventOperationKey::new(b"application/revoked/retry".to_vec()).expect("operation key");
    let request = || SelectedEventPublish {
        operation: &operation,
        predecessor: None,
        topic: &services.topic,
        scope: &services.scope,
        priority: Priority::Priority,
        ttl_ms: None,
        custody_sample: None,
        logical_key: b"asset",
        payload: b"ready",
        tombstone: false,
    };
    let policy = store.control_policy_snapshot().expect("initial policy");
    publish_selected_event_once(&store, &policy, &mut member, request())
        .expect("publish before revocation");

    let mut authority = open_test_sealer(&services.authority);
    let revoked = authority
        .seal_chained_revocation_control(services.member.identity(), 1, 1, None)
        .expect("seal member revocation");
    let verified = member.verify_control(&revoked).expect("verify revocation");
    let outcome = store
        .ingest_verified_control(&verified, &revoked)
        .expect("commit revocation");
    activate_committed_controls(&store, &mut member, outcome.activated(), None)
        .expect("activate revocation");
    let policy = store.control_policy_snapshot().expect("revoked policy");
    let error = publish_selected_event_once(&store, &policy, &mut member, request())
        .expect_err("revoked publisher must not replay an old operation");
    assert!(matches!(
        error,
        NodeError::Store(StoreError::EventPublisherRevoked(identity))
            if identity == services.member.identity()
    ));
    assert_eq!(store.event_count().expect("Event count"), 1);
    fs::remove_dir_all(state).expect("cleanup");
}

#[test]
fn retained_opaque_namespace_rejects_equal_identifier_with_different_bytes() {
    let state = root("opaque-collision");
    let id = ItemId::new([0x66; 32]);
    assert!(put_opaque(&state, id, b"left").expect("first insert"));
    let error = put_opaque(&state, id, b"right").expect_err("identity conflict");
    assert!(matches!(
        error,
        NodeError::Store(StoreError::IdentityConflict { id: rejected }) if rejected == id
    ));
    fs::remove_dir_all(state).expect("cleanup");
}
