use super::*;

#[tokio::test]
async fn protected_live_controls_refresh_policy_retry_exactly_and_close_on_shutdown() {
    use std::num::NonZeroU64;

    use crate::{
        application::{ApplicationErrorKind, EventPublishRequest},
        control_admin::{
            ControlAdminErrorKind, RegistryGenerationWitness, RevocationRequest, ScopeRekeyRequest,
        },
    };

    let state = root("protected-live-controls");
    let services = control_test_services([0xc8; 32]);
    let authority_bytes = services
        .authority
        .fresh_bundle()
        .expect("authority bundle")
        .to_bytes()
        .expect("encode authority bundle");
    let mut provider = RuntimeTestUnprotector {
        calls: 0,
        plaintext: Some(authority_bytes),
    };
    let config = NodeConfig::from_protected_bytes(
        &state,
        b"provider-authenticated-runtime-envelope",
        NodeConfigOptions::new(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Duration::from_secs(60),
        ),
        &mut provider,
    )
    .expect("construct protected runtime config");
    assert_eq!(provider.calls, 1);
    assert_eq!(
        config.provisioning_origin(),
        MissionProvisioningOrigin::ProtectedArtifact
    );
    assert!(!state.exists(), "bootstrap must not create durable state");

    let running = start_node(config)
        .await
        .expect("start protected authority runtime");
    let controls = running.selected_controls();
    let events = running.selected_events();
    assert_eq!(controls.identity(), services.authority.identity());
    assert_eq!(
        controls.mission_authority(),
        services.authority.mission_authority_id()
    );

    let recipients = vec![
        ScopeRekeyRecipient::member(services.authority.identity(), vec![services.topic.clone()])
            .expect("authority recipient"),
        ScopeRekeyRecipient::member(services.member.identity(), vec![services.topic.clone()])
            .expect("member recipient"),
    ];
    let rekey = controls
        .publish_scope_rekey(
            ScopeRekeyRequest::new(
                services.registry.clone(),
                RegistryGenerationWitness::new(NonZeroU64::new(1).expect("nonzero")),
                services.scope.clone(),
                NonZeroU64::new(2).expect("nonzero"),
                recipients.clone(),
            )
            .expect("bounded rekey request"),
        )
        .await
        .expect("publish live rekey");
    assert!(rekey.emitted);
    assert_eq!(rekey.activated, 1);

    let mut reversed = recipients;
    reversed.reverse();
    let exact_rekey = controls
        .publish_scope_rekey(
            ScopeRekeyRequest::new(
                services.registry.clone(),
                RegistryGenerationWitness::new(NonZeroU64::new(u64::MAX).expect("nonzero")),
                services.scope.clone(),
                NonZeroU64::new(2).expect("nonzero"),
                reversed,
            )
            .expect("exact retry request"),
        )
        .await
        .expect("exact live rekey retry");
    assert!(!exact_rekey.emitted);
    assert_eq!(exact_rekey.transfer_id, rekey.transfer_id);
    assert_eq!(exact_rekey.sequence, rekey.sequence);

    let published = events
        .publish(EventPublishRequest {
            operation_key: b"post-live-rekey-publish".to_vec(),
            predecessor: None,
            topic: services.topic.clone(),
            scope: services.scope.clone(),
            priority: Priority::Immediate,
            logical_key: b"live-control-policy-refresh".to_vec(),
            payload: b"epoch two application bytes".to_vec(),
            tombstone: false,
        })
        .await
        .expect("application verifier observes live rekey before response");
    assert!(published.inserted);

    let revoke_request = RevocationRequest::new(
        services.other.identity(),
        NonZeroU64::new(1).expect("nonzero"),
    );
    let revocation = controls
        .publish_revocation(revoke_request)
        .await
        .expect("publish live revocation");
    assert!(revocation.emitted);
    let exact_revocation = controls
        .publish_revocation(revoke_request)
        .await
        .expect("exact revocation retry");
    assert!(!exact_revocation.emitted);
    assert_eq!(exact_revocation.transfer_id, revocation.transfer_id);

    let retained_controls = controls.clone();
    let retained_events = events.clone();
    let receipt = running
        .shutdown()
        .await
        .expect("graceful protected shutdown");
    assert_eq!(receipt.events, 1);
    assert_eq!(receipt.controls, 2);
    assert_eq!(receipt.applied_controls, 2);
    assert_eq!(
        retained_controls
            .publish_revocation(RevocationRequest::new(
                services.excluded.identity(),
                NonZeroU64::new(1).expect("nonzero"),
            ))
            .await
            .expect_err("closed actor rejects retained control handle")
            .kind(),
        ControlAdminErrorKind::StateUnavailable
    );
    assert_eq!(
        retained_events
            .status()
            .await
            .expect_err("closed actor rejects retained Event handle")
            .kind(),
        ApplicationErrorKind::StateUnavailable
    );
    fs::remove_dir_all(state).expect("cleanup protected live state");
}

#[tokio::test]
async fn protected_live_mutable_handles_cache_exact_retry_across_same_epoch_rekey() {
    use std::num::NonZeroU64;

    use crate::{
        application::{RecordPublishRequest, RecordQuery, StatePublishRequest, StateQuery},
        control_admin::{RegistryGenerationWitness, ScopeRekeyRequest},
    };

    let state = root("protected-live-mutable-same-epoch-rekey");
    let services = control_test_services([0xd8; 32]);
    let protected_config = |plaintext: Vec<u8>| {
        let mut provider = RuntimeTestUnprotector {
            calls: 0,
            plaintext: Some(plaintext),
        };
        let config = NodeConfig::from_protected_bytes(
            &state,
            b"provider-authenticated-live-mutable-envelope",
            NodeConfigOptions::new(
                SocketAddr::from(([127, 0, 0, 1], 0)),
                Duration::from_secs(60),
            ),
            &mut provider,
        )
        .expect("construct protected mutable runtime config");
        assert_eq!(provider.calls, 1);
        config
    };
    let authority_bytes = services
        .authority
        .fresh_bundle()
        .expect("authority bundle")
        .to_bytes()
        .expect("encode authority bundle");
    let running = start_node(protected_config(authority_bytes))
        .await
        .expect("start protected mutable authority");
    let state_handle = running.selected_state();
    let records = running.selected_records();
    let controls = running.selected_controls();
    let state_query = StateQuery {
        topic: services.topic.clone(),
        scope: services.scope.clone(),
        logical_key: b"same-epoch-state".to_vec(),
        include_recoverable_versions: true,
    };
    let record_query = RecordQuery {
        topic: services.topic.clone(),
        scope: services.scope.clone(),
        logical_key: b"same-epoch-record".to_vec(),
        include_superseded_versions: true,
    };
    let original_state_request = StatePublishRequest {
        operation_key: b"same-epoch-original-state".to_vec(),
        topic: services.topic.clone(),
        scope: services.scope.clone(),
        priority: Priority::Priority,
        logical_key: state_query.logical_key.clone(),
        payload: b"State before key replacement".to_vec(),
        tombstone: false,
    };
    let original_record_request = RecordPublishRequest {
        operation_key: b"same-epoch-original-record".to_vec(),
        topic: services.topic.clone(),
        scope: services.scope.clone(),
        priority: Priority::Priority,
        logical_key: record_query.logical_key.clone(),
        payload: b"Record before key replacement".to_vec(),
        tombstone: false,
    };
    let original_state = state_handle
        .publish(original_state_request.clone())
        .await
        .expect("publish State before same-epoch rekey");
    let original_record = records
        .publish(original_record_request.clone())
        .await
        .expect("publish Record before same-epoch rekey");
    assert_eq!(
        state_handle
            .query(state_query.clone())
            .await
            .expect("query original State")
            .current
            .expect("original State visible")
            .id,
        original_state.id
    );
    assert_eq!(
        records
            .query(record_query.clone())
            .await
            .expect("query original Record")
            .current
            .expect("original Record visible")
            .id,
        original_record.id
    );

    let rekey = controls
        .publish_scope_rekey(
            ScopeRekeyRequest::new(
                services.registry.clone(),
                RegistryGenerationWitness::new(NonZeroU64::new(1).expect("nonzero")),
                services.scope.clone(),
                NonZeroU64::new(1).expect("nonzero"),
                vec![
                    ScopeRekeyRecipient::member(
                        services.authority.identity(),
                        vec![services.topic.clone()],
                    )
                    .expect("authority recipient"),
                    ScopeRekeyRecipient::member(
                        services.member.identity(),
                        vec![services.topic.clone()],
                    )
                    .expect("member recipient"),
                ],
            )
            .expect("same-epoch rekey request"),
        )
        .await
        .expect("publish same-epoch rekey");
    assert!(rekey.emitted);
    assert!(
        state_handle
            .query(state_query.clone())
            .await
            .expect("query State after key replacement")
            .current
            .is_none(),
        "superseded route-key plaintext is withheld"
    );
    assert!(
        records
            .query(record_query.clone())
            .await
            .expect("query Record after key replacement")
            .current
            .is_none(),
        "superseded route-key plaintext is withheld"
    );
    let state_retry = state_handle
        .publish(original_state_request.clone())
        .await
        .expect("recover exact historical State publication");
    assert!(!state_retry.inserted);
    assert_eq!(state_retry.id, original_state.id);
    let record_retry = records
        .publish(original_record_request.clone())
        .await
        .expect("recover exact historical Record publication");
    assert!(!record_retry.inserted);
    assert_eq!(record_retry.id, original_record.id);

    let replacement_state = state_handle
        .publish(StatePublishRequest {
            operation_key: b"same-epoch-replacement-state".to_vec(),
            topic: services.topic.clone(),
            scope: services.scope.clone(),
            priority: Priority::Immediate,
            logical_key: state_query.logical_key.clone(),
            payload: b"State after key replacement".to_vec(),
            tombstone: false,
        })
        .await
        .expect("publish replacement State");
    let replacement_record = records
        .publish(RecordPublishRequest {
            operation_key: b"same-epoch-replacement-record".to_vec(),
            topic: services.topic.clone(),
            scope: services.scope.clone(),
            priority: Priority::Immediate,
            logical_key: record_query.logical_key.clone(),
            payload: b"Record after key replacement".to_vec(),
            tombstone: false,
        })
        .await
        .expect("publish replacement Record");
    assert_eq!(
        state_handle
            .query(state_query.clone())
            .await
            .expect("query replacement State")
            .current
            .expect("replacement State visible")
            .id,
        replacement_state.id
    );
    assert_eq!(
        records
            .query(record_query.clone())
            .await
            .expect("query replacement Record")
            .current
            .expect("replacement Record visible")
            .id,
        replacement_record.id
    );
    let receipt = running
        .shutdown()
        .await
        .expect("protected mutable shutdown");
    assert_eq!(receipt.controls, 1);
    assert_eq!(receipt.applied_controls, 1);

    let restart_bytes = services
        .authority
        .fresh_bundle()
        .expect("restart authority bundle")
        .to_bytes()
        .expect("encode restart authority bundle");
    let reopened = start_node(protected_config(restart_bytes))
        .await
        .expect("restart protected mutable authority");
    let reopened_state = reopened.selected_state();
    let reopened_records = reopened.selected_records();
    assert_eq!(
        reopened_state
            .query(state_query)
            .await
            .expect("query replacement State after restart")
            .current
            .expect("replacement State retained")
            .id,
        replacement_state.id
    );
    assert_eq!(
        reopened_records
            .query(record_query)
            .await
            .expect("query replacement Record after restart")
            .current
            .expect("replacement Record retained")
            .id,
        replacement_record.id
    );
    let restarted_state_retry = reopened_state
        .publish(original_state_request)
        .await
        .expect("recover exact historical State publication after restart");
    assert!(!restarted_state_retry.inserted);
    assert_eq!(restarted_state_retry.id, original_state.id);
    let restarted_record_retry = reopened_records
        .publish(original_record_request)
        .await
        .expect("recover exact historical Record publication after restart");
    assert!(!restarted_record_retry.inserted);
    assert_eq!(restarted_record_retry.id, original_record.id);
    reopened
        .shutdown()
        .await
        .expect("shutdown restarted protected mutable authority");
    fs::remove_dir_all(state).expect("cleanup protected live mutable state");
}

#[tokio::test]
async fn live_control_pending_gap_returns_policy_unsettled_and_preserves_exact_retry() {
    use std::num::NonZeroU64;

    use crate::control_admin::{ControlAdminErrorKind, RevocationRequest};

    let state = root("live-control-pending-gap");
    fs::create_dir_all(&state).expect("state root");
    let services = control_test_services([0xca; 32]);
    let store = Arc::new(
        Store::open_for_mission(
            state.join(STORE_FILE),
            services.authority.mission_authority_id(),
        )
        .expect("authority store"),
    );
    store
        .require_process_exclusive_lock()
        .expect("exclusive live store");

    let historical = publish_revocation_control_in_store(
        &store,
        &services.authority,
        services.excluded.identity(),
        1,
    )
    .expect("publish historical control");
    assert!(historical.emitted);
    assert_eq!(historical.sequence, 1);

    let StartupEventVerification {
        verifier,
        historical_verifier,
        cache: event_route_cache,
        policy: _,
    } = open_startup_event_verifier_and_cache(&store, &services.authority)
        .expect("open actor-equivalent Event state");
    drop(historical_verifier);
    let application_head = store.control_head().expect("historical control head");
    let custody_clock = NodeCustodyClock::injected([0xca; 16], 1, 1);
    let mut application = SelectedEventNode::from_runtime(
        services.authority.clone(),
        store.clone(),
        verifier,
        application_head,
        custody_clock.clone(),
        event_route_cache.clone(),
    );

    let (head_sequence, head_id) = application_head.expect("nonempty historical head");
    let mut authority = open_replayed_verifier(&store, &services.authority)
        .expect("replay historical authority state");
    let missing = authority
        .seal_chained_revocation_control(
            services.other.identity(),
            1,
            head_sequence + 1,
            Some(*head_id.as_bytes()),
        )
        .expect("seal missing predecessor");
    let missing_id = ControlTransferId::new(
        authority
            .verify_control(&missing)
            .expect("verify missing predecessor")
            .envelope_id(),
    );
    let pending = authority
        .seal_chained_revocation_control(
            services.member.identity(),
            1,
            head_sequence + 2,
            Some(*missing_id.as_bytes()),
        )
        .expect("seal out-of-order successor");
    let verified_pending = authority
        .verify_control(&pending)
        .expect("verify out-of-order successor");
    let pending_outcome = store
        .ingest_verified_control(&verified_pending, &pending)
        .expect("retain out-of-order successor");
    assert!(matches!(pending_outcome, ControlOutcome::Pending { .. }));
    assert_eq!(store.control_stats().expect("pending stats").pending, 1);

    let (fresh_response, fresh_received) = oneshot::channel();
    let fresh_fatal = execute_selected_control_command(
        &mut application,
        &store,
        &services.authority,
        &custody_clock,
        &event_route_cache,
        SelectedControlCommand::PublishRevocation {
            request: RevocationRequest::new(
                services.excluded.identity(),
                NonZeroU64::new(2).expect("nonzero"),
            ),
            response: fresh_response,
        },
    );
    assert!(
        fresh_fatal.is_none(),
        "a policy gap is a deferred live state, not an actor failure"
    );
    let fresh_error = fresh_received
        .await
        .expect("fresh caller receives explicit policy result")
        .expect_err("fresh publication cannot cross a pending gap");
    assert_eq!(fresh_error.kind(), ControlAdminErrorKind::PolicyUnsettled);
    assert_eq!(fresh_error.operation(), "publish revocation");

    let (retry_response, retry_received) = oneshot::channel();
    let retry_fatal = execute_selected_control_command(
        &mut application,
        &store,
        &services.authority,
        &custody_clock,
        &event_route_cache,
        SelectedControlCommand::PublishRevocation {
            request: RevocationRequest::new(
                services.excluded.identity(),
                NonZeroU64::new(1).expect("nonzero"),
            ),
            response: retry_response,
        },
    );
    assert!(
        retry_fatal.is_none(),
        "an exact historical retry remains nonfatal while policy is deferred"
    );
    let recovered = retry_received
        .await
        .expect("historical caller receives an explicit result")
        .expect("recover historical receipt through pending gap");
    assert_eq!(
        recovered,
        ControlPublicationReceipt {
            emitted: false,
            activated: 0,
            ..historical
        }
    );
    assert!(
        application
            .refresh_runtime_policy()
            .expect("actor-equivalent state remains usable")
            .is_none(),
        "the retained gap continues to defer policy-dependent work"
    );

    let mut receiver = open_replayed_verifier(&store, &services.authority)
        .expect("replay receiver before predecessor arrives");
    let accepted = accept_received_control(
        &store,
        &mut receiver,
        services.authority.identity(),
        missing_id,
        &missing,
    )
    .expect("accept missing predecessor and activate suffix");
    assert!(accepted.retained);
    assert_eq!(accepted.activated, 2);
    assert_eq!(store.control_stats().expect("settled stats").pending, 0);
    assert_eq!(
        refresh_live_control_state(&mut application, &store, &custody_clock, &event_route_cache,)
            .expect("refresh after predecessor arrival"),
        LiveControlRefresh::Settled
    );

    let (settled_response, settled_received) = oneshot::channel();
    let settled_fatal = execute_selected_control_command(
        &mut application,
        &store,
        &services.authority,
        &custody_clock,
        &event_route_cache,
        SelectedControlCommand::PublishRevocation {
            request: RevocationRequest::new(
                services.excluded.identity(),
                NonZeroU64::new(2).expect("nonzero"),
            ),
            response: settled_response,
        },
    );
    assert!(settled_fatal.is_none());
    let settled = settled_received
        .await
        .expect("settled caller receives an explicit result")
        .expect("fresh control succeeds after predecessor arrival");
    assert!(settled.emitted);
    assert_eq!(settled.sequence, 4);

    drop(application);
    drop(receiver);
    drop(authority);
    drop(store);
    fs::remove_dir_all(state).expect("cleanup pending live-control state");
}

#[cfg(unix)]
async fn assert_application_policy_lease_retains_fifo_position(
    write: bool,
    exercise_nonterminal_exit: bool,
    shutdown_while_blocked: bool,
) {
    use std::num::NonZeroU64;

    use crate::{
        application::{
            EventClientContext, EventClientId, EventPublicationSession, EventSubscriptionRequest,
        },
        control_admin::RevocationRequest,
    };

    let state = root(if shutdown_while_blocked {
        "application-policy-lease-blocked-shutdown"
    } else if exercise_nonterminal_exit {
        "application-policy-lease-nonterminal-exit"
    } else if write {
        "application-write-policy-lease-fifo"
    } else {
        "application-read-policy-lease-fifo"
    });
    fs::create_dir_all(&state).expect("policy-lease state");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700))
        .expect("owner-only policy-lease state");
    let services = control_test_services(if write { [0xd1; 32] } else { [0xd2; 32] });
    let policy_lock = Arc::new(RwLock::new(()));
    let blocking_lease = ApplicationPolicyLease::Write {
        _guard: policy_lock.clone().write_owned().await,
    };
    let (application_sender, application_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let application_admission = Arc::new(AtomicBool::new(true));
    let (control_sender, control_receiver) = mpsc::channel(CONTROL_COMMAND_CAPACITY);
    let (ordered_event_contact_sender, ordered_event_contact_receiver) =
        mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY);
    let (shutdown_sender, shutdown_receiver) = mpsc::channel(1);
    let (ready_sender, ready_receiver) = oneshot::channel();
    let (before_loop_ready, before_loop_reached) = oneshot::channel();
    let (before_loop_release, release_loop) = oneshot::channel();
    let (zeroization_queued, _zeroization_observer) = oneshot::channel();
    let (application_polled, mut application_poll_observer) = mpsc::unbounded_channel();
    let (lease_observations, mut lease_observer) = mpsc::unbounded_channel();
    let mut actor = tokio::spawn(run_node_actor_inner(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: services.authority.clone(),
            peers: Vec::new(),
            mutable_interests: Default::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        SelectedForwardingConfig::default(),
        Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
        NodeActorChannels {
            handle_sigint: false,
            iroh_transport_enabled: false,
            prepared_iroh_port: None,
            deferred_iroh_port: None,
            prebind_ready: None,
            automatic_event_transports: None,
            embedded_zeroization: None,
            automatic_iroh_event_peer: None,
            automatic_iroh_event_registration: None,
            application_receiver,
            blob_policy_receiver: mpsc::channel(1).1,
            application_admission,
            transport_admission: Arc::new(TransportAdmission::open()),
            control_receiver,
            ordered_event_contact_receiver,
            shutdown_receiver,
            ready: ready_sender,
            contact_activity: Arc::new(ContactActivityProbe::default()),
            test_control: Some(RunNodeActorTestControl {
                allow_legacy_publication_fixture: false,
                policy_lease: Some(PolicyLeaseTestControl {
                    lock: policy_lock,
                    application_polled,
                    observations: lease_observations,
                }),
                event_operation_audit: None,
                before_loop_ready,
                before_loop_release: release_loop,
                zeroization_queued,
                blob_worker_fatal_on_shutdown: false,
                blob_maintenance_gate: None,
                blob_final_read_gate: None,
                event_group_execution_gate: None,
                outbound_contact: None,
                contact_lifecycle: None,
                initial_peer_contact_activity: Vec::new(),
            }),
        },
    ));
    match timeout(Duration::from_secs(10), ready_receiver).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => panic!(
            "policy-lease actor readiness channel failed ({error}); actor={:?}",
            (&mut actor).await
        ),
        Err(error) => panic!(
            "policy-lease actor readiness timed out ({error}); actor={:?}",
            (&mut actor).await
        ),
    }
    timeout(Duration::from_secs(10), before_loop_reached)
        .await
        .expect("policy-lease loop gate deadline")
        .expect("policy-lease loop gate");

    let mut blocked_status_response = None;
    let command = if write {
        let (response, _received) = oneshot::channel();
        SelectedApplicationCommand::Event(SelectedEventCommand::Subscribe {
            request: EventSubscriptionRequest {
                client: EventClientContext {
                    client_id: EventClientId::new(b"policy-lease-test".to_vec())
                        .expect("bounded client id"),
                    session: EventPublicationSession::new(1).expect("nonzero session"),
                },
                operation_key: b"policy-lease-test".to_vec(),
                topic: services.topic.clone(),
                scope: services.scope.clone(),
                include_descendant_scopes: false,
            },
            response,
        })
    } else {
        let (response, received) = oneshot::channel();
        blocked_status_response = Some(received);
        SelectedApplicationCommand::Event(SelectedEventCommand::Status { response })
    };
    application_sender
        .send(command)
        .await
        .expect("queue application command");
    before_loop_release.send(()).expect("release actor loop");
    timeout(Duration::from_secs(10), application_poll_observer.recv())
        .await
        .expect("application lease poll deadline")
        .expect("application lease polled");

    if exercise_nonterminal_exit {
        let contact = Arc::new(StalledOrderedContact::default());
        let (response, closed_response) = oneshot::channel();
        drop(closed_response);
        ordered_event_contact_sender
            .send(OrderedEventContactCommand {
                role: OrderedEventContactRole::Responder,
                contact: contact.clone(),
                peer: MissionPeerExpectation::new(
                    contact.peer_evidence(),
                    services.other.identity(),
                ),
                response,
                _session_permit: Arc::new(Semaphore::new(1))
                    .try_acquire_owned()
                    .expect("reserve ordered contact session"),
            })
            .await
            .expect("queue cancelled ordered contact");
        timeout(Duration::from_secs(10), async {
            while contact.closes() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled ordered contact closes");
        assert!(
            timeout(Duration::from_secs(1), application_poll_observer.recv())
                .await
                .is_err(),
            "a nonterminal scheduler exit must not recreate the application lease future"
        );
    }

    if shutdown_while_blocked {
        use crate::application::ApplicationErrorKind;

        shutdown_sender.send(()).await.expect("request shutdown");
        let error = timeout(
            Duration::from_secs(10),
            blocked_status_response
                .take()
                .expect("blocked shutdown uses a read command"),
        )
        .await
        .expect("blocked application rejection deadline")
        .expect("blocked application response")
        .expect_err("blocked application command must be rejected");
        assert_eq!(error.kind(), ApplicationErrorKind::StateUnavailable);
        timeout(Duration::from_secs(10), actor)
            .await
            .expect("blocked policy-lease actor shutdown deadline")
            .expect("join blocked policy-lease actor")
            .expect("blocked policy-lease actor result");
        drop(blocking_lease);
        drop(application_sender);
        drop(control_sender);
        fs::remove_dir_all(state).expect("blocked policy-lease cleanup");
        return;
    }

    let (control_response, _control_received) = oneshot::channel();
    control_sender
        .send(SelectedControlCommand::PublishRevocation {
            request: RevocationRequest::new(
                services.other.identity(),
                NonZeroU64::new(1).expect("nonzero revocation epoch"),
            ),
            response: control_response,
        })
        .await
        .expect("queue later control command");
    assert_eq!(
        timeout(Duration::from_secs(10), lease_observer.recv())
            .await
            .expect("control queue observation deadline")
            .expect("control queue observation"),
        PolicyLeaseObservation::ControlQueued
    );

    drop(blocking_lease);
    assert_eq!(
        timeout(Duration::from_secs(10), lease_observer.recv())
            .await
            .expect("first policy lease deadline")
            .expect("first policy lease observation"),
        PolicyLeaseObservation::Application,
        "the earlier application lease must remain ahead of later control work"
    );

    shutdown_sender.send(()).await.expect("request shutdown");
    timeout(Duration::from_secs(10), actor)
        .await
        .expect("policy-lease actor shutdown deadline")
        .expect("join policy-lease actor")
        .expect("policy-lease actor result");
    drop(application_sender);
    drop(control_sender);
    fs::remove_dir_all(state).expect("policy-lease cleanup");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn application_read_policy_lease_retains_fifo_position() {
    assert_application_policy_lease_retains_fifo_position(false, false, false).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn application_write_policy_lease_retains_fifo_position() {
    assert_application_policy_lease_retains_fifo_position(true, false, false).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn application_policy_lease_survives_nonterminal_scheduler_exit() {
    assert_application_policy_lease_retains_fifo_position(false, true, false).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn application_policy_lease_shutdown_drops_blocked_waiter() {
    assert_application_policy_lease_retains_fifo_position(false, false, true).await;
}

#[tokio::test]
async fn application_policy_lease_route_preserves_fifo_position_across_priority_change() {
    let policy_lock = Arc::new(RwLock::new(()));
    let blocking_lease = policy_lock.clone().write_owned().await;
    let mut pending = Some(application_policy_lease_future(
        policy_lock.clone(),
        false,
        #[cfg(all(test, unix))]
        None,
    ));

    let mut routed = RoutedApplicationPolicyLease::route(&mut pending, false);
    tokio::select! {
        biased;
        _ = await_application_policy_lease(&mut routed.ordinary) => {
            panic!("application lease acquired while the blocking lease was held");
        }
        _ = tokio::task::yield_now() => {}
    }
    drop(routed);

    let mut routed = RoutedApplicationPolicyLease::route(&mut pending, true);
    tokio::select! {
        biased;
        _ = await_application_policy_lease(&mut routed.priority) => {
            panic!("application lease acquired while the blocking lease was held");
        }
        _ = tokio::task::yield_now() => {}
    }
    drop(routed);

    let mut later_control = Box::pin(policy_lock.clone().write_owned());
    tokio::select! {
        biased;
        _ = &mut later_control => {
            panic!("later control lease acquired while the blocking lease was held");
        }
        _ = tokio::task::yield_now() => {}
    }
    drop(blocking_lease);

    let mut routed = RoutedApplicationPolicyLease::route(&mut pending, true);
    let application_lease = await_application_policy_lease(&mut routed.priority).await;
    assert!(
        timeout(Duration::from_millis(25), &mut later_control)
            .await
            .is_err(),
        "later control work must remain blocked by the earlier application lease"
    );
    routed.priority.take();
    drop(application_lease);
    timeout(Duration::from_secs(1), later_control)
        .await
        .expect("later control lease proceeds after application completion");
    drop(routed);
    assert!(pending.is_none());
}

#[tokio::test]
async fn saturated_cloned_live_control_retries_do_not_starve_event_status_or_publish() {
    use std::{
        num::NonZeroU64,
        sync::atomic::{AtomicUsize, Ordering as AtomicOrdering},
    };

    use crate::{application::EventPublishRequest, control_admin::RevocationRequest};

    let state = root("saturated-live-control-retries");
    let services = control_test_services([0xcb; 32]);
    let identity = services.authority.identity();
    let mission_authority = services.authority.mission_authority_id();
    let (application_sender, application_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let application_admission = Arc::new(AtomicBool::new(true));
    let events = SelectedEventHandle::new(
        application_sender,
        application_admission.clone(),
        identity,
        mission_authority,
    );
    let (control_sender, control_receiver) = mpsc::channel(CONTROL_COMMAND_CAPACITY);
    let controls = SelectedControlHandle::new(control_sender.clone(), identity, mission_authority);
    let (shutdown_sender, shutdown_receiver) = mpsc::channel(1);
    let (ready_sender, ready_receiver) = oneshot::channel();
    let forwarding = SelectedForwardingConfig::default();
    let emission_policy = Arc::new(LiveEmissionPolicy::new(forwarding.emission_policy()));
    let actor = tokio::spawn(run_node_actor_with_forwarding(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: services.authority.clone(),
            peers: Vec::new(),
            mutable_interests: Default::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        forwarding,
        emission_policy,
        NodeActorChannels::new(
            application_receiver,
            application_admission.clone(),
            Arc::new(TransportAdmission::open()),
            control_receiver,
            mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY).1,
            shutdown_receiver,
            ready_sender,
        ),
    ));
    timeout(Duration::from_secs(10), ready_receiver)
        .await
        .expect("live-control pressure actor readiness deadline")
        .expect("live-control pressure actor readiness");

    let request = RevocationRequest::new(
        services.other.identity(),
        NonZeroU64::new(1).expect("nonzero"),
    );
    let first = timeout(Duration::from_secs(5), controls.publish_revocation(request))
        .await
        .expect("initial live control deadline")
        .expect("publish initial live control");
    assert!(first.emitted);

    let stop_pressure = Arc::new(AtomicBool::new(false));
    let retry_successes = Arc::new(AtomicUsize::new(0));
    let mut retry_tasks = JoinSet::new();
    for _ in 0..CONTROL_COMMAND_BUDGET * 4 {
        let controls = controls.clone();
        let stop_pressure = stop_pressure.clone();
        let retry_successes = retry_successes.clone();
        retry_tasks.spawn(async move {
            while !stop_pressure.load(AtomicOrdering::Acquire) {
                let receipt = controls
                    .publish_revocation(request)
                    .await
                    .expect("exact live control retry under pressure");
                assert!(!receipt.emitted);
                assert_eq!(receipt.transfer_id, first.transfer_id);
                retry_successes.fetch_add(1, AtomicOrdering::AcqRel);
            }
        });
    }
    timeout(Duration::from_secs(10), async {
        loop {
            if retry_successes.load(AtomicOrdering::Acquire) >= CONTROL_COMMAND_BUDGET * 2
                && control_sender.capacity() == 0
            {
                break;
            }
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("cloned retry callers saturate the bounded control queue");

    let status_events = events.clone();
    let publish_events = events.clone();
    let topic = services.topic.clone();
    let scope = services.scope.clone();
    let (status, published) = timeout(Duration::from_secs(5), async move {
        tokio::join!(
            status_events.status(),
            publish_events.publish(EventPublishRequest {
                operation_key: b"control-pressure-event-publish".to_vec(),
                predecessor: None,
                topic,
                scope,
                priority: Priority::Immediate,
                logical_key: b"control-pressure".to_vec(),
                payload: b"application progress remains bounded".to_vec(),
                tombstone: false,
            })
        )
    })
    .await
    .expect("Event status and publish must not be starved by control retries");
    status.expect("status progresses through saturated control retries");
    assert!(
        published
            .expect("publish progresses through saturated control retries")
            .inserted
    );

    stop_pressure.store(true, AtomicOrdering::Release);
    timeout(Duration::from_secs(10), async {
        while let Some(result) = retry_tasks.join_next().await {
            result.expect("live control retry pressure task");
        }
    })
    .await
    .expect("retry pressure tasks drain while actor remains live");
    assert!(retry_successes.load(AtomicOrdering::Acquire) >= CONTROL_COMMAND_BUDGET * 2);

    shutdown_sender
        .send(())
        .await
        .expect("request clean pressure-actor shutdown");
    let receipt = timeout(Duration::from_secs(10), actor)
        .await
        .expect("pressure actor shutdown deadline")
        .expect("pressure actor task")
        .expect("clean pressure actor shutdown");
    assert_eq!(receipt.controls, 1);
    assert_eq!(receipt.applied_controls, 1);
    assert_eq!(receipt.pending_controls, 0);
    assert_eq!(receipt.events, 1);
    assert!(!application_admission.load(Ordering::Acquire));

    drop(events);
    drop(controls);
    drop(control_sender);
    fs::remove_dir_all(state).expect("cleanup saturated live-control state");
}

#[cfg(unix)]
#[tokio::test]
async fn cancelled_enqueued_live_control_remains_actor_owned_and_exactly_retryable() {
    use std::num::NonZeroU64;

    use crate::control_admin::RevocationRequest;

    let state = root("cancelled-enqueued-live-control");
    let services = control_test_services([0xcc; 32]);
    let identity = services.authority.identity();
    let mission_authority = services.authority.mission_authority_id();
    let (application_sender, application_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let application_admission = Arc::new(AtomicBool::new(true));
    let (control_sender, control_receiver) = mpsc::channel(CONTROL_COMMAND_CAPACITY);
    let controls = SelectedControlHandle::new(control_sender.clone(), identity, mission_authority);
    let (_shutdown_sender, shutdown_receiver) = mpsc::channel(1);
    let (ready_sender, ready_receiver) = oneshot::channel();
    let (before_loop_ready, before_loop_received) = oneshot::channel();
    let (before_loop_release, release_received) = oneshot::channel();
    let (zeroization_queued, _zeroization_received) = oneshot::channel();
    let forwarding = SelectedForwardingConfig::default();
    let emission_policy = Arc::new(LiveEmissionPolicy::new(forwarding.emission_policy()));
    let actor = tokio::spawn(run_node_actor_inner(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: services.authority.clone(),
            peers: Vec::new(),
            mutable_interests: Default::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        forwarding,
        emission_policy,
        NodeActorChannels {
            handle_sigint: true,
            iroh_transport_enabled: true,
            prepared_iroh_port: None,
            deferred_iroh_port: None,
            prebind_ready: None,
            automatic_event_transports: None,
            #[cfg(unix)]
            embedded_zeroization: None,
            automatic_iroh_event_peer: None,
            automatic_iroh_event_registration: None,
            application_receiver,
            blob_policy_receiver: mpsc::channel(1).1,
            application_admission: application_admission.clone(),
            transport_admission: Arc::new(TransportAdmission::open()),
            control_receiver,
            ordered_event_contact_receiver: mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY).1,
            shutdown_receiver,
            ready: ready_sender,
            contact_activity: Arc::new(ContactActivityProbe::default()),
            test_control: Some(RunNodeActorTestControl {
                allow_legacy_publication_fixture: false,
                policy_lease: None,
                before_loop_ready,
                before_loop_release: release_received,
                zeroization_queued,
                blob_worker_fatal_on_shutdown: false,
                blob_maintenance_gate: None,
                blob_final_read_gate: None,
                event_group_execution_gate: None,
                event_operation_audit: None,
                outbound_contact: None,
                contact_lifecycle: None,
                initial_peer_contact_activity: Vec::new(),
            }),
        },
    ));
    timeout(Duration::from_secs(10), ready_receiver)
        .await
        .expect("paused actor readiness deadline")
        .expect("paused actor readiness");
    timeout(Duration::from_secs(5), before_loop_received)
        .await
        .expect("actor reaches deterministic pre-loop pause")
        .expect("pre-loop pause remains connected");

    let request = RevocationRequest::new(identity, NonZeroU64::new(1).expect("nonzero"));
    let cancelled = tokio::spawn({
        let controls = controls.clone();
        async move { controls.publish_revocation(request).await }
    });
    timeout(Duration::from_secs(5), async {
        while control_sender.capacity() != 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("control command is enqueued before caller cancellation");
    cancelled.abort();
    assert!(
        cancelled
            .await
            .expect_err("cancelled caller task cannot complete")
            .is_cancelled()
    );

    before_loop_release
        .send(())
        .expect("release actor after caller cancellation");
    let actor_error = timeout(Duration::from_secs(10), actor)
        .await
        .expect("cancelled self-revocation actor teardown deadline")
        .expect("cancelled self-revocation actor task")
        .expect_err("actor must close after committing self-revocation");
    assert!(matches!(actor_error, NodeError::Revoked(principal) if principal == identity));
    assert!(!application_admission.load(Ordering::Acquire));

    let store = Store::open_for_mission(state.join(STORE_FILE), mission_authority)
        .expect("reopen cancelled self-revocation store");
    let (durable_sequence, durable_transfer) = store
        .control_head()
        .expect("read cancelled self-revocation head")
        .expect("cancelled self-revocation committed a durable head");
    let stats = store.control_stats().expect("cancelled command stats");
    assert_eq!(stats.controls, 1);
    assert_eq!(stats.applied, 1);
    assert_eq!(stats.pending, 0);
    drop(store);

    let recovered =
        publish_revocation_control(&state, &services.authority, identity, request.generation())
            .expect("stopped exact retry recovers cancelled caller receipt");
    assert!(!recovered.emitted);
    assert_eq!(recovered.sequence, durable_sequence);
    assert_eq!(recovered.transfer_id, durable_transfer);

    drop(application_sender);
    drop(controls);
    drop(control_sender);
    fs::remove_dir_all(state).expect("cleanup cancelled live-control state");
}

#[tokio::test]
async fn live_self_revocation_returns_receipt_before_actor_teardown() {
    use std::num::NonZeroU64;

    use crate::control_admin::{ControlAdminErrorKind, RevocationRequest};

    let state = root("live-self-revocation");
    let services = control_test_services([0xc9; 32]);
    let local = services.authority.identity();
    let running = start_node(NodeConfig::new(
        &state,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        services.authority.clone(),
    ))
    .await
    .expect("start authority runtime");
    let controls = running.selected_controls();
    let receipt = controls
        .publish_revocation(RevocationRequest::new(
            local,
            NonZeroU64::new(1).expect("nonzero"),
        ))
        .await
        .expect("self-revocation returns committed receipt");
    assert!(receipt.emitted);
    assert_eq!(receipt.activated, 1);

    let actor_error = timeout(Duration::from_secs(10), running.wait())
        .await
        .expect("self-revoked actor stops promptly")
        .expect_err("self-revoked actor fails closed");
    assert!(matches!(actor_error, NodeError::Revoked(principal) if principal == local));
    assert_eq!(
        controls
            .publish_revocation(RevocationRequest::new(
                services.other.identity(),
                NonZeroU64::new(1).expect("nonzero"),
            ))
            .await
            .expect_err("post-teardown control is rejected")
            .kind(),
        ControlAdminErrorKind::StateUnavailable
    );
    let store = Store::open_for_mission(
        state.join(STORE_FILE),
        services.authority.mission_authority_id(),
    )
    .expect("reopen self-revoked store");
    assert_eq!(store.control_stats().expect("control stats").applied, 1);
    drop(store);
    fs::remove_dir_all(state).expect("cleanup self-revocation state");
}
