use super::*;

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_blob_page_withholds_plaintext_when_rekey_linearizes_mid_operation() {
    use std::num::NonZeroU64;

    use crate::{
        application::{ApplicationErrorKind, BlobReadPageRequest, BlobReadRequest},
        control_admin::{RegistryGenerationWitness, ScopeRekeyRequest},
    };

    let root = root("live-blob-mid-page-rekey");
    let state = root.join("state");
    let source_path = root.join("source.bin");
    fs::create_dir_all(&root).expect("mid-page rekey root");
    let bytes = vec![0x6d; aster_mesh::SELECTED_BLOB_CHUNK_SIZE as usize + 29];
    fs::write(&source_path, &bytes).expect("mid-page rekey source");
    let services = control_test_services([0xdd; 32]);
    let identity = services.authority.identity();
    let mission_authority = services.authority.mission_authority_id();
    let (application_sender, application_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let application_admission = Arc::new(AtomicBool::new(true));
    let blobs = SelectedBlobHandle::new(
        application_sender.clone(),
        mpsc::channel(1).0,
        application_admission.clone(),
        identity,
        mission_authority,
    );
    let (control_sender, control_receiver) = mpsc::channel(CONTROL_COMMAND_CAPACITY);
    let controls = SelectedControlHandle::new(control_sender, identity, mission_authority);
    let (shutdown_sender, shutdown_receiver) = mpsc::channel(1);
    let (ready_sender, ready_receiver) = oneshot::channel();
    let (before_loop_ready, before_loop_reached) = oneshot::channel();
    let (before_loop_release, release_loop) = oneshot::channel();
    let (zeroization_queued, _zeroization_observer) = oneshot::channel();
    let page_reached = Arc::new(Barrier::new(2));
    let page_release = Arc::new(Barrier::new(2));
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
        SelectedForwardingConfig::default(),
        Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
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
                before_loop_release: release_loop,
                zeroization_queued,
                blob_worker_fatal_on_shutdown: false,
                blob_maintenance_gate: None,
                blob_final_read_gate: Some((Arc::clone(&page_reached), Arc::clone(&page_release))),
                event_group_execution_gate: None,
                event_operation_audit: None,
                outbound_contact: None,
                contact_lifecycle: None,
                initial_peer_contact_activity: Vec::new(),
            }),
        },
    ));
    timeout(Duration::from_secs(60), ready_receiver)
        .await
        .expect("mid-page actor readiness deadline")
        .expect("mid-page actor readiness");
    timeout(Duration::from_secs(10), before_loop_reached)
        .await
        .expect("mid-page pre-loop gate deadline")
        .expect("mid-page pre-loop gate");
    before_loop_release
        .send(())
        .expect("release mid-page actor loop");

    let request = live_blob_request(b"mid-page-rekey-source", &services.topic, &services.scope);
    let published = blobs
        .publish(
            request.clone(),
            File::open(&source_path).expect("open mid-page source"),
        )
        .await
        .expect("publish mid-page fixture");
    let read = BlobReadRequest {
        id: published.id,
        topic: services.topic.clone(),
        scope: services.scope.clone(),
    };
    let paused_page = {
        let blobs = blobs.clone();
        let read = read.clone();
        tokio::spawn(async move {
            blobs
                .read_page(BlobReadPageRequest {
                    blob: read,
                    offset: 0,
                    max_bytes: 31,
                })
                .await
        })
    };
    let reached = Arc::clone(&page_reached);
    timeout(
        Duration::from_secs(10),
        tokio::task::spawn_blocking(move || reached.wait()),
    )
    .await
    .expect("page reaches final-policy gate")
    .expect("page gate waiter");

    let rekey = timeout(
        Duration::from_secs(10),
        controls.publish_scope_rekey(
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
                    .expect("authority mid-page rekey recipient"),
                    ScopeRekeyRecipient::member(
                        services.member.identity(),
                        vec![services.topic.clone()],
                    )
                    .expect("member mid-page rekey recipient"),
                ],
            )
            .expect("mid-page rekey request"),
        ),
    )
    .await
    .expect("rekey must not wait for paused Blob page")
    .expect("publish mid-page rekey");
    assert!(rekey.emitted);
    let release = Arc::clone(&page_release);
    tokio::task::spawn_blocking(move || release.wait())
        .await
        .expect("release paused page");
    let denied = paused_page
        .await
        .expect("paused page task")
        .expect_err("page cannot disclose plaintext after rekey linearizes");
    assert_eq!(denied.kind(), ApplicationErrorKind::PolicyUnsettled);

    let retry = blobs
        .publish(
            request,
            File::open(&source_path).expect("reopen historical source after rekey"),
        )
        .await
        .expect("next command refreshes and recovers exact historical operation");
    assert!(!retry.inserted);
    assert_eq!(retry.publisher_counter, published.publisher_counter);
    assert_eq!(retry.acceptance_marker, published.acceptance_marker);
    assert_eq!(
        blobs
            .read_page(BlobReadPageRequest {
                blob: read,
                offset: 0,
                max_bytes: 1,
            })
            .await
            .expect_err("refreshed worker continues withholding historical plaintext")
            .kind(),
        ApplicationErrorKind::UnauthorizedOrRevoked
    );

    shutdown_sender.send(()).await.expect("stop mid-page actor");
    let receipt = timeout(Duration::from_secs(10), actor)
        .await
        .expect("mid-page actor shutdown deadline")
        .expect("mid-page actor task")
        .expect("mid-page actor shutdown");
    assert_eq!(receipt.controls, 1);
    assert_eq!(receipt.applied_controls, 1);
    assert_eq!(receipt.blobs, 1);
    assert!(!application_admission.load(Ordering::Acquire));
    drop(blobs);
    drop(application_sender);
    fs::remove_dir_all(root).expect("mid-page rekey cleanup");
}

#[cfg(unix)]
#[tokio::test]
async fn live_event_group_coalesces_adjacent_ordinary_publications() {
    let state = root("live-event-group");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .expect("state");
    let mission = test_mission();
    let (application_sender, application_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let application_admission = Arc::new(AtomicBool::new(true));
    let (_control_sender, control_receiver) = mpsc::channel(CONTROL_COMMAND_CAPACITY);
    let (shutdown_sender, shutdown_receiver) = mpsc::channel(1);
    let (ready_sender, ready_receiver) = oneshot::channel();
    let (before_loop_ready, before_loop_reached) = oneshot::channel();
    let (before_loop_release, release_loop) = oneshot::channel();
    let (zeroization_queued, _zeroization_observer) = oneshot::channel();
    let (output, captured) = captured_node_output(NodeOperatorOutputPolicy::CustomerSafe);
    let actor = tokio::spawn(run_node_actor_with_forwarding_output(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission,
            peers: Vec::new(),
            mutable_interests: Default::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        SelectedForwardingConfig::default(),
        Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
        output,
        NodeActorChannels {
            handle_sigint: false,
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
            application_admission,
            transport_admission: Arc::new(TransportAdmission::open()),
            control_receiver,
            ordered_event_contact_receiver: mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY).1,
            shutdown_receiver,
            ready: ready_sender,
            contact_activity: Arc::new(ContactActivityProbe::default()),
            test_control: Some(RunNodeActorTestControl {
                allow_legacy_publication_fixture: false,
                policy_lease: None,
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
    timeout(Duration::from_secs(10), ready_receiver)
        .await
        .expect("ready deadline")
        .expect("ready");
    timeout(Duration::from_secs(10), before_loop_reached)
        .await
        .expect("loop gate deadline")
        .expect("loop gate");

    let mut responses = Vec::new();
    let queue_publication = |index: u8,
                             priority: Priority,
                             responses: &mut Vec<
        oneshot::Receiver<
            Result<crate::application::EventPublishResult, crate::application::ApplicationError>,
        >,
    >| {
        let (response, received) = oneshot::channel();
        application_sender
            .try_send(SelectedApplicationCommand::Event(
                SelectedEventCommand::Publish {
                    request: EventPublishRequest {
                        operation_key: vec![b'g', index],
                        predecessor: None,
                        topic: Topic::new("opaque").expect("topic"),
                        scope: Scope::new("test/runtime").expect("scope"),
                        priority,
                        logical_key: vec![index],
                        payload: vec![index],
                        tombstone: false,
                    },
                    options: EventPublishOptions::durable(),
                    response,
                },
            ))
            .expect("queue publication");
        responses.push(received);
    };
    for index in 0..2u8 {
        queue_publication(index, Priority::Priority, &mut responses);
    }
    let (status_response, status_received) = oneshot::channel();
    application_sender
        .try_send(SelectedApplicationCommand::Event(
            SelectedEventCommand::Status {
                response: status_response,
            },
        ))
        .expect("queue non-publication boundary");
    for index in 2..4u8 {
        queue_publication(index, Priority::Priority, &mut responses);
    }
    queue_publication(4, Priority::Flash, &mut responses);
    for index in 5..7u8 {
        queue_publication(index, Priority::Priority, &mut responses);
    }
    before_loop_release.send(()).expect("release actor");
    let mut counters = Vec::new();
    for response in responses {
        counters.push(
            timeout(Duration::from_secs(10), response)
                .await
                .expect("publication deadline")
                .expect("publication response")
                .expect("publication accepted")
                .publisher_counter,
        );
    }
    assert_eq!(counters, (1..=7).collect::<Vec<_>>());
    timeout(Duration::from_secs(10), status_received)
        .await
        .expect("status deadline")
        .expect("status response")
        .expect("status accepted");
    shutdown_sender.send(()).await.expect("request shutdown");
    timeout(Duration::from_secs(10), actor)
        .await
        .expect("actor shutdown deadline")
        .expect("join actor")
        .expect("actor result");

    let group_records = captured
        .records()
        .into_iter()
        .filter(|(_, record)| record.starts_with("event_publication_group "))
        .collect::<Vec<_>>();
    assert_eq!(group_records.len(), 3);
    for (index, (_, record)) in group_records.iter().enumerate() {
        assert!(record.contains(&format!("group_sequence={}", index + 1)));
        assert!(record.contains("collected=2"));
        assert!(record.contains("event_writer_commits=1"));
        assert!(record.contains("accepted_new=2"));
        assert!(record.contains("singleton_fallbacks=0"));
    }
    fs::remove_dir_all(state).expect("cleanup");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_event_group_finishes_collected_work_and_rejects_queue_on_shutdown() {
    use crate::application::ApplicationErrorKind;

    let state = root("live-event-group-shutdown-boundary");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .expect("state");
    let mission = test_mission();
    let (application_sender, application_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let application_admission = Arc::new(AtomicBool::new(true));
    let (_control_sender, control_receiver) = mpsc::channel(CONTROL_COMMAND_CAPACITY);
    let (shutdown_sender, shutdown_receiver) = mpsc::channel(1);
    let (ready_sender, ready_receiver) = oneshot::channel();
    let (before_loop_ready, before_loop_reached) = oneshot::channel();
    let (before_loop_release, release_loop) = oneshot::channel();
    let (zeroization_queued, _zeroization_observer) = oneshot::channel();
    let group_reached = Arc::new(Barrier::new(2));
    let group_release = Arc::new(Barrier::new(2));
    let actor = tokio::spawn(run_node_actor_inner(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission,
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
            application_admission,
            transport_admission: Arc::new(TransportAdmission::open()),
            control_receiver,
            ordered_event_contact_receiver: mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY).1,
            shutdown_receiver,
            ready: ready_sender,
            contact_activity: Arc::new(ContactActivityProbe::default()),
            test_control: Some(RunNodeActorTestControl {
                allow_legacy_publication_fixture: false,
                policy_lease: None,
                event_operation_audit: None,
                before_loop_ready,
                before_loop_release: release_loop,
                zeroization_queued,
                blob_worker_fatal_on_shutdown: false,
                blob_maintenance_gate: None,
                blob_final_read_gate: None,
                event_group_execution_gate: Some((
                    Arc::clone(&group_reached),
                    Arc::clone(&group_release),
                )),
                outbound_contact: None,
                contact_lifecycle: None,
                initial_peer_contact_activity: Vec::new(),
            }),
        },
    ));
    timeout(Duration::from_secs(10), ready_receiver)
        .await
        .expect("ready deadline")
        .expect("ready");
    timeout(Duration::from_secs(10), before_loop_reached)
        .await
        .expect("loop gate deadline")
        .expect("loop gate");

    let mut collected = Vec::new();
    for index in 0..2u8 {
        let (response, received) = oneshot::channel();
        application_sender
            .try_send(SelectedApplicationCommand::Event(
                SelectedEventCommand::Publish {
                    request: EventPublishRequest {
                        operation_key: vec![b's', index],
                        predecessor: None,
                        topic: Topic::new("opaque").expect("topic"),
                        scope: Scope::new("test/runtime").expect("scope"),
                        priority: Priority::Priority,
                        logical_key: vec![index],
                        payload: vec![index],
                        tombstone: false,
                    },
                    options: EventPublishOptions::durable(),
                    response,
                },
            ))
            .expect("queue collected publication");
        collected.push(received);
    }
    let (status_response, status_received) = oneshot::channel();
    application_sender
        .try_send(SelectedApplicationCommand::Event(
            SelectedEventCommand::Status {
                response: status_response,
            },
        ))
        .expect("queue retained boundary");
    let (trailing_response, trailing_received) = oneshot::channel();
    application_sender
        .try_send(SelectedApplicationCommand::Event(
            SelectedEventCommand::Publish {
                request: EventPublishRequest {
                    operation_key: b"shutdown-trailing".to_vec(),
                    predecessor: None,
                    topic: Topic::new("opaque").expect("topic"),
                    scope: Scope::new("test/runtime").expect("scope"),
                    priority: Priority::Priority,
                    logical_key: b"trailing".to_vec(),
                    payload: b"must-not-commit".to_vec(),
                    tombstone: false,
                },
                options: EventPublishOptions::durable(),
                response: trailing_response,
            },
        ))
        .expect("queue trailing publication");

    before_loop_release.send(()).expect("release actor loop");
    group_reached.wait();
    shutdown_sender.try_send(()).expect("queue shutdown");
    group_release.wait();

    for response in collected {
        assert!(
            timeout(Duration::from_secs(10), response)
                .await
                .expect("collected deadline")
                .expect("collected response")
                .is_ok()
        );
    }
    let status_error = timeout(Duration::from_secs(10), status_received)
        .await
        .expect("status rejection deadline")
        .expect("status response")
        .expect_err("retained boundary must be rejected");
    assert_eq!(status_error.kind(), ApplicationErrorKind::StateUnavailable);
    let trailing_error = timeout(Duration::from_secs(10), trailing_received)
        .await
        .expect("trailing rejection deadline")
        .expect("trailing response")
        .expect_err("trailing publication must be rejected");
    assert_eq!(
        trailing_error.kind(),
        ApplicationErrorKind::StateUnavailable
    );
    timeout(Duration::from_secs(10), actor)
        .await
        .expect("actor shutdown deadline")
        .expect("join actor")
        .expect("actor result");
    drop(application_sender);
    fs::remove_dir_all(state).expect("cleanup");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_event_group_finishes_collected_work_and_rejects_queue_on_zeroization() {
    use crate::application::ApplicationErrorKind;

    let root = root("live-event-group-zeroization-boundary");
    let state = root.join("state");
    let mission_path = root.join("mission.bundle");
    fs::create_dir_all(&state).expect("state");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("owner-only state");
    persist_zeroization_test_mission(&mission_path, 0xcf);
    let mission = UnprotectedReferenceMission::load(&mission_path).expect("mission");
    let (application_sender, application_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let application_admission = Arc::new(AtomicBool::new(true));
    let (_control_sender, control_receiver) = mpsc::channel(CONTROL_COMMAND_CAPACITY);
    let (_shutdown_sender, shutdown_receiver) = mpsc::channel(1);
    let (ready_sender, ready_receiver) = oneshot::channel();
    let (before_loop_ready, before_loop_reached) = oneshot::channel();
    let (before_loop_release, release_loop) = oneshot::channel();
    let (zeroization_queued, zeroization_observer) = oneshot::channel();
    let group_reached = Arc::new(Barrier::new(2));
    let group_release = Arc::new(Barrier::new(2));
    let actor = tokio::spawn(run_node_actor_inner(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission,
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
            application_admission,
            transport_admission: Arc::new(TransportAdmission::open()),
            control_receiver,
            ordered_event_contact_receiver: mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY).1,
            shutdown_receiver,
            ready: ready_sender,
            contact_activity: Arc::new(ContactActivityProbe::default()),
            test_control: Some(RunNodeActorTestControl {
                allow_legacy_publication_fixture: false,
                policy_lease: None,
                event_operation_audit: None,
                before_loop_ready,
                before_loop_release: release_loop,
                zeroization_queued,
                blob_worker_fatal_on_shutdown: false,
                blob_maintenance_gate: None,
                blob_final_read_gate: None,
                event_group_execution_gate: Some((
                    Arc::clone(&group_reached),
                    Arc::clone(&group_release),
                )),
                outbound_contact: None,
                contact_lifecycle: None,
                initial_peer_contact_activity: Vec::new(),
            }),
        },
    ));
    timeout(Duration::from_secs(10), ready_receiver)
        .await
        .expect("ready deadline")
        .expect("ready");
    timeout(Duration::from_secs(10), before_loop_reached)
        .await
        .expect("loop gate deadline")
        .expect("loop gate");

    let mut collected = Vec::new();
    for index in 0..2u8 {
        let (response, received) = oneshot::channel();
        application_sender
            .try_send(SelectedApplicationCommand::Event(
                SelectedEventCommand::Publish {
                    request: EventPublishRequest {
                        operation_key: vec![b'z', index],
                        predecessor: None,
                        topic: Topic::new("zeroization").expect("topic"),
                        scope: Scope::new("test/zeroization").expect("scope"),
                        priority: Priority::Priority,
                        logical_key: vec![index],
                        payload: vec![index],
                        tombstone: false,
                    },
                    options: EventPublishOptions::durable(),
                    response,
                },
            ))
            .expect("queue collected publication");
        collected.push(received);
    }
    let (status_response, status_received) = oneshot::channel();
    application_sender
        .try_send(SelectedApplicationCommand::Event(
            SelectedEventCommand::Status {
                response: status_response,
            },
        ))
        .expect("queue retained boundary");
    let (trailing_response, trailing_received) = oneshot::channel();
    application_sender
        .try_send(SelectedApplicationCommand::Event(
            SelectedEventCommand::Publish {
                request: EventPublishRequest {
                    operation_key: b"zeroization-trailing".to_vec(),
                    predecessor: None,
                    topic: Topic::new("zeroization").expect("topic"),
                    scope: Scope::new("test/zeroization").expect("scope"),
                    priority: Priority::Priority,
                    logical_key: b"trailing".to_vec(),
                    payload: b"must-not-commit".to_vec(),
                    tombstone: false,
                },
                options: EventPublishOptions::durable(),
                response: trailing_response,
            },
        ))
        .expect("queue trailing publication");

    before_loop_release.send(()).expect("release actor loop");
    group_reached.wait();
    let zeroize_state = state.clone();
    let zeroize_mission = mission_path.clone();
    let zeroization = tokio::spawn(async move {
        zeroize_node(&zeroize_state, &zeroize_mission, Duration::from_secs(10)).await
    });
    timeout(Duration::from_secs(10), zeroization_observer)
        .await
        .expect("zeroization queue deadline")
        .expect("zeroization queued");
    group_release.wait();

    for response in collected {
        assert!(
            timeout(Duration::from_secs(10), response)
                .await
                .expect("collected deadline")
                .expect("collected response")
                .is_ok()
        );
    }
    let status_error = timeout(Duration::from_secs(10), status_received)
        .await
        .expect("status rejection deadline")
        .expect("status response")
        .expect_err("retained boundary must be rejected");
    assert_eq!(status_error.kind(), ApplicationErrorKind::StateUnavailable);
    let trailing_error = timeout(Duration::from_secs(10), trailing_received)
        .await
        .expect("trailing rejection deadline")
        .expect("trailing response")
        .expect_err("trailing publication must be rejected");
    assert_eq!(
        trailing_error.kind(),
        ApplicationErrorKind::StateUnavailable
    );
    let zeroized = timeout(Duration::from_secs(15), zeroization)
        .await
        .expect("zeroization completion deadline")
        .expect("join zeroization")
        .expect("zeroization succeeds");
    assert_eq!(zeroized.state, SoftwareZeroizationState::Complete);
    timeout(Duration::from_secs(10), actor)
        .await
        .expect("actor shutdown deadline")
        .expect("join actor")
        .expect("actor result");
    drop(application_sender);
    fs::remove_dir_all(root).expect("cleanup");
}

fn prefill_status_commands(
    sender: &mpsc::Sender<SelectedApplicationCommand>,
) -> Vec<oneshot::Receiver<Result<SelectedEventStatus, crate::application::ApplicationError>>> {
    let mut responses = Vec::with_capacity(APPLICATION_COMMAND_CAPACITY);
    for _ in 0..APPLICATION_COMMAND_CAPACITY {
        let (response, received) = oneshot::channel();
        assert!(
            sender
                .try_send(SelectedApplicationCommand::Event(
                    SelectedEventCommand::Status { response },
                ))
                .is_ok(),
            "pre-fill bounded application queue"
        );
        responses.push(received);
    }
    assert_eq!(sender.capacity(), 0);
    responses
}

enum QueuedApplicationResponse {
    Event(oneshot::Receiver<Result<SelectedEventStatus, crate::application::ApplicationError>>),
    State(
        oneshot::Receiver<
            Result<crate::application::StateProjection, crate::application::ApplicationError>,
        >,
    ),
    Record(
        oneshot::Receiver<
            Result<crate::application::RecordProjection, crate::application::ApplicationError>,
        >,
    ),
    Blob(
        oneshot::Receiver<
            Result<crate::application::BlobReadPage, crate::application::ApplicationError>,
        >,
    ),
}

fn prefill_mixed_application_commands(
    sender: &mpsc::Sender<SelectedApplicationCommand>,
) -> Vec<QueuedApplicationResponse> {
    use crate::application::{BlobReadPageRequest, BlobReadRequest, RecordQuery, StateQuery};

    let topic = Topic::new("opaque").expect("topic");
    let scope = Scope::new("test/runtime").expect("scope");
    let mut responses = Vec::with_capacity(APPLICATION_COMMAND_CAPACITY);
    for index in 0..APPLICATION_COMMAND_CAPACITY {
        let queued = match index % 4 {
            0 => {
                let (response, received) = oneshot::channel();
                sender
                    .try_send(SelectedApplicationCommand::Event(
                        SelectedEventCommand::Status { response },
                    ))
                    .expect("pre-fill Event command");
                QueuedApplicationResponse::Event(received)
            }
            1 => {
                let (response, received) = oneshot::channel();
                sender
                    .try_send(SelectedApplicationCommand::State(
                        SelectedStateCommand::Query {
                            query: StateQuery {
                                topic: topic.clone(),
                                scope: scope.clone(),
                                logical_key: format!("queued-state-{index}").into_bytes(),
                                include_recoverable_versions: false,
                            },
                            response,
                        },
                    ))
                    .expect("pre-fill State command");
                QueuedApplicationResponse::State(received)
            }
            2 => {
                let (response, received) = oneshot::channel();
                sender
                    .try_send(SelectedApplicationCommand::Record(
                        SelectedRecordCommand::Query {
                            query: RecordQuery {
                                topic: topic.clone(),
                                scope: scope.clone(),
                                logical_key: format!("queued-record-{index}").into_bytes(),
                                include_superseded_versions: false,
                            },
                            response,
                        },
                    ))
                    .expect("pre-fill Record command");
                QueuedApplicationResponse::Record(received)
            }
            _ => {
                let (response, received) = oneshot::channel();
                sender
                    .try_send(SelectedApplicationCommand::Blob(
                        SelectedBlobCommand::ReadPage {
                            request: BlobReadPageRequest {
                                blob: BlobReadRequest {
                                    id: crate::application::BlobId::from_bytes(
                                        [u8::try_from(index).expect("queue index fits u8"); 32],
                                    ),
                                    topic: topic.clone(),
                                    scope: scope.clone(),
                                },
                                offset: 0,
                                max_bytes: 1,
                            },
                            response,
                        },
                    ))
                    .expect("pre-fill Blob command");
                QueuedApplicationResponse::Blob(received)
            }
        };
        responses.push(queued);
    }
    assert_eq!(sender.capacity(), 0);
    responses
}

async fn assert_explicit_mixed_application_responses(
    responses: Vec<QueuedApplicationResponse>,
) -> (usize, usize) {
    use crate::application::ApplicationErrorKind;

    let mut successes = 0usize;
    let mut unavailable = 0usize;
    for response in responses {
        match response {
            QueuedApplicationResponse::Event(response) => match response
                .await
                .expect("queued Event caller receives an explicit result")
            {
                Ok(_) => successes += 1,
                Err(error) => {
                    unavailable += 1;
                    assert_eq!(error.kind(), ApplicationErrorKind::StateUnavailable);
                    assert_eq!(error.operation(), "status");
                }
            },
            QueuedApplicationResponse::State(response) => match response
                .await
                .expect("queued State caller receives an explicit result")
            {
                Ok(projection) => {
                    successes += 1;
                    assert!(projection.current.is_none());
                    assert!(projection.recoverable.is_empty());
                }
                Err(error) => {
                    unavailable += 1;
                    assert_eq!(error.kind(), ApplicationErrorKind::StateUnavailable);
                    assert_eq!(error.operation(), "state query");
                }
            },
            QueuedApplicationResponse::Record(response) => match response
                .await
                .expect("queued Record caller receives an explicit result")
            {
                Ok(projection) => {
                    successes += 1;
                    assert!(projection.current.is_none());
                    assert!(projection.concurrent.is_empty());
                    assert!(projection.superseded.is_empty());
                    assert!(projection.conflict.is_none());
                }
                Err(error) => {
                    unavailable += 1;
                    assert_eq!(error.kind(), ApplicationErrorKind::StateUnavailable);
                    assert_eq!(error.operation(), "record query");
                }
            },
            QueuedApplicationResponse::Blob(response) => match response
                .await
                .expect("queued Blob caller receives an explicit result")
            {
                Ok(page) => {
                    successes += 1;
                    assert_eq!(page.len(), 1);
                }
                Err(error) if error.kind() == ApplicationErrorKind::StateUnavailable => {
                    unavailable += 1;
                    assert_eq!(error.operation(), "blob read page");
                }
                Err(error) => {
                    successes += 1;
                    assert!(matches!(
                        error.operation(),
                        "blob read page" | "blob stream read"
                    ));
                    assert!(matches!(
                        error.kind(),
                        ApplicationErrorKind::NotFound
                            | ApplicationErrorKind::RequestRejected
                            | ApplicationErrorKind::UnauthorizedOrRevoked
                            | ApplicationErrorKind::PolicyUnsettled
                            | ApplicationErrorKind::ResourceLimit
                    ));
                }
            },
        }
    }
    (successes, unavailable)
}

async fn assert_explicit_status_responses(
    responses: Vec<
        oneshot::Receiver<Result<SelectedEventStatus, crate::application::ApplicationError>>,
    >,
) -> (usize, usize) {
    use crate::application::{ApplicationErrorKind, EventSyncStatus};

    let mut successes = 0usize;
    let mut unavailable = 0usize;
    for response in responses {
        match response
            .await
            .expect("queued caller receives an explicit result")
        {
            Ok(status) => {
                successes += 1;
                assert!(matches!(
                    status.sync,
                    EventSyncStatus::Offline
                        | EventSyncStatus::AwaitingAuthenticatedContact
                        | EventSyncStatus::LastContactComplete
                        | EventSyncStatus::WorkRemained
                        | EventSyncStatus::PolicyChangedSinceContact
                ));
            }
            Err(error) => {
                unavailable += 1;
                assert_eq!(error.kind(), ApplicationErrorKind::StateUnavailable);
                assert_eq!(error.operation(), "status");
            }
        }
    }
    (successes, unavailable)
}

fn spawn_saturated_status_callers(
    callers: &mut JoinSet<usize>,
    selected: &SelectedEventHandle,
    authenticated_contact_observed: Arc<AtomicBool>,
) {
    use crate::application::ApplicationErrorKind;

    for _ in 0..APPLICATION_COMMAND_CAPACITY * 2 {
        let selected = selected.clone();
        let authenticated_contact_observed = authenticated_contact_observed.clone();
        callers.spawn(async move {
            let mut successes = 0usize;
            loop {
                match selected.status().await {
                    Ok(status) => {
                        successes = successes.saturating_add(1);
                        if status.authenticated_contacts > 0 {
                            authenticated_contact_observed.store(true, Ordering::Release);
                        }
                    }
                    Err(error) => {
                        assert_eq!(error.kind(), ApplicationErrorKind::StateUnavailable);
                        assert_eq!(error.operation(), "status");
                        return successes;
                    }
                }
            }
        });
    }
}

#[tokio::test]
async fn oversized_run_for_is_rejected_before_readiness_or_state_mutation() {
    let state = root("oversized-run-for");
    let (application_sender, application_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let application_admission = Arc::new(AtomicBool::new(true));
    let (shutdown_sender, shutdown_receiver) = mpsc::channel(1);
    let (ready_sender, ready_receiver) = oneshot::channel();
    let actor = tokio::spawn(run_node_actor(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: test_mission(),
            peers: Vec::new(),
            mutable_interests: Default::default(),
            sync_interval: Duration::from_secs(60),
            run_for: Some(Duration::MAX),
            application: NodeApplication::Relay,
        },
        application_receiver,
        application_admission,
        shutdown_receiver,
        ready_sender,
    ));
    let error = timeout(Duration::from_secs(5), actor)
        .await
        .expect("oversized run_for rejection deadline")
        .expect("actor must return an error rather than panic")
        .expect_err("oversized run_for must fail");
    assert!(
        matches!(&error, NodeError::Configuration(message) if message.contains("run_for exceeds the monotonic clock")),
        "unexpected oversized run_for error: {error}"
    );
    assert!(
        ready_receiver.await.is_err(),
        "oversized run_for must fail before readiness"
    );
    assert!(
        !state.exists(),
        "oversized run_for must fail before state mutation"
    );

    drop(application_sender);
    drop(shutdown_sender);
}

#[tokio::test]
async fn run_for_preempts_a_saturated_application_queue_and_closes_every_caller() {
    use crate::application::ApplicationErrorKind;

    let state = root("run-for-saturated-application-queue");
    let mission = test_mission();
    let identity = mission.identity();
    let mission_authority = mission.mission_authority_id();
    let (application_sender, application_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let application_admission = Arc::new(AtomicBool::new(true));
    let selected = SelectedEventHandle::new(
        application_sender.clone(),
        application_admission.clone(),
        identity,
        mission_authority,
    );
    let selected_state = SelectedStateHandle::new(
        application_sender.clone(),
        application_admission.clone(),
        identity,
        mission_authority,
    );
    let selected_record = SelectedRecordHandle::new(
        application_sender.clone(),
        application_admission.clone(),
        identity,
        mission_authority,
    );
    let selected_blob = SelectedBlobHandle::new(
        application_sender.clone(),
        mpsc::channel(1).0,
        application_admission.clone(),
        identity,
        mission_authority,
    );
    let responses = prefill_mixed_application_commands(&application_sender);

    let (shutdown_sender, shutdown_receiver) = mpsc::channel(1);
    let (ready_sender, ready_receiver) = oneshot::channel();
    let actor = tokio::spawn(run_node_actor(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission,
            peers: Vec::new(),
            mutable_interests: Default::default(),
            sync_interval: Duration::from_secs(60),
            run_for: Some(Duration::from_millis(250)),
            application: NodeApplication::Relay,
        },
        application_receiver,
        application_admission.clone(),
        shutdown_receiver,
        ready_sender,
    ));
    let mut callers = JoinSet::new();
    spawn_saturated_status_callers(&mut callers, &selected, Arc::new(AtomicBool::new(false)));
    let state_pressure = {
        use crate::application::StateQuery;

        let selected_state = selected_state.clone();
        tokio::spawn(async move {
            let query = StateQuery {
                topic: Topic::new("opaque").expect("topic"),
                scope: Scope::new("test/runtime").expect("scope"),
                logical_key: b"saturated-state".to_vec(),
                include_recoverable_versions: false,
            };
            let mut successes = 0usize;
            loop {
                match selected_state.query(query.clone()).await {
                    Ok(projection) => {
                        successes = successes.saturating_add(1);
                        assert!(projection.current.is_none());
                        assert!(projection.recoverable.is_empty());
                    }
                    Err(error) => {
                        assert_eq!(error.kind(), ApplicationErrorKind::StateUnavailable);
                        assert_eq!(error.operation(), "state query");
                        return successes;
                    }
                }
            }
        })
    };
    let record_pressure = {
        use crate::application::RecordQuery;

        let selected_record = selected_record.clone();
        tokio::spawn(async move {
            let query = RecordQuery {
                topic: Topic::new("opaque").expect("topic"),
                scope: Scope::new("test/runtime").expect("scope"),
                logical_key: b"saturated-record".to_vec(),
                include_superseded_versions: false,
            };
            let mut successes = 0usize;
            loop {
                match selected_record.query(query.clone()).await {
                    Ok(projection) => {
                        successes = successes.saturating_add(1);
                        assert!(projection.current.is_none());
                        assert!(projection.concurrent.is_empty());
                        assert!(projection.superseded.is_empty());
                        assert!(projection.conflict.is_none());
                    }
                    Err(error) => {
                        assert_eq!(error.kind(), ApplicationErrorKind::StateUnavailable);
                        assert_eq!(error.operation(), "record query");
                        return successes;
                    }
                }
            }
        })
    };
    ready_receiver.await.expect("actor readiness");
    let receipt = timeout(Duration::from_secs(5), actor)
        .await
        .expect("run_for must not be starved by saturated commands")
        .expect("actor task")
        .expect("actor completion");
    assert_eq!(receipt.contacts, 0);
    assert_eq!(receipt.contact_errors, 0);
    assert!(!application_admission.load(Ordering::Acquire));

    let (successes, unavailable) = assert_explicit_mixed_application_responses(responses).await;
    assert_eq!(successes + unavailable, APPLICATION_COMMAND_CAPACITY);
    let expected_callers = APPLICATION_COMMAND_CAPACITY * 2;
    let (completed_callers, pressure_successes) = timeout(Duration::from_secs(5), async {
        let mut completed = 0usize;
        let mut successes = 0usize;
        while let Some(result) = callers.join_next().await {
            completed += 1;
            successes = successes.saturating_add(result.expect("status pressure task"));
        }
        (completed, successes)
    })
    .await
    .expect("every saturated status caller closes explicitly");
    assert_eq!(completed_callers, expected_callers);
    let state_pressure_successes = timeout(Duration::from_secs(5), state_pressure)
        .await
        .expect("saturated State caller closes explicitly")
        .expect("State pressure task");
    let record_pressure_successes = timeout(Duration::from_secs(5), record_pressure)
        .await
        .expect("saturated Record caller closes explicitly")
        .expect("Record pressure task");
    assert!(
        successes + pressure_successes + state_pressure_successes + record_pressure_successes > 0,
        "the nonzero run_for interval must admit work before its deadline"
    );
    assert!(
        unavailable + completed_callers > 0,
        "the run_for deadline must close callers with StateUnavailable"
    );
    let closed = selected
        .status()
        .await
        .expect_err("retained handle closes with the actor");
    assert_eq!(closed.kind(), ApplicationErrorKind::StateUnavailable);
    assert_eq!(closed.operation(), "status");
    let closed = selected_state
        .query(crate::application::StateQuery {
            topic: Topic::new("opaque").expect("topic"),
            scope: Scope::new("test/runtime").expect("scope"),
            logical_key: b"closed-state".to_vec(),
            include_recoverable_versions: false,
        })
        .await
        .expect_err("retained State handle closes with the actor");
    assert_eq!(closed.kind(), ApplicationErrorKind::StateUnavailable);
    assert_eq!(closed.operation(), "state query");
    let closed = selected_record
        .query(crate::application::RecordQuery {
            topic: Topic::new("opaque").expect("topic"),
            scope: Scope::new("test/runtime").expect("scope"),
            logical_key: b"closed-record".to_vec(),
            include_superseded_versions: false,
        })
        .await
        .expect_err("retained Record handle closes with the actor");
    assert_eq!(closed.kind(), ApplicationErrorKind::StateUnavailable);
    assert_eq!(closed.operation(), "record query");
    let closed = selected_blob
        .read_page(crate::application::BlobReadPageRequest {
            blob: crate::application::BlobReadRequest {
                id: crate::application::BlobId::from_bytes([0x5b; 32]),
                topic: Topic::new("opaque").expect("topic"),
                scope: Scope::new("test/runtime").expect("scope"),
            },
            offset: 0,
            max_bytes: 1,
        })
        .await
        .expect_err("retained Blob handle closes with the actor");
    assert_eq!(closed.kind(), ApplicationErrorKind::StateUnavailable);
    assert_eq!(closed.operation(), "blob read page");

    drop(selected);
    drop(selected_state);
    drop(selected_record);
    drop(selected_blob);
    drop(application_sender);
    drop(shutdown_sender);
    fs::remove_dir_all(state).expect("cleanup saturated application state");
}

#[tokio::test]
async fn authenticated_contact_status_progresses_with_saturated_application_queues() {
    let root = root("authenticated-contact-saturated-application-queues");
    let left_state = root.join("left");
    let right_state = root.join("right");
    let mut issued = issue_missions(2);
    let right_mission = issued.pop().expect("right mission");
    let left_mission = issued.pop().expect("left mission");
    let left_mission_id = left_mission.identity;
    let right_mission_id = right_mission.identity;
    let left_mission_authority = left_mission.credentials.mission_authority_id();
    let right_mission_authority = right_mission.credentials.mission_authority_id();
    let left_carrier = {
        let identity = NodeIdentity::load_or_create(&left_state).expect("left carrier identity");
        let carrier = identity.id();
        drop(identity);
        carrier
    };
    let right_carrier = {
        let identity = NodeIdentity::load_or_create(&right_state).expect("right carrier identity");
        let carrier = identity.id();
        drop(identity);
        carrier
    };
    #[cfg(unix)]
    for state in [&left_state, &right_state] {
        fs::set_permissions(state, fs::Permissions::from_mode(0o700))
            .expect("owner-only saturated contact state");
    }
    let (left_sender, left_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let left_admission = Arc::new(AtomicBool::new(true));
    let left_selected = SelectedEventHandle::new(
        left_sender.clone(),
        left_admission.clone(),
        left_mission_id,
        left_mission_authority,
    );
    let left_prefilled = prefill_status_commands(&left_sender);
    let (left_shutdown, left_shutdown_receiver) = mpsc::channel(1);
    let (left_ready, left_readiness) = oneshot::channel();

    let (right_sender, right_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let right_admission = Arc::new(AtomicBool::new(true));
    let right_selected = SelectedEventHandle::new(
        right_sender.clone(),
        right_admission.clone(),
        right_mission_id,
        right_mission_authority,
    );
    let right_prefilled = prefill_status_commands(&right_sender);
    let (right_shutdown, right_shutdown_receiver) = mpsc::channel(1);
    let (right_ready, right_readiness) = oneshot::channel();

    let left_contact_observed = Arc::new(AtomicBool::new(false));
    let right_contact_observed = Arc::new(AtomicBool::new(false));
    let mut callers = JoinSet::new();
    spawn_saturated_status_callers(&mut callers, &left_selected, left_contact_observed.clone());
    spawn_saturated_status_callers(
        &mut callers,
        &right_selected,
        right_contact_observed.clone(),
    );
    let placeholder = SocketAddr::from(([127, 0, 0, 1], 9));
    let (left_actor, right_actor) = if left_carrier > right_carrier {
        let left_actor = tokio::spawn(run_node_actor(
            NodeConfig {
                state: left_state,
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                mission: left_mission.credentials,
                peers: vec![MissionExpectedPeer {
                    carrier: ExpectedPeer {
                        id: right_carrier,
                        address: placeholder,
                    },
                    mission: right_mission_id,
                }],
                mutable_interests: Default::default(),
                sync_interval: Duration::from_nanos(1),
                run_for: None,
                application: NodeApplication::Relay,
            },
            left_receiver,
            left_admission.clone(),
            left_shutdown_receiver,
            left_ready,
        ));
        let left_address = timeout(Duration::from_secs(10), left_readiness)
            .await
            .expect("left responder becomes ready")
            .expect("left responder readiness")
            .bound_sockets
            .into_iter()
            .find(SocketAddr::is_ipv4)
            .expect("left responder IPv4 endpoint");
        let right_actor = tokio::spawn(run_node_actor(
            NodeConfig {
                state: right_state,
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                mission: right_mission.credentials,
                peers: vec![MissionExpectedPeer {
                    carrier: ExpectedPeer {
                        id: left_carrier,
                        address: left_address,
                    },
                    mission: left_mission_id,
                }],
                mutable_interests: Default::default(),
                sync_interval: Duration::from_nanos(1),
                run_for: None,
                application: NodeApplication::Relay,
            },
            right_receiver,
            right_admission.clone(),
            right_shutdown_receiver,
            right_ready,
        ));
        timeout(Duration::from_secs(10), right_readiness)
            .await
            .expect("right initiator becomes ready")
            .expect("right initiator readiness");
        (left_actor, right_actor)
    } else {
        let right_actor = tokio::spawn(run_node_actor(
            NodeConfig {
                state: right_state,
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                mission: right_mission.credentials,
                peers: vec![MissionExpectedPeer {
                    carrier: ExpectedPeer {
                        id: left_carrier,
                        address: placeholder,
                    },
                    mission: left_mission_id,
                }],
                mutable_interests: Default::default(),
                sync_interval: Duration::from_nanos(1),
                run_for: None,
                application: NodeApplication::Relay,
            },
            right_receiver,
            right_admission.clone(),
            right_shutdown_receiver,
            right_ready,
        ));
        let right_address = timeout(Duration::from_secs(10), right_readiness)
            .await
            .expect("right responder becomes ready")
            .expect("right responder readiness")
            .bound_sockets
            .into_iter()
            .find(SocketAddr::is_ipv4)
            .expect("right responder IPv4 endpoint");
        let left_actor = tokio::spawn(run_node_actor(
            NodeConfig {
                state: left_state,
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                mission: left_mission.credentials,
                peers: vec![MissionExpectedPeer {
                    carrier: ExpectedPeer {
                        id: right_carrier,
                        address: right_address,
                    },
                    mission: right_mission_id,
                }],
                mutable_interests: Default::default(),
                sync_interval: Duration::from_nanos(1),
                run_for: None,
                application: NodeApplication::Relay,
            },
            left_receiver,
            left_admission.clone(),
            left_shutdown_receiver,
            left_ready,
        ));
        timeout(Duration::from_secs(10), left_readiness)
            .await
            .expect("left initiator becomes ready")
            .expect("left initiator readiness");
        (left_actor, right_actor)
    };

    timeout(Duration::from_secs(35), async {
        loop {
            if left_contact_observed.load(Ordering::Acquire)
                && right_contact_observed.load(Ordering::Acquire)
            {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("authenticated completion and status must outrank saturated commands");

    left_admission.store(false, Ordering::Release);
    right_admission.store(false, Ordering::Release);
    let (left_shutdown_result, right_shutdown_result) =
        tokio::join!(left_shutdown.send(()), right_shutdown.send(()));
    assert!(left_shutdown_result.is_ok());
    assert!(right_shutdown_result.is_ok());
    let (left_receipt, right_receipt) = timeout(Duration::from_secs(10), async {
        let (left, right) = tokio::join!(left_actor, right_actor);
        (
            left.expect("left actor task")
                .expect("left actor completion"),
            right
                .expect("right actor task")
                .expect("right actor completion"),
        )
    })
    .await
    .expect("saturated actors shut down promptly");
    assert!(left_receipt.contacts > 0);
    assert!(right_receipt.contacts > 0);
    let (left_successes, left_unavailable) = assert_explicit_status_responses(left_prefilled).await;
    let (right_successes, right_unavailable) =
        assert_explicit_status_responses(right_prefilled).await;
    assert_eq!(
        left_successes + left_unavailable,
        APPLICATION_COMMAND_CAPACITY
    );
    assert_eq!(
        right_successes + right_unavailable,
        APPLICATION_COMMAND_CAPACITY
    );

    let expected_callers = APPLICATION_COMMAND_CAPACITY * 4;
    let (completed_callers, successful_statuses) = timeout(Duration::from_secs(5), async {
        let mut completed = 0usize;
        let mut successes = 0usize;
        while let Some(result) = callers.join_next().await {
            completed += 1;
            successes = successes.saturating_add(result.expect("status pressure task"));
        }
        (completed, successes)
    })
    .await
    .expect("all saturated status callers close explicitly");
    assert_eq!(completed_callers, expected_callers);
    assert!(successful_statuses > 0);

    drop(left_selected);
    drop(right_selected);
    drop(left_sender);
    drop(right_sender);
    drop(left_shutdown);
    drop(right_shutdown);
    fs::remove_dir_all(root).expect("cleanup saturated contact state");
}
