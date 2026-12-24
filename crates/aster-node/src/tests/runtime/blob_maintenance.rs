use super::*;

#[test]
fn profile5_blob_error_boundary_does_not_expose_internal_detail() {
    let internal =
        blob_stream::expected_pack_wire_len(u64::MAX).expect_err("wire length must overflow");
    assert!(internal.to_string().contains("wire length overflow"));

    let NodeError::Protocol(public) = profile5_blob_network_error(internal) else {
        panic!("profile-5 failure must remain a protocol error");
    };
    assert_eq!(public, "profile-5 Blob framing failed");
    assert!(!public.contains("overflow"));
}

#[test]
fn blob_retry_boundaries_preserve_only_equivalent_second_capacity_errors() {
    let original = StoreError::Blob(BlobStoreError::NetworkStagingRowLimitExceeded {
        current: 4,
        incoming: 1,
        limit: 4,
    });
    let equivalent = StoreError::Blob(BlobStoreError::NetworkStagingRowLimitExceeded {
        current: 5,
        incoming: 1,
        limit: 4,
    });
    let invariant = StoreError::Blob(BlobStoreError::SchemaInvariant(
        "injected second-attempt invariant",
    ));

    for boundary in ["local", "staging", "carrier append", "promotion"] {
        assert!(
            equivalent_blob_capacity_error(&original, &equivalent),
            "{boundary} must preserve an equivalent capacity rejection"
        );
        assert!(
            !equivalent_blob_capacity_error(&original, &invariant),
            "{boundary} must propagate a second-attempt invariant"
        );
    }
}

#[test]
fn blob_operational_priority_gate_tracks_every_live_worker_permit() {
    let gate = BlobOperationalPriorityGate::default();
    assert_eq!(gate.outstanding(), 0);
    let active = gate.acquire();
    assert_eq!(gate.outstanding(), 1);
    let queued = gate.acquire();
    assert_eq!(gate.outstanding(), 2);
    drop(active);
    assert_eq!(gate.outstanding(), 1);
    drop(queued);
    assert_eq!(gate.outstanding(), 0);
}

#[test]
fn blob_runtime_maintenance_budget_covers_one_atomic_maximum_fanout_expiry() {
    let maximum_expiry_rows = 6 + 4 * aster_redb_store::MAX_BLOB_SUBSCRIPTIONS;
    assert!(
        blob_maintenance_runtime_budget().rows() >= maximum_expiry_rows,
        "the production maintenance budget must fit one bounded publication expiry unit"
    );
    assert_eq!(
        blob_maintenance_runtime_budget().rows(),
        aster_redb_store::MAX_BLOB_POLICY_RETIREMENT_ROWS,
        "the production row budget is the exact maximum initial-retirement unit"
    );
    assert_eq!(
        blob_maintenance_runtime_budget().bytes(),
        aster_redb_store::MAX_BLOB_POLICY_RETIREMENT_BYTES,
        "the production byte budget is the proven maximum initial-retirement bound"
    );
}

#[test]
fn blob_retirement_wake_delay_is_clock_safe_and_conservative() {
    let clock_id = [0xd7; 16];
    let deadline = CustodySample {
        clock_id,
        tick_ms: 100,
    };
    assert_eq!(
        blob_retirement_wake_delay(
            Some(deadline),
            CustodySample {
                clock_id,
                tick_ms: 90,
            },
        ),
        Some(Duration::from_millis(10)),
        "a lower current tick waits out the full remaining lower-bound interval"
    );
    assert_eq!(
        blob_retirement_wake_delay(
            Some(deadline),
            CustodySample {
                clock_id,
                tick_ms: 101,
            },
        ),
        Some(Duration::ZERO),
        "an elapsed same-domain deadline is immediately eligible"
    );
    assert_eq!(
        blob_retirement_wake_delay(
            Some(deadline),
            CustodySample {
                clock_id: [0xd6; 16],
                tick_ms: 101,
            },
        ),
        None,
        "a different continuity domain cannot authorize an expiry wake"
    );
    assert_eq!(
        blob_retirement_wake_delay(
            None,
            CustodySample {
                clock_id,
                tick_ms: 101,
            },
        ),
        None
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn promotion_integrity_rejects_dequeued_and_queued_commands() {
    use crate::application::{
        ApplicationErrorKind, BlobLiveWaitObservation, BlobPublishFinalization,
    };
    let fixture = tokio::task::block_in_place(|| {
        crate::application::promotion_failure_fixture(ApplicationErrorKind::Integrity)
    });
    let admission = Arc::new(AtomicBool::new(true));
    let priority = BlobOperationalPriorityGate::default();
    let (sender, commands) = mpsc::channel(2);
    let (worker_reached, mut reached) = mpsc::unbounded_channel();
    let worker_release = Arc::new(tokio::sync::Notify::new());
    let gate = BlobMaintenanceTestGate {
        starts: Arc::new(AtomicUsize::new(0)),
        first_block: None,
        schedule_observations: None,
        completed_progress: None,
        block_periodic: false,
        startup_page_entries: Arc::new(AtomicUsize::new(0)),
        startup_pages: Arc::new(AtomicUsize::new(0)),
        startup_before_worker: Arc::new(AtomicBool::new(false)),
        worker_constructed: Arc::new(AtomicBool::new(false)),
        worker_reached: Some(worker_reached),
        worker_release: Some(worker_release.clone()),
        retirement_deadline: None,
    };
    sender
        .try_send(BlobWorkerCommand {
            command: fixture.finish,
            _permit: priority.acquire(),
        })
        .unwrap_or_else(|_| panic!("enqueue finish"));
    let mut worker = tokio::spawn(run_selected_blob_worker(
        fixture.node,
        commands,
        admission.clone(),
        false,
        Some(gate),
    ));
    reached.recv().await.unwrap();
    worker_release.notify_one();
    let BlobPublishFinalization::Scheduled(completion) = fixture.scheduled.await.unwrap().unwrap()
    else {
        panic!("fresh stream must schedule promotion");
    };
    let mut waits = fixture.waits;
    assert_eq!(waits.recv().await, Some(BlobLiveWaitObservation::Idle));
    tokio::task::block_in_place(|| {
        fixture
            .started
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
    });
    let (response, dequeued) = oneshot::channel();
    sender
        .try_send(BlobWorkerCommand {
            command: SelectedBlobCommand::CapacityStatus { response },
            _permit: priority.acquire(),
        })
        .unwrap_or_else(|_| panic!("enqueue command held before execution"));
    reached.recv().await.unwrap();
    let mut queued = Vec::new();
    for _ in 0..2 {
        let (response, received) = oneshot::channel();
        sender
            .try_send(BlobWorkerCommand {
                command: SelectedBlobCommand::CapacityStatus { response },
                _permit: priority.acquire(),
            })
            .unwrap_or_else(|_| panic!("fill command queue"));
        queued.push(received);
    }
    assert_eq!(sender.capacity(), 0);
    drop(completion);
    *fixture.release.0.lock().unwrap() = true;
    fixture.release.1.notify_all();
    tokio::task::block_in_place(|| {
        fixture
            .finished
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
    });
    worker_release.notify_one();
    let result = tokio::time::timeout(Duration::from_secs(2), &mut worker).await;
    if result.is_err() {
        drop(sender);
        for _ in 0..2 {
            reached.recv().await.unwrap();
            worker_release.notify_one();
        }
        worker.await.unwrap().unwrap();
        panic!("promotion Integrity did not reject queued commands");
    }
    assert!(matches!(
        result.unwrap().unwrap(),
        Err(NodeError::FatalBlobCoherence(_))
    ));
    assert!(
        dequeued.await.is_err(),
        "command already dequeued must not execute after fatal"
    );
    for received in queued {
        assert_eq!(
            received.await.unwrap().unwrap_err().kind(),
            ApplicationErrorKind::StateUnavailable
        );
    }
    assert!(!admission.load(Ordering::Acquire));
    assert!(sender.is_closed());
    assert_eq!(priority.outstanding(), 0);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn promotion_ordinary_expiry_and_panic_keep_worker_available() {
    use crate::application::{
        ApplicationErrorKind, BlobLiveWaitObservation, BlobPublishFinalization,
    };
    // Break caught: treating all asynchronous errors as fatal would turn
    // normal expiry or the existing panic classification into actor failure.
    for expected in [
        ApplicationErrorKind::ExpiredOrRetired,
        ApplicationErrorKind::StateUnavailable,
    ] {
        let fixture =
            tokio::task::block_in_place(|| crate::application::promotion_failure_fixture(expected));
        let admission = Arc::new(AtomicBool::new(true));
        let priority = BlobOperationalPriorityGate::default();
        let (sender, commands) = mpsc::channel(1);
        sender
            .try_send(BlobWorkerCommand {
                command: fixture.finish,
                _permit: priority.acquire(),
            })
            .unwrap_or_else(|_| panic!("enqueue finish"));
        let mut worker = tokio::spawn(run_selected_blob_worker(
            fixture.node,
            commands,
            admission.clone(),
            false,
            None,
        ));
        let mut waits = fixture.waits;
        let BlobPublishFinalization::Scheduled(completion) =
            fixture.scheduled.await.unwrap().unwrap()
        else {
            panic!("fresh stream must schedule promotion");
        };
        assert_eq!(waits.recv().await, Some(BlobLiveWaitObservation::Idle));
        tokio::task::block_in_place(|| {
            fixture
                .started
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
        });
        fixture.custody_clock.set_injected_tick(151).unwrap();
        *fixture.release.0.lock().unwrap() = true;
        fixture.release.1.notify_all();
        assert_eq!(completion.await.unwrap().unwrap_err().kind(), expected);
        let (response, received) = oneshot::channel();
        sender
            .send(BlobWorkerCommand {
                command: SelectedBlobCommand::CapacityStatus { response },
                _permit: priority.acquire(),
            })
            .await
            .unwrap_or_else(|_| panic!("ordinary failure keeps worker open"));
        assert!(received.await.unwrap().is_ok());
        assert!(admission.load(Ordering::Acquire));
        drop(sender);
        tokio::time::timeout(Duration::from_secs(5), &mut worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(priority.outstanding(), 0);
    }
}

#[cfg(unix)]
async fn assert_promotion_integrity_stops_worker(drop_completion: bool, close_input: bool) {
    // Break caught: only reporting a background Integrity to the caller
    // leaves an idle actor alive, or loses a late error during joined shutdown.
    use crate::application::{
        ApplicationErrorKind, BlobLiveWaitObservation, BlobPublishFinalization,
    };
    let fixture = tokio::task::block_in_place(|| {
        crate::application::promotion_failure_fixture(ApplicationErrorKind::Integrity)
    });
    let admission = Arc::new(AtomicBool::new(true));
    let priority = BlobOperationalPriorityGate::default();
    let (sender, commands) = mpsc::channel(2);
    sender
        .try_send(BlobWorkerCommand {
            command: fixture.finish,
            _permit: priority.acquire(),
        })
        .unwrap_or_else(|_| panic!("enqueue finish"));
    let mut worker = tokio::spawn(run_selected_blob_worker(
        fixture.node,
        commands,
        admission.clone(),
        false,
        None,
    ));
    let mut waits = fixture.waits;
    let BlobPublishFinalization::Scheduled(completion) = fixture.scheduled.await.unwrap().unwrap()
    else {
        panic!("fresh stream must schedule promotion");
    };
    tokio::task::block_in_place(|| {
        fixture
            .started
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
    });
    assert_eq!(waits.recv().await, Some(BlobLiveWaitObservation::Idle));
    let completion = if drop_completion {
        drop(completion);
        None
    } else {
        Some(completion)
    };
    let mut sender = Some(sender);
    if close_input {
        drop(sender.take());
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match waits.recv().await.expect("worker wait observer stays open") {
                    BlobLiveWaitObservation::Closed => break,
                    BlobLiveWaitObservation::Idle => {}
                }
            }
        })
        .await
        .expect("worker observes channel close before promotion release");
        assert!(
            !worker.is_finished(),
            "shutdown must still own the gated promotion"
        );
    }
    *fixture.release.0.lock().unwrap() = true;
    fixture.release.1.notify_all();
    tokio::task::block_in_place(|| {
        fixture
            .finished
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
    });
    if let Some(completion) = completion {
        assert_eq!(
            completion.await.unwrap().unwrap_err().kind(),
            ApplicationErrorKind::Integrity
        );
    }
    // Keep the sender open: neither a new command nor EOF may be required
    // to deliver the background failure to an idle worker.
    let result = tokio::time::timeout(Duration::from_secs(2), &mut worker).await;
    if result.is_err() {
        drop(sender.take());
        worker.await.unwrap().unwrap();
        panic!("promotion Integrity did not wake and stop idle worker");
    }
    assert!(matches!(
        result.unwrap().unwrap(),
        Err(NodeError::FatalBlobCoherence(_))
    ));
    assert!(!admission.load(Ordering::Acquire));
    assert_eq!(priority.outstanding(), 0);
    if let Some(sender) = sender {
        assert!(sender.is_closed());
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn promotion_integrity_wakes_idle_worker_with_attached_completion() {
    assert_promotion_integrity_stops_worker(false, false).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn promotion_integrity_wakes_idle_worker_with_dropped_completion() {
    assert_promotion_integrity_stops_worker(true, false).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn promotion_integrity_during_channel_close_is_fatal_after_join() {
    assert_promotion_integrity_stops_worker(true, true).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blob_retirement_deadline_defers_to_queued_request_and_resumes() {
    assert_blob_retirement_deadline_priority(true).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blob_retirement_deadline_defers_to_worker_and_resumes() {
    assert_blob_retirement_deadline_priority(false).await;
}

#[cfg(unix)]
async fn assert_blob_retirement_deadline_priority(queued_request: bool) {
    // Break caught: cleanup must defer to this exact operational state,
    // then resume from the real retirement deadline rather than leaving
    // retained evidence until the much longer synchronization interval.
    let state = root(if queued_request {
        "blob-retirement-deadline-queued"
    } else {
        "blob-retirement-deadline-worker"
    });
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&state)
        .expect("owner-only retirement deadline state");
    let services = control_test_services([0xd8; 32]);
    let mut member = open_test_sealer(&services.member);
    let store = Store::open_for_mission(
        state.join(STORE_FILE),
        services.member.mission_authority_id(),
    )
    .expect("retirement deadline store");
    let source = publish_test_blob(
        &store,
        &mut member,
        &services.topic,
        &services.scope,
        1,
        b"retirement deadline source",
    );

    let recipients = vec![
        ScopeRekeyRecipient::member(services.authority.identity(), vec![services.topic.clone()])
            .expect("deadline authority recipient"),
        ScopeRekeyRecipient::member(services.member.identity(), vec![services.topic.clone()])
            .expect("deadline member recipient"),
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
        .expect("seal deadline epoch-two rekey");
    let verified_rekey = member
        .verify_control(&sealed_rekey)
        .expect("verify deadline epoch-two rekey");
    let outcome = store
        .ingest_verified_control(&verified_rekey, &sealed_rekey)
        .expect("commit deadline epoch-two rekey");
    activate_committed_controls(&store, &mut member, outcome.activated(), None)
        .expect("activate deadline epoch-two rekey");

    let clock_id = [0xd9; 16];
    let retired_at = CustodySample {
        clock_id,
        tick_ms: 100,
    };
    const BLOB_MAINTENANCE_CLASSES: u64 = 6;
    const POLICY_SETUP_AND_COMPLETION_UNITS: u64 = 6;
    let initial_stats = store.blob_stats().expect("deadline fixture Blob stats");
    let root_count = initial_stats
        .publications
        .checked_add(initial_stats.pending_sources)
        .expect("deadline fixture root count fits u64");
    assert_eq!(root_count, 1, "deadline fixture has one Blob root");
    let maintenance_turn_bound = BLOB_MAINTENANCE_CLASSES
        .checked_mul(
            root_count
                .checked_add(POLICY_SETUP_AND_COMPLETION_UNITS)
                .expect("deadline policy unit count fits u64"),
        )
        .expect("deadline maintenance turn bound fits u64");
    let mut retirement = None;
    for _ in 0..maintenance_turn_bound {
        let progress = store
            .run_blob_maintenance_turn_with_sample(
                blob_maintenance_runtime_budget(),
                Some(retired_at),
            )
            .expect("retire deadline Blob");
        retirement = Some(progress);
        if matches!(
            store.get_blob(source),
            Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
        ) {
            break;
        }
    }
    let retirement = retirement.expect("deadline maintenance bound is nonzero");
    assert_eq!(
        retirement.class,
        aster_redb_store::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources
    );
    let final_status = store
        .blob_gc_status(Some(retired_at))
        .expect("deadline post-retirement status");
    assert!(
        matches!(
            store.get_blob(source),
            Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
        ),
        "deadline source must retire within {maintenance_turn_bound} turns; final progress: {retirement:?}; final status: {final_status:?}"
    );
    let retention_deadline = retired_at.tick_ms + 3_888_000_000;
    drop(store);

    let (application_sender, application_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let application_admission = Arc::new(AtomicBool::new(true));
    let (_control_sender, control_receiver) = mpsc::channel(CONTROL_COMMAND_CAPACITY);
    let (shutdown_sender, shutdown_receiver) = mpsc::channel(1);
    let (ready_sender, ready_receiver) = oneshot::channel();
    let (before_loop_ready, before_loop_reached) = oneshot::channel();
    let (before_loop_release, release_loop) = oneshot::channel();
    let (zeroization_queued, _zeroization_observer) = oneshot::channel();
    let starts = Arc::new(AtomicUsize::new(0));
    let (progress_sender, mut progress_receiver) = mpsc::unbounded_channel();
    let (schedule_sender, mut schedule_receiver) = mpsc::unbounded_channel();
    let (worker_reached_sender, mut worker_reached_receiver) = mpsc::unbounded_channel();
    let worker_release = Arc::new(tokio::sync::Notify::new());
    let (deadline_release, deadline_allowed) = tokio::sync::watch::channel(false);
    let actor = tokio::spawn(run_node_actor_inner(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: services.member.clone(),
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
                event_operation_audit: Some(EventOperationAuditTestControl {
                    page_size: 1_024,
                    on_progress: Box::new(|_| {}),
                    completion_error: None,
                    custody_clock: Some(NodeCustodyClock::injected(
                        clock_id,
                        retention_deadline - 40,
                        10,
                    )),
                    terminal_publication_gate: None,
                }),
                before_loop_ready,
                before_loop_release: release_loop,
                zeroization_queued,
                blob_worker_fatal_on_shutdown: false,
                blob_maintenance_gate: Some(BlobMaintenanceTestGate {
                    starts: starts.clone(),
                    first_block: None,
                    schedule_observations: Some(schedule_sender),
                    completed_progress: Some(progress_sender),
                    block_periodic: false,
                    startup_page_entries: Arc::new(AtomicUsize::new(0)),
                    startup_pages: Arc::new(AtomicUsize::new(0)),
                    startup_before_worker: Arc::new(AtomicBool::new(false)),
                    worker_constructed: Arc::new(AtomicBool::new(false)),
                    worker_reached: Some(worker_reached_sender),
                    worker_release: Some(worker_release.clone()),
                    retirement_deadline: Some(BlobRetirementDeadlineTestControl {
                        handling_allowed: deadline_allowed,
                        hold_queued_application: queued_request,
                    }),
                }),
                blob_final_read_gate: None,
                event_group_execution_gate: None,
                outbound_contact: None,
                contact_lifecycle: None,
                initial_peer_contact_activity: Vec::new(),
            }),
        },
    ));
    match timeout(Duration::from_secs(10), ready_receiver)
        .await
        .expect("deadline actor readiness deadline")
    {
        Ok(_) => {}
        Err(error) => panic!(
            "deadline actor readiness failed ({error}); actor={:?}",
            actor.await
        ),
    }
    before_loop_reached.await.expect("deadline actor loop gate");
    let (response, blob_operation) = oneshot::channel();
    // Awaiting send is the enqueue handshake. The actor is still at its
    // loop gate, so it cannot consume this request before send completes.
    application_sender
        .send(SelectedApplicationCommand::Blob(
            SelectedBlobCommand::Subscribe {
                request: BlobSubscriptionRequest {
                    operation_key: b"deadline-operational-priority".to_vec(),
                    topic: services.topic.clone(),
                    scope: services.scope.clone(),
                    include_descendant_scopes: false,
                },
                response,
            },
        ))
        .await
        .unwrap_or_else(|_| panic!("enqueue deadline Blob request"));
    before_loop_release
        .send(())
        .expect("release deadline actor loop");
    if !queued_request {
        timeout(Duration::from_secs(10), worker_reached_receiver.recv())
            .await
            .expect("deadline Blob worker permit deadline")
            .expect("deadline Blob worker permit observation");
    }
    // Queued case: receiving is held until the scheduling decision.
    // Worker case: the worker has signaled that it holds its permit and
    // remains blocked. Let the real deadline be handled in that state.
    deadline_release
        .send(true)
        .expect("allow deadline handling");
    let observation = timeout(Duration::from_secs(10), async {
        loop {
            let observation = schedule_receiver
                .recv()
                .await
                .expect("deadline maintenance schedule observation");
            match observation {
                BlobMaintenanceScheduleObservation::Deferred { .. } => {}
                BlobMaintenanceScheduleObservation::DeadlineDeferred { .. } => {
                    break observation;
                }
                BlobMaintenanceScheduleObservation::Started => {
                    panic!("cleanup started before the deadline deferral");
                }
            }
        }
    })
    .await
    .expect("real deadline must defer before the 60-second sync interval");
    assert_eq!(
        observation,
        BlobMaintenanceScheduleObservation::DeadlineDeferred {
            queued_application: queued_request,
            blob_outstanding: usize::from(!queued_request),
        }
    );
    assert_eq!(starts.load(Ordering::Acquire), 0);
    if queued_request {
        timeout(Duration::from_secs(10), worker_reached_receiver.recv())
            .await
            .expect("deferred queued request dispatch deadline")
            .expect("deferred queued request reaches worker");
    }
    worker_release.notify_one();
    timeout(Duration::from_secs(10), blob_operation)
        .await
        .expect("deadline Blob operation response deadline")
        .expect("deadline Blob operation response channel")
        .expect("deadline Blob operation succeeds");

    timeout(Duration::from_secs(10), async {
        let mut expired_units = 0usize;
        while expired_units < 2 {
            let progress = progress_receiver
                .recv()
                .await
                .expect("deadline progress channel remains open");
            if progress.class == aster_redb_store::BlobMaintenanceClass::ExpiredRetirementRecords
                && progress.rows_examined != 0
            {
                expired_units += 1;
            }
        }
    })
    .await
    .expect("deadline wake must finish both retained records before the sync interval");
    assert!(
        starts.load(Ordering::Acquire) >= 2,
        "publication and operation expiry require distinct bounded turns"
    );
    shutdown_sender
        .try_send(())
        .expect("deadline actor shutdown");
    timeout(Duration::from_secs(10), actor)
        .await
        .expect("deadline actor shutdown deadline")
        .expect("deadline actor task")
        .expect("deadline actor shutdown");

    let reopened = Store::open_for_mission(
        state.join(STORE_FILE),
        services.member.mission_authority_id(),
    )
    .expect("reopen deadline store after actor");
    assert_eq!(
        reopened
            .blob_gc_status(Some(CustodySample {
                clock_id,
                tick_ms: retention_deadline,
            }))
            .expect("deadline status")
            .retained_publication_records,
        0
    );
    assert_eq!(
        reopened
            .blob_gc_status(Some(CustodySample {
                clock_id,
                tick_ms: retention_deadline,
            }))
            .expect("deadline status")
            .retained_operation_records,
        0
    );
    assert_eq!(
        reopened.get_blob(source).expect("expired source lookup"),
        None
    );
    drop(reopened);
    fs::remove_dir_all(state).expect("deadline maintenance cleanup");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blob_gc_startup_runs_at_most_one_bounded_page() {
    // Break caught: the real actor startup must complete exactly one
    // bounded page before constructing the Blob command worker.
    let state = root("blob-maintenance-real-startup-order");
    let mission = test_mission();
    let (_application_sender, application_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let application_admission = Arc::new(AtomicBool::new(true));
    let (_control_sender, control_receiver) = mpsc::channel(CONTROL_COMMAND_CAPACITY);
    let (shutdown_sender, shutdown_receiver) = mpsc::channel(1);
    let (ready_sender, ready_receiver) = oneshot::channel();
    let (before_loop_ready, before_loop_reached) = oneshot::channel();
    let (before_loop_release, release_loop) = oneshot::channel();
    let (zeroization_queued, _zeroization_observer) = oneshot::channel();
    let startup_page_entries = Arc::new(AtomicUsize::new(0));
    let startup_pages = Arc::new(AtomicUsize::new(0));
    let startup_before_worker = Arc::new(AtomicBool::new(false));
    let worker_constructed = Arc::new(AtomicBool::new(false));
    let gate = BlobMaintenanceTestGate {
        starts: Arc::new(AtomicUsize::new(0)),
        first_block: None,
        schedule_observations: None,
        completed_progress: None,
        block_periodic: false,
        startup_page_entries: startup_page_entries.clone(),
        startup_pages: startup_pages.clone(),
        startup_before_worker: startup_before_worker.clone(),
        worker_constructed: worker_constructed.clone(),
        worker_reached: None,
        worker_release: None,
        retirement_deadline: None,
    };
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
                blob_maintenance_gate: Some(gate),
                blob_final_read_gate: None,
                event_group_execution_gate: None,
                outbound_contact: None,
                contact_lifecycle: None,
                initial_peer_contact_activity: Vec::new(),
            }),
        },
    ));
    match timeout(Duration::from_secs(10), ready_receiver)
        .await
        .expect("startup readiness deadline")
    {
        Ok(_) => {}
        Err(error) => panic!(
            "startup readiness failed ({error}); actor={:?}",
            actor.await
        ),
    }
    before_loop_reached.await.expect("startup loop gate");
    assert_eq!(startup_page_entries.load(Ordering::Acquire), 1);
    assert_eq!(startup_pages.load(Ordering::Acquire), 1);
    assert!(startup_before_worker.load(Ordering::Acquire));
    assert!(worker_constructed.load(Ordering::Acquire));
    shutdown_sender.try_send(()).expect("startup shutdown");
    before_loop_release.send(()).expect("release startup actor");
    timeout(Duration::from_secs(10), actor)
        .await
        .expect("startup actor shutdown deadline")
        .expect("startup actor task")
        .expect("startup actor shutdown");
    fs::remove_dir_all(state).expect("maintenance runtime cleanup");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blob_gc_yields_to_operational_priority_gate() {
    // Break caught: a slow periodic maintenance page must not hold the
    // actor select branch (or its policy lease) while operational work is
    // queued, and a later tick must not launch a second page concurrently.
    let state = root("blob-maintenance-periodic-responsiveness");
    let mission = test_mission();
    let identity = mission.identity();
    let mission_authority = mission.mission_authority_id();
    let (application_sender, application_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let application_admission = Arc::new(AtomicBool::new(true));
    let selected = SelectedBlobHandle::new(
        application_sender.clone(),
        mpsc::channel(1).0,
        application_admission.clone(),
        identity,
        mission_authority,
    );
    let (_control_sender, control_receiver) = mpsc::channel(CONTROL_COMMAND_CAPACITY);
    let (shutdown_sender, shutdown_receiver) = mpsc::channel(1);
    let (ready_sender, ready_receiver) = oneshot::channel();
    let (before_loop_ready, before_loop_reached) = oneshot::channel();
    let (before_loop_release, release_loop) = oneshot::channel();
    let (zeroization_queued, _zeroization_observer) = oneshot::channel();
    let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (first_reached_sender, mut first_reached_receiver) = mpsc::unbounded_channel();
    let (first_release_sender, first_release_receiver) = std_mpsc::sync_channel(1);
    let (schedule_sender, mut schedule_receiver) = mpsc::unbounded_channel();
    let (worker_reached_sender, mut worker_reached_receiver) = mpsc::unbounded_channel();
    let worker_release = Arc::new(tokio::sync::Notify::new());
    let mut actor = tokio::spawn(run_node_actor_inner(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission,
            peers: Vec::new(),
            mutable_interests: Default::default(),
            sync_interval: Duration::from_millis(5),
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
                event_operation_audit: None,
                before_loop_ready,
                before_loop_release: release_loop,
                zeroization_queued,
                blob_worker_fatal_on_shutdown: false,
                blob_maintenance_gate: Some(BlobMaintenanceTestGate {
                    starts: starts.clone(),
                    first_block: Some(BlobMaintenanceTestBlockGate {
                        reached: first_reached_sender,
                        release: Arc::new(StdMutex::new(first_release_receiver)),
                    }),
                    schedule_observations: Some(schedule_sender),
                    completed_progress: None,
                    block_periodic: true,
                    startup_page_entries: Arc::new(AtomicUsize::new(0)),
                    startup_pages: Arc::new(AtomicUsize::new(0)),
                    startup_before_worker: Arc::new(AtomicBool::new(false)),
                    worker_constructed: Arc::new(AtomicBool::new(false)),
                    worker_reached: Some(worker_reached_sender),
                    worker_release: Some(worker_release.clone()),
                    retirement_deadline: None,
                }),
                blob_final_read_gate: None,
                event_group_execution_gate: None,
                outbound_contact: None,
                contact_lifecycle: None,
                initial_peer_contact_activity: Vec::new(),
            }),
        },
    ));
    match timeout(Duration::from_secs(10), ready_receiver)
        .await
        .expect("maintenance actor readiness deadline")
    {
        Ok(_) => {}
        Err(error) => panic!(
            "maintenance actor readiness failed ({error}); actor={:?}",
            (&mut actor).await
        ),
    }
    timeout(Duration::from_secs(10), before_loop_reached)
        .await
        .expect("maintenance actor loop-gate deadline")
        .expect("maintenance actor loop gate");
    let mut blob_operation = tokio::spawn(async move {
        selected
            .subscribe(BlobSubscriptionRequest {
                operation_key: b"maintenance-priority-blob".to_vec(),
                topic: Topic::new("opaque").expect("priority Blob topic"),
                scope: Scope::new("test/runtime").expect("priority Blob scope"),
                include_descendant_scopes: false,
            })
            .await
    });
    before_loop_release
        .send(())
        .expect("release maintenance actor loop");
    timeout(Duration::from_secs(10), worker_reached_receiver.recv())
        .await
        .expect("Blob worker permit deadline")
        .expect("Blob worker permit observation");
    let first_schedule = timeout(Duration::from_secs(10), async {
        loop {
            let observation = schedule_receiver
                .recv()
                .await
                .expect("maintenance schedule observation");
            if matches!(
                observation,
                BlobMaintenanceScheduleObservation::Deferred {
                    blob_outstanding: 1,
                    ..
                }
            ) {
                break observation;
            }
        }
    })
    .await
    .expect("Blob-priority schedule observation deadline");
    assert_eq!(starts.load(Ordering::Acquire), 0);
    worker_release.notify_one();
    let mutation_result = timeout(Duration::from_secs(10), &mut blob_operation)
        .await
        .expect("Blob operation response deadline")
        .expect("Blob operation task");
    timeout(Duration::from_secs(10), first_reached_receiver.recv())
        .await
        .expect("periodic maintenance reaches blocking gate deadline")
        .expect("periodic maintenance reaches blocking gate");

    shutdown_sender
        .try_send(())
        .expect("queue shutdown while maintenance remains blocked");
    let shutdown_observed = timeout(Duration::from_secs(1), async {
        while application_admission.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .is_ok();
    let starts_while_blocked = starts.load(Ordering::Acquire);
    first_release_sender
        .send(())
        .expect("release periodic maintenance");
    timeout(Duration::from_secs(10), actor)
        .await
        .expect("maintenance actor shutdown deadline")
        .expect("maintenance actor task")
        .expect("maintenance actor shutdown");
    assert!(
        shutdown_observed,
        "shutdown was not observed while maintenance was blocked"
    );
    assert_eq!(
        starts_while_blocked, 1,
        "periodic ticks launched more than one maintenance turn"
    );
    assert!(mutation_result.is_ok(), "operational mutation failed");
    assert_eq!(
        first_schedule,
        BlobMaintenanceScheduleObservation::Deferred {
            queued_application: false,
            blob_outstanding: 1,
        },
        "periodic maintenance did not yield to an outstanding Blob worker permit"
    );
    fs::remove_dir_all(state).expect("maintenance responsiveness cleanup");
}

#[test]
fn blob_attempt_observation_survives_retry_until_progress() {
    let services = control_test_services([0x7d; 32]);
    let verifier = open_test_sealer(&services.other);
    let cache = AuthenticatedEventRouteCache::empty(&verifier);
    let publication_id = BlobPublicationStreamId::from_bytes([0x7e; 32]).expect("publication id");
    let source = services.member.identity();

    assert_eq!(
        cache
            .blob_attempt_end_reason(publication_id, source, false, 10, 20)
            .unwrap(),
        None
    );
    cache
        .record_blob_attempt_end(
            publication_id,
            source,
            10,
            20,
            BlobTransferAttemptEndReason::Transport,
        )
        .unwrap();
    assert_eq!(
        cache
            .blob_attempt_end_reason(publication_id, source, false, 10, 20)
            .unwrap(),
        Some(BlobTransferAttemptEndReason::Transport)
    );
    assert_eq!(
        cache
            .blob_attempt_end_reason(publication_id, source, false, 10, 20)
            .unwrap(),
        Some(BlobTransferAttemptEndReason::Transport),
        "a retry without new durable bytes must keep the prior attempt end"
    );
    cache.clear_blob_attempt_end(publication_id).unwrap();
    assert_eq!(
        cache
            .blob_attempt_end_reason(publication_id, source, false, 10, 20)
            .unwrap(),
        None
    );
    cache
        .record_blob_attempt_end(
            publication_id,
            source,
            10,
            20,
            BlobTransferAttemptEndReason::Transport,
        )
        .unwrap();
    assert_eq!(
        cache
            .blob_attempt_end_reason(publication_id, source, false, 11, 20)
            .unwrap(),
        None
    );
}

#[test]
fn blob_attempt_observation_bound_does_not_evict_live_work() {
    let services = control_test_services([0x7d; 32]);
    let verifier = open_test_sealer(&services.other);
    let mut cache = AuthenticatedEventRouteCache::empty(&verifier);
    cache.blob_capacity = 1;
    let first = BlobPublicationStreamId::from_bytes([0x7e; 32]).expect("first publication");
    let second = BlobPublicationStreamId::from_bytes([0x7f; 32]).expect("second publication");
    let source = services.member.identity();
    cache
        .record_blob_attempt_end(
            first,
            source,
            10,
            20,
            BlobTransferAttemptEndReason::Transport,
        )
        .unwrap();

    cache
        .record_blob_attempt_end(
            second,
            source,
            30,
            40,
            BlobTransferAttemptEndReason::Durability,
        )
        .unwrap();

    assert_eq!(
        cache
            .blob_attempt_end_reason(first, source, false, 10, 20)
            .unwrap(),
        Some(BlobTransferAttemptEndReason::Transport)
    );
    assert_eq!(
        cache
            .blob_attempt_end_reason(second, source, false, 30, 40)
            .unwrap(),
        None
    );
}

#[test]
fn blob_node_lease_limits_match_every_bounded_runtime_source() {
    let limits = node_blob_lease_limits().expect("checked node Blob lease bounds");
    assert_eq!(limits.application_pages(), APPLICATION_COMMAND_CAPACITY);
    assert_eq!(
        limits.network_sessions(),
        MAX_INBOUND_CONTACTS
            .checked_add(MAX_OUTBOUND_CONTACTS)
            .expect("network bound")
    );
    assert_eq!(limits.blob_workers(), BLOB_WORKER_CAPACITY);
}

#[expect(
    clippy::too_many_arguments,
    reason = "finite Blob fixture keeps authenticated lifetime inputs explicit"
)]
fn publish_test_finite_blob(
    store: &Store,
    sealer: &mut ReferenceEnvelopeSealer,
    topic: &Topic,
    scope: &Scope,
    epoch: u64,
    plaintext: &[u8],
    ttl_ms: u64,
    forwarding_age_ms: u64,
    sample: CustodySample,
) -> BlobTransferId {
    let prepared = aster_mesh::prepare_blob(
        &mut std::io::Cursor::new(plaintext),
        aster_mesh::SELECTED_BLOB_CHUNK_SIZE,
        aster_mesh::BlobMetadata::new(Some("application/octet-stream".into()), Vec::new())
            .expect("finite Blob metadata"),
    )
    .expect("prepare finite test Blob");
    let finished = {
        let depot = store.blob_depot().expect("finite Blob depot");
        let mut service = sealer
            .blob_service_with_store(scope, topic, epoch, depot)
            .expect("finite Blob service");
        let manifest = service
            .install_prepared(&prepared)
            .expect("install finite prepared Blob");
        let progress = service
            .encrypt_some(
                &mut std::io::Cursor::new(plaintext),
                &manifest,
                prepared.chunk_count(),
            )
            .expect("encrypt finite test Blob");
        assert!(progress.complete);
        service
            .finish_manifest(&manifest)
            .expect("finish finite Blob")
    };
    let policy = store.control_policy_snapshot().expect("finite Blob policy");
    let reservation = store
        .reserve_blob_with_policy(&policy, sealer.identity(), topic, scope)
        .expect("reserve finite Blob causal dot");
    let mut header = reservation
        .header(
            Priority::Routine,
            finished.route_commitment(),
            u64::try_from(finished.manifest_bytes().len()).expect("finite manifest length"),
            epoch,
        )
        .expect("finite Blob header");
    header.ttl_ms = Some(ttl_ms);
    let sealed = sealer
        .seal_blob_manifest(&header, finished.manifest_bytes())
        .expect("seal finite Blob source");
    let route = sealer
        .verify_blob(&sealed.bytes)
        .expect("verify finite Blob route");
    let BlobContentVerification::ContentVerified {
        blob,
        manifest_bytes,
    } = sealer
        .verify_blob_content(route, &sealed.bytes)
        .expect("verify finite Blob content")
    else {
        panic!("publisher lacks finite Blob content grant");
    };
    let plan = blob
        .transfer_plan(&manifest_bytes)
        .expect("finite Blob transfer plan");
    assert_eq!(
        store
            .test_stage_verified_finite_blob_source_with_policy(
                &policy,
                &blob,
                &sealed.bytes,
                &plan,
                forwarding_age_ms,
                sample,
            )
            .expect("stage finite Blob source"),
        BlobSourceStageOutcome::Inserted
    );
    let completion = store
        .completed_pending_blob_with_policy(
            &policy,
            BlobTransferId::new(blob.envelope_id()),
            &blob,
            &manifest_bytes,
            &plan,
        )
        .expect("complete finite Blob source");
    let content = {
        let depot = store
            .blob_depot_for_authenticated_read(&completion)
            .expect("finite authenticated depot");
        let mut reader = sealer
            .blob_service_with_store(scope, topic, epoch, depot)
            .expect("finite Blob content verifier");
        reader
            .verify_blob_content_completion(&blob, &manifest_bytes)
            .expect("finite Blob content completion")
    };
    let lineage = sealer
        .verify_current_blob_lineage(&blob)
        .expect("finite Blob current lineage");
    store
        .apply_verified_blob_with_policy(&policy, &plan, &lineage, &completion, &content)
        .expect("promote finite Blob source");
    BlobTransferId::new(blob.envelope_id())
}

#[test]
fn pressure_cache_reconciliation_removes_pending_claim_and_rejects_wrong_verifier() {
    let state = root("blob-pressure-cache-reconciliation");
    fs::create_dir_all(&state).expect("pressure cache state");
    let services = control_test_services([0xf1; 32]);
    let store = Store::open_for_mission(
        state.join(STORE_FILE),
        services.member.mission_authority_id(),
    )
    .expect("pressure cache store");
    let mut verifier = open_test_sealer(&services.member);
    let evicted = publish_test_blob(
        &store,
        &mut verifier,
        &services.topic,
        &services.scope,
        1,
        b"pressure pending claim fixture",
    );
    let unrelated = publish_test_blob(
        &store,
        &mut verifier,
        &services.topic,
        &services.scope,
        1,
        b"pressure unrelated completed fixture",
    );
    let cache = AuthenticatedEventRouteCache::empty_for_store(&verifier, &store)
        .expect("pressure cache binding");

    let stored = store
        .get_blob(evicted)
        .expect("claim fixture lookup")
        .expect("claim fixture source");
    let route = verifier
        .verify_blob(&stored.sealed)
        .expect("claim fixture route");
    let BlobContentVerification::ContentVerified {
        blob,
        manifest_bytes,
    } = verifier
        .verify_blob_content(route, &stored.sealed)
        .expect("claim fixture content")
    else {
        panic!("claim fixture lost content grant")
    };
    let projection = store
        .blob_source_projection(evicted)
        .expect("claim fixture projection lookup")
        .expect("claim fixture projection");
    let depot_completion = store
        .blob_depot()
        .and_then(|mut depot| depot.completed_blob(&blob, &manifest_bytes))
        .expect("claim fixture depot completion");
    let mut pending_claim = AuthenticatedBlobRouteClaim::from_verified(
        &store,
        &blob,
        &stored.sealed,
        &projection.source,
        projection.retention,
        Some(depot_completion),
    )
    .expect("synthetic pending cache claim");
    pending_claim.retention = BlobSourceRetention::Pending;
    pending_claim.depot_completion = None;
    cache
        .insert_blob(&verifier, pending_claim)
        .expect("cache pending claim");
    let unrelated_stored = store
        .get_blob(unrelated)
        .expect("unrelated source lookup")
        .expect("unrelated source");
    let unrelated_route = verifier
        .verify_blob(&unrelated_stored.sealed)
        .expect("unrelated route");
    let BlobContentVerification::ContentVerified {
        blob: unrelated_blob,
        manifest_bytes: unrelated_manifest,
    } = verifier
        .verify_blob_content(unrelated_route, &unrelated_stored.sealed)
        .expect("unrelated content")
    else {
        panic!("unrelated source lost content grant")
    };
    let unrelated_projection = store
        .blob_source_projection(unrelated)
        .expect("unrelated projection lookup")
        .expect("unrelated projection");
    let unrelated_completion = store
        .blob_depot()
        .and_then(|mut depot| depot.completed_blob(&unrelated_blob, &unrelated_manifest))
        .expect("unrelated completion");
    cache
        .insert_blob(
            &verifier,
            AuthenticatedBlobRouteClaim::from_verified(
                &store,
                &unrelated_blob,
                &unrelated_stored.sealed,
                &unrelated_projection.source,
                unrelated_projection.retention,
                Some(unrelated_completion),
            )
            .expect("unrelated completed claim"),
        )
        .expect("cache unrelated claim");

    let wrong_verifier = open_test_sealer(&services.other);
    let lifecycle = cache.lock_blob_lifecycle().expect("pressure cache lock");
    assert!(matches!(
        cache.remove_evicted_blobs(&wrong_verifier, &[evicted], &lifecycle),
        Err(NodeError::Protocol(_))
    ));
    assert!(cache.has_blob_claim_for_test(evicted));

    cache
        .remove_evicted_blobs(&verifier, &[evicted], &lifecycle)
        .expect("remove exact evicted cache state");
    assert!(!cache.has_blob_claim_for_test(evicted));
    assert!(cache.has_blob_claim_for_test(unrelated));

    drop(lifecycle);
    drop(store);
    fs::remove_dir_all(state).expect("pressure cache cleanup");
}

#[test]
fn startup_blob_rebuild_skips_retired_publications_after_reopen() {
    // Production mutation caught: passing a retired publication row to
    // the live metadata decoder makes startup source reconstruction fail.
    let state = root("startup-retired-blob-rebuild");
    fs::create_dir_all(&state).expect("startup retired Blob state");
    let services = control_test_services([0xd7; 32]);
    let mut member = open_test_sealer(&services.member);
    let store = Store::open_for_mission(state.join(STORE_FILE), member.mission_authority_id())
        .expect("startup retired Blob store");
    let source = publish_test_blob(
        &store,
        &mut member,
        &services.topic,
        &services.scope,
        1,
        b"startup retired Blob source",
    );

    let recipients = vec![
        ScopeRekeyRecipient::member(services.authority.identity(), vec![services.topic.clone()])
            .expect("startup authority recipient"),
        ScopeRekeyRecipient::member(services.member.identity(), vec![services.topic.clone()])
            .expect("startup member recipient"),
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
        .expect("seal startup epoch-two rekey");
    let verified_rekey = member
        .verify_control(&sealed_rekey)
        .expect("verify startup epoch-two rekey");
    let outcome = store
        .ingest_verified_control(&verified_rekey, &sealed_rekey)
        .expect("commit startup epoch-two rekey");
    activate_committed_controls(&store, &mut member, outcome.activated(), None)
        .expect("activate startup epoch-two rekey");
    let progress = store
        .run_blob_maintenance_turn(blob_maintenance_runtime_budget())
        .expect("retire startup epoch-one Blob");
    assert_eq!(
        progress.class,
        aster_redb_store::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources
    );
    assert!(matches!(
        store.get_blob(source),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    drop(store);

    let reopened = Store::open_for_mission(
        state.join(STORE_FILE),
        services.member.mission_authority_id(),
    )
    .expect("reopen retired Blob store");
    open_startup_event_verifier_and_cache(&reopened, &services.member)
        .expect("rebuild startup cache around retired Blob");
    assert_eq!(
        reopened
            .blob_source_projection(source)
            .expect("retired exact source projection after rebuild"),
        None
    );
    drop(reopened);
    fs::remove_dir_all(state).expect("cleanup startup retired Blob state");
}

fn stage_test_pending_blob(
    store: &Store,
    cache: &AuthenticatedEventRouteCache,
    mission: &UnprotectedReferenceMission,
    source: BlobTransferId,
    sealed: &[u8],
) -> AuthenticatedBlobRouteClaim {
    let mut verifier = open_test_sealer(mission);
    let route = verifier
        .verify_blob(sealed)
        .expect("verify pending test Blob route");
    assert_eq!(BlobTransferId::new(route.envelope_id()), source);
    let BlobContentVerification::ContentVerified {
        blob,
        manifest_bytes,
    } = verifier
        .verify_blob_content(route, sealed)
        .expect("verify pending test Blob content")
    else {
        panic!("pending test Blob lost content access");
    };
    let plan = blob
        .transfer_plan(&manifest_bytes)
        .expect("pending test Blob plan");
    let policy = store
        .control_policy_snapshot()
        .expect("pending test Blob policy");
    let _lifecycle = cache
        .lock_blob_lifecycle()
        .expect("pending test Blob lifecycle lock");
    assert!(matches!(
        store
            .stage_verified_blob_source_with_policy(&policy, &blob, sealed, &plan)
            .expect("stage pending test Blob"),
        BlobSourceStageOutcome::Inserted | BlobSourceStageOutcome::Duplicate
    ));
    let projection = store
        .blob_source_projection(source)
        .expect("pending test Blob projection lookup")
        .expect("pending test Blob projection");
    assert_eq!(projection.retention, BlobSourceRetention::Pending);
    let claim = AuthenticatedBlobRouteClaim::from_verified(
        store,
        &blob,
        sealed,
        &projection.source,
        projection.retention,
        None,
    )
    .expect("pending test Blob claim");
    cache
        .insert_blob(&verifier, claim.clone())
        .expect("cache pending test Blob claim");
    claim
}

#[test]
fn pending_blob_cleanup_fails_closed_on_exact_cache_contradictions() {
    #[derive(Clone, Copy, Debug)]
    enum Contradiction {
        Missing,
        Conflicting,
        Orphan,
    }

    let services = control_test_services([0xde; 32]);
    let source_state = root("pending-cleanup-contradictions-source");
    fs::create_dir_all(&source_state).expect("pending cleanup source state");
    let source_store = Store::open_for_mission(
        source_state.join(STORE_FILE),
        services.member.mission_authority_id(),
    )
    .expect("pending cleanup source store");
    let mut source_verifier = open_test_sealer(&services.member);
    let source = publish_test_blob(
        &source_store,
        &mut source_verifier,
        &services.topic,
        &services.scope,
        1,
        &[0x4e; 32 * 1024],
    );
    let unrelated_completed = publish_test_blob(
        &source_store,
        &mut source_verifier,
        &services.topic,
        &services.scope,
        1,
        &[0x5f; 32 * 1024],
    );
    assert_ne!(source, unrelated_completed);
    let sealed = source_store
        .get_blob(source)
        .expect("pending cleanup source lookup")
        .expect("pending cleanup source")
        .sealed;

    for contradiction in [
        Contradiction::Missing,
        Contradiction::Conflicting,
        Contradiction::Orphan,
    ] {
        let state = root(&format!("pending-cleanup-{contradiction:?}"));
        fs::create_dir_all(&state).expect("pending cleanup receiver state");
        let store = Store::open_for_mission(
            state.join(STORE_FILE),
            services.other.mission_authority_id(),
        )
        .expect("pending cleanup receiver store");
        let mut verifier = open_test_sealer(&services.other);
        let exact_cache = AuthenticatedEventRouteCache::empty_for_store(&verifier, &store)
            .expect("pending cleanup exact cache");
        let claim = stage_test_pending_blob(&store, &exact_cache, &services.other, source, &sealed);
        if matches!(contradiction, Contradiction::Missing) {
            assert_eq!(
                cleanup_ineligible_pending_blobs(&store, &mut verifier, &exact_cache,)
                    .expect("eligible current pending source is ordinary"),
                0
            );
            assert_eq!(
                exact_cache.pending_blob_cleanup_source_visits(),
                1,
                "cleanup visits its one exact pending row"
            );
        }
        let tested_cache = match contradiction {
            Contradiction::Missing => {
                AuthenticatedEventRouteCache::empty_for_store(&verifier, &store)
                    .expect("pending cleanup missing-claim cache")
            }
            Contradiction::Conflicting => {
                let cache = AuthenticatedEventRouteCache::empty_for_store(&verifier, &store)
                    .expect("pending cleanup conflicting cache");
                let mut conflicting = claim;
                conflicting.metadata_fingerprint[0] ^= 0x80;
                cache
                    .insert_blob(&verifier, conflicting)
                    .expect("install conflicting pending cleanup claim");
                cache
            }
            Contradiction::Orphan => {
                assert!(
                    store
                        .abort_pending_blob_source(source)
                        .expect("remove pending cleanup durable row")
                );
                exact_cache
            }
        };
        let error = cleanup_ineligible_pending_blobs(&store, &mut verifier, &tested_cache)
            .expect_err("pending cleanup contradiction must be actor-fatal");
        assert!(
            matches!(error, NodeError::FatalBlobCoherence(_)),
            "unexpected {contradiction:?} cleanup error: {error}"
        );
        drop(store);
        fs::remove_dir_all(state).expect("pending cleanup contradiction cleanup");
    }

    let empty_state = root("pending-cleanup-retirement");
    fs::create_dir_all(&empty_state).expect("pending cleanup retirement state");
    let empty_store = Store::open_for_mission(
        empty_state.join(STORE_FILE),
        services.other.mission_authority_id(),
    )
    .expect("pending cleanup retirement store");
    let mut empty_verifier = open_test_sealer(&services.other);
    let empty_cache = AuthenticatedEventRouteCache::empty_for_store(&empty_verifier, &empty_store)
        .expect("pending cleanup retirement cache");
    assert_eq!(
        cleanup_ineligible_pending_blobs(&empty_store, &mut empty_verifier, &empty_cache)
            .expect("no-row/no-claim retirement is ordinary"),
        0
    );
    drop(empty_store);
    fs::remove_dir_all(empty_state).expect("pending cleanup retirement cleanup");

    let mut completed_verifier = open_test_sealer(&services.member);
    let completed_cache =
        AuthenticatedEventRouteCache::empty_for_store(&completed_verifier, &source_store)
            .expect("pending cleanup promotion cache");
    let completed = source_store
        .get_blob(source)
        .expect("pending cleanup completed lookup")
        .expect("pending cleanup completed source");
    let projection = source_store
        .blob_source_projection(source)
        .expect("pending cleanup completed projection lookup")
        .expect("pending cleanup completed projection");
    let route = completed_verifier
        .verify_blob(&completed.sealed)
        .expect("pending cleanup completed route");
    let BlobContentVerification::ContentVerified {
        blob,
        manifest_bytes,
    } = completed_verifier
        .verify_blob_content(route, &completed.sealed)
        .expect("pending cleanup completed content")
    else {
        panic!("pending cleanup completed source lost content grant")
    };
    let completion = source_store
        .blob_depot()
        .and_then(|mut depot| depot.completed_blob(&blob, &manifest_bytes))
        .expect("pending cleanup completed depot proof");
    completed_cache
        .insert_blob(
            &completed_verifier,
            AuthenticatedBlobRouteClaim::from_verified(
                &source_store,
                &blob,
                &completed.sealed,
                &projection.source,
                projection.retention,
                Some(completion),
            )
            .expect("pending cleanup exact completed claim"),
        )
        .expect("install pending cleanup completed claim");
    assert_eq!(
        cleanup_ineligible_pending_blobs(&source_store, &mut completed_verifier, &completed_cache,)
            .expect("completed promotion is ordinary"),
        0
    );
    assert_eq!(
        completed_cache.pending_blob_cleanup_source_visits(),
        0,
        "pending cleanup never visits unrelated completed Blob rows"
    );

    drop(source_store);
    fs::remove_dir_all(source_state).expect("pending cleanup source cleanup");
}

#[test]
fn startup_mints_one_lightweight_completion_per_distinct_blob_variant() {
    let state = root("blob-startup-distinct-variant-completions");
    fs::create_dir_all(&state).expect("startup distinct-variant state");
    let services = control_test_services([0xda; 32]);
    let store = Store::open_for_mission(
        state.join(STORE_FILE),
        services.member.mission_authority_id(),
    )
    .expect("startup distinct-variant store");
    let mut verifier = open_test_sealer(&services.member);
    let first = publish_test_blob(
        &store,
        &mut verifier,
        &services.topic,
        &services.scope,
        1,
        b"first distinct startup physical Blob variant",
    );
    let second = publish_test_blob(
        &store,
        &mut verifier,
        &services.topic,
        &services.scope,
        1,
        b"second distinct startup physical Blob variant",
    );
    assert_ne!(first, second);

    let startup = open_startup_event_verifier_and_cache(&store, &services.member)
        .expect("rebuild distinct-variant startup cache");
    assert_eq!(startup.cache.blob_claim_count(), 2);
    assert_eq!(
        startup.cache.startup_blob_completion_audits(),
        2,
        "startup mints one lightweight completion capability per physical variant"
    );

    drop(startup);
    drop(store);
    fs::remove_dir_all(state).expect("startup distinct-variant cleanup");
}

#[test]
fn startup_restores_authenticated_local_finite_blob_evidence() {
    // Mutation caught: rebuilding the general local Blob cache from the
    // contact-only view silently discards authenticated
    // finite evidence and makes legacy cleanup misclassify it as retired.
    let services = control_test_services([0xe5; 32]);
    let state = root("finite-blob-startup-cache");
    fs::create_dir_all(&state).expect("finite startup state");
    let store = Store::open_for_mission(
        state.join(STORE_FILE),
        services.member.mission_authority_id(),
    )
    .expect("finite startup store");
    let mut sealer = open_test_sealer(&services.member);
    let finite = publish_test_finite_blob(
        &store,
        &mut sealer,
        &services.topic,
        &services.scope,
        1,
        b"finite local startup evidence",
        600_000,
        0,
        CustodySample {
            clock_id: BLOB_CONTACT_TEST_CLIENT_CLOCK_ID,
            tick_ms: 0,
        },
    );

    let startup = open_startup_event_verifier_and_cache(&store, &services.member)
        .expect("finite startup verification");
    assert!(
        startup
            .cache
            .get_blob(&startup.verifier, finite)
            .expect("finite startup cache lookup")
            .is_some(),
        "visible finite authority must remain authenticated in the local cache"
    );

    let stored = store
        .get_blob(finite)
        .expect("finite startup source lookup")
        .expect("finite startup source");
    let route = sealer
        .verify_blob(&stored.sealed)
        .expect("finite startup route verification");
    let BlobContentVerification::ContentVerified {
        blob,
        manifest_bytes,
    } = sealer
        .verify_blob_content(route, &stored.sealed)
        .expect("finite startup content verification")
    else {
        panic!("finite startup source lost content verification")
    };
    let retained = store
        .blob_source_projection(finite)
        .expect("finite startup retained projection lookup")
        .expect("finite startup retained projection");
    let mut corrupted = retained.source.clone();
    corrupted.metadata_fingerprint[0] ^= 0x80;
    let completion = store
        .completed_retained_blob(
            &retained.source,
            retained.retention,
            &blob,
            &manifest_bytes,
            &stored.sealed,
        )
        .expect("finite startup completion capability");
    assert!(matches!(
        AuthenticatedBlobRouteClaim::from_verified(
            &store,
            &blob,
            &stored.sealed,
            &corrupted,
            retained.retention,
            Some(completion),
        ),
        Err(NodeError::Protocol(_))
    ));

    drop(store);
    fs::remove_dir_all(state).expect("finite startup cleanup");
}

#[test]
fn pending_blob_abort_reconciles_concurrent_exact_restage_without_restart() {
    let mut missions = issue_missions(2);
    let receiver = missions.pop().expect("abort-race receiver mission");
    let source_mission = missions.pop().expect("abort-race source mission");
    let authority = source_mission.credentials.mission_authority_id();
    let source_state = root("blob-abort-race-source");
    let receiver_state = root("blob-abort-race-receiver");
    fs::create_dir_all(&source_state).expect("abort-race source state");
    fs::create_dir_all(&receiver_state).expect("abort-race receiver state");
    let source_store = Store::open_for_mission(source_state.join(STORE_FILE), authority)
        .expect("abort-race source store");
    let receiver_store = Arc::new(
        Store::open_for_mission(receiver_state.join(STORE_FILE), authority)
            .expect("abort-race receiver store"),
    );
    let topic = Topic::new("opaque").expect("abort-race topic");
    let scope = Scope::new("test/runtime-contact").expect("abort-race scope");
    let mut source_sealer = open_test_sealer(&source_mission.credentials);
    let source = publish_test_blob(
        &source_store,
        &mut source_sealer,
        &topic,
        &scope,
        1,
        &[0x73; 32 * 1024],
    );
    let sealed = source_store
        .get_blob(source)
        .expect("abort-race source lookup")
        .expect("abort-race source")
        .sealed;
    let mut receiver_verifier = open_test_sealer(&receiver.credentials);
    let cache = Arc::new(
        AuthenticatedEventRouteCache::empty_for_store(&receiver_verifier, &receiver_store)
            .expect("abort-race cache"),
    );
    let old_claim = stage_test_pending_blob(
        &receiver_store,
        &cache,
        &receiver.credentials,
        source,
        &sealed,
    );

    let after_abort = Arc::new(Barrier::new(2));
    let after_restage = Arc::new(Barrier::new(2));
    let restage = {
        let store = receiver_store.clone();
        let cache = cache.clone();
        let mission = receiver.credentials.clone();
        let sealed = sealed.clone();
        let after_abort = after_abort.clone();
        let after_restage = after_restage.clone();
        thread::spawn(move || {
            after_abort.wait();
            let claim = stage_test_pending_blob(&store, &cache, &mission, source, &sealed);
            after_restage.wait();
            claim
        })
    };
    assert!(
        receiver_store
            .abort_pending_blob_source(source)
            .expect("durable abort before concurrent restage")
    );
    after_abort.wait();
    after_restage.wait();
    let restaged_claim = restage.join().expect("concurrent exact restage");
    assert_eq!(restaged_claim, old_claim);

    // This is the audited interleaving: the durable row and identical
    // cache claim were restaged after abort but before removal of the old
    // claim. Reconciliation must remove-then-freshly-prove the live row.
    {
        let lifecycle = cache
            .lock_blob_lifecycle()
            .expect("post-abort lifecycle lock");
        reconcile_blob_cache_after_successful_pending_abort(
            &receiver_store,
            &mut receiver_verifier,
            &cache,
            &old_claim,
            &lifecycle,
        )
        .expect("post-abort cache reconciliation");
    }
    let projection = receiver_store
        .blob_source_projection(source)
        .expect("restaged projection lookup")
        .expect("restaged projection remains durable");
    let cached = cache
        .get_blob(&receiver_verifier, source)
        .expect("restaged cache lookup")
        .expect("restaged cache claim restored");
    assert_eq!(projection.retention, BlobSourceRetention::Pending);
    assert!(cached.matches_projection(&projection.source));
    assert_eq!(cached.retention, BlobSourceRetention::Pending);
    assert_eq!(
        cleanup_ineligible_pending_blobs(&receiver_store, &mut receiver_verifier, &cache,)
            .expect("subsequent cleanup sees a coherent pending claim"),
        0
    );

    // The opposite ordering is also sound: a restage after the complete
    // abort/cache transition installs its own durable and cached claim.
    {
        let lifecycle = cache
            .lock_blob_lifecycle()
            .expect("second abort lifecycle lock");
        assert!(
            receiver_store
                .abort_pending_blob_source(source)
                .expect("second durable abort")
        );
        reconcile_blob_cache_after_successful_pending_abort(
            &receiver_store,
            &mut receiver_verifier,
            &cache,
            &cached,
            &lifecycle,
        )
        .expect("complete abort transition before restage");
    }
    assert!(
        receiver_store
            .pending_blob_source(source)
            .expect("post-abort pending lookup")
            .is_none()
    );
    assert!(
        cache
            .get_blob(&receiver_verifier, source)
            .expect("post-abort cache lookup")
            .is_none()
    );
    let after_transition = stage_test_pending_blob(
        &receiver_store,
        &cache,
        &receiver.credentials,
        source,
        &sealed,
    );
    assert!(
        cache
            .get_blob(&receiver_verifier, source)
            .expect("after-transition cache lookup")
            .is_some_and(|claim| claim == after_transition)
    );
    assert_eq!(
        cleanup_ineligible_pending_blobs(&receiver_store, &mut receiver_verifier, &cache,)
            .expect("after-transition cleanup remains live"),
        0
    );

    drop(source_store);
    drop(receiver_store);
    for state in [source_state, receiver_state] {
        fs::remove_dir_all(state).expect("abort-race cleanup");
    }
}
