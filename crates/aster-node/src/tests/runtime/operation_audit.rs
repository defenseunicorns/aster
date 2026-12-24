use super::*;

#[tokio::test]
#[cfg(unix)]
async fn operation_audit_runtime_ready_progress_restart_and_cancel() {
    use crate::application::{EventPublishRequest, EventQuery};
    use aster_redb_store::EventOperationAuditState;
    use std::sync::mpsc as blocking;

    let state = root("operation-audit-runtime");
    seed_operation_audit_rows(&state, false);
    let (release, released) = blocking::channel();
    let (selected, shutdown, actor) = start_operation_audit_actor(&state, move |p| {
        if p.scanned == 2 {
            released.recv().expect("release audit page");
        }
    })
    .await;
    let running =
        wait_operation_audit_status(&selected, EventOperationAuditState::Running, 2).await;
    assert_eq!(running.total, 5);
    let before_publish = selected.status().await.unwrap();
    assert_eq!(before_publish.event_operation_rolling_accept_rate, 0.0);
    let request = EventPublishRequest {
        operation_key: b"after-audit-snapshot".to_vec(),
        predecessor: None,
        topic: Topic::new("opaque").unwrap(),
        scope: Scope::new("test/runtime").unwrap(),
        priority: Priority::Routine,
        logical_key: b"audit".to_vec(),
        payload: b"one".to_vec(),
        tombstone: false,
    };
    selected
        .publish(request.clone())
        .await
        .expect("publication while audit runs");
    selected.publish(request).await.expect("exact active retry");
    let after_publish = selected.status().await.unwrap();
    assert_eq!(
        after_publish.event_operation_rolling_accept_rate,
        1.0 / 60.0
    );
    assert_eq!(
        after_publish.event_operation_estimated_seconds_to_exhaustion,
        59_399_640
    );
    assert_eq!(
        selected
            .query(EventQuery::default())
            .await
            .unwrap()
            .items
            .len(),
        1
    );
    release.send(()).unwrap();
    let complete =
        wait_operation_audit_status(&selected, EventOperationAuditState::Complete, 5).await;
    assert_eq!(
        complete.total, 5,
        "post-snapshot publication belongs to next run"
    );
    shutdown.send(()).await.unwrap();
    actor.await.unwrap().unwrap();

    let (selected, shutdown, actor) = start_operation_audit_actor(&state, |_| {}).await;
    let restarted =
        wait_operation_audit_status(&selected, EventOperationAuditState::Complete, 7).await;
    assert_eq!(restarted.total, 7);
    assert_eq!(
        selected
            .status()
            .await
            .unwrap()
            .event_operation_rolling_accept_rate,
        0.0
    );
    shutdown.send(()).await.unwrap();
    actor.await.unwrap().unwrap();

    let (release, released) = blocking::channel();
    let (pages, page_receiver) = blocking::channel();
    let (selected, shutdown, actor) = start_operation_audit_actor(&state, move |p| {
        pages.send(p.scanned).unwrap();
        if p.scanned == 2 {
            released.recv().unwrap();
        }
    })
    .await;
    wait_operation_audit_status(&selected, EventOperationAuditState::Running, 2).await;
    shutdown.send(()).await.unwrap();
    // Observe the actor's closed application admission before releasing the
    // blocked page, so cancellation deterministically wins the next page.
    while selected.status().await.is_ok() {
        tokio::task::yield_now().await;
    }
    release.send(()).unwrap();
    timeout(Duration::from_secs(5), actor)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(page_receiver.iter().collect::<Vec<_>>(), [0, 2]);
    fs::remove_dir_all(state).unwrap();
}

#[tokio::test]
#[cfg(unix)]
async fn operation_audit_runtime_counter_error_after_readiness_keeps_status_available() {
    let state = root("operation-audit-counter-error");
    seed_operation_audit_rows(&state, false);
    let (release, released) = std::sync::mpsc::channel();
    let (selected, shutdown, actor) = start_operation_audit_actor_with_error(
        &state,
        move |p| {
            if p.scanned == 2 {
                released.recv().unwrap();
            }
        },
        Some(StoreError::AccountingMismatch {
            field: "synthetic-audit-counter",
            durable: 6,
            reconstructed: 5,
        }),
    )
    .await;
    wait_operation_audit_status(&selected, EventOperationAuditState::Running, 2).await;
    let before = selected.status().await.unwrap();
    release.send(()).unwrap();
    wait_operation_audit_status(&selected, EventOperationAuditState::Failed, 5).await;
    let after = selected
        .status()
        .await
        .expect("counter failure must not hide status");
    assert_eq!(after.store_usage, before.store_usage);
    assert_eq!(
        (
            after.event_operation_capacity.stats.records_total,
            after.event_operation_capacity.stats.logical_bytes
        ),
        (5, 335)
    );
    shutdown.send(()).await.unwrap();
    timeout(Duration::from_secs(5), actor)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    fs::remove_dir_all(state).unwrap();
}

#[tokio::test]
#[cfg(unix)]
async fn operation_audit_runtime_failure_closes_only_event_publication() {
    use crate::application::{ApplicationErrorKind, EventPublishRequest, EventQuery};
    use aster_redb_store::EventOperationAuditState;
    let state = root("operation-audit-failure");
    seed_operation_audit_rows(&state, true);
    let (selected, shutdown, actor) = start_operation_audit_actor(&state, |_| {}).await;
    let failed = wait_operation_audit_status(&selected, EventOperationAuditState::Failed, 4).await;
    assert_eq!(failed.total, 5);
    for _ in 0..2 {
        let error = selected
            .publish(EventPublishRequest {
                operation_key: b"must-not-publish".to_vec(),
                predecessor: None,
                topic: Topic::new("opaque").unwrap(),
                scope: Scope::new("test/runtime").unwrap(),
                priority: Priority::Routine,
                logical_key: b"audit".to_vec(),
                payload: b"one".to_vec(),
                tombstone: false,
            })
            .await
            .expect_err("publication closed");
        assert_eq!(error.kind(), ApplicationErrorKind::StateUnavailable);
        assert_eq!(
            error.to_string(),
            "selected application publish failed: selected application state is unavailable"
        );
    }
    assert!(
        selected
            .query(EventQuery::default())
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert_eq!(
        selected.status().await.unwrap().event_operation_audit.state,
        EventOperationAuditState::Failed
    );
    shutdown.send(()).await.unwrap();
    timeout(Duration::from_secs(5), actor)
        .await
        .unwrap()
        .unwrap()
        .expect("shutdown after audit failure");
    assert!(
        aster_redb_store::Store::audit_existing_event_operations(state.join(STORE_FILE), 1, |_| {})
            .is_err(),
        "failure did not repair or reopen the ledger"
    );
    fs::remove_dir_all(state).unwrap();
}

#[cfg(unix)]
fn seed_operation_audit_rows(state: &Path, corrupt: bool) {
    fs::DirBuilder::new().mode(0o700).create(state).unwrap();
    drop(
        Store::open_for_mission(
            state.join(STORE_FILE),
            test_mission().mission_authority_id(),
        )
        .unwrap(),
    );
    let db = redb::Database::open(state.join(STORE_FILE)).unwrap();
    let write = db.begin_write().unwrap();
    let ledger = redb::TableDefinition::<&[u8], &[u8]>::new("aster.event-operation-ledger.v3");
    for index in 0..5u8 {
        let mut value = vec![1, 2];
        value.extend_from_slice(&[7; 32]);
        value.push(if corrupt && index == 4 { 0xff } else { 1 });
        write
            .open_table(ledger)
            .unwrap()
            .insert([index; 32].as_slice(), value.as_slice())
            .unwrap();
    }
    let metadata = redb::TableDefinition::<&str, u64>::new("aster.metadata.v1");
    for (key, value) in [
        ("semantic_event_operation_v3_records_total", 5),
        ("semantic_event_operation_v3_records_retired", 5),
        ("semantic_event_operation_v3_logical_bytes", 335),
    ] {
        write
            .open_table(metadata)
            .unwrap()
            .insert(key, value)
            .unwrap();
    }
    write.commit().unwrap();
}

#[cfg(unix)]
fn operation_audit_publish_request() -> crate::application::EventPublishRequest {
    crate::application::EventPublishRequest {
        operation_key: b"audit-must-not-publish".to_vec(),
        predecessor: None,
        topic: Topic::new("opaque").unwrap(),
        scope: Scope::new("test/runtime").unwrap(),
        priority: Priority::Routine,
        logical_key: b"audit".to_vec(),
        payload: b"one".to_vec(),
        tombstone: false,
    }
}

#[tokio::test]
#[cfg(unix)]
async fn operation_audit_worker_panic_closes_publication_but_keeps_actor() {
    use crate::application::{ApplicationErrorKind, EventQuery};

    let state = root("operation-audit-worker-panic");
    seed_operation_audit_rows(&state, false);
    let (selected, shutdown, actor) = start_operation_audit_actor(&state, |p| {
        assert_ne!(p.scanned, 2, "injected blocking audit worker panic");
    })
    .await;
    wait_operation_audit_status(&selected, EventOperationAuditState::Failed, 2).await;
    assert_eq!(
        selected
            .publish(operation_audit_publish_request())
            .await
            .unwrap_err()
            .kind(),
        ApplicationErrorKind::StateUnavailable
    );
    assert!(
        selected
            .query(EventQuery::default())
            .await
            .unwrap()
            .items
            .is_empty()
    );
    shutdown.send(()).await.unwrap();
    actor.await.unwrap().unwrap();
    fs::remove_dir_all(state).unwrap();
}

#[tokio::test]
#[cfg(unix)]
async fn operation_audit_ready_failure_precedes_pending_publication() {
    use crate::application::ApplicationErrorKind;

    let state = root("operation-audit-terminal-fairness");
    seed_operation_audit_rows(&state, false);
    let (reached, received) = oneshot::channel();
    let (selected, shutdown, actor) = start_operation_audit_actor_with_control(
        &state,
        EventOperationAuditTestControl {
            page_size: 2,
            on_progress: Box::new(|_| {}),
            completion_error: Some(StoreError::SemanticInvariant("audit test failure")),
            custody_clock: None,
            terminal_publication_gate: Some(reached),
        },
    )
    .await;
    timeout(Duration::from_secs(5), received)
        .await
        .unwrap()
        .unwrap();
    let published = selected.publish(operation_audit_publish_request()).await;
    shutdown.send(()).await.unwrap();
    actor.await.unwrap().unwrap();
    assert_eq!(
        published
            .expect_err("ready terminal failure must precede pending publication")
            .kind(),
        ApplicationErrorKind::StateUnavailable
    );
    let inspection = Store::inspect_existing(state.join(STORE_FILE)).unwrap();
    assert_eq!(inspection.event_stats.events, 0);
    assert_eq!(inspection.event_stats.operation_stats.records_total, 5);
    fs::remove_dir_all(state).unwrap();
}

#[tokio::test]
#[cfg(unix)]
async fn operation_audit_failed_active_expiry_preserves_reads_status_and_shutdown() {
    use crate::application::{ApplicationErrorKind, EventQuery};
    use redb::ReadableTable;

    let state = root("operation-audit-failed-active-expiry");
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    let clock_id = [0xa6; 16];
    let clock = NodeCustodyClock::injected(clock_id, 0, 0);
    let mission = test_mission();
    let store =
        Store::open_for_mission(state.join(STORE_FILE), mission.mission_authority_id()).unwrap();
    publish_test_custody_event(
        &store,
        &mut open_test_sealer(&mission),
        TestCustodyPublication {
            operation: b"finite-audit-corrupt-active",
            topic: &Topic::new("opaque").unwrap(),
            scope: &Scope::new("test/runtime").unwrap(),
            priority: Priority::Routine,
            ttl_ms: Some(10),
            sample: CustodySample {
                clock_id,
                tick_ms: 0,
            },
            payload: b"expired-content-must-not-escape",
            tombstone: false,
        },
    );
    drop(store);
    // Mutate only a stopped store, without any production corruption hook.
    let db = redb::Database::open(state.join(STORE_FILE)).unwrap();
    let write = db.begin_write().unwrap();
    {
        let mut ledger = write
            .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
                "aster.event-operation-ledger.v3",
            ))
            .unwrap();
        let (key, mut value) = {
            let (key, value) = ledger.first().unwrap().unwrap();
            (key.value().to_vec(), value.value().to_vec())
        };
        value[0] = 0xff;
        ledger.insert(key.as_slice(), value.as_slice()).unwrap();
    }
    write.commit().unwrap();
    drop(db);
    let (selected, shutdown, actor) = start_operation_audit_actor_with_control(
        &state,
        EventOperationAuditTestControl {
            page_size: 1,
            on_progress: Box::new(|_| {}),
            completion_error: None,
            custody_clock: Some(clock.clone()),
            terminal_publication_gate: None,
        },
    )
    .await;
    wait_operation_audit_status(&selected, EventOperationAuditState::Failed, 0).await;
    clock.set_injected_tick(10).unwrap();
    let queried = selected.query(EventQuery::default()).await;
    // The overdue periodic pass runs before the next application command.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(60)).await;
    let status = selected.status().await;
    let published = selected.publish(operation_audit_publish_request()).await;
    let _ = shutdown.send(()).await;
    let stopped = timeout(Duration::from_secs(5), actor)
        .await
        .unwrap()
        .unwrap();
    assert!(
        queried
            .expect("query survives failed ledger retirement")
            .items
            .is_empty()
    );
    assert_eq!(
        status
            .expect("periodic expiry must not kill actor")
            .event_operation_audit
            .state,
        EventOperationAuditState::Failed
    );
    assert_eq!(
        published.unwrap_err().kind(),
        ApplicationErrorKind::StateUnavailable
    );
    stopped.expect("shutdown survives failed ledger retirement");
    fs::remove_dir_all(state).unwrap();
}

#[cfg(unix)]
async fn start_operation_audit_actor(
    state: &Path,
    on_progress: impl FnMut(aster_redb_store::EventOperationAuditProgress) + Send + 'static,
) -> (
    SelectedEventHandle,
    mpsc::Sender<()>,
    JoinHandle<Result<NodeReceipt, NodeError>>,
) {
    start_operation_audit_actor_with_error(state, on_progress, None).await
}

#[cfg(unix)]
async fn start_operation_audit_actor_with_error(
    state: &Path,
    on_progress: impl FnMut(aster_redb_store::EventOperationAuditProgress) + Send + 'static,
    completion_error: Option<StoreError>,
) -> (
    SelectedEventHandle,
    mpsc::Sender<()>,
    JoinHandle<Result<NodeReceipt, NodeError>>,
) {
    start_operation_audit_actor_with_control(
        state,
        EventOperationAuditTestControl {
            page_size: 2,
            on_progress: Box::new(on_progress),
            completion_error,
            custody_clock: None,
            terminal_publication_gate: None,
        },
    )
    .await
}

#[cfg(unix)]
async fn start_operation_audit_actor_with_control(
    state: &Path,
    audit_control: EventOperationAuditTestControl,
) -> (
    SelectedEventHandle,
    mpsc::Sender<()>,
    JoinHandle<Result<NodeReceipt, NodeError>>,
) {
    let mission = test_mission();
    let admission = Arc::new(AtomicBool::new(true));
    let (sender, receiver) = mpsc::channel(8);
    let selected = SelectedEventHandle::new(
        sender,
        admission.clone(),
        mission.identity(),
        mission.mission_authority_id(),
    );
    let (_, controls) = mpsc::channel(1);
    let (shutdown, shutdown_receiver) = mpsc::channel(1);
    let (ready, received) = oneshot::channel();
    let (before_loop_ready, _) = oneshot::channel();
    let (release, before_loop_release) = oneshot::channel();
    release.send(()).unwrap();
    let (zeroization_queued, _) = oneshot::channel();
    let config = NodeConfig {
        state: state.to_path_buf(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission,
        peers: Vec::new(),
        mutable_interests: Default::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    };
    let actor = tokio::spawn(run_node_actor_inner(
        config,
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
            application_receiver: receiver,
            blob_policy_receiver: mpsc::channel(1).1,
            application_admission: admission,
            transport_admission: Arc::new(TransportAdmission::open()),
            control_receiver: controls,
            ordered_event_contact_receiver: mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY).1,
            shutdown_receiver,
            ready,
            contact_activity: Arc::new(ContactActivityProbe::default()),
            test_control: Some(RunNodeActorTestControl {
                allow_legacy_publication_fixture: true,
                policy_lease: None,
                before_loop_ready,
                before_loop_release,
                zeroization_queued,
                blob_worker_fatal_on_shutdown: false,
                blob_maintenance_gate: None,
                blob_final_read_gate: None,
                event_group_execution_gate: None,
                event_operation_audit: Some(audit_control),
                outbound_contact: None,
                contact_lifecycle: None,
                initial_peer_contact_activity: Vec::new(),
            }),
        },
    ));
    if timeout(Duration::from_secs(10), received)
        .await
        .unwrap()
        .is_err()
    {
        panic!("actor stopped before readiness: {:?}", actor.await);
    }
    (selected, shutdown, actor)
}

#[cfg(unix)]
async fn wait_operation_audit_status(
    selected: &SelectedEventHandle,
    state: aster_redb_store::EventOperationAuditState,
    scanned: u64,
) -> aster_redb_store::EventOperationAuditStatus {
    timeout(Duration::from_secs(10), async {
        loop {
            let status = selected
                .status()
                .await
                .expect("status remains available")
                .event_operation_audit;
            if status.state == state && status.scanned == scanned {
                return status;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("audit state/progress")
}
