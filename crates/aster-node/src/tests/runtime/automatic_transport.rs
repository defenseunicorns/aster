use super::*;

struct FreshHandshakeOrderedContact {
    inner: BleL2capContact,
    first_request: Arc<StdMutex<Option<Vec<u8>>>>,
}

impl FreshHandshakeOrderedContact {
    fn new(inner: BleL2capContact, first_request: Arc<StdMutex<Option<Vec<u8>>>>) -> Self {
        Self {
            inner,
            first_request,
        }
    }

    fn capture_first_request(&self, request: &[u8]) {
        let mut first = self
            .first_request
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if first.is_none() {
            *first = Some(request.to_vec());
        }
    }
}

impl OrderedContact for FreshHandshakeOrderedContact {
    fn peer_evidence(&self) -> CarrierPeerEvidence {
        self.inner.peer_evidence()
    }

    fn max_frame_bytes(&self) -> usize {
        self.inner.max_frame_bytes()
    }

    fn request_with_total_limit<'a>(
        &'a self,
        request: &'a [u8],
        total_limit: usize,
    ) -> aster_contact::ContactFuture<'a, Vec<u8>> {
        self.capture_first_request(request);
        self.inner.request_with_total_limit(request, total_limit)
    }

    fn request_with_total_limit_checked<'a>(
        &'a self,
        request: &'a [u8],
        total_limit: usize,
        before_write: aster_contact::ContactPreflight<'a>,
    ) -> aster_contact::ContactFuture<'a, Vec<u8>> {
        self.capture_first_request(request);
        self.inner
            .request_with_total_limit_checked(request, total_limit, before_write)
    }

    fn respond_once_with_total_limit<'a>(
        &'a self,
        total_limit: usize,
        handler: aster_contact::ContactRequestHandler<'a>,
    ) -> aster_contact::ContactFuture<'a, bool> {
        self.inner
            .respond_once_with_total_limit(total_limit, handler)
    }

    fn finish_as_initiator(&self) -> aster_contact::ContactFuture<'_, ()> {
        self.inner.finish_as_initiator()
    }

    fn finish_as_responder(&self) -> aster_contact::ContactFuture<'_, ()> {
        self.inner.finish_as_responder()
    }

    fn close(&self) {
        self.inner.close();
    }
}

#[tokio::test]
async fn automatic_event_transport_waits_durably_and_starts_each_ticket_fresh() {
    use crate::{
        EventAdapterSnapshot, EventAdapterState, EventPeerEligibility, EventTransportKind,
        application::{EventId, EventQuery, NumberedEventPublishRequest},
    };

    let test_root = root("running-node-automatic-event-transport");
    let initiator_root = test_root.join("initiator");
    let responder_root = test_root.join("responder");
    fs::create_dir_all(&initiator_root).expect("automatic initiator state");
    fs::create_dir_all(&responder_root).expect("automatic responder state");
    #[cfg(unix)]
    for state in [&initiator_root, &responder_root] {
        fs::set_permissions(state, fs::Permissions::from_mode(0o700))
            .expect("owner-only automatic transport state");
    }
    let mut issued = issue_missions(2);
    let initiator = issued.remove(0);
    let responder = issued.remove(0);
    let mission = initiator.credentials.mission_authority_id();
    assert_eq!(mission, responder.credentials.mission_authority_id());
    let config =
        |state: PathBuf, mission: UnprotectedReferenceMission| TransportNeutralNodeConfig {
            state,
            mission,
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        };

    let initiator_node = start_transport_neutral_node(config(
        initiator_root.clone(),
        initiator.credentials.clone(),
    ))
    .await
    .expect("start automatic initiator without adapters");
    assert!(initiator_node.bound_sockets.is_empty());
    let events = initiator_node.selected_events();
    let client = subscription_fixture_client(&events).await;
    let topic = Topic::new("opaque").expect("automatic Event topic");
    let scope = Scope::new("test/runtime-contact").expect("automatic Event scope");
    let first = events
        .publish_numbered(
            NumberedEventPublishRequest {
                client_id: client.client_id.clone(),
                session: client.session,
                sequence: aster_redb_store::EventOperationSequence::new(1).unwrap(),
                predecessor: None,
                topic: topic.clone(),
                scope: scope.clone(),
                priority: Priority::Priority,
                logical_key: b"automatic-1".to_vec(),
                payload: b"durable before any adapter".to_vec(),
                tombstone: false,
            },
            EventPublishOptions::durable(),
        )
        .await
        .expect("zero-adapter publication commits");
    let first_id = EventId::from_bytes(*first.result.receipt.semantic_id.as_bytes());
    let automatic = initiator_node.automatic_event_transports();
    let transitions_after_publish = automatic.transition_count();
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(automatic.transition_count(), transitions_after_publish);
    events
        .status()
        .await
        .expect("zero-adapter node remains usable");
    initiator_node
        .shutdown()
        .await
        .expect("shutdown zero-adapter initiator");

    let initiator_node = start_transport_neutral_node(config(
        initiator_root.clone(),
        initiator.credentials.clone(),
    ))
    .await
    .expect("restart automatic initiator without adapters");
    assert!(initiator_node.bound_sockets.is_empty());
    let events = initiator_node.selected_events();
    let reopened = events
        .query(EventQuery {
            after_acceptance_marker: 0,
            limit: 8,
            ..EventQuery::default()
        })
        .await
        .expect("query restarted durable Event");
    assert!(reopened.items.iter().any(|item| item.id == first_id));

    let responder_node = start_transport_neutral_node(config(
        responder_root.clone(),
        responder.credentials.clone(),
    ))
    .await
    .expect("start automatic responder");
    let automatic = initiator_node.automatic_event_transports();
    let (first_control, mut first_attempts) = automatic
        .register(EventAdapterSnapshot::new(
            EventTransportKind::BLE_L2CAP_V1,
            1,
            EventAdapterState::Available,
            true,
            10,
        ))
        .expect("register first fake adapter");
    tokio::select! {
        biased;
        _attempt = first_attempts.recv() => panic!("adapter without eligibility received a ticket"),
        () = tokio::task::yield_now() => {}
    }
    assert_eq!(
        automatic.replace_eligibility(vec![EventPeerEligibility::provisioned_exact_peer(
            mission,
            responder.identity,
            EventTransportKind::BLE_L2CAP_V1,
            true,
            1,
            0,
            None,
        )]),
        Some(AutomaticEventRosterStatus::Scheduled)
    );
    let first_attempt = first_attempts
        .recv()
        .await
        .expect("eligibility wakes the durable startup ticket");
    assert_eq!(
        first_attempt.transport_kind(),
        EventTransportKind::BLE_L2CAP_V1
    );
    assert_eq!(first_attempt.mission(), mission);
    assert_eq!(first_attempt.peer(), responder.identity);

    let first_flight = Arc::new(StdMutex::new(None));
    let (first_initiator_stream, first_responder_stream) = duplex(113);
    let first_initiator_contact = Arc::new(FreshHandshakeOrderedContact::new(
        BleL2capContact::new(
            first_initiator_stream,
            TransientLocator::new(b"automatic-first-responder".to_vec()).unwrap(),
            64 * 1024,
            Duration::from_secs(5),
        )
        .unwrap(),
        first_flight.clone(),
    ));
    let first_responder_contact = Arc::new(
        BleL2capContact::new(
            first_responder_stream,
            TransientLocator::new(b"automatic-first-initiator".to_vec()).unwrap(),
            64 * 1024,
            Duration::from_secs(5),
        )
        .unwrap(),
    );
    let first_responder = responder_node.ordered_event_contacts();
    let first_responder_task = tokio::spawn(async move {
        first_responder
            .run(
                OrderedEventContactRole::Responder,
                first_responder_contact,
                MissionPeerExpectation::new(
                    CarrierPeerEvidence::UnauthenticatedLocator {
                        transient_locator: TransientLocator::new(
                            b"automatic-first-initiator".to_vec(),
                        )
                        .unwrap(),
                    },
                    initiator.identity,
                ),
            )
            .await
    });
    first_attempt
        .run(first_initiator_contact)
        .await
        .expect("first automatic contact");
    first_responder_task
        .await
        .expect("first responder task")
        .expect("first responder contact");
    tokio::select! {
        biased;
        _attempt = first_attempts.recv() => panic!("one durable generation emitted an extra ticket"),
        () = tokio::task::yield_now() => {}
    }

    drop(first_control);
    let second = events
        .publish_numbered(
            NumberedEventPublishRequest {
                client_id: client.client_id.clone(),
                session: client.session,
                sequence: aster_redb_store::EventOperationSequence::new(2).unwrap(),
                predecessor: Some(first_id),
                topic: topic.clone(),
                scope: scope.clone(),
                priority: Priority::Priority,
                logical_key: b"automatic-2".to_vec(),
                payload: b"wait after adapter removal".to_vec(),
                tombstone: false,
            },
            EventPublishOptions::durable(),
        )
        .await
        .expect("publication after adapter removal commits");
    let second_id = EventId::from_bytes(*second.result.receipt.semantic_id.as_bytes());
    let transitions_while_waiting = automatic.transition_count();
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(automatic.transition_count(), transitions_while_waiting);

    let (second_control, mut second_attempts) = automatic
        .register(EventAdapterSnapshot::new(
            EventTransportKind::BLE_L2CAP_V1,
            2,
            EventAdapterState::Available,
            true,
            10,
        ))
        .expect("register replacement fake adapter");
    let second_attempt = second_attempts
        .recv()
        .await
        .expect("adapter registration wakes the next durable generation");
    assert_eq!(
        second_attempt.transport_kind(),
        EventTransportKind::BLE_L2CAP_V1
    );
    assert_eq!(second_attempt.mission(), mission);
    assert_eq!(second_attempt.peer(), responder.identity);
    let second_flight = Arc::new(StdMutex::new(None));
    let (second_initiator_stream, second_responder_stream) = duplex(113);
    let second_initiator_contact = Arc::new(FreshHandshakeOrderedContact::new(
        BleL2capContact::new(
            second_initiator_stream,
            TransientLocator::new(b"automatic-second-responder".to_vec()).unwrap(),
            64 * 1024,
            Duration::from_secs(5),
        )
        .unwrap(),
        second_flight.clone(),
    ));
    let second_responder_contact = Arc::new(
        BleL2capContact::new(
            second_responder_stream,
            TransientLocator::new(b"automatic-second-initiator".to_vec()).unwrap(),
            64 * 1024,
            Duration::from_secs(5),
        )
        .unwrap(),
    );
    let second_responder = responder_node.ordered_event_contacts();
    let second_responder_task = tokio::spawn(async move {
        second_responder
            .run(
                OrderedEventContactRole::Responder,
                second_responder_contact,
                MissionPeerExpectation::new(
                    CarrierPeerEvidence::UnauthenticatedLocator {
                        transient_locator: TransientLocator::new(
                            b"automatic-second-initiator".to_vec(),
                        )
                        .unwrap(),
                    },
                    initiator.identity,
                ),
            )
            .await
    });
    second_attempt
        .run(second_initiator_contact)
        .await
        .expect("second automatic contact");
    second_responder_task
        .await
        .expect("second responder task")
        .expect("second responder contact");
    let first_flight = first_flight
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .expect("first ticket starts mission flight one");
    let second_flight = second_flight
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .expect("second ticket starts mission flight one");
    assert_ne!(
        first_flight, second_flight,
        "a later ticket must start a fresh mission handshake nonce"
    );
    tokio::select! {
        biased;
        _attempt = second_attempts.recv() => panic!("second durable generation emitted an extra ticket"),
        () = tokio::task::yield_now() => {}
    }

    events
        .publish_numbered(
            NumberedEventPublishRequest {
                client_id: client.client_id,
                session: client.session,
                sequence: aster_redb_store::EventOperationSequence::new(3).unwrap(),
                predecessor: Some(second_id),
                topic,
                scope,
                priority: Priority::Priority,
                logical_key: b"automatic-3".to_vec(),
                payload: b"ticket closed by shutdown".to_vec(),
                tombstone: false,
            },
            EventPublishOptions::durable(),
        )
        .await
        .expect("final automatic publication commits");
    let pending_shutdown = second_attempts
        .recv()
        .await
        .expect("final generation produces one pending ticket");
    drop(second_control);
    initiator_node
        .shutdown()
        .await
        .expect("automatic initiator shutdown");
    let closed_contact = Arc::new(StalledOrderedContact::default());
    let closed = pending_shutdown
        .run(closed_contact.clone())
        .await
        .expect_err("adapter shutdown revokes the pending automatic ticket");
    assert_eq!(closed.reason(), ContactReason::AdapterEpochEnded);
    assert_eq!(closed.disposition(), ContactDisposition::Reselect);
    assert_eq!(closed_contact.operations(), 0);
    assert_eq!(closed_contact.closes(), 1);

    responder_node
        .shutdown()
        .await
        .expect("automatic responder shutdown");
    fs::remove_dir_all(test_root).expect("automatic transport cleanup");
}

#[tokio::test]
async fn initial_receive_only_suspends_automatic_selection_before_admission_opens() {
    let mission = [0xa1; 32];
    let peer = [0xa2; 32];
    let admission = Arc::new(TransportAdmission::startup_closed());
    let (ordered_sender, _ordered) = mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY);
    let automatic = RunningAutomaticEventTransportHandle::new(
        admission.clone(),
        mission,
        test_ordered_event_contact_handle(
            ordered_sender,
            admission.clone(),
            Arc::new(Semaphore::new(ORDERED_EVENT_CONTACT_CAPACITY)),
        ),
        false,
    );
    automatic.note_durable_work();
    let (_control, mut attempts) = automatic
        .register(EventAdapterSnapshot::new(
            EventTransportKind::BLE_L2CAP_V1,
            1,
            EventAdapterState::Available,
            true,
            10,
        ))
        .expect("receive-only startup adapter");
    let eligibility = EventPeerEligibility::provisioned_exact_peer(
        mission,
        peer,
        EventTransportKind::BLE_L2CAP_V1,
        true,
        1,
        0,
        None,
    );
    assert_eq!(
        automatic.replace_eligibility(vec![eligibility]),
        Some(AutomaticEventRosterStatus::Scheduled),
        "startup composition installs authority before transport admission opens"
    );
    tokio::select! {
        _attempt = attempts.recv() => panic!("startup-closed admission selected an adapter"),
        () = tokio::task::yield_now() => {}
    }
    assert!(admission.open_initial());
    tokio::select! {
        _attempt = attempts.recv() => panic!("receive-only startup selected an outbound adapter"),
        () = tokio::task::yield_now() => {}
    }
}

#[tokio::test]
async fn collision_wait_stops_when_transport_admission_closes() {
    let admission = Arc::new(TransportAdmission::open());
    let session_permit = Arc::new(Semaphore::new(ORDERED_EVENT_CONTACT_CAPACITY));
    let held = session_permit
        .clone()
        .try_acquire_owned()
        .expect("hold the only Event session permit");
    let (sender, _receiver) = mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY);
    let handle =
        test_ordered_event_contact_handle(sender, admission.clone(), session_permit.clone());
    let mut waiter = Box::pin(handle.reserve_event_session());
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(
        std::future::Future::poll(waiter.as_mut(), &mut context).is_pending(),
        "the collision waiter reaches the capacity boundary"
    );

    admission.close();

    let outcome = timeout(Duration::from_secs(1), waiter)
        .await
        .expect("terminal admission wakes the collision waiter")
        .expect_err("terminal admission cannot grant the shared permit");
    assert_eq!(outcome.reason(), ContactReason::AdmissionClosed);
    assert_eq!(session_permit.available_permits(), 0);
    drop(held);
}

#[tokio::test]
async fn queued_session_reservation_precedes_a_later_native_try() {
    let admission = Arc::new(TransportAdmission::open());
    let session_permit = Arc::new(Semaphore::new(ORDERED_EVENT_CONTACT_CAPACITY));
    let held = session_permit
        .clone()
        .try_acquire_owned()
        .expect("hold the active Event session");
    let (sender, _receiver) = mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY);
    let handle = test_ordered_event_contact_handle(sender, admission, session_permit);
    let mut queued = Box::pin(handle.reserve_event_session());
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(
        std::future::Future::poll(queued.as_mut(), &mut context).is_pending(),
        "the fair reservation waits for capacity"
    );

    drop(held);
    let later = handle
        .try_reserve_native_iroh()
        .expect_err("a later non-waiting reservation cannot jump the queue");
    assert_eq!(later.reason(), ContactReason::AdmissionBusy);
    let queued_permit = timeout(Duration::from_secs(1), queued)
        .await
        .expect("queued reservation receives released capacity")
        .expect("queued reservation succeeds");
    drop(queued_permit);
}

#[test]
fn native_iroh_reservation_releases_capacity_after_terminal_admission() {
    let admission = Arc::new(TransportAdmission::open());
    let session_permit = Arc::new(Semaphore::new(ORDERED_EVENT_CONTACT_CAPACITY));
    let (sender, _receiver) = mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY);
    let handle =
        test_ordered_event_contact_handle(sender, admission.clone(), session_permit.clone());

    admission.close();
    let outcome = handle
        .try_reserve_native_iroh()
        .expect_err("terminal admission rejects a newly acquired native permit");
    assert_eq!(outcome.reason(), ContactReason::AdmissionClosed);
    assert_eq!(
        session_permit.available_permits(),
        ORDERED_EVENT_CONTACT_CAPACITY,
        "terminal rejection releases the acquired session capacity"
    );
}

#[tokio::test]
async fn btle_composition_rejects_live_policy_change_before_either_state_changes() {
    let test_root = root("btle-live-policy-restart-required");
    fs::create_dir_all(&test_root).expect("policy test state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only policy test state");
    let local = issue_missions(1).remove(0);
    let mission = local.credentials.mission_authority_id();
    let peer = [0xb1; 32];
    let node = start_transport_neutral_node(TransportNeutralNodeConfig {
        state: test_root.clone(),
        mission: local.credentials,
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start policy test node");
    let automatic = node.automatic_event_transports();
    let (_control, mut attempts) = automatic
        .register(EventAdapterSnapshot::new(
            EventTransportKind::BLE_L2CAP_V1,
            1,
            EventAdapterState::Available,
            true,
            10,
        ))
        .expect("live BTLE registration");
    let original = node.event_emission_policy().expect("initial policy");

    assert!(matches!(
        node.set_event_emission_policy(EventEmissionPolicy::ReceiveOnly),
        Err(NodeError::EmissionPolicyRestartRequired)
    ));
    assert_eq!(
        node.event_emission_policy().expect("unchanged policy"),
        original
    );

    automatic.note_durable_work();
    assert_eq!(
        automatic.replace_eligibility(vec![EventPeerEligibility::provisioned_exact_peer(
            mission,
            peer,
            EventTransportKind::BLE_L2CAP_V1,
            true,
            1,
            0,
            None,
        )]),
        Some(AutomaticEventRosterStatus::Scheduled)
    );
    assert_eq!(
        attempts
            .recv()
            .await
            .expect("unchanged outbound gate")
            .peer(),
        peer
    );

    node.shutdown().await.expect("policy test shutdown");
    fs::remove_dir_all(test_root).expect("policy test cleanup");
}

#[tokio::test]
async fn concurrent_rejected_policy_writers_leave_policy_and_transport_gate_consistent() {
    let test_root = root("btle-concurrent-policy-restart-required");
    fs::create_dir_all(&test_root).expect("concurrent policy state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only concurrent policy state");
    let local = issue_missions(1).remove(0);
    let mission = local.credentials.mission_authority_id();
    let peer = [0xb2; 32];
    let node = start_transport_neutral_node(TransportNeutralNodeConfig {
        state: test_root.clone(),
        mission: local.credentials,
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start concurrent policy node");
    let automatic = node.automatic_event_transports();
    let (_control, mut attempts) = automatic
        .register(EventAdapterSnapshot::new(
            EventTransportKind::BLE_L2CAP_V1,
            1,
            EventAdapterState::Available,
            true,
            10,
        ))
        .expect("live BTLE registration");
    let original = node.event_emission_policy().expect("initial policy");
    let policies = [
        EventEmissionPolicy::ReceiveOnly,
        EventEmissionPolicy::at_least(Priority::Flash),
        EventEmissionPolicy::at_least(Priority::Immediate),
        EventEmissionPolicy::at_least(Priority::Priority),
        EventEmissionPolicy::ReceiveOnly,
        EventEmissionPolicy::at_least(Priority::Flash),
    ];
    let barrier = Arc::new(Barrier::new(policies.len()));
    std::thread::scope(|scope| {
        let mut writers = Vec::new();
        for policy in policies {
            let barrier = Arc::clone(&barrier);
            let node = &node;
            writers.push(scope.spawn(move || {
                barrier.wait();
                node.set_event_emission_policy(policy)
            }));
        }
        for writer in writers {
            assert!(matches!(
                writer.join().expect("policy writer joined"),
                Err(NodeError::EmissionPolicyRestartRequired)
            ));
        }
    });
    assert_eq!(
        node.event_emission_policy().expect("stable policy"),
        original,
        "rejected writers must preserve both policy and revision"
    );

    automatic.note_durable_work();
    assert_eq!(
        automatic.replace_eligibility(vec![EventPeerEligibility::provisioned_exact_peer(
            mission,
            peer,
            EventTransportKind::BLE_L2CAP_V1,
            true,
            1,
            0,
            None,
        )]),
        Some(AutomaticEventRosterStatus::Scheduled)
    );
    assert_eq!(
        attempts
            .recv()
            .await
            .expect("original outbound gate remains open")
            .peer(),
        peer
    );

    node.shutdown().await.expect("concurrent policy shutdown");
    fs::remove_dir_all(test_root).expect("concurrent policy cleanup");
}

#[tokio::test]
async fn unavailable_adapter_recovers_existing_durable_attempt_without_republish() {
    let mission = [0xc1; 32];
    let peer = [0xc2; 32];
    let admission = Arc::new(TransportAdmission::open());
    let (ordered_sender, _ordered_receiver) = mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY);
    let automatic = RunningAutomaticEventTransportHandle::new(
        admission.clone(),
        mission,
        test_ordered_event_contact_handle(
            ordered_sender,
            admission,
            Arc::new(Semaphore::new(ORDERED_EVENT_CONTACT_CAPACITY)),
        ),
        true,
    );
    automatic.note_durable_work();
    let (control, mut attempts) = automatic
        .register(EventAdapterSnapshot::new(
            EventTransportKind::BLE_L2CAP_V1,
            1,
            EventAdapterState::Unavailable,
            true,
            10,
        ))
        .expect("attempt observer adapter");
    assert_eq!(
        automatic.replace_eligibility(vec![EventPeerEligibility::provisioned_exact_peer(
            mission,
            peer,
            EventTransportKind::BLE_L2CAP_V1,
            true,
            1,
            0,
            None,
        )]),
        Some(AutomaticEventRosterStatus::Scheduled)
    );
    let mut observed = Box::pin(automatic.run_peer_attempt(peer));
    tokio::select! {
        biased;
        result = &mut observed => panic!("observer completed before adapter availability: {result:?}"),
        () = tokio::task::yield_now() => {}
    }
    assert!(control.publish_availability(EventAdapterSnapshot::new(
        EventTransportKind::BLE_L2CAP_V1,
        2,
        EventAdapterState::Available,
        true,
        10,
    )));
    let attempt = attempts.recv().await.expect("one shared durable attempt");
    let outcome = attempt.cancel_carrier_open();
    assert_eq!(
        timeout(Duration::from_secs(1), &mut observed)
            .await
            .expect("observer completion deadline"),
        AutomaticEventAttemptOutcome::Completed(Err(outcome))
    );
    assert_eq!(automatic.coordinator.pending_attempt_count(), 0);
    tokio::select! {
        biased;
        _attempt = attempts.recv() => panic!("observer created queued follow-on work"),
        () = tokio::task::yield_now() => {}
    }
}

#[tokio::test]
async fn terminal_transport_closure_completes_waiting_peer_attempt_with_shutdown() {
    let test_root = root("automatic-attempt-terminal-closure");
    fs::create_dir_all(&test_root).expect("terminal closure state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only terminal closure state");
    let local = issue_missions(1).remove(0);
    let mission = local.credentials.mission_authority_id();
    let peer = [0xc3; 32];
    let node = start_transport_neutral_node(TransportNeutralNodeConfig {
        state: test_root.clone(),
        mission: local.credentials,
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start terminal closure node");
    let automatic = node.automatic_event_transports();
    automatic.note_durable_work();
    assert_eq!(
        automatic.replace_eligibility(vec![EventPeerEligibility::provisioned_exact_peer(
            mission,
            peer,
            EventTransportKind::BLE_L2CAP_V1,
            true,
            1,
            0,
            None,
        )]),
        Some(AutomaticEventRosterStatus::Scheduled)
    );
    let mut observed = Box::pin(automatic.run_peer_attempt(peer));
    tokio::select! {
        biased;
        result = &mut observed => panic!("attempt completed before terminal closure: {result:?}"),
        () = tokio::task::yield_now() => {}
    }
    assert_eq!(automatic.coordinator.pending_attempt_count(), 1);

    node.close_transport_admission();

    let outcome = timeout(Duration::from_secs(1), &mut observed)
        .await
        .expect("shutdown observation deadline");
    let AutomaticEventAttemptOutcome::Completed(Err(outcome)) = outcome else {
        panic!("terminal closure must complete the current attempt: {outcome:?}");
    };
    assert_eq!(outcome.reason(), ContactReason::Shutdown);
    assert_eq!(outcome.disposition(), ContactDisposition::Cancelled);
    assert_eq!(automatic.coordinator.pending_attempt_count(), 0);

    node.shutdown().await.expect("terminal closure shutdown");
    fs::remove_dir_all(test_root).expect("terminal closure cleanup");
}

#[tokio::test]
async fn eligibility_replacement_schedules_only_current_exact_peers() {
    use crate::{
        EventAdapterSnapshot, EventAdapterState, EventPeerEligibility, EventTransportKind,
    };

    let mission = [0x81; 32];
    let retired_peer = [0x82; 32];
    let current_peer = [0x83; 32];
    let revoked_peer = [0x84; 32];
    let expired_peer = [0x85; 32];
    let incapable_peer = [0x86; 32];
    let foreign_peer = [0x87; 32];
    let admission = Arc::new(TransportAdmission::open());
    let (ordered_sender, _ordered_receiver) = mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY);
    let automatic = RunningAutomaticEventTransportHandle::new(
        admission.clone(),
        mission,
        test_ordered_event_contact_handle(
            ordered_sender,
            admission,
            Arc::new(Semaphore::new(ORDERED_EVENT_CONTACT_CAPACITY)),
        ),
        true,
    );
    automatic.note_durable_work();
    let (control, mut attempts) = automatic
        .register(EventAdapterSnapshot::new(
            EventTransportKind::BLE_L2CAP_V1,
            1,
            EventAdapterState::Unavailable,
            true,
            10,
        ))
        .expect("fake adapter registration");
    assert_eq!(
        automatic.replace_eligibility(vec![EventPeerEligibility::provisioned_exact_peer(
            mission,
            retired_peer,
            EventTransportKind::BLE_L2CAP_V1,
            true,
            1,
            0,
            None,
        )]),
        Some(AutomaticEventRosterStatus::Scheduled)
    );
    assert_eq!(
        automatic.replace_eligibility(vec![
            EventPeerEligibility::provisioned_exact_peer(
                mission,
                current_peer,
                EventTransportKind::BLE_L2CAP_V1,
                true,
                2,
                0,
                None,
            ),
            EventPeerEligibility::provisioned_exact_peer(
                mission,
                revoked_peer,
                EventTransportKind::BLE_L2CAP_V1,
                true,
                3,
                3,
                None,
            ),
            EventPeerEligibility::provisioned_exact_peer(
                mission,
                expired_peer,
                EventTransportKind::BLE_L2CAP_V1,
                true,
                4,
                0,
                Some(std::time::UNIX_EPOCH),
            ),
            EventPeerEligibility::provisioned_exact_peer(
                mission,
                incapable_peer,
                EventTransportKind::BLE_L2CAP_V1,
                false,
                5,
                0,
                None,
            ),
            EventPeerEligibility::provisioned_exact_peer(
                [0x91; 32],
                foreign_peer,
                EventTransportKind::BLE_L2CAP_V1,
                true,
                1,
                0,
                None,
            ),
        ]),
        Some(AutomaticEventRosterStatus::Scheduled)
    );
    {
        let state = automatic
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(
            state
                .requested_generation
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![current_peer]
        );
    }
    assert!(control.publish_availability(EventAdapterSnapshot::new(
        EventTransportKind::BLE_L2CAP_V1,
        2,
        EventAdapterState::Available,
        true,
        10,
    )));
    let attempt = attempts.recv().await.expect("current exact-peer attempt");
    assert_eq!(attempt.peer(), current_peer);
    assert_eq!(
        attempt.cancel_carrier_open().disposition(),
        ContactDisposition::Cancelled
    );
    assert_eq!(automatic.coordinator.pending_attempt_count(), 0);
    tokio::select! {
        biased;
        _attempt = attempts.recv() => panic!("stale or foreign authority remained queued"),
        () = tokio::task::yield_now() => {}
    }
}

#[tokio::test]
async fn running_facade_rejects_oversized_eligibility_without_replacing_roster() {
    let mission = [0xb1; 32];
    let peer = [0xb2; 32];
    let admission = Arc::new(TransportAdmission::open());
    let (ordered_sender, _ordered_receiver) = mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY);
    let automatic = RunningAutomaticEventTransportHandle::new(
        admission.clone(),
        mission,
        test_ordered_event_contact_handle(
            ordered_sender,
            admission,
            Arc::new(Semaphore::new(ORDERED_EVENT_CONTACT_CAPACITY)),
        ),
        true,
    );
    automatic.note_durable_work();
    let eligible = EventPeerEligibility::provisioned_exact_peer(
        mission,
        peer,
        EventTransportKind::BLE_L2CAP_V1,
        true,
        1,
        0,
        None,
    );
    assert_eq!(
        automatic.replace_eligibility(vec![eligible]),
        Some(AutomaticEventRosterStatus::Scheduled)
    );

    assert_eq!(
        automatic.replace_eligibility(vec![eligible; MAX_EVENT_PEER_ELIGIBILITY + 1]),
        None
    );
    let state = automatic
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(
        state
            .requested_generation
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![peer]
    );
}

#[tokio::test]
async fn same_peer_authority_replacement_rearms_current_durable_generation_once() {
    let mission = [0xd1; 32];
    let peer = [0xd2; 32];
    let admission = Arc::new(TransportAdmission::open());
    let (ordered_sender, _ordered_receiver) = mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY);
    let automatic = RunningAutomaticEventTransportHandle::new(
        admission.clone(),
        mission,
        test_ordered_event_contact_handle(
            ordered_sender,
            admission,
            Arc::new(Semaphore::new(ORDERED_EVENT_CONTACT_CAPACITY)),
        ),
        true,
    );
    automatic.note_durable_work();
    let (_control, mut attempts) = automatic
        .register(EventAdapterSnapshot::new(
            EventTransportKind::BLE_L2CAP_V1,
            1,
            EventAdapterState::Available,
            true,
            10,
        ))
        .expect("authority replacement adapter");
    let eligibility = |authority_generation| {
        EventPeerEligibility::provisioned_exact_peer(
            mission,
            peer,
            EventTransportKind::BLE_L2CAP_V1,
            true,
            authority_generation,
            0,
            None,
        )
    };
    assert_eq!(
        automatic.replace_eligibility(vec![eligibility(1)]),
        Some(AutomaticEventRosterStatus::Scheduled)
    );
    let mut old_attempt = attempts.recv().await.expect("old-authority attempt");

    assert_eq!(
        automatic.replace_eligibility(vec![eligibility(2)]),
        Some(AutomaticEventRosterStatus::Scheduled)
    );
    assert_eq!(automatic.coordinator.pending_attempt_count(), 2);
    assert_eq!(
        automatic.replace_eligibility(vec![eligibility(2)]),
        Some(AutomaticEventRosterStatus::Scheduled)
    );
    assert_eq!(
        automatic.coordinator.pending_attempt_count(),
        2,
        "unchanged authority replay must not duplicate admission"
    );

    let revoked = old_attempt.revocation_outcome().await;
    assert_eq!(revoked.reason(), ContactReason::AuthorityChanged);
    old_attempt.finish_revoked();
    let current_attempt = attempts.recv().await.expect("current-authority attempt");
    assert_eq!(
        current_attempt.cancel_carrier_open().disposition(),
        ContactDisposition::Cancelled
    );
    assert_eq!(automatic.coordinator.pending_attempt_count(), 0);
    tokio::select! {
        biased;
        _attempt = attempts.recv() => panic!("authority replay left duplicate custody queued"),
        () = tokio::task::yield_now() => {}
    }
}

#[tokio::test]
async fn automatic_event_transport_roster_replacement_removes_old_peer_obligations() {
    use crate::{EventPeerEligibility, EventTransportKind};

    let mission = [0x85; 32];
    let removed_peer = [0x86; 32];
    let current_peer = [0x87; 32];
    let admission = Arc::new(TransportAdmission::open());
    let (ordered_sender, _ordered_receiver) = mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY);
    let automatic = RunningAutomaticEventTransportHandle::new(
        admission.clone(),
        mission,
        test_ordered_event_contact_handle(
            ordered_sender,
            admission,
            Arc::new(Semaphore::new(ORDERED_EVENT_CONTACT_CAPACITY)),
        ),
        true,
    );
    automatic.note_durable_work();
    let eligibility = |peer| {
        EventPeerEligibility::provisioned_exact_peer(
            mission,
            peer,
            EventTransportKind::BLE_L2CAP_V1,
            true,
            1,
            0,
            None,
        )
    };
    assert_eq!(
        automatic.replace_eligibility(vec![eligibility(removed_peer), eligibility(current_peer),]),
        Some(AutomaticEventRosterStatus::Scheduled)
    );
    assert_eq!(
        automatic.replace_eligibility(vec![eligibility(current_peer)]),
        Some(AutomaticEventRosterStatus::Scheduled)
    );

    let state = automatic
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(
        state
            .requested_generation
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![current_peer],
        "full-roster replacement must remove old retry obligations without erasing a current peer"
    );
}

#[tokio::test(start_paused = true)]
async fn automatic_event_transport_capacity_progress_retries_pending_generation() {
    use crate::{
        EventAdapterSnapshot, EventAdapterState, EventPeerEligibility, EventTransportKind,
        event_transport::MAX_PENDING_EVENT_COHORTS,
    };

    let test_root = root("running-node-automatic-capacity-progress");
    fs::create_dir_all(&test_root).expect("automatic capacity state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only automatic capacity state");
    let local = issue_missions(1).remove(0);
    let mission = local.credentials.mission_authority_id();
    let target_peer = [0x10; 32];
    let filler_peer = [0x20; 32];
    let node = start_transport_neutral_node(TransportNeutralNodeConfig {
        state: test_root.clone(),
        mission: local.credentials,
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start automatic capacity node");
    let automatic = node.automatic_event_transports();
    let eligibility = |peer| {
        EventPeerEligibility::provisioned_exact_peer(
            mission,
            peer,
            EventTransportKind::BLE_L2CAP_V1,
            true,
            1,
            0,
            None,
        )
    };
    automatic.note_durable_work();
    assert!(
        automatic
            .coordinator
            .replace_eligibility(vec![eligibility(filler_peer), eligibility(target_peer),])
    );
    for _ in 0..MAX_PENDING_EVENT_COHORTS {
        assert_eq!(
            automatic.coordinator.request_attempt_admission(
                mission,
                filler_peer,
                |_contact| async { Ok(()) },
            ),
            EventAttemptAdmission::Accepted
        );
    }
    let (control, mut attempts) = automatic
        .register(EventAdapterSnapshot::new(
            EventTransportKind::BLE_L2CAP_V1,
            1,
            EventAdapterState::Available,
            true,
            10,
        ))
        .expect("fake capacity adapter");
    assert_eq!(
        automatic.replace_eligibility(vec![eligibility(filler_peer), eligibility(target_peer)]),
        Some(AutomaticEventRosterStatus::PendingCapacity),
        "accepted roster must report its retained capacity obligation"
    );

    let first_filler = attempts.recv().await.expect("first filler attempt");
    assert_eq!(first_filler.peer(), filler_peer);
    drop(first_filler);
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    {
        let state = automatic
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(
            state
                .requested_generation
                .get(&target_peer)
                .map(|requested| requested.generation),
            Some(state.durable_generation),
            "capacity progress never admitted the retained target generation"
        );
    }

    let mut target_delivered = false;
    for _ in 0..MAX_PENDING_EVENT_COHORTS {
        let attempt = attempts
            .recv()
            .await
            .expect("capacity progress attempt delivery");
        if attempt.peer() == target_peer {
            target_delivered = true;
            drop(attempt);
            break;
        }
        assert_eq!(attempt.peer(), filler_peer);
        drop(attempt);
        tokio::task::yield_now().await;
    }
    assert!(
        target_delivered,
        "retained target never reached the adapter after bounded prior work"
    );

    drop(control);
    drop(attempts);
    node.shutdown().await.expect("automatic capacity shutdown");
    fs::remove_dir_all(test_root).expect("automatic capacity cleanup");
}

#[tokio::test]
async fn running_node_close_admission_precedes_shutdown_and_is_idempotent() {
    use crate::application::{ApplicationErrorKind, EventQuery};

    // Break caught: an embedding must stop transport owners before node
    // shutdown without rejecting application work already admitted by its
    // draining server. Full admission closure remains idempotent.
    let test_root = root("close-admission-before-shutdown");
    fs::create_dir_all(&test_root).expect("close-admission state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only close-admission state");
    let mut issued = issue_missions(2);
    let local = issued.remove(0);
    let peer = issued.remove(0);
    let node = start_transport_neutral_node(TransportNeutralNodeConfig {
        state: test_root.clone(),
        mission: local.credentials,
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start close-admission node");
    let automatic = node.automatic_event_transports();
    let ordered = node.ordered_event_contacts();
    let selected = node.selected_events();

    node.close_transport_admission();
    node.close_transport_admission();

    assert!(
        automatic
            .register_paired(EventAdapterSnapshot::new(
                crate::EventTransportKind::BLE_L2CAP_V1,
                0,
                crate::EventAdapterState::Unavailable,
                true,
                1,
            ))
            .is_none(),
        "automatic admission is closed before adapter join"
    );
    let contact = Arc::new(StalledOrderedContact::default());
    let error = ordered
        .run(
            OrderedEventContactRole::Initiator,
            contact.clone(),
            MissionPeerExpectation::new(contact.peer_evidence(), peer.identity),
        )
        .await
        .expect_err("ordered contact admission is closed");
    assert_eq!(error.reason(), ContactReason::AdmissionClosed);
    assert_eq!(contact.operations(), 0);
    selected
        .status()
        .await
        .expect("transport-only closure preserves application admission");

    node.close_admission();
    node.close_admission();
    let error = selected
        .query(EventQuery::default())
        .await
        .expect_err("selected application admission is closed");
    assert_eq!(error.kind(), ApplicationErrorKind::StateUnavailable);

    node.shutdown().await.expect("close-admission shutdown");
    fs::remove_dir_all(test_root).expect("close-admission cleanup");
}
