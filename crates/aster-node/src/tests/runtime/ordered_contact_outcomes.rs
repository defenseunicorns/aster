use super::*;

struct FailingOrderedContact {
    operations: Arc<AtomicUsize>,
    closes: Arc<AtomicUsize>,
}

impl FailingOrderedContact {
    fn fail<'a, T: 'a>(&'a self) -> aster_contact::ContactFuture<'a, T> {
        self.operations.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Err(ContactError::new(
                ContactErrorKind::Transport,
                "synthetic ordered contact failure",
            ))
        })
    }
}

impl OrderedContact for FailingOrderedContact {
    fn peer_evidence(&self) -> CarrierPeerEvidence {
        CarrierPeerEvidence::UnauthenticatedLocator {
            transient_locator: TransientLocator::new(b"failing-ordered-contact".to_vec()).unwrap(),
        }
    }

    fn max_frame_bytes(&self) -> usize {
        64 * 1024
    }

    fn request_with_total_limit<'a>(
        &'a self,
        _request: &'a [u8],
        _total_limit: usize,
    ) -> aster_contact::ContactFuture<'a, Vec<u8>> {
        self.fail()
    }

    fn request_with_total_limit_checked<'a>(
        &'a self,
        _request: &'a [u8],
        _total_limit: usize,
        _before_write: aster_contact::ContactPreflight<'a>,
    ) -> aster_contact::ContactFuture<'a, Vec<u8>> {
        self.fail()
    }

    fn respond_once_with_total_limit<'a>(
        &'a self,
        _total_limit: usize,
        _handler: aster_contact::ContactRequestHandler<'a>,
    ) -> aster_contact::ContactFuture<'a, bool> {
        self.fail()
    }

    fn finish_as_initiator(&self) -> aster_contact::ContactFuture<'_, ()> {
        self.fail()
    }

    fn finish_as_responder(&self) -> aster_contact::ContactFuture<'_, ()> {
        self.fail()
    }

    fn close(&self) {
        self.closes.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn ordered_contact_startup_and_terminal_rejections_are_distinct() {
    let (sender, mut receiver) = mpsc::channel(1);
    let admission = Arc::new(TransportAdmission::startup_closed());
    let handle =
        test_ordered_event_contact_handle(sender, admission.clone(), Arc::new(Semaphore::new(1)));
    let peer = issue_missions(1).remove(0);
    let (startup_stream, mut startup_remote) = duplex(64);
    let startup_contact = Arc::new(
        BleL2capContact::new(
            startup_stream,
            TransientLocator::new(b"startup-closed-contact".to_vec()).unwrap(),
            1024,
            Duration::from_secs(1),
        )
        .unwrap(),
    );

    let startup = handle
        .run(
            OrderedEventContactRole::Initiator,
            startup_contact.clone(),
            MissionPeerExpectation::new(startup_contact.peer_evidence(), peer.identity),
        )
        .await
        .expect_err("startup-closed admission must reject the ordered contact");

    assert_eq!(startup.stage(), ContactStage::Candidate);
    assert_eq!(startup.scope(), ContactScope::Attempt);
    assert_eq!(startup.provenance(), ContactProvenance::Local);
    assert_eq!(startup.disposition(), ContactDisposition::RetryLater);
    assert_eq!(startup.reason(), ContactReason::AdmissionBusy);
    assert!(!startup.permits_reselection());
    let mut startup_byte = [0; 1];
    assert_eq!(
        timeout(
            Duration::from_secs(1),
            startup_remote.read(&mut startup_byte)
        )
        .await
        .expect("startup-closed carrier close deadline")
        .expect("startup-closed carrier read"),
        0,
        "startup rejection closes the remote carrier"
    );
    assert!(matches!(
        receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    assert!(admission.open_initial());
    admission.close();
    assert!(
        !admission.open_initial(),
        "terminal transport admission cannot be reopened"
    );
    let (terminal_stream, mut terminal_remote) = duplex(64);
    let terminal_contact = Arc::new(
        BleL2capContact::new(
            terminal_stream,
            TransientLocator::new(b"terminal-closed-contact".to_vec()).unwrap(),
            1024,
            Duration::from_secs(1),
        )
        .unwrap(),
    );

    let terminal = handle
        .run(
            OrderedEventContactRole::Initiator,
            terminal_contact.clone(),
            MissionPeerExpectation::new(terminal_contact.peer_evidence(), peer.identity),
        )
        .await
        .expect_err("terminal admission must reject the ordered contact");

    assert_eq!(terminal.stage(), ContactStage::Candidate);
    assert_eq!(terminal.scope(), ContactScope::Attempt);
    assert_eq!(terminal.provenance(), ContactProvenance::Local);
    assert_eq!(terminal.disposition(), ContactDisposition::Terminal);
    assert_eq!(terminal.reason(), ContactReason::AdmissionClosed);
    assert!(!terminal.permits_reselection());
    let mut terminal_byte = [0; 1];
    assert_eq!(
        timeout(
            Duration::from_secs(1),
            terminal_remote.read(&mut terminal_byte)
        )
        .await
        .expect("terminal carrier close deadline")
        .expect("terminal carrier read"),
        0,
        "terminal rejection closes the remote carrier"
    );
    assert!(matches!(
        receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn ordered_contact_waits_fairly_for_the_shared_session() {
    let (sender, receiver) = mpsc::channel(1);
    drop(receiver);
    let session_permit = Arc::new(Semaphore::new(0));
    let handle = test_ordered_event_contact_handle(
        sender,
        Arc::new(TransportAdmission::open()),
        session_permit.clone(),
    );
    let peer = issue_missions(1).remove(0);
    let contact = Arc::new(StalledOrderedContact::default());

    let mut waiting = Box::pin(handle.run(
        OrderedEventContactRole::Initiator,
        contact.clone(),
        MissionPeerExpectation::new(contact.peer_evidence(), peer.identity),
    ));
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(
        std::future::Future::poll(waiting.as_mut(), &mut context).is_pending(),
        "an established contact queues fairly"
    );
    assert_eq!(contact.operations(), 0);
    assert_eq!(contact.closes(), 0);

    session_permit.add_permits(1);
    let error = timeout(Duration::from_secs(1), &mut waiting)
        .await
        .expect("released admission wakes the ordered contact")
        .expect_err("stopped actor rejects the admitted contact");

    assert_eq!(error.stage(), ContactStage::Candidate);
    assert_eq!(error.scope(), ContactScope::Attempt);
    assert_eq!(error.provenance(), ContactProvenance::Local);
    assert_eq!(error.disposition(), ContactDisposition::RetryLater);
    assert_eq!(error.reason(), ContactReason::ActorUnavailable);
    assert!(!error.permits_reselection());
    assert_eq!(contact.operations(), 0);
    assert_eq!(contact.closes(), 1);
}

#[tokio::test]
async fn ordered_contact_actor_loss_is_typed() {
    let peer = issue_missions(1).remove(0);
    let unavailable_contact = Arc::new(StalledOrderedContact::default());
    let (sender, receiver) = mpsc::channel(1);
    drop(receiver);
    let unavailable = test_ordered_event_contact_handle(
        sender,
        Arc::new(TransportAdmission::open()),
        Arc::new(Semaphore::new(1)),
    );
    let error = unavailable
        .run(
            OrderedEventContactRole::Initiator,
            unavailable_contact.clone(),
            MissionPeerExpectation::new(unavailable_contact.peer_evidence(), peer.identity),
        )
        .await
        .expect_err("stopped actor must reject the ordered contact");
    assert_eq!(error.stage(), ContactStage::Candidate);
    assert_eq!(error.scope(), ContactScope::Attempt);
    assert_eq!(error.provenance(), ContactProvenance::Local);
    assert_eq!(error.disposition(), ContactDisposition::RetryLater);
    assert_eq!(error.reason(), ContactReason::ActorUnavailable);
    assert!(!error.permits_reselection());
    assert_eq!(unavailable_contact.operations(), 0);
    assert!(unavailable_contact.closes() > 0);

    let stopped_contact = Arc::new(StalledOrderedContact::default());
    let (sender, mut receiver) = mpsc::channel(1);
    let stopped = test_ordered_event_contact_handle(
        sender,
        Arc::new(TransportAdmission::open()),
        Arc::new(Semaphore::new(1)),
    );
    let actor = tokio::spawn(async move {
        let command = receiver.recv().await.expect("ordered contact command");
        drop(command);
    });
    let error = stopped
        .run(
            OrderedEventContactRole::Initiator,
            stopped_contact.clone(),
            MissionPeerExpectation::new(stopped_contact.peer_evidence(), peer.identity),
        )
        .await
        .expect_err("actor response loss must reject the ordered contact");
    actor.await.expect("synthetic actor");
    assert_eq!(error.stage(), ContactStage::Candidate);
    assert_eq!(error.scope(), ContactScope::Attempt);
    assert_eq!(error.provenance(), ContactProvenance::Local);
    assert_eq!(error.disposition(), ContactDisposition::Terminal);
    assert_eq!(error.reason(), ContactReason::ActorStopped);
    assert!(!error.permits_reselection());
    assert_eq!(stopped_contact.operations(), 0);
    assert!(stopped_contact.closes() > 0);
}

#[tokio::test]
async fn ordered_contact_caller_cancellation_stays_cancelled() {
    let (sender, mut receiver) = mpsc::channel(1);
    let handle = test_ordered_event_contact_handle(
        sender,
        Arc::new(TransportAdmission::open()),
        Arc::new(Semaphore::new(1)),
    );
    let peer = issue_missions(1).remove(0);
    let contact = Arc::new(StalledOrderedContact::default());
    let run_contact = contact.clone();
    let caller = tokio::spawn(async move {
        handle
            .run(
                OrderedEventContactRole::Initiator,
                run_contact.clone(),
                MissionPeerExpectation::new(run_contact.peer_evidence(), peer.identity),
            )
            .await
    });
    let command = receiver.recv().await.expect("real ordered contact command");
    let authenticated = Arc::new(AtomicBool::new(false));
    let actor = tokio::spawn(await_ordered_contact_response(
        command.response,
        std::future::pending(),
        authenticated,
    ));

    caller.abort();
    let (_response, result) = actor.await.expect("synthetic ordered actor");
    let failure = result.expect_err("dropping run must close the actor response");
    let outcome = failure.outcome;

    assert_eq!(outcome.stage(), ContactStage::MissionHandshake);
    assert_eq!(outcome.scope(), ContactScope::Attempt);
    assert_eq!(outcome.provenance(), ContactProvenance::Local);
    assert_eq!(outcome.disposition(), ContactDisposition::Cancelled);
    assert_eq!(outcome.reason(), ContactReason::CallerCancelled);
    assert!(!outcome.permits_reselection());
}

#[test]
fn ordered_contact_mission_identity_mismatch_is_pre_auth_and_not_reselectable() {
    let failure = ordered_contact_failure(
        NodeError::Mission(MissionSessionError::MissionIdentityMismatch {
            expected: [0x11; 32],
            authenticated: [0x22; 32],
        }),
        false,
    );

    assert_eq!(failure.outcome.stage(), ContactStage::MissionHandshake);
    assert_eq!(failure.outcome.scope(), ContactScope::Locator);
    assert_eq!(
        failure.outcome.provenance(),
        ContactProvenance::UnauthenticatedRemote
    );
    assert_eq!(
        failure.outcome.disposition(),
        ContactDisposition::RetryLater
    );
    assert_eq!(failure.outcome.reason(), ContactReason::IdentityMismatch);
    assert!(!failure.outcome.permits_reselection());
}

#[test]
fn ordered_contact_handshake_authentication_failure_is_not_peer_scoped() {
    let failure = ordered_contact_failure(
        NodeError::Mission(MissionSessionError::Contact(ContactError::new(
            ContactErrorKind::Unauthorized,
            "synthetic authentication rejection",
        ))),
        false,
    );

    assert_eq!(failure.outcome.stage(), ContactStage::MissionHandshake);
    assert_eq!(failure.outcome.scope(), ContactScope::Locator);
    assert_eq!(
        failure.outcome.provenance(),
        ContactProvenance::UnauthenticatedRemote
    );
    assert_eq!(
        failure.outcome.disposition(),
        ContactDisposition::RetryLater
    );
    assert_eq!(
        failure.outcome.reason(),
        ContactReason::AuthenticationFailed
    );
    assert!(!failure.outcome.permits_reselection());
}

#[tokio::test]
async fn ordered_contact_post_auth_scope_requires_completed_exact_transcript() {
    let test_root = root("ordered-contact-authenticated-outcomes");
    let initiator_root = test_root.join("initiator");
    let responder_root = test_root.join("responder");
    fs::create_dir_all(&initiator_root).expect("initiator state");
    fs::create_dir_all(&responder_root).expect("responder state");
    #[cfg(unix)]
    for state in [&initiator_root, &responder_root] {
        fs::set_permissions(state, fs::Permissions::from_mode(0o700))
            .expect("owner-only node state");
    }
    let mut issued = issue_missions(2);
    let initiator = issued.remove(0);
    let responder = issued.remove(0);
    let authority = initiator.credentials.mission_authority_id();
    let initiator_store = Arc::new(
        Store::open_for_mission(initiator_root.join(STORE_FILE), authority)
            .expect("initiator store"),
    );
    let responder_store = Arc::new(
        Store::open_for_mission(responder_root.join(STORE_FILE), authority)
            .expect("responder store"),
    );
    let authenticated = Arc::new(AtomicBool::new(false));

    EVENT_CONTACT_EXACT_AUTHENTICATED
        .scope(
            authenticated.clone(),
            ordered_test_event_contact_pair(
                initiator_store.clone(),
                initiator.credentials.clone(),
                initiator.identity,
                responder_store.clone(),
                responder.credentials.clone(),
                responder.identity,
                0xc7,
            ),
        )
        .await;
    assert!(authenticated.load(Ordering::Acquire));

    let protocol = ordered_contact_failure_after_transition(
        NodeError::Protocol("synthetic authenticated protocol rejection".into()),
        &authenticated,
    );
    assert_eq!(protocol.outcome.stage(), ContactStage::AuthenticatedSession);
    assert_eq!(protocol.outcome.scope(), ContactScope::Mission);
    assert_eq!(
        protocol.outcome.provenance(),
        ContactProvenance::AuthenticatedMission
    );
    assert_eq!(protocol.outcome.disposition(), ContactDisposition::Suppress);
    assert_eq!(protocol.outcome.reason(), ContactReason::ProtocolViolation);
    assert!(!protocol.outcome.permits_reselection());

    let policy =
        ordered_contact_failure_after_transition(NodeError::EmissionPolicyChanged, &authenticated);
    assert_eq!(policy.outcome.stage(), ContactStage::AuthenticatedSession);
    assert_eq!(policy.outcome.scope(), ContactScope::Policy);
    assert_eq!(
        policy.outcome.provenance(),
        ContactProvenance::AuthenticatedMission
    );
    assert_eq!(policy.outcome.disposition(), ContactDisposition::RetryLater);
    assert_eq!(policy.outcome.reason(), ContactReason::PolicyRejected);
    assert!(!policy.outcome.permits_reselection());

    drop((initiator_store, responder_store));
    fs::remove_dir_all(test_root).expect("authenticated outcome cleanup");
}

#[tokio::test]
async fn ordered_contact_remote_pre_auth_failure_is_not_reselectable() {
    let test_root = root("ordered-contact-typed-failure");
    fs::create_dir_all(&test_root).expect("typed failure state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only typed failure state");
    let mut issued = issue_missions(2);
    let local = issued.remove(0);
    let peer = issued.remove(0);
    let (output, captured) = captured_node_output(NodeOperatorOutputPolicy::CustomerSafe);
    let node = start_externally_supervised_transport_neutral_node_with_output(
        TransportNeutralNodeConfig {
            state: test_root.clone(),
            mission: local.credentials,
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        output,
    )
    .await
    .expect("start typed failure node");
    assert!(node.open_transport_admission());
    assert!(node.bound_sockets.is_empty());
    assert!(!node.handles_sigint);
    let contact = Arc::new(FailingOrderedContact {
        operations: Arc::new(AtomicUsize::new(0)),
        closes: Arc::new(AtomicUsize::new(0)),
    });

    let error = node
        .ordered_event_contacts()
        .run(
            OrderedEventContactRole::Initiator,
            contact.clone(),
            MissionPeerExpectation::new(contact.peer_evidence(), peer.identity),
        )
        .await
        .expect_err("contact failure must return a closed outcome");

    assert_eq!(error.stage(), ContactStage::MissionHandshake);
    assert_eq!(error.scope(), ContactScope::Attempt);
    assert_eq!(error.provenance(), ContactProvenance::UnauthenticatedRemote);
    assert_eq!(error.disposition(), ContactDisposition::RetryLater);
    assert_eq!(error.reason(), ContactReason::TransportInterrupted);
    assert!(!error.permits_reselection());
    assert_eq!(contact.operations.load(Ordering::SeqCst), 1);
    assert!(contact.closes.load(Ordering::SeqCst) > 0);
    let receipt = node.shutdown().await.expect("typed failure shutdown");
    assert_eq!(receipt.contact_errors, 1);
    assert!(captured.records().is_empty());
    fs::remove_dir_all(test_root).expect("typed failure cleanup");
}

#[tokio::test]
async fn ordered_contact_post_open_pre_auth_deadlines_are_not_reselectable() {
    for (kind, reason) in [
        (
            ContactErrorKind::Unavailable,
            ContactReason::CarrierUnavailable,
        ),
        (ContactErrorKind::Timeout, ContactReason::TransportTimeout),
    ] {
        let test_root = root(match kind {
            ContactErrorKind::Unavailable => "ordered-contact-pre-auth-unavailable",
            ContactErrorKind::Timeout => "ordered-contact-pre-auth-timeout",
            _ => unreachable!(),
        });
        fs::create_dir_all(&test_root).expect("typed failure state");
        #[cfg(unix)]
        fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
            .expect("owner-only typed failure state");
        let mut issued = issue_missions(2);
        let local = issued.remove(0);
        let peer = issued.remove(0);
        let (output, _captured) = captured_node_output(NodeOperatorOutputPolicy::CustomerSafe);
        let node = start_externally_supervised_transport_neutral_node_with_output(
            TransportNeutralNodeConfig {
                state: test_root.clone(),
                mission: local.credentials,
                mutable_interests: MutableSourceInterests::default(),
                sync_interval: Duration::from_secs(60),
                run_for: None,
                application: NodeApplication::Relay,
            },
            output,
        )
        .await
        .expect("start typed failure node");
        assert!(node.open_transport_admission());
        let contact = Arc::new(TypedFailingOrderedContact::new(kind));

        let error = node
            .ordered_event_contacts()
            .run(
                OrderedEventContactRole::Initiator,
                contact.clone(),
                MissionPeerExpectation::new(contact.peer_evidence(), peer.identity),
            )
            .await
            .expect_err("pre-authentication transport failure must be closed");

        assert_eq!(error.stage(), ContactStage::MissionHandshake);
        assert_eq!(error.scope(), ContactScope::Attempt);
        assert_eq!(error.provenance(), ContactProvenance::UnauthenticatedRemote);
        assert_eq!(error.disposition(), ContactDisposition::RetryLater);
        assert_eq!(error.reason(), reason);
        assert!(!error.permits_reselection());
        assert_eq!(contact.operations.load(Ordering::SeqCst), 1);
        assert!(contact.closes.load(Ordering::SeqCst) > 0);

        node.shutdown().await.expect("typed failure shutdown");
        fs::remove_dir_all(test_root).expect("typed failure cleanup");
    }
}

#[tokio::test]
async fn cancelled_authenticated_native_iroh_attempt_retains_authenticated_outcome() {
    use crate::event_transport::AutomaticEventTransportHandle;

    let mission = [0x31; 32];
    let peer = [0x32; 32];
    let automatic = AutomaticEventTransportHandle::new();
    assert!(
        automatic.replace_eligibility(vec![EventPeerEligibility::provisioned_exact_peer(
            mission,
            peer,
            EventTransportKind::IROH_QUIC_V1,
            true,
            1,
            0,
            None,
        ),])
    );
    let (_control, mut attempts) = automatic
        .register(EventAdapterSnapshot::new(
            EventTransportKind::IROH_QUIC_V1,
            1,
            EventAdapterState::Available,
            true,
            DEFAULT_IROH_EVENT_PRIORITY,
        ))
        .expect("native Iroh registration");
    let (admission, observation) =
        automatic.request_observed_attempt(mission, peer, |_contact| async { Ok(()) });
    assert_eq!(admission, EventAttemptAdmission::Accepted);
    let attempt = attempts.recv().await.expect("native Iroh attempt");
    drop(NativeIrohAttemptGuard {
        attempt: Some(attempt),
        authenticated: Arc::new(AtomicBool::new(true)),
        cancellation: NativeIrohCancellation::default(),
    });

    let outcome = observation
        .wait()
        .await
        .expect_err("authenticated cancellation must not report success");
    assert_eq!(outcome.stage(), ContactStage::AuthenticatedSession);
    assert_eq!(
        outcome.provenance(),
        ContactProvenance::AuthenticatedMission
    );
    assert_eq!(outcome.disposition(), ContactDisposition::Reselect);
    assert_eq!(outcome.reason(), ContactReason::TransportInterrupted);
}

#[tokio::test]
async fn collision_cancelled_native_iroh_attempt_stays_cancelled() {
    use crate::event_transport::AutomaticEventTransportHandle;

    let mission = [0x33; 32];
    let peer = [0x34; 32];
    let automatic = AutomaticEventTransportHandle::new();
    assert!(
        automatic.replace_eligibility(vec![EventPeerEligibility::provisioned_exact_peer(
            mission,
            peer,
            EventTransportKind::IROH_QUIC_V1,
            true,
            1,
            0,
            None,
        ),])
    );
    let (_control, mut attempts) = automatic
        .register(EventAdapterSnapshot::new(
            EventTransportKind::IROH_QUIC_V1,
            1,
            EventAdapterState::Available,
            true,
            DEFAULT_IROH_EVENT_PRIORITY,
        ))
        .expect("native Iroh registration");
    let (admission, observation) =
        automatic.request_observed_attempt(mission, peer, |_contact| async { Ok(()) });
    assert_eq!(admission, EventAttemptAdmission::Accepted);
    let attempt = attempts.recv().await.expect("native Iroh attempt");
    let cancellation = NativeIrohCancellation::default();
    cancellation.cancel_for_collision();
    drop(NativeIrohAttemptGuard {
        attempt: Some(attempt),
        authenticated: Arc::new(AtomicBool::new(true)),
        cancellation,
    });

    let outcome = observation
        .wait()
        .await
        .expect_err("collision arbitration must remain cancellation");
    assert_eq!(outcome.stage(), ContactStage::AuthenticatedSession);
    assert_eq!(outcome.provenance(), ContactProvenance::Local);
    assert_eq!(outcome.disposition(), ContactDisposition::Cancelled);
    assert_eq!(outcome.reason(), ContactReason::CallerCancelled);
    assert_eq!(automatic.pending_attempt_count(), 0);
}

#[test]
fn native_iroh_carrier_open_errors_keep_typed_authority_outcomes() {
    let local = native_iroh_carrier_open_outcome(&NodeError::Carrier(CarrierError::Configuration(
        "invalid local relay".into(),
    )));
    assert_eq!(local.stage(), ContactStage::CarrierOpen);
    assert_eq!(local.provenance(), ContactProvenance::Local);
    assert_eq!(local.disposition(), ContactDisposition::Terminal);
    assert_eq!(local.reason(), ContactReason::LocalInvariant);

    let unauthorized = native_iroh_carrier_open_outcome(&NodeError::Carrier(
        CarrierError::UnauthorizedPeer(aster_iroh::SecretKey::generate().public()),
    ));
    assert_eq!(unauthorized.stage(), ContactStage::CarrierOpen);
    assert_eq!(
        unauthorized.provenance(),
        ContactProvenance::UnauthenticatedRemote
    );
    assert_eq!(unauthorized.disposition(), ContactDisposition::RetryLater);
    assert_eq!(unauthorized.reason(), ContactReason::IdentityMismatch);

    let interrupted = native_iroh_carrier_open_outcome(&NodeError::Carrier(
        CarrierError::Transport("connect interrupted".into()),
    ));
    assert_eq!(interrupted.disposition(), ContactDisposition::RetryLater);
    assert_eq!(interrupted.reason(), ContactReason::TransportInterrupted);

    let timed_out =
        native_iroh_carrier_open_outcome(&NodeError::Carrier(CarrierError::Timeout("connect")));
    assert_eq!(timed_out.disposition(), ContactDisposition::RetryLater);
    assert_eq!(timed_out.reason(), ContactReason::TransportTimeout);

    for error in [
        CarrierError::Protocol("invalid peer preamble".into()),
        CarrierError::RemoteFrameTooLarge {
            actual: 2,
            maximum: 1,
        },
        CarrierError::RemoteTurnTooLarge {
            actual: 2,
            maximum: 1,
        },
    ] {
        let outcome = native_iroh_carrier_open_outcome(&NodeError::Carrier(error));
        assert_eq!(outcome.stage(), ContactStage::CarrierOpen);
        assert_eq!(
            outcome.provenance(),
            ContactProvenance::UnauthenticatedRemote
        );
        assert_eq!(outcome.disposition(), ContactDisposition::RetryLater);
        assert_eq!(outcome.reason(), ContactReason::ProtocolViolation);
        assert!(!outcome.permits_reselection());
    }
}

#[test]
fn authenticated_iroh_carrier_errors_only_reselect_link_loss_or_timeout() {
    for error in [
        CarrierError::Configuration("invalid local bound".into()),
        CarrierError::Invariant("invalid local stream state".into()),
        CarrierError::FrameTooLarge {
            actual: 2,
            maximum: 1,
        },
        CarrierError::TurnTooLarge {
            actual: 2,
            maximum: 1,
        },
    ] {
        let failure = ordered_contact_failure(NodeError::Carrier(error), true);
        assert!(!failure.outcome.permits_reselection());
        assert_eq!(failure.outcome.provenance(), ContactProvenance::Local);
        assert_eq!(failure.outcome.disposition(), ContactDisposition::Terminal);
        assert_eq!(failure.outcome.reason(), ContactReason::LocalInvariant);
    }

    for error in [
        CarrierError::Protocol("truncated authenticated frame".into()),
        CarrierError::RemoteFrameTooLarge {
            actual: 2,
            maximum: 1,
        },
        CarrierError::RemoteTurnTooLarge {
            actual: 2,
            maximum: 1,
        },
    ] {
        let failure = ordered_contact_failure(NodeError::Carrier(error), true);
        assert!(!failure.outcome.permits_reselection());
        assert_eq!(
            failure.outcome.provenance(),
            ContactProvenance::AuthenticatedMission
        );
        assert_eq!(failure.outcome.disposition(), ContactDisposition::Suppress);
        assert_eq!(failure.outcome.reason(), ContactReason::ProtocolViolation);
    }

    for error in [
        CarrierError::Transport("authenticated link closed".into()),
        CarrierError::Timeout("authenticated turn"),
    ] {
        let failure = ordered_contact_failure(NodeError::Carrier(error), true);
        assert!(failure.outcome.permits_reselection());
    }
}

#[test]
fn ordered_contact_outcomes_preserve_local_and_remote_provenance() {
    for kind in [
        ContactErrorKind::Configuration,
        ContactErrorKind::Invariant,
        ContactErrorKind::Bounds,
        ContactErrorKind::Unsupported,
    ] {
        let outcome = ordered_contact_transport_outcome(kind, true);
        assert_eq!(outcome.provenance(), ContactProvenance::Local);
        assert_eq!(outcome.disposition(), ContactDisposition::Terminal);
        assert_eq!(outcome.reason(), ContactReason::LocalInvariant);
    }

    let outcome = ordered_contact_transport_outcome(ContactErrorKind::RemoteBounds, true);
    assert_eq!(
        outcome.provenance(),
        ContactProvenance::AuthenticatedMission
    );
    assert_eq!(outcome.disposition(), ContactDisposition::Suppress);
    assert_eq!(outcome.reason(), ContactReason::ProtocolViolation);
    assert!(!outcome.permits_reselection());
}

#[tokio::test]
async fn ordered_handle_caller_cancellation_closes_active_contact() {
    let test_root = root("ordered-handle-caller-cancellation");
    fs::create_dir_all(&test_root).expect("caller-cancellation state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only caller-cancellation state");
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
    .expect("start caller-cancellation node");
    let contact = Arc::new(StalledOrderedContact::default());
    let task_contact = contact.clone();
    let handle = node.ordered_event_contacts();
    let caller = tokio::spawn(async move {
        handle
            .run(
                OrderedEventContactRole::Initiator,
                task_contact.clone(),
                MissionPeerExpectation::new(task_contact.peer_evidence(), peer.identity),
            )
            .await
    });
    timeout(Duration::from_secs(5), async {
        while contact.operations() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("ordered contact becomes active");

    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    timeout(Duration::from_secs(5), async {
        while contact.closes() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("caller cancellation closes active contact");

    let receipt = node.shutdown().await.expect("caller-cancellation shutdown");
    assert_eq!(receipt.contacts, 0);
    assert_eq!(receipt.contact_errors, 1);
    fs::remove_dir_all(test_root).expect("caller-cancellation cleanup");
}

#[tokio::test]
async fn ordered_fast_failures_do_not_starve_application_or_shutdown() {
    let test_root = root("ordered-fast-failure-fairness");
    fs::create_dir_all(&test_root).expect("fairness state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only fairness state");
    let mut issued = issue_missions(2);
    let local = issued.remove(0);
    let peer = issued.remove(0);
    let node = start_node_with_forwarding_and_output_policy(
        NodeConfig {
            state: test_root.clone(),
            bind: "127.0.0.1:0".parse().unwrap(),
            mission: local.credentials,
            peers: Vec::new(),
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .await
    .expect("start fairness node");
    let events = node.selected_events();
    let handle = node.ordered_event_contacts();
    let operations = Arc::new(AtomicUsize::new(0));
    let keep_running = Arc::new(AtomicBool::new(true));
    let expectation = MissionPeerExpectation::new(
        CarrierPeerEvidence::UnauthenticatedLocator {
            transient_locator: TransientLocator::new(b"failing-ordered-contact".to_vec()).unwrap(),
        },
        peer.identity,
    );
    let flood = (0..(ORDERED_EVENT_CONTACT_CAPACITY * 4))
        .map(|_| {
            let handle = handle.clone();
            let operations = operations.clone();
            let keep_running = keep_running.clone();
            let expectation = expectation.clone();
            tokio::spawn(async move {
                while keep_running.load(Ordering::Acquire) {
                    let contact = Arc::new(FailingOrderedContact {
                        operations: operations.clone(),
                        closes: Arc::new(AtomicUsize::new(0)),
                    });
                    let _ = handle
                        .run(
                            OrderedEventContactRole::Initiator,
                            contact,
                            expectation.clone(),
                        )
                        .await;
                    tokio::task::yield_now().await;
                }
            })
        })
        .collect::<Vec<_>>();

    timeout(Duration::from_secs(5), async {
        while operations.load(Ordering::Acquire) < NETWORK_EVENT_BUDGET * 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("ordered failure flood becomes active");
    timeout(Duration::from_secs(1), events.status())
        .await
        .expect("application status must not starve")
        .expect("application status");
    let receipt = timeout(Duration::from_secs(5), node.shutdown())
        .await
        .expect("shutdown must not starve")
        .expect("fairness shutdown");
    keep_running.store(false, Ordering::Release);
    for task in flood {
        task.await.expect("ordered failure producer");
    }
    assert!(receipt.contact_errors >= NETWORK_EVENT_BUDGET);
    fs::remove_dir_all(test_root).expect("fairness cleanup");
}

#[tokio::test]
async fn ordered_mission_roster_is_bounded_before_contact_operation() {
    let test_root = root("ordered-roster-capacity");
    fs::create_dir_all(&test_root).expect("roster state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only roster state");
    let local = issue_missions(1).remove(0);
    let node = start_node_with_forwarding_and_output_policy(
        NodeConfig {
            state: test_root.clone(),
            bind: "127.0.0.1:0".parse().unwrap(),
            mission: local.credentials,
            peers: Vec::new(),
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .await
    .expect("start roster node");
    let handle = node.ordered_event_contacts();
    let operations = Arc::new(AtomicUsize::new(0));
    for index in 0..MAX_CONFIGURED_PEERS {
        let mut mission_peer = [0u8; 32];
        mission_peer[..8].copy_from_slice(&(index as u64 + 1).to_be_bytes());
        let contact = Arc::new(FailingOrderedContact {
            operations: operations.clone(),
            closes: Arc::new(AtomicUsize::new(0)),
        });
        assert!(
            handle
                .run(
                    OrderedEventContactRole::Responder,
                    contact.clone(),
                    MissionPeerExpectation::new(contact.peer_evidence(), mission_peer),
                )
                .await
                .is_err()
        );
    }
    assert_eq!(operations.load(Ordering::Acquire), MAX_CONFIGURED_PEERS);

    let rejected = Arc::new(StalledOrderedContact::default());
    let result = timeout(
        Duration::from_secs(1),
        handle.run(
            OrderedEventContactRole::Responder,
            rejected.clone(),
            MissionPeerExpectation::new(rejected.peer_evidence(), [0xff; 32]),
        ),
    )
    .await
    .expect("capacity rejection must not enter the contact");
    let error = result.expect_err("roster capacity must fail");
    assert_eq!(error.reason(), ContactReason::AdmissionBusy);
    assert!(!error.permits_reselection());
    assert_eq!(rejected.operations(), 0);
    assert_eq!(rejected.closes(), 1);

    let receipt = node.shutdown().await.expect("roster shutdown");
    assert_eq!(receipt.contact_errors, MAX_CONFIGURED_PEERS + 1);
    fs::remove_dir_all(test_root).expect("roster cleanup");
}

#[tokio::test]
async fn queued_shutdown_precedes_ready_ordered_admission() {
    let test_root = root("ordered-shutdown-priority");
    fs::create_dir_all(&test_root).expect("shutdown-priority state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only shutdown-priority state");
    let mut issued = issue_missions(2);
    let local = issued.remove(0);
    let peer = issued.remove(0);
    let node = start_node(NodeConfig {
        state: test_root.clone(),
        bind: "127.0.0.1:0".parse().unwrap(),
        mission: local.credentials,
        peers: Vec::new(),
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start shutdown-priority node");
    let contact = Arc::new(StalledOrderedContact::default());
    let (response, completed) = oneshot::channel();
    node.ordered_event_contacts()
        .sender
        .try_send(OrderedEventContactCommand {
            role: OrderedEventContactRole::Initiator,
            contact: contact.clone(),
            peer: MissionPeerExpectation::new(contact.peer_evidence(), peer.identity),
            response,
            _session_permit: node
                .ordered_event_contacts()
                .session_permit
                .clone()
                .try_acquire_owned()
                .expect("reserve the sole ordered contact session"),
        })
        .expect("queue ordered contact before shutdown");
    node.shutdown
        .as_ref()
        .expect("live shutdown sender")
        .try_send(())
        .expect("queue shutdown beside ordered contact");
    timeout(Duration::from_secs(5), node.wait())
        .await
        .expect("priority shutdown deadline")
        .expect("priority shutdown");
    let error = completed
        .await
        .expect("queued ordered response")
        .expect_err("queued shutdown must reject ordered admission");
    assert_eq!(error.reason(), ContactReason::AdmissionClosed);
    assert!(!error.permits_reselection());
    assert_eq!(contact.operations(), 0);
    assert_eq!(contact.closes(), 1);
    fs::remove_dir_all(test_root).expect("shutdown-priority cleanup");
}

#[tokio::test]
async fn ordered_contact_overlap_waits_until_terminal_admission() {
    let test_root = root("ordered-overlap");
    fs::create_dir_all(&test_root).expect("overlap state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only overlap state");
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
    .expect("start overlap node");
    let handle = node.ordered_event_contacts();
    let expectation = MissionPeerExpectation::new(
        CarrierPeerEvidence::UnauthenticatedLocator {
            transient_locator: TransientLocator::new(b"overlap-peer".to_vec()).unwrap(),
        },
        peer.identity,
    );
    let active = Arc::new(StalledOrderedContact::default());
    let active_task = tokio::spawn({
        let handle = handle.clone();
        let expectation = expectation.clone();
        let active = active.clone();
        async move {
            handle
                .run(OrderedEventContactRole::Initiator, active, expectation)
                .await
        }
    });
    timeout(Duration::from_secs(5), async {
        while active.operations() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("first ordered contact becomes active");

    let waiting = Arc::new(StalledOrderedContact::default());
    let mut waiting_task = Box::pin(handle.run(
        OrderedEventContactRole::Responder,
        waiting.clone(),
        expectation,
    ));
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(
        std::future::Future::poll(waiting_task.as_mut(), &mut context).is_pending(),
        "the overlap queues fairly"
    );
    assert_eq!(waiting.operations(), 0);
    assert_eq!(waiting.closes(), 0);

    node.shutdown().await.expect("overlap shutdown");
    assert!(active_task.await.expect("active ordered caller").is_err());
    let error = waiting_task
        .await
        .expect_err("terminal admission rejects the queued overlap");
    assert_eq!(error.reason(), ContactReason::AdmissionClosed);
    assert!(!error.permits_reselection());
    assert_eq!(waiting.operations(), 0);
    assert_eq!(waiting.closes(), 1);
    fs::remove_dir_all(test_root).expect("overlap cleanup");
}
