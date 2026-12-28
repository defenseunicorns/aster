use super::*;

struct CountingOrderedContact {
    inner: BleL2capContact,
    operations: Arc<AtomicUsize>,
}

impl CountingOrderedContact {
    fn new(inner: BleL2capContact, operations: Arc<AtomicUsize>) -> Self {
        Self { inner, operations }
    }

    fn count(&self) {
        self.operations.fetch_add(1, Ordering::SeqCst);
    }
}

impl OrderedContact for CountingOrderedContact {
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
        self.count();
        self.inner.request_with_total_limit(request, total_limit)
    }

    fn request_with_total_limit_checked<'a>(
        &'a self,
        request: &'a [u8],
        total_limit: usize,
        before_write: aster_contact::ContactPreflight<'a>,
    ) -> aster_contact::ContactFuture<'a, Vec<u8>> {
        self.count();
        self.inner
            .request_with_total_limit_checked(request, total_limit, before_write)
    }

    fn respond_once_with_total_limit<'a>(
        &'a self,
        total_limit: usize,
        handler: aster_contact::ContactRequestHandler<'a>,
    ) -> aster_contact::ContactFuture<'a, bool> {
        self.count();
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

struct DisconnectAfterDurableEventContact {
    inner: BleL2capContact,
    disconnected: Arc<AtomicBool>,
}

impl DisconnectAfterDurableEventContact {
    fn new(inner: BleL2capContact, disconnected: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            disconnected,
        }
    }
}

impl OrderedContact for DisconnectAfterDurableEventContact {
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
        self.inner.request_with_total_limit(request, total_limit)
    }

    fn request_with_total_limit_checked<'a>(
        &'a self,
        request: &'a [u8],
        total_limit: usize,
        before_write: aster_contact::ContactPreflight<'a>,
    ) -> aster_contact::ContactFuture<'a, Vec<u8>> {
        self.inner
            .request_with_total_limit_checked(request, total_limit, before_write)
    }

    fn respond_once_with_total_limit<'a>(
        &'a self,
        total_limit: usize,
        handler: aster_contact::ContactRequestHandler<'a>,
    ) -> aster_contact::ContactFuture<'a, bool> {
        Box::pin(async move {
            let handled = self
                .inner
                .respond_once_with_total_limit(total_limit, handler)
                .await?;
            let durable = CONTACT_EVENT_INSERTED
                .try_with(|inserted| inserted.load(Ordering::Acquire))
                .unwrap_or(false);
            if durable && !self.disconnected.swap(true, Ordering::SeqCst) {
                self.inner.close();
                return Err(ContactError::new(
                    ContactErrorKind::Transport,
                    "synthetic ordered disconnect after durable Event commit",
                ));
            }
            Ok(handled)
        })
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
async fn ordered_production_session_transfers_one_durable_event() {
    let test_root = root("ordered-production-event");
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
    assert_eq!(authority, responder.credentials.mission_authority_id());
    let initiator_store = Arc::new(
        Store::open_for_mission(initiator_root.join(STORE_FILE), authority)
            .expect("initiator store"),
    );
    let responder_store = Arc::new(
        Store::open_for_mission(responder_root.join(STORE_FILE), authority)
            .expect("responder store"),
    );
    let topic = Topic::new("opaque").expect("Event topic");
    let scope = Scope::new("test/runtime-contact").expect("Event scope");
    for store in [&initiator_store, &responder_store] {
        seed_test_event_subscription(
            store,
            EventSubscriptionMode::Consume,
            &topic,
            &scope,
            b"ordered-production-event",
        );
    }
    let mut sealer = open_test_sealer(&initiator.credentials);
    let event = publish_test_epoch_one_event_with_payload(
        &initiator_store,
        &mut sealer,
        &topic,
        &scope,
        b"ordered-production-source",
        &vec![0x5a; 4 * 1024],
        Priority::Routine,
    );
    let mut responder_sealer = open_test_sealer(&responder.credentials);
    let responder_event = publish_test_epoch_one_event_with_payload(
        &responder_store,
        &mut responder_sealer,
        &topic,
        &scope,
        b"ordered-production-responder-source",
        &vec![0x6b; 3 * 1024],
        Priority::Routine,
    );

    let (initiator_receipt, responder_receipt) = ordered_test_event_contact_pair(
        initiator_store.clone(),
        initiator.credentials.clone(),
        initiator.identity,
        responder_store.clone(),
        responder.credentials.clone(),
        responder.identity,
        0xa1,
    )
    .await;

    assert_eq!(
        initiator_receipt.receipt.semantic_version,
        SEMANTIC_PROTOCOL_V9
    );
    assert_eq!(
        responder_receipt.receipt.semantic_version,
        SEMANTIC_PROTOCOL_V9
    );
    assert_eq!(
        initiator_receipt.receipt.transfer_profile_digest,
        responder_receipt.receipt.transfer_profile_digest
    );
    let offer = TransferProfileOfferV1::for_semantic_version(SEMANTIC_PROTOCOL_V9)
        .expect("canonical v9 profile offer");
    let negotiated =
        negotiate_transfer_profiles_for_semantic_version(SEMANTIC_PROTOCOL_V9, &offer, &offer)
            .expect("canonical v9 profile negotiation");
    assert_eq!(
        initiator_receipt.receipt.transfer_profile_digest,
        Some(transfer_profile_digest(&offer, &offer, &negotiated))
    );
    assert_eq!(
        initiator_receipt.receipt.negotiated_transfer_profiles,
        responder_receipt.receipt.negotiated_transfer_profiles
    );
    assert_eq!(
        initiator_receipt.receipt.negotiated_transfer_profiles,
        Some([2, 1, 1, 5, 1]),
        "BTLE keeps the complete v9 profile transcript while non-Event lanes stay dormant"
    );
    assert_eq!(
        initiator_receipt.receipt.blob_stream,
        BlobStreamContactReceipt::default()
    );
    assert_eq!(
        responder_receipt.receipt.blob_stream,
        BlobStreamContactReceipt::default()
    );
    assert_eq!(initiator_receipt.receipt.offered, 1);
    assert_eq!(initiator_receipt.receipt.fetched, 1);
    assert_eq!(responder_receipt.receipt.offered, 1);
    assert_eq!(responder_receipt.receipt.fetched, 1);
    assert!(
        responder_store
            .get_event(event)
            .expect("received Event lookup")
            .is_some()
    );
    assert!(
        initiator_store
            .get_event(responder_event)
            .expect("reverse received Event lookup")
            .is_some()
    );

    let (converged_initiator, converged_responder) = ordered_test_event_contact_pair(
        initiator_store.clone(),
        initiator.credentials.clone(),
        initiator.identity,
        responder_store.clone(),
        responder.credentials.clone(),
        responder.identity,
        0xc3,
    )
    .await;
    assert_eq!(converged_initiator.receipt.offered, 0);
    assert_eq!(converged_initiator.receipt.fetched, 0);
    assert_eq!(converged_responder.receipt.offered, 0);
    assert_eq!(converged_responder.receipt.fetched, 0);
    assert_eq!(
        initiator_store
            .event_count()
            .expect("converged initiator Event count"),
        2
    );
    assert_eq!(
        responder_store
            .event_count()
            .expect("converged responder Event count"),
        2
    );

    drop((initiator_store, responder_store));
    fs::remove_dir_all(test_root).expect("ordered production cleanup");
}

#[tokio::test]
async fn ordered_receive_only_responder_fetches_and_terminates() {
    let test_root = root("ordered-receive-only-responder");
    let initiator_root = test_root.join("initiator");
    let responder_root = test_root.join("responder");
    fs::create_dir_all(&initiator_root).expect("initiator state");
    fs::create_dir_all(&responder_root).expect("responder state");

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
    let topic = Topic::new("opaque").expect("Event topic");
    let scope = Scope::new("test/runtime-contact").expect("Event scope");
    for store in [&initiator_store, &responder_store] {
        seed_test_event_subscription(
            store,
            EventSubscriptionMode::Consume,
            &topic,
            &scope,
            b"ordered-receive-only",
        );
    }
    let mut sealer = open_test_sealer(&initiator.credentials);
    let event = publish_test_epoch_one_event_with_payload(
        &initiator_store,
        &mut sealer,
        &topic,
        &scope,
        b"ordered-receive-only-source",
        b"receive-only ordered Event",
        Priority::Routine,
    );

    let (initiator_receipt, responder_receipt) = timeout(
        Duration::from_secs(10),
        ordered_test_event_contact_pair_with_responder_policy(
            initiator_store.clone(),
            initiator.credentials.clone(),
            initiator.identity,
            responder_store.clone(),
            responder.credentials.clone(),
            responder.identity,
            0xd4,
            EventEmissionPolicy::ReceiveOnly,
        ),
    )
    .await
    .expect("receive-only ordered contact termination");

    assert_eq!(initiator_receipt.receipt.offered, 1);
    assert_eq!(initiator_receipt.receipt.fetched, 0);
    assert_eq!(responder_receipt.receipt.offered, 0);
    assert_eq!(responder_receipt.receipt.fetched, 1);
    assert!(
        responder_store
            .get_event(event)
            .expect("receive-only Event lookup")
            .is_some()
    );

    drop((initiator_store, responder_store));
    fs::remove_dir_all(test_root).expect("receive-only ordered cleanup");
}

#[tokio::test]
async fn ordered_wrong_mission_is_rejected_before_profile_or_inventory() {
    let test_root = root("ordered-wrong-mission");
    let initiator_root = test_root.join("initiator");
    let responder_root = test_root.join("responder");
    fs::create_dir_all(&initiator_root).expect("initiator state");
    fs::create_dir_all(&responder_root).expect("responder state");

    let mut issued = issue_missions(3);
    let initiator = issued.remove(0);
    let responder = issued.remove(0);
    let wrong = issued.remove(0);
    let authority = initiator.credentials.mission_authority_id();
    let initiator_store = Arc::new(
        Store::open_for_mission(initiator_root.join(STORE_FILE), authority)
            .expect("initiator store"),
    );
    let responder_store = Arc::new(
        Store::open_for_mission(responder_root.join(STORE_FILE), authority)
            .expect("responder store"),
    );
    let expectation = |mission_id| {
        MissionPeerExpectation::new(
            CarrierPeerEvidence::UnauthenticatedLocator {
                transient_locator: TransientLocator::new(b"ordered-peer".to_vec()).unwrap(),
            },
            mission_id,
        )
    };
    let (initiator_stream, responder_stream) = duplex(113);
    let initiator_operations = Arc::new(AtomicUsize::new(0));
    let responder_operations = Arc::new(AtomicUsize::new(0));
    let contact = |stream, operations| {
        SelectedContact::from_ordered(Arc::new(CountingOrderedContact::new(
            BleL2capContact::new(
                stream,
                TransientLocator::new(b"ordered-peer".to_vec()).unwrap(),
                64 * 1024,
                Duration::from_secs(5),
            )
            .unwrap(),
            operations,
        )))
    };
    let initiator_contact = contact(initiator_stream, initiator_operations.clone());
    let responder_contact = contact(responder_stream, responder_operations.clone());

    let responder_policy = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
    let responder_custody_clock = NodeCustodyClock::injected([0xe2; 16], 0, 0);
    let responder_guard = ContactEmissionGuard {
        live: responder_policy.clone(),
        captured: responder_policy.snapshot().unwrap(),
        custody_clock: responder_custody_clock.clone(),
    };
    let responder_cache = test_event_route_cache(&responder_store, &responder.credentials);
    let responder_authenticated = Arc::new(AtomicBool::new(false));
    let responder_task = tokio::spawn({
        let responder_store = responder_store.clone();
        let responder_credentials = responder.credentials.clone();
        let responder_authenticated = responder_authenticated.clone();
        async move {
            EVENT_CONTACT_EXACT_AUTHENTICATED
                .scope(
                    responder_authenticated,
                    CONTACT_EVENT_ROUTE_CACHE.scope(
                        responder_cache,
                        CONTACT_EMISSION_GUARD.scope(
                            responder_guard,
                            serve_ordered_event_session(
                                responder_store,
                                responder_contact,
                                responder_credentials,
                                expectation(wrong.identity),
                                responder_custody_clock,
                                Arc::new(RwLock::new(())),
                                MutableSourceInterests::default(),
                            ),
                        ),
                    ),
                )
                .await
        }
    });

    let initiator_policy = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
    let initiator_guard = ContactEmissionGuard {
        live: initiator_policy.clone(),
        captured: initiator_policy.snapshot().unwrap(),
        custody_clock: NodeCustodyClock::injected([0xe1; 16], 0, 0),
    };
    let initiator_cache = test_event_route_cache(&initiator_store, &initiator.credentials);
    let initiator_result = CONTACT_EVENT_ROUTE_CACHE
        .scope(
            initiator_cache,
            CONTACT_EMISSION_GUARD.scope(
                initiator_guard,
                sync_ordered_event_session(
                    initiator_store.clone(),
                    initiator_contact,
                    initiator.credentials.clone(),
                    expectation(responder.identity),
                    Arc::new(RwLock::new(())),
                    MutableSourceInterests::default(),
                ),
            ),
        )
        .await;
    let responder_result = responder_task.await.expect("responder task");

    assert!(initiator_result.is_err());
    let responder_error = responder_result.expect_err("wrong exact mission must fail");
    assert!(matches!(
        &responder_error,
        NodeError::Mission(MissionSessionError::MissionIdentityMismatch { .. })
    ));
    assert!(!responder_authenticated.load(Ordering::Acquire));
    let failure =
        ordered_contact_failure_after_transition(responder_error, &responder_authenticated);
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
    assert_eq!(initiator_operations.load(Ordering::SeqCst), 2);
    assert_eq!(responder_operations.load(Ordering::SeqCst), 2);
    assert_eq!(
        initiator_store
            .event_count()
            .expect("initiator Event count"),
        0
    );
    assert_eq!(
        responder_store
            .event_count()
            .expect("responder Event count"),
        0
    );

    drop((initiator_store, responder_store));
    fs::remove_dir_all(test_root).expect("wrong-mission cleanup");
}

#[tokio::test]
async fn ordered_wrong_mission_cannot_trigger_custody_maintenance() {
    let test_root = root("ordered-wrong-mission-custody");
    let node_root = test_root.join("node");
    let attacker_root = test_root.join("attacker");
    fs::create_dir_all(&node_root).expect("node state");
    fs::create_dir_all(&attacker_root).expect("attacker state");
    #[cfg(unix)]
    for state in [&node_root, &attacker_root] {
        fs::set_permissions(state, fs::Permissions::from_mode(0o700))
            .expect("owner-only ordered custody state");
    }

    let mut issued = issue_missions(3);
    let local = issued.remove(0);
    let attacker = issued.remove(0);
    let expected = issued.remove(0);
    let authority = local.credentials.mission_authority_id();
    let node_store = Arc::new(
        Store::open_for_mission(node_root.join(STORE_FILE), authority).expect("node store"),
    );
    let clock_id = [0xe4; 16];
    publish_test_custody_event(
        &node_store,
        &mut open_test_sealer(&local.credentials),
        TestCustodyPublication {
            operation: b"pre-auth-custody",
            topic: &Topic::new("opaque").unwrap(),
            scope: &Scope::new("test/runtime-contact").unwrap(),
            priority: Priority::Routine,
            ttl_ms: Some(250),
            sample: CustodySample {
                clock_id,
                tick_ms: 0,
            },
            payload: b"must survive rejected locator",
            tombstone: false,
        },
    );
    let responder_custody_clock = NodeCustodyClock::injected(clock_id, 300, 0);

    let attacker_store = Arc::new(
        Store::open_for_mission(attacker_root.join(STORE_FILE), authority).expect("attacker store"),
    );
    let (attacker_stream, node_stream) = duplex(113);
    let contact = |stream| {
        Arc::new(
            BleL2capContact::new(
                stream,
                TransientLocator::new(b"ordered-custody-peer".to_vec()).unwrap(),
                64 * 1024,
                Duration::from_secs(5),
            )
            .unwrap(),
        ) as Arc<dyn OrderedContact>
    };
    let expectation = |mission_id| {
        MissionPeerExpectation::new(
            CarrierPeerEvidence::UnauthenticatedLocator {
                transient_locator: TransientLocator::new(b"ordered-custody-peer".to_vec()).unwrap(),
            },
            mission_id,
        )
    };
    let responder_policy = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
    let responder_guard = ContactEmissionGuard {
        live: responder_policy.clone(),
        captured: responder_policy.snapshot().unwrap(),
        custody_clock: responder_custody_clock.clone(),
    };
    let responder_cache = test_event_route_cache(&node_store, &local.credentials);
    let responder_store = node_store.clone();
    let responder_task = tokio::spawn(async move {
        CONTACT_EVENT_ROUTE_CACHE
            .scope(
                responder_cache,
                CONTACT_EMISSION_GUARD.scope(
                    responder_guard,
                    serve_ordered_event_session(
                        responder_store,
                        SelectedContact::from_ordered(contact(node_stream)),
                        local.credentials,
                        expectation(expected.identity),
                        responder_custody_clock,
                        Arc::new(RwLock::new(())),
                        MutableSourceInterests::default(),
                    ),
                ),
            )
            .await
    });
    let attacker_policy = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
    let attacker_guard = ContactEmissionGuard {
        live: attacker_policy.clone(),
        captured: attacker_policy.snapshot().unwrap(),
        custody_clock: NodeCustodyClock::injected([0xe3; 16], 0, 0),
    };
    let attacker_cache = test_event_route_cache(&attacker_store, &attacker.credentials);
    let attacker_result = CONTACT_EVENT_ROUTE_CACHE
        .scope(
            attacker_cache,
            CONTACT_EMISSION_GUARD.scope(
                attacker_guard,
                sync_ordered_event_session(
                    attacker_store.clone(),
                    SelectedContact::from_ordered(contact(attacker_stream)),
                    attacker.credentials,
                    expectation(local.identity),
                    Arc::new(RwLock::new(())),
                    MutableSourceInterests::default(),
                ),
            ),
        )
        .await;
    let responder_result = responder_task.await.expect("responder task");
    assert!(attacker_result.is_err());
    assert!(responder_result.is_err());

    assert_eq!(
        node_store.event_count().expect("node Event count"),
        1,
        "rejected locator mutated custody state"
    );
    drop((node_store, attacker_store));
    fs::remove_dir_all(test_root).expect("ordered custody cleanup");
}

#[tokio::test]
async fn running_node_accepts_and_accounts_ordered_event_contacts() {
    use crate::application::{EventId, EventPollRequest, EventSubscriptionRequest};

    let test_root = root("running-node-ordered-contact");
    let initiator_root = test_root.join("initiator");
    let responder_root = test_root.join("responder");
    fs::create_dir_all(&initiator_root).expect("initiator state");
    fs::create_dir_all(&responder_root).expect("responder state");
    #[cfg(unix)]
    for state in [&initiator_root, &responder_root] {
        fs::set_permissions(state, fs::Permissions::from_mode(0o700))
            .expect("owner-only running-node state");
    }
    let mut issued = issue_missions(2);
    let initiator = issued.remove(0);
    let responder = issued.remove(0);
    let authority = initiator.credentials.mission_authority_id();
    assert_eq!(authority, responder.credentials.mission_authority_id());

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
    .expect("initiator node");
    let responder_node = start_transport_neutral_node(config(
        responder_root.clone(),
        responder.credentials.clone(),
    ))
    .await
    .expect("responder node");
    assert!(initiator_node.bound_sockets.is_empty());
    assert!(responder_node.bound_sockets.is_empty());

    let topic = Topic::new("opaque").expect("Event topic");
    let scope = Scope::new("test/runtime-contact").expect("Event scope");
    let initiator_events = initiator_node.selected_events();
    let responder_events = responder_node.selected_events();
    let initiator_subscription = initiator_events
        .subscribe(EventSubscriptionRequest {
            client: subscription_fixture_client(&initiator_events).await,
            operation_key: b"running-node-ordered-initiator-subscription".to_vec(),
            topic: topic.clone(),
            scope: scope.clone(),
            include_descendant_scopes: false,
        })
        .await
        .expect("subscribe initiator before ordered contact");
    let subscription = responder_events
        .subscribe(EventSubscriptionRequest {
            client: subscription_fixture_client(&responder_events).await,
            operation_key: b"running-node-ordered-contact-subscription".to_vec(),
            topic: topic.clone(),
            scope: scope.clone(),
            include_descendant_scopes: false,
        })
        .await
        .expect("subscribe responder before ordered contact");
    let initiator_client = subscription_fixture_client(&initiator_events).await;
    let initiator_published = initiator_events
        .publish_numbered(
            NumberedEventPublishRequest {
                client_id: initiator_client.client_id,
                session: initiator_client.session,
                sequence: aster_redb_store::EventOperationSequence::new(1).unwrap(),
                predecessor: None,
                topic,
                scope,
                priority: Priority::Priority,
                logical_key: b"actor-ordered-event".to_vec(),
                payload: vec![0x7c; 4 * 1024],
                tombstone: false,
            },
            EventPublishOptions::durable(),
        )
        .await
        .expect("publish initiator Event before ordered contact");
    let initiator_published_id =
        EventId::from_bytes(*initiator_published.result.receipt.semantic_id.as_bytes());
    let responder_client = subscription_fixture_client(&responder_events).await;
    let responder_published = responder_events
        .publish_numbered(
            NumberedEventPublishRequest {
                client_id: responder_client.client_id,
                session: responder_client.session,
                sequence: aster_redb_store::EventOperationSequence::new(1).unwrap(),
                predecessor: None,
                topic: Topic::new("opaque").expect("Event topic"),
                scope: Scope::new("test/runtime-contact").expect("Event scope"),
                priority: Priority::Priority,
                logical_key: b"actor-ordered-reverse-event".to_vec(),
                payload: vec![0x4d; 3 * 1024],
                tombstone: false,
            },
            EventPublishOptions::durable(),
        )
        .await
        .expect("publish responder Event before ordered contact");
    let responder_published_id =
        EventId::from_bytes(*responder_published.result.receipt.semantic_id.as_bytes());

    let (initiator_stream, responder_stream) = duplex(113);
    let ordered = |stream, locator: &[u8]| {
        Arc::new(
            BleL2capContact::new(
                stream,
                TransientLocator::new(locator.to_vec()).unwrap(),
                64 * 1024,
                Duration::from_secs(5),
            )
            .unwrap(),
        ) as Arc<dyn OrderedContact>
    };
    let expectation = |mission_id| {
        MissionPeerExpectation::new(
            CarrierPeerEvidence::UnauthenticatedLocator {
                transient_locator: TransientLocator::new(b"ring1-peer".to_vec()).unwrap(),
            },
            mission_id,
        )
    };
    let (interrupted_initiator_stream, interrupted_responder_stream) = duplex(113);
    let interrupted_initiator =
        ordered(interrupted_initiator_stream, b"ring1-interrupted-responder");
    let disconnected_after_commit = Arc::new(AtomicBool::new(false));
    let interrupted_responder = Arc::new(DisconnectAfterDurableEventContact::new(
        BleL2capContact::new(
            interrupted_responder_stream,
            TransientLocator::new(b"ring1-interrupted-initiator".to_vec()).unwrap(),
            64 * 1024,
            Duration::from_secs(5),
        )
        .unwrap(),
        disconnected_after_commit.clone(),
    ));
    let interrupted_responder_contacts = responder_node.ordered_event_contacts();
    let interrupted_responder_task = tokio::spawn(async move {
        interrupted_responder_contacts
            .run(
                OrderedEventContactRole::Responder,
                interrupted_responder,
                expectation(initiator.identity),
            )
            .await
    });
    assert!(
        initiator_node
            .ordered_event_contacts()
            .run(
                OrderedEventContactRole::Initiator,
                interrupted_initiator,
                expectation(responder.identity),
            )
            .await
            .is_err(),
        "injected disconnect must interrupt the first contact"
    );
    assert!(
        interrupted_responder_task
            .await
            .expect("interrupted responder task")
            .is_err()
    );
    assert!(
        disconnected_after_commit.load(Ordering::SeqCst),
        "disconnect must be injected only after the target Event is durable"
    );
    let before_restart = responder_events
        .query(crate::application::EventQuery {
            after_acceptance_marker: 0,
            limit: 8,
            ..crate::application::EventQuery::default()
        })
        .await
        .expect("query responder after interrupted durable commit");
    assert_eq!(
        before_restart
            .items
            .iter()
            .filter(|item| item.id == initiator_published_id)
            .count(),
        1,
        "target Event must be durably present exactly once before restart"
    );
    let interrupted_responder_receipt = responder_node
        .shutdown()
        .await
        .expect("shutdown interrupted responder");
    assert_eq!(interrupted_responder_receipt.contact_errors, 1);

    let responder_node = start_transport_neutral_node(config(
        responder_root.clone(),
        responder.credentials.clone(),
    ))
    .await
    .expect("restart responder after interrupted contact");
    assert!(responder_node.bound_sockets.is_empty());
    let responder_events = responder_node.selected_events();

    let responder_contacts = responder_node.ordered_event_contacts();
    let responder_task = tokio::spawn(async move {
        responder_contacts
            .run(
                OrderedEventContactRole::Responder,
                ordered(responder_stream, b"ring1-initiator"),
                expectation(initiator.identity),
            )
            .await
    });
    let initiator_receipt = initiator_node
        .ordered_event_contacts()
        .run(
            OrderedEventContactRole::Initiator,
            ordered(initiator_stream, b"ring1-responder"),
            expectation(responder.identity),
        )
        .await
        .expect("initiator ordered contact");
    let responder_receipt = responder_task
        .await
        .expect("responder task")
        .expect("responder ordered contact");
    assert_eq!(initiator_receipt.semantic_version, SEMANTIC_PROTOCOL_V9);
    assert_eq!(responder_receipt.semantic_version, SEMANTIC_PROTOCOL_V9);
    assert_eq!(initiator_receipt.offered, 0);
    assert_eq!(initiator_receipt.fetched, 1);
    assert_eq!(responder_receipt.offered, 1);
    assert_eq!(responder_receipt.fetched, 0);
    let offer = TransferProfileOfferV1::for_semantic_version(SEMANTIC_PROTOCOL_V9)
        .expect("canonical v9 profile offer");
    let negotiated =
        negotiate_transfer_profiles_for_semantic_version(SEMANTIC_PROTOCOL_V9, &offer, &offer)
            .expect("canonical v9 profile negotiation");
    let digest = transfer_profile_digest(&offer, &offer, &negotiated);
    for receipt in [&initiator_receipt, &responder_receipt] {
        assert_eq!(receipt.negotiated_transfer_profiles, Some([2, 1, 1, 5, 1]));
        assert_eq!(receipt.transfer_profile_digest, Some(digest));
        assert_eq!(receipt.blob_stream, BlobStreamContactReceipt::default());
    }
    let delivered = responder_events
        .poll(EventPollRequest {
            client: subscription_fixture_client(&responder_events).await,
            subscription: subscription.id,
            delivery_limit: 8,
            scan_limit: 8,
        })
        .await
        .expect("poll Event transferred through live ordered handle");
    assert_eq!(
        delivered
            .deliveries
            .iter()
            .filter(|delivery| delivery.event.id == initiator_published_id)
            .count(),
        1,
        "restart and reconnect must produce one semantic delivery"
    );
    let reverse_delivered = initiator_events
        .poll(EventPollRequest {
            client: subscription_fixture_client(&initiator_events).await,
            subscription: initiator_subscription.id,
            delivery_limit: 8,
            scan_limit: 8,
        })
        .await
        .expect("poll reverse Event transferred through live ordered handle");
    assert_eq!(
        reverse_delivered
            .deliveries
            .iter()
            .filter(|delivery| delivery.event.id == responder_published_id)
            .count(),
        1,
        "interrupted reconnect must not duplicate reverse delivery"
    );

    let initiator_node_receipt = initiator_node.shutdown().await.expect("initiator shutdown");
    let responder_node_receipt = responder_node.shutdown().await.expect("responder shutdown");
    assert_eq!(initiator_node_receipt.contacts, 1);
    assert_eq!(responder_node_receipt.contacts, 1);
    assert_eq!(initiator_node_receipt.contact_errors, 1);
    assert_eq!(responder_node_receipt.contact_errors, 0);
    assert_eq!(initiator_node_receipt.events, 2);
    assert_eq!(responder_node_receipt.events, 2);
    fs::remove_dir_all(test_root).expect("running-node ordered cleanup");
}

#[tokio::test]
async fn ordered_handle_receive_only_rejects_initiation_before_contact_write() {
    let test_root = root("ordered-handle-receive-only");
    fs::create_dir_all(&test_root).expect("receive-only state");
    #[cfg(unix)]
    fs::set_permissions(&test_root, fs::Permissions::from_mode(0o700))
        .expect("owner-only receive-only state");
    let mut issued = issue_missions(2);
    let local = issued.remove(0);
    let peer = issued.remove(0);
    let node = start_node_with_forwarding(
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
        SelectedForwardingConfig::default().with_emission_policy(EventEmissionPolicy::ReceiveOnly),
    )
    .await
    .expect("start receive-only node");
    let contact = Arc::new(StalledOrderedContact::default());
    let result = node
        .ordered_event_contacts()
        .run(
            OrderedEventContactRole::Initiator,
            contact.clone(),
            MissionPeerExpectation::new(contact.peer_evidence(), peer.identity),
        )
        .await;
    let error = result.expect_err("receive-only initiation must fail");
    assert_eq!(error.stage(), ContactStage::MissionHandshake);
    assert_eq!(error.disposition(), ContactDisposition::RetryLater);
    assert!(!error.permits_reselection());
    assert_eq!(contact.operations(), 0);
    assert_eq!(contact.closes(), 1);

    let receipt = node.shutdown().await.expect("shutdown receive-only node");
    assert_eq!(receipt.contacts, 0);
    assert_eq!(receipt.contact_errors, 1);
    fs::remove_dir_all(test_root).expect("receive-only cleanup");
}

#[tokio::test]
async fn ordered_event_turn_accepts_exact_framed_byte_budget() {
    let (left_stream, right_stream) = duplex(37);
    let left = SelectedContact::from_ordered(Arc::new(
        BleL2capContact::new(
            left_stream,
            TransientLocator::new(b"left-exact-budget".to_vec()).unwrap(),
            64,
            Duration::from_secs(1),
        )
        .unwrap(),
    ));
    let right = SelectedContact::from_ordered(Arc::new(
        BleL2capContact::new(
            right_stream,
            TransientLocator::new(b"right-exact-budget".to_vec()).unwrap(),
            64,
            Duration::from_secs(1),
        )
        .unwrap(),
    ));
    let receiver = tokio::spawn(async move {
        let mut turn = open_selected_event_receive_turn(&right, 10).await.unwrap();
        assert_eq!(turn.read_frame().await.unwrap().unwrap(), vec![0x5a; 6]);
    });

    let mut turn = open_selected_event_send_turn(&left, 10).await.unwrap();
    turn.write_frame_checked(&[0x5a; 6], || Ok(()))
        .await
        .unwrap();
    receiver.await.unwrap();
}

#[tokio::test]
async fn ordered_event_turn_rejects_one_byte_over_framed_budget() {
    let (left_stream, right_stream) = duplex(37);
    let left = SelectedContact::from_ordered(Arc::new(
        BleL2capContact::new(
            left_stream,
            TransientLocator::new(b"left-over-budget".to_vec()).unwrap(),
            64,
            Duration::from_secs(1),
        )
        .unwrap(),
    ));
    let right = SelectedContact::from_ordered(Arc::new(
        BleL2capContact::new(
            right_stream,
            TransientLocator::new(b"right-over-budget".to_vec()).unwrap(),
            64,
            Duration::from_secs(1),
        )
        .unwrap(),
    ));
    let receiver = tokio::spawn(async move {
        let mut turn = open_selected_event_receive_turn(&right, 9).await.unwrap();
        turn.read_frame().await
    });

    let mut turn = open_selected_event_send_turn(&left, 9).await.unwrap();
    let error = turn
        .write_frame_checked(&[0x5a; 6], || Ok(()))
        .await
        .unwrap_err();
    assert!(matches!(error, NodeError::Protocol(_)));
    left.close();
    assert!(receiver.await.unwrap().is_err());
}
