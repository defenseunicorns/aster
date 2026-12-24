use super::*;

pub(super) fn test_ordered_event_contact_handle(
    sender: mpsc::Sender<OrderedEventContactCommand>,
    admission: Arc<TransportAdmission>,
    session_permit: Arc<Semaphore>,
) -> OrderedEventContactHandle {
    OrderedEventContactHandle {
        sender,
        admission,
        lifecycle: Arc::new(StdMutex::new(())),
        route_authority: Arc::new(NodeEventRouteAuthority::new(1)),
        session_permit,
    }
}

#[derive(Default)]
pub(super) struct CapturedNodeOutput {
    records: StdMutex<Vec<(NodeOutputStream, String)>>,
}

impl NodeOperatorOutputSink for CapturedNodeOutput {
    fn write(&self, stream: NodeOutputStream, record: &str) {
        self.records
            .lock()
            .expect("capture node output")
            .push((stream, record.to_owned()));
    }
}

impl CapturedNodeOutput {
    pub(super) fn records(&self) -> Vec<(NodeOutputStream, String)> {
        self.records.lock().expect("read node output").clone()
    }
}

pub(super) fn captured_node_output(
    policy: NodeOperatorOutputPolicy,
) -> (NodeOperatorOutput, Arc<CapturedNodeOutput>) {
    let captured = Arc::new(CapturedNodeOutput::default());
    let output = NodeOperatorOutput::with_sink(policy, captured.clone());
    (output, captured)
}

pub(super) struct IssuedMission {
    pub(super) credentials: UnprotectedReferenceMission,
    pub(super) identity: NodeId,
}

pub(super) fn issue_missions(count: u64) -> Vec<IssuedMission> {
    let access = ProvisioningAccess::member(
        Scope::new("test/runtime-contact").expect("scope"),
        vec![1],
        vec![Topic::new("opaque").expect("topic")],
    )
    .expect("access");
    let mut provisioner = ReferenceProvisioner::from_seed([0x72; 32]).expect("provisioner");
    (1..=count)
        .map(|_| {
            let bundle = provisioner
                .issue_node(std::slice::from_ref(&access))
                .expect("issue node");
            let credentials =
                UnprotectedReferenceMission::from_bytes(bundle.to_bytes().expect("encode bundle"))
                    .expect("parse bundle");
            IssuedMission {
                identity: credentials.identity(),
                credentials,
            }
        })
        .collect()
}

pub(super) async fn ordered_test_event_contact_pair(
    initiator_store: Arc<Store>,
    initiator_credentials: UnprotectedReferenceMission,
    initiator_id: NodeId,
    responder_store: Arc<Store>,
    responder_credentials: UnprotectedReferenceMission,
    responder_id: NodeId,
    clock_seed: u8,
) -> (CompletedPeerContact, CompletedPeerContact) {
    ordered_test_event_contact_pair_with_responder_policy(
        initiator_store,
        initiator_credentials,
        initiator_id,
        responder_store,
        responder_credentials,
        responder_id,
        clock_seed,
        EventEmissionPolicy::Normal,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn ordered_test_event_contact_pair_with_responder_policy(
    initiator_store: Arc<Store>,
    initiator_credentials: UnprotectedReferenceMission,
    initiator_id: NodeId,
    responder_store: Arc<Store>,
    responder_credentials: UnprotectedReferenceMission,
    responder_id: NodeId,
    clock_seed: u8,
    responder_emission_policy: EventEmissionPolicy,
) -> (CompletedPeerContact, CompletedPeerContact) {
    let (initiator_stream, responder_stream) = duplex(113);
    let initiator_contact = SelectedContact::from_ordered(Arc::new(
        BleL2capContact::new(
            initiator_stream,
            TransientLocator::new(b"ordered-responder".to_vec()).unwrap(),
            64 * 1024,
            Duration::from_secs(5),
        )
        .unwrap(),
    ));
    let responder_contact = SelectedContact::from_ordered(Arc::new(
        BleL2capContact::new(
            responder_stream,
            TransientLocator::new(b"ordered-initiator".to_vec()).unwrap(),
            64 * 1024,
            Duration::from_secs(5),
        )
        .unwrap(),
    ));
    let expectation = |locator: &[u8], mission_id| {
        MissionPeerExpectation::new(
            CarrierPeerEvidence::UnauthenticatedLocator {
                transient_locator: TransientLocator::new(locator.to_vec()).unwrap(),
            },
            mission_id,
        )
    };

    let responder_policy = Arc::new(LiveEmissionPolicy::new(responder_emission_policy));
    let responder_custody_clock =
        NodeCustodyClock::injected([clock_seed.wrapping_add(1); 16], 0, 0);
    let responder_guard = ContactEmissionGuard {
        live: responder_policy.clone(),
        captured: responder_policy.snapshot().unwrap(),
        custody_clock: responder_custody_clock.clone(),
    };
    let responder_cache = test_event_route_cache(&responder_store, &responder_credentials);
    let responder_task = tokio::spawn({
        let responder_store = responder_store.clone();
        async move {
            CONTACT_EVENT_ROUTE_CACHE
                .scope(
                    responder_cache,
                    CONTACT_EMISSION_GUARD.scope(
                        responder_guard,
                        serve_ordered_event_session(
                            responder_store,
                            responder_contact,
                            responder_credentials,
                            expectation(b"expected-initiator", initiator_id),
                            responder_custody_clock,
                            Arc::new(RwLock::new(())),
                            MutableSourceInterests::default(),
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
        custody_clock: NodeCustodyClock::injected([clock_seed; 16], 0, 0),
    };
    let initiator_cache = test_event_route_cache(&initiator_store, &initiator_credentials);
    let initiator_receipt = CONTACT_EVENT_ROUTE_CACHE
        .scope(
            initiator_cache,
            CONTACT_EMISSION_GUARD.scope(
                initiator_guard,
                sync_ordered_event_session(
                    initiator_store,
                    initiator_contact,
                    initiator_credentials,
                    expectation(b"expected-responder", responder_id),
                    Arc::new(RwLock::new(())),
                    MutableSourceInterests::default(),
                ),
            ),
        )
        .await
        .expect("ordered initiator session");
    let responder_receipt = responder_task
        .await
        .expect("ordered responder task")
        .expect("ordered responder session");
    (initiator_receipt, responder_receipt)
}

#[derive(Default)]
pub(super) struct StalledOrderedContact {
    operations: AtomicUsize,
    closes: AtomicUsize,
}

impl StalledOrderedContact {
    pub(super) fn operations(&self) -> usize {
        self.operations.load(Ordering::SeqCst)
    }

    pub(super) fn closes(&self) -> usize {
        self.closes.load(Ordering::SeqCst)
    }

    fn stall<'a, T: 'a>(&'a self) -> aster_contact::ContactFuture<'a, T> {
        self.operations.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending())
    }
}

impl OrderedContact for StalledOrderedContact {
    fn peer_evidence(&self) -> CarrierPeerEvidence {
        CarrierPeerEvidence::UnauthenticatedLocator {
            transient_locator: TransientLocator::new(b"stalled-ordered-contact".to_vec()).unwrap(),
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
        self.stall()
    }

    fn request_with_total_limit_checked<'a>(
        &'a self,
        _request: &'a [u8],
        _total_limit: usize,
        _before_write: aster_contact::ContactPreflight<'a>,
    ) -> aster_contact::ContactFuture<'a, Vec<u8>> {
        self.stall()
    }

    fn respond_once_with_total_limit<'a>(
        &'a self,
        _total_limit: usize,
        _handler: aster_contact::ContactRequestHandler<'a>,
    ) -> aster_contact::ContactFuture<'a, bool> {
        self.stall()
    }

    fn finish_as_initiator(&self) -> aster_contact::ContactFuture<'_, ()> {
        self.stall()
    }

    fn finish_as_responder(&self) -> aster_contact::ContactFuture<'_, ()> {
        self.stall()
    }

    fn close(&self) {
        self.closes.fetch_add(1, Ordering::SeqCst);
    }
}

pub(super) struct TypedFailingOrderedContact {
    kind: ContactErrorKind,
    pub(super) operations: AtomicUsize,
    pub(super) closes: AtomicUsize,
}

impl TypedFailingOrderedContact {
    pub(super) const fn new(kind: ContactErrorKind) -> Self {
        Self {
            kind,
            operations: AtomicUsize::new(0),
            closes: AtomicUsize::new(0),
        }
    }

    fn fail<'a, T: 'a>(&'a self) -> aster_contact::ContactFuture<'a, T> {
        self.operations.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Err(ContactError::new(
                self.kind,
                "synthetic typed ordered contact failure",
            ))
        })
    }
}

impl OrderedContact for TypedFailingOrderedContact {
    fn peer_evidence(&self) -> CarrierPeerEvidence {
        CarrierPeerEvidence::UnauthenticatedLocator {
            transient_locator: TransientLocator::new(b"typed-failing-contact".to_vec()).unwrap(),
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

pub(super) fn exact_event_interest(topic: &Topic, scope: &Scope) -> EventInterest {
    EventInterest::new(vec![EventInterestSelector::new(
        topic.clone(),
        scope.clone(),
        false,
    )])
    .expect("bounded exact Event interest")
}

pub(super) fn seed_test_event_subscription(
    store: &Store,
    mode: EventSubscriptionMode,
    topic: &Topic,
    scope: &Scope,
    key: &[u8],
) {
    let policy = store
        .control_policy_snapshot()
        .expect("settled subscription policy");
    store
        .create_event_subscription_with_policy(
            &store
                .test_event_client_context()
                .expect("recovered subscription fixture"),
            &policy,
            &EventSubscriptionKey::new(key.to_vec()).expect("subscription key"),
            EventSubscriptionSpec {
                mode,
                topic: topic.clone(),
                scope: scope.clone(),
                include_descendant_scopes: false,
            },
        )
        .expect("create explicit test Event subscription");
}

pub(super) fn loopback(endpoint: &Endpoint) -> SocketAddr {
    endpoint
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv4)
        .expect("IPv4 loopback binding")
}

pub(super) fn port_loopback(endpoint: &IrohNodePort) -> SocketAddr {
    endpoint
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv4)
        .expect("IPv4 loopback binding")
}

pub(super) async fn bind_owned_direct_test_endpoint()
-> (aster_iroh::IrohEndpointOwner, IrohNodePort) {
    bind_owned(
        aster_iroh::SecretKey::generate(),
        IrohEndpointStartupConfig {
            endpoint: EndpointConfig::direct(
                "127.0.0.1:0".parse().expect("owned endpoint address"),
            ),
            pinned_relay: None,
            relay_only: false,
        },
    )
    .await
    .expect("owned direct endpoint")
}

pub(super) async fn run_test_mutable_contact_tracked(
    client_store: Arc<Store>,
    server_store: Arc<Store>,
    client_mission: &IssuedMission,
    server_mission: &IssuedMission,
    interests: MutableSourceInterests,
) -> (PeerReceipt, PeerReceipt, bool, bool) {
    let (server_owner, server) = bind_owned_direct_test_endpoint().await;
    let (client_owner, client) = bind_owned_direct_test_endpoint().await;
    let server_event_inserted = Arc::new(AtomicBool::new(false));
    let task_server_event_inserted = server_event_inserted.clone();
    let server_task = tokio::spawn({
        let server = server.clone();
        let store = server_store;
        let credentials = server_mission.credentials.clone();
        let allowed = BTreeSet::from([client.id()]);
        let peer = MissionPeerBinding::new(client.id(), client_mission.identity);
        let interests = interests.clone();
        async move {
            CONTACT_EVENT_INSERTED
                .scope(task_server_event_inserted, async move {
                    let connection = server.accept(&allowed).await.expect("accept carrier");
                    serve_connection(
                        store,
                        connection,
                        credentials,
                        peer,
                        Arc::new(RwLock::new(())),
                        interests,
                    )
                    .await
                })
                .await
        }
    });
    let client_event_inserted = Arc::new(AtomicBool::new(false));
    let client_contact = CONTACT_EVENT_INSERTED
        .scope(client_event_inserted.clone(), async {
            sync_once_with_policy(
                client_store,
                &client,
                client_mission.credentials.clone(),
                MissionExpectedPeer {
                    carrier: ExpectedPeer {
                        id: server.id(),
                        address: port_loopback(&server),
                    },
                    mission: server_mission.identity,
                },
                Arc::new(RwLock::new(())),
                interests,
            )
            .await
        })
        .await
        .expect("real Iroh mutable client contact");
    let server_contact = server_task
        .await
        .expect("server task")
        .expect("real Iroh mutable server contact");
    client_owner
        .shutdown()
        .await
        .expect("client owner shutdown");
    server_owner
        .shutdown()
        .await
        .expect("server owner shutdown");
    (
        client_contact.receipt,
        server_contact.receipt,
        client_event_inserted.load(Ordering::Acquire),
        server_event_inserted.load(Ordering::Acquire),
    )
}

pub(super) fn root(name: &str) -> PathBuf {
    let path = std::env::temp_dir()
        .canonicalize()
        .expect("canonical temporary directory")
        .join(format!("aster-node-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    path
}

pub(super) fn persist_zeroization_test_mission(path: &Path, seed: u8) -> NodeId {
    let access = ProvisioningAccess::member(
        Scope::new("test/zeroization").expect("scope"),
        vec![1],
        vec![Topic::new("zeroization").expect("topic")],
    )
    .expect("access");
    let mut provisioner =
        ReferenceProvisioner::from_seed([seed; 32]).expect("zeroization provisioner");
    let bundle = provisioner
        .issue_node(&[access])
        .expect("zeroization bundle")
        .to_bytes()
        .expect("encode zeroization bundle");
    let mission = UnprotectedReferenceMission::persist(path, bundle).expect("persist test mission");
    let identity = mission.identity();
    drop(mission);
    identity
}

pub(super) fn test_mission() -> UnprotectedReferenceMission {
    let access = ProvisioningAccess::member(
        Scope::new("test/runtime").expect("scope"),
        vec![1],
        vec![Topic::new("opaque").expect("topic")],
    )
    .expect("access");
    let mut provisioner = ReferenceProvisioner::from_seed([0x71; 32]).expect("provisioner");
    let bundle = provisioner
        .issue_node(&[access])
        .expect("issue local mission");
    UnprotectedReferenceMission::from_bytes(bundle.to_bytes().expect("encode bundle"))
        .expect("parse local mission")
}

pub(super) fn live_blob_request(
    operation_key: &[u8],
    topic: &Topic,
    scope: &Scope,
) -> crate::application::BlobPublishRequest {
    crate::application::BlobPublishRequest {
        operation_key: operation_key.to_vec(),
        topic: topic.clone(),
        scope: scope.clone(),
        priority: Priority::Priority,
        media_type: Some("application/x-aster-runtime-test".into()),
        schema_id: b"runtime/blob-v1".to_vec(),
    }
}

pub(super) async fn read_live_blob_pages(
    handle: &SelectedBlobHandle,
    request: crate::application::BlobReadRequest,
) -> Vec<u8> {
    let mut offset = 0u64;
    let mut output = Vec::new();
    loop {
        let page = handle
            .read_page(crate::application::BlobReadPageRequest {
                blob: request.clone(),
                offset,
                max_bytes: crate::application::MAX_SELECTED_BLOB_PAGE_BYTES,
            })
            .await
            .expect("read bounded live Blob page");
        assert_eq!(page.id, request.id);
        assert_eq!(page.offset, offset);
        assert!(!page.is_empty());
        assert!(page.len() <= crate::application::MAX_SELECTED_BLOB_PAGE_BYTES);
        let next_offset = page.next_offset();
        let complete = page.complete;
        output.extend_from_slice(page.as_bytes());
        assert_eq!(next_offset, output.len() as u64);
        if complete {
            assert_eq!(next_offset, page.total_len);
            break;
        }
        offset = next_offset;
    }
    output
}

// The higher identity only accepts contacts. Its configured peer address is
// not dialed; only the lower identity needs the responder's real address.
// Both endpoints own their OS-selected ports continuously from bind through
// shutdown. start_node returns only after the actor's readiness handoff.
pub(super) async fn start_test_pair(
    mut left: NodeConfig,
    mut right: NodeConfig,
    left_id: aster_iroh::EndpointId,
    right_id: aster_iroh::EndpointId,
) -> (RunningNode, RunningNode) {
    assert_ne!(left_id, right_id);
    assert_eq!(left.peers.len(), 1);
    assert_eq!(right.peers.len(), 1);
    left.bind = SocketAddr::from(([127, 0, 0, 1], 0));
    right.bind = left.bind;
    let left_is_responder = left_id > right_id;
    let (mut responder, mut initiator) = if left_is_responder {
        (left, right)
    } else {
        (right, left)
    };
    // Keep this test's elected responder passive through both 60-second
    // convergence phases. Under loaded parallel CI, the one-second
    // production fallback can otherwise start a second contact while the
    // preferred initiator is still completing its authenticated handshake.
    responder.sync_interval = Duration::from_secs(120);
    assert!(
        non_preferred_contact_fallback_delay(responder.sync_interval) > Duration::from_secs(120),
        "test responder fallback must outlive both convergence phases"
    );
    responder.peers[0].carrier.address = SocketAddr::from(([127, 0, 0, 1], 9));
    let responder = start_node(responder).await.expect("responder readiness");
    let address = responder
        .bound_sockets
        .iter()
        .copied()
        .find(SocketAddr::is_ipv4)
        .expect("responder IPv4 socket");
    assert_ne!(address.port(), 0);
    assert!(
        UdpSocket::bind(address).is_err(),
        "ready responder must retain its port"
    );
    initiator.peers[0].carrier.address = address;
    let initiator = start_node(initiator).await.expect("initiator readiness");
    if left_is_responder {
        (responder, initiator)
    } else {
        (initiator, responder)
    }
}

pub(super) fn running_ipv4(node: &RunningNode) -> SocketAddr {
    node.bound_sockets
        .iter()
        .copied()
        .find(SocketAddr::is_ipv4)
        .expect("running node IPv4 socket")
}

pub(super) async fn subscription_fixture_client(
    events: &crate::application::SelectedEventHandle,
) -> crate::application::EventClientContext {
    use crate::application::{EventClientContext, EventClientId};
    let client_id = EventClientId::new(b"test.subscription-owner".to_vec()).unwrap();
    if let Some(session) = events
        .client_status(client_id.clone(), None)
        .await
        .unwrap()
        .current_session
    {
        return EventClientContext { client_id, session };
    }
    let mut claim = [0; 32];
    getrandom::fill(&mut claim).unwrap();
    let snapshot = events
        .begin_publication_session(client_id.clone(), 0, claim.to_vec())
        .await
        .unwrap();
    events
        .complete_publication_recovery(
            client_id.clone(),
            snapshot.session,
            snapshot.snapshot_revision,
        )
        .await
        .unwrap();
    EventClientContext {
        client_id,
        session: snapshot.session,
    }
}

pub(super) async fn wait_for_authenticated_contacts(
    events: &crate::application::SelectedEventHandle,
    minimum: u64,
    label: &str,
) {
    timeout(Duration::from_secs(5), async {
        loop {
            if events
                .status()
                .await
                .expect("contact status")
                .authenticated_contacts
                >= minimum
            {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{label} contact deadline"));
}

pub(super) fn assert_direct_contact_receipt(receipt: Result<NodeReceipt, NodeError>, label: &str) {
    let receipt = receipt.unwrap_or_else(|error| panic!("{label} shutdown failed: {error}"));
    assert_eq!(receipt.contact_errors, 0, "{label} contact errors");
    assert_successful_direct_contact_receipt(&receipt, label);
}

pub(super) fn assert_successful_direct_contact_receipt(receipt: &NodeReceipt, label: &str) {
    assert!(receipt.contacts > 0, "{label} observed no contacts");
    assert_eq!(
        receipt.direct_contacts, receipt.contacts,
        "{label} did not use only direct transport"
    );
    assert_eq!(receipt.relay_contacts, 0, "{label} used relay transport");
    assert_eq!(
        receipt.unknown_path_contacts, 0,
        "{label} recorded an unknown transport path"
    );
}

pub(super) fn demo_member_mission() -> UnprotectedReferenceMission {
    let access = ProvisioningAccess::member(
        demo_scope().expect("demo scope"),
        vec![1],
        vec![demo_event_topic().expect("demo topic")],
    )
    .expect("demo member access");
    let mut provisioner =
        ReferenceProvisioner::from_seed([0x94; 32]).expect("demo test provisioner");
    let bundle = provisioner
        .issue_node(&[access])
        .expect("issue demo member");
    UnprotectedReferenceMission::from_bytes(bundle.to_bytes().expect("encode demo bundle"))
        .expect("parse demo member")
}

pub(super) struct ControlTestServices {
    pub(super) authority: UnprotectedReferenceMission,
    pub(super) member: UnprotectedReferenceMission,
    pub(super) other: UnprotectedReferenceMission,
    pub(super) excluded: UnprotectedReferenceMission,
    pub(super) registry: Vec<u8>,
    pub(super) registry_next: Vec<u8>,
    pub(super) scope: Scope,
    pub(super) topic: Topic,
}

pub(super) fn control_test_services(seed: [u8; 32]) -> ControlTestServices {
    control_test_services_with_additional_scope(seed, None)
}

pub(super) fn control_test_services_with_additional_scope(
    seed: [u8; 32],
    additional_scope: Option<Scope>,
) -> ControlTestServices {
    let scope = Scope::new("test/selected-control").expect("control scope");
    let topic = Topic::new("control-event").expect("control topic");
    let access = ProvisioningAccess::member(scope.clone(), vec![1], vec![topic.clone()])
        .expect("control access");
    let mut accesses = vec![access];
    if let Some(additional_scope) = additional_scope {
        accesses.push(
            ProvisioningAccess::member(additional_scope, vec![1], vec![topic.clone()])
                .expect("additional control-test access"),
        );
    }
    let mut provisioner = ReferenceProvisioner::from_seed(seed).expect("control provisioner");
    let authority_bytes = provisioner
        .issue_control_authority(&accesses)
        .expect("issue authority")
        .to_bytes()
        .expect("encode authority");
    let authority =
        UnprotectedReferenceMission::from_bytes(authority_bytes).expect("parse authority mission");
    let member_bytes = provisioner
        .issue_node(&accesses)
        .expect("issue member")
        .to_bytes()
        .expect("encode member");
    let member =
        UnprotectedReferenceMission::from_bytes(member_bytes).expect("parse member mission");
    let other_bytes = provisioner
        .issue_node(&accesses)
        .expect("issue other")
        .to_bytes()
        .expect("encode other");
    let other = UnprotectedReferenceMission::from_bytes(other_bytes).expect("parse other mission");
    let registry = provisioner
        .export_rekey_registry()
        .expect("signed registry");
    let excluded_bytes = provisioner
        .issue_node(&accesses)
        .expect("issue excluded registry member")
        .to_bytes()
        .expect("encode excluded");
    let excluded =
        UnprotectedReferenceMission::from_bytes(excluded_bytes).expect("parse excluded mission");
    let registry_next = provisioner
        .export_rekey_registry()
        .expect("next signed registry");
    ControlTestServices {
        authority,
        member,
        other,
        excluded,
        registry,
        registry_next,
        scope,
        topic,
    }
}

pub(super) fn open_test_sealer(mission: &UnprotectedReferenceMission) -> ReferenceEnvelopeSealer {
    ReferenceEnvelopeSealer::open(mission.fresh_bundle().expect("fresh test bundle"))
        .expect("open test sealer")
}

pub(super) struct RuntimeTestUnprotector {
    pub(super) calls: usize,
    pub(super) plaintext: Option<Vec<u8>>,
}

impl ProvisioningUnprotector for RuntimeTestUnprotector {
    fn unprotect(
        &mut self,
        _protected: &[u8],
        _max_plaintext_len: usize,
    ) -> Result<UnprotectedProvisioning, ProvisioningProtectionError> {
        self.calls += 1;
        UnprotectedProvisioning::new(
            self.plaintext
                .take()
                .expect("test protection provider is called once"),
        )
    }
}

pub(super) fn publish_test_epoch_one_event(
    store: &Store,
    sealer: &mut ReferenceEnvelopeSealer,
    topic: &Topic,
    scope: &Scope,
    logical_key: &[u8],
) -> EventTransferId {
    publish_test_epoch_one_event_with_priority(
        store,
        sealer,
        topic,
        scope,
        logical_key,
        Priority::Routine,
    )
}

fn publish_test_epoch_one_event_with_priority(
    store: &Store,
    sealer: &mut ReferenceEnvelopeSealer,
    topic: &Topic,
    scope: &Scope,
    logical_key: &[u8],
    priority: Priority,
) -> EventTransferId {
    publish_test_epoch_one_event_with_payload(
        store,
        sealer,
        topic,
        scope,
        logical_key,
        logical_key,
        priority,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn publish_test_epoch_one_event_with_payload(
    store: &Store,
    sealer: &mut ReferenceEnvelopeSealer,
    topic: &Topic,
    scope: &Scope,
    logical_key: &[u8],
    payload: &[u8],
    priority: Priority,
) -> EventTransferId {
    let reservation = store
        .reserve_event(sealer.identity(), topic, scope)
        .expect("reserve epoch-one test Event");
    let header = reservation
        .header(
            priority,
            logical_key.to_vec(),
            None,
            payload.len() as u64,
            false,
            1,
        )
        .expect("epoch-one test header");
    let sealed = sealer
        .seal_event(&header, payload)
        .expect("seal epoch-one test Event");
    let route = sealer
        .verify_event(&sealed.bytes)
        .expect("verify epoch-one test route");
    let EventContentVerification::ContentVerified { event, .. } = sealer
        .verify_event_content(route, &sealed.bytes)
        .expect("verify epoch-one test content")
    else {
        panic!("test member lost content grant");
    };
    store
        .commit_reserved_event(&reservation, &event, &sealed.bytes)
        .expect("commit epoch-one test Event");
    EventTransferId::new(event.envelope_id())
}

pub(super) struct TestCustodyPublication<'a> {
    pub(super) operation: &'a [u8],
    pub(super) topic: &'a Topic,
    pub(super) scope: &'a Scope,
    pub(super) priority: Priority,
    pub(super) ttl_ms: Option<u64>,
    pub(super) sample: CustodySample,
    pub(super) payload: &'a [u8],
    pub(super) tombstone: bool,
}

pub(super) fn publish_test_custody_event(
    store: &Store,
    sealer: &mut ReferenceEnvelopeSealer,
    publication: TestCustodyPublication<'_>,
) -> StoredEvent {
    let TestCustodyPublication {
        operation,
        topic,
        scope,
        priority,
        ttl_ms,
        sample,
        payload,
        tombstone,
    } = publication;
    if store.numbered_event_operation_stats().unwrap().clients > 0 {
        let client = store.test_event_client_context().unwrap();
        let sequence = store.test_next_event_operation_sequence(&client).unwrap();
        let policy = store.control_policy_snapshot().unwrap();
        let outcome = publish_selected_numbered_event_once(
            store,
            &policy,
            sealer,
            NumberedEventPublishRequest {
                client_id: client.client_id,
                session: client.session,
                sequence,
                predecessor: None,
                topic: topic.clone(),
                scope: scope.clone(),
                priority,
                logical_key: payload.to_vec(),
                payload: payload.to_vec(),
                tombstone,
            },
            match ttl_ms {
                Some(ttl) => EventPublishOptions::finite_ttl_ms(ttl).unwrap(),
                None => EventPublishOptions::durable(),
            },
            Some(sample),
        )
        .unwrap();
        return store
            .get_event(outcome.result.receipt.transfer_id)
            .unwrap()
            .unwrap();
    }
    let operation = EventOperationKey::new(operation.to_vec()).expect("operation key");
    let policy = store.control_policy_snapshot().expect("settled policy");
    publish_selected_event_once(
        store,
        &policy,
        sealer,
        SelectedEventPublish {
            operation: &operation,
            predecessor: None,
            topic,
            scope,
            priority,
            ttl_ms,
            custody_sample: Some(sample),
            logical_key: payload,
            payload,
            tombstone,
        },
    )
    .expect("publish custody Event")
    .0
}

pub(super) fn publish_test_state(
    store: &Store,
    sealer: &mut ReferenceEnvelopeSealer,
    topic: &Topic,
    scope: &Scope,
    logical_key: &[u8],
    payload: &[u8],
) -> StateTransferId {
    let policy = store
        .control_policy_snapshot()
        .expect("settled State policy");
    let reservation = store
        .reserve_state_with_policy(&policy, sealer.identity(), topic, scope)
        .expect("State reservation");
    let header = reservation
        .header(
            Priority::Routine,
            logical_key.to_vec(),
            u64::try_from(payload.len()).expect("State payload length"),
            false,
            1,
        )
        .expect("State header");
    let sealed = sealer
        .seal_state(&header, payload)
        .expect("seal test State")
        .bytes;
    let route = sealer.verify_state(&sealed).expect("verify test State");
    let state = match sealer
        .verify_state_content(route, &sealed)
        .expect("verify test State content")
    {
        StateContentVerification::ContentVerified { state, .. } => state,
        StateContentVerification::RouteOnly(_) => panic!("test State lacks content grant"),
    };
    let transfer_id = StateTransferId::new(state.envelope_id());
    store
        .commit_reserved_state_with_policy(&policy, &reservation, &state, &sealed)
        .expect("commit test State");
    transfer_id
}

pub(super) fn publish_test_record(
    store: &Store,
    sealer: &mut ReferenceEnvelopeSealer,
    topic: &Topic,
    scope: &Scope,
    logical_key: &[u8],
    payload: &[u8],
) -> RecordTransferId {
    let policy = store
        .control_policy_snapshot()
        .expect("settled Record policy");
    let reservation = store
        .reserve_record_with_policy(&policy, sealer.identity(), topic, scope)
        .expect("Record reservation");
    let header = reservation
        .header(
            Priority::Routine,
            logical_key.to_vec(),
            u64::try_from(payload.len()).expect("Record payload length"),
            false,
            1,
        )
        .expect("Record header");
    let sealed = sealer
        .seal_record(&header, payload)
        .expect("seal test Record")
        .bytes;
    let route = sealer.verify_record(&sealed).expect("verify test Record");
    let record = match sealer
        .verify_record_content(route, &sealed)
        .expect("verify test Record content")
    {
        RecordContentVerification::ContentVerified { record, .. } => record,
        RecordContentVerification::RouteOnly(_) => panic!("test Record lacks content grant"),
    };
    let transfer_id = RecordTransferId::new(record.envelope_id());
    store
        .commit_reserved_record_with_policy(&policy, &reservation, &record, &sealed)
        .expect("commit test Record");
    transfer_id
}

pub(super) async fn contact_test_pair(
    server_store: Arc<Store>,
    server_mission: UnprotectedReferenceMission,
    client_store: Arc<Store>,
    client_mission: UnprotectedReferenceMission,
) -> (PeerReceipt, PeerReceipt) {
    // These generic policy/inventory fixtures do not test elapsed time.
    // Keep their finalization samples deterministic so scheduler or disk
    // contention cannot cross the deliberately fail-closed production
    // charge. Custody-age tests use the forwarding harness directly with
    // explicit advancing clocks.
    contact_test_pair_with_forwarding(
        TestForwardingNode {
            store: server_store,
            mission: server_mission,
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected([0xa1; 16], 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
        TestForwardingNode {
            store: client_store,
            mission: client_mission,
            policy: Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
            clock: NodeCustodyClock::injected([0xa2; 16], 0, 0),
            reconciliation_exchanges_before_defer: None,
            preopen_custody_races: Vec::new(),
        },
    )
    .await
}

pub(super) fn publish_test_blob(
    store: &Store,
    sealer: &mut ReferenceEnvelopeSealer,
    topic: &Topic,
    scope: &Scope,
    epoch: u64,
    plaintext: &[u8],
) -> BlobTransferId {
    publish_test_blob_with_priority(
        store,
        sealer,
        topic,
        scope,
        epoch,
        Priority::Routine,
        plaintext,
    )
}

pub(super) fn publish_test_profile5_pack(
    store: &Store,
    sealer: &mut ReferenceEnvelopeSealer,
    topic: &Topic,
    scope: &Scope,
    epoch: u64,
    plaintext: &[u8],
    ttl_ms: Option<u64>,
) -> BlobTransferId {
    publish_test_profile5_pack_with_operation(
        store,
        sealer,
        topic,
        scope,
        epoch,
        plaintext,
        ttl_ms,
        b"runtime/native-profile5-crossing",
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn publish_test_profile5_pack_with_operation(
    store: &Store,
    sealer: &mut ReferenceEnvelopeSealer,
    topic: &Topic,
    scope: &Scope,
    epoch: u64,
    plaintext: &[u8],
    ttl_ms: Option<u64>,
    operation_key: &[u8],
) -> BlobTransferId {
    let initial_custody = ttl_ms.map(|_| CustodySample {
        clock_id: [0xd1; 16],
        tick_ms: 10,
    });
    let policy = store
        .control_policy_snapshot()
        .expect("native Profile-5 source policy");
    let operation = aster_redb_store::BlobOperationKey::new(operation_key.to_vec())
        .expect("native Profile-5 operation key");
    let owner = aster_redb_store::BlobOperationOwner::new(sealer.identity(), operation);
    let request = aster_redb_store::BlobUploadRequest {
        owner,
        topic: topic.clone(),
        scope: scope.clone(),
        priority: Priority::Routine,
        ttl_ms,
        media_type: Some("application/octet-stream".into()),
        schema_id: Vec::new(),
        total_len: plaintext.len() as u64,
    };
    let policy_revision = policy.head().map_or(1, |(revision, _)| revision);
    let authorization_digest = sealer
        .blob_stream_authorization_digest(scope, epoch)
        .expect("native Profile-5 source authorization");
    let mission = sealer.mission_authority_id();
    let (reservation, checkpoint, open) = store
        .reserve_profile5_upload_with_policy(
            &policy,
            &request,
            initial_custody,
            |semantic, existing| {
                assert!(existing.is_none(), "native test publication is new");
                let open = aster_mesh::BlobStreamOpen::new(
                    aster_mesh::local_blob_publication_stream_id(
                        request.owner.publisher,
                        request.owner.operation.as_bytes(),
                    ),
                    request.owner.publisher,
                    request.owner.operation.as_bytes().to_vec(),
                    mission,
                    semantic.counter(),
                    semantic.context().clone(),
                    request.topic.clone(),
                    request.scope.clone(),
                    aster_mesh::BlobMetadata::new(request.media_type.clone(), Vec::new())
                        .expect("native Profile-5 metadata"),
                    request.priority,
                    ttl_ms,
                    initial_custody,
                    request.total_len,
                    epoch,
                    policy_revision,
                    authorization_digest,
                    [0x4d; 32],
                )
                .expect("native Profile-5 open");
                let authenticated = sealer.seal_blob_stream_open(&open).map_err(|error| {
                    StoreError::Blob(BlobStoreError::Verification(error.to_string()))
                })?;
                let verified = sealer
                    .verify_blob_stream_open(&authenticated)
                    .map_err(|error| {
                        StoreError::Blob(BlobStoreError::Verification(error.to_string()))
                    })?;
                Ok((verified, authenticated))
            },
        )
        .expect("reserve native Profile-5 upload");
    let mut writer = store
        .open_blob_upload_writer(&reservation, &checkpoint)
        .expect("native Profile-5 writer");
    let segment_sealer = sealer
        .blob_stream_segment_sealer(&open)
        .expect("native Profile-5 segment sealer");
    for (index, bytes) in plaintext.chunks(BLOB_STREAM_SEGMENT_BYTES).enumerate() {
        let offset = (index * BLOB_STREAM_SEGMENT_BYTES) as u64;
        let partition = aster_mesh::BlobStreamPlainPartition::new(
            *open.open().stream_id().as_bytes(),
            open.open().digest(),
            open.open().content_epoch(),
            index as u64,
            offset,
            plaintext.len() as u64,
            bytes.to_vec(),
        )
        .expect("native Profile-5 partition");
        let (segment, leaves) = segment_sealer
            .seal(partition)
            .expect("seal native Profile-5 segment");
        writer
            .append(&segment, leaves)
            .expect("append native Profile-5 segment");
    }
    let durable = writer
        .checkpoint()
        .expect("checkpoint native Profile-5 pack");
    let checkpoint = store
        .checkpoint_blob_upload(&policy, &reservation, checkpoint, durable)
        .expect("project native Profile-5 checkpoint");
    let (plaintext_root, ciphertext_root) =
        writer.final_roots().expect("native Profile-5 final roots");
    let commitment = aster_mesh::BlobStreamFinalCommitment::new(
        &open,
        plaintext_root,
        ciphertext_root,
        writer.next_index(),
        initial_custody.map(|sample| CustodySample {
            clock_id: sample.clock_id,
            tick_ms: sample.tick_ms + 10,
        }),
    )
    .expect("native Profile-5 commitment");
    let authenticated_commitment = sealer
        .seal_blob_stream_commitment(&commitment)
        .expect("seal native Profile-5 commitment");
    let verified_commitment = sealer
        .verify_blob_stream_commitment(&open, &authenticated_commitment)
        .expect("verify native Profile-5 commitment");
    let lineage = sealer
        .blob_stream_lineage(&open)
        .expect("native Profile-5 lineage");
    let completion = writer
        .finish_profile5(&verified_commitment)
        .expect("finish native Profile-5 pack");
    let checkpoint = store
        .checkpoint_blob_upload(
            &policy,
            &reservation,
            checkpoint,
            completion.checkpoint().clone(),
        )
        .expect("project completed native Profile-5 checkpoint");
    let checkpoint = store
        .complete_profile5_upload_pack(
            &policy,
            &reservation,
            checkpoint,
            completion,
            &verified_commitment,
            lineage,
        )
        .expect("install native Profile-5 completion");
    let physical_lineage = store
        .profile5_upload_publication_binding(&reservation, &checkpoint)
        .expect("bind native Profile-5 publication to pack");
    let publication = aster_mesh::BlobStreamPublication::new(
        open.open().clone(),
        commitment.blob_id(),
        commitment.final_custody(),
        physical_lineage,
    )
    .expect("native Profile-5 publication binding");
    let authenticated_publication = sealer
        .seal_blob_stream_publication(&publication)
        .expect("seal native Profile-5 publication binding");
    let verified_publication = sealer
        .verify_blob_stream_publication(&authenticated_publication)
        .expect("verify native Profile-5 publication binding");
    store
        .commit_profile5_publication_once_with_policy(
            &policy,
            &reservation,
            &checkpoint,
            &verified_publication,
            initial_custody.map(|sample| CustodySample {
                clock_id: sample.clock_id,
                tick_ms: sample.tick_ms + 10,
            }),
        )
        .expect("promote native Profile-5 publication")
        .blob()
        .transfer_id
}

fn publish_test_blob_with_priority(
    store: &Store,
    sealer: &mut ReferenceEnvelopeSealer,
    topic: &Topic,
    scope: &Scope,
    epoch: u64,
    priority: Priority,
    plaintext: &[u8],
) -> BlobTransferId {
    publish_test_blob_with_priority_and_operation_suffix(
        store,
        sealer,
        topic,
        scope,
        epoch,
        priority,
        plaintext,
        &[],
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture keeps each authenticated Blob input explicit at call sites"
)]
fn publish_test_blob_with_priority_and_operation_suffix(
    store: &Store,
    sealer: &mut ReferenceEnvelopeSealer,
    topic: &Topic,
    scope: &Scope,
    epoch: u64,
    priority: Priority,
    plaintext: &[u8],
    operation_suffix: &[u8],
) -> BlobTransferId {
    let prepared = aster_mesh::prepare_blob(
        &mut std::io::Cursor::new(plaintext),
        aster_mesh::SELECTED_BLOB_CHUNK_SIZE,
        aster_mesh::BlobMetadata::new(Some("application/octet-stream".into()), Vec::new())
            .expect("Blob metadata"),
    )
    .expect("prepare test Blob");
    let finished = {
        let depot = store.blob_depot().expect("Blob depot");
        let mut service = sealer
            .blob_service_with_store(scope, topic, epoch, depot)
            .expect("Blob service");
        let manifest = service
            .install_prepared(&prepared)
            .expect("install prepared Blob");
        let progress = service
            .encrypt_some(
                &mut std::io::Cursor::new(plaintext),
                &manifest,
                prepared.chunk_count(),
            )
            .expect("encrypt test Blob");
        assert!(progress.complete);
        service.finish_manifest(&manifest).expect("finish Blob")
    };
    let policy = store.control_policy_snapshot().expect("Blob policy");
    let reservation = store
        .reserve_blob_with_policy(&policy, sealer.identity(), topic, scope)
        .expect("reserve Blob");
    let header = reservation
        .header(
            priority,
            finished.route_commitment(),
            u64::try_from(finished.manifest_bytes().len()).expect("manifest length"),
            epoch,
        )
        .expect("Blob header");
    let sealed = sealer
        .seal_blob_manifest(&header, finished.manifest_bytes())
        .expect("seal Blob source");
    let route = sealer
        .verify_blob(&sealed.bytes)
        .expect("verify Blob route");
    let BlobContentVerification::ContentVerified { blob, .. } = sealer
        .verify_blob_content(route, &sealed.bytes)
        .expect("verify Blob content")
    else {
        panic!("publisher lacks Blob content grant");
    };
    let completion = store
        .blob_depot()
        .and_then(|mut depot| depot.completed_blob(&blob, finished.manifest_bytes()))
        .expect("Blob depot completion");
    let mut operation_bytes = b"runtime-blob-e2e/".to_vec();
    operation_bytes.extend_from_slice(&Sha256::digest(plaintext));
    operation_bytes.extend_from_slice(operation_suffix);
    let operation =
        aster_redb_store::BlobOperationKey::new(operation_bytes).expect("Blob operation");
    let intent = aster_redb_store::BlobPublicationIntent::new(
        sealer.identity(),
        topic.clone(),
        scope.clone(),
        priority,
        prepared.id(),
    )
    .expect("Blob intent");
    store
        .commit_reserved_blob_once_with_policy(
            &policy,
            &aster_redb_store::BlobOperationRequest::new(&operation, &intent),
            &reservation,
            &blob,
            &sealed.bytes,
            &completion,
        )
        .expect("commit test Blob")
        .blob()
        .transfer_id
}

pub(super) const BLOB_CONTACT_TEST_CLIENT_CLOCK_ID: [u8; 16] = [0xb2; 16];

#[allow(clippy::too_many_arguments)]
pub(super) async fn blob_contact_test_pair_with_caches_results(
    server_store: Arc<Store>,
    server_mission: UnprotectedReferenceMission,
    server_interests: MutableSourceInterests,
    server_cache: Arc<AuthenticatedEventRouteCache>,
    client_store: Arc<Store>,
    client_mission: UnprotectedReferenceMission,
    client_interests: MutableSourceInterests,
    client_cache: Arc<AuthenticatedEventRouteCache>,
    server_bridge: Option<SelectedEventBridgeHandle>,
    client_bridge: Option<SelectedEventBridgeHandle>,
    server_reconciliation_exchanges_before_defer: Option<usize>,
    client_reconciliation_exchanges_before_defer: Option<usize>,
    preaccounted_contact_items: usize,
) -> (
    Result<CompletedPeerContact, NodeError>,
    Result<CompletedPeerContact, NodeError>,
) {
    let (server_owner, server) = bind_owned_direct_test_endpoint().await;
    let (client_owner, client) = bind_owned_direct_test_endpoint().await;
    let server_policy = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
    let client_policy = Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal));
    let server_mission_id = server_mission.identity();
    let server_task = tokio::spawn({
        let endpoint = server.clone();
        let peer = MissionPeerBinding::new(client.id(), client_mission.identity());
        let allowed = BTreeSet::from([client.id()]);
        async move {
            let connection = endpoint.accept(&allowed).await.expect("accept carrier");
            TEST_PREACCOUNTED_CONTACT_ITEMS
                .scope(
                    std::cell::Cell::new(preaccounted_contact_items),
                    with_test_contact_hooks(
                        server_reconciliation_exchanges_before_defer,
                        Vec::new(),
                        Box::pin(serve_connection_with_forwarding(InboundContact {
                            store: server_store,
                            connection,
                            mission: server_mission,
                            expected_peer: Some(peer),
                            #[cfg(feature = "nearby-discovery")]
                            automatic_admission: None,
                            policy_lock: Arc::new(RwLock::new(())),
                            emission_policy: server_policy,
                            custody_clock: NodeCustodyClock::injected([0xb1; 16], 0, 0),
                            event_route_cache: server_cache,
                            event_bridge: server_bridge,
                            mutable_interests: server_interests,
                        })),
                    ),
                )
                .await
        }
    });
    let snapshot = client_policy.snapshot().expect("client policy snapshot");
    let client_receipt = with_default_test_semantic_version(
        SEMANTIC_PROTOCOL_V8,
        TEST_PREACCOUNTED_CONTACT_ITEMS.scope(
            std::cell::Cell::new(preaccounted_contact_items),
            with_test_contact_hooks(
                client_reconciliation_exchanges_before_defer,
                Vec::new(),
                Box::pin(sync_once_with_forwarding(
                    &client,
                    OutboundContact {
                        store: client_store,
                        mission: client_mission,
                        peer: MissionExpectedPeer {
                            carrier: ExpectedPeer {
                                id: server.id(),
                                address: port_loopback(&server),
                            },
                            mission: server_mission_id,
                        }
                        .into(),
                        #[cfg(feature = "nearby-discovery")]
                        automatic_admission: None,
                        policy_lock: Arc::new(RwLock::new(())),
                        emission_policy: client_policy,
                        emission_snapshot: snapshot,
                        custody_clock: NodeCustodyClock::injected(
                            BLOB_CONTACT_TEST_CLIENT_CLOCK_ID,
                            0,
                            0,
                        ),
                        event_route_cache: client_cache,
                        event_bridge: client_bridge,
                        mutable_interests: client_interests,
                        controlled_relay: None,
                    },
                )),
            ),
        ),
    )
    .await;
    let server_receipt = server_task.await.expect("server task");
    client_owner
        .shutdown()
        .await
        .expect("client owner shutdown");
    server_owner
        .shutdown()
        .await
        .expect("server owner shutdown");
    (client_receipt, server_receipt)
}

pub(super) struct TestForwardingNode {
    pub(super) store: Arc<Store>,
    pub(super) mission: UnprotectedReferenceMission,
    pub(super) policy: Arc<LiveEmissionPolicy>,
    pub(super) clock: NodeCustodyClock,
    pub(super) reconciliation_exchanges_before_defer: Option<usize>,
    pub(super) preopen_custody_races: Vec<TestCustodyPreopenRace>,
}

pub(super) fn test_event_route_cache(
    store: &Store,
    mission: &UnprotectedReferenceMission,
) -> Arc<AuthenticatedEventRouteCache> {
    let StartupEventVerification { cache, .. } =
        open_startup_event_verifier_and_cache(store, mission).expect("prewarm Event route cache");
    cache
}

pub(super) async fn with_test_semantic_version<F>(semantic_version: u16, future: F) -> F::Output
where
    F: std::future::Future,
{
    TEST_SEMANTIC_VERSION
        .scope(std::cell::Cell::new(Some(semantic_version)), future)
        .await
}

async fn with_default_test_semantic_version<F>(semantic_version: u16, future: F) -> F::Output
where
    F: Future,
{
    if TEST_SEMANTIC_VERSION
        .try_with(std::cell::Cell::get)
        .ok()
        .flatten()
        .is_some()
    {
        future.await
    } else {
        with_test_semantic_version(semantic_version, future).await
    }
}

pub(super) async fn with_test_contact_hooks<F>(
    exchanges_before_defer: Option<usize>,
    preopen_custody_races: Vec<TestCustodyPreopenRace>,
    future: F,
) -> F::Output
where
    F: std::future::Future,
{
    let future =
        TEST_CUSTODY_PREOPEN_RACES.scope(std::cell::RefCell::new(preopen_custody_races), future);
    if let Some(exchanges) = exchanges_before_defer {
        TEST_RECONCILIATION_EXCHANGES_BEFORE_DEFER
            .scope(std::cell::Cell::new(Some(exchanges)), future)
            .await
    } else {
        future.await
    }
}

pub(super) async fn contact_test_pair_with_forwarding_results_tracked(
    server_node: TestForwardingNode,
    client_node: TestForwardingNode,
) -> (
    Result<CompletedPeerContact, NodeError>,
    Result<CompletedPeerContact, NodeError>,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
) {
    contact_test_pair_with_forwarding_results_tracked_and_interests(
        server_node,
        client_node,
        MutableSourceInterests::default(),
        MutableSourceInterests::default(),
    )
    .await
}

async fn contact_test_pair_with_forwarding_results_tracked_and_interests(
    server_node: TestForwardingNode,
    client_node: TestForwardingNode,
    server_interests: MutableSourceInterests,
    client_interests: MutableSourceInterests,
) -> (
    Result<CompletedPeerContact, NodeError>,
    Result<CompletedPeerContact, NodeError>,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
) {
    let (server_owner, server) = bind_owned_direct_test_endpoint().await;
    let (client_owner, client) = bind_owned_direct_test_endpoint().await;
    let expected_client = client_node.mission.identity();
    let result = contact_test_pair_on_endpoints_with_interests(
        &server,
        &client,
        expected_client,
        server_node,
        client_node,
        server_interests,
        client_interests,
    )
    .await;
    client_owner
        .shutdown()
        .await
        .expect("client owner shutdown");
    server_owner
        .shutdown()
        .await
        .expect("server owner shutdown");
    result
}

pub(super) async fn contact_test_pair_on_endpoints_with_interests(
    server: &IrohNodePort,
    client: &IrohNodePort,
    expected_client: NodeId,
    server_node: TestForwardingNode,
    client_node: TestForwardingNode,
    server_interests: MutableSourceInterests,
    client_interests: MutableSourceInterests,
) -> (
    Result<CompletedPeerContact, NodeError>,
    Result<CompletedPeerContact, NodeError>,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
) {
    let TestForwardingNode {
        store: server_store,
        mission: server_mission,
        policy: server_policy,
        clock: server_clock,
        reconciliation_exchanges_before_defer: server_defer,
        preopen_custody_races: server_races,
    } = server_node;
    let TestForwardingNode {
        store: client_store,
        mission: client_mission,
        policy: client_policy,
        clock: client_clock,
        reconciliation_exchanges_before_defer: client_defer,
        preopen_custody_races: client_races,
    } = client_node;
    let server_event_route_cache = test_event_route_cache(&server_store, &server_mission);
    let client_event_route_cache = test_event_route_cache(&client_store, &client_mission);
    let server_event_inserted = Arc::new(AtomicBool::new(false));
    let client_event_inserted = Arc::new(AtomicBool::new(false));
    let server_task = tokio::spawn({
        let server = server.clone();
        let store = server_store;
        let credentials = server_mission.clone();
        let allowed = BTreeSet::from([client.id()]);
        let peer = MissionPeerBinding::new(client.id(), expected_client);
        let event_inserted = server_event_inserted.clone();
        async move {
            let connection = server.accept(&allowed).await.expect("accept carrier");
            let closing_connection = connection.clone();
            let result = CONTACT_EVENT_INSERTED
                .scope(
                    event_inserted,
                    with_test_contact_hooks(
                        server_defer,
                        server_races,
                        Box::pin(serve_connection_with_forwarding(InboundContact {
                            store,
                            connection,
                            mission: credentials,
                            expected_peer: Some(peer),
                            #[cfg(feature = "nearby-discovery")]
                            automatic_admission: None,
                            policy_lock: Arc::new(RwLock::new(())),
                            emission_policy: server_policy,
                            custody_clock: server_clock,
                            event_route_cache: server_event_route_cache,
                            event_bridge: None,
                            mutable_interests: server_interests,
                        })),
                    ),
                )
                .await;
            (result, closing_connection)
        }
    });
    let snapshot = client_policy.snapshot().expect("client policy snapshot");
    let client_receipt = CONTACT_EVENT_INSERTED
        .scope(
            client_event_inserted.clone(),
            with_test_contact_hooks(
                client_defer,
                client_races,
                Box::pin(sync_once_with_forwarding(
                    client,
                    OutboundContact {
                        store: client_store,
                        mission: client_mission,
                        peer: MissionExpectedPeer {
                            carrier: ExpectedPeer {
                                id: server.id(),
                                address: port_loopback(server),
                            },
                            mission: server_mission.identity(),
                        }
                        .into(),
                        #[cfg(feature = "nearby-discovery")]
                        automatic_admission: None,
                        policy_lock: Arc::new(RwLock::new(())),
                        emission_policy: client_policy,
                        emission_snapshot: snapshot,
                        custody_clock: client_clock,
                        event_route_cache: client_event_route_cache,
                        event_bridge: None,
                        mutable_interests: client_interests,
                        controlled_relay: None,
                    },
                )),
            ),
        )
        .await;
    let (server_receipt, connection) = server_task.await.expect("server task");
    // Both production contacts have finished before disconnecting; endpoints survive.
    connection.close();
    (
        client_receipt,
        server_receipt,
        client_event_inserted,
        server_event_inserted,
    )
}

pub(super) async fn contact_test_pair_with_forwarding_results(
    server_node: TestForwardingNode,
    client_node: TestForwardingNode,
) -> (
    Result<CompletedPeerContact, NodeError>,
    Result<CompletedPeerContact, NodeError>,
) {
    let (client, server, _, _) =
        contact_test_pair_with_forwarding_results_tracked(server_node, client_node).await;
    (client, server)
}

pub(super) async fn contact_test_pair_with_forwarding(
    server_node: TestForwardingNode,
    client_node: TestForwardingNode,
) -> (PeerReceipt, PeerReceipt) {
    let (client, server) =
        contact_test_pair_with_forwarding_results(server_node, client_node).await;
    (
        client.expect("client contact").receipt,
        server.expect("server contact").receipt,
    )
}

pub(super) fn expected_peer(seed: u64, port: u16) -> MissionExpectedPeer {
    let mut secret = [0u8; 32];
    secret[..8].copy_from_slice(&seed.to_le_bytes());
    let mut mission = [0u8; 32];
    mission[..8].copy_from_slice(&seed.to_be_bytes());
    MissionExpectedPeer {
        carrier: ExpectedPeer {
            id: aster_iroh::SecretKey::from_bytes(&secret).public(),
            address: SocketAddr::from(([127, 0, 0, 1], port)),
        },
        mission,
    }
}
