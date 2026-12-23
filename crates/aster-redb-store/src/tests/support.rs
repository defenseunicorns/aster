use super::*;

static NEXT_TEST_PATH: AtomicU64 = AtomicU64::new(0);

pub(super) const ABRUPT_STORE_PATH: &str = "ASTER_REDB_TEST_ABRUPT_STORE_PATH";

pub(super) const ABRUPT_STORE_MODE: &str = "ASTER_REDB_TEST_ABRUPT_STORE_MODE";

pub(super) struct TestFile(pub(super) PathBuf);

impl TestFile {
    pub(super) fn new(name: &str) -> Self {
        let sequence = NEXT_TEST_PATH.fetch_add(1, Ordering::Relaxed);
        Self(std::env::temp_dir().join(format!(
            "aster-redb-store-{name}-{}-{sequence}.redb",
            std::process::id()
        )))
    }

    pub(super) fn copy_from(name: &str, source: &TestFile) -> Self {
        let file = Self::new(name);
        std::fs::copy(&source.0, &file.0).expect("copy test database");
        file
    }
}

impl Drop for TestFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(super) fn run_abrupt_store_child(file: &TestFile, mode: &str) {
    let output = Command::new(std::env::current_exe().expect("unit test executable"))
        .arg("--exact")
        .arg("tests::recovery::abrupt_redb_exit_child")
        .arg("--nocapture")
        .arg("--test-threads=1")
        .env(ABRUPT_STORE_PATH, &file.0)
        .env(ABRUPT_STORE_MODE, mode)
        .output()
        .expect("run abrupt redb child");
    assert_eq!(
        output.status.code(),
        Some(86),
        "abrupt child failed unexpectedly: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

pub(super) fn item(byte: u8) -> ItemId {
    ItemId::new([byte; 32])
}

pub(super) struct EventServices {
    pub(super) publisher: ReferenceEnvelopeSealer,
    pub(super) reader: ReferenceEnvelopeSealer,
    pub(super) relay: ReferenceEnvelopeSealer,
    pub(super) authority: NodeId,
}

pub(super) struct StateServices {
    pub(super) authority_signer: ReferenceEnvelopeSealer,
    pub(super) first: ReferenceEnvelopeSealer,
    pub(super) second: ReferenceEnvelopeSealer,
    pub(super) reader: ReferenceEnvelopeSealer,
    pub(super) authority: NodeId,
}

pub(super) fn event_topic() -> Topic {
    Topic::new("mesh-event").expect("topic")
}

pub(super) fn reaction_topic() -> Topic {
    Topic::new("mesh-reaction").expect("reaction topic")
}

pub(super) fn event_scope() -> Scope {
    Scope::new("mission/events").expect("scope")
}

pub(super) fn child_event_scope() -> Scope {
    Scope::new("mission/events/child").expect("child scope")
}

pub(super) fn state_topic() -> Topic {
    Topic::new("mesh-state").expect("State topic")
}

pub(super) fn state_scope() -> Scope {
    Scope::new("mission/state").expect("State scope")
}

pub(super) fn state_services(seed: u8) -> StateServices {
    let mut provisioner = ReferenceProvisioner::from_seed([seed; 32]).expect("provisioner");
    let member = ProvisioningAccess::member(state_scope(), vec![1, 2], vec![state_topic()])
        .expect("State member access");
    let authority_signer = provisioner
        .issue_control_authority(99, std::slice::from_ref(&member))
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("State control authority");
    let first = provisioner
        .issue_node(1, std::slice::from_ref(&member))
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("first State publisher");
    let second = provisioner
        .issue_node(2, std::slice::from_ref(&member))
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("second State publisher");
    let reader = provisioner
        .issue_node(3, &[member])
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("State reader");
    let authority = first.mission_authority_id();
    StateServices {
        authority_signer,
        first,
        second,
        reader,
        authority,
    }
}

pub(super) fn event_services(seed: u8) -> EventServices {
    let mut provisioner = ReferenceProvisioner::from_seed([seed; 32]).expect("provisioner");
    let member = ProvisioningAccess::member(
        event_scope(),
        vec![1],
        vec![event_topic(), reaction_topic()],
    )
    .expect("member access");
    let relay = ProvisioningAccess::relay(event_scope(), vec![1]).expect("relay access");
    let publisher = provisioner
        .issue_node(1, std::slice::from_ref(&member))
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("publisher");
    let reader = provisioner
        .issue_node(2, &[member])
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("reader");
    let relay = provisioner
        .issue_node(3, &[relay])
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("relay");
    let authority = publisher.mission_authority_id();
    EventServices {
        publisher,
        reader,
        relay,
        authority,
    }
}

pub(super) struct ControlServices {
    pub(super) authority: ReferenceEnvelopeSealer,
    pub(super) verifier: ReferenceEnvelopeSealer,
    pub(super) verifier_bundle: Vec<u8>,
    pub(super) registry: Vec<u8>,
    pub(super) authority_id: NodeId,
}

pub(super) fn control_services(seed: u8) -> ControlServices {
    let mut provisioner = ReferenceProvisioner::from_seed([seed; 32]).expect("provisioner");
    let access = ProvisioningAccess::member(event_scope(), vec![1], vec![event_topic()])
        .expect("control test access");
    let authority_bundle = provisioner
        .issue_control_authority(1, std::slice::from_ref(&access))
        .expect("control authority bundle");
    let verifier_bundle = provisioner
        .issue_node(2, &[access])
        .expect("control verifier bundle");
    let registry = provisioner.export_rekey_registry().expect("rekey registry");
    let verifier_bundle_bytes = verifier_bundle.to_bytes().expect("persist verifier bundle");
    let authority = ReferenceEnvelopeSealer::open(authority_bundle).expect("authority");
    let verifier = ReferenceEnvelopeSealer::open(verifier_bundle).expect("verifier");
    let authority_id = authority.mission_authority_id();
    ControlServices {
        authority,
        verifier,
        verifier_bundle: verifier_bundle_bytes,
        registry,
        authority_id,
    }
}

pub(super) fn verify_control(
    verifier: &mut ReferenceEnvelopeSealer,
    sealed: &[u8],
) -> VerifiedControlEnvelope {
    verifier.verify_control(sealed).expect("verify control")
}

pub(super) fn content_event(
    reader: &mut ReferenceEnvelopeSealer,
    sealed: &[u8],
) -> ContentVerifiedEventEnvelope {
    let route = reader.verify_event(sealed).expect("route verification");
    match reader
        .verify_event_content(route, sealed)
        .expect("content verification")
    {
        EventContentVerification::ContentVerified { event, payload: _ } => event,
        EventContentVerification::RouteOnly(_) => panic!("reader has a content grant"),
    }
}

pub(super) fn event_publication_intent(
    header: &EnvelopeHeader,
    payload: &[u8],
) -> EventPublicationIntent {
    EventPublicationIntent::new(
        EventPublicationSpec::new(
            header.stamp.dot.publisher,
            header.topic.clone(),
            header.scope.clone(),
            header.priority,
            header.logical_key.clone(),
            header.tombstone,
            header.ttl_ms,
        )
        .expect("Event publication spec"),
        payload,
    )
    .expect("Event publication intent")
}

pub(super) fn content_state(
    reader: &mut ReferenceEnvelopeSealer,
    sealed: &[u8],
) -> (ContentVerifiedStateEnvelope, Vec<u8>) {
    let route = reader
        .verify_state(sealed)
        .expect("State route verification");
    match reader
        .verify_state_content(route, sealed)
        .expect("State content verification")
    {
        StateContentVerification::ContentVerified { state, payload } => (state, payload),
        StateContentVerification::RouteOnly(_) => panic!("reader has a State content grant"),
    }
}

pub(super) fn reserved_state(
    publisher: &mut ReferenceEnvelopeSealer,
    reader: &mut ReferenceEnvelopeSealer,
    reservation: &StateReservation,
    logical_key: &[u8],
    payload: &[u8],
    tombstone: bool,
    key_epoch: u64,
) -> (
    ContentVerifiedStateEnvelope,
    Vec<u8>,
    StatePublicationIntent,
) {
    let header = reservation
        .header(
            Priority::Immediate,
            logical_key.to_vec(),
            payload.len() as u64,
            tombstone,
            key_epoch,
        )
        .expect("reserved State header");
    let intent = StatePublicationIntent::new(
        reservation.publisher(),
        header.topic.clone(),
        header.scope.clone(),
        header.priority,
        header.logical_key.clone(),
        payload,
        tombstone,
    )
    .expect("State publication intent");
    let sealed = publisher
        .seal_state(&header, payload)
        .expect("seal reserved State");
    let (state, opened) = content_state(reader, &sealed.bytes);
    assert_eq!(opened, payload);
    (state, sealed.bytes, intent)
}

pub(super) fn content_record(
    reader: &mut ReferenceEnvelopeSealer,
    sealed: &[u8],
) -> (ContentVerifiedRecordEnvelope, Vec<u8>) {
    let route = reader
        .verify_record(sealed)
        .expect("Record route verification");
    match reader
        .verify_record_content(route, sealed)
        .expect("Record content verification")
    {
        RecordContentVerification::ContentVerified { record, payload } => (record, payload),
        RecordContentVerification::RouteOnly(_) => panic!("reader has a Record content grant"),
    }
}

pub(super) fn reserved_record(
    publisher: &mut ReferenceEnvelopeSealer,
    reader: &mut ReferenceEnvelopeSealer,
    reservation: &RecordReservation,
    logical_key: &[u8],
    payload: &[u8],
    tombstone: bool,
    key_epoch: u64,
) -> (
    ContentVerifiedRecordEnvelope,
    Vec<u8>,
    RecordPublicationIntent,
) {
    let header = reservation
        .header(
            Priority::Immediate,
            logical_key.to_vec(),
            payload.len() as u64,
            tombstone,
            key_epoch,
        )
        .expect("reserved Record header");
    let intent = RecordPublicationIntent::new(
        reservation.publisher(),
        header.topic.clone(),
        header.scope.clone(),
        header.priority,
        header.logical_key.clone(),
        payload,
        tombstone,
    )
    .expect("Record publication intent");
    let sealed = publisher
        .seal_record(&header, payload)
        .expect("seal reserved Record");
    let (record, opened) = content_record(reader, &sealed.bytes);
    assert_eq!(opened, payload);
    (record, sealed.bytes, intent)
}

pub(super) fn verified_state_for_remote_apply(
    publisher: &mut ReferenceEnvelopeSealer,
    reader: &mut ReferenceEnvelopeSealer,
    counter: u64,
    context: VersionVector,
    logical_key: &[u8],
    payload: &[u8],
) -> (ContentVerifiedStateEnvelope, Vec<u8>) {
    let header = EnvelopeHeader {
        class: SemanticDataClass::State,
        topic: state_topic(),
        scope: state_scope(),
        priority: Priority::Immediate,
        stamp: CausalStamp {
            dot: Dot {
                publisher: publisher.identity(),
                counter,
            },
            context,
        },
        event_sequence: None,
        logical_key: logical_key.to_vec(),
        blob_route: None,
        ttl_ms: None,
        content_len: payload.len() as u64,
        tombstone: false,
        key_epoch: 1,
    };
    let sealed = publisher
        .seal_state(&header, payload)
        .expect("seal remote State fixture");
    let (state, opened) = content_state(reader, &sealed.bytes);
    assert_eq!(opened, payload);
    (state, sealed.bytes)
}

pub(super) fn verified_record_for_remote_apply(
    publisher: &mut ReferenceEnvelopeSealer,
    reader: &mut ReferenceEnvelopeSealer,
    counter: u64,
    context: VersionVector,
    logical_key: &[u8],
    payload: &[u8],
) -> (ContentVerifiedRecordEnvelope, Vec<u8>) {
    let header = EnvelopeHeader {
        class: SemanticDataClass::Record,
        topic: state_topic(),
        scope: state_scope(),
        priority: Priority::Immediate,
        stamp: CausalStamp {
            dot: Dot {
                publisher: publisher.identity(),
                counter,
            },
            context,
        },
        event_sequence: None,
        logical_key: logical_key.to_vec(),
        blob_route: None,
        ttl_ms: None,
        content_len: payload.len() as u64,
        tombstone: false,
        key_epoch: 1,
    };
    let sealed = publisher
        .seal_record(&header, payload)
        .expect("seal remote Record fixture");
    let (record, opened) = content_record(reader, &sealed.bytes);
    assert_eq!(opened, payload);
    (record, sealed.bytes)
}

pub(super) fn event_header(
    publisher: NodeId,
    counter: u64,
    sequence: u64,
    context: VersionVector,
    logical_key: &[u8],
    payload: &[u8],
    ttl_ms: Option<u64>,
) -> EnvelopeHeader {
    EnvelopeHeader {
        class: SemanticDataClass::Event,
        topic: event_topic(),
        scope: event_scope(),
        priority: Priority::Immediate,
        stamp: CausalStamp {
            dot: Dot { publisher, counter },
            context,
        },
        event_sequence: Some(sequence),
        logical_key: logical_key.to_vec(),
        blob_route: None,
        ttl_ms,
        content_len: payload.len() as u64,
        tombstone: false,
        key_epoch: 1,
    }
}

pub(super) fn accept_event(
    store: &Store,
    services: &mut EventServices,
    header: EnvelopeHeader,
    payload: &[u8],
) -> StoredEvent {
    let sealed = services
        .publisher
        .seal_event(&header, payload)
        .expect("seal accepted Event");
    let event = content_event(&mut services.reader, &sealed.bytes);
    let transfer_id = EventTransferId::new(event.envelope_id());
    store
        .apply_verified_event(&event, &sealed.bytes)
        .expect("accept Event");
    store
        .get_event(transfer_id)
        .expect("read accepted Event")
        .expect("accepted Event row")
}

pub(super) fn accept_local_finite_event(
    store: &Store,
    services: &mut EventServices,
    operation_suffix: u8,
    payload: &[u8],
    ttl_ms: u64,
    sample: aster_mesh::CustodySample,
) -> EventTransferId {
    let policy = store
        .control_policy_snapshot()
        .expect("finite Event policy");
    let operation =
        EventOperationKey::new(vec![b'f', operation_suffix]).expect("finite Event operation");
    let reservation = store
        .reserve_event_with_policy(
            &policy,
            services.publisher.identity(),
            &event_topic(),
            &event_scope(),
        )
        .expect("finite Event reservation");
    let header = reservation
        .header(
            Priority::Routine,
            vec![b'f', operation_suffix],
            Some(ttl_ms),
            u64::try_from(payload.len()).expect("bounded finite payload"),
            false,
            1,
        )
        .expect("finite Event header");
    let intent = event_publication_intent(&header, payload);
    let request = EventOperationRequest::new(&operation, &intent, payload, None)
        .expect("finite Event request");
    let sealed = services
        .publisher
        .seal_event(&header, payload)
        .expect("seal finite Event");
    let event = content_event(&mut services.reader, &sealed.bytes);
    match store
        .commit_reserved_event_once_with_custody_policy(
            &policy,
            LocalCustodyCheckpoint::new(
                store.custody_policy_revision().expect("custody revision"),
                sample,
            ),
            &request,
            &reservation,
            &event,
            &sealed.bytes,
        )
        .expect("commit finite Event")
    {
        EventOnceOutcome::Inserted { transfer_id, .. } => transfer_id,
        _ => panic!("expected a newly inserted finite Event"),
    }
}

pub(super) fn accept_owned_finite_event(
    store: &Store,
    services: &mut EventServices,
    operation_suffix: u8,
    payload: &[u8],
    ttl_ms: u64,
    sample: aster_mesh::CustodySample,
) -> EventTransferId {
    let policy = store
        .control_policy_snapshot()
        .expect("finite Event policy");
    let client = store.test_event_client_context().unwrap();
    let sequence = store.test_next_event_operation_sequence(&client).unwrap();
    let reservation = store
        .reserve_event_with_policy(
            &policy,
            services.publisher.identity(),
            &event_topic(),
            &event_scope(),
        )
        .expect("finite Event reservation");
    let header = reservation
        .header(
            Priority::Routine,
            vec![b'f', operation_suffix],
            Some(ttl_ms),
            u64::try_from(payload.len()).expect("bounded finite payload"),
            false,
            1,
        )
        .expect("finite Event header");
    let intent = event_publication_intent(&header, payload);
    let request = NumberedEventOperationRequest::new(
        &client.client_id,
        client.session,
        sequence,
        None,
        &intent,
        payload,
    )
    .expect("finite Event request");
    let sealed = services
        .publisher
        .seal_event(&header, payload)
        .expect("seal finite Event");
    let event = content_event(&mut services.reader, &sealed.bytes);
    store
        .commit_reserved_numbered_event_with_custody_policy(
            &policy,
            LocalCustodyCheckpoint::new(
                store.custody_policy_revision().expect("custody revision"),
                sample,
            ),
            &request,
            &reservation,
            &event,
            &sealed.bytes,
        )
        .expect("commit finite Event")
        .result
        .receipt
        .transfer_id
}

pub(super) fn seed_peer_receipt_fanout(store: &Store, object: CustodyObjectKey, count: usize) {
    let write = store.database.begin_write().expect("receipt fan-out write");
    custody::seed_peer_receipt_fanout_write(&write, object, count).expect("seed receipt fan-out");
    write.commit().expect("commit receipt fan-out");
}

pub(super) fn custody_continuity_tick(store: &Store) -> u64 {
    store
        .database
        .begin_read()
        .expect("continuity read")
        .open_table(custody::CUSTODY_CONTINUITY)
        .expect("continuity table")
        .get("clock")
        .expect("continuity lookup")
        .expect("continuity row")
        .value()[25..33]
        .try_into()
        .map(u64::from_be_bytes)
        .expect("continuity tick bytes")
}

pub(super) fn write_metadata(path: &std::path::Path, key: &'static str, value: u64) {
    let database = Database::open(path).expect("open raw database");
    let write = database.begin_write().expect("begin raw write");
    {
        let mut metadata = write.open_table(METADATA).expect("open metadata");
        metadata.insert(key, value).expect("write metadata");
    }
    write.commit().expect("commit metadata");
}

pub(super) fn subscription_spec(mode: EventSubscriptionMode) -> EventSubscriptionSpec {
    EventSubscriptionSpec {
        mode,
        topic: event_topic(),
        scope: event_scope(),
        include_descendant_scopes: false,
    }
}

pub(super) fn verify_subscription_plan(
    verifier: &mut ReferenceEnvelopeSealer,
    plan: &EventSubscriptionPollPlan,
) -> EventSubscriptionPollSelection {
    for event in plan
        .pending_candidates()
        .iter()
        .map(|candidate| &candidate.event)
        .chain(plan.scanned_candidates())
    {
        let verified = content_event(verifier, &event.sealed);
        assert_eq!(
            EventTransferId::new(verified.envelope_id()),
            event.transfer_id,
            "fresh verification must bind the exact stored source bytes"
        );
    }
    EventSubscriptionPollSelection {
        deliveries: plan
            .pending_candidates()
            .iter()
            .map(|candidate| &candidate.event)
            .chain(plan.scanned_candidates())
            .filter(|event| plan.spec().matches(event))
            .map(|event| event.semantic_id)
            .collect(),
        inactive_pending: Vec::new(),
    }
}
