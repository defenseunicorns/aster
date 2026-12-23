//! Abrupt process death after a committed delivery, before application ACK.
#![cfg(unix)]

use std::{
    fs,
    os::unix::{fs::DirBuilderExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus},
    thread,
    time::{Duration, Instant},
};

use aster_node::{NodeConfig, application::*, mission::UnprotectedReferenceMission, start_node};
use serde_json::{Value, json};

const DEADLINE: Duration = Duration::from_secs(60);
const PAYLOAD: &[u8] = b"pending delivery survives SIGKILL\0exact bytes";

struct Process(Child);
impl Process {
    fn wait(&mut self) -> ExitStatus {
        let until = Instant::now() + DEADLINE;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < until, "child exceeded deadline");
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn pending(&mut self, path: &Path) -> Value {
        let until = Instant::now() + DEADLINE;
        loop {
            if path.exists() {
                return serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            }
            assert!(
                self.0.try_wait().unwrap().is_none(),
                "child exited before delivery"
            );
            assert!(Instant::now() < until, "delivery exceeded deadline");
            thread::sleep(Duration::from_millis(20));
        }
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Fixture(PathBuf);
impl Fixture {
    fn new(route_only: bool) -> Self {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let name: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("aster-pending-{name}"));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let fixture = Self(path);
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).unwrap();
        let mut provisioner = aster_mesh::ReferenceProvisioner::from_seed(seed).unwrap();
        for index in 0..3 {
            let state = fixture.0.join(format!("mesh/node-{index}"));
            fs::create_dir_all(&state).unwrap();
            let grant = if route_only && index == 0 {
                aster_mesh::ProvisioningAccess::relay(
                    Scope::new("demo/playground").unwrap(),
                    vec![1],
                )
                .unwrap()
            } else {
                aster_mesh::ProvisioningAccess::member(
                    Scope::new("demo/playground").unwrap(),
                    vec![1],
                    vec![Topic::new("mesh.messages").unwrap()],
                )
                .unwrap()
            };
            let bundle = provisioner.issue_node(&[grant]).unwrap();
            let mission = UnprotectedReferenceMission::persist(
                state.join("mission.unprotected-reference.bundle"),
                bundle.to_bytes().unwrap(),
            )
            .unwrap();
            fs::write(
                state.join("mission-id"),
                aster_node::format_node_id(mission.identity()),
            )
            .unwrap();
            let identity = aster_node::NodeIdentity::load_or_create(&state).unwrap();
            fs::write(state.join("carrier-id"), identity.id().to_string()).unwrap();
            if route_only && index == 0 {
                use aster_redb_store::{
                    EventSubscriptionKey, EventSubscriptionMode, EventSubscriptionSpec, Store,
                };
                let store = Store::open_numbered_for_mission(
                    state.join("mesh.redb"),
                    Default::default(),
                    Default::default(),
                    EventOperationLimits::DEFAULT,
                    mission.mission_authority_id(),
                )
                .unwrap();
                let client_id = EventClientId::new(b"relay-carry".to_vec()).unwrap();
                let recovery = store
                    .begin_event_publication_session(&client_id, 0, b"first-session")
                    .unwrap();
                store
                    .complete_event_publication_recovery(
                        &client_id,
                        recovery.session,
                        recovery.snapshot_revision,
                    )
                    .unwrap();
                store
                    .create_event_subscription_with_policy(
                        &EventClientContext {
                            client_id,
                            session: recovery.session,
                        },
                        &store.control_policy_snapshot().unwrap(),
                        &EventSubscriptionKey::new(b"carry".to_vec()).unwrap(),
                        EventSubscriptionSpec {
                            mode: EventSubscriptionMode::Carry,
                            topic: Topic::new("mesh.messages").unwrap(),
                            scope: Scope::new("demo/playground").unwrap(),
                            include_descendant_scopes: false,
                        },
                    )
                    .unwrap();
            }
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            fs::write(
                state.join("address"),
                socket.local_addr().unwrap().to_string(),
            )
            .unwrap();
        }
        fixture
    }

    fn child(&self, class: &str, phase: &str) -> Process {
        Process(
            Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "recovery_child", "--nocapture"])
                .env("ASTER_RECOVERY_ROOT", &self.0)
                .env("ASTER_RECOVERY_CLASS", class)
                .env("ASTER_RECOVERY_PHASE", phase)
                .spawn()
                .unwrap(),
        )
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn crash_pending(class: &str) {
    let fixture = Fixture::new(false);
    let mut origin = fixture.child(class, "origin");
    origin.pending(&fixture.0.join("origin.json"));
    let mut first = fixture.child(class, "pending");
    let before = first.pending(&fixture.0.join("pending.json"));
    assert_eq!(before["attempt"], 1);
    first.0.kill().unwrap();
    assert_eq!(first.wait().signal(), Some(9));
    origin.0.kill().unwrap();
    assert_eq!(origin.wait().signal(), Some(9));
    let mut observer = if matches!(class, "state" | "record") {
        let mut child = fixture.child(class, "observe");
        child.pending(&fixture.0.join("observer.json"));
        Some(child)
    } else {
        None
    };
    let mut restarted = fixture.child(class, "recover");
    assert!(restarted.wait().success());
    if let Some(child) = &mut observer {
        assert!(child.wait().success());
    }
    let mut verified = fixture.child(class, "verify-ack");
    assert!(verified.wait().success());
}

#[test]
fn blob_pending_sigkill_redelivers_and_accepts_precrash_token() {
    crash_pending("blob");
}

#[test]
fn event_pending_sigkill_redelivers_and_accepts_precrash_identity() {
    crash_pending("event");
}

#[test]
fn state_pending_peer_version_survives_sigkill_and_tombstone_propagates() {
    crash_pending("state");
}

#[test]
fn record_pending_peer_conflict_survives_sigkill_and_resolution_propagates() {
    crash_pending("record");
}

// Only explicitly spawned subprocesses execute this helper.
#[test]
#[ignore]
fn recovery_child() {
    let root = PathBuf::from(std::env::var_os("ASTER_RECOVERY_ROOT").expect("child root"));
    let phase = std::env::var("ASTER_RECOVERY_PHASE").unwrap();
    let class = std::env::var("ASTER_RECOVERY_CLASS").unwrap();
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            if class == "relay" {
                relay(&root, &phase).await;
                return;
            }
            if phase == "origin" || phase == "observe" {
                let node = open_node(&root, 1, &[0]).await;
                match class.as_str() {
                    "blob" => blob(&root, "origin", node.selected_blobs()).await,
                    "event" => event(&root, "origin", node.selected_events()).await,
                    "state" => state(&root, &phase, node.selected_state()).await,
                    "record" => record_origin(&root, &phase, &node).await,
                    _ => unreachable!(),
                }
                return;
            }
            let peers = if phase == "pending"
                || (phase == "recover" && matches!(class.as_str(), "state" | "record"))
            {
                if class == "record" {
                    vec![1, 2]
                } else {
                    vec![1]
                }
            } else {
                vec![]
            };
            let node = open_node(&root, 0, &peers).await;
            match class.as_str() {
                "blob" => blob(&root, &phase, node.selected_blobs()).await,
                "event" => event(&root, &phase, node.selected_events()).await,
                "state" => state(&root, &phase, node.selected_state()).await,
                "record" => record(&root, &phase, node.selected_records()).await,
                _ => unreachable!(),
            }
            node.shutdown().await.unwrap();
        });
}

async fn open_node(root: &Path, index: usize, peers: &[usize]) -> aster_node::RunningNode {
    let state = root.join(format!("mesh/node-{index}"));
    let mission =
        UnprotectedReferenceMission::load(state.join("mission.unprotected-reference.bundle"))
            .unwrap();
    let address = fs::read_to_string(state.join("address"))
        .unwrap()
        .parse()
        .unwrap();
    let mut config = NodeConfig::new(state, address, mission);
    config.sync_interval = Duration::from_millis(500);
    let selector = aster_node::SourceInterestSelector::new(
        Topic::new("mesh.messages").unwrap(),
        Scope::new("demo/playground").unwrap(),
        false,
    );
    config.mutable_interests =
        aster_node::MutableSourceInterests::new(vec![selector.clone()], vec![selector]);
    config.peers = peers
        .iter()
        .map(|index| {
            let path = root.join(format!("mesh/node-{index}"));
            aster_node::MissionExpectedPeer {
                carrier: aster_iroh::ExpectedPeer {
                    id: fs::read_to_string(path.join("carrier-id"))
                        .unwrap()
                        .parse()
                        .unwrap(),
                    address: fs::read_to_string(path.join("address"))
                        .unwrap()
                        .parse()
                        .unwrap(),
                },
                mission: aster_node::parse_node_id(
                    &fs::read_to_string(path.join("mission-id")).unwrap(),
                )
                .unwrap(),
            }
        })
        .collect();
    let node = start_node(config).await.unwrap();
    node.selected_blobs()
        .replace_blob_receive_interests(vec![BlobReceiveInterest::new(
            Topic::new("mesh.messages").unwrap(),
            Scope::new("demo/playground").unwrap(),
        )])
        .await
        .unwrap();
    node
}

fn handoff(root: &Path, name: &str, value: Value) {
    let temporary = root.join(format!("{name}.tmp"));
    fs::write(&temporary, serde_json::to_vec(&value).unwrap()).unwrap();
    fs::File::open(&temporary).unwrap().sync_all().unwrap();
    fs::rename(temporary, root.join(format!("{name}.json"))).unwrap();
}

async fn save_pending(root: &Path, value: Value) {
    fs::write(
        root.join("pending.tmp"),
        serde_json::to_vec(&value).unwrap(),
    )
    .unwrap();
    fs::File::open(root.join("pending.tmp"))
        .unwrap()
        .sync_all()
        .unwrap();
    fs::rename(root.join("pending.tmp"), root.join("pending.json")).unwrap();
    fs::File::open(root).unwrap().sync_all().unwrap();
    // Parent kills this process only after reading the complete committed delivery.
    tokio::time::sleep(DEADLINE).await;
    panic!("parent did not kill the pending child before its deadline");
}

#[test]
fn route_only_relay_restart_expires_and_evicts_before_forwarding() {
    let fixture = Fixture::new(true);
    let mut origin = fixture.child("relay", "origin");
    let published = origin.pending(&fixture.0.join("origin.json"));
    let mut relay = fixture.child("relay", "pending");
    relay.pending(&fixture.0.join("pending.json"));
    relay.0.kill().unwrap();
    assert_eq!(relay.wait().signal(), Some(9));
    origin.0.kill().unwrap();
    assert_eq!(origin.wait().signal(), Some(9));
    let path = fixture.0.join("mesh/node-0");

    // Real elapsed time while the relay is dead; no injected clock.
    thread::sleep(Duration::from_secs(16));
    let mut expired = fixture.child("relay", "expire");
    assert!(expired.wait().success());
    let receipt = aster_node::inspect_store(&path).unwrap();
    assert_eq!(receipt.route_cached_events, 3);
    assert_eq!(receipt.events, 0);
    {
        use aster_redb_store::{CustodyPressureDemand, CustodyQuota, CustodyUsage, Store};
        let mission =
            UnprotectedReferenceMission::load(path.join("mission.unprotected-reference.bundle"))
                .unwrap();
        let store = Store::open_for_mission(path.join("mesh.redb"), mission.mission_authority_id())
            .unwrap();
        let ids = store.route_cache_inventory().unwrap();
        assert_eq!(ids.len(), 3);
        let retained: Vec<_> = ids
            .iter()
            .map(|id| {
                store
                    .get_route_cached_event(*id)
                    .unwrap()
                    .unwrap()
                    .semantic_claim
                    .as_bytes()
                    .to_vec()
            })
            .collect();
        let expired_id: Vec<u8> = serde_json::from_value(published["ids"][0].clone()).unwrap();
        assert!(!retained.contains(&expired_id));
        let policy = store
            .set_custody_quota(CustodyQuota::global(3, 1_000_000).unwrap())
            .unwrap();
        let report = store
            .collect_custody_pressure(
                None,
                CustodyPressureDemand {
                    usage: CustodyUsage { items: 1, bytes: 1 },
                    priority: Priority::Flash,
                },
                None,
                policy,
                32,
            )
            .unwrap();
        assert_eq!(report.retired.len(), 1);
        let ids = store.route_cache_inventory().unwrap();
        assert_eq!(ids.len(), 2);
        let mut retained: Vec<_> = ids
            .iter()
            .map(|id| {
                store
                    .get_route_cached_event(*id)
                    .unwrap()
                    .unwrap()
                    .semantic_claim
                    .as_bytes()
                    .to_vec()
            })
            .collect();
        retained.sort();
        let mut expected: Vec<Vec<u8>> =
            serde_json::from_value(json!([published["ids"][2], published["ids"][3]])).unwrap();
        expected.sort();
        assert_eq!(retained, expected);
    }
    let mut forwarding = fixture.child("relay", "forward");
    forwarding.pending(&fixture.0.join("forward.json"));
    let mut destination = fixture.child("relay", "destination");
    assert!(destination.wait().success());
}

async fn relay(root: &Path, phase: &str) {
    use aster_node::publication_journal::{Backend, Intent, Journal};
    if phase == "origin" {
        let node = open_node(root, 1, &[0]).await;
        let events = node.selected_events();
        let path = root.join("origin.journal");
        Journal::initialize(&path, b"relay-source").unwrap();
        let mut journal = Journal::open(&path, b"relay-source").unwrap();
        let mut backend = Backend::Live(&events);
        journal.recover(&mut backend).await.unwrap();
        let mut ids = Vec::new();
        for (index, priority) in [
            Priority::Flash,
            Priority::Routine,
            Priority::Priority,
            Priority::Immediate,
        ]
        .into_iter()
        .enumerate()
        {
            let result = journal
                .publish_metadata(
                    &mut backend,
                    Intent {
                        predecessor: None,
                        topic: "mesh.messages".into(),
                        scope: "demo/playground".into(),
                        priority: priority as u8,
                        logical_key: vec![u8::try_from(index).unwrap()],
                        payload: vec![u8::try_from(index).unwrap(); 31],
                        tombstone: false,
                        ttl_ms: if index == 0 { Some(15_000) } else { None },
                    },
                )
                .await
                .unwrap();
            journal.acknowledge(&mut backend).await.unwrap();
            ids.push(result.id.as_bytes().to_vec());
        }
        handoff(root, "origin", json!({"ids": ids}));
        tokio::time::sleep(DEADLINE).await;
        return;
    }
    let (index, peers) = match phase {
        "pending" => (0, vec![1]),
        "expire" => (0, vec![]),
        "forward" => (0, vec![2]),
        "destination" => (2, vec![0]),
        _ => unreachable!(),
    };
    let node = open_node(root, index, &peers).await;
    let events = node.selected_events();
    if phase == "forward" {
        handoff(root, "forward", json!(true));
        tokio::time::sleep(DEADLINE).await;
    } else if phase == "destination" {
        let path = root.join("destination.journal");
        Journal::initialize(&path, b"destination").unwrap();
        let mut journal = Journal::open(&path, b"destination").unwrap();
        journal.recover(&mut Backend::Live(&events)).await.unwrap();
        events
            .subscribe(EventSubscriptionRequest {
                client: journal.client_context().unwrap(),
                operation_key: b"receive".to_vec(),
                topic: Topic::new("mesh.messages").unwrap(),
                scope: Scope::new("demo/playground").unwrap(),
                include_descendant_scopes: false,
            })
            .await
            .unwrap();
        let published: Value =
            serde_json::from_slice(&fs::read(root.join("origin.json")).unwrap()).unwrap();
        tokio::time::timeout(DEADLINE, async {
            loop {
                let page = events.query(EventQuery::default()).await.unwrap();
                if page.items.len() == 2 {
                    let mut seen = Vec::new();
                    for item in page.items {
                        let index = item.logical_key[0];
                        assert!(matches!(index, 2 | 3));
                        assert_eq!(
                            json!(item.id.as_bytes().to_vec()),
                            published["ids"][usize::from(index)]
                        );
                        assert_eq!(item.payload, vec![index; 31]);
                        assert_eq!(
                            item.priority,
                            if index == 2 {
                                Priority::Priority
                            } else {
                                Priority::Immediate
                            }
                        );
                        seen.push(index);
                    }
                    seen.sort();
                    assert_eq!(seen, vec![2, 3]);
                    break;
                }
                assert!(page.items.len() < 2);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    } else {
        let expected = if phase == "pending" { 4 } else { 3 };
        tokio::time::timeout(DEADLINE, async {
            loop {
                if events.status().await.unwrap().store_usage.items == expected {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        if phase == "pending" {
            save_pending(root, json!(true)).await;
        }
    }
    node.shutdown().await.unwrap();
}

fn settled<T>(result: Result<T, ApplicationError>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error)
            if matches!(
                error.kind(),
                ApplicationErrorKind::Conflict | ApplicationErrorKind::PolicyUnsettled
            ) =>
        {
            None
        }
        Err(error) => panic!("{error:?}"),
    }
}

fn before(root: &Path) -> Value {
    serde_json::from_slice(&fs::read(root.join("pending.json")).unwrap()).unwrap()
}

async fn propagation(root: &Path) {
    tokio::time::timeout(DEADLINE, async {
        while !root.join("propagated.json").exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}

async fn state(root: &Path, phase: &str, states: SelectedStateHandle) {
    let topic = Topic::new("mesh.messages").unwrap();
    let scope = Scope::new("demo/playground").unwrap();
    let query = StateQuery {
        topic: topic.clone(),
        scope: scope.clone(),
        logical_key: b"version".to_vec(),
        include_recoverable_versions: false,
    };
    if phase == "origin" || phase == "observe" {
        if phase == "origin" {
            let published = states
                .publish(StatePublishRequest {
                    operation_key: b"initial".to_vec(),
                    topic,
                    scope,
                    priority: Priority::Priority,
                    logical_key: b"version".to_vec(),
                    payload: PAYLOAD.to_vec(),
                    tombstone: false,
                })
                .await
                .unwrap();
            handoff(
                root,
                "origin",
                json!({"id": published.id.as_bytes().to_vec()}),
            );
            tokio::time::sleep(DEADLINE).await;
            return;
        } else {
            handoff(root, "observer", json!(true));
        }
        tokio::time::timeout(DEADLINE, async {
            loop {
                if let Some(item) =
                    settled(states.query(query.clone()).await).and_then(|p| p.current)
                    && item.tombstone
                    && root.join("successor.json").exists()
                {
                    let expected: Value =
                        serde_json::from_slice(&fs::read(root.join("successor.json")).unwrap())
                            .unwrap();
                    assert_eq!(json!(item.id.as_bytes().to_vec()), expected["id"]);
                    assert!(item.payload.is_empty());
                    handoff(root, "propagated", json!(true));
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        return;
    }
    let sub = states
        .subscribe(StateSubscriptionRequest {
            operation_key: b"consumer".to_vec(),
            topic: topic.clone(),
            scope: scope.clone(),
            include_descendant_scopes: false,
        })
        .await
        .unwrap();
    let poll = StatePollRequest {
        subscription: sub.id,
        delivery_limit: 8,
        scan_limit: 32,
    };
    if phase == "verify-ack" {
        assert!(!sub.inserted);
        assert!(states.poll(poll).await.unwrap().deliveries.is_empty());
        assert!(
            states
                .query(query)
                .await
                .unwrap()
                .current
                .unwrap()
                .tombstone
        );
        return;
    }
    let page = tokio::time::timeout(DEADLINE, async {
        loop {
            let page = states.poll(poll).await.unwrap();
            if !page.deliveries.is_empty() {
                break page;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(page.deliveries.len(), 1);
    let delivery = &page.deliveries[0];
    assert_eq!(delivery.state.payload, PAYLOAD);
    assert!(!delivery.state.tombstone);
    if phase == "pending" {
        let origin: Value =
            serde_json::from_slice(&fs::read(root.join("origin.json")).unwrap()).unwrap();
        assert_eq!(json!(delivery.state.id.as_bytes().to_vec()), origin["id"]);
        save_pending(root, json!({"attempt": delivery.attempt, "id": delivery.state.id.as_bytes().to_vec(), "token": delivery.token.as_bytes().to_vec()})).await;
    } else {
        assert!(!sub.inserted);
        assert_eq!(delivery.attempt, 2);
        let old = before(root);
        assert_eq!(json!(delivery.state.id.as_bytes().to_vec()), old["id"]);
        let bytes: Vec<u8> = serde_json::from_value(old["token"].clone()).unwrap();
        states
            .acknowledge(
                sub.id,
                delivery.state.id,
                StateDeliveryToken::from_bytes(bytes.try_into().unwrap()).unwrap(),
            )
            .await
            .unwrap();
        assert!(states.poll(poll).await.unwrap().deliveries.is_empty());
        let published = states
            .publish(StatePublishRequest {
                operation_key: b"tombstone".to_vec(),
                topic,
                scope,
                priority: Priority::Priority,
                logical_key: b"version".to_vec(),
                payload: vec![],
                tombstone: true,
            })
            .await
            .unwrap();
        handoff(
            root,
            "successor",
            json!({"id": published.id.as_bytes().to_vec()}),
        );
        let page = states.poll(poll).await.unwrap();
        assert_eq!(page.deliveries.len(), 1);
        let successor = &page.deliveries[0];
        assert_eq!(successor.state.id, published.id);
        assert!(successor.state.tombstone);
        states
            .acknowledge(sub.id, successor.state.id, successor.token)
            .await
            .unwrap();
        propagation(root).await;
    }
}

fn record_query() -> RecordQuery {
    RecordQuery {
        topic: Topic::new("mesh.messages").unwrap(),
        scope: Scope::new("demo/playground").unwrap(),
        logical_key: b"conflict".to_vec(),
        include_superseded_versions: false,
    }
}

async fn record_origin(root: &Path, phase: &str, first: &aster_node::RunningNode) {
    let second = open_node(root, 2, &[0]).await;
    if phase == "origin" {
        let mut ids = Vec::new();
        for (node, payload) in [(first, b"left".as_slice()), (&second, b"right".as_slice())] {
            let result = node
                .selected_records()
                .publish(RecordPublishRequest {
                    operation_key: b"initial".to_vec(),
                    topic: Topic::new("mesh.messages").unwrap(),
                    scope: Scope::new("demo/playground").unwrap(),
                    priority: Priority::Priority,
                    logical_key: b"conflict".to_vec(),
                    payload: payload.to_vec(),
                    tombstone: false,
                })
                .await
                .unwrap();
            ids.push(result.id.as_bytes().to_vec());
        }
        handoff(root, "origin", json!({"ids": ids}));
        tokio::time::sleep(DEADLINE).await;
        return;
    } else {
        handoff(root, "observer", json!(true));
    }
    tokio::time::timeout(DEADLINE, async {
        loop {
            let a = settled(first.selected_records().query(record_query()).await)
                .and_then(|p| p.current);
            let b = settled(second.selected_records().query(record_query()).await)
                .and_then(|p| p.current);
            if let (Some(a), Some(b)) = (a, b)
                && a.payload == PAYLOAD
                && b.payload == PAYLOAD
                && root.join("successor.json").exists()
            {
                let expected: Value =
                    serde_json::from_slice(&fs::read(root.join("successor.json")).unwrap())
                        .unwrap();
                assert_eq!(json!(a.id.as_bytes().to_vec()), expected["id"]);
                assert_eq!(a.id, b.id);
                handoff(root, "propagated", json!(true));
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    second.shutdown().await.unwrap();
}

async fn record(root: &Path, phase: &str, records: SelectedRecordHandle) {
    let sub = records
        .subscribe(RecordSubscriptionRequest {
            operation_key: b"consumer".to_vec(),
            topic: Topic::new("mesh.messages").unwrap(),
            scope: Scope::new("demo/playground").unwrap(),
            include_descendant_scopes: false,
        })
        .await
        .unwrap();
    let poll = RecordPollRequest {
        subscription: sub.id,
        delivery_limit: 8,
        scan_limit: 32,
    };
    if phase == "verify-ack" {
        assert!(!sub.inserted);
        assert!(records.poll(poll).await.unwrap().deliveries.is_empty());
        let projection = records.query(record_query()).await.unwrap();
        assert!(projection.conflict.is_none());
        assert_eq!(projection.current.unwrap().payload, PAYLOAD);
        return;
    }
    // Do not poll a partial projection: commit the complete two-writer conflict.
    tokio::time::timeout(DEADLINE, async {
        loop {
            if let Some(projection) = settled(records.query(record_query()).await)
                && projection.conflict.is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let page = records.poll(poll).await.unwrap();
    assert_eq!(page.deliveries.len(), 1);
    let delivery = &page.deliveries[0];
    let mut ids: Vec<_> = delivery
        .projection
        .conflict
        .as_ref()
        .unwrap()
        .siblings
        .iter()
        .map(|id| id.as_bytes().to_vec())
        .collect();
    ids.sort();
    let mut payloads: Vec<_> = delivery
        .projection
        .concurrent
        .iter()
        .map(|item| item.payload.clone())
        .collect();
    if let Some(item) = &delivery.projection.current {
        payloads.push(item.payload.clone());
    }
    payloads.sort();
    assert_eq!(payloads, vec![b"left".to_vec(), b"right".to_vec()]);
    if phase == "pending" {
        let origin: Value =
            serde_json::from_slice(&fs::read(root.join("origin.json")).unwrap()).unwrap();
        let mut expected: Vec<Vec<u8>> = serde_json::from_value(origin["ids"].clone()).unwrap();
        expected.sort();
        assert_eq!(ids, expected);
        save_pending(root, json!({"attempt": delivery.attempt, "projection": delivery.projection_id.as_bytes().to_vec(), "ids": ids, "token": delivery.token.as_bytes().to_vec()})).await;
    } else {
        assert!(!sub.inserted);
        assert_eq!(delivery.attempt, 2);
        let old = before(root);
        assert_eq!(json!(ids), old["ids"]);
        assert_eq!(
            json!(delivery.projection_id.as_bytes().to_vec()),
            old["projection"]
        );
        let bytes: Vec<u8> = serde_json::from_value(old["token"].clone()).unwrap();
        records
            .acknowledge(
                sub.id,
                delivery.projection_id,
                RecordDeliveryToken::from_bytes(bytes.try_into().unwrap()).unwrap(),
            )
            .await
            .unwrap();
        assert!(records.poll(poll).await.unwrap().deliveries.is_empty());
        let fresh = records.query(record_query()).await.unwrap();
        let result = records
            .resolve(RecordResolveRequest {
                operation_key: b"resolution".to_vec(),
                resolution_guard: fresh.conflict.unwrap().resolution_guard,
                priority: Priority::Priority,
                payload: PAYLOAD.to_vec(),
                tombstone: false,
            })
            .await
            .unwrap();
        handoff(
            root,
            "successor",
            json!({"id": result.id.as_bytes().to_vec()}),
        );
        let page = records.poll(poll).await.unwrap();
        assert_eq!(page.deliveries.len(), 1);
        let successor = &page.deliveries[0];
        assert!(successor.projection.conflict.is_none());
        assert_eq!(successor.projection.current.as_ref().unwrap().id, result.id);
        records
            .acknowledge(sub.id, successor.projection_id, successor.token)
            .await
            .unwrap();
        propagation(root).await;
    }
}

async fn blob(root: &Path, phase: &str, blobs: SelectedBlobHandle) {
    let topic = Topic::new("mesh.messages").unwrap();
    let scope = Scope::new("demo/playground").unwrap();
    let subscription = blobs
        .subscribe(BlobSubscriptionRequest {
            operation_key: b"recovery-consumer".to_vec(),
            topic: topic.clone(),
            scope: scope.clone(),
            include_descendant_scopes: false,
        })
        .await
        .unwrap();
    let poll = BlobPollRequest {
        subscription: subscription.id,
        delivery_limit: 8,
        scan_limit: 32,
    };
    if phase == "origin" {
        let input = root.join("input");
        fs::write(&input, PAYLOAD).unwrap();
        let published = blobs
            .publish(
                BlobPublishRequest {
                    operation_key: b"recovery-publication".to_vec(),
                    topic: topic.clone(),
                    scope: scope.clone(),
                    priority: Priority::Priority,
                    media_type: None,
                    schema_id: Vec::new(),
                },
                fs::File::open(input).unwrap(),
            )
            .await
            .unwrap();
        handoff(
            root,
            "origin",
            json!({"id": published.id.as_bytes().to_vec()}),
        );
        tokio::time::sleep(DEADLINE).await;
    } else if phase == "pending" {
        let page = tokio::time::timeout(DEADLINE, async {
            loop {
                let page = blobs.poll(poll).await.unwrap();
                if !page.deliveries.is_empty() {
                    break page;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(page.deliveries.len(), 1);
        let BlobDeliveryItem::Content(delivery) = &page.deliveries[0] else {
            panic!("expected content")
        };
        let origin: Value =
            serde_json::from_slice(&fs::read(root.join("origin.json")).unwrap()).unwrap();
        assert_eq!(json!(delivery.id.as_bytes().to_vec()), origin["id"]);
        save_pending(root, json!({"attempt": delivery.attempt, "id": delivery.id.as_bytes().to_vec(), "publication": delivery.publication.as_bytes().to_vec(), "token": delivery.token.as_bytes().to_vec()})).await;
    } else {
        assert!(!subscription.inserted);
        if phase == "verify-ack" {
            assert!(blobs.poll(poll).await.unwrap().deliveries.is_empty());
            return;
        }
        let before: Value =
            serde_json::from_slice(&fs::read(root.join("pending.json")).unwrap()).unwrap();
        let page = blobs.poll(poll).await.unwrap();
        assert_eq!(page.deliveries.len(), 1);
        let BlobDeliveryItem::Content(delivery) = &page.deliveries[0] else {
            panic!("expected content")
        };
        assert_eq!(delivery.attempt, 2);
        assert_eq!(json!(delivery.id.as_bytes().to_vec()), before["id"]);
        assert_eq!(
            json!(delivery.publication.as_bytes().to_vec()),
            before["publication"]
        );
        let token: Vec<u8> = serde_json::from_value(before["token"].clone()).unwrap();
        let token = BlobDeliveryToken::from_bytes(token.try_into().unwrap()).unwrap();
        let read = blobs
            .read_page(BlobReadPageRequest {
                blob: BlobReadRequest {
                    id: delivery.id,
                    topic,
                    scope,
                },
                offset: 0,
                max_bytes: 1024,
            })
            .await
            .unwrap();
        assert!(read.complete);
        assert_eq!(read.as_bytes(), PAYLOAD);
        blobs
            .acknowledge(subscription.id, delivery.publication, token)
            .await
            .unwrap();
        assert!(blobs.poll(poll).await.unwrap().deliveries.is_empty());
    }
}

async fn event(root: &Path, phase: &str, events: SelectedEventHandle) {
    use aster_node::publication_journal::{Backend, Intent, Journal};
    let path = root.join(if phase == "origin" {
        "origin.journal"
    } else {
        "receiver.journal"
    });
    if phase == "pending" || phase == "origin" {
        Journal::initialize(&path, b"recovery-client").unwrap();
    }
    let mut journal = Journal::open(&path, b"recovery-client").unwrap();
    let mut backend = Backend::Live(&events);
    journal.recover(&mut backend).await.unwrap();
    let topic = Topic::new("mesh.messages").unwrap();
    let scope = Scope::new("demo/playground").unwrap();
    let subscription = events
        .subscribe(EventSubscriptionRequest {
            client: journal.client_context().unwrap(),
            operation_key: b"recovery-consumer".to_vec(),
            topic,
            scope,
            include_descendant_scopes: false,
        })
        .await
        .unwrap();
    let poll = EventPollRequest {
        client: journal.client_context().unwrap(),
        subscription: subscription.id,
        delivery_limit: 8,
        scan_limit: 32,
    };
    if phase == "origin" {
        let published = journal
            .publish_metadata(
                &mut backend,
                Intent {
                    predecessor: None,
                    topic: "mesh.messages".into(),
                    scope: "demo/playground".into(),
                    priority: Priority::Priority as u8,
                    logical_key: b"recovery".to_vec(),
                    payload: PAYLOAD.to_vec(),
                    tombstone: false,
                    ttl_ms: None,
                },
            )
            .await
            .unwrap();
        journal.acknowledge(&mut backend).await.unwrap();
        handoff(
            root,
            "origin",
            json!({"id": published.id.as_bytes().to_vec()}),
        );
        tokio::time::sleep(DEADLINE).await;
    } else if phase == "pending" {
        let page = tokio::time::timeout(DEADLINE, async {
            loop {
                let page = events.poll(poll.clone()).await.unwrap();
                if !page.deliveries.is_empty() {
                    break page;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(page.deliveries.len(), 1);
        let delivery = &page.deliveries[0];
        let origin: Value =
            serde_json::from_slice(&fs::read(root.join("origin.json")).unwrap()).unwrap();
        assert_eq!(json!(delivery.event.id.as_bytes().to_vec()), origin["id"]);
        assert_eq!(delivery.event.payload, PAYLOAD);
        save_pending(
            root,
            json!({"attempt": delivery.attempt, "id": delivery.event.id.as_bytes().to_vec()}),
        )
        .await;
    } else {
        assert!(!subscription.inserted);
        if phase == "verify-ack" {
            assert!(events.poll(poll).await.unwrap().deliveries.is_empty());
            return;
        }
        let before: Value =
            serde_json::from_slice(&fs::read(root.join("pending.json")).unwrap()).unwrap();
        let page = events.poll(poll.clone()).await.unwrap();
        assert_eq!(page.deliveries.len(), 1);
        let delivery = &page.deliveries[0];
        assert_eq!(delivery.attempt, 2);
        assert_eq!(json!(delivery.event.id.as_bytes().to_vec()), before["id"]);
        assert_eq!(delivery.event.payload, PAYLOAD);
        let id: Vec<u8> = serde_json::from_value(before["id"].clone()).unwrap();
        events
            .acknowledge(
                journal.client_context().unwrap(),
                subscription.id,
                EventId::from_bytes(id.try_into().unwrap()),
            )
            .await
            .unwrap();
        assert!(events.poll(poll).await.unwrap().deliveries.is_empty());
    }
}
