#![cfg(unix)]

use std::{
    env, fs,
    net::SocketAddr,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{self, Command, ExitStatus},
    thread,
    time::{Duration, Instant},
};

use aster_mesh::{ProvisioningAccess, ReferenceProvisioner};
use aster_node::{
    NodeApplication, NodeConfig,
    application::{
        EventAcknowledgement, EventPollRequest, EventSubscriptionRequest, Priority, Scope, Topic,
    },
    mission::UnprotectedReferenceMission,
    publication_journal::{Backend, Intent, Journal},
    start_node,
};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata};

#[path = "../examples/support/event_inbox.rs"]
mod event_inbox;

const CLIENT: &[u8] = b"test.event-inbox.v1";
const PAYLOAD: &[u8] = b"commit this message before acknowledging";
const INBOX_COMMITTED_EXIT: i32 = 86;

struct TestRoot(PathBuf);

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_worker(root: &Path, phase: &str) -> ExitStatus {
    let mut child = Command::new(env::current_exe().expect("test executable"))
        .args(["--exact", "event_delivery_worker", "--nocapture"])
        .env("ASTER_EVENT_INBOX_TEST_ROOT", root)
        .env("ASTER_EVENT_INBOX_TEST_PHASE", phase)
        .spawn()
        .expect("start Event delivery worker");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait().expect("wait for Event delivery worker") {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait().expect("reap timed-out Event delivery worker");
            panic!("Event delivery worker timed out in phase {phase}");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn committed_inbox_result_is_reused_after_interrupted_acknowledgment() {
    let mut nonce = [0; 8];
    getrandom::fill(&mut nonce).expect("temporary directory nonce");
    let root = env::temp_dir()
        .canonicalize()
        .expect("temporary directory")
        .join(format!(
            "aster-event-inbox-{:016x}",
            u64::from_ne_bytes(nonce)
        ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .expect("test directory");
    let root = TestRoot(root);
    let access = ProvisioningAccess::member(
        Scope::new("test/event-inbox").unwrap(),
        vec![1],
        vec![Topic::new("inbox").unwrap()],
    )
    .expect("provision inbox topic access");
    let bundle = ReferenceProvisioner::from_seed([0x42; 32])
        .unwrap()
        .issue_node(1, &[access])
        .unwrap()
        .to_bytes()
        .unwrap();
    UnprotectedReferenceMission::persist(root.0.join("mission.bundle"), bundle)
        .expect("persist worker mission");

    let interrupted = run_worker(&root.0, "commit");
    assert_eq!(
        interrupted.code(),
        Some(INBOX_COMMITTED_EXIT),
        "{interrupted}"
    );
    let recovered = run_worker(&root.0, "resume");
    assert!(
        recovered.success(),
        "restart worker exited with {recovered}"
    );
}

#[tokio::test]
async fn event_delivery_worker() {
    let Some(root) = env::var_os("ASTER_EVENT_INBOX_TEST_ROOT").map(PathBuf::from) else {
        return;
    };
    let first_run = match env::var("ASTER_EVENT_INBOX_TEST_PHASE").as_deref() {
        Ok("commit") => true,
        Ok("resume") => false,
        phase => panic!("unknown worker phase {phase:?}"),
    };
    let journal_path = root.join("publication.redb");
    let inbox_path = root.join("inbox.redb");
    let inbox = if first_run {
        Journal::initialize(&journal_path, CLIENT).expect("initialize publisher journal");
        Database::create(inbox_path).expect("create inbox")
    } else {
        Database::open(inbox_path).expect("reopen committed inbox")
    };
    let mut journal = Journal::open(&journal_path, CLIENT).expect("open publisher journal");
    let running = start_node(NodeConfig {
        state: root.join("node"),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: UnprotectedReferenceMission::load(root.join("mission.bundle")).unwrap(),
        peers: Vec::new(),
        mutable_interests: Default::default(),
        sync_interval: Duration::from_millis(250),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start local Event node");
    let events = running.selected_events();
    let mut backend = Backend::Live(&events);
    journal
        .recover(&mut backend)
        .await
        .expect("recover journal");
    let scope = Scope::new("test/event-inbox").unwrap();
    let topic = Topic::new("inbox").unwrap();
    let client = journal.client_context().unwrap();
    let subscription = events
        .subscribe(EventSubscriptionRequest {
            client: client.clone(),
            operation_key: b"test.event-inbox/receive".to_vec(),
            topic: topic.clone(),
            scope: scope.clone(),
            include_descendant_scopes: false,
        })
        .await
        .expect("subscribe to inbox topic");
    assert_eq!(subscription.inserted, first_run);
    let published = if first_run {
        let publication = journal
            .publish_metadata(
                &mut backend,
                Intent {
                    predecessor: None,
                    topic: topic.as_str().into(),
                    scope: scope.as_str().into(),
                    priority: Priority::Priority as u8,
                    logical_key: b"message".to_vec(),
                    payload: PAYLOAD.to_vec(),
                    tombstone: false,
                    ttl_ms: None,
                },
            )
            .await
            .expect("publish inbox message");
        journal
            .acknowledge(&mut backend)
            .await
            .expect("settle publication receipt");
        Some(publication.id)
    } else {
        None
    };

    let request = EventPollRequest {
        client: client.clone(),
        subscription: subscription.id,
        delivery_limit: 1,
        scan_limit: 8,
    };
    let page = events
        .poll(request.clone())
        .await
        .expect("poll inbox delivery");
    let [delivery] = page.deliveries.as_slice() else {
        panic!(
            "expected exactly one inbox delivery, got {:?}",
            page.deliveries
        );
    };
    assert_eq!(delivery.event.payload, PAYLOAD);
    let imported =
        event_inbox::import_into_inbox(&inbox, &delivery.event).expect("import inbox delivery");
    if let Some(published) = published {
        assert_eq!(delivery.event.id, published);
        assert_eq!(delivery.attempt, 1);
        assert!(imported);
        // Exit without dropping the runtime or acknowledging the delivery.
        process::exit(INBOX_COMMITTED_EXIT);
    }

    assert_eq!(delivery.attempt, 2);
    assert!(!imported, "the same event ID must already be committed");
    let read = inbox.begin_read().expect("read committed inbox");
    let messages = read
        .open_table(event_inbox::INBOX)
        .expect("open inbox table");
    assert_eq!(messages.len().unwrap(), 1);
    let message = messages
        .get(delivery.event.id.as_bytes().as_slice())
        .unwrap()
        .unwrap();
    assert_eq!(message.value(), PAYLOAD);
    assert_eq!(
        events
            .acknowledge(client, subscription.id, delivery.event.id)
            .await
            .expect("acknowledge redelivery"),
        EventAcknowledgement::Acknowledged,
    );
    assert!(
        events
            .poll(request)
            .await
            .expect("poll after acknowledgment")
            .deliveries
            .is_empty()
    );
    running.shutdown().await.expect("shut down recovered node");
}
