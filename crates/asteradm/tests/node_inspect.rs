use aster_redb_store::{EventClientId, EventClientLimits, Store, ZeroizationIntent};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "asteradm-inspect-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn inspect(state: &Path, json: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_asteradm"));
    command.args(["node", "inspect", "--state"]).arg(state);
    if json {
        command.arg("--json");
    }
    command.output().unwrap()
}

#[test]
fn inspect_reports_existing_store_without_changing_files() {
    let fixture = Fixture::new();
    let path = fixture.0.join("mesh.redb");
    let store = Store::open(&path).unwrap();
    store.apply([7; 32].into(), b"stored payload").unwrap();
    store
        .configure_event_client_limits(
            EventClientLimits::new(7, 11)
                .unwrap()
                .with_global_limits(101, 8192)
                .unwrap(),
        )
        .unwrap();
    let client = EventClientId::new(b"inspection-client".to_vec()).unwrap();
    let session = store
        .begin_event_publication_session(&client, 0, b"claim")
        .unwrap();
    store.retire_event_client(&client, session.session).unwrap();
    let capacity = store.event_client_capacity().unwrap();
    drop(store);
    let before = fs::read(&path).unwrap();
    let output = inspect(&fixture.0, true);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["opaque"]["items"], 1);
    assert_eq!(report["opaque"]["payload_bytes"], 14);
    assert_eq!(report["event_client_limits"]["max_clients"], 7);
    assert_eq!(report["event_client_limits"]["max_outstanding_results"], 11);
    assert_eq!(report["event_client_limits"]["max_records"], 101);
    assert_eq!(report["event_client_limits"]["max_logical_bytes"], 8192);
    assert_eq!(report["events"]["events"], 0);
    assert_eq!(report["states"]["states"], 0);
    assert_eq!(report["records"]["records"], 0);
    assert_eq!(report["blobs"]["publications"], 0);
    assert_eq!(report["event_clients"]["clients"], 1);
    assert_eq!(report["event_clients"]["retired_clients"], 1);
    assert_eq!(report["event_clients"]["outstanding_results"], 0);
    assert_eq!(
        report["event_clients"]["logical_bytes"],
        capacity.stats.logical_bytes
    );
    assert_eq!(report["controls"]["applied"], 0);
    assert_eq!(report["controls"]["pending"], 0);
    assert_eq!(report["blobs"]["pending_sources"], 0);
    assert_eq!(report["zeroization"], "live");
    let text = inspect(&fixture.0, false);
    assert!(
        text.status.success(),
        "{}",
        String::from_utf8_lossy(&text.stderr)
    );
    assert!(!text.stdout.is_empty());
    assert!(
        before == fs::read(&path).unwrap(),
        "inspection changed store bytes"
    );
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
}

fn failure(output: &Output) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}

#[test]
fn inspect_refuses_missing_empty_and_invalid_stores_without_writes() {
    let fixture = Fixture::new();
    let missing = fixture.0.join("missing");
    for json in [false, true] {
        failure(&inspect(&missing, json));
        assert!(!missing.exists());
        failure(&inspect(&fixture.0, json));
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 0);
    }
    let path = fixture.0.join("mesh.redb");
    for bytes in [b"".as_slice(), b"not a database".as_slice()] {
        fs::write(&path, bytes).unwrap();
        for json in [false, true] {
            failure(&inspect(&fixture.0, json));
            assert_eq!(fs::read(&path).unwrap(), bytes);
            assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
        }
    }
}

#[test]
fn inspect_refuses_a_live_writer_without_changing_its_store() {
    let fixture = Fixture::new();
    let path = fixture.0.join("mesh.redb");
    let store = Store::open(&path).unwrap();
    store.apply([3; 32].into(), b"existing").unwrap();
    let before = fs::read(&path).unwrap();
    for json in [false, true] {
        failure(&inspect(&fixture.0, json));
        assert!(before == fs::read(&path).unwrap());
    }
    drop(store);
}

#[test]
fn inspect_refuses_store_that_needs_recovery() {
    // A child exits without dropping redb, leaving its recovery flag set.
    const CHILD_STATE: &str = "ASTERADM_INSPECT_DIRTY_FIXTURE";
    if let Some(state) = std::env::var_os(CHILD_STATE) {
        let store = Store::open(PathBuf::from(state).join("mesh.redb")).unwrap();
        store
            .apply([4; 32].into(), b"committed before exit")
            .unwrap();
        std::process::exit(0);
    }
    let fixture = Fixture::new();
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "inspect_refuses_store_that_needs_recovery"])
        .env(CHILD_STATE, &fixture.0)
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stderr)
    );
    let path = fixture.0.join("mesh.redb");
    let error = Store::inspect_existing(&path).unwrap_err();
    assert!(error.is_read_only_repair_required());
    let before = fs::read(&path).unwrap();
    for json in [false, true] {
        failure(&inspect(&fixture.0, json));
        assert!(
            before == fs::read(&path).unwrap(),
            "inspection repaired the store"
        );
    }
}

#[test]
fn inspect_reports_terminal_zeroization_without_advancing_cleanup() {
    let fixture = Fixture::new();
    let path = fixture.0.join("mesh.redb");
    let mut store = Store::open_for_mission(&path, [9; 32].into()).unwrap();
    store
        .begin_zeroization(&ZeroizationIntent::new(b"test mission", b"test identity").unwrap())
        .unwrap();
    drop(store);
    for phase in [
        "cleanup-pending",
        "mission-destroyed",
        "identity-destroyed",
        "complete",
    ] {
        let before = fs::read(&path).unwrap();
        let output = inspect(&fixture.0, true);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["zeroization"], phase);
        assert!(before == fs::read(&path).unwrap());
        let mut cleanup = Store::open_for_zeroization(&path).unwrap();
        match phase {
            "cleanup-pending" => {
                cleanup.mark_mission_destroyed().unwrap();
            }
            "mission-destroyed" => {
                cleanup.mark_identity_destroyed().unwrap();
            }
            "identity-destroyed" => {
                cleanup.finalize_zeroization().unwrap();
            }
            _ => {}
        }
    }
}
