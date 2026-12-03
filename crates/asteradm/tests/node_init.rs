use std::os::unix::fs::PermissionsExt;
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
            "asteradm-init-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn state(&self) -> PathBuf {
        self.0.join("node")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn init(path: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .args(["node", "init", "--state"])
        .arg(path)
        .output()
        .unwrap()
}
fn success(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn snapshot(state: &Path) -> Vec<Vec<u8>> {
    ["identity.key", "api-token", "identity.key.pub"]
        .iter()
        .map(|name| fs::read(state.join(name)).unwrap())
        .collect()
}
fn failure(output: &Output) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}

#[test]
fn repeat_conflicts_without_changing_files() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let first = init(&state);
    success(&first);
    let before = snapshot(&state);
    let second = init(&state);
    failure(&second);
    assert!(before == snapshot(&state), "rerun changed files");
}

#[test]
fn existing_empty_directory_allows_generation() {
    let fixture = Fixture::new();
    let state = fixture.state();
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
    success(&init(&state));
    assert_eq!(snapshot(&state).len(), 3);
    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o755
    );
}

#[test]
fn existing_directory_under_execute_only_parent_allows_generation() {
    let fixture = Fixture::new();
    let state = fixture.state();
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o111)).unwrap();
    match fs::read_dir(&fixture.0) {
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied),
        Ok(_) => {
            eprintln!("skipping permission check: process can read execute-only directories");
            return;
        }
    }
    fs::write(state.join("notes"), b"keep").unwrap();

    success(&init(&state));

    assert_eq!(snapshot(&state).len(), 3);
    assert!(fs::read(state.join("notes")).unwrap() == b"keep");
    assert_eq!(
        fs::metadata(&fixture.0).unwrap().permissions().mode() & 0o777,
        0o111
    );
    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[test]
fn force_replaces_node_files_and_preserves_unrelated_files() {
    let fixture = Fixture::new();
    let state = fixture.state();
    fs::create_dir(&state).unwrap();
    fs::create_dir(state.join("backups")).unwrap();
    fs::create_dir(state.join("empty")).unwrap();
    let extras = [
        ("store.redb", b"database stand-in\0\xff".as_slice()),
        ("mission.bundle", b"bundle stand-in".as_slice()),
        ("agent.json", b"existing config\n".as_slice()),
        ("backups/notes", b"keep these notes\n".as_slice()),
    ];
    for (name, bytes) in extras {
        fs::write(state.join(name), bytes).unwrap();
    }
    success(&init(&state));
    let before = snapshot(&state);
    failure(&init(&state));
    assert!(before == snapshot(&state));
    for (name, bytes) in extras {
        assert!(fs::read(state.join(name)).unwrap() == bytes);
    }
    let output = Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .args(["node", "init", "--force", "--state"])
        .arg(&state)
        .output()
        .unwrap();
    success(&output);
    let after = snapshot(&state);
    assert!(before[0] != after[0]);
    assert!(before[1] != after[1]);
    let identity = aster_node::NodeIdentity::load_existing(&state).unwrap();
    assert_eq!(
        fs::read_to_string(state.join("identity.key.pub")).unwrap(),
        format!("{}\n", identity.id())
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains(&identity.id().to_string()));
    for name in ["identity.key", "identity.key.pub", "api-token"] {
        assert!(text.contains(state.join(name).to_str().unwrap()));
    }
    aster_agent::ClientToken::load(state.join("api-token")).unwrap();
    for name in ["identity.key", "api-token", "identity.key.pub"] {
        assert_eq!(
            fs::metadata(state.join(name)).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    for (name, bytes) in extras {
        assert!(fs::read(state.join(name)).unwrap() == bytes);
    }
    assert!(state.join("empty").is_dir());
    assert_eq!(fs::read_dir(&state).unwrap().count(), 8);
}

#[test]
fn json_reports_paths_and_actual_file_actions() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_asteradm"))
            .current_dir(&fixture.0)
            .args(args)
            .args(["--state", "node"])
            .output()
            .unwrap()
    };
    let first = run(&["--json", "node", "init"]);
    success(&first);
    assert!(first.stderr.is_empty());
    let result: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(
        result,
        serde_json::json!({
            "state": state,
            "public_key_file": state.join("identity.key.pub"),
            "files": {
                "identity.key": "created", "identity.key.pub": "created",
                "api-token": "created"
            }
        })
    );
    let public_key = fs::read_to_string(state.join("identity.key.pub")).unwrap();
    assert!(
        !String::from_utf8(first.stdout)
            .unwrap()
            .contains(public_key.trim())
    );
    let before = snapshot(&state);
    failure(&run(&["node", "init", "--json"]));
    assert!(before == snapshot(&state));

    fs::remove_file(state.join("api-token")).unwrap();
    fs::remove_file(state.join("identity.key.pub")).unwrap();
    let forced = run(&["node", "init", "--json", "--force"]);
    success(&forced);
    assert!(forced.stderr.is_empty());
    let result: serde_json::Value = serde_json::from_slice(&forced.stdout).unwrap();
    assert_eq!(
        result["files"],
        serde_json::json!({
            "identity.key": "replaced", "identity.key.pub": "created",
            "api-token": "created"
        })
    );
    let identity = aster_node::NodeIdentity::load_existing(&state).unwrap();
    assert_eq!(
        fs::read_to_string(state.join("identity.key.pub")).unwrap(),
        format!("{}\n", identity.id())
    );
    assert!(
        !String::from_utf8(forced.stdout)
            .unwrap()
            .contains(&identity.id().to_string())
    );
    aster_agent::ClientToken::load(state.join("api-token")).unwrap();
}

#[test]
fn each_named_collision_prevents_all_creation() {
    for name in ["identity.key", "api-token", "identity.key.pub"] {
        for bytes in [b"".as_slice(), b"existing bytes\0\xff".as_slice()] {
            let fixture = Fixture::new();
            let state = fixture.state();
            fs::create_dir(&state).unwrap();
            fs::write(state.join(name), bytes).unwrap();
            fs::write(state.join("notes"), b"keep").unwrap();
            failure(&init(&state));
            assert!(fs::read(state.join(name)).unwrap() == bytes);
            assert!(fs::read(state.join("notes")).unwrap() == b"keep");
            assert_eq!(fs::read_dir(&state).unwrap().count(), 2);
        }
    }
}

#[test]
fn write_failure_leaves_private_partial_state_and_refuses_retry_without_force() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let output = Command::new("sh")
        .args([
            "-c",
            "umask 000; ulimit -f 0; trap '' XFSZ; exec \"$1\" node init --state \"$2\"",
            "sh",
        ])
        .arg(env!("CARGO_BIN_EXE_asteradm"))
        .arg(&state)
        .output()
        .unwrap();
    failure(&output);
    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let key = state.join("identity.key");
    assert_eq!(
        fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(fs::read(&key).unwrap().is_empty());
    failure(&init(&state));
    assert!(fs::read(&key).unwrap().is_empty());
    assert!(!state.join("api-token").exists());
    let absent = fixture.0.join("missing/node");
    failure(&init(&absent));
    assert!(!absent.exists());
}

#[test]
fn accepts_relative_paths() {
    let fixture = Fixture::new();
    let output = Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .current_dir(&fixture.0)
        .args(["node", "init", "--state", "node"])
        .output()
        .unwrap();
    success(&output);
    assert_eq!(snapshot(&fixture.state()).len(), 3);
}

#[test]
fn private_creation_ignores_permissive_umask_and_secrets_stay_off_output() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let output = Command::new("sh")
        .args([
            "-c",
            "umask 000; exec \"$1\" node init --state \"$2\"",
            "sh",
        ])
        .arg(env!("CARGO_BIN_EXE_asteradm"))
        .arg(&state)
        .output()
        .unwrap();
    success(&output);
    assert!(output.stderr.is_empty());
    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o700
    );
    for name in ["identity.key", "api-token", "identity.key.pub"] {
        assert_eq!(
            fs::metadata(state.join(name)).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    for name in ["identity.key", "api-token"] {
        let secret = fs::read(state.join(name)).unwrap();
        assert!(
            !output
                .stdout
                .windows(secret.len())
                .any(|window| window == secret)
        );
    }
}

#[test]
fn accepts_non_utf8_state_path() {
    use std::os::unix::ffi::OsStringExt;
    for json in [false, true] {
        let fixture = Fixture::new();
        let path = fixture.0.join(std::ffi::OsString::from_vec(vec![0xff]));
        let output = if json {
            Command::new(env!("CARGO_BIN_EXE_asteradm"))
                .args(["node", "init", "--json", "--state"])
                .arg(&path)
                .output()
                .unwrap()
        } else {
            init(&path)
        };
        success(&output);
        assert_eq!(snapshot(&path).len(), 3);
        if json {
            let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            let display_path = format!("{}/\u{fffd}", fixture.0.display());
            assert_eq!(result["state"], display_path);
            assert_eq!(
                result["public_key_file"],
                format!("{display_path}/identity.key.pub")
            );
        }
    }
}

#[test]
fn creates_private_compatible_state_and_reports_file_paths() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let output = init(&state);
    success(&output);
    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o700
    );
    for name in ["identity.key", "api-token", "identity.key.pub"] {
        assert_eq!(
            fs::metadata(state.join(name)).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let identity = aster_node::NodeIdentity::load_existing(&state).unwrap();
    assert_eq!(
        fs::read_to_string(state.join("identity.key.pub")).unwrap(),
        format!("{}\n", identity.id())
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains(&identity.id().to_string()));
    for name in ["identity.key", "identity.key.pub", "api-token"] {
        assert!(text.contains(state.join(name).to_str().unwrap()));
    }
    aster_agent::ClientToken::load(state.join("api-token")).unwrap();
    assert_eq!(fs::read_dir(&state).unwrap().count(), 3);
}
