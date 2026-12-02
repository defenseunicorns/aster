#![cfg(unix)]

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
    ["identity.key", "api-token", "agent.json"]
        .iter()
        .map(|name| fs::read(state.join(name)).unwrap())
        .collect()
}
fn conflict(output: &Output, name: &str) {
    failure(output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(name) && stderr.contains("already exists"),
        "{stderr}"
    );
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
    conflict(&second, "identity.key");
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
fn existing_populated_directory_preserves_unrelated_files() {
    let fixture = Fixture::new();
    let state = fixture.state();
    fs::create_dir(&state).unwrap();
    fs::create_dir(state.join("backups")).unwrap();
    fs::create_dir(state.join("empty")).unwrap();
    let extras = [
        ("store.redb", b"database stand-in\0\xff".as_slice()),
        ("mission.bundle", b"bundle stand-in".as_slice()),
        ("backups/notes", b"keep these notes\n".as_slice()),
    ];
    for (name, bytes) in extras {
        fs::write(state.join(name), bytes).unwrap();
    }
    success(&init(&state));
    let before = snapshot(&state);
    conflict(&init(&state), "identity.key");
    assert!(before == snapshot(&state));
    for (name, bytes) in extras {
        assert!(fs::read(state.join(name)).unwrap() == bytes);
    }
    assert!(state.join("empty").is_dir());
    assert_eq!(fs::read_dir(&state).unwrap().count(), 7);
}

#[test]
fn each_named_collision_prevents_all_creation() {
    for name in ["identity.key", "api-token", "agent.json"] {
        for bytes in [b"".as_slice(), b"existing bytes\0\xff".as_slice()] {
            let fixture = Fixture::new();
            let state = fixture.state();
            fs::create_dir(&state).unwrap();
            fs::write(state.join(name), bytes).unwrap();
            fs::write(state.join("notes"), b"keep").unwrap();
            conflict(&init(&state), name);
            assert!(fs::read(state.join(name)).unwrap() == bytes);
            assert!(fs::read(state.join("notes")).unwrap() == b"keep");
            assert_eq!(fs::read_dir(&state).unwrap().count(), 2);
        }
    }
}

#[test]
fn named_links_and_directories_conflict_without_creating_files() {
    use std::os::unix::fs::symlink;
    for name in ["identity.key", "api-token", "agent.json"] {
        for kind in ["symlink", "dangling", "hardlink", "directory"] {
            let fixture = Fixture::new();
            let state = fixture.state();
            fs::create_dir(&state).unwrap();
            let sentinel = fixture.0.join("sentinel");
            fs::write(&sentinel, b"keep").unwrap();
            let target = state.join(name);
            let missing = fixture.0.join("missing");
            match kind {
                "symlink" => symlink(&sentinel, &target).unwrap(),
                "dangling" => symlink(&missing, &target).unwrap(),
                "hardlink" => fs::hard_link(&sentinel, &target).unwrap(),
                _ => fs::create_dir(&target).unwrap(),
            }
            conflict(&init(&state), name);
            assert!(fs::read(&sentinel).unwrap() == b"keep");
            assert!(!missing.exists());
            assert_eq!(fs::read_dir(&state).unwrap().count(), 1);
            match kind {
                "symlink" => assert_eq!(fs::read_link(&target).unwrap(), sentinel),
                "dangling" => assert_eq!(fs::read_link(&target).unwrap(), missing),
                "hardlink" => assert!(fs::read(&target).unwrap() == b"keep"),
                _ => assert!(target.is_dir()),
            }
        }
    }
}

#[test]
fn symlink_directories_and_ancestors_allow_generation() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let state = fixture.state();
    fs::create_dir(&state).unwrap();
    let alias = fixture.0.join("alias");
    symlink(&state, &alias).unwrap();
    success(&init(&alias));
    assert_eq!(snapshot(&state).len(), 3);
    success(&init(&alias.join("child")));
    assert_eq!(snapshot(&state.join("child")).len(), 3);
}

#[test]
fn write_failure_leaves_private_partial_state_and_never_repairs_it() {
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
    let config =
        aster_agent::config::load_and_validate_config(&fixture.state().join("agent.json")).unwrap();
    assert_eq!(config.state(), fixture.state());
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
    for name in ["identity.key", "api-token", "agent.json"] {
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
fn command_tree_help_does_not_create_state() {
    let fixture = Fixture::new();
    for args in [
        vec!["--help"],
        vec!["node", "--help"],
        vec!["node", "init", "--help"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_asteradm"))
            .current_dir(&fixture.0)
            .args(args)
            .output()
            .unwrap();
        success(&output);
        assert!(output.stderr.is_empty());
    }
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 0);
}

#[test]
fn init_accepts_equals_form_for_state() {
    let fixture = Fixture::new();
    let output = Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .current_dir(&fixture.0)
        .args(["node", "init", "--state=node"])
        .output()
        .unwrap();
    success(&output);
    assert!(fixture.state().join("agent.json").is_file());
}

#[test]
fn help_and_argument_errors_do_not_create_state() {
    let fixture = Fixture::new();
    for args in [
        vec![],
        vec!["node"],
        vec!["node", "init"],
        vec!["node", "init", "--state"],
        vec!["node", "start"],
        vec!["node", "init", "--state", "node", "--force"],
        vec!["node", "init", "--state", ""],
        vec!["unknown"],
        vec!["node", "unknown"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_asteradm"))
            .current_dir(&fixture.0)
            .args(args)
            .output()
            .unwrap();
        failure(&output);
    }
    let output = Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .arg("--help")
        .output()
        .unwrap();
    success(&output);
    assert!(output.stderr.is_empty());
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 0);
}

#[test]
fn non_utf8_state_path_returns_an_error_without_panicking() {
    use std::os::unix::ffi::OsStringExt;
    let fixture = Fixture::new();
    let path = fixture.0.join(std::ffi::OsString::from_vec(vec![0xff]));
    let output = init(&path);
    failure(&output);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("UTF-8"));
    assert!(!stderr.contains("panicked"));
    assert!(!path.exists());
}

#[test]
fn creates_private_compatible_state_and_prints_only_public_identity() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let output = init(&state);
    success(&output);
    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o700
    );
    for name in ["identity.key", "api-token", "agent.json"] {
        assert_eq!(
            fs::metadata(state.join(name)).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let identity = aster_node::NodeIdentity::load_existing(&state).unwrap();
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        identity.id().to_string()
    );
    aster_agent::ClientToken::load(state.join("api-token")).unwrap();
    let config = aster_agent::config::load_and_validate_config(&state.join("agent.json")).unwrap();
    assert_eq!(config.state(), state);
    assert!(config.application().ip().is_loopback());
    let json: serde_json::Value =
        serde_json::from_slice(&fs::read(state.join("agent.json")).unwrap()).unwrap();
    assert_eq!(json["mesh"]["peers"], serde_json::json!([]));
    assert_eq!(
        config.credential_paths().client_token_file(),
        state.join("api-token")
    );
}
