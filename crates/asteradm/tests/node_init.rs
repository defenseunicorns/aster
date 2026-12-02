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
fn failure(output: &Output) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}

#[test]
fn repeat_preserves_every_byte_and_public_key() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let first = init(&state);
    success(&first);
    let before = snapshot(&state);
    let second = init(&state);
    success(&second);
    assert!(before == snapshot(&state), "rerun changed files");
    assert_eq!(first.stdout, second.stdout);
}

#[test]
fn repeat_preserves_extra_files_and_directories() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let first = init(&state);
    success(&first);
    let before = snapshot(&state);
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
    let second = init(&state);
    success(&second);
    assert_eq!(first.stdout, second.stdout);
    assert!(before == snapshot(&state), "rerun changed owned files");
    for (name, bytes) in extras {
        assert!(fs::read(state.join(name)).unwrap() == bytes);
    }
    assert!(state.join("empty").is_dir());
    assert_eq!(fs::read_dir(&state).unwrap().count(), 7);
}

#[test]
fn rejects_partial_corrupt_zeroized_and_unsafe_state_without_repair() {
    for (name, replacement) in [
        ("identity.key", vec![]),
        ("identity.key", vec![0; 32]),
        ("identity.key", vec![1; 31]),
        ("api-token", vec![]),
        ("api-token", vec![b'0'; 64]),
        ("api-token", b"invalid token".to_vec()),
        ("agent.json", b"{}".to_vec()),
        ("agent.json", b"not json".to_vec()),
    ] {
        let fixture = Fixture::new();
        let state = fixture.state();
        success(&init(&state));
        fs::write(state.join(name), replacement).unwrap();
        fs::write(state.join("store.redb"), b"database stand-in").unwrap();
        let before = snapshot(&state);
        failure(&init(&state));
        assert!(before == snapshot(&state), "rejection changed files");
        assert!(fs::read(state.join("store.redb")).unwrap() == b"database stand-in");
    }
    for name in ["identity.key", "api-token", "agent.json"] {
        let fixture = Fixture::new();
        let state = fixture.state();
        success(&init(&state));
        fs::remove_file(state.join(name)).unwrap();
        failure(&init(&state));
        assert!(!state.join(name).exists());
    }
}

#[test]
fn rejects_links_permissions_and_empty_directories() {
    use std::os::unix::fs::symlink;
    for name in ["identity.key", "api-token", "agent.json"] {
        for kind in ["symlink", "hardlink", "directory", "permissions"] {
            let fixture = Fixture::new();
            let state = fixture.state();
            success(&init(&state));
            let target = state.join(name);
            let original = fs::read(&target).unwrap();
            let sibling = fixture.0.join("sentinel");
            fs::write(&sibling, b"keep").unwrap();
            match kind {
                "symlink" => {
                    fs::remove_file(&target).unwrap();
                    symlink(&sibling, &target).unwrap();
                }
                "hardlink" => {
                    fs::hard_link(&target, fixture.0.join("linked")).unwrap();
                }
                "directory" => {
                    fs::remove_file(&target).unwrap();
                    fs::create_dir(&target).unwrap();
                }
                _ => fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap(),
            }
            failure(&init(&state));
            assert!(fs::read(&sibling).unwrap() == b"keep");
            if kind == "hardlink" || kind == "permissions" {
                assert!(fs::read(&target).unwrap() == original);
            }
        }
    }
    let fixture = Fixture::new();
    let state = fixture.state();
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    failure(&init(&state));
    assert_eq!(fs::read_dir(&state).unwrap().count(), 0);
    fs::remove_dir(&state).unwrap();
    success(&init(&state));
    fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
    failure(&init(&state));
    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o755
    );
    let alias = fixture.0.join("alias");
    symlink(&state, &alias).unwrap();
    failure(&init(&alias));
    failure(&init(&alias.join("child")));
    assert!(!state.join("child").exists());
}

#[test]
fn rejects_lexical_traversal_before_creating_anything() {
    let fixture = Fixture::new();
    for path in [
        fixture.state().join("."),
        fixture.0.join("./node"),
        fixture.0.join("../escape"),
    ] {
        failure(&init(&path));
    }
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 0);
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
fn accepts_relative_paths_and_preserves_valid_config_edits() {
    let fixture = Fixture::new();
    let output = Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .current_dir(&fixture.0)
        .args(["node", "init", "--state", "node"])
        .output()
        .unwrap();
    success(&output);
    let state = fixture.state();
    let config_path = state.join("agent.json");
    let mut config: serde_json::Value =
        serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
    config["application"]["listen"] = "127.0.0.1:9999".into();
    fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
    let before = snapshot(&state);
    success(&init(&state));
    assert!(before == snapshot(&state));
    for (section, field, value) in [
        ("state", "directory", serde_json::json!(fixture.0)),
        (
            "credentials",
            "client_token_file",
            serde_json::json!(fixture.0.join("other")),
        ),
        ("application", "listen", serde_json::json!("0.0.0.0:8181")),
    ] {
        let mut changed = config.clone();
        changed[section][field] = value;
        fs::write(&config_path, serde_json::to_vec(&changed).unwrap()).unwrap();
        let before = snapshot(&state);
        failure(&init(&state));
        assert!(before == snapshot(&state));
    }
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
