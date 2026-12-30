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

fn assert_compatible_state(state: &Path) {
    let identity = aster_node::NodeIdentity::load_existing(state).unwrap();
    assert_eq!(
        fs::read_to_string(state.join("identity.key.pub")).unwrap(),
        format!("{}\n", identity.id())
    );
    aster_agent::ClientToken::load(state.join("api-token")).unwrap();
}

#[test]
fn public_key_reads_generated_public_file_without_private_key_access() {
    let fixture = Fixture::new();
    let state = fixture.state();
    success(&init(&state));
    let public = fs::read(state.join("identity.key.pub")).unwrap();
    fs::set_permissions(state.join("identity.key"), fs::Permissions::from_mode(0o0)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .args(["node", "public-key", "--state"])
        .arg(&state)
        .output()
        .unwrap();
    success(&output);
    assert_eq!(output.stdout, public);
    assert_eq!(fs::read(state.join("identity.key.pub")).unwrap(), public);
}

// Runs init twice. The second run fails and leaves all three files unchanged.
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

// Creates files in a new directory and an existing empty directory. Checks 0700 for the
// new directory and unchanged 0755 permissions for the existing directory. Checks file
// permissions, key and token compatibility, and the absence of extra files.
#[test]
fn initialization() {
    for existing in [false, true] {
        let fixture = Fixture::new();
        let state = fixture.state();
        if existing {
            fs::create_dir(&state).unwrap();
            fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
        }
        success(&init(&state));
        assert_eq!(
            fs::metadata(&state).unwrap().permissions().mode() & 0o777,
            if existing { 0o755 } else { 0o700 }
        );
        for name in ["identity.key", "api-token", "identity.key.pub"] {
            assert_eq!(
                fs::metadata(state.join(name)).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_compatible_state(&state);
        assert_eq!(fs::read_dir(&state).unwrap().count(), 3);
    }
}

// Runs --force in an empty directory, with only a private key, and with all three
// files. Checks creation, replacement, file permissions, and key and token
// compatibility. Checks that unrelated files and directories remain unchanged.
#[test]
fn force_replacement() {
    for existing in [0, 1, 3] {
        let fixture = Fixture::new();
        let state = fixture.state();
        fs::create_dir(&state).unwrap();
        let before = if existing == 0 {
            None
        } else {
            success(&init(&state));
            let before = snapshot(&state);
            if existing == 1 {
                fs::remove_file(state.join("api-token")).unwrap();
                fs::remove_file(state.join("identity.key.pub")).unwrap();
            }
            Some(before)
        };
        let extras = [
            ("store.redb", b"database stand-in\0\xff".as_slice()),
            ("mission.bundle", b"bundle stand-in".as_slice()),
            ("agent.json", b"existing config\n".as_slice()),
            ("backups/notes", b"keep these notes\n".as_slice()),
        ];
        if existing != 0 {
            fs::create_dir(state.join("backups")).unwrap();
            fs::create_dir(state.join("empty")).unwrap();
            for (name, bytes) in extras {
                fs::write(state.join(name), bytes).unwrap();
            }
        }
        let output = Command::new(env!("CARGO_BIN_EXE_asteradm"))
            .args(["node", "init", "--force", "--state"])
            .arg(&state)
            .output()
            .unwrap();
        success(&output);
        let after = snapshot(&state);
        if let Some(before) = before {
            assert!(before[0] != after[0]);
            if existing == 3 {
                assert!(before[1] != after[1]);
            }
        }
        assert_compatible_state(&state);
        for name in ["identity.key", "api-token", "identity.key.pub"] {
            assert_eq!(
                fs::metadata(state.join(name)).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        if existing != 0 {
            for (name, bytes) in extras {
                assert!(fs::read(state.join(name)).unwrap() == bytes);
            }
            assert!(state.join("empty").is_dir());
            assert_eq!(fs::read_dir(&state).unwrap().count(), 8);
        } else {
            assert_eq!(fs::read_dir(&state).unwrap().count(), 3);
        }
    }
}

// Places an empty or nonempty file at each target name. Checks that init fails without
// changing existing files or creating the remaining files.
#[test]
fn existing_file_prevents_initialization() {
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

// Forces a write error. Checks a nonzero exit code, nonempty stderr, and no creation of
// the public key or token files. Does not compare error text.
#[test]
fn stops_on_write_error() {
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
    let code = output
        .status
        .code()
        .expect("process terminated by a signal");
    assert_ne!(code, 0);
    assert!(!output.stderr.is_empty());
    assert!(!state.join("identity.key.pub").exists());
    assert!(!state.join("api-token").exists());
}

// Missing parents are created for nested standard and explicit key directories.
#[test]
fn missing_parents_are_created() {
    let fixture = Fixture::new();
    let absent = fixture.0.join("missing/node");
    success(&init(&absent));
    assert_compatible_state(&absent);
}

// Uses a relative --state path. Checks that the command creates all three files under
// the current directory.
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

// Runs with umask 000. Checks 0700 directory permissions and 0600 permissions for all
// three files.
#[test]
fn permissive_umask_ignored() {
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
}

// Checks that stdout contains no raw private key or token bytes. Checks that stderr is
// empty.
#[test]
fn secrets_stay_off_output() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let output = init(&state);
    success(&output);
    assert!(output.stderr.is_empty());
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

// Uses a path with invalid UTF-8 bytes, with and without --json. Checks that both runs
// create all three files. Does not inspect JSON output.
#[cfg(not(target_os = "macos"))]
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
    }
}

#[test]
fn default_paths_follow_absolute_xdg_and_home_fallback() {
    for xdg in ["data", "", "relative"] {
        let fixture = Fixture::new();
        let data = fixture.0.join("data");
        let mut command = Command::new(env!("CARGO_BIN_EXE_asteradm"));
        command
            .env("HOME", &fixture.0)
            .env("XDG_CONFIG_HOME", fixture.0.join("config"));
        command.env(
            "XDG_DATA_HOME",
            if xdg == "data" {
                data.as_os_str()
            } else {
                std::ffi::OsStr::new(xdg)
            },
        );
        let output = command.args(["node", "init", "--json"]).output().unwrap();
        success(&output);
        let base = if xdg == "data" {
            data
        } else {
            fixture.0.join(".local/share")
        };
        let keys = base.join("aster/keys");
        assert_compatible_state(&keys);
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["state"], keys.to_string_lossy().as_ref());
        assert!(!base.join("aster/node/identity.key").exists());
        assert!(!fixture.0.join("config/aster/agent.json").exists());
    }
}

#[test]
fn force_rejects_target_directories_before_any_file_write() {
    let fixture = Fixture::new();
    let state = fixture.state();
    fs::create_dir_all(state.join("identity.key.pub")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .args(["--system", "node", "init", "--force", "--state"])
        .arg(&state)
        .env_remove("HOME")
        .env_remove("XDG_DATA_HOME")
        .output()
        .unwrap();
    failure(&output);
    assert!(!state.join("identity.key").exists());
    assert!(!state.join("api-token").exists());
}
