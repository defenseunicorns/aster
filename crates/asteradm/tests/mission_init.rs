#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!("asteradm-mission-{:x?}", random));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn init(path: &std::path::Path) -> std::process::Output {
    Command::new("sh")
        .args([
            "-c",
            "umask 000; exec \"$@\"",
            "sh",
            env!("CARGO_BIN_EXE_asteradm"),
            "mission",
            "init",
            "--authority",
        ])
        .arg(path)
        .output()
        .unwrap()
}
fn decrypt(path: &std::path::Path) -> Vec<u8> {
    let encrypted = fs::read(path.join("root-secret.cred")).unwrap();
    let mut child = Command::new("systemd-creds")
        .args([
            "--no-ask-password",
            "--name=root-secret.cred",
            "decrypt",
            "-",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&encrypted).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "systemd-creds decrypt failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}
#[test]
fn non_root_init_leaves_directory_unchanged() {
    assert!(!rustix::process::geteuid().is_root());
    let temp = Temp::new();
    let authority = temp.0.join("authority");
    let result = init(&authority);
    assert!(!result.status.success());
    assert!(!authority.exists());
}

#[test]
fn preserves_each_existing_target() {
    assert!(rustix::process::geteuid().is_root());
    for occupied in ["root-secret.cred", "state.json"] {
        let temp = Temp::new();
        fs::write(temp.0.join(occupied), b"existing").unwrap();
        fs::write(temp.0.join("unrelated"), b"keep").unwrap();
        assert!(!init(&temp.0).status.success());
        assert_eq!(fs::read(temp.0.join(occupied)).unwrap(), b"existing");
        assert_eq!(fs::read(temp.0.join("unrelated")).unwrap(), b"keep");
        assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 2);
    }
}

#[test]
fn missing_encryptor_leaves_no_output_files() {
    assert!(rustix::process::geteuid().is_root());
    let temp = Temp::new();
    fs::write(temp.0.join("unrelated"), b"keep").unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .args(["mission", "init", "--authority"])
        .arg(&temp.0)
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 1);
    assert_eq!(fs::read(temp.0.join("unrelated")).unwrap(), b"keep");
}

#[test]
fn failed_encryptor_reports_status_and_stderr_without_stdout() {
    assert!(rustix::process::geteuid().is_root());
    let temp = Temp::new();
    let bin = temp.0.join("bin");
    fs::create_dir(&bin).unwrap();
    let encryptor = bin.join("systemd-creds");
    // Consume stdin before failing, echoing it only to the captured stdout.
    fs::write(
        &encryptor,
        b"#!/bin/sh\n/bin/cat\nprintf 'mock-encryptor-stdout'\nprintf 'mock credential service failure\\n' >&2\nexit 42\n",
    )
    .unwrap();
    fs::set_permissions(&encryptor, fs::Permissions::from_mode(0o700)).unwrap();
    let authority = temp.0.join("authority");
    let result = Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .args(["mission", "init", "--authority"])
        .arg(&authority)
        .env("PATH", &bin)
        .output()
        .unwrap();
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("exit status: 42"));
    assert!(stderr.contains("mock credential service failure"));
    assert!(!stderr.contains("mock-encryptor-stdout"));
    assert!(result.stdout.is_empty());
    assert_eq!(fs::read_dir(&authority).unwrap().count(), 0);
}

#[test]
fn resolves_default_directory() {
    assert!(rustix::process::geteuid().is_root());
    for data_home in [None, Some(""), Some("data")] {
        let temp = Temp::new();
        let mut command = Command::new(env!("CARGO_BIN_EXE_asteradm"));
        command.args(["mission", "init"]).env("HOME", &temp.0);
        let data = match data_home {
            None => {
                command.env_remove("XDG_DATA_HOME");
                temp.0.join(".local/share")
            }
            Some("") => {
                command.env("XDG_DATA_HOME", "");
                temp.0.join(".local/share")
            }
            Some(name) => {
                let path = temp.0.join(name);
                command.env("XDG_DATA_HOME", &path);
                path
            }
        };
        let result = command.output().unwrap();
        assert!(
            result.status.success(),
            "asteradm mission init failed ({}): {}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(decrypt(&data.join("aster/authority")).len(), 32);
    }
}

#[test]
fn failed_write_removes_partial_outputs() {
    assert!(rustix::process::geteuid().is_root());
    let temp = Temp::new();
    let path = temp.0.join("authority");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("unrelated"), b"keep").unwrap();
    let result = Command::new("sh")
        .args([
            "-c",
            "ulimit -f 0; trap '' XFSZ; exec \"$@\"",
            "sh",
            env!("CARGO_BIN_EXE_asteradm"),
            "mission",
            "init",
            "--authority",
        ])
        .arg(&path)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!path.join("root-secret.cred").exists());
    assert!(!path.join("state.json").exists());
    assert_eq!(fs::read(path.join("unrelated")).unwrap(), b"keep");
}

#[test]
fn creates_private_random_recoverable_seed() {
    assert!(rustix::process::geteuid().is_root());
    let temp = Temp::new();
    let first = temp.0.join("first");
    let second = temp.0.join("second");
    fs::create_dir(&second).unwrap();
    fs::write(second.join("unrelated"), b"keep").unwrap();
    for path in [&first, &second] {
        let result = init(path);
        assert!(
            result.status.success(),
            "asteradm mission init failed ({}): {}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for name in ["root-secret.cred", "state.json"] {
            assert_eq!(
                fs::metadata(path.join(name)).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let state: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join("state.json")).unwrap()).unwrap();
        assert_eq!(
            state,
            serde_json::json!({"version":1,"next_serial":1,"issued":[]})
        );
        let seed = decrypt(path);
        assert_eq!(seed.len(), 32);
        assert!(seed.iter().any(|byte| *byte != 0));
        assert!(!result.stdout.windows(32).any(|window| window == seed));
        assert!(!result.stderr.windows(32).any(|window| window == seed));
        let before = fs::read(path.join("root-secret.cred")).unwrap();
        assert!(!init(path).status.success());
        assert!(fs::read(path.join("root-secret.cred")).unwrap() == before);
    }
    assert!(decrypt(&first) != decrypt(&second));
    assert_eq!(fs::read(second.join("unrelated")).unwrap(), b"keep");
}
