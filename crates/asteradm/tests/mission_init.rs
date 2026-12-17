#![cfg(target_os = "linux")]

use aster_mesh::ReferenceProvisioner;
use std::os::unix::fs::PermissionsExt;
use std::{fs, path::PathBuf, process::Command};
use zeroize::Zeroizing;

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!("asteradm-mission-{:x?}", random));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn privileged() -> Self {
        // Fail explicitly if elevation/provider setup is unavailable. Prepare the
        // host key before the file-size fault test can restrict writes.
        assert_success(
            Command::new("sudo")
                .args(["-n", "systemd-creds", "setup"])
                .output()
                .unwrap(),
        );
        Self::new()
    }

    fn reclaim(&self) {
        // Keep production modes intact while allowing unprivileged inspection and
        // teardown. Only this test's unique temporary tree changes ownership.
        assert_success(
            Command::new("sudo")
                .args(["-n", "chown", "-R"])
                .arg(format!(
                    "{}:{}",
                    rustix::process::geteuid().as_raw(),
                    rustix::process::getegid().as_raw()
                ))
                .arg("--")
                .arg(&self.0)
                .output()
                .unwrap(),
        );
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.0).is_err() {
            self.reclaim();
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
}

fn assert_success(output: std::process::Output) -> std::process::Output {
    assert!(
        output.status.success(),
        "command failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn init(path: &std::path::Path) -> std::process::Output {
    Command::new("sudo")
        .args([
            "-n",
            "sh",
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

fn decrypt(path: &std::path::Path) -> Zeroizing<Vec<u8>> {
    let output = assert_success(
        Command::new("sudo")
            .args(["-n", "systemd-creds", "--name=root-secret.cred", "decrypt"])
            .arg(path.join("root-secret.cred"))
            .arg("-")
            .output()
            .unwrap(),
    );
    Zeroizing::new(output.stdout)
}

#[test]
fn non_root_init_leaves_directory_unchanged() {
    assert!(!rustix::process::geteuid().is_root());
    let temp = Temp::new();
    let authority = temp.0.join("authority");
    let result = Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .args(["mission", "init", "--authority"])
        .arg(&authority)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!authority.exists());
}

#[test]
fn preserves_each_existing_target() {
    for occupied in ["root-secret.cred", "state.json"] {
        let temp = Temp::privileged();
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
    let temp = Temp::privileged();
    fs::write(temp.0.join("unrelated"), b"keep").unwrap();
    // Set PATH after sudo applies its environment policy.
    let result = Command::new("sudo")
        .args(["-n", "env", "PATH=", env!("CARGO_BIN_EXE_asteradm")])
        .args(["mission", "init", "--authority"])
        .arg(&temp.0)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 1);
    assert_eq!(fs::read(temp.0.join("unrelated")).unwrap(), b"keep");
}

#[test]
fn resolves_default_directory() {
    for data_home in [None, Some(""), Some("data")] {
        let temp = Temp::privileged();
        let mut command = Command::new("sudo");
        command.args(["-n", "env", "-u", "XDG_DATA_HOME"]);
        command.arg(format!("HOME={}", temp.0.display()));
        let data = match data_home {
            None => temp.0.join(".local/share"),
            Some("") => {
                command.arg("XDG_DATA_HOME=");
                temp.0.join(".local/share")
            }
            Some(name) => {
                let path = temp.0.join(name);
                command.arg(format!("XDG_DATA_HOME={}", path.display()));
                path
            }
        };
        command
            .arg(env!("CARGO_BIN_EXE_asteradm"))
            .args(["mission", "init"]);
        assert_success(command.output().unwrap());
        assert_eq!(decrypt(&data.join("aster/authority")).len(), 32);
        temp.reclaim();
    }
}

#[test]
fn failed_write_removes_partial_outputs() {
    let temp = Temp::privileged();
    let path = temp.0.join("authority");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("unrelated"), b"keep").unwrap();
    let result = Command::new("sudo")
        .args([
            "-n",
            "sh",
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
    let temp = Temp::privileged();
    let first = temp.0.join("first");
    let second = temp.0.join("second");
    fs::create_dir(&second).unwrap();
    fs::write(second.join("unrelated"), b"keep").unwrap();
    for path in [&first, &second] {
        let result = assert_success(init(path));
        temp.reclaim();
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
        assert!(
            !result
                .stdout
                .windows(32)
                .any(|window| window == seed.as_slice())
        );
        assert!(
            !result
                .stderr
                .windows(32)
                .any(|window| window == seed.as_slice())
        );
        let before = fs::read(path.join("root-secret.cred")).unwrap();
        assert!(!init(path).status.success());
        assert!(fs::read(path.join("root-secret.cred")).unwrap() == before);
    }
    assert!(decrypt(&first) != decrypt(&second));
    assert_eq!(fs::read(second.join("unrelated")).unwrap(), b"keep");
}

#[test]
fn encryption_roundtrip_recovers_same_mission() {
    let temp = Temp::privileged();
    assert_success(init(&temp.0));
    let seed = decrypt(&temp.0);
    let original = ReferenceProvisioner::from_seed(seed.as_slice().try_into().unwrap()).unwrap();
    let recovered_seed = decrypt(&temp.0);
    assert!(seed.as_slice() == recovered_seed.as_slice());
    let recovered =
        ReferenceProvisioner::from_seed(recovered_seed.as_slice().try_into().unwrap()).unwrap();
    // Debug contains public mission and authority identifiers, with secrets redacted.
    assert_eq!(format!("{original:?}"), format!("{recovered:?}"));
    temp.reclaim();
}
