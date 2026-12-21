#![cfg(target_os = "linux")]

use aster_mesh::{ProvisioningBundle, ReferenceEnvelopeSealer, Scope, Topic};
use std::os::unix::fs::PermissionsExt;
use std::{fs, path::PathBuf, process::Command};
use zeroize::Zeroizing;

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!("asteradm-issue-{:x?}", random));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn init(&self) {
        assert_success(
            Command::new("sudo")
                .args(["-n", env!("CARGO_BIN_EXE_asteradm")])
                .args(["mission", "init", "--authority"])
                .arg(self.0.join("authority"))
                .output()
                .unwrap(),
        );
        self.reclaim();
    }
    fn reclaim(&self) {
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

    fn issue(&self, node: &str, out: &str) -> Command {
        self.issue_grants(node, out, &["member:team/alpha:1:telemetry,messages"])
    }
    fn issue_grants(&self, node: &str, out: &str, grants: &[&str]) -> Command {
        let mut command = Command::new("sudo");
        command.args(["-n", env!("CARGO_BIN_EXE_asteradm")]);
        command
            .args(["mission", "issue", "--root-secret"])
            .arg(self.0.join("authority/root-secret.cred"))
            .args(["--node", node, "--out"])
            .arg(self.0.join(out));
        for grant in grants {
            command.args(["--grant", grant]);
        }
        command
    }
    fn limited(&self, command: &Command) -> Command {
        let mut limited = Command::new("sudo");
        limited
            .args([
                "-n",
                "sh",
                "-c",
                "ulimit -f 0; trap '' XFSZ; exec \"$@\"",
                "sh",
            ])
            .args(command.get_args().skip(1));
        limited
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
fn private(path: &std::path::Path) {
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn grants_and_control_authority_match_request() {
    let temp = Temp::new();
    temp.init();
    let grants = [
        "member:team/alpha:1,2:telemetry,messages",
        "relay:team/bravo:1",
        "content-only:team/charlie:3:telemetry",
    ];
    assert_success(
        temp.issue_grants("member", "member", &grants)
            .output()
            .unwrap(),
    );
    assert_success(
        temp.issue_grants("admin", "admin", &grants)
            .arg("--control-authority")
            .output()
            .unwrap(),
    );
    let a = Scope::new("team/alpha").unwrap();
    let b = Scope::new("team/bravo").unwrap();
    let c = Scope::new("team/charlie").unwrap();
    let t = Topic::new("telemetry").unwrap();
    for name in ["member", "admin"] {
        let mut service = open(&temp, name);
        assert!(service.can_route_event(&a, 1));
        assert!(service.can_open_event_content(&a, &t, 2));
        assert!(!service.can_open_event_content(&a, &t, 3));
        assert!(service.is_route_only(&b, &t, 1));
        assert!(service.is_content_only(&c, &t, 3));
        assert!(!service.can_route_event(&Scope::new("team/delta").unwrap(), 1));
        assert_eq!(service.seal_revocation([1; 32], 1).is_ok(), name == "admin");
    }
}

#[test]
fn issue_uses_root_secret_file_override() {
    let temp = Temp::new();
    temp.init();
    fs::rename(
        temp.0.join("authority/root-secret.cred"),
        temp.0.join("custom.cred"),
    )
    .unwrap();
    assert_success(
        Command::new("sudo")
            .args(["-n", env!("CARGO_BIN_EXE_asteradm")])
            .current_dir(&temp.0)
            .args(["mission", "issue", "--root-secret", "custom.cred"])
            .args([
                "--node",
                "node",
                "--grant",
                "relay:team/alpha:1",
                "--out",
                "bundle",
            ])
            .output()
            .unwrap(),
    );
    assert!(open(&temp, "bundle").can_route_event(&Scope::new("team/alpha").unwrap(), 1));
}

#[test]
fn repeated_labels_accept_different_grants() {
    let temp = Temp::new();
    temp.init();
    for (out, grant) in [("one", "relay:team/alpha:1"), ("two", "relay:team/bravo:2")] {
        assert_success(temp.issue_grants("node", out, &[grant]).output().unwrap());
    }
    assert!(open(&temp, "one").can_route_event(&Scope::new("team/alpha").unwrap(), 1));
    let two = open(&temp, "two");
    assert!(two.can_route_event(&Scope::new("team/bravo").unwrap(), 2));
    assert!(!two.can_route_event(&Scope::new("team/alpha").unwrap(), 1));
}

#[test]
fn concurrent_processes_create_distinct_bundles() {
    let temp = Temp::new();
    temp.init();
    let mut children = Vec::new();
    for (node, out) in [("same", "a"), ("same", "b"), ("other", "c"), ("third", "d")] {
        children.push(
            temp.issue(node, out)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::inherit())
                .spawn()
                .unwrap(),
        );
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let succeeded = loop {
        let statuses = children
            .iter_mut()
            .map(|child| child.try_wait().unwrap())
            .collect::<Vec<_>>();
        if statuses.iter().all(Option::is_some) {
            break statuses.iter().all(|status| status.unwrap().success());
        }
        if std::time::Instant::now() >= deadline {
            break false;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    for child in &mut children {
        let _ = child.kill();
        let _ = child.wait();
    }
    assert!(succeeded);
    temp.reclaim();
    let identities = ["a", "b", "c", "d"].map(|name| open(&temp, name).identity());
    assert_eq!(
        identities
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        4
    );
}

#[test]
fn output_failure_and_existing_output_leave_authority_unchanged() {
    let temp = Temp::new();
    temp.init();
    let seed = fs::read(temp.0.join("authority/root-secret.cred")).unwrap();
    assert!(
        !temp
            .issue("node", "missing/out")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        !temp
            .limited(&temp.issue("node", "partial"))
            .output()
            .unwrap()
            .status
            .success()
    );
    temp.reclaim();
    private(&temp.0.join("partial"));
    assert_eq!(fs::metadata(temp.0.join("partial")).unwrap().len(), 0);
    assert!(
        !temp
            .issue("node", "partial")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_success(temp.issue("node", "success").output().unwrap());
    open(&temp, "success");
    let before = Zeroizing::new(fs::read(temp.0.join("success")).unwrap());
    assert!(
        !temp
            .issue("different-node", "success")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(before.as_slice() == fs::read(temp.0.join("success")).unwrap());
    assert!(seed == fs::read(temp.0.join("authority/root-secret.cred")).unwrap());
    assert_eq!(fs::read_dir(temp.0.join("authority")).unwrap().count(), 1);
}

#[test]
fn creates_private_output() {
    let temp = Temp::new();
    temp.init();
    let command = temp.issue("node", "bundle");
    assert_success(
        Command::new("sudo")
            .args(["-n", "sh", "-c", "umask 000; exec \"$@\"", "sh"])
            .args(command.get_args().skip(1))
            .output()
            .unwrap(),
    );
    temp.reclaim();
    private(&temp.0.join("bundle"));
    open(&temp, "bundle");
}

#[test]
fn issue_resolves_default_root_secret() {
    for data_home in [None, Some(""), Some("data")] {
        let temp = Temp::new();
        let data = match data_home {
            Some("data") => temp.0.join("data"),
            _ => temp.0.join(".local/share"),
        };
        assert_success(
            Command::new("sudo")
                .args(["-n", env!("CARGO_BIN_EXE_asteradm")])
                .args(["mission", "init", "--authority"])
                .arg(data.join("aster/authority"))
                .output()
                .unwrap(),
        );
        let mut command = Command::new("sudo");
        command.args(["-n", "env", "-u", "XDG_DATA_HOME"]);
        command.arg(format!("HOME={}", temp.0.display()));
        match data_home {
            None => (),
            Some("") => {
                command.arg("XDG_DATA_HOME=");
            }
            _ => {
                command.arg(format!("XDG_DATA_HOME={}", data.display()));
            }
        }
        command
            .arg(env!("CARGO_BIN_EXE_asteradm"))
            .args([
                "mission",
                "issue",
                "--node",
                "default",
                "--grant",
                "relay:team/alpha:1",
                "--out",
            ])
            .arg(temp.0.join("bundle"));
        assert_success(command.output().unwrap());
        assert!(open(&temp, "bundle").can_route_event(&Scope::new("team/alpha").unwrap(), 1));
    }
}

fn open(temp: &Temp, name: &str) -> ReferenceEnvelopeSealer {
    temp.reclaim();
    let bytes = Zeroizing::new(fs::read(temp.0.join(name)).unwrap());
    ReferenceEnvelopeSealer::open(ProvisioningBundle::from_bytes(&bytes).unwrap()).unwrap()
}

#[test]
fn repeated_label_creates_fresh_bundle_and_uuid() {
    let temp = Temp::new();
    temp.init();
    let seed = fs::read(temp.0.join("authority/root-secret.cred")).unwrap();
    let mut serials = std::collections::BTreeSet::new();
    let mut identities = std::collections::BTreeSet::new();
    for out in ["one.bundle", "two.bundle", "three.bundle"] {
        assert_success(temp.issue("same-node", out).output().unwrap());
        temp.reclaim();
        let bytes = Zeroizing::new(fs::read(temp.0.join(out)).unwrap());
        let bundle = ProvisioningBundle::from_bytes(&bytes).unwrap();
        let serial = bundle.serial();
        assert_eq!(serial.get_version_num(), 4);
        assert!(serials.insert(serial));
        assert!(identities.insert(ReferenceEnvelopeSealer::open(bundle).unwrap().identity()));
    }
    assert!(seed == fs::read(temp.0.join("authority/root-secret.cred")).unwrap());
    assert_eq!(fs::read_dir(temp.0.join("authority")).unwrap().count(), 1);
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

#[test]
fn non_root_issue_preserves_authority_and_output() {
    assert!(!rustix::process::geteuid().is_root());
    let temp = Temp::new();
    fs::create_dir(temp.0.join("authority")).unwrap();
    fs::write(temp.0.join("authority/root-secret.cred"), b"unchanged").unwrap();
    let seed = fs::read(temp.0.join("authority/root-secret.cred")).unwrap();
    let output = temp.0.join("rejected");
    let result = Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .args(["mission", "issue", "--root-secret"])
        .arg(temp.0.join("authority/root-secret.cred"))
        .args(["--node", "node", "--grant", "relay:team/alpha:1", "--out"])
        .arg(&output)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!output.exists());
    assert!(seed == fs::read(temp.0.join("authority/root-secret.cred")).unwrap());
}
