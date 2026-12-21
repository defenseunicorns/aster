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
            .args(["mission", "issue", "--authority"])
            .arg(self.0.join("authority"))
            .args(["--node", node, "--out"])
            .arg(self.0.join(out));
        for grant in grants {
            command.args(["--grant", grant]);
        }
        command
    }
    fn state(&self) -> Vec<u8> {
        self.reclaim();
        fs::read(self.0.join("authority/state.json")).unwrap()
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
fn normalizes_lists_and_rejects_conflicts_without_mutation() {
    let temp = Temp::new();
    temp.init();
    let grants = [
        "relay:team/bravo:1",
        "member:team/alpha:2,1:messages,telemetry",
    ];
    assert_success(
        temp.issue_grants("node", "first", &grants)
            .output()
            .unwrap(),
    );
    let before = temp.state();
    let normalized = [
        "member:team/alpha:1,2,1:telemetry,messages,telemetry",
        "relay:team/bravo:1",
        "relay:team/bravo:1",
    ];
    assert_success(
        temp.issue_grants("node", "second", &normalized)
            .output()
            .unwrap(),
    );
    temp.reclaim();
    assert!(fs::read(temp.0.join("first")).unwrap() == fs::read(temp.0.join("second")).unwrap());
    assert!(
        !temp
            .issue("node", "conflict")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        !temp
            .issue_grants("node", "conflict", &grants)
            .arg("--control-authority")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!temp.0.join("conflict").exists());
    assert!(before == temp.state());
}

#[test]
fn concurrent_processes_serialize_new_and_repeated_labels() {
    let temp = Temp::new();
    temp.init();
    // Hold the same OS lock so every child is launched before issuance starts.
    let directory = fs::File::open(temp.0.join("authority")).unwrap();
    directory.lock().unwrap();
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
    directory.unlock().unwrap();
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
    assert!(fs::read(temp.0.join("a")).unwrap() == fs::read(temp.0.join("b")).unwrap());
    let identities = ["a", "c", "d"].map(|name| open(&temp, name).identity());
    assert_eq!(
        identities
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        3
    );
    let state: serde_json::Value = serde_json::from_slice(&temp.state()).unwrap();
    assert_eq!(state["next_serial"], 4);
    assert_eq!(
        state["issued"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["serial"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
}

#[test]
fn failed_state_write_does_not_expose_bundle_or_consume_serial() {
    let temp = Temp::new();
    temp.init();
    let before = temp.state();
    assert!(
        !temp
            .limited(&temp.issue("node", "failed"))
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(before == temp.state());
    assert!(!temp.0.join("failed").exists());
    assert_success(temp.issue("node", "success").output().unwrap());
    let state: serde_json::Value = serde_json::from_slice(&temp.state()).unwrap();
    assert_eq!(state["issued"][0]["serial"], 1);
}

#[test]
fn output_failure_keeps_saved_identity_and_never_overwrites() {
    let temp = Temp::new();
    temp.init();
    assert!(
        !temp
            .issue("node", "missing/out")
            .output()
            .unwrap()
            .status
            .success()
    );
    let committed = temp.state();
    let state: serde_json::Value = serde_json::from_slice(&committed).unwrap();
    assert_eq!(state["issued"].as_array().unwrap().len(), 1);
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
    assert_success(temp.issue("node", "recovered").output().unwrap());
    let service = open(&temp, "recovered");
    let identity: [u8; 32] =
        serde_json::from_value(state["issued"][0]["identity"].clone()).unwrap();
    assert_eq!(identity, service.identity());
    let before = fs::read(temp.0.join("recovered")).unwrap();
    assert!(
        !temp
            .issue("different-node", "recovered")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(before == fs::read(temp.0.join("recovered")).unwrap());
    assert!(committed == temp.state());
}

#[test]
fn creates_private_output_and_encrypted_saved_bundle() {
    use std::io::Write;
    use std::process::Stdio;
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
    private(&temp.0.join("authority/state.json"));
    let state: serde_json::Value = serde_json::from_slice(&temp.state()).unwrap();
    let encrypted: Vec<u8> =
        serde_json::from_value(state["issued"][0]["encrypted_bundle"].clone()).unwrap();
    let bytes = fs::read(temp.0.join("bundle")).unwrap();
    assert!(encrypted != bytes);
    let mut child = Command::new("sudo")
        .args([
            "-n",
            "systemd-creds",
            "--name=issued-bundle.cred",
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
    let output = assert_success(output);
    let decrypted = Zeroizing::new(output.stdout);
    assert!(decrypted.as_slice() == bytes);
}

#[test]
fn rejects_damaged_registry_without_replacing_state() {
    let temp = Temp::new();
    temp.init();
    assert_success(temp.issue("node", "bundle").output().unwrap());
    let mut state: serde_json::Value = serde_json::from_slice(&temp.state()).unwrap();
    let registry = state["registry"].as_array_mut().unwrap();
    let last = registry.last_mut().unwrap();
    *last = serde_json::json!(last.as_u64().unwrap() ^ 1);
    let damaged = serde_json::to_vec(&state).unwrap();
    fs::write(temp.0.join("authority/state.json"), &damaged).unwrap();
    assert!(
        !temp
            .issue("new", "rejected")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!temp.0.join("rejected").exists());
    assert!(temp.state() == damaged);
}

#[test]
fn issue_resolves_default_authority() {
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
fn issues_distinct_identities_and_retries_exact_bundle() {
    let temp = Temp::new();
    temp.init();
    assert_success(temp.issue("node-1", "one.bundle").output().unwrap());
    assert_success(temp.issue("node-2", "two.bundle").output().unwrap());
    let one = open(&temp, "one.bundle");
    let two = open(&temp, "two.bundle");
    assert_ne!(one.identity(), two.identity());
    assert_eq!(one.mission_authority_id(), two.mission_authority_id());
    assert_success(temp.issue("node-1", "retry.bundle").output().unwrap());
    temp.reclaim();
    assert!(
        fs::read(temp.0.join("one.bundle")).unwrap()
            == fs::read(temp.0.join("retry.bundle")).unwrap()
    );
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
    temp.init();
    let before = temp.state();
    let seed = fs::read(temp.0.join("authority/root-secret.cred")).unwrap();
    let output = temp.0.join("rejected");
    let result = Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .args(["mission", "issue", "--authority"])
        .arg(temp.0.join("authority"))
        .args(["--node", "node", "--grant", "relay:team/alpha:1", "--out"])
        .arg(&output)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!output.exists());
    assert!(before == temp.state());
    assert!(seed == fs::read(temp.0.join("authority/root-secret.cred")).unwrap());
}
