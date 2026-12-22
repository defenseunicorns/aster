#![cfg(target_os = "linux")]

use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Output, Stdio},
};

const BUNDLE: &[u8] =
    include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle");

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "asteradm-install-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.0).is_err() {
            let output = Command::new("sudo")
                .args(["-n", "chown", "-R"])
                .arg(format!(
                    "{}:{}",
                    rustix::process::geteuid().as_raw(),
                    rustix::process::getegid().as_raw()
                ))
                .arg("--")
                .arg(&self.0)
                .output()
                .unwrap();
            if output.status.success() {
                fs::remove_dir_all(&self.0).unwrap();
            } else {
                eprintln!(
                    "test cleanup failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
}
fn success(output: Output) -> Output {
    assert!(
        output.status.success(),
        "command failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    output
}
fn install(path: &std::path::Path, privileged: bool) -> Output {
    let mut command = if privileged {
        let mut command = Command::new("sudo");
        command.args(["-n", env!("CARGO_BIN_EXE_asteradm")]);
        command
    } else {
        Command::new(env!("CARGO_BIN_EXE_asteradm"))
    };
    let mut child = command
        .args(["mission", "install", "--store=systemd-creds", "--output"])
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let written = child.stdin.take().unwrap().write_all(BUNDLE);
    let output = child.wait_with_output().unwrap();
    if output.status.success() {
        written.unwrap();
    }
    output
}

#[test]
fn non_root_install_preserves_existing_files() {
    assert!(!rustix::process::geteuid().is_root());
    let temp = Temp::new();
    let output = temp.0.join("credential");
    assert!(!install(&output, false).status.success());
    assert!(!output.exists());
    fs::write(&output, b"existing public test data").unwrap();
    assert!(!install(&output, false).status.success());
    assert_eq!(fs::read(output).unwrap(), b"existing public test data");
}

#[test]
fn systemd_install_decrypts_to_raw_bundle_and_refuses_replacement() {
    // Requires the same configured host key as production. Never create a host
    // key or change persistent system configuration from this test.
    success(Command::new("sudo").args(["-n", "true"]).output().unwrap());
    let temp = Temp::new();
    let directory = temp.0.join("encrypted");
    success(
        Command::new("sudo")
            .args(["-n", "install", "-d", "-m", "0700", "--"])
            .arg(&directory)
            .output()
            .unwrap(),
    );
    let output = directory.join("aster-provisioning.bundle");
    success(install(&output, true));
    let before = success(
        Command::new("sudo")
            .args(["-n", "sha256sum", "--"])
            .arg(&output)
            .output()
            .unwrap(),
    )
    .stdout;
    let decrypted = success(
        Command::new("sudo")
            .args([
                "-n",
                "/usr/bin/systemd-creds",
                "decrypt",
                "--name=aster-provisioning.bundle",
            ])
            .arg(&output)
            .arg("-")
            .output()
            .unwrap(),
    );
    let bytes = zeroize::Zeroizing::new(decrypted.stdout);
    assert!(bytes.as_slice() == BUNDLE);
    assert!(aster_node::mission::UnprotectedReferenceMission::from_bytes(bytes.to_vec()).is_ok());
    assert!(!install(&output, true).status.success());
    let after = success(
        Command::new("sudo")
            .args(["-n", "sha256sum", "--"])
            .arg(&output)
            .output()
            .unwrap(),
    )
    .stdout;
    assert_eq!(before, after);
}
