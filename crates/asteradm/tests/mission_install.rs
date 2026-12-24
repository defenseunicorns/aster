#![cfg(target_os = "linux")]

use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Output, Stdio},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("asteradm-install-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn install(path: &std::path::Path) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .args(["mission", "install", "--store=systemd-creds", "--output"])
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let written = child
        .stdin
        .take()
        .unwrap()
        .write_all(b"nonsecret dummy input");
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
    assert!(!install(&output).status.success());
    assert!(!output.exists());
    fs::write(&output, b"existing public test data").unwrap();
    assert!(!install(&output).status.success());
    assert_eq!(fs::read(output).unwrap(), b"existing public test data");
}
