#![cfg(unix)]
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
};

#[test]
fn install_forwards_to_existing_systemd_installer() {
    let root =
        std::env::temp_dir().join(format!("asteradm-install-wrapper-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let installer = root.join("aster-credential-admin");
    fs::write(&installer, b"#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$RECEIPT/arguments\"\n/bin/cat > \"$RECEIPT/input\"\nexit 0\n").unwrap();
    fs::set_permissions(&installer, fs::Permissions::from_mode(0o700)).unwrap();
    let result = std::panic::catch_unwind(|| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_asteradm"))
            .args([
                "mission",
                "install",
                "--store=systemd-creds",
                "--operation",
                &"11".repeat(32),
                "--load-operation",
                &"22".repeat(32),
            ])
            .env("PATH", &root)
            .env("RECEIPT", &root)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"public wrapper test input")
            .unwrap();
        assert!(child.wait().unwrap().success());
        assert_eq!(
            fs::read(root.join("input")).unwrap(),
            b"public wrapper test input"
        );
        assert_eq!(
            fs::read_to_string(root.join("arguments")).unwrap(),
            format!(
                "install\n--operation\n{}\n--load-operation\n{}\n",
                "11".repeat(32),
                "22".repeat(32)
            )
        );
        fs::write(&installer, b"#!/bin/sh\nexit 23\n").unwrap();
        assert!(
            !Command::new(env!("CARGO_BIN_EXE_asteradm"))
                .args([
                    "mission",
                    "install",
                    "--store=systemd-creds",
                    "--operation",
                    &"11".repeat(32),
                    "--load-operation",
                    &"22".repeat(32)
                ])
                .env("PATH", &root)
                .stdin(Stdio::null())
                .status()
                .unwrap()
                .success()
        );
    });
    fs::remove_dir_all(root).unwrap();
    result.unwrap();
}
