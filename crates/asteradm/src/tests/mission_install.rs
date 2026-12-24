use super::*;
use std::{fs, os::unix::fs::PermissionsExt};

#[test]
fn opaque_input_is_bounded_without_changing_bytes() {
    let bundle = b"nonsecret opaque input\0\xff";
    assert_eq!(read_bundle(bundle.as_slice()).unwrap().as_slice(), bundle);
    assert!(read_bundle(b"".as_slice()).unwrap().is_empty());
    assert_eq!(
        read_bundle(std::io::repeat(0).take(MAX_UNPROTECTED_PROVISIONING_BYTES as u64))
            .unwrap()
            .len(),
        MAX_UNPROTECTED_PROVISIONING_BYTES
    );
    assert!(
        read_bundle(std::io::repeat(0).take((MAX_UNPROTECTED_PROVISIONING_BYTES + 1) as u64))
            .is_err()
    );
}

#[test]
fn encryption_uses_default_key_selection_and_named_stdin() {
    let mut command = Command::new("/bin/sh");
    command.args([
        "-c",
        r#"
            test "$#" = 4 &&
            test "$1" = encrypt &&
            test "$2" = --name=aster-provisioning.bundle &&
            test "$3" = - && test "$4" = - &&
            test "${SYSTEMD_CREDENTIAL_SECRET+x}" != x || exit 1
            test "$(cat)" = 'opaque dummy input' || exit 2
            printf 'dummy ciphertext'
        "#,
        "fake-systemd-creds",
    ]);
    command.env("SYSTEMD_CREDENTIAL_SECRET", "nonsecret test marker");
    assert_eq!(
        encrypt_with_command(b"opaque dummy input", command).unwrap(),
        b"dummy ciphertext"
    );
    for script in ["exit 1", "cat >/dev/null"] {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        assert!(encrypt_with_command(b"dummy", command).is_err());
    }
}

#[test]
fn installs_opaque_input_in_existing_directories() {
    const CHILD: &str = "ASTERADM_INSTALL_PATH_TEST";
    if std::env::var_os(CHILD).is_some() {
        let root = std::env::current_dir().unwrap();
        fs::create_dir("directory").unwrap();
        fs::set_permissions("directory", fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("directory", "linked").unwrap();
        for path in [
            root.join("directory/absolute"),
            "directory/relative".into(),
            "bare".into(),
            "directory/../parent".into(),
            "linked/symlink-parent".into(),
        ] {
            install_with(&path, b"opaque dummy input".as_slice(), |input| {
                assert_eq!(input, b"opaque dummy input");
                Ok(b"dummy ciphertext".to_vec())
            })
            .unwrap();
            assert_eq!(fs::read(&path).unwrap(), b"dummy ciphertext");
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert!(
                install_with(&path, b"".as_slice(), |_| panic!(
                    "must reject before encryption"
                ))
                .is_err()
            );
            assert_eq!(fs::read(&path).unwrap(), b"dummy ciphertext");
        }
        std::os::unix::fs::symlink("missing-target", "dangling").unwrap();
        for path in ["missing/output", "dangling"] {
            assert!(
                install_with(Path::new(path), b"".as_slice(), |_| panic!(
                    "must reject before encryption"
                ))
                .is_err()
            );
        }
        assert!(!Path::new("missing").exists());
        assert_eq!(
            fs::read_link("dangling").unwrap(),
            Path::new("missing-target")
        );
        assert!(
            install_with(Path::new("failed"), b"dummy".as_slice(), |_| Err(
                "fake encrypt failure".into()
            ))
            .is_err()
        );
        assert!(!Path::new("failed").exists());
        return;
    }
    let root = std::env::temp_dir().join(format!("asteradm-install-paths-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let result = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "mission_install::tests::installs_opaque_input_in_existing_directories",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .current_dir(&root)
        .output()
        .unwrap();
    fs::remove_dir_all(root).unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn publishes_private_file_without_replacing_existing_output() {
    let root = std::env::temp_dir().join(format!("asteradm-publish-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let result = std::panic::catch_unwind(|| {
        let directory = File::open(&root).unwrap();
        let name = std::ffi::OsStr::new(CREDENTIAL_NAME);
        publish(&directory, name, b"public test ciphertext").unwrap();
        assert_eq!(
            fs::metadata(root.join(name)).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(publish(&directory, name, b"replacement").is_err());
        assert_eq!(
            fs::read(root.join(name)).unwrap(),
            b"public test ciphertext"
        );
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
    });
    fs::remove_dir_all(root).unwrap();
    result.unwrap();
}
