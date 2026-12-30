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
        // The host credential key and sudo access must already be provisioned.
        Self::new()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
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
    Command::new("sh")
        .args([
            "-c",
            "umask 000; exec \"$@\"",
            "sh",
            env!("CARGO_BIN_EXE_asteradm"),
            "mission",
            "init",
            "sample",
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
fn unavailable_elevation_leaves_no_secret() {
    assert!(!rustix::process::geteuid().is_root());
    let temp = Temp::new();
    let authority = temp.0.join("authority");
    let result = Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .env("PATH", "")
        .args(["mission", "init", "sample", "--authority"])
        .arg(&authority)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!authority.join("root-secret.cred").exists());
}

#[test]
fn preserves_existing_root_secret() {
    let temp = Temp::privileged();
    fs::write(temp.0.join("root-secret.cred"), b"existing").unwrap();
    fs::write(temp.0.join("unrelated"), b"keep").unwrap();
    assert!(!init(&temp.0).status.success());
    assert_eq!(
        fs::read(temp.0.join("root-secret.cred")).unwrap(),
        b"existing"
    );
    assert_eq!(fs::read(temp.0.join("unrelated")).unwrap(), b"keep");
    assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 2);
}

#[test]
fn missing_encryptor_leaves_no_output_files() {
    let temp = Temp::privileged();
    fs::write(temp.0.join("unrelated"), b"keep").unwrap();
    // No encryptor or elevation helper is available in this child.
    let result = Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .env("PATH", "")
        .args(["mission", "init", "sample", "--authority"])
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
        let mut command = Command::new(env!("CARGO_BIN_EXE_asteradm"));
        command.env_remove("XDG_DATA_HOME").env("HOME", &temp.0);
        let data = match data_home {
            None => temp.0.join(".local/share"),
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
        command.args(["mission", "init", "sample"]);
        assert_success(command.output().unwrap());
        assert_eq!(decrypt(&data.join("aster/missions/sample")).len(), 32);
    }
}

#[test]
fn failed_write_removes_partial_outputs() {
    let temp = Temp::privileged();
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
            "sample",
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
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(path.join("root-secret.cred"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(!path.join("state.json").exists());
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
}

#[test]
fn user_paths_and_helper_pipes_with_nonsecret_provider_fixture() {
    use std::os::unix::fs::MetadataExt;
    let temp = Temp::new();
    let bin = temp.0.join("bin");
    fs::create_dir(&bin).unwrap();
    let log = temp.0.join("commands");
    let sudo = bin.join("sudo");
    fs::write(
        &sudo,
        r#"#!/bin/sh
printf 'sudo\n' >> "$ASTER_TEST_COMMAND_LOG"
if [ "$1" = -n ]; then shift; fi
[ "$1" = -- ] || exit 70
shift
[ "$1" = systemd-creds ] || exit 71
exec "$@"
"#,
    )
    .unwrap();
    let provider = bin.join("systemd-creds");
    fs::write(
        &provider,
        r#"#!/bin/sh
printf '%s\n' "$@" >> "$ASTER_TEST_COMMAND_LOG"
/bin/cat > /dev/null
case "$*" in
'--with-key=host --name=root-secret.cred encrypt - -') printf 'nonsecret-encrypted-fixture' ;;
'--name=root-secret.cred decrypt - -') printf '0123456789abcdef0123456789abcdef' ;;
*) exit 72 ;;
esac
"#,
    )
    .unwrap();
    for path in [&sudo, &provider] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let command = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_asteradm"));
        command
            .env("PATH", &bin)
            .env("ASTER_TEST_COMMAND_LOG", &log)
            .env("HOME", &temp.0)
            .env("XDG_DATA_HOME", temp.0.join("data"));
        command
    };
    assert_success(
        command()
            .args(["mission", "init", "mission space"])
            .output()
            .unwrap(),
    );
    let secret = temp
        .0
        .join("data/aster/missions/mission space/root-secret.cred");
    assert_eq!(
        fs::metadata(&secret).unwrap().uid(),
        rustix::process::geteuid().as_raw()
    );
    let bundle = temp.0.join("node.bundle");
    assert_success(
        command()
            .args([
                "mission",
                "issue",
                "mission space",
                "--node",
                "node",
                "--grant",
                "relay:team:1",
                "--out",
            ])
            .arg(&bundle)
            .output()
            .unwrap(),
    );
    assert_eq!(
        fs::metadata(&bundle).unwrap().uid(),
        rustix::process::geteuid().as_raw()
    );
    let bytes = Zeroizing::new(fs::read(&bundle).unwrap());
    let sealer = aster_mesh::ReferenceEnvelopeSealer::open(
        aster_mesh::ProvisioningBundle::from_bytes(&bytes).unwrap(),
    )
    .unwrap();
    assert!(sealer.can_route_event(&aster_mesh::Scope::new("team").unwrap(), 1));
    let calls = fs::read_to_string(log).unwrap();
    assert!(calls.contains("--with-key=host\n--name=root-secret.cred\nencrypt\n-\n-\n"));
    assert!(calls.contains("--name=root-secret.cred\ndecrypt\n-\n-\n"));
    assert_eq!(
        calls.lines().filter(|line| *line == "sudo").count(),
        if rustix::process::geteuid().is_root() {
            0
        } else {
            2
        }
    );
}
