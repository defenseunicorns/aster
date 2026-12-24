use crate::Error;
use aster_mesh::MAX_UNPROTECTED_PROVISIONING_BYTES;
use rustix::fs::{AtFlags, Mode, OFlags};
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

const CREDENTIAL_NAME: &str = "aster-provisioning.bundle";
pub(crate) const DEFAULT_OUTPUT: &str = "/etc/credstore.encrypted/aster-provisioning.bundle";

pub(crate) fn install(output: &Path) -> Result<(), Error> {
    if !rustix::process::geteuid().is_root() {
        return Err("mission install requires root".into());
    }
    install_with(output, std::io::stdin().lock(), encrypt)
}

fn install_with(
    output: &Path,
    input: impl Read,
    encrypt: impl FnOnce(&[u8]) -> Result<Vec<u8>, Error>,
) -> Result<(), Error> {
    let parent = output.parent().ok_or("output has no parent directory")?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let name = output.file_name().ok_or("output has no file name")?;
    let directory = File::from(rustix::fs::openat(
        rustix::fs::CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    match rustix::fs::statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => {
            return Err("output already exists; remove it before installing a replacement".into());
        }
        Err(rustix::io::Errno::NOENT) => (),
        Err(error) => return Err(error.into()),
    }
    let bundle = read_bundle(input)?;
    let encrypted = encrypt(&bundle)?;
    publish(&directory, name, &encrypted)
}

fn read_bundle(input: impl Read) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut bytes = Zeroizing::new(Vec::new());
    input
        .take((MAX_UNPROTECTED_PROVISIONING_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_UNPROTECTED_PROVISIONING_BYTES {
        return Err("mission bundle exceeds its size limit".into());
    }
    Ok(bytes)
}

fn encrypt(bundle: &[u8]) -> Result<Vec<u8>, Error> {
    encrypt_with_command(bundle, Command::new("/usr/bin/systemd-creds"))
}

fn encrypt_with_command(bundle: &[u8], mut command: Command) -> Result<Vec<u8>, Error> {
    let mut child = command
        .args(["encrypt", &format!("--name={CREDENTIAL_NAME}"), "-", "-"])
        .env_remove("SYSTEMD_CREDENTIAL_SECRET")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().ok_or("cannot open encryption input")?;
    let (written, output) = std::thread::scope(|scope| {
        let writer = scope.spawn(move || input.write_all(bundle));
        let output = child.wait_with_output();
        (writer.join(), output)
    });
    let output = output?;
    if !output.status.success() {
        return Err(format!(
            "systemd-creds encryption failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim_end()
        )
        .into());
    }
    written.map_err(|_| "encryption input writer failed")??;
    if output.stdout.is_empty() {
        return Err("systemd-creds returned no encrypted credential".into());
    }
    Ok(output.stdout)
}

fn publish(directory: &File, name: &std::ffi::OsStr, bytes: &[u8]) -> Result<(), Error> {
    let temporary = format!(".aster-mission-install-{}", std::process::id());
    let mut file = File::from(rustix::fs::openat(
        directory,
        temporary.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?);
    let result = (|| -> Result<(), Error> {
        file.write_all(bytes)?;
        file.sync_all()?;
        // linkat refuses any existing destination, including a symlink.
        rustix::fs::linkat(
            directory,
            temporary.as_str(),
            directory,
            name,
            AtFlags::empty(),
        )?;
        Ok(())
    })();
    rustix::fs::unlinkat(directory, temporary.as_str(), AtFlags::empty())?;
    directory.sync_all()?;
    result
}

#[cfg(test)]
mod tests {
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
        let root =
            std::env::temp_dir().join(format!("asteradm-install-paths-{}", std::process::id()));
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
}
