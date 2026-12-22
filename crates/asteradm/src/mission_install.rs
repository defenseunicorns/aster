use crate::Error;
use aster_mesh::{MAX_UNPROTECTED_PROVISIONING_BYTES, ProfileProvisioningBundle};
use rustix::fs::{AtFlags, Mode, OFlags, ResolveFlags};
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
    let parent = output.parent().ok_or("output has no parent directory")?;
    let name = output.file_name().ok_or("output has no file name")?;
    if !output.is_absolute()
        || output
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err("output must be an absolute path without parent components".into());
    }
    let directory = File::from(rustix::fs::openat2(
        rustix::fs::CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?);
    let stat = rustix::fs::fstat(&directory)?;
    if stat.st_uid != 0 || stat.st_mode & 0o7777 != 0o700 {
        return Err("output directory must be root-owned with mode 0700".into());
    }
    // Retain the existing installer's persistent-filesystem requirement.
    if rustix::fs::fstatfs(&directory)?.f_type as i64 != 0xef53 {
        return Err("output directory must be on ext4".into());
    }
    match rustix::fs::statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => {
            return Err("output already exists; remove it before installing a replacement".into());
        }
        Err(rustix::io::Errno::NOENT) => (),
        Err(error) => return Err(error.into()),
    }
    require_host_key()?;
    let bundle = read_bundle(std::io::stdin().lock())?;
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
    ProfileProvisioningBundle::from_bytes(&bytes).map_err(|_| "mission bundle is invalid")?;
    Ok(bytes)
}

fn require_host_key() -> Result<(), Error> {
    // Check metadata only. systemd-creds owns access to the host key bytes.
    let key = rustix::fs::openat2(
        rustix::fs::CWD,
        "/var/lib/systemd/credential.secret",
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|_| "systemd host key is unavailable; configure it before installation")?;
    let stat = rustix::fs::fstat(&key)?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile
        || stat.st_uid != 0
        || stat.st_mode & 0o077 != 0
        || stat.st_nlink != 1
        || stat.st_size <= 0
        || stat.st_size > 64 * 1024
    {
        return Err("systemd host key metadata is invalid".into());
    }
    Ok(())
}

fn encrypt(bundle: &[u8]) -> Result<Vec<u8>, Error> {
    let mut child = Command::new("/usr/bin/systemd-creds")
        .args([
            "encrypt",
            "--with-key=host",
            &format!("--name={CREDENTIAL_NAME}"),
            "-",
            "-",
        ])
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
            "systemd-creds host encryption failed ({}): {}",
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
    fn raw_bundle_is_validated_without_changing_bytes() {
        let bundle =
            include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle");
        assert!(read_bundle(bundle.as_slice()).unwrap().as_slice() == bundle);
        assert!(read_bundle(b"invalid".as_slice()).is_err());
        assert!(
            read_bundle(std::io::repeat(0).take((MAX_UNPROTECTED_PROVISIONING_BYTES + 1) as u64))
                .is_err()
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
