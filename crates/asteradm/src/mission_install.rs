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
#[path = "tests/mission_install.rs"]
mod tests;
