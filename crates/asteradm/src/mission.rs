use crate::{Error, cli::MissionCommand};
use rustix::fs::{AtFlags, Mode, OFlags, open, openat, statat};
use std::{
    fs::{DirBuilder, File},
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

pub(crate) fn run(command: MissionCommand, json: bool) -> Result<String, Error> {
    let authority = match command {
        MissionCommand::Init { authority } => authority,
        MissionCommand::Install {
            store: crate::cli::MissionStore::SystemdCreds,
            operation,
            load_operation,
        } => {
            if json {
                return Err(
                    "mission install does not support --json; installer output is passed through"
                        .into(),
                );
            }
            let status = Command::new("aster-credential-admin")
                .args([
                    "install",
                    "--operation",
                    &operation,
                    "--load-operation",
                    &load_operation,
                ])
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .status()?;
            if !status.success() {
                return Err("systemd credential installation failed".into());
            }
            return Ok(String::new());
        }
    };
    let path = match authority {
        Some(path) => path,
        None => default_authority()?,
    };
    let path = std::path::absolute(path)?;
    let display = path.to_string_lossy();
    init(&path)?;
    if json {
        Ok(format!("{}\n", serde_json::json!({"authority": display})))
    } else {
        Ok(format!("Created mission authority at {display}\n"))
    }
}

fn default_authority() -> Result<PathBuf, Error> {
    let data = std::env::var_os("XDG_DATA_HOME").filter(|value| !value.is_empty());
    let data = match data {
        Some(data) => PathBuf::from(data),
        None => PathBuf::from(
            std::env::var_os("HOME")
                .filter(|value| !value.is_empty())
                .ok_or("HOME is not set")?,
        )
        .join(".local/share"),
    };
    Ok(data.join("aster/authority"))
}

fn init(path: &Path) -> Result<(), Error> {
    if !rustix::process::geteuid().is_root() {
        return Err("mission init requires root".into());
    }
    DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    let directory = File::from(open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    for name in ["root-secret.cred", "state.json"] {
        match statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => return Err(format!("{name} already exists").into()),
            Err(rustix::io::Errno::NOENT) => (),
            Err(error) => return Err(error.into()),
        }
    }
    rustix::fs::fchmod(&directory, Mode::from_raw_mode(0o700))?;
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed)?;
    let encrypted = encrypt(&seed)?;
    let mut created = Vec::new();
    let result = (|| {
        create(&directory, "root-secret.cred", &encrypted, &mut created)?;
        create(
            &directory,
            "state.json",
            b"{\"version\":1,\"next_serial\":1,\"issued\":[]}\n",
            &mut created,
        )?;
        directory.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        for name in created.into_iter().rev() {
            rustix::fs::unlinkat(&directory, name, AtFlags::empty())
                .map_err(|_| "initialization failed and partial files could not be removed")?;
        }
        directory.sync_all()?;
    }
    result
}

fn encrypt(seed: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let mut child = Command::new("systemd-creds")
        .args([
            "--with-key=host",
            "--name=root-secret.cred",
            "encrypt",
            "-",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let written = child
        .stdin
        .take()
        .ok_or("cannot open encryption input")?
        .write_all(seed);
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(format!(
            "systemd-creds host encryption failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim_end()
        )
        .into());
    }
    written?;
    if output.stdout.is_empty() {
        return Err("systemd-creds returned no encrypted credential".into());
    }
    Ok(output.stdout)
}

fn create(
    directory: &File,
    name: &'static str,
    bytes: &[u8],
    created: &mut Vec<&'static str>,
) -> Result<(), Error> {
    let mut file = File::from(openat(
        directory,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?);
    created.push(name);
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
