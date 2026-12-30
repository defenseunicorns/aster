use std::{
    fs::{DirBuilder, File},
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use rustix::fs::{AtFlags, Mode, OFlags, open, openat, statat};
use zeroize::Zeroizing;

use crate::{Error, cli::MissionCommand};

mod issue;

pub(crate) fn run(
    command: MissionCommand,
    json: bool,
    paths: aster_mesh::paths::Paths,
) -> Result<String, Error> {
    let path = match &command {
        MissionCommand::Init {
            authority,
            mission_name,
        } => match authority {
            Some(path) => path.clone(),
            None => paths.mission_directory(mission_name)?,
        },
        MissionCommand::Issue {
            root_secret,
            mission_name,
            ..
        } => match root_secret {
            Some(path) => path.clone(),
            None => paths
                .mission_directory(mission_name)?
                .join("root-secret.cred"),
        },
    };
    let path = std::path::absolute(path)?;
    match command {
        MissionCommand::Init { .. } => {
            init(&path)?;
            let display = path.to_string_lossy();
            if json {
                Ok(format!("{}\n", serde_json::json!({"authority": display})))
            } else {
                Ok(format!("Created mission authority at {display}\n"))
            }
        }
        MissionCommand::Issue {
            node,
            grants,
            control_authority,
            out,
            ..
        } => {
            let out = issue_output_path(&node, out);
            let serial = issue::issue(&path, &node, &grants, control_authority, &out)?;
            let display = out.to_string_lossy();
            if json {
                Ok(format!(
                    "{}\n",
                    serde_json::json!({"node": node, "serial": serial, "out": display})
                ))
            } else {
                Ok(format!(
                    "Issued bundle for {node} at {display} (serial {serial})\n"
                ))
            }
        }
    }
}

fn issue_output_path(node: &str, out: Option<PathBuf>) -> PathBuf {
    out.unwrap_or_else(|| PathBuf::from(format!("./{node}.bundle")))
}

fn init(path: &Path) -> Result<(), Error> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    let directory = File::from(open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    match statat(&directory, "root-secret.cred", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => return Err("root-secret.cred already exists".into()),
        Err(rustix::io::Errno::NOENT) => (),
        Err(error) => return Err(error.into()),
    }
    rustix::fs::fchmod(&directory, Mode::from_raw_mode(0o700))?;
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed)?;
    let encrypted = encrypt(&seed)?;
    let mut file = File::from(openat(
        &directory,
        "root-secret.cred",
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?);
    let result = (|| {
        file.write_all(&encrypted)?;
        file.sync_all()?;
        directory.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        rustix::fs::unlinkat(&directory, "root-secret.cred", AtFlags::empty())
            .map_err(|_| "initialization failed and the partial file could not be removed")?;
        directory.sync_all()?;
    }
    result
}

fn encrypt(seed: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let mut child = credential_command()
        .args([
            "--with-key=host",
            "--name=root-secret.cred",
            "encrypt",
            "-",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let written = child
        .stdin
        .take()
        .ok_or("cannot open encryption input")?
        .write_all(seed);
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(format!("systemd-creds host encryption failed ({})", output.status).into());
    }
    written?;
    if output.stdout.is_empty() {
        return Err("systemd-creds returned no encrypted credential".into());
    }
    Ok(output.stdout)
}

// sudo reads authentication from the controlling terminal, not piped stdin.
fn credential_command() -> Command {
    credential_command_for(
        rustix::process::geteuid().is_root(),
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .is_ok(),
    )
}

fn credential_command_for(root: bool, terminal: bool) -> Command {
    if root {
        return Command::new("systemd-creds");
    }
    let mut command = Command::new("sudo");
    if !terminal {
        command.arg("-n");
    }
    command.args(["--", "systemd-creds"]);
    command
}

#[cfg(test)]
#[path = "tests/mission.rs"]
mod tests;
