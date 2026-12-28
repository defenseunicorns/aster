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

mod issue;

pub(crate) fn run(command: MissionCommand, json: bool) -> Result<String, Error> {
    if let MissionCommand::Install {
        store: crate::cli::MissionStore::SystemdCreds,
        output,
    } = command
    {
        #[cfg(not(target_os = "linux"))]
        return Err("systemd credential installation requires Linux".into());
        #[cfg(target_os = "linux")]
        {
            let output = output.unwrap_or_else(|| crate::mission_install::DEFAULT_OUTPUT.into());
            crate::mission_install::install(&output)?;
            return if json {
                Ok(format!("{}\n", serde_json::json!({"path": output})))
            } else {
                Ok(format!(
                    "Installed mission credential at {}\n",
                    output.display()
                ))
            };
        }
    }
    let path = match &command {
        MissionCommand::Install { .. } => unreachable!(),
        MissionCommand::Init { authority } => match authority {
            Some(path) => path.clone(),
            None => default_authority()?,
        },
        MissionCommand::Issue { root_secret, .. } => match root_secret {
            Some(path) => path.clone(),
            None => default_authority()?.join("root-secret.cred"),
        },
    };
    let path = std::path::absolute(path)?;
    match command {
        MissionCommand::Install { .. } => unreachable!(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, Command};
    use clap::Parser;

    #[test]
    fn issue_output_defaults_to_label_and_preserves_explicit_paths() {
        for output in [
            None,
            Some("../custom name.bundle"),
            Some("/var/tmp/custom.bundle"),
        ] {
            let mut args = vec![
                "asteradm",
                "mission",
                "issue",
                "--node",
                "Node-1.example",
                "--grant",
                "relay:team:1",
            ];
            if let Some(path) = output {
                args.extend(["--out", path]);
            }
            let Command::Mission {
                command: MissionCommand::Issue { node, out, .. },
            } = Cli::try_parse_from(args).unwrap().command
            else {
                panic!("expected mission issue")
            };
            let path = issue_output_path(&node, out);
            assert_eq!(
                path.as_os_str(),
                output.unwrap_or("./Node-1.example.bundle")
            );
            if output.is_none() {
                assert_eq!(
                    std::path::absolute(path).unwrap(),
                    std::env::current_dir()
                        .unwrap()
                        .join("Node-1.example.bundle")
                );
            }
        }
    }
}
