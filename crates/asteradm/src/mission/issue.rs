use crate::Error;
use aster_mesh::{ProvisioningAccess, ReferenceProvisioner, Scope, Topic};
use rustix::fs::{Mode, OFlags, open, openat};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Grant {
    kind: String,
    scope: String,
    epochs: Vec<u64>,
    topics: Vec<String>,
}
impl Grant {
    fn parse(value: &str) -> Result<Self, Error> {
        let parts: Vec<_> = value.split(':').collect();
        if !(3..=4).contains(&parts.len()) {
            return Err("grant must be type:scope:epochs[:topics]".into());
        }
        let mut epochs = parts[2]
            .split(',')
            .map(str::parse)
            .collect::<Result<Vec<u64>, _>>()?;
        epochs.sort_unstable();
        epochs.dedup();
        let mut topics = parts
            .get(3)
            .map(|part| part.split(',').map(str::to_owned).collect::<Vec<_>>())
            .unwrap_or_default();
        topics.sort();
        topics.dedup();
        let grant = Self {
            kind: parts[0].into(),
            scope: parts[1].into(),
            epochs,
            topics,
        };
        grant.access()?;
        Ok(grant)
    }
    fn access(&self) -> Result<ProvisioningAccess, Error> {
        let scope = Scope::new(self.scope.clone())?;
        let topics = self
            .topics
            .iter()
            .map(|topic| Topic::new(topic.clone()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(match self.kind.as_str() {
            "member" => ProvisioningAccess::member(scope, self.epochs.clone(), topics)?,
            "content-only" => ProvisioningAccess::content_only(scope, self.epochs.clone(), topics)?,
            "relay" if topics.is_empty() => ProvisioningAccess::relay(scope, self.epochs.clone())?,
            _ => return Err("grant type must be member, relay, or content-only; relay grants do not accept topics".into()),
        })
    }
}

pub(super) fn issue(
    root_secret: &Path,
    node: &str,
    grants: &[String],
    control_authority: bool,
    out: &Path,
) -> Result<String, Error> {
    if !rustix::process::geteuid().is_root() {
        return Err("mission issue requires root".into());
    }
    if node.is_empty() || grants.is_empty() {
        return Err("a node label and at least one grant are required".into());
    }
    let mut grants = grants
        .iter()
        .map(|grant| Grant::parse(grant))
        .collect::<Result<Vec<_>, _>>()?;
    grants.sort();
    grants.dedup();
    match std::fs::symlink_metadata(out) {
        Ok(_) => return Err("output path already exists".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    let directory = File::from(open(
        root_secret
            .parent()
            .ok_or("root secret path has no parent")?,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let name = root_secret
        .file_name()
        .ok_or("root secret path has no file name")?;
    let mut provisioner = restore(&directory, Path::new(name))?;
    let accesses = grants
        .iter()
        .map(Grant::access)
        .collect::<Result<Vec<_>, _>>()?;
    let bundle = if control_authority {
        provisioner.issue_control_authority(&accesses)?
    } else {
        provisioner.issue_node(&accesses)?
    };
    let serial = bundle.serial().to_string();
    let bytes = Zeroizing::new(bundle.to_bytes()?);
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)?;
    output.write_all(&bytes)?;
    output.sync_all()?;
    Ok(serial)
}

fn restore(directory: &File, name: &Path) -> Result<ReferenceProvisioner, Error> {
    let seed = decrypt(&read(directory, name)?)?;
    let mut seed_array = Zeroizing::new([0u8; 32]);
    if seed.len() != seed_array.len() {
        return Err("invalid mission seed length".into());
    }
    seed_array.copy_from_slice(&seed);
    Ok(ReferenceProvisioner::from_seed(*seed_array)?)
}

fn read(directory: &File, name: &Path) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    File::from(openat(
        directory,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
    .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn decrypt(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut child = Command::new("systemd-creds")
        .args(["--name=root-secret.cred", "decrypt", "-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().ok_or("cannot open credential input")?;
    let (written, output) = std::thread::scope(|scope| {
        let writer = scope.spawn(move || input.write_all(bytes));
        let output = child.wait_with_output();
        (writer.join(), output)
    });
    let output = output?;
    let stdout = Zeroizing::new(output.stdout);
    if !output.status.success() {
        return Err(format!(
            "systemd-creds decrypt failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim_end()
        )
        .into());
    }
    written.map_err(|_| "credential input writer failed")??;
    if stdout.is_empty() {
        return Err("systemd-creds returned an empty credential".into());
    }
    Ok(stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_grants_using_existing_name_rules() {
        for value in [
            "member:team/alpha:1:telemetry,messages",
            "relay:team/bravo:0,1,2",
            "content-only:team/charlie:1:telemetry",
        ] {
            assert!(Grant::parse(value).unwrap().access().is_ok());
        }
        for value in [
            "member:team/alpha:1",
            "content-only:team/alpha:1",
            "relay:team/bravo:1:telemetry",
            "unknown:team/alpha:1",
            "member:team/alpha:1:*",
            "relay:team/*:1",
            "relay:team/alpha:*",
            "relay:team/alpha:1,",
            "relay:team/alpha:",
            "relay:team//alpha:1",
            "member:team/alpha:1:telemetry:messages",
            "member:team/alpha:1:telemetry,",
            "member:team/alpha:18446744073709551616:telemetry",
        ] {
            assert!(Grant::parse(value).is_err());
        }
    }

    #[test]
    fn grant_lists_have_canonical_order_and_no_duplicates() {
        assert_eq!(
            Grant::parse("member:team/alpha:2,1,1:telemetry,messages,telemetry").unwrap(),
            Grant::parse("member:team/alpha:1,2:messages,telemetry").unwrap()
        );
    }
}
