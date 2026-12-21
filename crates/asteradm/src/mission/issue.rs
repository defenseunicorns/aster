use crate::Error;
use aster_mesh::{
    ProvisioningAccess, ProvisioningBundle, ReferenceEnvelopeSealer, ReferenceProvisioner, Scope,
    Topic,
};
use rustix::fs::{AtFlags, Mode, OFlags, open, openat, renameat, unlinkat};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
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

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    grants: Vec<Grant>,
    control_authority: bool,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Issued {
    node: String,
    serial: u64,
    identity: [u8; 32],
    request: Request,
    encrypted_bundle: Vec<u8>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u32,
    next_serial: u64,
    issued: Vec<Issued>,
    #[serde(default)]
    registry: Vec<u8>,
}

pub(super) fn issue(
    authority: &Path,
    node: &str,
    grants: &[String],
    control_authority: bool,
    out: &Path,
) -> Result<u64, Error> {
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
    let request = Request {
        grants,
        control_authority,
    };
    // The authority directory is stable while state.json is atomically replaced.
    let directory = File::from(open(
        authority,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    directory.lock()?;
    let mut state: State = serde_json::from_slice(&read(&directory, "state.json")?)?;
    let mut provisioner = restore(&directory, &state)?;
    match std::fs::symlink_metadata(out) {
        Ok(_) => return Err("output path already exists".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    let (serial, bytes) = if let Some(saved) = state.issued.iter().find(|saved| saved.node == node)
    {
        if saved.request != request {
            return Err("node label already has a different issuance request".into());
        }
        let bytes = credential("decrypt", "issued-bundle.cred", &saved.encrypted_bundle)?;
        let service = ReferenceEnvelopeSealer::open(ProvisioningBundle::from_bytes(&bytes)?)?;
        if service.identity() != saved.identity {
            return Err("saved bundle does not match its issuance record".into());
        }
        (saved.serial, bytes)
    } else {
        let serial = state.next_serial;
        let next_serial = serial.checked_add(1).ok_or("issuance serial exhausted")?;
        let accesses = request
            .grants
            .iter()
            .map(Grant::access)
            .collect::<Result<Vec<_>, _>>()?;
        let bundle = if control_authority {
            provisioner.issue_control_authority(serial, &accesses)?
        } else {
            provisioner.issue_node(serial, &accesses)?
        };
        let bytes = Zeroizing::new(bundle.to_bytes()?);
        let identity = ReferenceEnvelopeSealer::open(bundle)?.identity();
        let encrypted_bundle = credential("encrypt", "issued-bundle.cred", &bytes)?.to_vec();
        state.registry = provisioner.export_rekey_registry()?;
        state.next_serial = next_serial;
        state.issued.push(Issued {
            node: node.into(),
            serial,
            identity,
            request,
            encrypted_bundle,
        });
        save(&directory, &state)?;
        (serial, bytes)
    };
    // Also completes a directory sync after a prior rename whose sync failed.
    directory.sync_all()?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)?;
    output.write_all(&bytes)?;
    output.sync_all()?;
    Ok(serial)
}

fn restore(directory: &File, state: &State) -> Result<ReferenceProvisioner, Error> {
    let count = u64::try_from(state.issued.len())?;
    if state.version != 1
        || state.next_serial != count.checked_add(1).ok_or("invalid issuance count")?
    {
        return Err("invalid authority issuance state".into());
    }
    let mut labels = BTreeSet::new();
    let mut identities = BTreeSet::new();
    for (index, saved) in state.issued.iter().enumerate() {
        if saved.serial != u64::try_from(index)? + 1
            || !labels.insert(&saved.node)
            || !identities.insert(saved.identity)
        {
            return Err("inconsistent authority issuance records".into());
        }
    }
    let seed = credential(
        "decrypt",
        "root-secret.cred",
        &read(directory, "root-secret.cred")?,
    )?;
    let mut seed_array = Zeroizing::new([0u8; 32]);
    if seed.len() != seed_array.len() {
        return Err("invalid mission seed length".into());
    }
    seed_array.copy_from_slice(&seed);
    let mut provisioner = ReferenceProvisioner::from_seed(*seed_array)?;
    if count == 0 {
        if !state.registry.is_empty() {
            return Err("unexpected registry in empty issuance state".into());
        }
    } else {
        provisioner.import_rekey_registry_at_least(&state.registry, count)?;
        if provisioner.rekey_registry_generation() != count
            || provisioner
                .rekey_registry_recipient_nodes()
                .collect::<BTreeSet<_>>()
                != identities
        {
            return Err("registry does not match issuance state".into());
        }
    }
    Ok(provisioner)
}

fn read(directory: &File, name: &str) -> Result<Vec<u8>, Error> {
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

fn save(directory: &File, state: &State) -> Result<(), Error> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce)?;
    let name = format!(".state-{:x?}.tmp", nonce);
    let mut file = File::from(openat(
        directory,
        name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?);
    let result = (|| {
        serde_json::to_writer(&mut file, state)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        renameat(directory, name.as_str(), directory, "state.json")?;
        directory.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = unlinkat(directory, name.as_str(), AtFlags::empty());
    }
    result
}

fn credential(operation: &str, name: &str, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut command = Command::new("systemd-creds");
    command.arg(format!("--name={name}"));
    if operation == "encrypt" {
        command.arg("--with-key=host");
    }
    let mut child = command
        .args([operation, "-", "-"])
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
            "systemd-creds {operation} failed ({}): {}",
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
