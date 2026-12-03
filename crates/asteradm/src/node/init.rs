use super::Error;
use aster_iroh::{EndpointId, SecretKey};
use rustix::fs::{AtFlags, Mode, OFlags, mkdirat, open, openat, statat, unlinkat};
use std::{fs::File, io::Write, path::Path};
use zeroize::Zeroizing;

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

pub(super) fn init(path: &Path, force: bool) -> Result<EndpointId, Error> {
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    let name = path.file_name().ok_or("state must name a node directory")?;
    let parent = open(
        path.parent().ok_or("state parent missing")?,
        DIRECTORY,
        Mode::empty(),
    )?;
    path.to_str()
        .ok_or("state path must be UTF-8 for agent JSON configuration")?;
    match mkdirat(&parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => (),
        Err(error) => return Err(error.into()),
    }
    let directory: File = openat(&parent, name, DIRECTORY, Mode::empty())?.into();
    // Check all names before generating secrets or writing any file. Do not
    // follow links: a dangling link is also an existing directory entry.
    if !force {
        for name in ["identity.key", "api-token", "agent.json"] {
            match statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(_) => return Err(format!("{name} already exists").into()),
                Err(rustix::io::Errno::NOENT) => (),
                Err(error) => return Err(error.into()),
            }
        }
    }
    let config = initial_config(&path)?;
    let identity = SecretKey::generate();
    // Write through the retained directory, rather than resolving a pathname
    // again inside NodeIdentity::load_or_create. Its on-disk format is 32 bytes.
    create(
        &directory,
        "identity.key",
        &Zeroizing::new(identity.to_bytes())[..],
        force,
    )?;
    let mut entropy = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *entropy)?;
    let token = Zeroizing::new(
        entropy
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    );
    create(&directory, "api-token", token.as_bytes(), force)?;
    create(&directory, "agent.json", &config, force)?;
    directory.sync_all()?;
    File::from(parent).sync_all()?;
    Ok(identity.public())
}

fn create(directory: &File, name: &str, bytes: &[u8], force: bool) -> Result<(), Error> {
    if force {
        // Replace the entry, never truncate a symlink or hardlink target.
        match unlinkat(directory, name, AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => (),
            Err(error) => return Err(error.into()),
        }
    }
    let mut file = File::from(openat(
        directory,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?);
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn initial_config(path: &Path) -> Result<Vec<u8>, Error> {
    let config = serde_json::json!({
        "schema_version": 1,
        "state": { "directory": path },
        "application": { "listen": "127.0.0.1:8181" },
        "health": { "listen": "127.0.0.1:8182" },
        "mesh": { "bind": "127.0.0.1:8183", "sync_interval_ms": 500, "emission_policy": "normal", "peers": [] },
        "credentials": {
            "client_token_file": path.join("api-token"),
            "mission_secret_ref_file": path.join("mission-ref"),
            "mission_load_id": "00".repeat(32)
        },
        "storage": { "max_items": 10000, "max_payload_bytes": 67108864,
            "operations": { "max_records": 1000000, "max_logical_bytes": 201326592, "emergency_reserve": 10000 }
        }
    });
    let mut bytes = serde_json::to_vec_pretty(&config)?;
    bytes.push(b'\n');
    aster_agent::config::validate_config_bytes(&bytes)?;
    Ok(bytes)
}
