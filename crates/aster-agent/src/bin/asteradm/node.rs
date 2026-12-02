use super::Error;
use aster_iroh::{EndpointId, SecretKey};
use rustix::fs::{Mode, OFlags, mkdirat, open, openat};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Component, Path},
};
use zeroize::Zeroizing;

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

pub(super) fn init(path: &Path) -> Result<EndpointId, Error> {
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    let name = path
        .file_name()
        .ok_or("state must name a new node directory")?;
    let mut parent = open("/", DIRECTORY, Mode::empty())?;
    for component in path.parent().ok_or("state parent missing")?.components() {
        match component {
            Component::RootDir => (),
            Component::Normal(name) => parent = openat(&parent, name, DIRECTORY, Mode::empty())?,
            _ => return Err("state path must not contain . or ..".into()),
        }
    }
    let config = initial_config(&path)?;
    let fresh = match mkdirat(&parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => true,
        Err(rustix::io::Errno::EXIST) => false,
        Err(error) => return Err(error.into()),
    };
    let directory: File = openat(&parent, name, DIRECTORY, Mode::empty())?.into();
    let metadata = directory.metadata()?;
    if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o7777 != 0o700 {
        return Err("state directory must be owned by the current user with mode 0700".into());
    }
    rustix::fs::flock(
        &directory,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    )?;
    if !fresh {
        return validate_existing(&directory, &path);
    }
    let identity = SecretKey::generate();
    // Write through the retained directory, rather than resolving a pathname
    // again inside NodeIdentity::load_or_create. Its on-disk format is 32 bytes.
    create(
        &directory,
        "identity.key",
        &Zeroizing::new(identity.to_bytes())[..],
    )?;
    let mut entropy = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *entropy)?;
    let token = Zeroizing::new(
        entropy
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    );
    create(&directory, "api-token", token.as_bytes())?;
    create(&directory, "agent.json", &config)?;
    directory.sync_all()?;
    File::from(parent).sync_all()?;
    Ok(identity.public())
}

fn validate_existing(directory: &File, path: &Path) -> Result<EndpointId, Error> {
    // Init only recognizes its own three-file state. Refuse used/terminal node
    // stores rather than opening a database that could recover or mutate them.
    for entry in rustix::fs::Dir::read_from(directory)? {
        let entry = entry?;
        if !matches!(
            entry.file_name().to_bytes(),
            b"." | b".." | b"identity.key" | b"api-token" | b"agent.json"
        ) {
            return Err("state contains files beyond initialization; refusing to modify it".into());
        }
    }
    let key = read_private(directory, "identity.key", 32)?;
    if key.len() != 32 || key.iter().all(|byte| *byte == 0) {
        return Err("identity.key is corrupt or zeroized".into());
    }
    let token = read_private(directory, "api-token", 64)?;
    if token.len() != 64
        || !token.iter().all(u8::is_ascii_hexdigit)
        || token.iter().all(|byte| *byte == b'0')
    {
        return Err("api-token is corrupt or zeroized".into());
    }
    aster_agent::ClientToken::from_bytes(token.to_vec())?;
    let config = read_private(directory, "agent.json", 1024 * 1024)?;
    let config = aster_agent::config::validate_config_bytes(&config)?;
    if config.state() != path
        || config.credential_paths().client_token_file() != path.join("api-token")
    {
        return Err("agent.json does not refer to this node's state and API token".into());
    }
    let mut exact = Zeroizing::new([0u8; 32]);
    exact.copy_from_slice(&key);
    Ok(SecretKey::from_bytes(&exact).public())
}

fn read_private(directory: &File, name: &str, limit: u64) -> Result<Zeroizing<Vec<u8>>, Error> {
    let file = File::from(
        openat(
            directory,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| format!("cannot open {name}; state is partial or unsafe"))?,
    );
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
        || metadata.len() > limit
    {
        return Err(format!(
            "{name} must be a private, bounded, singly linked regular file with mode 0600"
        )
        .into());
    }
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(format!("{name} exceeds its size limit").into());
    }
    Ok(bytes)
}

fn create(directory: &File, name: &str, bytes: &[u8]) -> Result<(), Error> {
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
    path.to_str()
        .ok_or("state path must be UTF-8 for agent JSON configuration")?;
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
