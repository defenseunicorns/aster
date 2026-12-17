use aster_agent::sdk::{NumberedEventSdkError, PublicationJournal};
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq)]
pub enum Preparation {
    Existing,
    Initialize,
    Reconstruct,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Identity {
    pub path: PathBuf,
    pub client_id: Vec<u8>,
}

impl Identity {
    pub fn set_option(&mut self, name: &str, value: String) -> Result<(), &'static str> {
        match name {
            "--journal" => {
                if value.is_empty() {
                    return Err("publication journal path must not be empty");
                }
                self.path = value.into();
            }
            "--client-id" => {
                if !(1..=64).contains(&value.len()) {
                    return Err("publication client ID must contain 1–64 UTF-8 bytes");
                }
                self.client_id = value.into_bytes();
            }
            _ => unreachable!("publication identity option"),
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.client_id.len() > 64 {
            return Err("publication client ID must contain 1–64 UTF-8 bytes");
        }
        Ok(())
    }

    /// Resolve defaults only after argument validation, never during parsing.
    fn resolve(&mut self, address: std::net::SocketAddr, mode: Preparation) -> Result<(), String> {
        if self.client_id.is_empty() {
            self.client_id = default_client_id(mode == Preparation::Initialize)?;
        }
        if self.path.as_os_str().is_empty() {
            let root = xdg_root("XDG_STATE_HOME", ".local/state")?;
            let directory = root
                .join("aster/asterctl")
                .join(path_component(&self.client_id))
                .join(format!("{}_{}", address.ip(), address.port()));
            if mode != Preparation::Existing {
                private_directory(&directory).map_err(local_error)?;
            }
            // Resolve aliases only for the automatically selected directory.
            // Explicit journal paths retain the SDK's pathname checks.
            let directory = match directory.canonicalize() {
                Ok(path) => path,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => directory,
                Err(error) => return Err(local_error(error)),
            };
            self.path = directory.join("journal.redb");
        }
        Ok(())
    }

    pub fn prepare(
        &mut self,
        address: std::net::SocketAddr,
        mode: Preparation,
    ) -> Result<Option<std::fs::File>, String> {
        let automatic = self.path.as_os_str().is_empty();
        self.resolve(address, mode)?;
        if mode != Preparation::Initialize {
            return Ok(None);
        }
        let lock = if automatic {
            let lock = private_options()
                .create(true)
                .truncate(false)
                .open(self.path.with_file_name("journal.lock"))
                .map_err(local_error)?;
            wait_for_lock(&lock, "Publication journal").map_err(local_error)?;
            Some(lock)
        } else {
            None
        };
        match std::fs::symlink_metadata(&self.path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => self.initialize()?,
            Err(error) => return Err(local_error(error)),
        }
        Ok(lock)
    }

    pub fn initialize(&self) -> Result<(), String> {
        PublicationJournal::initialize(&self.path, &self.client_id).map_err(describe_error)
    }
}

fn local_error(error: std::io::Error) -> String {
    format!("cannot access asterctl defaults: {error}")
}

fn xdg_root(variable: &str, fallback: &str) -> Result<PathBuf, String> {
    if let Some(value) = std::env::var_os(variable).filter(|s| !s.is_empty()) {
        let path = PathBuf::from(value);
        if path.is_absolute() {
            return Ok(path);
        }
    }
    std::env::var_os("HOME")
        .filter(|s| !s.is_empty())
        .map(|home| PathBuf::from(home).join(fallback))
        .ok_or_else(|| format!("set {variable} or HOME to locate asterctl defaults"))
}

fn private_directory(path: &std::path::Path) -> std::io::Result<()> {
    // Open the existing anchor before creating entries that require its sync.
    let absolute = std::path::absolute(path)?;
    let mut ancestor = absolute.as_path();
    let (anchor, anchor_file) = loop {
        match std::fs::File::open(ancestor) {
            Ok(file) => break (ancestor.canonicalize()?, file),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ancestor = ancestor.parent().ok_or(error)?;
            }
            Err(error) => return Err(error),
        }
    };
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    // Sync every directory entry in the resolved chain, including existing
    // ancestors: a concurrent creator or a failed attempt may not have synced
    // them yet. Syncing only the leaf cannot preserve the path after power loss.
    for directory in path.canonicalize()?.ancestors() {
        if directory == anchor {
            anchor_file.sync_all()?;
            continue;
        }
        match std::fs::File::open(directory) {
            Ok(file) => file.sync_all()?,
            // An older ancestor may permit traversal without directory reads.
            Err(error)
                if error.kind() == std::io::ErrorKind::PermissionDenied
                    && anchor.starts_with(directory) =>
            {
                break;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn wait_for_lock(file: &std::fs::File, name: &str) -> std::io::Result<()> {
    use std::fs::TryLockError;
    use std::io::Write;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => {
                writeln!(
                    std::io::stderr().lock(),
                    "asterctl: {name} is in use. Retrying in 1 s. Press Ctrl+C to cancel."
                )?;
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            Err(TryLockError::Error(error)) => return Err(error),
        }
    }
}

fn private_options() -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options
}

fn uuid_v4(value: &[u8]) -> bool {
    value.len() == 36
        && value[14] == b'4'
        && matches!(value[19], b'8' | b'9' | b'a' | b'b')
        && value.iter().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                *b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(b)
            }
        })
}

fn path_component(id: &[u8]) -> String {
    if uuid_v4(id) {
        return String::from_utf8(id.to_vec()).expect("ASCII UUID");
    }
    // A separate namespace prevents arbitrary IDs from colliding with UUIDs.
    let mut encoded = String::from("id-");
    for byte in id {
        use std::fmt::Write;
        write!(encoded, "{byte:02x}").expect("String write");
    }
    encoded
}

fn default_client_id(create: bool) -> Result<Vec<u8>, String> {
    use std::io::{Read, Write};
    let directory = xdg_root("XDG_DATA_HOME", ".local/share")?.join("aster/asterctl");
    if create {
        private_directory(&directory).map_err(local_error)?;
    }
    // The lock is never removed: competing starters must use the same inode.
    let lock = private_options()
        .create(true)
        .truncate(false)
        .open(directory.join("client-id.lock"))
        .map_err(local_error)?;
    wait_for_lock(&lock, "Client identity").map_err(local_error)?;
    let path = directory.join("client-id");
    let mut file = match private_options().open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && create => {
            let mut random = [0; 16];
            getrandom::fill(&mut random)
                .map_err(|e| format!("cannot generate client UUID: {e}"))?;
            random[6] = (random[6] & 0x0f) | 0x40;
            random[8] = (random[8] & 0x3f) | 0x80;
            let hex = format!("{:032x}", u128::from_be_bytes(random));
            let id = format!(
                "{}-{}-{}-{}-{}",
                &hex[..8],
                &hex[8..12],
                &hex[12..16],
                &hex[16..20],
                &hex[20..]
            );
            let mut file = private_options()
                .create_new(true)
                .open(&path)
                .map_err(local_error)?;
            writeln!(file, "{id}").map_err(local_error)?;
            file.sync_all().map_err(local_error)?;
            std::fs::File::open(&directory)
                .and_then(|f| f.sync_all())
                .map_err(local_error)?;
            return Ok(id.into_bytes());
        }
        Err(error) => return Err(local_error(error)),
    };
    let mut value = Vec::new();
    (&mut file)
        .take(38)
        .read_to_end(&mut value)
        .map_err(local_error)?;
    if value.last() == Some(&b'\n') {
        value.pop();
    }
    if !uuid_v4(&value) {
        return Err("saved client-id is not a UUID v4; refusing to replace it".into());
    }
    Ok(value)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Action {
    ClientStatus,
    Recover,
    Reconstruct,
    Show,
    Retry,
    Abandon,
    Acknowledge,
}

pub fn describe_error(error: NumberedEventSdkError) -> String {
    match error {
        // Remote text is untrusted and may contain credentials. Only expose
        // the fixed protocol code, matching the CLI's other RPC diagnostics.
        NumberedEventSdkError::Transport(error) => {
            crate::client::describe_rpc_error("Numbered publication", error.code)
        }
        NumberedEventSdkError::Journal(message) => format!("publication journal: {message}"),
        NumberedEventSdkError::Protocol(message) => format!("publication protocol: {message}"),
    }
}
