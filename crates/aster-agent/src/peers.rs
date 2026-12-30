//! Agent-owned persistent peer configuration.

use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub name: String,
    pub public_key: String,
    pub endpoint: SocketAddr,
}

impl Peer {
    fn validate(mut self) -> io::Result<Self> {
        if self.name.trim().is_empty()
            || self.name.len() > 256
            || self.name.chars().any(char::is_control)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "peer name must be 1 to 256 bytes and contain no control characters",
            ));
        }
        let key = self
            .public_key
            .parse::<aster_iroh::EndpointId>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid peer public key"))?;
        self.public_key = key.to_string();
        if self.endpoint.port() == 0
            || self.endpoint.ip().is_unspecified()
            || self.endpoint.ip().is_multicast()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "peer endpoint must name a unicast IP address and nonzero port",
            ));
        }
        Ok(self)
    }
}

pub struct PeerDirectory {
    path: PathBuf,
    entries: BTreeMap<String, (Peer, PathBuf)>,
}

impl PeerDirectory {
    pub fn load(path: PathBuf) -> io::Result<Self> {
        let mut directory = Self {
            path,
            entries: BTreeMap::new(),
        };
        let files = match fs::read_dir(&directory.path) {
            Ok(files) => files,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(directory),
            Err(error) => return Err(error),
        };
        for entry in files {
            let path = entry?.path();
            if path.extension().is_none_or(|extension| extension != "json") {
                continue;
            }
            use std::os::unix::fs::OpenOptionsExt;
            const MAX_PEER_FILE_BYTES: u64 = 16 * 1024;
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&path)?;
            if !file.metadata()?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "peer file must be a regular file",
                ));
            }
            let mut bytes = Vec::new();
            io::Read::take(file, MAX_PEER_FILE_BYTES + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_PEER_FILE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "peer file is too large",
                ));
            }
            let peer: Peer = serde_json::from_slice(&bytes)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            let peer = peer.validate()?;
            directory.check_unique(&peer)?;
            directory.entries.insert(peer.name.clone(), (peer, path));
        }
        Ok(directory)
    }
    pub fn transport_peers(&self) -> Vec<aster_iroh::ExpectedPeer> {
        self.entries
            .values()
            .map(|(peer, _)| aster_iroh::ExpectedPeer {
                id: peer.public_key.parse().expect("validated public key"),
                address: peer.endpoint,
            })
            .collect()
    }
    pub fn list(&self) -> Vec<Peer> {
        self.entries
            .values()
            .map(|(peer, _)| peer.clone())
            .collect()
    }
    fn check_unique(&self, peer: &Peer) -> io::Result<()> {
        if self.entries.contains_key(&peer.name)
            || self
                .entries
                .values()
                .any(|(entry, _)| entry.public_key == peer.public_key)
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "duplicate peer name or public key",
            ));
        }
        if self.entries.len() >= 256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at most 256 peers can be configured",
            ));
        }
        Ok(())
    }
    pub fn add(&mut self, peer: Peer) -> io::Result<()> {
        let peer = peer.validate()?;
        self.check_unique(&peer)?;
        fs::create_dir_all(&self.path)?;
        let mut path = self.path.join(format!("{}.json", peer.public_key));
        let mut suffix = 0_u64;
        loop {
            match write_peer(&path, &peer, false) {
                Ok(()) => break,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    suffix += 1;
                    path = self.path.join(format!("{}-{suffix}.json", peer.public_key));
                }
                Err(error) => return Err(error),
            }
        }
        self.entries.insert(peer.name.clone(), (peer, path));
        Ok(())
    }
    pub fn update(
        &mut self,
        name: &str,
        new_name: Option<String>,
        endpoint: Option<SocketAddr>,
    ) -> io::Result<()> {
        let (mut peer, path) = self
            .entries
            .get(name)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "peer does not exist"))?;
        if new_name.is_none() && endpoint.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "specify a new name or endpoint",
            ));
        }
        if let Some(name) = new_name {
            peer.name = name;
        }
        if let Some(endpoint) = endpoint {
            peer.endpoint = endpoint;
        }
        let peer = peer.validate()?;
        if peer.name != name && self.entries.contains_key(&peer.name) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "duplicate peer name",
            ));
        }
        write_peer(&path, &peer, true)?;
        self.entries.remove(name);
        self.entries.insert(peer.name.clone(), (peer, path));
        Ok(())
    }
    pub fn remove(&mut self, name: &str) -> io::Result<()> {
        let (_, path) = self
            .entries
            .get(name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "peer does not exist"))?;
        fs::remove_file(path)?;
        self.entries.remove(name);
        Ok(())
    }
    pub fn reload(&mut self) -> io::Result<()> {
        *self = Self::load(self.path.clone())?;
        Ok(())
    }
}

fn write_peer(path: &Path, peer: &Peer, replace: bool) -> io::Result<()> {
    let parent = path.parent().expect("peer file has a parent");
    let mut nonce = [0; 8];
    getrandom::fill(&mut nonce).map_err(io::Error::other)?;
    let temporary = parent.join(format!(".peer-{:016x}.tmp", u64::from_ne_bytes(nonce)));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let result = (|| {
        serde_json::to_writer_pretty(&mut file, peer)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        if replace {
            fs::rename(&temporary, path)?;
        } else {
            rustix::fs::renameat_with(
                rustix::fs::CWD,
                &temporary,
                rustix::fs::CWD,
                path,
                rustix::fs::RenameFlags::NOREPLACE,
            )?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "aster-peers-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn add_persists_and_reopens_from_a_missing_directory() {
        let root = Directory::new();
        let path = root.0.join("peers.d");
        let mut directory = super::PeerDirectory::load(path.clone()).unwrap();
        assert!(directory.list().is_empty());
        assert!(!path.exists());
        let key = aster_iroh::SecretKey::generate().public().to_string();
        let peer = super::Peer {
            name: "field node".into(),
            public_key: key.clone(),
            endpoint: "127.0.0.1:2424".parse().unwrap(),
        };
        directory.add(peer.clone()).unwrap();
        assert_eq!(directory.list(), vec![peer.clone()]);
        assert_eq!(
            super::PeerDirectory::load(path.clone()).unwrap().list(),
            vec![peer]
        );
        assert_eq!(fs::read_dir(&path).unwrap().count(), 1);
        let value: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join(format!("{key}.json"))).unwrap()).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 3);
    }

    #[test]
    fn add_uses_an_unused_filename_and_retains_it_for_update_and_remove() {
        let root = Directory::new();
        let peer = super::Peer {
            name: "new".into(),
            public_key: aster_iroh::SecretKey::generate().public().to_string(),
            endpoint: "127.0.0.1:2424".parse().unwrap(),
        };
        let occupied = root.0.join(format!("{}.json", peer.public_key));
        let other = super::Peer {
            name: "existing".into(),
            public_key: aster_iroh::SecretKey::generate().public().to_string(),
            ..peer.clone()
        };
        let original = serde_json::to_vec(&other).unwrap();
        fs::write(&occupied, &original).unwrap();
        let mut directory = super::PeerDirectory::load(root.0.clone()).unwrap();
        directory.add(peer).unwrap();
        let selected = directory.entries["new"].1.clone();
        assert_ne!(selected, occupied);
        directory
            .update("new", Some("renamed".into()), None)
            .unwrap();
        assert_eq!(directory.entries["renamed"].1, selected);
        let mut reopened = super::PeerDirectory::load(root.0.clone()).unwrap();
        reopened.remove("renamed").unwrap();
        assert!(!selected.exists());
        assert_eq!(fs::read(occupied).unwrap(), original);
        assert_eq!(reopened.list(), vec![other]);
    }

    #[test]
    fn update_and_remove_preserve_an_arbitrary_loaded_filename() {
        let root = Directory::new();
        let path = root.0.join("vendor inventory.json");
        let mut peer = super::Peer {
            name: "old alias".into(),
            public_key: aster_iroh::SecretKey::generate().public().to_string(),
            endpoint: "127.0.0.1:2424".parse().unwrap(),
        };
        fs::write(&path, serde_json::to_vec(&peer).unwrap()).unwrap();
        let mut directory = super::PeerDirectory::load(root.0.clone()).unwrap();
        let endpoint = "[::1]:3535".parse().unwrap();
        directory
            .update("old alias", Some("../alias".into()), Some(endpoint))
            .unwrap();
        peer.name = "../alias".into();
        peer.endpoint = endpoint;
        assert_eq!(directory.list(), vec![peer.clone()]);
        assert_eq!(
            serde_json::from_slice::<super::Peer>(&fs::read(&path).unwrap()).unwrap(),
            peer
        );
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
        directory.remove("../alias").unwrap();
        assert!(directory.list().is_empty());
        assert!(!path.exists());
        assert!(
            super::PeerDirectory::load(root.0.clone())
                .unwrap()
                .list()
                .is_empty()
        );
    }

    #[test]
    fn reload_rejects_fifo_without_a_writer_and_preserves_active_peers() {
        const CHILD: &str = "ASTER_PEER_FIFO_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "peers::tests::reload_rejects_fifo_without_a_writer_and_preserves_active_peers",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .spawn()
                .unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success());
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("peer reload blocked on a FIFO without a writer");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            return;
        }
        let root = Directory::new();
        let mut directory = super::PeerDirectory::load(root.0.clone()).unwrap();
        let peer = super::Peer {
            name: "retained".into(),
            public_key: aster_iroh::SecretKey::generate().public().to_string(),
            endpoint: "127.0.0.1:2424".parse().unwrap(),
        };
        directory.add(peer.clone()).unwrap();
        let fifo = root.0.join("blocked.json");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        assert!(directory.reload().is_err());
        assert_eq!(directory.list(), vec![peer]);
        assert!(super::PeerDirectory::load(root.0.clone()).is_err());
    }

    #[test]
    fn reload_bounds_peer_files_and_preserves_active_peers() {
        let root = Directory::new();
        let peer = super::Peer {
            name: "bounded".into(),
            public_key: aster_iroh::SecretKey::generate().public().to_string(),
            endpoint: "127.0.0.1:2424".parse().unwrap(),
        };
        let file = root.0.join("bounded.json");
        let mut bytes = serde_json::to_vec(&peer).unwrap();
        bytes.resize(16 * 1024, b' ');
        fs::write(&file, &bytes).unwrap();
        let mut directory = super::PeerDirectory::load(root.0.clone()).unwrap();
        assert_eq!(directory.list(), vec![peer.clone()]);
        bytes.push(b' ');
        fs::write(&file, bytes).unwrap();
        assert!(directory.reload().is_err());
        assert_eq!(directory.list(), vec![peer.clone()]);
        fs::remove_file(&file).unwrap();
        fs::create_dir(&file).unwrap();
        assert!(directory.reload().is_err());
        assert_eq!(directory.list(), vec![peer]);
    }

    #[test]
    fn reload_validates_the_complete_set_before_replacing_active_peers() {
        let root = Directory::new();
        let mut directory = super::PeerDirectory::load(root.0.clone()).unwrap();
        let peer = super::Peer {
            name: "first".into(),
            public_key: aster_iroh::SecretKey::generate().public().to_string(),
            endpoint: "127.0.0.1:2424".parse().unwrap(),
        };
        directory.add(peer.clone()).unwrap();
        let first = root.0.join(format!("{}.json", peer.public_key));
        let second = root.0.join("second.json");
        let mut changed = peer.clone();
        changed.name = "edited".into();
        changed.endpoint = "127.0.0.1:3535".parse().unwrap();
        fs::write(&first, serde_json::to_vec(&changed).unwrap()).unwrap();
        fs::write(&second, b"{").unwrap();
        assert!(directory.reload().is_err());
        assert_eq!(directory.list(), vec![peer.clone()]);
        for duplicate in [
            changed.clone(),
            super::Peer {
                name: "different".into(),
                ..changed.clone()
            },
            super::Peer {
                public_key: aster_iroh::SecretKey::generate().public().to_string(),
                ..changed.clone()
            },
        ] {
            fs::write(&second, serde_json::to_vec(&duplicate).unwrap()).unwrap();
            assert!(directory.reload().is_err());
            assert_eq!(directory.list(), vec![peer.clone()]);
        }
        fs::remove_file(second).unwrap();
        directory.reload().unwrap();
        assert_eq!(directory.list(), vec![changed]);
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn adding_self_rejects_before_saving_and_reload_preserves_peers() {
        use aster_mesh::{ProvisioningAccess, ReferenceProvisioner, Scope, Topic};
        use aster_node::{
            NodeApplication, NodeConfig, NodeIdentity, SelectedForwardingConfig,
            start_node_with_forwarding,
        };
        let root = Directory::new();
        let state = root.0.join("node");
        let id = NodeIdentity::load_or_create(&state).unwrap().id();
        let mut authority = ReferenceProvisioner::from_seed([23; 32]).unwrap();
        let access = ProvisioningAccess::member(
            Scope::new("peer-test").unwrap(),
            vec![1],
            vec![Topic::new("messages").unwrap()],
        )
        .unwrap();
        let mission = aster_node::mission::UnprotectedReferenceMission::from_bytes(
            authority.issue_node(&[access]).unwrap().to_bytes().unwrap(),
        )
        .unwrap();
        let config = NodeConfig {
            state,
            bind: "127.0.0.1:0".parse().unwrap(),
            mission,
            peers: vec![],
            mutable_interests: Default::default(),
            sync_interval: std::time::Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        };
        let startup = start_node_with_forwarding(
            config.clone(),
            SelectedForwardingConfig::default().with_pinned_peers(vec![aster_iroh::ExpectedPeer {
                id,
                address: "127.0.0.1:2424".parse().unwrap(),
            }]),
        )
        .await;
        assert!(matches!(
            startup,
            Err(aster_node::NodeError::Configuration(_))
        ));
        let node = start_node_with_forwarding(
            config,
            SelectedForwardingConfig::default().with_pinned_peers(vec![]),
        )
        .await
        .unwrap();
        let path = root.0.join("peers.d");
        let manager = super::PeerManager::new(
            super::PeerDirectory::load(path.clone()).unwrap(),
            node.peer_configuration(),
        );
        let peer = super::Peer {
            name: "self".into(),
            public_key: id.to_string(),
            endpoint: "127.0.0.1:2424".parse().unwrap(),
        };
        let result = manager
            .apply(
                super::Change::Add(peer.clone()),
                crate::error::PublicOperation::AddPeer,
            )
            .await;
        assert_eq!(
            result.unwrap_err().code,
            connectrpc::ErrorCode::InvalidArgument
        );
        assert!(
            !path.exists(),
            "rejected self key must not create saved configuration"
        );
        let expected = manager
            .apply(
                super::Change::Add(super::Peer {
                    name: "retained".into(),
                    public_key: aster_iroh::SecretKey::generate().public().to_string(),
                    ..peer.clone()
                }),
                crate::error::PublicOperation::AddPeer,
            )
            .await
            .unwrap();
        fs::write(path.join("self.json"), serde_json::to_vec(&peer).unwrap()).unwrap();
        assert!(
            manager
                .apply(
                    super::Change::Reload,
                    crate::error::PublicOperation::ReloadPeers
                )
                .await
                .is_err()
        );
        assert_eq!(
            manager
                .apply(
                    super::Change::List,
                    crate::error::PublicOperation::ListPeers
                )
                .await
                .unwrap(),
            expected
        );
        node.shutdown().await.unwrap();
        let result = manager
            .apply(
                super::Change::Add(super::Peer {
                    name: "unavailable".into(),
                    public_key: aster_iroh::SecretKey::generate().public().to_string(),
                    ..peer
                }),
                crate::error::PublicOperation::AddPeer,
            )
            .await;
        assert_eq!(result.unwrap_err().code, connectrpc::ErrorCode::Unavailable);
        assert_eq!(fs::read_dir(&path).unwrap().count(), 2);
    }

    #[test]
    fn rejected_mutations_preserve_active_and_saved_peers() {
        use std::os::unix::fs::PermissionsExt;
        let root = Directory::new();
        let path = root.0.join("peers.d");
        let mut directory = super::PeerDirectory::load(path.clone()).unwrap();
        let peer = super::Peer {
            name: "first".into(),
            public_key: aster_iroh::SecretKey::generate().public().to_string(),
            endpoint: "127.0.0.1:2424".parse().unwrap(),
        };
        directory.add(peer.clone()).unwrap();
        for duplicate in [
            peer.clone(),
            super::Peer {
                name: "different".into(),
                ..peer.clone()
            },
            super::Peer {
                public_key: aster_iroh::SecretKey::generate().public().to_string(),
                ..peer.clone()
            },
        ] {
            assert_eq!(
                directory.add(duplicate).unwrap_err().kind(),
                std::io::ErrorKind::AlreadyExists
            );
        }
        let before = fs::read(path.join(format!("{}.json", peer.public_key))).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o555)).unwrap();
        let add = directory.add(super::Peer {
            name: "second".into(),
            public_key: aster_iroh::SecretKey::generate().public().to_string(),
            ..peer.clone()
        });
        let update = directory.update("first", Some("renamed".into()), None);
        let remove = directory.remove("first");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        for result in [add, update, remove] {
            assert_eq!(
                result.unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }
        assert_eq!(directory.list(), vec![peer.clone()]);
        assert_eq!(
            fs::read(path.join(format!("{}.json", peer.public_key))).unwrap(),
            before
        );
        assert_eq!(fs::read_dir(path).unwrap().count(), 1);
    }
}

#[cfg(feature = "server")]
mod service {
    use super::*;
    use crate::{
        api,
        error::{PublicOperation, public_error},
    };
    use connectrpc::{ConnectError, ErrorCode};
    use std::sync::Arc;
    use tokio::sync::Mutex;

    #[derive(Clone)]
    pub struct PeerManager {
        directory: Arc<Mutex<PeerDirectory>>,
        runtime: aster_node::PeerConfigurationHandle,
    }
    pub(crate) enum Change {
        List,
        Add(Peer),
        Update {
            name: String,
            new_name: Option<String>,
            endpoint: Option<SocketAddr>,
        },
        Remove(String),
        Reload,
    }
    impl PeerManager {
        pub fn new(directory: PeerDirectory, runtime: aster_node::PeerConfigurationHandle) -> Self {
            Self {
                directory: Arc::new(Mutex::new(directory)),
                runtime,
            }
        }
        pub(crate) async fn apply(
            &self,
            change: Change,
            operation: PublicOperation,
        ) -> Result<Vec<api::PeerConfiguration>, ConnectError> {
            // Once accepted, finish persistence and runtime application even if the RPC is cancelled.
            let manager = self.clone();
            let mut directory = manager.directory.clone().lock_owned().await;
            tokio::spawn(async move {
                match change {
                    Change::List => {}
                    Change::Reload => {
                        let candidate = PeerDirectory::load(directory.path.clone())
                            .map_err(|e| persistence_error(e, operation))?;
                        manager
                            .runtime
                            .replace(candidate.transport_peers())
                            .await
                            .map_err(|_| {
                                public_error(
                                    ErrorCode::Unavailable,
                                    api::PublicErrorReason::StateUnavailable,
                                    operation,
                                    false,
                                    None,
                                )
                            })?;
                        *directory = candidate;
                    }
                    change => {
                        match change {
                            Change::Add(peer) => {
                                let peer = peer
                                    .validate()
                                    .map_err(|e| persistence_error(e, operation))?;
                                directory
                                    .check_unique(&peer)
                                    .map_err(|e| persistence_error(e, operation))?;
                                let mut candidate = directory.transport_peers();
                                candidate.push(aster_iroh::ExpectedPeer {
                                    id: peer.public_key.parse().expect("validated public key"),
                                    address: peer.endpoint,
                                });
                                manager.runtime.validate(candidate).await.map_err(|error| {
                                    let (code, reason) = match error {
                                        aster_node::NodeError::Configuration(_) => (
                                            ErrorCode::InvalidArgument,
                                            api::PublicErrorReason::MalformedInput,
                                        ),
                                        _ => (
                                            ErrorCode::Unavailable,
                                            api::PublicErrorReason::StateUnavailable,
                                        ),
                                    };
                                    public_error(code, reason, operation, false, None)
                                })?;
                                directory.add(peer)
                            }
                            Change::Update {
                                name,
                                new_name,
                                endpoint,
                            } => directory.update(&name, new_name, endpoint),
                            Change::Remove(name) => directory.remove(&name),
                            _ => unreachable!(),
                        }
                        .map_err(|e| persistence_error(e, operation))?;
                        manager
                            .runtime
                            .replace(directory.transport_peers())
                            .await
                            .map_err(|_| {
                                public_error(
                                    ErrorCode::Unavailable,
                                    api::PublicErrorReason::PeerSavedNotApplied,
                                    operation,
                                    false,
                                    None,
                                )
                            })?;
                    }
                }
                Ok(directory
                    .list()
                    .into_iter()
                    .map(|peer| api::PeerConfiguration {
                        name: peer.name,
                        public_key: peer.public_key,
                        endpoint: peer.endpoint.to_string(),
                        ..Default::default()
                    })
                    .collect())
            })
            .await
            .map_err(|_| {
                public_error(
                    ErrorCode::Internal,
                    api::PublicErrorReason::StateUnavailable,
                    operation,
                    false,
                    None,
                )
            })?
        }
    }
    fn persistence_error(error: io::Error, operation: PublicOperation) -> ConnectError {
        let (code, reason) = match error.kind() {
            io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => (
                ErrorCode::InvalidArgument,
                api::PublicErrorReason::MalformedInput,
            ),
            io::ErrorKind::AlreadyExists => (
                ErrorCode::AlreadyExists,
                api::PublicErrorReason::OperationKeyConflict,
            ),
            io::ErrorKind::NotFound => (
                ErrorCode::NotFound,
                api::PublicErrorReason::MissingDurableObject,
            ),
            io::ErrorKind::PermissionDenied => (
                ErrorCode::PermissionDenied,
                api::PublicErrorReason::PeerPersistenceFailed,
            ),
            _ => (
                ErrorCode::Internal,
                api::PublicErrorReason::PeerPersistenceFailed,
            ),
        };
        public_error(code, reason, operation, false, None)
    }
}
#[cfg(feature = "server")]
pub(crate) use service::Change;
#[cfg(feature = "server")]
pub use service::PeerManager;
