use std::{
    error::Error,
    fmt,
    io::Read as _,
    path::Path,
    sync::{Arc, PoisonError, RwLock},
};

use aster_mesh::{ProvisioningLoadId, ProvisioningSecretLoader, ProvisioningSecretRef};
use aster_node::{NodeBootstrapError, NodeConfig};
use zeroize::Zeroizing;

use crate::config::ValidatedRuntimeConfig;

const MIN_CLIENT_TOKEN_BYTES: usize = 32;
const MAX_CLIENT_TOKEN_BYTES: usize = 256;
const MAX_CLIENT_TOKEN_FILE_BYTES: usize = MAX_CLIENT_TOKEN_BYTES + 2;
const BEARER_PREFIX: &[u8] = b"Bearer ";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialReason {
    Changed,
    FileAccess,
    FinalSymlink,
    InvalidToken,
    NotRegular,
    Ownership,
    Permissions,
    TooLarge,
    UnsupportedPlatform,
}

impl CredentialReason {
    const fn message(self) -> &'static str {
        match self {
            Self::Changed => "credential file changed while it was read",
            Self::FileAccess => "credential file cannot be read",
            Self::FinalSymlink => "credential file must not be a final symlink",
            Self::InvalidToken => "client token is invalid",
            Self::NotRegular => "credential file must be regular",
            Self::Ownership => "credential file ownership is invalid",
            Self::Permissions => "credential file permissions are invalid",
            Self::TooLarge => "credential file exceeds its bound",
            Self::UnsupportedPlatform => {
                "secure credential file loading is unsupported on this platform"
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CredentialError {
    reason: CredentialReason,
}

impl CredentialError {
    const fn new(reason: CredentialReason) -> Self {
        Self { reason }
    }

    pub const fn reason(&self) -> CredentialReason {
        self.reason
    }
}

impl fmt::Display for CredentialError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.reason.message())
    }
}

impl Error for CredentialError {}

#[cfg(unix)]
#[derive(Clone, Copy, Eq, PartialEq)]
struct CredentialFileMetadata {
    regular: bool,
    owner: u32,
    group: u32,
    mode: u32,
    device: u64,
    inode: u64,
    links: u64,
    size: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

#[cfg(unix)]
impl CredentialFileMetadata {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::{fs::MetadataExt as _, fs::PermissionsExt as _};

        Self {
            regular: metadata.file_type().is_file(),
            owner: metadata.uid(),
            group: metadata.gid(),
            mode: metadata.permissions().mode() & 0o7777,
            device: metadata.dev(),
            inode: metadata.ino(),
            links: metadata.nlink(),
            size: metadata.size(),
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
            changed_seconds: metadata.ctime(),
            changed_nanoseconds: metadata.ctime_nsec(),
        }
    }
}

/// Owner-provisioned credential required on every application RPC.
///
/// The credential is retained in zeroizing storage and compared in constant
/// time. Clones share one backing allocation rather than duplicating secret
/// bytes.
#[derive(Clone)]
pub struct ClientToken(Arc<Zeroizing<Vec<u8>>>);

impl ClientToken {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, CredentialError> {
        let bytes = Zeroizing::new(bytes);
        if !(MIN_CLIENT_TOKEN_BYTES..=MAX_CLIENT_TOKEN_BYTES).contains(&bytes.len())
            || !bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(byte))
        {
            return Err(CredentialError::new(CredentialReason::InvalidToken));
        }

        let mut authorization =
            Zeroizing::new(Vec::with_capacity(BEARER_PREFIX.len() + bytes.len()));
        authorization.extend_from_slice(BEARER_PREFIX);
        authorization.extend_from_slice(&bytes);
        Ok(Self(Arc::new(authorization)))
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, CredentialError> {
        let mut bytes = read_bounded(path.as_ref(), MAX_CLIENT_TOKEN_FILE_BYTES, true)?;
        while matches!(bytes.last(), Some(b'\n' | b'\r')) {
            bytes.pop();
        }
        Self::from_bytes(std::mem::take(&mut *bytes))
    }

    pub(crate) fn authorizes(&self, provided: Option<&[u8]>) -> bool {
        use subtle::ConstantTimeEq as _;

        let Some(provided) = provided else {
            return false;
        };
        provided.len() == self.0.len() && self.0.as_slice().ct_eq(provided).into()
    }
}

#[derive(Clone)]
pub struct ReloadableClientToken(Arc<RwLock<ClientToken>>);

impl ReloadableClientToken {
    pub fn new(token: ClientToken) -> Self {
        Self(Arc::new(RwLock::new(token)))
    }

    pub fn authorizes(&self, provided: Option<&[u8]>) -> bool {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .authorizes(provided)
    }

    pub fn reload_from(&self, path: &Path) -> Result<(), CredentialError> {
        let replacement = ClientToken::load(path)?;
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = replacement;
        Ok(())
    }
}

pub struct StartupCredentials {
    token: ReloadableClientToken,
    mission_ref: ProvisioningSecretRef,
    mission_load: ProvisioningLoadId,
}

impl StartupCredentials {
    pub fn new(
        token: ClientToken,
        mission_ref: ProvisioningSecretRef,
        mission_load: ProvisioningLoadId,
    ) -> Self {
        Self {
            token: ReloadableClientToken::new(token),
            mission_ref,
            mission_load,
        }
    }

    pub(crate) fn token(&self) -> &ReloadableClientToken {
        &self.token
    }

    pub const fn mission_reference(&self) -> &ProvisioningSecretRef {
        &self.mission_ref
    }

    pub const fn mission_load(&self) -> ProvisioningLoadId {
        self.mission_load
    }
}

pub fn open_node_config<L>(
    config: &ValidatedRuntimeConfig,
    credentials: &StartupCredentials,
    loader: &mut L,
) -> Result<NodeConfig, NodeBootstrapError>
where
    L: ProvisioningSecretLoader + ?Sized,
{
    NodeConfig::open_secret_ref(
        config.state(),
        &credentials.mission_ref,
        credentials.mission_load,
        config.node_options(),
        loader,
    )
}

/// Read an explicitly configured mission bundle or BTLE roster. The deployment
/// owns access control; the kernel decides whether this process may read it.
pub(crate) fn read_file_credential(
    path: &Path,
    maximum: usize,
) -> Result<Zeroizing<Vec<u8>>, CredentialError> {
    read_bounded(path, maximum, false)
}

#[cfg(unix)]
fn read_bounded(
    path: &Path,
    maximum: usize,
    owner_only: bool,
) -> Result<Zeroizing<Vec<u8>>, CredentialError> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| {
            if error.raw_os_error() == Some(libc::ELOOP) {
                CredentialError::new(CredentialReason::FinalSymlink)
            } else {
                CredentialError::new(CredentialReason::FileAccess)
            }
        })?;
    let before = CredentialFileMetadata::from_metadata(
        &file
            .metadata()
            .map_err(|_| CredentialError::new(CredentialReason::FileAccess))?,
    );
    if !before.regular {
        return Err(CredentialError::new(CredentialReason::NotRegular));
    }
    if owner_only {
        validate_owner_only_metadata(&before)?;
    }
    let declared = usize::try_from(before.size)
        .map_err(|_| CredentialError::new(CredentialReason::TooLarge))?;
    if declared > maximum {
        return Err(CredentialError::new(CredentialReason::TooLarge));
    }

    let mut bytes = Zeroizing::new(Vec::with_capacity(declared));
    (&file)
        .take((maximum + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| CredentialError::new(CredentialReason::FileAccess))?;
    if bytes.len() > maximum {
        return Err(CredentialError::new(CredentialReason::TooLarge));
    }
    let after = CredentialFileMetadata::from_metadata(
        &file
            .metadata()
            .map_err(|_| CredentialError::new(CredentialReason::FileAccess))?,
    );
    if !metadata_is_stable(&before, &after) || bytes.len() != declared {
        return Err(CredentialError::new(CredentialReason::Changed));
    }
    Ok(bytes)
}

#[cfg(unix)]
fn validate_owner_only_metadata(metadata: &CredentialFileMetadata) -> Result<(), CredentialError> {
    if !metadata.regular {
        return Err(CredentialError::new(CredentialReason::NotRegular));
    }
    let pod_group =
        cfg!(feature = "pod-secret-mounts").then(|| rustix::process::getegid().as_raw());
    validate_file_access(metadata, rustix::process::geteuid().as_raw(), pod_group)
}

#[cfg(unix)]
fn validate_file_access(
    metadata: &CredentialFileMetadata,
    effective_uid: u32,
    pod_group: Option<u32>,
) -> Result<(), CredentialError> {
    if metadata.owner == 0
        && effective_uid != 0
        && metadata.group != 0
        && pod_group == Some(metadata.group)
        && metadata.mode == 0o440
    {
        return Ok(());
    }
    if metadata.owner != effective_uid {
        return Err(CredentialError::new(CredentialReason::Ownership));
    }
    if metadata.mode & !0o600 != 0 {
        return Err(CredentialError::new(CredentialReason::Permissions));
    }
    Ok(())
}

#[cfg(unix)]
fn metadata_is_stable(before: &CredentialFileMetadata, after: &CredentialFileMetadata) -> bool {
    before == after
}

#[cfg(not(unix))]
fn read_bounded(
    _path: &Path,
    _maximum: usize,
    _owner_only: bool,
) -> Result<Zeroizing<Vec<u8>>, CredentialError> {
    Err(CredentialError::new(CredentialReason::UnsupportedPlatform))
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::{Path, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
    };

    use super::{ClientToken, CredentialReason, ReloadableClientToken, read_file_credential};
    #[cfg(unix)]
    use super::{CredentialFileMetadata, metadata_is_stable, validate_owner_only_metadata};
    const FILE_BOUND: usize = 1024;

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

    #[cfg(unix)]
    #[test]
    fn pod_secret_access_requires_root_owner_matching_group_and_read_only_mode() {
        let metadata = CredentialFileMetadata {
            regular: true,
            owner: 0,
            group: 10001,
            mode: 0o440,
            device: 1,
            inode: 2,
            links: 1,
            size: 32,
            modified_seconds: 0,
            modified_nanoseconds: 0,
            changed_seconds: 0,
            changed_nanoseconds: 0,
        };
        assert!(super::validate_file_access(&metadata, 10001, Some(10001)).is_ok());
        for group in [None, Some(0), Some(10002)] {
            assert!(super::validate_file_access(&metadata, 10001, group).is_err());
        }
        for mode in [0o400, 0o444, 0o460, 0o640] {
            assert!(
                super::validate_file_access(
                    &CredentialFileMetadata { mode, ..metadata },
                    10001,
                    Some(10001),
                )
                .is_err()
            );
        }
        assert!(super::validate_file_access(&metadata, 0, Some(10001)).is_err());
        assert!(
            super::validate_file_access(
                &CredentialFileMetadata {
                    owner: 10002,
                    ..metadata
                },
                10001,
                Some(10001),
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn file_reader_rejects_unsafe_and_oversized_files() {
        // Break caught: accepting a group-readable file or final symlink would
        // allow credential substitution or disclosure outside the owner.
        let fixture = OwnerOnlyFixture::plain_file();
        assert!(read_file_credential(fixture.path(), FILE_BOUND).is_ok());

        fs::write(fixture.path(), vec![0u8; FILE_BOUND + 1]).expect("write oversized file");
        assert_eq!(
            read_file_credential(fixture.path(), FILE_BOUND)
                .expect_err("oversized file must be rejected")
                .reason(),
            CredentialReason::TooLarge
        );

        fs::write(fixture.path(), b"candidate-bundle").expect("restore file fixture");

        fixture.chmod(0o640);
        assert_eq!(
            read_file_credential(fixture.path(), FILE_BOUND)
                .expect_err("group-readable file must be rejected")
                .reason(),
            CredentialReason::Permissions
        );

        fixture.replace_with_symlink();
        assert_eq!(
            read_file_credential(fixture.path(), FILE_BOUND)
                .expect_err("final symlink must be rejected")
                .reason(),
            CredentialReason::FinalSymlink
        );
    }

    #[test]
    fn failed_reload_keeps_the_old_token() {
        // Break caught: assigning an unvalidated replacement before loading
        // completes would deauthenticate all requests after a bad reload.
        let active = ReloadableClientToken::new(token(b'a'));
        let invalid = invalid_token_file();

        assert!(active.reload_from(invalid.path()).is_err());
        assert!(active.authorizes(Some(b"Bearer aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")));
    }

    #[cfg(unix)]
    #[test]
    fn credential_files_allow_only_owner_read_write_mode_and_regular_files() {
        use std::os::unix::fs::PermissionsExt as _;

        // Break caught: accepting owner-executable files violates the exact
        // 0600-or-stricter policy for either credential type.
        let file = OwnerOnlyFixture::plain_file();
        let token = OwnerOnlyFixture::valid_token();

        for mode in [0o700, 0o500] {
            file.chmod(mode);
            assert_eq!(
                read_file_credential(file.path(), FILE_BOUND)
                    .expect_err("owner-executable file must be rejected")
                    .reason(),
                CredentialReason::Permissions,
                "file mode {mode:o}"
            );
            token.chmod(mode);
            let Err(error) = ClientToken::load(token.path()) else {
                panic!("owner-executable token must be rejected");
            };
            assert_eq!(
                error.reason(),
                CredentialReason::Permissions,
                "token mode {mode:o}"
            );
        }

        file.chmod(0o100);
        token.chmod(0o100);
        assert!(read_file_credential(file.path(), FILE_BOUND).is_err());
        assert!(ClientToken::load(token.path()).is_err());

        file.chmod(0o400);
        token.chmod(0o400);
        assert!(read_file_credential(file.path(), FILE_BOUND).is_ok());
        assert!(ClientToken::load(token.path()).is_ok());

        let directory = file.root.join("not-a-credential-file");
        fs::create_dir(&directory).expect("create non-regular fixture");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .expect("protect non-regular fixture");
        assert_eq!(
            read_file_credential(&directory, FILE_BOUND)
                .expect_err("directory must not be accepted as a file")
                .reason(),
            CredentialReason::NotRegular
        );
    }

    #[test]
    fn credential_errors_redact_the_path_and_file_bytes() {
        // Break caught: returning raw filesystem errors
        // would disclose credential content through an operator-facing log.
        let fixture = OwnerOnlyFixture::new("redaction-canary");
        let canary = b"file-canary-must-not-escape";
        fs::write(fixture.path(), canary).expect("write oversized file");
        #[cfg(unix)]
        fixture.chmod(0o600);

        let error = read_file_credential(fixture.path(), 1).expect_err("oversized file");
        let rendered = format!("{error:?} {error}");
        assert_eq!(error.reason(), CredentialReason::TooLarge);
        assert!(!rendered.contains("file-canary-must-not-escape"));
        assert!(!rendered.contains(&fixture.path().display().to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn metadata_policy_rejects_wrong_owner_and_detects_each_stable_field_change() {
        // Break caught: omitting an ownership or before/after metadata field
        // permits a credential to be swapped or altered during secure loading.
        let before = CredentialFileMetadata {
            regular: true,
            owner: rustix::process::geteuid().as_raw(),
            group: 41,
            mode: 0o600,
            device: 1,
            inode: 2,
            links: 1,
            size: 32,
            modified_seconds: 3,
            modified_nanoseconds: 4,
            changed_seconds: 5,
            changed_nanoseconds: 6,
        };
        assert!(validate_owner_only_metadata(&before).is_ok());
        assert_eq!(
            validate_owner_only_metadata(&CredentialFileMetadata {
                owner: before.owner.wrapping_add(1),
                ..before
            })
            .expect_err("different effective owner must be rejected")
            .reason(),
            CredentialReason::Ownership
        );
        assert_eq!(
            validate_owner_only_metadata(&CredentialFileMetadata {
                regular: false,
                ..before
            })
            .expect_err("non-regular metadata must be rejected")
            .reason(),
            CredentialReason::NotRegular
        );
        for mode in [0o700, 0o500, 0o100, 0o640] {
            assert_eq!(
                validate_owner_only_metadata(&CredentialFileMetadata { mode, ..before })
                    .expect_err("mode outside the 0600 subset must be rejected")
                    .reason(),
                CredentialReason::Permissions,
                "mode {mode:o}"
            );
        }

        let changes = [
            CredentialFileMetadata {
                regular: false,
                ..before
            },
            CredentialFileMetadata {
                owner: before.owner.wrapping_add(1),
                ..before
            },
            CredentialFileMetadata {
                group: before.group + 1,
                ..before
            },
            CredentialFileMetadata {
                mode: 0o400,
                ..before
            },
            CredentialFileMetadata {
                device: before.device + 1,
                ..before
            },
            CredentialFileMetadata {
                inode: before.inode + 1,
                ..before
            },
            CredentialFileMetadata {
                links: before.links + 1,
                ..before
            },
            CredentialFileMetadata {
                size: before.size + 1,
                ..before
            },
            CredentialFileMetadata {
                modified_seconds: before.modified_seconds + 1,
                ..before
            },
            CredentialFileMetadata {
                modified_nanoseconds: before.modified_nanoseconds + 1,
                ..before
            },
            CredentialFileMetadata {
                changed_seconds: before.changed_seconds + 1,
                ..before
            },
            CredentialFileMetadata {
                changed_nanoseconds: before.changed_nanoseconds + 1,
                ..before
            },
        ];
        assert!(metadata_is_stable(&before, &before));
        for after in changes {
            assert!(!metadata_is_stable(&before, &after));
        }
    }

    fn token(byte: u8) -> ClientToken {
        ClientToken::from_bytes(vec![byte; 32]).expect("valid token")
    }

    struct OwnerOnlyFixture {
        root: PathBuf,
        path: PathBuf,
    }

    impl OwnerOnlyFixture {
        #[cfg(unix)]
        fn plain_file() -> Self {
            use std::os::unix::fs::PermissionsExt as _;

            let fixture = Self::new("bundle");
            fs::write(&fixture.path, b"candidate-bundle").expect("write file fixture");
            fs::set_permissions(&fixture.path, fs::Permissions::from_mode(0o600))
                .expect("protect file fixture");
            fixture
        }

        #[cfg(unix)]
        fn valid_token() -> Self {
            use std::os::unix::fs::PermissionsExt as _;

            let fixture = Self::new("client-token");
            fs::write(&fixture.path, b"0123456789abcdef0123456789abcdef\n")
                .expect("write token fixture");
            fs::set_permissions(&fixture.path, fs::Permissions::from_mode(0o600))
                .expect("protect token fixture");
            fixture
        }

        #[cfg(unix)]
        fn chmod(&self, mode: u32) {
            use std::os::unix::fs::PermissionsExt as _;

            fs::set_permissions(&self.path, fs::Permissions::from_mode(mode))
                .expect("change fixture permissions");
        }

        #[cfg(unix)]
        fn replace_with_symlink(&self) {
            use std::os::unix::fs::symlink;

            let target = self.root.join("file-target");
            fs::rename(&self.path, &target).expect("move file target");
            symlink(&target, &self.path).expect("replace file with final symlink");
        }
    }

    impl OwnerOnlyFixture {
        fn new(label: &str) -> Self {
            let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "aster-agent-credentials-{label}-{}-{sequence}",
                std::process::id()
            ));
            fs::create_dir(&root).expect("create credential fixture root");
            Self {
                path: root.join("credential"),
                root,
            }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for OwnerOnlyFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn invalid_token_file() -> OwnerOnlyFixture {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt as _;

        let fixture = OwnerOnlyFixture::new("invalid-token");
        fs::write(&fixture.path, b"not a valid local token").expect("write invalid token fixture");
        #[cfg(unix)]
        fs::set_permissions(&fixture.path, fs::Permissions::from_mode(0o600))
            .expect("protect invalid token fixture");
        fixture
    }
}
