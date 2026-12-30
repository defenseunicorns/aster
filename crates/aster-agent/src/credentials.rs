use std::{error::Error, fmt, io::Read as _, path::Path, sync::Arc};

use zeroize::Zeroizing;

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
        let mut bytes = read_file_credential(path.as_ref(), MAX_CLIENT_TOKEN_FILE_BYTES)?;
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

pub struct StartupCredentials {
    token: ClientToken,
    mission: aster_node::mission::UnprotectedReferenceMission,
}

impl StartupCredentials {
    pub fn new(
        token: ClientToken,
        mission: aster_node::mission::UnprotectedReferenceMission,
    ) -> Self {
        Self { token, mission }
    }

    pub fn into_parts(
        self,
    ) -> (
        ClientToken,
        aster_node::mission::UnprotectedReferenceMission,
    ) {
        (self.token, self.mission)
    }
}

/// Read a configured credential file. The deployment
/// owns access control; the kernel decides whether this process may read it.
#[cfg(unix)]
pub(crate) fn read_file_credential(
    path: &Path,
    maximum: usize,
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
fn metadata_is_stable(before: &CredentialFileMetadata, after: &CredentialFileMetadata) -> bool {
    before == after
}

#[cfg(not(unix))]
pub(crate) fn read_file_credential(
    _path: &Path,
    _maximum: usize,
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

    use super::{ClientToken, CredentialReason, read_file_credential};
    #[cfg(unix)]
    use super::{CredentialFileMetadata, metadata_is_stable};
    const FILE_BOUND: usize = 1024;

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

    #[cfg(unix)]
    #[test]
    fn file_reader_rejects_symlinks_and_oversized_files() {
        // Access control belongs to the deployment; the reader still enforces
        // the byte bound and rejects final symlinks.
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
        assert!(read_file_credential(fixture.path(), FILE_BOUND).is_ok());

        fixture.replace_with_symlink();
        assert_eq!(
            read_file_credential(fixture.path(), FILE_BOUND)
                .expect_err("final symlink must be rejected")
                .reason(),
            CredentialReason::FinalSymlink
        );
    }

    #[cfg(unix)]
    #[test]
    fn file_credentials_and_tokens_use_os_access() {
        use std::os::unix::fs::PermissionsExt as _;

        // The kernel controls file access for all delivered credentials.
        let file = OwnerOnlyFixture::plain_file();
        let token = OwnerOnlyFixture::valid_token();

        for mode in [0o700, 0o500, 0o640, 0o644] {
            file.chmod(mode);
            assert!(read_file_credential(file.path(), FILE_BOUND).is_ok());
            token.chmod(mode);
            assert!(
                ClientToken::load(token.path()).is_ok(),
                "token mode {mode:o}"
            );
        }

        file.chmod(0o100);
        token.chmod(0o100);
        assert_eq!(
            read_file_credential(file.path(), FILE_BOUND).is_ok(),
            fs::File::open(file.path()).is_ok()
        );
        assert_eq!(
            ClientToken::load(token.path()).is_ok(),
            fs::File::open(token.path()).is_ok()
        );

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
    fn metadata_detects_each_stable_field_change() {
        // Detect changes to the opened file during the bounded read.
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
}
