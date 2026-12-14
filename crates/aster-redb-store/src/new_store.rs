//! Private first-store staging and atomic, no-replace publication.
//!
//! Never emulate no-replace rename with hard-link/unlink: a crash between those
//! operations would leave two links and violate exact-backing admission.
//!
//! The 0700 staging directory protects its contents from other users even when
//! they can rename entries in the final parent. All source operations use its
//! retained descriptor, not its outer name. Malicious same-uid/root mutation is
//! outside this boundary: directory permissions cannot exclude those actors.
//! We retain the empty outer directory rather than risk removing a replacement
//! in a caller-controlled namespace. No parent permission restriction is added.

use super::{OpenedStoreBacking, StoreError};
use std::path::{Path, PathBuf};

#[cfg(unix)]
const STAGED_FILE: &str = "store.redb";

pub(super) struct NewStorePublication {
    canonical_path: PathBuf,
    #[cfg(unix)]
    parent: std::fs::File,
    #[cfg(unix)]
    file: std::fs::File,
    #[cfg(unix)]
    stage: PrivateStage,
    #[cfg(unix)]
    identity: super::StoreBackingIdentity,
}

#[cfg(unix)]
struct PrivateStage {
    directory: std::fs::File,
    owns_file: bool,
}

impl NewStorePublication {
    #[cfg(unix)]
    pub(super) fn create(path: &Path) -> Result<(OpenedStoreBacking, Self), StoreError> {
        use std::os::unix::fs::MetadataExt as _;

        let parent_path = path.parent().ok_or(StoreError::StoreBackingInvariant(
            "new store path has no parent",
        ))?;
        let final_name = path.file_name().ok_or(StoreError::StoreBackingInvariant(
            "new store path has no final component",
        ))?;
        let directory_flags = rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::CLOEXEC;
        let parent = std::fs::File::from(
            rustix::fs::open(parent_path, directory_flags, rustix::fs::Mode::empty())
                .map_err(|error| StoreError::StorePath(error.into()))?,
        );
        let canonical_path = std::fs::canonicalize(parent_path)
            .map_err(StoreError::StorePath)?
            .join(final_name);
        require_parent_identity(&parent, &canonical_path)?;
        let mut nonce = [0_u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| {
            StoreError::StoreBackingInvariant("new store random source unavailable")
        })?;
        let suffix = nonce.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let temporary_name = format!(".aster-new-store-{suffix}");
        rustix::fs::mkdirat(&parent, &temporary_name, rustix::fs::Mode::RWXU)
            .map_err(|error| StoreError::StorePath(error.into()))?;
        let directory = std::fs::File::from(
            rustix::fs::openat(
                &parent,
                &temporary_name,
                directory_flags | rustix::fs::OFlags::NOFOLLOW,
                rustix::fs::Mode::empty(),
            )
            .map_err(|error| StoreError::StorePath(error.into()))?,
        );
        // Check the opened directory, not a stat of its replaceable outer name.
        // Once admitted, other users cannot change its private child namespace.
        let metadata = directory.metadata().map_err(StoreError::StorePath)?;
        if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
            return Err(StoreError::StoreBackingInvariant(
                "new store staging directory is not private to the effective user",
            ));
        }
        let mut stage = PrivateStage {
            directory,
            owns_file: false,
        };
        let mut backing = super::open_store_backing_file_at(
            &parent_path.join(temporary_name).join(STAGED_FILE),
            stage.directory.try_clone().map_err(StoreError::StorePath)?,
            true,
            false,
        )?;
        stage.owns_file = true;
        let publication = Self {
            canonical_path,
            parent,
            file: backing.file,
            stage,
            identity: backing.identity,
        };
        backing.file = publication
            .file
            .try_clone()
            .map_err(StoreError::StorePath)?;
        Ok((backing, publication))
    }

    #[cfg(not(unix))]
    pub(super) fn create(_path: &Path) -> Result<(OpenedStoreBacking, Self), StoreError> {
        Err(unsupported_publication())
    }

    pub(super) fn canonical_path(&self) -> &Path {
        &self.canonical_path
    }

    #[cfg(unix)]
    pub(super) fn publish(mut self, path: &Path) -> Result<(), StoreError> {
        use std::os::unix::fs::MetadataExt as _;

        require_parent_identity(&self.parent, path)?;
        require_parent_identity(&self.parent, &self.canonical_path)?;
        let retained = self.file.metadata().map_err(StoreError::StorePath)?;
        if retained.nlink() != 1 || retained.mode() & 0o077 != 0 {
            return Err(StoreError::StoreBackingInvariant(
                "new store staging identity changed",
            ));
        }
        // Full schema and format marker have committed on this exact descriptor.
        self.file.sync_all().map_err(StoreError::StorePath)?;
        let final_name = path.file_name().ok_or(StoreError::StoreBackingInvariant(
            "new store path has no final component",
        ))?;
        #[cfg(test)]
        super::atomic_initialization_tests::at_boundary("before-publish-rename")?;
        rename_no_replace(&self.stage.directory, &self.parent, final_name)?;
        self.stage.owns_file = false;
        #[cfg(test)]
        super::atomic_initialization_tests::at_boundary("published")?;
        // Never unlink the final name on an error after rename. Retry must be
        // able to admit this complete current image and repeat the barrier.
        self.stage
            .directory
            .sync_all()
            .map_err(StoreError::StorePath)?;
        super::sync_store_parent(&self.parent, path).map_err(StoreError::StorePath)?;
        let named = super::open_read_only_store_backing(path)?;
        if named.identity != self.identity {
            return Err(StoreError::StoreBackingInvariant(
                "published store identity changed",
            ));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    pub(super) fn publish(self, _path: &Path) -> Result<(), StoreError> {
        Err(unsupported_publication())
    }
}

#[cfg(unix)]
fn require_parent_identity(parent: &std::fs::File, path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::MetadataExt as _;
    let named = std::fs::metadata(path.parent().ok_or(StoreError::StoreBackingInvariant(
        "new store path has no parent",
    ))?)
    .map_err(StoreError::StorePath)?;
    let retained = parent.metadata().map_err(StoreError::StorePath)?;
    if named.dev() != retained.dev() || named.ino() != retained.ino() {
        return Err(StoreError::StoreBackingInvariant(
            "new store parent identity changed",
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn rename_no_replace(
    source_directory: &std::fs::File,
    parent: &std::fs::File,
    target: &std::ffi::OsStr,
) -> Result<(), StoreError> {
    rustix::fs::renameat_with(
        source_directory,
        STAGED_FILE,
        parent,
        target,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .map_err(|error| StoreError::StorePath(error.into()))
}

#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_vendor = "apple"))
))]
fn rename_no_replace(
    _source_directory: &std::fs::File,
    _parent: &std::fs::File,
    _target: &std::ffi::OsStr,
) -> Result<(), StoreError> {
    Err(unsupported_publication())
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn unsupported_publication() -> StoreError {
    StoreError::StorePath(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "atomic no-replace store publication is unavailable on this platform",
    ))
}

#[cfg(unix)]
impl Drop for PrivateStage {
    fn drop(&mut self) {
        if self.owns_file {
            #[cfg(test)]
            let _ = super::atomic_initialization_tests::at_boundary("before-stage-cleanup");
            // This name is inside the retained private directory, never resolved
            // through the outer name. Do not stat-then-unlink in the final parent.
            let _ =
                rustix::fs::unlinkat(&self.directory, STAGED_FILE, rustix::fs::AtFlags::empty());
        }
    }
}
