use std::{
    collections::BTreeMap,
    fs::{DirBuilder, File},
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

use ed25519_dalek::SigningKey;
use rustix::fs::{AtFlags, Mode, OFlags, mkdirat, open, openat, statat, unlinkat};
use zeroize::Zeroizing;

use super::Error;

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

pub(super) struct InitResult {
    pub state: PathBuf,
    pub directory_created: bool,
    pub files: BTreeMap<&'static str, &'static str>,
}

pub(super) fn init(path: &Path, force: bool) -> Result<InitResult, Error> {
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    let name = path.file_name().ok_or("state must name a node directory")?;
    let (directory, directory_created, parent) = match open(&path, DIRECTORY, Mode::empty()) {
        Ok(directory) => (File::from(directory), false, None),
        Err(rustix::io::Errno::NOENT) => {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path.parent().ok_or("state parent missing")?)?;
            let parent = open(
                path.parent().ok_or("state parent missing")?,
                DIRECTORY,
                Mode::empty(),
            )?;
            let directory_created = match mkdirat(&parent, name, Mode::from_raw_mode(0o700)) {
                Ok(()) => true,
                Err(rustix::io::Errno::EXIST) => false,
                Err(error) => return Err(error.into()),
            };
            let directory = File::from(openat(&parent, name, DIRECTORY, Mode::empty())?);
            (directory, directory_created, Some(File::from(parent)))
        }
        Err(error) => return Err(error.into()),
    };
    // Check all names before generating secrets or writing any file. Do not
    // follow links: a dangling link is also an existing directory entry.
    for name in ["identity.key", "identity.key.pub", "api-token"] {
        match statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(entry)
                if !force
                    || rustix::fs::FileType::from_raw_mode(entry.st_mode)
                        == rustix::fs::FileType::Directory =>
            {
                return Err(format!("{name} already exists").into());
            }
            Ok(_) | Err(rustix::io::Errno::NOENT) => (),
            Err(error) => return Err(error.into()),
        }
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed)?;
    let identity = SigningKey::from_bytes(&seed);
    let public = identity
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    // Write through the retained directory, rather than resolving a pathname
    // again inside NodeIdentity::load_or_create. Its on-disk format is 32 bytes.
    let mut files = BTreeMap::new();
    files.insert(
        "identity.key",
        create(&directory, "identity.key", &seed[..], force)?,
    );
    files.insert(
        "identity.key.pub",
        create(
            &directory,
            "identity.key.pub",
            format!("{public}\n").as_bytes(),
            force,
        )?,
    );
    let mut entropy = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *entropy)?;
    let token = Zeroizing::new(
        entropy
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    );
    files.insert(
        "api-token",
        create(&directory, "api-token", token.as_bytes(), force)?,
    );
    directory.sync_all()?;
    if let Some(parent) = parent {
        parent.sync_all()?;
    }
    Ok(InitResult {
        state: path,
        directory_created,
        files,
    })
}

fn create(directory: &File, name: &str, bytes: &[u8], force: bool) -> Result<&'static str, Error> {
    let mut action = "created";
    if force {
        // Replace the entry, never truncate a symlink or hardlink target.
        match unlinkat(directory, name, AtFlags::empty()) {
            Ok(()) => action = "replaced",
            Err(rustix::io::Errno::NOENT) => (),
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
    Ok(action)
}
