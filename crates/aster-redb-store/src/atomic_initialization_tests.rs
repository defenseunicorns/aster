//! Independent behavioral coverage for atomic first-store publication.
//! Fixtures are local to this module; no historical test helpers are used.

use super::*;

struct Fixture {
    directory: PathBuf,
    sentinel: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let mut nonce = [0_u8; 16];
        getrandom::fill(&mut nonce).unwrap();
        let suffix = nonce.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let directory = std::env::temp_dir().join(format!("aster-atomic-{suffix}"));
        std::fs::create_dir(&directory).unwrap();
        let sentinel = directory.with_extension("sentinel");
        std::fs::write(&sentinel, b"unrelated sibling").unwrap();
        Self {
            directory,
            sentinel,
        }
    }

    fn path(&self) -> PathBuf {
        self.directory.join("store.redb")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Never remove the shared temporary root or another test's artifacts.
        std::fs::remove_dir_all(&self.directory).unwrap();
        assert_eq!(std::fs::read(&self.sentinel).unwrap(), b"unrelated sibling");
        std::fs::remove_file(&self.sentinel).unwrap();
    }
}

#[test]
fn failed_new_store_parent_barrier_can_retry_current_store() {
    let fixture = Fixture::new();
    let path = fixture.path();
    let invocations = std::rc::Rc::new(std::cell::Cell::new(0));
    let observed = invocations.clone();
    let guard = BoundaryHookGuard::install(move |point| {
        if point == "parent-sync" {
            observed.set(observed.get() + 1);
            return Err(StoreError::StorePath(std::io::Error::other(
                "parent barrier fault",
            )));
        }
        Ok(())
    });
    let first = Store::open(&path);
    drop(guard);
    assert!(matches!(first, Err(StoreError::StorePath(_))));
    assert_eq!(invocations.get(), 1);
    Store::inspect_existing(&path).unwrap();
    let retry = Store::open(&path);
    assert!(retry.is_ok(), "retry failed: {:?}", retry.err());
}

// Hooks run on the opening thread only; another contender uses its own thread.
type BoundaryHook = Box<dyn FnMut(&str) -> Result<(), StoreError>>;
thread_local! {
    static BOUNDARY_HOOK: std::cell::RefCell<Option<BoundaryHook>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn at_boundary(point: &str) -> Result<(), StoreError> {
    BOUNDARY_HOOK.with_borrow_mut(|hook| match hook {
        Some(hook) => hook(point),
        None => Ok(()),
    })
}

struct BoundaryHookGuard(Option<BoundaryHook>);

impl BoundaryHookGuard {
    fn install(hook: impl FnMut(&str) -> Result<(), StoreError> + 'static) -> Self {
        Self(BOUNDARY_HOOK.replace(Some(Box::new(hook))))
    }
}

impl Drop for BoundaryHookGuard {
    fn drop(&mut self) {
        BOUNDARY_HOOK.set(self.0.take());
    }
}

#[test]
fn outer_staging_substitution_cannot_redirect_publication() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let fixture = Fixture::new();
    std::fs::set_permissions(&fixture.directory, std::fs::Permissions::from_mode(0o777)).unwrap();
    let directory = fixture.directory.clone();
    let evidence = std::sync::Arc::new(std::sync::Mutex::new(None));
    let captured = evidence.clone();
    let guard = BoundaryHookGuard::install(move |point| {
        if point == "before-publish-rename" {
            let outer = std::fs::read_dir(&directory)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            let source = if outer.is_dir() {
                outer.join("store.redb")
            } else {
                outer.clone()
            };
            let identity = std::fs::metadata(&source).unwrap();
            let displaced = directory.join("displaced-stage");
            std::fs::rename(&outer, &displaced).unwrap();
            let foreign = if displaced.is_dir() {
                std::fs::create_dir(&outer).unwrap();
                outer.join("store.redb")
            } else {
                outer
            };
            std::fs::write(&foreign, b"foreign source must survive").unwrap();
            *captured.lock().unwrap() = Some((foreign, identity.dev(), identity.ino()));
        }
        Ok(())
    });
    let result = Store::open_for_mission(fixture.path(), [41; 32]);
    drop(guard);
    let (foreign, dev, ino) = evidence.lock().unwrap().take().unwrap();
    assert_eq!(
        std::fs::read(&foreign).unwrap(),
        b"foreign source must survive"
    );
    let store = result.unwrap();
    assert_eq!(
        store.backing_identity().unix_device_inode(),
        Some((dev, ino))
    );
    assert_eq!(std::fs::metadata(fixture.path()).unwrap().nlink(), 1);
    drop(store);
    Store::inspect_existing(fixture.path()).unwrap();
}

#[test]
fn outer_staging_substitution_cannot_delete_foreign_entry_on_cleanup() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let fixture = Fixture::new();
    std::fs::set_permissions(&fixture.directory, std::fs::Permissions::from_mode(0o777)).unwrap();
    let directory = fixture.directory.clone();
    let evidence = std::sync::Arc::new(std::sync::Mutex::new(None));
    let captured = evidence.clone();
    let guard = BoundaryHookGuard::install(move |point| {
        if point == "before-commit" {
            return Err(StoreError::StorePath(std::io::Error::other(
                "initialization fault",
            )));
        }
        if point == "before-stage-cleanup" {
            let outer = std::fs::read_dir(&directory)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            let displaced = directory.join("displaced-stage");
            std::fs::rename(&outer, &displaced).unwrap();
            if displaced.is_dir() {
                std::fs::create_dir(&outer).unwrap();
            } else {
                std::fs::write(&outer, b"foreign cleanup entry").unwrap();
            }
            let metadata = std::fs::metadata(&outer).unwrap();
            *captured.lock().unwrap() = Some((outer, metadata.dev(), metadata.ino()));
        }
        Ok(())
    });
    let result = Store::open(fixture.path());
    drop(guard);
    assert!(matches!(result, Err(StoreError::StorePath(_))));
    assert!(!fixture.path().exists());
    let (foreign, dev, ino) = evidence.lock().unwrap().take().unwrap();
    let metadata = std::fs::metadata(foreign).unwrap();
    assert_eq!((metadata.dev(), metadata.ino()), (dev, ino));
    assert_eq!(
        std::fs::read_dir(fixture.directory.join("displaced-stage"))
            .unwrap()
            .count(),
        0
    );
    drop(Store::open(fixture.path()).unwrap());
}

fn assert_empty_stages(directory: &Path, preserved: &[PathBuf]) {
    use std::os::unix::fs::MetadataExt as _;
    for entry in std::fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        if preserved.contains(&entry.path()) {
            continue;
        }
        assert!(
            entry
                .file_name()
                .to_str()
                .unwrap()
                .starts_with(".aster-new-store-")
        );
        assert!(entry.file_type().unwrap().is_dir());
        assert_eq!(entry.metadata().unwrap().mode() & 0o777, 0o700);
        assert_eq!(std::fs::read_dir(entry.path()).unwrap().count(), 0);
    }
}

#[test]
fn initialization_failure_never_exposes_partial_final_name() {
    let fixture = Fixture::new();
    let path = fixture.path();
    let _guard = BoundaryHookGuard::install(|point| {
        if point == "before-commit" {
            return Err(StoreError::StorePath(std::io::Error::other(
                "initialization fault",
            )));
        }
        Ok(())
    });
    let result = Store::open(&path);
    drop(_guard);
    assert!(matches!(result, Err(StoreError::StorePath(_))));
    assert!(!path.exists(), "partial final database became visible");
    assert_empty_stages(&fixture.directory, &[]);
    drop(Store::open(&path).unwrap());
    Store::inspect_existing(&path).unwrap();
}

#[test]
fn private_staged_file_is_invisible_and_removed_at_each_prepublication_failure() {
    use std::os::unix::fs::MetadataExt as _;
    for boundary in ["backing-created", "before-commit", "committed"] {
        let fixture = Fixture::new();
        let path = fixture.path();
        let observed_path = path.clone();
        let directory = fixture.directory.clone();
        let _guard = BoundaryHookGuard::install(move |point| {
            assert!(!observed_path.exists());
            let entries = std::fs::read_dir(&directory)
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert_eq!(entries.len(), 1);
            let metadata = entries[0].metadata().unwrap();
            assert!(metadata.is_dir());
            assert_eq!(metadata.mode() & 0o777, 0o700);
            let staged = std::fs::metadata(entries[0].path().join("store.redb")).unwrap();
            assert!(staged.is_file());
            assert_eq!(staged.mode() & 0o777, 0o600);
            assert_eq!(staged.nlink(), 1);
            if point == boundary {
                return Err(StoreError::StorePath(std::io::Error::other(
                    "boundary fault",
                )));
            }
            Ok(())
        });
        let result = Store::open_for_mission(&path, [41; 32]);
        drop(_guard);
        assert!(matches!(result, Err(StoreError::StorePath(_))));
        assert!(!path.exists());
        assert_empty_stages(&fixture.directory, &[]);
        drop(Store::open_for_mission(&path, [41; 32]).unwrap());
        Store::inspect_existing(&path).unwrap();
    }
}

fn in_contender<T: Send + 'static>(action: impl FnOnce() -> T + Send + 'static) -> T {
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || send.send(action()).unwrap());
    let result = receive
        .recv_timeout(std::time::Duration::from_secs(20))
        .unwrap();
    worker.join().unwrap();
    result
}

#[test]
fn concurrent_current_winner_is_preserved_byte_for_byte() {
    let fixture = Fixture::new();
    let path = fixture.path();
    let contender_path = path.clone();
    let snapshot = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = snapshot.clone();
    let _guard = BoundaryHookGuard::install(move |point| {
        if point == "committed" {
            let winner_path = contender_path.clone();
            in_contender(move || {
                drop(
                    Store::open_for_mission_with_security_profile_policy(
                        &winner_path,
                        [52; 32],
                        7,
                        9,
                    )
                    .unwrap(),
                );
            });
            *captured.lock().unwrap() = std::fs::read(&contender_path).unwrap();
        }
        Ok(())
    });
    let loser = Store::open_for_mission(&path, [41; 32]);
    drop(_guard);
    assert!(
        matches!(loser, Err(StoreError::StorePath(ref e)) if e.kind() == std::io::ErrorKind::AlreadyExists)
    );
    assert!(std::fs::read(&path).unwrap() == *snapshot.lock().unwrap());
    assert_empty_stages(&fixture.directory, std::slice::from_ref(&path));
    drop(Store::open_for_mission_with_security_profile_policy(&path, [52; 32], 7, 9).unwrap());
    Store::inspect_existing(&path).unwrap();
}

#[test]
fn concurrent_unversioned_winner_is_not_adopted_or_modified() {
    use std::os::unix::fs::OpenOptionsExt as _;
    let fixture = Fixture::new();
    let path = fixture.path();
    let contender_path = path.clone();
    let snapshot = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = snapshot.clone();
    let _guard = BoundaryHookGuard::install(move |point| {
        if point == "committed" {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&contender_path)
                .unwrap();
            drop(
                Database::builder()
                    .create_with_backend(FileBackend::new(file))
                    .unwrap(),
            );
            *captured.lock().unwrap() = std::fs::read(&contender_path).unwrap();
        }
        Ok(())
    });
    let loser = Store::open(&path);
    drop(_guard);
    assert!(
        matches!(loser, Err(StoreError::StorePath(ref e)) if e.kind() == std::io::ErrorKind::AlreadyExists)
    );
    assert!(std::fs::read(&path).unwrap() == *snapshot.lock().unwrap());
    assert!(matches!(
        Store::open(&path),
        Err(StoreError::MissingStoreFormatVersion)
    ));
    assert!(std::fs::read(&path).unwrap() == *snapshot.lock().unwrap());
    assert_empty_stages(&fixture.directory, std::slice::from_ref(&path));
}

#[test]
fn published_store_retains_exact_identity_locks_and_final_path_binding() {
    use std::os::unix::fs::MetadataExt as _;
    let fixture = Fixture::new();
    let path = fixture.path();
    let observed_path = path.clone();
    let identity = std::sync::Arc::new(std::sync::Mutex::new(None));
    let captured = identity.clone();
    let _guard = BoundaryHookGuard::install(move |point| {
        if point == "committed" {
            let directory = observed_path.parent().unwrap();
            let stage = std::fs::read_dir(directory)
                .unwrap()
                .next()
                .unwrap()
                .unwrap();
            let metadata = std::fs::metadata(stage.path().join("store.redb")).unwrap();
            *captured.lock().unwrap() = Some((metadata.dev(), metadata.ino()));
        }
        if point == "published" {
            let metadata = std::fs::metadata(&observed_path).unwrap();
            assert_eq!(metadata.nlink(), 1);
            assert_eq!(
                Some((metadata.dev(), metadata.ino())),
                *captured.lock().unwrap()
            );
            let another_path = observed_path.clone();
            in_contender(move || assert!(Store::open(&another_path).is_err()));
        }
        Ok(())
    });
    let store =
        Store::open_for_mission_with_security_profile_policy(&path, [41; 32], 7, 9).unwrap();
    drop(_guard);
    assert_eq!(
        store.backing_identity().unix_device_inode(),
        *identity.lock().unwrap()
    );
    assert_eq!(store.mission_authority(), Some([41; 32]));
    require_exact_writer_exclusion(&path, store.backing_identity()).unwrap();
    drop(store);
    Store::inspect_existing(&path).unwrap();
    drop(Store::open_for_mission_with_security_profile_policy(&path, [41; 32], 7, 9).unwrap());
    let snapshot = std::fs::read(&path).unwrap();
    assert!(matches!(
        Store::open_for_mission(&path, [52; 32]),
        Err(StoreError::MissionAuthorityMismatch { .. })
    ));
    assert!(std::fs::read(&path).unwrap() == snapshot);
    assert!(Store::open_for_mission_with_security_profile_policy(&path, [41; 32], 8, 9).is_err());
}

#[test]
fn foreign_depot_prevents_publication_without_touching_its_files() {
    use std::os::unix::fs::DirBuilderExt as _;
    let fixture = Fixture::new();
    let path = fixture.path();
    let depot = fixture.directory.join("blob-depot-v1");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&depot)
        .unwrap();
    let witness = depot.join("unrelated-data");
    std::fs::write(&witness, b"must survive").unwrap();
    assert!(Store::open_for_mission(&path, [41; 32]).is_err());
    assert!(!path.exists());
    assert_eq!(std::fs::read(&witness).unwrap(), b"must survive");
    assert_empty_stages(&fixture.directory, &[depot]);
}

#[test]
fn outer_file_replacement_is_neither_published_nor_cleaned() {
    let fixture = Fixture::new();
    let path = fixture.path();
    let directory = fixture.directory.clone();
    let replacement = std::sync::Arc::new(std::sync::Mutex::new(None));
    let captured = replacement.clone();
    let _guard = BoundaryHookGuard::install(move |point| {
        if point == "committed" {
            let stage = std::fs::read_dir(&directory)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            std::fs::rename(&stage, directory.join("displaced-owned-stage")).unwrap();
            std::fs::write(&stage, b"replacement must survive").unwrap();
            *captured.lock().unwrap() = Some(stage);
        }
        Ok(())
    });
    let result = Store::open(&path);
    drop(_guard);
    drop(result.unwrap());
    Store::inspect_existing(&path).unwrap();
    let replacement = replacement.lock().unwrap().take().unwrap();
    assert_eq!(
        std::fs::read(replacement).unwrap(),
        b"replacement must survive"
    );
    drop(Store::open(&path).unwrap());
}

#[test]
fn changed_parent_fails_closed_and_cleans_through_retained_directory() {
    let fixture = Fixture::new();
    let parent = fixture.directory.join("parent");
    let displaced = fixture.directory.join("displaced-parent");
    std::fs::create_dir(&parent).unwrap();
    let path = parent.join("store.redb");
    let observed_parent = parent.clone();
    let observed_displaced = displaced.clone();
    let _guard = BoundaryHookGuard::install(move |point| {
        if point == "committed" {
            let stage_name = std::fs::read_dir(&observed_parent)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .file_name();
            std::fs::rename(&observed_parent, &observed_displaced).unwrap();
            std::fs::create_dir(&observed_parent).unwrap();
            std::fs::write(
                observed_parent.join(stage_name),
                b"different parent sentinel",
            )
            .unwrap();
        }
        Ok(())
    });
    let result = Store::open(&path);
    drop(_guard);
    assert!(matches!(result, Err(StoreError::StoreBackingInvariant(_))));
    assert!(!path.exists());
    assert_empty_stages(&displaced, &[]);
    let sentinel = std::fs::read_dir(parent)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(
        std::fs::read(sentinel).unwrap(),
        b"different parent sentinel"
    );
    drop(Store::open(&path).unwrap());
}

#[test]
fn unsupported_existing_format_is_rejected_without_modification() {
    let fixture = Fixture::new();
    let path = fixture.path();
    drop(Store::open(&path).unwrap());
    let database = Database::create(&path).unwrap();
    let write = database.begin_write().unwrap();
    write
        .open_table(METADATA)
        .unwrap()
        .insert(STORE_FORMAT_VERSION_KEY, 9001)
        .unwrap();
    write.commit().unwrap();
    drop(database);
    let before = std::fs::read(&path).unwrap();
    assert!(matches!(
        Store::open(&path),
        Err(StoreError::UnsupportedStoreFormatVersion { found: 9001 })
    ));
    assert!(std::fs::read(&path).unwrap() == before);
}

struct ChildProcess(std::process::Child);
impl Drop for ChildProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn atomic_initialization_crash_child() {
    use std::io::{Read as _, Write as _};
    let Ok(path) = std::env::var("ASTER_ATOMIC_CHILD_PATH") else {
        return;
    };
    let boundary = std::env::var("ASTER_ATOMIC_CHILD_BOUNDARY").unwrap();
    let socket = std::env::var("ASTER_ATOMIC_CHILD_SOCKET").unwrap();
    let _guard = BoundaryHookGuard::install(move |point| {
        if point == boundary {
            let mut gate = std::os::unix::net::UnixStream::connect(&socket).unwrap();
            gate.set_read_timeout(Some(std::time::Duration::from_secs(20)))
                .unwrap();
            gate.write_all(b"R").unwrap();
            let mut release = [0_u8];
            gate.read_exact(&mut release).unwrap();
            panic!("crash child was released instead of killed");
        }
        Ok(())
    });
    let result = Store::open_for_mission_with_security_profile_policy(&path, [41; 32], 7, 9);
    panic!("child failed to reach crash boundary: {:?}", result.err());
}

#[test]
fn sigkill_at_initialization_boundaries_leaves_absent_or_complete_retryable_final() {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    use std::os::unix::process::ExitStatusExt as _;
    for boundary in ["backing-created", "before-commit", "committed", "published"] {
        let fixture = Fixture::new();
        let path = fixture.path();
        let socket = fixture.directory.join("gate");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        let accepting = std::thread::spawn(move || send.send(listener.accept()).ok());
        let mut child = ChildProcess(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "atomic_initialization_tests::atomic_initialization_crash_child",
                    "--test-threads=1",
                ])
                .env("ASTER_ATOMIC_CHILD_PATH", &path)
                .env("ASTER_ATOMIC_CHILD_BOUNDARY", boundary)
                .env("ASTER_ATOMIC_CHILD_SOCKET", &socket)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        let accepted = receive.recv_timeout(std::time::Duration::from_secs(20));
        if accepted.is_err() {
            // Release the accept thread even when child setup failed.
            let _ = std::os::unix::net::UnixStream::connect(&socket);
        }
        accepting.join().unwrap();
        let (mut gate, _) = accepted.unwrap().unwrap();
        gate.set_read_timeout(Some(std::time::Duration::from_secs(20)))
            .unwrap();
        let mut ready = [0_u8];
        gate.read_exact(&mut ready).unwrap();
        assert_eq!(ready, *b"R");
        child.0.kill().unwrap();
        assert_eq!(child.0.wait().unwrap().signal(), Some(9));
        drop(gate);
        std::fs::remove_file(&socket).unwrap();
        assert_eq!(path.exists(), boundary == "published");
        if boundary == "published" {
            let snapshot = std::fs::read(&path).unwrap();
            assert!(matches!(
                Store::open_for_mission(&path, [52; 32]),
                Err(StoreError::MissionAuthorityMismatch { .. })
            ));
            assert!(std::fs::read(&path).unwrap() == snapshot);
        }
        let orphan_snapshots = std::fs::read_dir(&fixture.directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|entry| entry != &path)
            .flat_map(|entry| {
                std::fs::read_dir(entry)
                    .unwrap()
                    .map(|child| child.unwrap().path())
            })
            .map(|entry| {
                let bytes = std::fs::read(&entry).unwrap();
                (entry, bytes)
            })
            .collect::<Vec<_>>();
        let store =
            Store::open_for_mission_with_security_profile_policy(&path, [41; 32], 7, 9).unwrap();
        assert_eq!(store.mission_authority(), Some([41; 32]));
        assert_eq!(std::fs::metadata(&path).unwrap().nlink(), 1);
        drop(store);
        Store::inspect_existing(&path).unwrap();
        for (orphan, bytes) in orphan_snapshots {
            assert!(std::fs::read(orphan).unwrap() == bytes);
        }
        drop(Store::open_for_mission_with_security_profile_policy(&path, [41; 32], 7, 9).unwrap());
    }
}
