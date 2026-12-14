use super::*;
use redb::ReadableDatabase;
use std::path::{Path, PathBuf};

const ACCOUNTING_KEYS: [&str; 4] = [CLIENT_COUNT, RESULT_COUNT, REVERSE_COUNT, LOGICAL_BYTES];

struct AccountingFile(PathBuf);

impl AccountingFile {
    fn new() -> Self {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "aster-numbered-accounting-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        Self(directory)
    }

    fn path(&self) -> PathBuf {
        self.0.join("store.redb")
    }
}

impl Drop for AccountingFile {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[derive(Debug, PartialEq, Eq)]
struct LogicalImage {
    metadata: Vec<(String, u64)>,
    numbered: Vec<Vec<(Vec<u8>, Vec<u8>)>>,
}

fn logical_image(path: &Path) -> LogicalImage {
    let database = redb::Builder::new().open_read_only(path).unwrap();
    let read = database.begin_read().unwrap();
    LogicalImage {
        metadata: read
            .open_table(METADATA)
            .unwrap()
            .iter()
            .unwrap()
            .map(|row| {
                let (key, value) = row.unwrap();
                (key.value().to_owned(), value.value())
            })
            .collect(),
        numbered: [CLIENTS, RESULTS, RESULT_BY_EVENT]
            .into_iter()
            .map(|definition| {
                read.open_table(definition)
                    .unwrap()
                    .iter()
                    .unwrap()
                    .map(|row| {
                        let (key, value) = row.unwrap();
                        (key.value().to_vec(), value.value().to_vec())
                    })
                    .collect()
            })
            .collect(),
    }
}

fn populate(store: &Store) -> (EventClientId, EventRecoverySnapshot) {
    let client = EventClientId::new(b"accounting-client".to_vec()).unwrap();
    let snapshot = store
        .begin_event_publication_session(&client, 0, b"accounting-claim")
        .unwrap();
    store
        .complete_event_publication_recovery(&client, snapshot.session, snapshot.snapshot_revision)
        .unwrap();
    assert_eq!(
        store
            .abandon_event_publication(
                &client,
                snapshot.session,
                EventOperationSequence::new(1).unwrap(),
            )
            .unwrap(),
        EventOperationAbandonment::Abandoned
    );
    (client, snapshot)
}

fn current_file(populated: bool) -> AccountingFile {
    let file = AccountingFile::new();
    let store = Store::open_for_mission(file.path(), [37; 32]).unwrap();
    if populated {
        populate(&store);
    }
    let stats = store.numbered_event_operation_stats().unwrap();
    assert_eq!(stats.clients, u64::from(populated));
    assert_eq!(stats.outstanding_results, 0);
    assert_eq!(stats.reverse_edges, 0);
    assert_eq!(stats.logical_bytes > 0, populated);
    drop(store);
    Store::inspect_existing(file.path()).unwrap();
    drop(Store::open(file.path()).unwrap());
    file
}

fn remove_accounting(path: &Path, keys: &[&str]) {
    let database = redb::Database::open(path).unwrap();
    let write = database.begin_write().unwrap();
    {
        let mut metadata = write.open_table(METADATA).unwrap();
        for key in keys {
            assert!(metadata.remove(*key).unwrap().is_some());
        }
    }
    write.commit().unwrap();
}

fn assert_read_rejected(path: &Path) {
    let before = std::fs::read(path).unwrap();
    let result = Store::inspect_existing(path);
    assert_eq!(std::fs::read(path).unwrap(), before);
    assert!(matches!(
        result,
        Err(StoreError::NumberedEventOperation(
            NumberedEventOperationError::Invariant(_)
        ))
    ));
}

fn assert_write_rejected(path: &Path) {
    let before = logical_image(path);
    let database = redb::Database::open(path).unwrap();
    let write = database.begin_write().unwrap();
    let audit = audit_numbered_tables_write(&write);
    // Commit after rejection to detect repairs hidden by automatic rollback.
    write.commit().unwrap();
    drop(database);
    assert!(matches!(
        audit,
        Err(StoreError::NumberedEventOperation(
            NumberedEventOperationError::Invariant(_)
        ))
    ));
    assert_eq!(logical_image(path), before);
    assert!(matches!(
        Store::open(path),
        Err(StoreError::NumberedEventOperation(
            NumberedEventOperationError::Invariant(_)
        ))
    ));
    assert_eq!(logical_image(path), before);
}

#[test]
fn empty_tables_require_accounting_on_read() {
    let file = current_file(false);
    remove_accounting(&file.path(), &ACCOUNTING_KEYS);
    assert_read_rejected(&file.path());
}

#[test]
fn populated_tables_require_accounting_on_read() {
    let file = current_file(true);
    remove_accounting(&file.path(), &ACCOUNTING_KEYS);
    assert_read_rejected(&file.path());
}

#[test]
fn empty_tables_require_accounting_on_write() {
    let file = current_file(false);
    remove_accounting(&file.path(), &ACCOUNTING_KEYS);
    assert_write_rejected(&file.path());
}

#[test]
fn populated_tables_require_accounting_on_write() {
    let file = current_file(true);
    remove_accounting(&file.path(), &ACCOUNTING_KEYS);
    assert_write_rejected(&file.path());
}

#[test]
fn partial_accounting_is_rejected_without_repair() {
    let file = current_file(true);
    remove_accounting(&file.path(), &[RESULT_COUNT]);
    assert_read_rejected(&file.path());
    assert_write_rejected(&file.path());
}

#[test]
fn mismatched_accounting_is_rejected_without_repair() {
    let file = current_file(true);
    let database = redb::Database::open(file.path()).unwrap();
    let write = database.begin_write().unwrap();
    write
        .open_table(METADATA)
        .unwrap()
        .insert(CLIENT_COUNT, 0)
        .unwrap();
    write.commit().unwrap();
    drop(database);
    assert_read_rejected(&file.path());
    assert_write_rejected(&file.path());
}

#[test]
fn new_store_accounting_survives_reopen_recovery_and_retry() {
    let file = AccountingFile::new();
    let store = Store::open_for_mission(file.path(), [37; 32]).unwrap();
    assert_eq!(
        store.numbered_event_operation_stats().unwrap(),
        NumberedEventOperationStats::default()
    );
    let (client, snapshot) = populate(&store);
    let stats = store.numbered_event_operation_stats().unwrap();
    drop(store);
    Store::inspect_existing(file.path()).unwrap();
    let store = Store::open_for_mission(file.path(), [37; 32]).unwrap();
    assert_eq!(store.numbered_event_operation_stats().unwrap(), stats);
    let recovered = store
        .begin_event_publication_session(&client, snapshot.session.get(), b"next-claim")
        .unwrap();
    assert_eq!(recovered.allocated_through, 1);
    assert!(recovered.outstanding.is_empty());
    store
        .complete_event_publication_recovery(
            &client,
            recovered.session,
            recovered.snapshot_revision,
        )
        .unwrap();
    assert_eq!(
        store
            .abandon_event_publication(
                &client,
                recovered.session,
                EventOperationSequence::new(1).unwrap(),
            )
            .unwrap(),
        EventOperationAbandonment::AlreadyAbandoned
    );
    assert_eq!(store.numbered_event_operation_stats().unwrap(), stats);
}
