//! Independently constructed storage fixtures for retirement cleanup admission.

use super::*;
use std::path::PathBuf;

const MISSION: NodeId = [71; 32];

struct OwnedDirectory(PathBuf);

impl OwnedDirectory {
    fn new() -> Self {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!(
            "aster-custody-cleanup-{:032x}",
            u128::from_be_bytes(nonce)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn database(&self) -> PathBuf {
        self.0.join("store.redb")
    }
}

impl Drop for OwnedDirectory {
    fn drop(&mut self) {
        // Only this uniquely created directory belongs to the fixture.
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn insert_event(store: &Store, id: u8) -> CustodyObjectKey {
    // Exercise storage admission, not envelope authentication: PreparedEvent is
    // the production boundary after source verification has already completed.
    let sealed = vec![id; 3];
    let transfer_id = EventTransferId::new(Sha256::digest(&sealed).into());
    let semantic_id = EventSemanticId::new([id.wrapping_add(32); 32]);
    let header = EnvelopeHeader {
        class: SemanticDataClass::Event,
        topic: Topic::new("cleanup").unwrap(),
        scope: Scope::new("mission").unwrap(),
        priority: Priority::Routine,
        stamp: aster_mesh::CausalStamp {
            dot: aster_mesh::Dot {
                publisher: [id; 32],
                counter: 1,
            },
            context: Default::default(),
        },
        event_sequence: Some(1),
        logical_key: Vec::new(),
        blob_route: None,
        ttl_ms: None,
        content_len: 3,
        tombstone: false,
        key_epoch: 1,
    };
    let prepared = PreparedEvent {
        mission_authority: MISSION,
        transfer_id,
        semantic_id,
        encoded_metadata: encode_event_metadata(transfer_id, semantic_id, &header).unwrap(),
        header,
        sealed,
    };
    store
        .commit_prepared_event(&prepared, None, None, EventAdmissionGuard::Current, None)
        .unwrap();
    CustodyObjectKey::event(transfer_id)
}

fn mark(store: &Store, key: CustodyObjectKey) -> Vec<u8> {
    let write = store.database.begin_write().unwrap();
    let item = write
        .open_table(CUSTODY_ITEMS)
        .unwrap()
        .get(key.encoded().as_slice())
        .unwrap()
        .map(|value| decode_item(value.value()).unwrap())
        .unwrap();
    let marked = mark_retiring_write_indexed(&write, key, item, 0).unwrap();
    let cleanup_key = custody_retiring_key(key, &marked).unwrap();
    let cleanup = write
        .open_table(CUSTODY_RETIRING)
        .unwrap()
        .get(cleanup_key.as_slice())
        .unwrap()
        .map(|value| decode_retirement_cleanup(value.value()).unwrap())
        .unwrap();
    validate_cleanup_identity(&cleanup, Some(&marked), None).unwrap();
    assert_eq!(cleanup.numbered_cursor, None);
    write.commit().unwrap();
    cleanup_key
}

type Rows = Vec<(Vec<u8>, Vec<u8>)>;

fn cleanup_state(store: &Store) -> Vec<Rows> {
    let read = store.database.begin_read().unwrap();
    let mut image = Vec::new();
    for table in [
        EVENT_BYTES,
        EVENTS,
        CUSTODY_ITEMS,
        CUSTODY_EXPIRATIONS,
        CUSTODY_RETIRING,
        CUSTODY_RETIREMENTS,
        CUSTODY_RETIRED_SEMANTICS,
        CUSTODY_RETIREMENT_REFERENCES,
    ] {
        image.push(
            read.open_table(table)
                .unwrap()
                .iter()
                .unwrap()
                .map(|row| {
                    let (key, value) = row.unwrap();
                    (key.value().to_vec(), value.value().to_vec())
                })
                .collect(),
        );
    }
    for table in [METADATA, CUSTODY_METADATA] {
        image.push(
            read.open_table(table)
                .unwrap()
                .iter()
                .unwrap()
                .map(|row| {
                    let (key, value) = row.unwrap();
                    (
                        key.value().as_bytes().to_vec(),
                        value.value().to_be_bytes().to_vec(),
                    )
                })
                .collect(),
        );
    }
    for table in [CUSTODY_SCOPE_USAGE, CUSTODY_QUOTAS, CUSTODY_CONTINUITY] {
        image.push(
            read.open_table(table)
                .unwrap()
                .iter()
                .unwrap()
                .map(|row| {
                    let (key, value) = row.unwrap();
                    (key.value().as_bytes().to_vec(), value.value().to_vec())
                })
                .collect(),
        );
    }
    image
}

#[test]
fn fenced_cleanup_cursor_survives_reopen_and_resumes_within_budget() {
    let directory = OwnedDirectory::new();
    let path = directory.database();
    let store = Store::open_for_mission(&path, MISSION).unwrap();
    let client = EventClientId::new(b"cleanup-resume".to_vec()).unwrap();
    let session = store
        .begin_event_publication_session(&client, 0, b"first-claim")
        .unwrap();
    store
        .complete_event_publication_recovery(&client, session.session, session.snapshot_revision)
        .unwrap();
    let key = insert_event(&store, 21);
    let transfer_id = EventTransferId::new(key.transfer_id);
    let read = store.database.begin_read().unwrap();
    let EventCustodyAuthority::Live {
        semantic_id,
        acceptance_marker,
    } = event_custody_authority_read(&read, transfer_id).unwrap()
    else {
        panic!("new Event must have live authority");
    };
    drop(read);
    let receipt = CommittedEventReceipt {
        transfer_id,
        semantic_id,
        acceptance_marker,
    };
    for sequence in 1..=2 {
        let write = store.database.begin_write().unwrap();
        crate::numbered_event_operation::admit_numbered_result_write(
            &write,
            crate::numbered_event_operation::PendingNumberedEventOperation {
                client: &client,
                session: session.session,
                sequence: EventOperationSequence::new(sequence).unwrap(),
                predecessor: None,
                intent_digest: [23; 32],
            },
            receipt,
            CommittedEventContent::Available,
            store.operation_limits,
            false,
        )
        .unwrap();
        write.commit().unwrap();
    }
    let cleanup_key = mark(&store, key);
    let write = store.database.begin_write().unwrap();
    let item = write
        .open_table(CUSTODY_ITEMS)
        .unwrap()
        .get(key.encoded().as_slice())
        .unwrap()
        .map(|value| decode_item(value.value()).unwrap())
        .unwrap();
    let mut cleanup = write
        .open_table(CUSTODY_RETIRING)
        .unwrap()
        .get(cleanup_key.as_slice())
        .unwrap()
        .map(|value| decode_retirement_cleanup(value.value()).unwrap())
        .unwrap();
    fence_retirement_write(&write, key, &item, cleanup.reason).unwrap();
    // Model a pass with one dependency unit remaining instead of creating
    // thousands of unrelated rows merely to exhaust the production budget.
    let mut budget = MaintenanceBudget {
        examined_dependencies: MAX_CUSTODY_MAINTENANCE_DEPENDENCIES_PER_PASS - 1,
        ..Default::default()
    };
    assert_eq!(
        cleanup_retirement_dependencies_write(&write, key, &mut cleanup, &mut budget).unwrap(),
        RetirementCleanupProgress::Pending
    );
    assert_eq!(
        budget.examined_dependencies,
        MAX_CUSTODY_MAINTENANCE_DEPENDENCIES_PER_PASS
    );
    assert_eq!(budget.examined_numbered_results, 1);
    assert_eq!(budget.rewritten_numbered_results, 1);
    assert!(cleanup.numbered_cursor.is_some());
    let persisted = write
        .open_table(CUSTODY_RETIRING)
        .unwrap()
        .get(cleanup_key.as_slice())
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    assert_eq!(decode_retirement_cleanup(&persisted).unwrap(), cleanup);
    write.commit().unwrap();
    assert_eq!(store.custody_usage(None).unwrap(), CustodyUsage::default());
    drop(store);

    Store::inspect_existing(&path).unwrap();
    let store = Store::open_for_mission(&path, MISSION).unwrap();
    let read = store.database.begin_read().unwrap();
    assert_eq!(
        read.open_table(CUSTODY_RETIRING)
            .unwrap()
            .get(cleanup_key.as_slice())
            .unwrap()
            .unwrap()
            .value(),
        persisted.as_slice()
    );
    assert_eq!(
        event_custody_authority_read(&read, transfer_id).unwrap(),
        EventCustodyAuthority::Retired {
            semantic_id,
            acceptance_marker,
            reason: cleanup.reason,
            cleanup_pending: true,
        }
    );
    assert!(
        read.open_table(EVENT_BYTES)
            .unwrap()
            .get(transfer_id.as_bytes().as_slice())
            .unwrap()
            .is_none()
    );
    drop(read);
    let report = store
        .collect_custody_garbage(None, store.custody_policy_revision().unwrap(), 1)
        .unwrap();
    assert_eq!(report.retired, vec![key]);
    assert_eq!(report.examined_retirements, 1);
    assert_eq!(report.examined_dependencies, 1);
    assert_eq!(report.examined_numbered_results, 1);
    assert_eq!(report.rewritten_numbered_results, 1);
    assert_eq!(report.released_bytes, 0);
    assert_eq!(store.custody_usage(None).unwrap(), CustodyUsage::default());
    let read = store.database.begin_read().unwrap();
    assert!(
        read.open_table(CUSTODY_RETIRING)
            .unwrap()
            .is_empty()
            .unwrap()
    );
    assert_eq!(
        event_custody_authority_read(&read, transfer_id).unwrap(),
        EventCustodyAuthority::Retired {
            semantic_id,
            acceptance_marker,
            reason: cleanup.reason,
            cleanup_pending: false,
        }
    );
    drop(read);
    drop(store);
    Store::inspect_existing(&path).unwrap();
}

#[test]
fn empty_row_rejection_rolls_back_cleanup_and_preserves_read_only_bytes() {
    let directory = OwnedDirectory::new();
    let path = directory.database();
    let store = Store::open_for_mission(&path, MISSION).unwrap();
    let first = insert_event(&store, 11);
    let second = insert_event(&store, 12);
    mark(&store, first);
    let second_cleanup_key = mark(&store, second);
    drop(store);
    // Establish that the complete current-format fixture passes admission.
    Store::inspect_existing(&path).unwrap();
    let store = Store::open_for_mission(&path, MISSION).unwrap();
    let write = store.database.begin_write().unwrap();
    write
        .open_table(CUSTODY_RETIRING)
        .unwrap()
        .insert(second_cleanup_key.as_slice(), &[][..])
        .unwrap();
    write.commit().unwrap();

    let before = cleanup_state(&store);
    let policy = store.custody_policy_revision().unwrap();
    let attempt = store.collect_custody_garbage_observed(None, policy, 2);
    assert!(
        matches!(
            attempt.result,
            Err(StoreError::Custody(CustodyStoreError::Invariant(_)))
        ),
        "unexpected collection result: {:?}",
        attempt.result
    );
    assert_eq!(attempt.writer_commits, 0);
    assert_eq!(cleanup_state(&store), before);
    let read = store.database.begin_read().unwrap();
    assert!(matches!(
        event_custody_authority_read(&read, EventTransferId::new(second.transfer_id)),
        Err(StoreError::Custody(CustodyStoreError::Invariant(_)))
    ));
    drop(read);
    drop(store);

    // Read-only rejection promises byte preservation; writable transaction
    // rollback above promises logical preservation, not redb file identity.
    let bytes = std::fs::read(&path).unwrap();
    assert!(matches!(
        Store::inspect_existing(&path),
        Err(StoreError::Custody(CustodyStoreError::Invariant(_)))
    ));
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert!(matches!(
        Store::open_for_mission(&path, MISSION),
        Err(StoreError::Custody(CustodyStoreError::Invariant(_)))
    ));
}
