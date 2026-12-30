use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_CORRUPTION_PATH: AtomicU64 = AtomicU64::new(0);
const CORRUPTION_MISSION: [u8; 32] = [0x71; 32];

struct CorruptionFile(std::path::PathBuf);

impl CorruptionFile {
    fn new(name: &str) -> Self {
        let id = NEXT_CORRUPTION_PATH.fetch_add(1, Ordering::Relaxed);
        Self(std::env::temp_dir().join(format!(
            "aster-numbered-corruption-{name}-{}-{id}.redb",
            std::process::id()
        )))
    }

    fn open(&self) -> Store {
        Store::open_for_mission(&self.0, CORRUPTION_MISSION).expect("fixture store")
    }

    fn reopen_error(&self) -> StoreError {
        Store::open_for_mission(&self.0, CORRUPTION_MISSION)
            .err()
            .expect("corrupt store must not open")
    }

    fn inspect_error(&self) -> StoreError {
        Store::inspect_existing(&self.0).expect_err("corrupt store must not be inspectable")
    }
}

impl Drop for CorruptionFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn fixture_client(store: &Store) -> EventClientId {
    let client = EventClientId::new(b"corrupt-client".to_vec()).expect("client");
    store
        .begin_event_publication_session(&client, 0, b"fixture-claim")
        .expect("claim");
    client
}

fn capacity_client(store: &Store) -> EventClientId {
    let client = EventClientId::new(b"x".to_vec()).unwrap();
    let claim = store
        .begin_event_publication_session(&client, 0, b"capacity")
        .unwrap();
    store
        .complete_event_publication_recovery(&client, claim.session, claim.snapshot_revision)
        .unwrap();
    client
}

fn random_claim_nonce() -> [u8; 32] {
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).expect("test claim randomness");
    nonce
}

#[test]
fn lifecycle_limits_reject_only_growth_and_retirement_releases_sparse_results() {
    let file = CorruptionFile::new("lifecycle-capacity");
    let store = file.open();
    let client = capacity_client(&store);
    store
        .configure_event_client_limits(EventClientLimits::new(1, 1).unwrap())
        .unwrap();
    capacity_admit(&store, &client, 1, false, EventOperationLimits::DEFAULT).unwrap();
    assert!(capacity_admit(&store, &client, 2, false, EventOperationLimits::DEFAULT).is_err());
    let before = store.numbered_event_operation_stats().unwrap();
    assert_eq!(before.outstanding_results, 1);
    // Saturation still permits takeover/recovery and individual acknowledgement.
    let claim = store
        .begin_event_publication_session(&client, 1, &random_claim_nonce())
        .unwrap();
    store
        .complete_event_publication_recovery(&client, claim.session, claim.snapshot_revision)
        .unwrap();
    store
        .acknowledge_event_publication_result(
            &client,
            claim.session,
            EventOperationSequence::new(1).unwrap(),
        )
        .unwrap();
    capacity_admit(&store, &client, 2, false, EventOperationLimits::DEFAULT).unwrap();
    store
        .configure_event_client_limits(
            EventClientLimits::new(1, 1)
                .unwrap()
                .with_global_limits(1, 1)
                .unwrap(),
        )
        .unwrap();
    assert!(store.retire_event_client(&client, claim.session).unwrap());
    let capacity = store.event_client_capacity().unwrap();
    assert_eq!(capacity.stats.outstanding_results, 0);
    assert_eq!(capacity.stats.reverse_edges, 0);
    assert_eq!(
        capacity.stats.logical_bytes,
        client.as_bytes().len() as u64 + 17
    );
    assert_eq!(capacity.retired_clients, 1);
}

#[test]
fn incomplete_or_out_of_bounds_lifecycle_limits_are_never_defaulted() {
    assert!(EventClientLimits::new(0, 1).is_err());
    assert!(EventClientLimits::new(MAX_NUMBERED_EVENT_CLIENTS + 1, 1).is_err());
    assert!(EventClientLimits::new(1, MAX_OUTSTANDING_EVENT_RESULTS_PER_CLIENT + 1).is_err());
    let file = CorruptionFile::new("partial-lifecycle-limits");
    let store = file.open();
    store
        .configure_event_client_limits(EventClientLimits::new(1, 1).unwrap())
        .unwrap();
    let write = store.database.begin_write().unwrap();
    write
        .open_table(METADATA)
        .unwrap()
        .remove(OUTSTANDING_LIMIT)
        .unwrap();
    write.commit().unwrap();
    assert!(store.event_client_capacity().is_err());
    assert!(
        store
            .begin_event_publication_session(
                &EventClientId::new(b"new".to_vec()).unwrap(),
                0,
                &random_claim_nonce()
            )
            .is_err()
    );
    drop(store);
    assert!(Store::open_for_mission(&file.0, CORRUPTION_MISSION).is_err());
}

#[test]
fn configured_global_lifecycle_limits_reject_admission_without_advancing_frontier() {
    let file = CorruptionFile::new("configured-global-limits");
    let store = file.open();
    let client = capacity_client(&store);
    let before = store.numbered_event_operation_stats().unwrap();
    for (records, bytes, expected) in [
        (
            1,
            100_000,
            NumberedEventOperationError::GlobalRecordLimitExceeded,
        ),
        (10, 1, NumberedEventOperationError::GlobalByteLimitExceeded),
    ] {
        store
            .configure_event_client_limits(
                EventClientLimits::new(2, 2)
                    .unwrap()
                    .with_global_limits(records, bytes)
                    .unwrap(),
            )
            .unwrap();
        assert!(
            matches!(capacity_admit(&store, &client, 1, false, EventOperationLimits::DEFAULT),
                Err(StoreError::NumberedEventOperation(error)) if error == expected)
        );
        assert_eq!(store.numbered_event_operation_stats().unwrap(), before);
    }
    let snapshot = store
        .begin_event_publication_session(&client, 1, &random_claim_nonce())
        .unwrap();
    assert_eq!(snapshot.allocated_through, 0);
    store
        .complete_event_publication_recovery(&client, snapshot.session, snapshot.snapshot_revision)
        .unwrap();
}

fn capacity_operation(client: &EventClientId, sequence: u64) -> PendingNumberedEventOperation<'_> {
    PendingNumberedEventOperation {
        client,
        session: EventPublicationSession::new(1).unwrap(),
        sequence: EventOperationSequence::new(sequence).unwrap(),
        predecessor: None,
        intent_digest: [sequence as u8; 32],
    }
}

fn capacity_admit(
    store: &Store,
    client: &EventClientId,
    sequence: u64,
    tombstone: bool,
    limits: EventOperationLimits,
) -> Result<NumberedEventResult, StoreError> {
    let write = store.database.begin_write()?;
    let receipt = CommittedEventReceipt {
        transfer_id: EventTransferId::new([sequence as u8; 32]),
        semantic_id: EventSemanticId::new([sequence as u8 + 10; 32]),
        acceptance_marker: sequence,
    };
    crate::custody::seed_event_custody_authority_for_numbered_test(&write, receipt)?;
    let result = crate::admit_pending_event_operation_write(
        &write,
        &[0x71; 32],
        crate::PendingEventOperation::Numbered(PendingNumberedEventOperation {
            session: EventPublicationSession::new(load_client_write(&write, client)?.session)?,
            ..capacity_operation(client, sequence)
        }),
        receipt,
        CommittedEventContent::Available,
        limits,
        tombstone,
    )?
    .expect("numbered result");
    write.commit()?;
    Ok(result)
}

#[test]
fn numbered_tombstones_use_record_reserve_without_exceeding_hard_limit() {
    capacity_case(
        "record-capacity",
        EventOperationLimits::new(3, 1_000, 1).unwrap(),
        NumberedEventOperationError::GlobalRecordLimitExceeded,
    );
}

#[test]
fn numbered_tombstones_use_byte_reserve_without_exceeding_hard_limit() {
    // Client is 82 bytes; each one-byte-client result is 166 bytes.
    // Ordinary ceiling is 414 - 162 = 252, and hard ceiling is 414.
    capacity_case(
        "byte-capacity",
        EventOperationLimits::new(10, 414, 1).unwrap(),
        NumberedEventOperationError::GlobalByteLimitExceeded,
    );
}

fn capacity_case(name: &str, limits: EventOperationLimits, expected: NumberedEventOperationError) {
    let file = CorruptionFile::new(name);
    let store = Store::open_with_limits_and_operation_limits_for_mission(
        &file.0,
        crate::StoreLimits::default(),
        crate::BlobDepotLimits::default(),
        limits,
        CORRUPTION_MISSION,
    )
    .unwrap();
    let client = capacity_client(&store);
    capacity_admit(&store, &client, 1, false, limits).expect("ordinary result");
    let before = store.numbered_event_operation_stats().unwrap();
    assert_eq!(before.logical_bytes, 248, "{name}");
    assert_eq!(
        numbered_error(&capacity_admit(&store, &client, 2, false, limits).unwrap_err()),
        Some(&expected),
        "{name}"
    );
    assert_eq!(
        store.numbered_event_operation_stats().unwrap(),
        before,
        "{name}"
    );
    let admitted =
        capacity_admit(&store, &client, 2, true, limits).expect("tombstone must use reserve");
    let full = store.numbered_event_operation_stats().unwrap();
    assert_eq!(full.logical_bytes, 414, "{name}");
    let write = store.database.begin_write().unwrap();
    assert_eq!(
        resolve_numbered_operation_write(&write, capacity_operation(&client, 2)).unwrap(),
        NumberedOperationResolution::Existing(admitted),
        "{name}"
    );
    drop(write);
    assert_eq!(
        store.numbered_event_operation_stats().unwrap(),
        full,
        "{name}"
    );
    assert_eq!(
        numbered_error(&capacity_admit(&store, &client, 3, true, limits).unwrap_err()),
        Some(&expected),
        "{name}"
    );
    assert_eq!(
        store.numbered_event_operation_stats().unwrap(),
        full,
        "{name}"
    );
    let write = store.database.begin_write().unwrap();
    assert_eq!(
        load_client_write(&write, &client)
            .unwrap()
            .allocated_through,
        2,
        "{name}"
    );
    assert!(
        load_result_write(&write, &client, EventOperationSequence::new(3).unwrap())
            .unwrap()
            .is_none(),
        "{name}"
    );
}

#[test]
fn numbered_client_creation_stays_at_ordinary_record_limit() {
    let file = CorruptionFile::new("client-ordinary-capacity");
    let store = Store::open_with_limits_and_operation_limits_for_mission(
        &file.0,
        crate::StoreLimits::default(),
        crate::BlobDepotLimits::default(),
        EventOperationLimits::new(2, 1_000, 1).unwrap(),
        CORRUPTION_MISSION,
    )
    .unwrap();
    let first = EventClientId::new(b"a".to_vec()).unwrap();
    let second = EventClientId::new(b"b".to_vec()).unwrap();
    store
        .begin_event_publication_session(&first, 0, b"first")
        .unwrap();
    let before = store.numbered_event_operation_stats().unwrap();
    assert_eq!(before.clients, 1);
    assert_eq!(
        numbered_error(
            &store
                .begin_event_publication_session(&second, 0, b"second")
                .unwrap_err()
        ),
        Some(&NumberedEventOperationError::GlobalRecordLimitExceeded)
    );
    assert_eq!(store.numbered_event_operation_stats().unwrap(), before);
    assert!(
        store
            .database
            .begin_read()
            .unwrap()
            .open_table(CLIENTS)
            .unwrap()
            .get(second.as_bytes())
            .unwrap()
            .is_none()
    );
}

fn fixture_results(
    write: &redb::WriteTransaction,
    client: &EventClientId,
    count: u64,
    frontier: u64,
) {
    let mut record = load_client_write(write, client).expect("client record");
    record.allocated_through = frontier;
    write
        .open_table(CLIENTS)
        .expect("clients")
        .insert(client.as_bytes(), encode_client(record).as_slice())
        .expect("update client");
    let mut stats = read_stats_write(write).expect("stats");
    let receipt = CommittedEventReceipt {
        transfer_id: EventTransferId::new([0x72; 32]),
        semantic_id: EventSemanticId::new([0x73; 32]),
        acceptance_marker: 1,
    };
    crate::custody::seed_retired_event_custody_authority_for_numbered_test(
        write,
        receipt,
        CustodyRetirementReason::Expired,
    )
    .expect("retired custody authority");
    for sequence in 1..=count {
        let sequence = EventOperationSequence::new(sequence).expect("sequence");
        let result = NumberedEventResult {
            sequence,
            receipt,
            content: CommittedEventContent::Available,
        };
        let key = result_key(client, sequence);
        let value = encode_result(result, [0x74; 32]);
        let reverse = reverse_key(result.receipt.transfer_id, client, sequence);
        write
            .open_table(RESULTS)
            .expect("results")
            .insert(key.as_slice(), value.as_slice())
            .expect("insert result");
        write
            .open_table(RESULT_BY_EVENT)
            .expect("reverse")
            .insert(reverse.as_slice(), &[][..])
            .expect("insert reverse");
        stats.outstanding_results += 1;
        stats.reverse_edges += 1;
        stats.logical_bytes += (key.len() + value.len() + reverse.len()) as u64;
    }
    write_stats(write, stats).expect("exact fixture accounting");
}

fn insert_lookup_result(
    write: &redb::WriteTransaction,
    client: &EventClientId,
    sequence: u64,
    transfer_id: EventTransferId,
) {
    let sequence = EventOperationSequence::new(sequence).expect("sequence");
    let receipt = CommittedEventReceipt {
        transfer_id,
        semantic_id: EventSemanticId::new(*transfer_id.as_bytes()),
        acceptance_marker: 1,
    };
    crate::custody::seed_retired_event_custody_authority_for_numbered_test(
        write,
        receipt,
        CustodyRetirementReason::Expired,
    )
    .expect("retired custody authority");
    let result = NumberedEventResult {
        sequence,
        receipt,
        content: CommittedEventContent::Available,
    };
    write
        .open_table(RESULTS)
        .expect("results")
        .insert(
            result_key(client, sequence).as_slice(),
            encode_result(result, [0x94; 32]).as_slice(),
        )
        .expect("insert result");
    write
        .open_table(RESULT_BY_EVENT)
        .expect("reverse")
        .insert(
            reverse_key(transfer_id, client, sequence).as_slice(),
            &[][..],
        )
        .expect("insert reverse");
}

#[test]
fn client_recovery_visits_only_exact_client_results_in_sequence_order() {
    let file = CorruptionFile::new("client-lookup-range");
    let store = file.open();
    let write = store.database.begin_write().expect("write");
    let clients = [b"a".as_slice(), b"b", b"ba", b"bb", b"c"]
        .map(|name| EventClientId::new(name.to_vec()).expect("client"));
    for (index, client) in clients.iter().enumerate() {
        insert_lookup_result(&write, client, 1, EventTransferId::new([index as u8; 32]));
    }
    insert_lookup_result(&write, &clients[1], 2, EventTransferId::new([0x82; 32]));

    RESULT_ROWS_VISITED.with(|count| count.set(0));
    let recovered = stored_results_for_client_write(&write, &clients[1])
        .expect("recovery")
        .into_iter()
        .map(|(_, result, _)| result)
        .collect::<Vec<_>>();
    assert_eq!(
        recovered
            .iter()
            .map(|result| result.sequence.get())
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(
        recovered[0].receipt.transfer_id,
        EventTransferId::new([1; 32])
    );
    assert_eq!(
        recovered[1].receipt.transfer_id,
        EventTransferId::new([0x82; 32])
    );
    assert_eq!(RESULT_ROWS_VISITED.with(|count| count.get()), 2);
}

#[test]
fn retirement_visits_only_exact_transfer_prefix_including_maximum_id() {
    for (name, target, other) in [
        ("middle", [0x80u8; 32], [0x81; 32]),
        ("maximum", [0xffu8; 32], [0xfe; 32]),
    ] {
        let file = CorruptionFile::new(name);
        let store = file.open();
        let client = fixture_client(&store);
        let write = store.database.begin_write().expect("write");
        let mut adjacent = target;
        adjacent[31] = target[31].wrapping_sub(1);
        for (sequence, transfer) in [other, adjacent, target, target, other]
            .into_iter()
            .enumerate()
        {
            insert_lookup_result(
                &write,
                &client,
                sequence as u64 + 1,
                EventTransferId::new(transfer),
            );
        }

        REVERSE_ROWS_VISITED.with(|count| count.set(0));
        retire_numbered_results_write(
            &write,
            EventTransferId::new(target),
            CustodyRetirementReason::Expired,
        )
        .expect("retire exact transfer");
        assert_eq!(REVERSE_ROWS_VISITED.with(|count| count.get()), 2, "{name}");
        for sequence in 1..=5 {
            let result = load_result_write(
                &write,
                &client,
                EventOperationSequence::new(sequence).expect("sequence"),
            )
            .expect("read result")
            .expect("result present");
            let expected = if sequence == 3 || sequence == 4 {
                CommittedEventContent::Retired(CustodyRetirementReason::Expired)
            } else {
                CommittedEventContent::Available
            };
            assert_eq!(result.content, expected, "{name} sequence {sequence}");
        }
        REVERSE_ROWS_VISITED.with(|count| count.set(0));
        retire_numbered_results_write(
            &write,
            EventTransferId::new(target),
            CustodyRetirementReason::Expired,
        )
        .expect("idempotent retirement");
        assert_eq!(
            REVERSE_ROWS_VISITED.with(|count| count.get()),
            2,
            "{name} retry"
        );
    }
}

#[test]
fn retirement_does_not_process_more_than_one_numbered_result_page() {
    let file = CorruptionFile::new("numbered-retirement-page");
    let store = file.open();
    let client = fixture_client(&store);
    let transfer = EventTransferId::new([0x72; 32]);
    let write = store.database.begin_write().expect("write");
    fixture_results(&write, &client, 1_025, 1_025);
    REVERSE_ROWS_VISITED.with(|count| count.set(0));
    retire_numbered_results_write(&write, transfer, CustodyRetirementReason::Expired)
        .expect("bounded retirement page");
    assert_eq!(REVERSE_ROWS_VISITED.with(|count| count.get()), 1_024);
}

#[test]
fn bounded_lookups_still_reject_malformed_rows_within_the_prefix() {
    let file = CorruptionFile::new("malformed-lookup-range");
    let store = file.open();
    let client = fixture_client(&store);
    let write = store.database.begin_write().expect("write");
    let sequence = EventOperationSequence::new(1).expect("sequence");
    write
        .open_table(RESULTS)
        .expect("results")
        .insert(result_key(&client, sequence).as_slice(), &[0u8][..])
        .expect("insert malformed result");
    assert_invariant(
        &results_for_client_write(&write, &client).expect_err("malformed result value"),
        "numbered Event result length is invalid",
    );
    write
        .open_table(RESULTS)
        .expect("results")
        .remove(result_key(&client, sequence).as_slice())
        .expect("remove malformed result");
    let mut malformed_key = result_key(&client, sequence);
    malformed_key.push(0);
    write
        .open_table(RESULTS)
        .expect("results")
        .insert(malformed_key.as_slice(), &[0u8][..])
        .expect("insert malformed key");
    assert_invariant(
        &results_for_client_write(&write, &client).expect_err("malformed result key"),
        "numbered Event result key length is invalid",
    );
    write
        .open_table(RESULTS)
        .expect("results")
        .remove(malformed_key.as_slice())
        .expect("remove malformed key");

    let transfer = EventTransferId::new([0xa5; 32]);
    let mut malformed_reverse = transfer.as_bytes().to_vec();
    malformed_reverse.push(0);
    write
        .open_table(RESULT_BY_EVENT)
        .expect("reverse")
        .insert(malformed_reverse.as_slice(), &[][..])
        .expect("insert malformed reverse");
    assert_invariant(
        &retire_numbered_results_write(&write, transfer, CustodyRetirementReason::Expired)
            .expect_err("malformed reverse key"),
        "numbered Event result key length is invalid",
    );
}

fn fixture_legacy_row(write: &redb::WriteTransaction) {
    use crate::event_operation::{
        EVENT_OPERATION_LEDGER_V3, EventOperationLedgerRecord, EventOperationStats,
        encode_event_operation_ledger_record, write_event_operation_stats,
    };
    let encoded = encode_event_operation_ledger_record(EventOperationLedgerRecord::Retired {
        intent_digest: [0x75; 32],
        reason: CustodyRetirementReason::Expired,
    });
    write
        .open_table(EVENT_OPERATION_LEDGER_V3)
        .expect("legacy ledger")
        .insert([0x76; 32].as_slice(), encoded.as_slice())
        .expect("legacy row");
    write_event_operation_stats(
        &mut write.open_table(METADATA).expect("metadata"),
        EventOperationStats {
            records_total: 1,
            records_retired: 1,
            logical_bytes: 67,
            ..EventOperationStats::default()
        },
    )
    .expect("legacy accounting");
}

fn assert_invariant(error: &StoreError, message: &'static str) {
    assert_eq!(
        numbered_error(error),
        Some(&NumberedEventOperationError::Invariant(message))
    );
}

fn assert_reopen_and_inspect_invariant(file: &CorruptionFile, message: &'static str) {
    assert_invariant(&file.inspect_error(), message);
    assert_invariant(&file.reopen_error(), message);
}

#[test]
fn live_claim_rejects_unknown_mode_without_repairing_marker() {
    let file = CorruptionFile::new("live-unknown-mode");
    let store = file.open();
    let write = store.database.begin_write().expect("write");
    write
        .open_table(METADATA)
        .expect("metadata")
        .insert(MODE, 2)
        .expect("unknown mode");
    write.commit().expect("commit");

    let client = EventClientId::new(b"live-corrupt-client".to_vec()).expect("client");
    assert_invariant(
        &store
            .begin_event_publication_session(&client, 0, b"claim")
            .expect_err("unknown mode must fail"),
        "numbered Event operation mode is unknown",
    );
    let read = store.database.begin_read().expect("read");
    assert_eq!(
        read.open_table(METADATA)
            .expect("metadata")
            .get(MODE)
            .expect("mode read")
            .map(|value| value.value()),
        Some(2)
    );
}

#[test]
fn reopen_rejects_numbered_client_table_above_fixed_limit() {
    let file = CorruptionFile::new("client-overflow");
    let store = file.open();
    fixture_client(&store);
    let write = store.database.begin_write().expect("write");
    let mut stats = read_stats_write(&write).expect("stats");
    let record = ClientRecord {
        retired: false,
        session: 1,
        allocated_through: 0,
        snapshot_revision: 1,
        completed_session: 0,
        completed_revision: 0,
        last_claim_expected: 0,
        last_claim_digest: [0x78; 32],
    };
    for index in 0..MAX_NUMBERED_EVENT_CLIENTS {
        let client =
            EventClientId::new(format!("overflow-client-{index}").into_bytes()).expect("client");
        write
            .open_table(CLIENTS)
            .expect("clients")
            .insert(client.as_bytes(), encode_client(record).as_slice())
            .expect("insert client");
        stats.clients += 1;
        stats.logical_bytes += (client.as_bytes().len() + 81) as u64;
    }
    write_stats(&write, stats).expect("exact accounting");
    write.commit().expect("commit");
    drop(store);
    assert_reopen_and_inspect_invariant(
        &file,
        "numbered Event client table exceeds its client limit",
    );
}

#[test]
fn reopen_rejects_explicit_zero_accounting_over_numbered_rows() {
    let file = CorruptionFile::new("zero-accounting");
    let store = file.open();
    fixture_client(&store);
    let write = store.database.begin_write().expect("write");
    write_stats(&write, NumberedEventOperationStats::default()).expect("zero accounting");
    write.commit().expect("commit");
    drop(store);
    assert_reopen_and_inspect_invariant(
        &file,
        "numbered Event operation accounting differs from table truth",
    );
}

#[test]
fn reopen_rejects_partial_numbered_accounting_group() {
    let file = CorruptionFile::new("partial-accounting");
    let store = file.open();
    fixture_client(&store);
    let write = store.database.begin_write().expect("write");
    write
        .open_table(METADATA)
        .expect("metadata")
        .remove(REVERSE_COUNT)
        .expect("remove counter");
    write.commit().expect("commit");
    drop(store);
    assert_reopen_and_inspect_invariant(
        &file,
        "numbered Event operation accounting group is incomplete",
    );
}

#[test]
fn reopen_rejects_numbered_rows_without_mode() {
    let file = CorruptionFile::new("missing-mode");
    let store = file.open();
    fixture_client(&store);
    let write = store.database.begin_write().expect("write");
    write
        .open_table(METADATA)
        .expect("metadata")
        .remove(MODE)
        .expect("remove mode");
    write.commit().expect("commit");
    drop(store);
    assert_reopen_and_inspect_invariant(&file, "numbered Event rows lack numbered mode");
}

#[test]
fn reopen_and_legacy_write_reject_unknown_mode() {
    let file = CorruptionFile::new("unknown-mode");
    let store = file.open();
    let write = store.database.begin_write().expect("write");
    write
        .open_table(METADATA)
        .expect("metadata")
        .insert(MODE, 2)
        .expect("unknown mode");
    assert_invariant(
        &legacy_operation_allowed_write(&write).expect_err("legacy write must reject"),
        "numbered Event operation mode is unknown",
    );
    write.commit().expect("commit");
    drop(store);
    assert_reopen_and_inspect_invariant(&file, "numbered Event operation mode is unknown");
}

#[test]
fn reopen_rejects_mixed_ledgers_for_every_mode_marker() {
    for marker in [None, Some(1), Some(2)] {
        let file = CorruptionFile::new("mixed-ledgers");
        let store = file.open();
        fixture_client(&store);
        let write = store.database.begin_write().expect("write");
        fixture_legacy_row(&write);
        {
            let mut metadata = write.open_table(METADATA).expect("metadata");
            match marker {
                Some(value) => {
                    metadata.insert(MODE, value).expect("mode");
                }
                None => {
                    metadata.remove(MODE).expect("remove mode");
                }
            }
        }
        write.commit().expect("commit");
        drop(store);
        for error in [file.inspect_error(), file.reopen_error()] {
            assert_eq!(
                numbered_error(&error),
                Some(&NumberedEventOperationError::LegacyStoreRequiresFreshState),
                "marker {marker:?}"
            );
        }
    }
}

#[test]
fn reopen_rejects_result_without_client_owner() {
    let file = CorruptionFile::new("missing-owner");
    let store = file.open();
    let client = fixture_client(&store);
    let write = store.database.begin_write().expect("write");
    fixture_results(&write, &client, 1, 1);
    write
        .open_table(CLIENTS)
        .expect("clients")
        .remove(client.as_bytes())
        .expect("remove");
    let mut stats = read_stats_write(&write).expect("stats");
    stats.clients = 0;
    stats.logical_bytes -= client.as_bytes().len() as u64 + 81;
    write_stats(&write, stats).expect("accounting");
    write.commit().expect("commit");
    drop(store);
    assert_reopen_and_inspect_invariant(&file, "numbered Event result has no client");
}

#[test]
fn reopen_rejects_result_beyond_client_frontier() {
    let file = CorruptionFile::new("beyond-frontier");
    let store = file.open();
    let client = fixture_client(&store);
    let write = store.database.begin_write().expect("write");
    fixture_results(&write, &client, 1, 0);
    write.commit().expect("commit");
    drop(store);
    assert_reopen_and_inspect_invariant(&file, "numbered Event result exceeds client frontier");
}

#[test]
fn reopen_rejects_client_result_overflow() {
    let file = CorruptionFile::new("result-overflow");
    let store = file.open();
    let client = fixture_client(&store);
    let write = store.database.begin_write().expect("write");
    fixture_results(
        &write,
        &client,
        MAX_OUTSTANDING_EVENT_RESULTS_PER_CLIENT + 1,
        MAX_OUTSTANDING_EVENT_RESULTS_PER_CLIENT + 1,
    );
    write.commit().expect("commit");
    drop(store);
    assert_reopen_and_inspect_invariant(
        &file,
        "client exceeds its outstanding numbered Event result limit",
    );
}

#[test]
fn reopen_rejects_result_with_wrong_reverse_prefix_only() {
    let file = CorruptionFile::new("wrong-reverse-only");
    let store = file.open();
    let client = fixture_client(&store);
    let write = store.database.begin_write().expect("write");
    fixture_results(&write, &client, 1, 1);
    let sequence = EventOperationSequence::new(1).expect("sequence");
    let correct = reverse_key(EventTransferId::new([0x72; 32]), &client, sequence);
    let wrong = reverse_key(EventTransferId::new([0x77; 32]), &client, sequence);
    write
        .open_table(RESULT_BY_EVENT)
        .expect("reverse")
        .remove(correct.as_slice())
        .expect("remove");
    write
        .open_table(RESULT_BY_EVENT)
        .expect("reverse")
        .insert(wrong.as_slice(), &[][..])
        .expect("insert");
    write.commit().expect("commit");
    drop(store);
    assert_reopen_and_inspect_invariant(&file, "numbered Event result is missing its reverse edge");
}

#[test]
fn reopen_rejects_reverse_prefix_different_from_receipt() {
    let file = CorruptionFile::new("wrong-reverse-extra");
    let store = file.open();
    let client = fixture_client(&store);
    let write = store.database.begin_write().expect("write");
    fixture_results(&write, &client, 1, 1);
    let wrong = reverse_key(
        EventTransferId::new([0x77; 32]),
        &client,
        EventOperationSequence::new(1).expect("sequence"),
    );
    write
        .open_table(RESULT_BY_EVENT)
        .expect("reverse")
        .insert(wrong.as_slice(), &[][..])
        .expect("insert");
    let mut stats = read_stats_write(&write).expect("stats");
    stats.reverse_edges += 1;
    stats.logical_bytes += wrong.len() as u64;
    write_stats(&write, stats).expect("accounting");
    write.commit().expect("commit");
    drop(store);
    assert_reopen_and_inspect_invariant(&file, "numbered Event reverse edge targets another Event");
}

#[test]
fn reopen_and_inspection_reject_nonempty_numbered_reverse_value() {
    let file = CorruptionFile::new("nonempty-reverse");
    let store = file.open();
    let client = fixture_client(&store);
    let write = store.database.begin_write().expect("write");
    fixture_results(&write, &client, 1, 1);
    let reverse = reverse_key(
        EventTransferId::new([0x72; 32]),
        &client,
        EventOperationSequence::new(1).expect("sequence"),
    );
    write
        .open_table(RESULT_BY_EVENT)
        .expect("reverse")
        .insert(reverse.as_slice(), &[1][..])
        .expect("replace reverse value");
    write.commit().expect("commit");
    drop(store);
    assert_reopen_and_inspect_invariant(&file, "numbered Event reverse value is not empty");
}

#[test]
fn reopen_and_inspection_reject_orphaned_numbered_reverse_edge() {
    let file = CorruptionFile::new("orphaned-reverse");
    let store = file.open();
    let client = fixture_client(&store);
    let write = store.database.begin_write().expect("write");
    fixture_results(&write, &client, 1, 1);
    let orphan = reverse_key(
        EventTransferId::new([0x72; 32]),
        &client,
        EventOperationSequence::new(2).expect("sequence"),
    );
    write
        .open_table(RESULT_BY_EVENT)
        .expect("reverse")
        .insert(orphan.as_slice(), &[][..])
        .expect("insert orphaned reverse");
    let mut stats = read_stats_write(&write).expect("stats");
    stats.reverse_edges += 1;
    stats.logical_bytes += orphan.len() as u64;
    write_stats(&write, stats).expect("accounting");
    write.commit().expect("commit");
    drop(store);
    assert_reopen_and_inspect_invariant(&file, "numbered Event reverse edge is orphaned");
}

fn store_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "aster-numbered-operations-{name}-{}-{:?}.redb",
        std::process::id(),
        std::thread::current().id()
    ))
}

fn numbered_error(error: &StoreError) -> Option<&NumberedEventOperationError> {
    match error {
        StoreError::NumberedEventOperation(error) => Some(error),
        _ => None,
    }
}

#[test]
fn sessions_are_independent_restart_safe_and_fence_stale_mutations() {
    let path = store_path("sessions");
    let _ = std::fs::remove_file(&path);
    let mission = [0x42; 32];
    let first = EventClientId::new(b"publisher-a".to_vec()).expect("client");
    let second = EventClientId::new(b"publisher-b".to_vec()).expect("client");
    let first_session;
    {
        let store = Store::open_for_mission(&path, mission).expect("store");
        let claimed = store
            .begin_event_publication_session(&first, 0, b"first-claim")
            .expect("first claim");
        first_session = claimed.session;
        assert_eq!(claimed.allocated_through, 0);
        assert_eq!(
            store
                .begin_event_publication_session(&first, 0, b"first-claim")
                .expect("idempotent claim")
                .session,
            first_session
        );
        let competing = store
            .begin_event_publication_session(&first, 0, b"different-claim")
            .expect_err("stale CAS");
        assert_eq!(
            numbered_error(&competing),
            Some(&NumberedEventOperationError::SessionFenced)
        );
        let second_claim = store
            .begin_event_publication_session(&second, 0, b"second-claim")
            .expect("independent client");
        assert_eq!(second_claim.session.get(), 1);
        assert_eq!(
            store
                .numbered_event_operation_stats()
                .expect("stats")
                .clients,
            2
        );
    }
    {
        let store = Store::open_for_mission(&path, mission).expect("reopen");
        let takeover = store
            .begin_event_publication_session(&first, first_session.get(), b"takeover")
            .expect("takeover");
        assert_eq!(takeover.session.get(), first_session.get() + 1);
        let before_recovery = store
            .abandon_event_publication(
                &first,
                takeover.session,
                EventOperationSequence::new(1).expect("sequence"),
            )
            .expect_err("recovery gate");
        assert_eq!(
            numbered_error(&before_recovery),
            Some(&NumberedEventOperationError::RecoveryRequired)
        );
        store
            .complete_event_publication_recovery(
                &first,
                takeover.session,
                takeover.snapshot_revision,
            )
            .expect("complete recovery");
        store
            .complete_event_publication_recovery(
                &first,
                takeover.session,
                takeover.snapshot_revision,
            )
            .expect("idempotent completion");
        let stale = store
            .abandon_event_publication(
                &first,
                first_session,
                EventOperationSequence::new(1).expect("sequence"),
            )
            .expect_err("stale mutation");
        assert_eq!(
            numbered_error(&stale),
            Some(&NumberedEventOperationError::SessionFenced)
        );
        assert_eq!(
            store
                .abandon_event_publication(
                    &first,
                    takeover.session,
                    EventOperationSequence::new(1).expect("sequence"),
                )
                .expect("abandon"),
            EventOperationAbandonment::Abandoned
        );
        assert_eq!(
            store
                .abandon_event_publication(
                    &first,
                    takeover.session,
                    EventOperationSequence::new(1).expect("sequence"),
                )
                .expect("idempotent abandon"),
            EventOperationAbandonment::AlreadyAbandoned
        );
        let gap = store
            .abandon_event_publication(
                &first,
                takeover.session,
                EventOperationSequence::new(3).expect("sequence"),
            )
            .expect_err("gap");
        assert_eq!(
            numbered_error(&gap),
            Some(&NumberedEventOperationError::SequenceGap)
        );
    }
    std::fs::remove_file(path).expect("remove store");
}

#[test]
fn maximum_outstanding_snapshot_fits_the_two_mib_wire_limit() {
    let result = NumberedEventResult {
        sequence: EventOperationSequence::new(u64::MAX).expect("sequence"),
        receipt: CommittedEventReceipt {
            transfer_id: EventTransferId::new([0xff; 32]),
            semantic_id: EventSemanticId::new([0xff; 32]),
            acceptance_marker: u64::MAX,
        },
        content: CommittedEventContent::Retired(CustodyRetirementReason::Expired),
    };
    let snapshot = EventRecoverySnapshot {
        session: EventPublicationSession::new(u64::MAX).expect("session"),
        allocated_through: u64::MAX,
        snapshot_revision: u64::MAX,
        outstanding: vec![result; MAX_OUTSTANDING_EVENT_RESULTS_PER_CLIENT as usize],
    };
    assert!(
        recovery_snapshot_proto_len(&snapshot) <= MAX_EVENT_RECOVERY_SNAPSHOT_PROTO_BYTES,
        "the fixed per-client record cap must fit one recovery response"
    );
}
