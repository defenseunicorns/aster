use super::*;
use crate::{
    AggregateStoreUsage, BlobDepotLimits, CustodyRetirementReason, EventStoreStats,
    EventTransferId, Store, StoreLimits,
};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ACCOUNTING_TEST_PATH: AtomicU64 = AtomicU64::new(0);

struct AccountingTestFile(std::path::PathBuf);

impl AccountingTestFile {
    fn new(name: &str) -> Self {
        let sequence = NEXT_ACCOUNTING_TEST_PATH.fetch_add(1, Ordering::Relaxed);
        Self(std::env::temp_dir().join(format!(
            "aster-event-operation-{name}-{}-{sequence}.redb",
            std::process::id()
        )))
    }
}

impl Drop for AccountingTestFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

const MISSION_A: [u8; 32] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
];
const MISSION_B: [u8; 32] = [
    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf,
    0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
];

fn operation_key(bytes: &[u8]) -> EventOperationKey {
    EventOperationKey::new(bytes).expect("valid operation key")
}

#[test]
fn crate_root_exports_the_fixed_event_operation_alias_limit() {
    assert_eq!(crate::MAX_EVENT_OPERATION_ALIASES, 64);
}

#[test]
fn fingerprint_uses_the_exact_domain_mission_length_and_raw_key() {
    let fingerprint = event_operation_fingerprint(&MISSION_A, &operation_key(&[0x01, 0x02, 0x03]));

    assert_eq!(
        fingerprint,
        [
            0xa0, 0x55, 0x15, 0x40, 0x96, 0x38, 0x73, 0x1f, 0x96, 0x7f, 0x03, 0x1f, 0x4f, 0x18,
            0xaf, 0x62, 0xf5, 0x65, 0x67, 0xa8, 0x36, 0x6a, 0xad, 0xe4, 0xa6, 0x31, 0x41, 0xdd,
            0x2f, 0xcd, 0xd4, 0x80,
        ]
    );
}

#[test]
fn fingerprint_separates_operation_key_lengths() {
    let short = event_operation_fingerprint(&MISSION_A, &operation_key(&[0x01]));
    let long = event_operation_fingerprint(&MISSION_A, &operation_key(&[0x01, 0x00]));

    assert_eq!(
        short,
        [
            0xe0, 0xf2, 0x51, 0xa6, 0xeb, 0xd3, 0x67, 0x0d, 0xaa, 0x5a, 0xf5, 0xeb, 0x0a, 0x59,
            0x0a, 0xd4, 0xca, 0x3c, 0x59, 0xae, 0x75, 0xb8, 0xd5, 0xe7, 0x01, 0x54, 0xb0, 0x5e,
            0xa5, 0x61, 0xe1, 0xc6,
        ]
    );
    assert_eq!(
        long,
        [
            0x3e, 0xb1, 0x2c, 0x7d, 0x93, 0x78, 0x81, 0x90, 0x43, 0xba, 0xa0, 0x03, 0x6d, 0x20,
            0x9a, 0x5e, 0xf8, 0x55, 0x3f, 0x7e, 0x81, 0x7d, 0xdf, 0xb7, 0x05, 0x37, 0x32, 0x63,
            0x49, 0xea, 0xa1, 0x47,
        ]
    );
}

#[test]
fn fingerprint_separates_missions() {
    let first = event_operation_fingerprint(&MISSION_A, &operation_key(&[0x01, 0x02, 0x03]));
    let second = event_operation_fingerprint(&MISSION_B, &operation_key(&[0x01, 0x02, 0x03]));

    assert_eq!(
        first,
        [
            0xa0, 0x55, 0x15, 0x40, 0x96, 0x38, 0x73, 0x1f, 0x96, 0x7f, 0x03, 0x1f, 0x4f, 0x18,
            0xaf, 0x62, 0xf5, 0x65, 0x67, 0xa8, 0x36, 0x6a, 0xad, 0xe4, 0xa6, 0x31, 0x41, 0xdd,
            0x2f, 0xcd, 0xd4, 0x80,
        ]
    );
    assert_eq!(
        second,
        [
            0xbd, 0x1b, 0xa9, 0x07, 0x08, 0x2d, 0xa9, 0xa6, 0x2c, 0xcb, 0x53, 0x67, 0x53, 0xd3,
            0xba, 0x0f, 0xd1, 0xb2, 0xfd, 0x75, 0xae, 0x82, 0xa2, 0xc4, 0xb3, 0x94, 0xbf, 0x6d,
            0x37, 0x66, 0x05, 0xab,
        ]
    );
}

#[test]
fn active_record_round_trips_to_its_canonical_bytes() {
    let record = EventOperationLedgerRecord::Active {
        intent_digest: [0x11; 32],
        transfer_id: EventTransferId::new([0x22; 32]),
    };

    assert_eq!(
        encode_event_operation_ledger_record(record).as_slice(),
        [
            1, 1, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
            0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
            0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
        ]
    );
    assert_eq!(
        decode_event_operation_ledger_record(&encode_event_operation_ledger_record(record))
            .expect("canonical active record"),
        record
    );
}

#[test]
fn retired_record_round_trips_to_its_canonical_bytes() {
    let record = EventOperationLedgerRecord::Retired {
        intent_digest: [0x33; 32],
        reason: CustodyRetirementReason::QuotaPressure,
    };

    assert_eq!(
        encode_event_operation_ledger_record(record).as_slice(),
        [
            1, 2, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
            0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
            0x33, 0x33, 0x33, 0x33, 0x33, 2,
        ]
    );
    assert_eq!(
        decode_event_operation_ledger_record(&encode_event_operation_ledger_record(record))
            .expect("canonical retired record"),
        record
    );
}

#[test]
fn ledger_decoder_rejects_each_malformed_version_state_length_and_reason() {
    assert!(decode_event_operation_ledger_record(&[]).is_err());
    assert!(decode_event_operation_ledger_record(&[1]).is_err());
    assert!(decode_event_operation_ledger_record(&[9, 1]).is_err());
    assert!(decode_event_operation_ledger_record(&[1, 9]).is_err());
    assert!(decode_event_operation_ledger_record(&[1, 1]).is_err());
    assert!(decode_event_operation_ledger_record(&[1, 2]).is_err());
    let mut overlong_active = [0u8; 67];
    overlong_active[0] = 1;
    overlong_active[1] = 1;
    assert!(decode_event_operation_ledger_record(&overlong_active).is_err());
    let mut overlong_retired = [0u8; 36];
    overlong_retired[0] = 1;
    overlong_retired[1] = 2;
    assert!(decode_event_operation_ledger_record(&overlong_retired).is_err());
    let mut unknown_reason = [0u8; 35];
    unknown_reason[0] = 1;
    unknown_reason[1] = 2;
    unknown_reason[34] = 9;
    assert!(decode_event_operation_ledger_record(&unknown_reason).is_err());
}

#[test]
fn reverse_key_round_trips_to_the_transfer_then_fingerprint_bytes() {
    let transfer_id = EventTransferId::new([0x44; 32]);
    let fingerprint = [0x55; 32];

    assert_eq!(
        encode_active_operation_by_event_key(transfer_id, fingerprint),
        [
            0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44,
            0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44,
            0x44, 0x44, 0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
            0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
            0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        ]
    );
    assert_eq!(
        decode_active_operation_by_event_key(&encode_active_operation_by_event_key(
            transfer_id,
            fingerprint,
        ))
        .expect("canonical reverse key"),
        (transfer_id, fingerprint)
    );
    assert!(decode_active_operation_by_event_key(&[0; 63]).is_err());
}

#[test]
fn limits_validate_reserve_and_derive_ordinary_capacity() {
    assert!(EventOperationLimits::new(0, 162, 1).is_err());
    assert!(EventOperationLimits::new(10, 1_620, 10).is_err());
    assert!(EventOperationLimits::new(11, 1_619, 10).is_err());

    let limits = EventOperationLimits::new(100, 20_000, 10).expect("valid limits");
    assert_eq!(limits.max_records(), 100);
    assert_eq!(limits.max_logical_bytes(), 20_000);
    assert_eq!(limits.emergency_reserve(), 10);
    assert_eq!(limits.ordinary_record_limit(), 90);
    assert_eq!(limits.emergency_byte_reserve(), 1_620);
}

#[test]
fn logical_byte_accounting_uses_fixed_rows_and_rejects_overflow() {
    assert_eq!(
        checked_event_operation_logical_bytes(1, 2, 3).expect("finite logical usage"),
        424
    );
    assert!(checked_event_operation_logical_bytes(u64::MAX, 1, 1).is_err());
}

#[test]
fn mission_open_retains_explicit_operation_limits_and_reports_empty_defaults() {
    let file = AccountingTestFile::new("empty-defaults");
    let operation_limits =
        EventOperationLimits::new(100, 20_000, 10).expect("valid operation limits");
    let store = Store::open_with_limits_and_operation_limits_for_mission(
        &file.0,
        StoreLimits::default(),
        BlobDepotLimits::default(),
        operation_limits,
        MISSION_A,
    )
    .expect("open with explicit operation limits");

    assert_eq!(store.operation_limits(), operation_limits);
    assert_eq!(
        store.event_stats().expect("empty Event stats"),
        EventStoreStats {
            operation_stats: EventOperationStats::default(),
            ..EventStoreStats::default()
        }
    );
}

#[test]
fn invalid_custom_limits_and_counter_arithmetic_fail_closed() {
    assert!(EventOperationLimits::new(0, 162, 1).is_err());
    assert!(EventOperationLimits::new(2, 161, 1).is_err());

    assert!(matches!(
        validate_event_operation_stats(EventOperationStats {
            records_total: u64::MAX,
            records_active: u64::MAX,
            records_retired: 1,
            reverse_rows: u64::MAX,
            logical_bytes: u64::MAX,
        }),
        Err(StoreError::ItemCountAccountingOverflow)
    ));
    assert!(matches!(
        checked_retire_event_operation_records(EventOperationStats::default(), 1),
        Err(StoreError::SemanticInvariant(
            "Event operation active-record accounting underflow"
        ))
    ));
}

#[test]
fn active_increment_and_retirement_preserve_exact_ledger_invariants() {
    let limits = EventOperationLimits::new(3, 486, 1).expect("limits");
    let first = checked_admit_event_operation_record(EventOperationStats::default(), limits, false)
        .expect("first ordinary operation");
    assert_eq!(
        first,
        EventOperationStats {
            records_total: 1,
            records_active: 1,
            records_retired: 0,
            reverse_rows: 1,
            logical_bytes: 162,
        }
    );
    let second = checked_admit_event_operation_record(first, limits, false)
        .expect("last ordinary operation");
    assert!(matches!(
        checked_admit_event_operation_record(second, limits, false),
        Err(StoreError::EventOperationLimitExceeded {
            current: 2,
            limit: 2,
        })
    ));
    let emergency = checked_admit_event_operation_record(second, limits, true)
        .expect("reserved emergency operation");
    assert_eq!(emergency.records_total, 3);
    assert_eq!(emergency.logical_bytes, 486);

    let retired =
        checked_retire_event_operation_records(emergency, 2).expect("compact two active records");
    assert_eq!(
        retired,
        EventOperationStats {
            records_total: 3,
            records_active: 1,
            records_retired: 2,
            reverse_rows: 1,
            logical_bytes: 296,
        }
    );
}

fn write_single_active_operation_fixture(
    file: &AccountingTestFile,
    limits: EventOperationLimits,
    stats: EventOperationStats,
    include_reverse_row: bool,
) {
    {
        let store = Store::open_with_limits_and_operation_limits_for_mission(
            &file.0,
            StoreLimits::default(),
            BlobDepotLimits::default(),
            limits,
            MISSION_A,
        )
        .expect("create operation store");
        let write = store.database.begin_write().expect("begin ledger fixture");
        {
            let fingerprint = [0x61; 32];
            let transfer_id = EventTransferId::new([0x62; 32]);
            write
                .open_table(EVENT_OPERATION_LEDGER_V3)
                .expect("ledger")
                .insert(
                    fingerprint.as_slice(),
                    encode_event_operation_ledger_record(EventOperationLedgerRecord::Active {
                        intent_digest: [0x63; 32],
                        transfer_id,
                    })
                    .as_slice(),
                )
                .expect("insert ledger row");
            if include_reverse_row {
                write
                    .open_table(ACTIVE_OPERATION_BY_EVENT_V1)
                    .expect("reverse")
                    .insert(
                        encode_active_operation_by_event_key(transfer_id, fingerprint).as_slice(),
                        [].as_slice(),
                    )
                    .expect("insert reverse row");
            }
            let mut metadata = write.open_table(crate::METADATA).expect("metadata");
            write_event_operation_stats(&mut metadata, stats).expect("write exact counters");
        }
        write.commit().expect("commit ledger fixture");
    }
}

#[test]
fn reopen_rejects_ledger_cardinality_mismatch_after_counter_validation() {
    let file = AccountingTestFile::new("ledger-cardinality-mismatch");
    let limits = EventOperationLimits::new(100, 20_000, 10).expect("limits");
    write_single_active_operation_fixture(
        &file,
        limits,
        EventOperationStats {
            records_total: 2,
            records_active: 1,
            records_retired: 1,
            reverse_rows: 1,
            logical_bytes: 229,
        },
        true,
    );

    assert!(matches!(
        Store::open_with_limits_and_operation_limits_for_mission(
            &file.0,
            StoreLimits::default(),
            BlobDepotLimits::default(),
            limits,
            MISSION_A,
        ),
        Err(StoreError::AccountingMismatch {
            field: EVENT_OPERATION_RECORDS_TOTAL,
            durable: 2,
            reconstructed: 1,
        })
    ));
}

#[test]
fn reopen_rejects_reverse_cardinality_mismatch_after_ledger_cardinality_passes() {
    let file = AccountingTestFile::new("reverse-cardinality-mismatch");
    let limits = EventOperationLimits::new(100, 20_000, 10).expect("limits");
    write_single_active_operation_fixture(
        &file,
        limits,
        EventOperationStats {
            records_total: 1,
            records_active: 1,
            records_retired: 0,
            reverse_rows: 1,
            logical_bytes: 162,
        },
        false,
    );

    assert!(matches!(
        Store::open_with_limits_and_operation_limits_for_mission(
            &file.0,
            StoreLimits::default(),
            BlobDepotLimits::default(),
            limits,
            MISSION_A,
        ),
        Err(StoreError::AccountingMismatch {
            field: EVENT_OPERATION_REVERSE_ROWS,
            durable: 1,
            reconstructed: 0,
        })
    ));
}

#[test]
fn v3_operation_rows_do_not_consume_aggregate_store_limits() {
    let file = AccountingTestFile::new("dedicated-aggregate");
    let store = Store::open_with_limits_and_operation_limits_for_mission(
        &file.0,
        StoreLimits::new(1, 1).expect("ordinary limits"),
        BlobDepotLimits::default(),
        EventOperationLimits::new(100, 20_000, 10).expect("operation limits"),
        MISSION_A,
    )
    .expect("create operation store");
    let write = store.database.begin_write().expect("begin ledger fixture");
    {
        let fingerprint = [0x71; 32];
        let transfer_id = EventTransferId::new([0x72; 32]);
        write
            .open_table(EVENT_OPERATION_LEDGER_V3)
            .expect("ledger")
            .insert(
                fingerprint.as_slice(),
                encode_event_operation_ledger_record(EventOperationLedgerRecord::Active {
                    intent_digest: [0x73; 32],
                    transfer_id,
                })
                .as_slice(),
            )
            .expect("insert ledger row");
        write
            .open_table(ACTIVE_OPERATION_BY_EVENT_V1)
            .expect("reverse")
            .insert(
                encode_active_operation_by_event_key(transfer_id, fingerprint).as_slice(),
                [].as_slice(),
            )
            .expect("insert reverse row");
        let mut metadata = write.open_table(crate::METADATA).expect("metadata");
        write_event_operation_stats(
            &mut metadata,
            EventOperationStats {
                records_total: 1,
                records_active: 1,
                records_retired: 0,
                reverse_rows: 1,
                logical_bytes: 162,
            },
        )
        .expect("write exact counters");
    }
    write.commit().expect("commit ledger fixture");

    assert_eq!(
        store.aggregate_usage().expect("ordinary aggregate usage"),
        AggregateStoreUsage::default()
    );
    let stats = store.event_stats().expect("Event stats");
    assert_eq!(stats.operation_stats.records_total, 1);
    assert_eq!(stats.operation_stats.logical_bytes, 162);
    assert_eq!(
        store.event_operation_stats().expect("dedicated stats"),
        stats.operation_stats
    );
}
