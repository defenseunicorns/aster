use super::*;
use redb::Database;

const CLOCK_A: [u8; 16] = [0xa1; 16];
const CLOCK_B: [u8; 16] = [0xb2; 16];

#[test]
fn lower_bound_continuity_write_does_not_create_absent_custody_schema() {
    let path = std::env::temp_dir().join(format!(
        "aster-lower-bound-continuity-absent-{}.redb",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let database = Database::create(&path).expect("create empty continuity database");
    let write = database.begin_write().expect("empty continuity writer");
    assert_eq!(
        lower_bound_continuity_write(&write).expect("absent continuity"),
        None
    );
    drop(write);
    assert!(
        !database
            .begin_read()
            .expect("empty continuity read")
            .list_tables()
            .expect("empty continuity tables")
            .any(|table| table.name() == CUSTODY_CONTINUITY.name()),
        "decode-only migration access must not create an independently absent custody group"
    );
    drop(database);
    std::fs::remove_file(path).expect("remove empty continuity database");
}

#[test]
fn lower_bound_continuity_read_accepts_absent_legacy_custody_schema() {
    // Mutation caught: read-only Blob inspection of a pre-custody store
    // must interpret missing continuity authority as None, not fail while
    // attempting to open a table that never existed.
    let path = std::env::temp_dir().join(format!(
        "aster-lower-bound-continuity-read-absent-{}.redb",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let database = Database::create(&path).expect("create legacy continuity database");
    let read = database.begin_read().expect("legacy continuity reader");
    assert_eq!(
        lower_bound_continuity_read(&read).expect("absent read continuity"),
        None
    );
    assert!(
        !read
            .list_tables()
            .expect("legacy continuity tables")
            .any(|table| table.name() == CUSTODY_CONTINUITY.name())
    );
    drop(read);
    drop(database);
    std::fs::remove_file(path).expect("remove legacy continuity database");
}

#[test]
fn lower_bound_continuity_read_is_decode_only_and_preserves_restart_high_water() {
    // Mutation caught: Blob read admission must see the durable continuity
    // high-water without opening a writer or observing a new sample.
    let path = std::env::temp_dir().join(format!(
        "aster-lower-bound-continuity-read-{}.redb",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let database = Database::create(&path).expect("create continuity database");
    let expected = ContinuityRecord {
        generation: 7,
        sample: CustodySample {
            clock_id: CLOCK_A,
            tick_ms: 123,
        },
    };
    let write = database.begin_write().expect("continuity write");
    write
        .open_table(CUSTODY_CONTINUITY)
        .expect("continuity table")
        .insert(
            CUSTODY_CONTINUITY_KEY,
            encode_continuity(expected).as_slice(),
        )
        .expect("insert continuity");
    write.commit().expect("commit continuity");

    let read = database.begin_read().expect("continuity read");
    assert_eq!(
        lower_bound_continuity_read(&read).expect("decode continuity"),
        Some(LowerBoundContinuity {
            generation: expected.generation,
            sample: expected.sample,
        })
    );
    drop(read);
    let write = database.begin_write().expect("continuity decode writer");
    assert_eq!(
        lower_bound_continuity_write(&write).expect("decode continuity from writer"),
        Some(LowerBoundContinuity {
            generation: expected.generation,
            sample: expected.sample,
        })
    );
    drop(write);
    let verify = database.begin_read().expect("verify continuity read");
    assert_eq!(
        decode_continuity(
            verify
                .open_table(CUSTODY_CONTINUITY)
                .expect("continuity table")
                .get(CUSTODY_CONTINUITY_KEY)
                .expect("continuity lookup")
                .expect("continuity row")
                .value()
        )
        .expect("canonical continuity"),
        expected,
        "read accessor must be byte-stable and non-mutating"
    );
    drop(verify);
    drop(database);
    std::fs::remove_file(path).expect("remove continuity database");
}

fn finite_record(
    cumulative_age_ms: u64,
    checkpoint: Option<CustodySample>,
    continuity_generation: u64,
    continuity_lost: bool,
) -> CustodyItemRecord {
    CustodyItemRecord {
        semantic_id: [0x31; 32],
        topic: Topic::new("lower.bound").expect("topic"),
        scope: Scope::new("mission/lower-bound").expect("scope"),
        source_publisher: [0x32; 32],
        key_epoch: 1,
        priority: Priority::Routine,
        ttl_ms: Some(100),
        tombstone: false,
        route_only: false,
        retiring: false,
        continuity_lost,
        protection: CustodyProtection::NONE,
        accounted_bytes: 1,
        cumulative_age_ms,
        checkpoint,
        continuity_generation,
        acceptance_order: 1,
        revision: 1,
    }
}

fn apply_evaluation(record: &mut CustodyItemRecord, evaluation: CustodyAgeEvaluation) {
    record.cumulative_age_ms = evaluation.lower_bound_ms;
    record.checkpoint = evaluation.checkpoint;
    record.continuity_generation = evaluation.continuity_generation;
    record.continuity_lost = evaluation.continuity_lost;
}

#[test]
fn custody_lower_bound_index_encodes_lost_anchor_and_sentinel_forms() {
    let key = CustodyObjectKey::new(CustodyObjectClass::Event, [0x41; 32]);

    let unanchored = finite_record(10, None, 0, true);
    let encoded = encode_item(&unanchored).expect("encode lost sentinel");
    assert_eq!(
        decode_item(&encoded).expect("decode lost sentinel"),
        unanchored
    );
    let index = custody_expiration_key(key, &unanchored)
        .expect("index")
        .expect("sentinel");
    assert_eq!(
        decode_custody_expiration_key(&index).expect("decode sentinel"),
        (0, [0; 16], 0, key)
    );

    let anchor = CustodySample {
        clock_id: CLOCK_A,
        tick_ms: 1_000,
    };
    let anchored = finite_record(10, Some(anchor), 7, true);
    let encoded = encode_item(&anchored).expect("encode lost anchor");
    assert_eq!(decode_item(&encoded).expect("decode lost anchor"), anchored);
    let index = custody_expiration_key(key, &anchored)
        .expect("index")
        .expect("deadline");
    assert_eq!(
        decode_custody_expiration_key(&index).expect("decode deadline"),
        (7, CLOCK_A, 1_090, key)
    );

    let mut saturated = anchored.clone();
    saturated.ttl_ms = Some(u64::MAX);
    saturated.cumulative_age_ms = 0;
    let index = custody_expiration_key(key, &saturated)
        .expect("index")
        .expect("saturated deadline");
    assert_eq!(
        decode_custody_expiration_key(&index)
            .expect("decode saturated deadline")
            .2,
        u64::MAX
    );

    let expired = finite_record(100, Some(anchor), 7, true);
    let index = custody_expiration_key(key, &expired)
        .expect("index")
        .expect("immediate deadline");
    assert_eq!(
        decode_custody_expiration_key(&index)
            .expect("decode immediate deadline")
            .2,
        anchor.tick_ms
    );
}

#[test]
fn custody_lower_bound_index_evaluator_reanchors_and_accumulates() {
    let mut record = finite_record(
        10,
        Some(CustodySample {
            clock_id: CLOCK_A,
            tick_ms: 100,
        }),
        1,
        false,
    );
    let continuity = ContinuityRecord {
        generation: 2,
        sample: CustodySample {
            clock_id: CLOCK_B,
            tick_ms: 1_000,
        },
    };

    let evaluation = evaluate_item_age(&record, Some(continuity), Some(continuity.sample))
        .expect("re-anchor evaluation");
    assert_eq!(evaluation.status, CustodyAgeStatus::WithheldUnknownAge);
    assert_eq!(evaluation.lower_bound_ms, 10);
    assert_eq!(evaluation.checkpoint, Some(continuity.sample));
    assert_eq!(evaluation.continuity_generation, 2);
    assert!(evaluation.continuity_lost);
    assert!(evaluation.needs_write);
    apply_evaluation(&mut record, evaluation);

    let later = CustodySample {
        clock_id: CLOCK_B,
        tick_ms: 1_089,
    };
    let evaluation =
        evaluate_item_age(&record, Some(continuity), Some(later)).expect("same-domain evaluation");
    assert_eq!(evaluation.status, CustodyAgeStatus::WithheldUnknownAge);
    assert_eq!(evaluation.lower_bound_ms, 99);
    assert!(evaluation.continuity_lost);
    apply_evaluation(&mut record, evaluation);

    let expired = evaluate_item_age(
        &record,
        Some(continuity),
        Some(CustodySample {
            clock_id: CLOCK_B,
            tick_ms: 1_090,
        }),
    )
    .expect("expiry evaluation");
    assert_eq!(expired.status, CustodyAgeStatus::Expired { age_ms: 100 });
    assert!(expired.continuity_lost);
}

#[test]
fn custody_reanchor_duplicate_merge_is_monotone() {
    let mut record = finite_record(
        10,
        Some(CustodySample {
            clock_id: CLOCK_B,
            tick_ms: 1_000,
        }),
        2,
        true,
    );
    let continuity_b = ContinuityRecord {
        generation: 2,
        sample: CustodySample {
            clock_id: CLOCK_B,
            tick_ms: 1_015,
        },
    };
    assert_eq!(
        merge_authenticated_age(
            &mut record,
            Some(continuity_b),
            Some(CustodySample {
                clock_id: CLOCK_B,
                tick_ms: 1_010,
            }),
            8,
        )
        .expect("younger duplicate"),
        (25, false, false)
    );
    assert_eq!(record.checkpoint, Some(continuity_b.sample));
    assert!(record.continuity_lost);

    assert_eq!(
        merge_authenticated_age(
            &mut record,
            Some(continuity_b),
            Some(CustodySample {
                clock_id: CLOCK_B,
                tick_ms: 1_014,
            }),
            50,
        )
        .expect("greater duplicate"),
        (50, false, false)
    );
    assert_eq!(record.checkpoint, Some(continuity_b.sample));

    assert_eq!(
        merge_authenticated_age(&mut record, Some(continuity_b), None, 7).expect("missing sample"),
        (50, false, false)
    );
    assert_eq!(record.checkpoint, None);
    assert_eq!(record.continuity_generation, 0);

    let continuity_c = ContinuityRecord {
        generation: 3,
        sample: CustodySample {
            clock_id: [0xc3; 16],
            tick_ms: 5_000,
        },
    };
    merge_authenticated_age(
        &mut record,
        Some(continuity_c),
        Some(continuity_c.sample),
        7,
    )
    .expect("new anchor");
    assert_eq!(record.cumulative_age_ms, 50);
    assert_eq!(record.checkpoint, Some(continuity_c.sample));
    assert!(record.continuity_lost);
}
