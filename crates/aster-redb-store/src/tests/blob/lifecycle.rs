use std::sync::atomic::{AtomicU64, Ordering};

use aster_mesh::CustodySample;
use redb::{Database, ReadableDatabase};

use crate::{BlobSemanticId, BlobTransferId};

use super::*;

static NEXT_RETIREMENT_AUDIT_DB: AtomicU64 = AtomicU64::new(1);

#[test]
fn expired_replay_causal_evidence_cannot_exist_without_blob_lifecycle_schema() {
    let path = std::env::temp_dir().join(format!(
        "aster-blob-orphan-causal-fence-{}-{}",
        std::process::id(),
        NEXT_RETIREMENT_AUDIT_DB.fetch_add(1, Ordering::Relaxed)
    ));
    let database = Database::create(&path).expect("create orphan causal-fence database");
    let write = database.begin_write().expect("orphan causal-fence write");
    write
        .open_table(BLOB_REPLAY_CAUSAL_FENCES)
        .expect("orphan causal-fence table")
        .insert([0x91; 40].as_slice(), [0x92; 32].as_slice())
        .expect("insert orphan causal-fence row");
    assert!(matches!(
        require_blob_lifecycle_absent_write(&write),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(_)))
    ));
    write.commit().expect("commit orphan causal-fence fixture");
    let read = database.begin_read().expect("orphan causal-fence read");
    assert!(matches!(
        require_blob_lifecycle_absent_read(&read),
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(_)))
    ));
    drop(read);
    drop(database);
    std::fs::remove_file(path).expect("remove orphan causal-fence database");
}

fn audit_retired_test_image(
    write: &redb::WriteTransaction,
    expected: &ExpectedLifecycleImage,
) -> Result<BlobLifecycleUsage, StoreError> {
    audit_current_rows(
        &write.open_table(BLOB_LIFECYCLE_METADATA)?,
        &write.open_table(BLOB_VARIANT_REFERENCES)?,
        &write.open_table(BLOB_LINEAGE_FENCES)?,
        &write.open_table(BLOB_REPLAY_FENCES)?,
        &write.open_table(BLOB_MAINTENANCE_CURSORS)?,
        &write.open_table(BLOB_OPERATION_OWNERS)?,
        &write.open_table(BLOB_DELIVERY_OWNERS)?,
        &write.open_table(BLOB_RETENTION_DEADLINES)?,
        Some(table_map(&write.open_table(BLOB_TTL_DEADLINES)?)?),
        Some(collect_retirement_resolvers(
            &write.open_table(BLOB_RETIREMENT_RESOLVERS)?,
        )?),
        expected,
        [0x73; 32],
        BLOB_LIFECYCLE_SCHEMA_VERSION,
    )
}

#[test]
fn blob_lifecycle_limits_reject_zero_and_preserve_exact_defaults() {
    assert_eq!(
        BlobLifecycleLimits::default(),
        BlobLifecycleLimits::new(65_536, 16 * 1024 * 1024, 65_536, 16 * 1024 * 1024, 65_536,)
            .expect("documented defaults are valid"),
    );
    assert_eq!(BlobLifecycleLimits::default().max_lineage_rows(), 65_536);
    assert_eq!(
        BlobLifecycleLimits::default().max_lineage_bytes(),
        16 * 1024 * 1024
    );
    assert_eq!(BlobLifecycleLimits::default().max_replay_rows(), 65_536);
    assert_eq!(
        BlobLifecycleLimits::default().max_replay_bytes(),
        16 * 1024 * 1024
    );
    assert_eq!(
        BlobLifecycleLimits::default().max_publication_rows(),
        65_536
    );
    assert_eq!(
        BlobLifecycleLimits::default().retain_for_ms(),
        3_888_000_000
    );

    for limits in [
        (0, 1, 1, 1, 1),
        (1, 0, 1, 1, 1),
        (1, 1, 0, 1, 1),
        (1, 1, 1, 0, 1),
        (1, 1, 1, 1, 0),
    ] {
        assert!(
            BlobLifecycleLimits::new(limits.0, limits.1, limits.2, limits.3, limits.4).is_err()
        );
    }
}

#[test]
fn blob_ttl_deadline_index_orders_due_roots_by_kind_tick_identity_and_fences_cycle() {
    // Mutations caught: reusing the retention index, ordering tick before
    // root kind, scanning a transfer table, or letting a later insertion
    // extend an already captured due cycle.
    let sequence = NEXT_RETIREMENT_AUDIT_DB.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "aster-blob-ttl-deadline-index-{}-{sequence}.redb",
        std::process::id()
    ));
    let database = Database::create(&path).expect("create TTL deadline database");
    let clock_id = [0x61; 16];
    let generation = 7;
    let live_early = TtlDeadline {
        generation,
        deadline: CustodySample {
            clock_id,
            tick_ms: 100,
        },
        kind: TtlDeadlineKind::LivePublication,
        transfer: BlobTransferId::new([0x10; 32]),
    };
    let live_fence = TtlDeadline {
        generation,
        deadline: CustodySample {
            clock_id,
            tick_ms: 110,
        },
        kind: TtlDeadlineKind::LivePublication,
        transfer: BlobTransferId::new([0x20; 32]),
    };
    let pending_due = TtlDeadline {
        generation,
        deadline: CustodySample {
            clock_id,
            tick_ms: 90,
        },
        kind: TtlDeadlineKind::PendingSource,
        transfer: BlobTransferId::new([0x30; 32]),
    };
    let live_later = TtlDeadline {
        generation,
        deadline: CustodySample {
            clock_id,
            tick_ms: 120,
        },
        kind: TtlDeadlineKind::LivePublication,
        transfer: BlobTransferId::new([0x40; 32]),
    };

    let write = database.begin_write().expect("deadline write");
    for deadline in [live_early, live_fence, pending_due, live_later] {
        insert_ttl_deadline_write(&write, deadline).expect("insert deadline");
    }
    let fence = capture_ttl_due_end_write(
        &write,
        generation,
        CustodySample {
            clock_id,
            tick_ms: 115,
        },
        TtlDeadlineKind::LivePublication,
    )
    .expect("capture live fence")
    .expect("live due fence");
    assert_eq!(decode_ttl_deadline_key(&fence).unwrap(), live_fence);
    let cycle = TtlExpiryCycle {
        end_key: fence,
        position: None,
    };
    assert_eq!(
        next_ttl_due_in_cycle_write(&write, &cycle)
            .expect("first due")
            .expect("live due row"),
        live_early
    );

    let after_first = TtlExpiryCycle {
        end_key: fence,
        position: Some(ttl_deadline_key(live_early).expect("early key")),
    };
    let inserted_after_capture = TtlDeadline {
        generation,
        deadline: CustodySample {
            clock_id,
            tick_ms: 112,
        },
        kind: TtlDeadlineKind::LivePublication,
        transfer: BlobTransferId::new([0x50; 32]),
    };
    insert_ttl_deadline_write(&write, inserted_after_capture).expect("insert after fence");
    assert_eq!(
        next_ttl_due_in_cycle_write(&write, &after_first)
            .expect("second due")
            .expect("fenced due row"),
        live_fence,
        "a greater key inserted after capture must wait for the next cycle"
    );
    assert_eq!(
        capture_ttl_due_end_write(
            &write,
            generation,
            CustodySample {
                clock_id,
                tick_ms: 115,
            },
            TtlDeadlineKind::PendingSource,
        )
        .unwrap()
        .map(|key| decode_ttl_deadline_key(&key).unwrap()),
        Some(pending_due),
        "pending has an independent due range"
    );
    write.commit().expect("commit deadline fixture");
    drop(database);
    std::fs::remove_file(path).expect("remove TTL deadline database");
}

#[test]
fn blob_ttl_expiry_cycle_codec_rejects_cross_prefix_and_position_after_fence() {
    // Mutations caught: a restart must not resume a live cursor in the
    // pending/generation/clock range or beyond its captured end fence.
    let base = TtlDeadline {
        generation: 9,
        deadline: CustodySample {
            clock_id: [0x71; 16],
            tick_ms: 200,
        },
        kind: TtlDeadlineKind::LivePublication,
        transfer: BlobTransferId::new([0x20; 32]),
    };
    let end_key = ttl_deadline_key(base).expect("end key");
    let position = ttl_deadline_key(TtlDeadline {
        deadline: CustodySample {
            tick_ms: 190,
            ..base.deadline
        },
        transfer: BlobTransferId::new([0x10; 32]),
        ..base
    })
    .expect("position key");
    let cycle = TtlExpiryCycle {
        end_key,
        position: Some(position),
    };
    let encoded = encode_ttl_expiry_cycle(Some(&cycle));
    assert_eq!(decode_ttl_expiry_cycle(&encoded).unwrap(), Some(cycle));
    assert_eq!(decode_ttl_expiry_cycle(&[1, 0]).unwrap(), None);

    let mut cross_kind = encoded.clone();
    cross_kind[2 + 25] = TtlDeadlineKind::PendingSource.tag();
    assert!(decode_ttl_expiry_cycle(&cross_kind).is_err());
    let mut after_fence = encoded;
    let position_offset = 2 + 66 + 1;
    after_fence[position_offset + 26..position_offset + 34].copy_from_slice(&201u64.to_be_bytes());
    assert!(decode_ttl_expiry_cycle(&after_fence).is_err());
}

#[test]
fn blob_ttl_expiry_cursor_persists_independent_fenced_cycles_and_alternating_phase() {
    // Mutations caught: one composite cursor can starve pending work, and
    // an in-memory phase reset can repeatedly favor live work after reopen.
    let sequence = NEXT_RETIREMENT_AUDIT_DB.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "aster-blob-ttl-expiry-cursor-{}-{sequence}.redb",
        std::process::id()
    ));
    let database = Database::create(&path).expect("create TTL cursor database");
    let write = database.begin_write().expect("TTL cursor initialize");
    initialize_ttl_expiry_cursors(&write).expect("initialize TTL cursors");
    let initial = load_ttl_expiry_state_write(&write).expect("initial TTL cursor state");
    assert_eq!(initial.next_phase, TtlExpiryPhase::Live);
    assert_eq!(initial.live, None);
    assert_eq!(initial.pending, None);

    let live_end = ttl_deadline_key(TtlDeadline {
        generation: 3,
        deadline: CustodySample {
            clock_id: [0x81; 16],
            tick_ms: 100,
        },
        kind: TtlDeadlineKind::LivePublication,
        transfer: BlobTransferId::new([0x31; 32]),
    })
    .unwrap();
    let live = TtlExpiryCycle {
        end_key: live_end,
        position: None,
    };
    store_ttl_expiry_turn(&write, TtlExpiryPhase::Live, Some(&live)).expect("persist live cycle");
    let after_live = load_ttl_expiry_state_write(&write).unwrap();
    assert_eq!(after_live.next_phase, TtlExpiryPhase::Pending);
    assert_eq!(after_live.live, Some(live));
    assert_eq!(after_live.pending, None);
    write.commit().expect("commit live cursor");

    let write = database.begin_write().expect("TTL cursor reopen write");
    let reopened = load_ttl_expiry_state_write(&write).expect("reopened TTL cursor state");
    assert_eq!(
        reopened, after_live,
        "restart must preserve phase and live fence"
    );
    let pending_end = ttl_deadline_key(TtlDeadline {
        generation: 3,
        deadline: CustodySample {
            clock_id: [0x81; 16],
            tick_ms: 90,
        },
        kind: TtlDeadlineKind::PendingSource,
        transfer: BlobTransferId::new([0x41; 32]),
    })
    .unwrap();
    let pending = TtlExpiryCycle {
        end_key: pending_end,
        position: Some(pending_end),
    };
    store_ttl_expiry_turn(&write, TtlExpiryPhase::Pending, Some(&pending))
        .expect("persist pending cycle");
    let after_pending = load_ttl_expiry_state_write(&write).unwrap();
    assert_eq!(after_pending.next_phase, TtlExpiryPhase::Live);
    assert_eq!(after_pending.live, Some(live));
    assert_eq!(after_pending.pending, Some(pending));
    assert!(store_ttl_expiry_turn(&write, TtlExpiryPhase::Pending, None).is_err());
    write.commit().expect("commit pending cursor");
    drop(database);
    std::fs::remove_file(path).expect("remove TTL cursor database");
}

#[test]
fn blob_ttl_expiry_turn_selects_only_fenced_due_roots_and_alternates_kind() {
    // Mutations caught: selecting arbitrary transfer order instead of the
    // dedicated due index, resetting the fence after every root, or
    // allowing a continuously nonempty live class to starve pending work.
    let sequence = NEXT_RETIREMENT_AUDIT_DB.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "aster-blob-ttl-expiry-turn-{}-{sequence}.redb",
        std::process::id()
    ));
    let database = Database::create(&path).expect("create TTL turn database");
    let generation = 5;
    let clock_id = [0x85; 16];
    let sample = CustodySample {
        clock_id,
        tick_ms: 100,
    };
    let live_first = TtlDeadline {
        generation,
        deadline: CustodySample {
            clock_id,
            tick_ms: 80,
        },
        kind: TtlDeadlineKind::LivePublication,
        transfer: BlobTransferId::new([0x10; 32]),
    };
    let live_fence = TtlDeadline {
        deadline: CustodySample {
            clock_id,
            tick_ms: 90,
        },
        transfer: BlobTransferId::new([0x20; 32]),
        ..live_first
    };
    let pending = TtlDeadline {
        deadline: CustodySample {
            clock_id,
            tick_ms: 70,
        },
        kind: TtlDeadlineKind::PendingSource,
        transfer: BlobTransferId::new([0x30; 32]),
        ..live_first
    };

    let write = database.begin_write().unwrap();
    write
        .open_table(BLOB_LIFECYCLE_METADATA)
        .unwrap()
        .insert(
            BLOB_LIFECYCLE_SCHEMA_VERSION_FIELD,
            BLOB_LIFECYCLE_SCHEMA_VERSION,
        )
        .unwrap();
    initialize_ttl_expiry_cursors(&write).unwrap();
    for deadline in [live_first, live_fence, pending] {
        insert_ttl_deadline_write(&write, deadline).unwrap();
    }
    let first = plan_ttl_expiry_turn_write(&write, generation, sample)
        .unwrap()
        .expect("first live due root");
    assert_eq!(first.deadline, Some(live_first));
    let mut exact_charge = super::super::MaintenanceCharge {
        budget: BlobMaintenanceBudget::new(3, 1, 72).unwrap(),
        rows: 0,
        bytes: 0,
        identities: std::collections::BTreeMap::new(),
    };
    assert!(charge_ttl_expiry_turn_write(&write, first, &mut exact_charge).unwrap());
    assert_eq!((exact_charge.rows, exact_charge.bytes), (3, 72));
    let mut short_charge = super::super::MaintenanceCharge {
        budget: BlobMaintenanceBudget::new(2, 1, 72).unwrap(),
        rows: 0,
        bytes: 0,
        identities: std::collections::BTreeMap::new(),
    };
    assert!(!charge_ttl_expiry_turn_write(&write, first, &mut short_charge).unwrap());
    finish_ttl_expiry_turn_write(&write, first).unwrap();

    let second = plan_ttl_expiry_turn_write(&write, generation, sample)
        .unwrap()
        .expect("pending due root");
    assert_eq!(second.deadline, Some(pending));
    finish_ttl_expiry_turn_write(&write, second).unwrap();

    let third = plan_ttl_expiry_turn_write(&write, generation, sample)
        .unwrap()
        .expect("second fenced live root");
    assert_eq!(third.deadline, Some(live_fence));
    finish_ttl_expiry_turn_write(&write, third).unwrap();
    assert_eq!(
        load_ttl_expiry_state_write(&write).unwrap().next_phase,
        TtlExpiryPhase::Pending
    );
    drop(write);
    drop(database);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn blob_ttl_empty_phase_charges_other_cycle_and_due_probe_before_progress() {
    let sequence = NEXT_RETIREMENT_AUDIT_DB.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "aster-blob-ttl-empty-phase-charge-{}-{sequence}.redb",
        std::process::id()
    ));
    let database = Database::create(&path).unwrap();
    let generation = 11;
    let sample = CustodySample {
        clock_id: [0x8f; 16],
        tick_ms: 100,
    };
    let pending = TtlDeadline {
        generation,
        deadline: CustodySample {
            clock_id: sample.clock_id,
            tick_ms: 90,
        },
        kind: TtlDeadlineKind::PendingSource,
        transfer: BlobTransferId::new([0x44; 32]),
    };
    let write = database.begin_write().unwrap();
    write
        .open_table(BLOB_LIFECYCLE_METADATA)
        .unwrap()
        .insert(
            BLOB_LIFECYCLE_SCHEMA_VERSION_FIELD,
            BLOB_LIFECYCLE_SCHEMA_VERSION,
        )
        .unwrap();
    initialize_ttl_expiry_cursors(&write).unwrap();
    insert_ttl_deadline_write(&write, pending).unwrap();
    let turn = plan_ttl_expiry_turn_write(&write, generation, sample)
        .unwrap()
        .expect("empty live phase advances toward due pending work");
    assert_eq!(turn.deadline, None);
    let before = load_ttl_expiry_state_write(&write).unwrap();
    let (exact_rows, exact_bytes) = {
        let mut charge = super::super::MaintenanceCharge::new(
            BlobMaintenanceBudget::new(u64::MAX, 1, u64::MAX).unwrap(),
            0,
            0,
        );
        assert!(charge_ttl_expiry_turn_write(&write, turn, &mut charge).unwrap());
        assert_eq!(
            charge.rows, 4,
            "phase, both cycle rows, and the other phase due probe are authoritative"
        );
        (charge.rows, charge.bytes)
    };
    for budget in [
        BlobMaintenanceBudget::new(exact_rows - 1, 1, exact_bytes).unwrap(),
        BlobMaintenanceBudget::new(exact_rows, 1, exact_bytes - 1).unwrap(),
    ] {
        let mut charge = super::super::MaintenanceCharge::new(budget, 0, 0);
        assert!(!charge_ttl_expiry_turn_write(&write, turn, &mut charge).unwrap());
        assert_eq!(load_ttl_expiry_state_write(&write).unwrap(), before);
    }
    finish_ttl_expiry_turn_write(&write, turn).unwrap();
    assert_eq!(
        plan_ttl_expiry_turn_write(&write, generation, sample)
            .unwrap()
            .unwrap()
            .deadline,
        Some(pending)
    );
    drop(write);
    drop(database);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn blob_ttl_persisted_cycle_eof_charges_only_selected_cycle_and_phase() {
    let sequence = NEXT_RETIREMENT_AUDIT_DB.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "aster-blob-ttl-persisted-eof-charge-{}-{sequence}.redb",
        std::process::id()
    ));
    let database = Database::create(&path).unwrap();
    let generation = 12;
    let sample = CustodySample {
        clock_id: [0x9f; 16],
        tick_ms: 100,
    };
    let first = TtlDeadline {
        generation,
        deadline: CustodySample {
            clock_id: sample.clock_id,
            tick_ms: 80,
        },
        kind: TtlDeadlineKind::LivePublication,
        transfer: BlobTransferId::new([0x10; 32]),
    };
    let fence = TtlDeadline {
        deadline: CustodySample {
            clock_id: sample.clock_id,
            tick_ms: 90,
        },
        transfer: BlobTransferId::new([0x20; 32]),
        ..first
    };
    let write = database.begin_write().unwrap();
    write
        .open_table(BLOB_LIFECYCLE_METADATA)
        .unwrap()
        .insert(
            BLOB_LIFECYCLE_SCHEMA_VERSION_FIELD,
            BLOB_LIFECYCLE_SCHEMA_VERSION,
        )
        .unwrap();
    initialize_ttl_expiry_cursors(&write).unwrap();
    insert_ttl_deadline_write(&write, first).unwrap();
    insert_ttl_deadline_write(&write, fence).unwrap();
    let first_turn = plan_ttl_expiry_turn_write(&write, generation, sample)
        .unwrap()
        .unwrap();
    assert_eq!(first_turn.deadline, Some(first));
    finish_ttl_expiry_turn_write(&write, first_turn).unwrap();
    store_ttl_expiry_turn(&write, TtlExpiryPhase::Pending, None).unwrap();
    write
        .open_table(BLOB_TTL_DEADLINES)
        .unwrap()
        .remove(ttl_deadline_key(fence).unwrap().as_slice())
        .unwrap();

    let eof = plan_ttl_expiry_turn_write(&write, generation, sample)
        .unwrap()
        .expect("persisted live cycle reaches fenced EOF");
    assert_eq!(eof.deadline, None);
    let before = load_ttl_expiry_state_write(&write).unwrap();
    let (exact_rows, exact_bytes) = {
        let mut charge = super::super::MaintenanceCharge::new(
            BlobMaintenanceBudget::new(u64::MAX, 1, u64::MAX).unwrap(),
            0,
            0,
        );
        assert!(charge_ttl_expiry_turn_write(&write, eof, &mut charge).unwrap());
        assert_eq!(charge.rows, 2, "selected cycle and phase only");
        (charge.rows, charge.bytes)
    };
    for budget in [
        BlobMaintenanceBudget::new(exact_rows - 1, 1, exact_bytes).unwrap(),
        BlobMaintenanceBudget::new(exact_rows, 1, exact_bytes - 1).unwrap(),
    ] {
        let mut charge = super::super::MaintenanceCharge::new(budget, 0, 0);
        assert!(!charge_ttl_expiry_turn_write(&write, eof, &mut charge).unwrap());
        assert_eq!(load_ttl_expiry_state_write(&write).unwrap(), before);
    }
    finish_ttl_expiry_turn_write(&write, eof).unwrap();
    assert_ne!(load_ttl_expiry_state_write(&write).unwrap(), before);
    drop(write);
    drop(database);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn blob_ttl_expiry_generation_change_invalidates_both_fenced_cycles() {
    // Mutations caught: retaining either prior-generation fence after a
    // continuity restart, selecting stale due work, or resetting only the
    // phase selected by the current turn.
    let sequence = NEXT_RETIREMENT_AUDIT_DB.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "aster-blob-ttl-expiry-generation-{}-{sequence}.redb",
        std::process::id()
    ));
    let database = Database::create(&path).expect("create TTL generation database");
    let old_generation = 5;
    let old_clock = [0x91; 16];
    let current_generation = 6;
    let current_sample = CustodySample {
        clock_id: [0x92; 16],
        tick_ms: 200,
    };
    let live = TtlDeadline {
        generation: old_generation,
        deadline: CustodySample {
            clock_id: old_clock,
            tick_ms: 80,
        },
        kind: TtlDeadlineKind::LivePublication,
        transfer: BlobTransferId::new([0x93; 32]),
    };
    let pending = TtlDeadline {
        kind: TtlDeadlineKind::PendingSource,
        transfer: BlobTransferId::new([0x94; 32]),
        ..live
    };

    let write = database.begin_write().unwrap();
    write
        .open_table(BLOB_LIFECYCLE_METADATA)
        .unwrap()
        .insert(
            BLOB_LIFECYCLE_SCHEMA_VERSION_FIELD,
            BLOB_LIFECYCLE_SCHEMA_VERSION,
        )
        .unwrap();
    initialize_ttl_expiry_cursors(&write).unwrap();
    for deadline in [live, pending] {
        insert_ttl_deadline_write(&write, deadline).unwrap();
    }
    {
        let mut cursors = write.open_table(BLOB_TTL_EXPIRY_CURSORS).unwrap();
        for (key, deadline) in [
            (TTL_EXPIRY_LIVE_CYCLE_KEY, live),
            (TTL_EXPIRY_PENDING_CYCLE_KEY, pending),
        ] {
            let cycle = TtlExpiryCycle {
                end_key: ttl_deadline_key(deadline).unwrap(),
                position: None,
            };
            cursors
                .insert(key, encode_ttl_expiry_cycle(Some(&cycle)).as_slice())
                .unwrap();
        }
    }

    synchronize_ttl_expiry_cycles_write(&write, current_generation, current_sample).unwrap();
    assert!(
        plan_ttl_expiry_turn_write(&write, current_generation, current_sample)
            .unwrap()
            .is_none(),
        "a prior-generation due row must not survive cycle synchronization"
    );
    let state = load_ttl_expiry_state_write(&write).unwrap();
    assert!(state.live.is_none() && state.pending.is_none());
    assert_eq!(state.next_phase, TtlExpiryPhase::Live);
    drop(write);
    drop(database);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn blob_ttl_deadline_mutation_rekeys_exact_root_and_counter_atomically() {
    // Mutations caught: leaving the prior deadline behind after an age
    // checkpoint update, inserting the successor without updating the
    // bounded counter, or silently repairing a missing predecessor row.
    let sequence = NEXT_RETIREMENT_AUDIT_DB.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "aster-blob-ttl-deadline-mutation-{}-{sequence}.redb",
        std::process::id()
    ));
    let database = Database::create(&path).expect("create TTL mutation database");
    let transfer = BlobTransferId::new([0x51; 32]);
    let first = super::super::BlobLifetime::Finite {
        ttl_ms: 1_000,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 100,
            checkpoint: Some(CustodySample {
                clock_id: [0x52; 16],
                tick_ms: 200,
            }),
            continuity_generation: 7,
            continuity_lost: false,
        },
        provenance: super::super::BlobFiniteProvenance::Local,
    };
    let second = super::super::BlobLifetime::Finite {
        ttl_ms: 1_000,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 400,
            checkpoint: Some(CustodySample {
                clock_id: [0x52; 16],
                tick_ms: 500,
            }),
            continuity_generation: 7,
            continuity_lost: false,
        },
        provenance: super::super::BlobFiniteProvenance::Local,
    };

    let write = database.begin_write().expect("TTL mutation writer");
    write
        .open_table(BLOB_LIFECYCLE_METADATA)
        .unwrap()
        .insert(BLOB_TTL_DEADLINE_ROWS, 0)
        .unwrap();
    replace_ttl_deadline_write(
        &write,
        transfer,
        TtlDeadlineKind::LivePublication,
        None,
        Some(first),
        4,
    )
    .expect("insert first deadline");
    assert_eq!(
        write.open_table(BLOB_TTL_DEADLINES).unwrap().len().unwrap(),
        1
    );
    assert_eq!(
        write
            .open_table(BLOB_LIFECYCLE_METADATA)
            .unwrap()
            .get(BLOB_TTL_DEADLINE_ROWS)
            .unwrap()
            .unwrap()
            .value(),
        1
    );

    replace_ttl_deadline_write(
        &write,
        transfer,
        TtlDeadlineKind::LivePublication,
        Some(first),
        Some(second),
        4,
    )
    .expect("re-key exact deadline");
    let rows = write
        .open_table(BLOB_TTL_DEADLINES)
        .unwrap()
        .iter()
        .unwrap()
        .map(|row| decode_ttl_deadline_key(row.unwrap().0.value()))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].deadline.tick_ms, 1_100);
    assert_eq!(rows[0].generation, 7);

    replace_ttl_deadline_write(
        &write,
        transfer,
        TtlDeadlineKind::LivePublication,
        Some(second),
        None,
        4,
    )
    .expect("remove deadline");
    assert_eq!(
        write.open_table(BLOB_TTL_DEADLINES).unwrap().len().unwrap(),
        0
    );
    assert_eq!(
        write
            .open_table(BLOB_LIFECYCLE_METADATA)
            .unwrap()
            .get(BLOB_TTL_DEADLINE_ROWS)
            .unwrap()
            .unwrap()
            .value(),
        0
    );

    assert!(
        replace_ttl_deadline_write(
            &write,
            transfer,
            TtlDeadlineKind::LivePublication,
            Some(second),
            None,
            4,
        )
        .is_err(),
        "a missing predecessor deadline must fail instead of repairing accounting"
    );
    write.commit().expect("commit TTL mutation fixture");
    drop(database);
    std::fs::remove_file(path).expect("remove TTL mutation database");
}

#[test]
fn blob_ttl_deadline_policy_hook_is_v5_only_and_projects_before_indexing() {
    // Mutations caught: creating v5 authority while a v4 store is active,
    // or indexing a fresh continuity generation without persisting the
    // matching projected lifetime.
    let sequence = NEXT_RETIREMENT_AUDIT_DB.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "aster-blob-ttl-policy-hook-{}-{sequence}.redb",
        std::process::id()
    ));
    let database = Database::create(&path).expect("create TTL policy database");
    let lifetime = super::super::BlobLifetime::Finite {
        ttl_ms: 1_000,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 100,
            checkpoint: Some(CustodySample {
                clock_id: [0x62; 16],
                tick_ms: 200,
            }),
            continuity_generation: 2,
            continuity_lost: false,
        },
        provenance: super::super::BlobFiniteProvenance::Local,
    };
    let continuity = custody::LowerBoundContinuity {
        generation: 1,
        sample: CustodySample {
            clock_id: [0x63; 16],
            tick_ms: 50,
        },
    };
    let write = database.begin_write().unwrap();
    write.open_table(custody::CUSTODY_CONTINUITY).unwrap();
    custody::observe_continuity_write(&write, continuity.sample).unwrap();
    write
        .open_table(BLOB_LIFECYCLE_METADATA)
        .unwrap()
        .insert(BLOB_LIFECYCLE_SCHEMA_VERSION_FIELD, 4)
        .unwrap();
    assert_eq!(
        project_lifetime_for_policy_write(&write, lifetime).unwrap(),
        lifetime
    );
    replace_policy_ttl_deadline_write(
        &write,
        BlobTransferId::new([0x64; 32]),
        TtlDeadlineKind::PendingSource,
        None,
        Some(lifetime),
        BlobLifecycleLimits::DEFAULT,
    )
    .unwrap();
    assert!(
        !write
            .list_tables()
            .unwrap()
            .any(|table| table.name() == BLOB_TTL_DEADLINES.name())
    );

    {
        let mut metadata = write.open_table(BLOB_LIFECYCLE_METADATA).unwrap();
        metadata
            .insert(BLOB_LIFECYCLE_SCHEMA_VERSION_FIELD, 5)
            .unwrap();
        metadata.insert(BLOB_TTL_DEADLINE_ROWS, 0).unwrap();
    }
    let projected = project_lifetime_for_policy_write(&write, lifetime).unwrap();
    let super::super::BlobLifetime::Finite { age, .. } = projected else {
        panic!("finite policy lifetime became durable");
    };
    assert_eq!(age.checkpoint, Some(continuity.sample));
    assert_eq!(age.continuity_generation, continuity.generation);
    replace_policy_ttl_deadline_write(
        &write,
        BlobTransferId::new([0x64; 32]),
        TtlDeadlineKind::PendingSource,
        None,
        Some(projected),
        BlobLifecycleLimits::DEFAULT,
    )
    .unwrap();
    let deadline = {
        let deadlines = write.open_table(BLOB_TTL_DEADLINES).unwrap();
        let deadline = deadlines.iter().unwrap().next().unwrap().unwrap();
        decode_ttl_deadline_key(deadline.0.value()).unwrap()
    };
    assert_eq!(deadline.generation, 1);
    drop(write);
    drop(database);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn blob_v5_projection_persists_cross_generation_age_authority_used_by_deadline() {
    // Mutation caught: deriving a v5 deadline from a projected lifetime
    // while retaining the stale source lifetime allows every reopen to
    // re-anchor from the old continuity generation.
    let lifetime = super::super::BlobLifetime::Finite {
        ttl_ms: 1_000,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 200,
            checkpoint: Some(CustodySample {
                clock_id: [0x91; 16],
                tick_ms: 50,
            }),
            continuity_generation: 3,
            continuity_lost: false,
        },
        provenance: super::super::BlobFiniteProvenance::Local,
    };
    let continuity = custody::LowerBoundContinuity {
        generation: 4,
        sample: CustodySample {
            clock_id: [0x92; 16],
            tick_ms: 80,
        },
    };
    let projected = project_lifetime_for_v5(lifetime, Some(continuity))
        .expect("cross-generation v5 projection");
    let super::super::BlobLifetime::Finite { age, .. } = projected else {
        panic!("finite lifetime became durable");
    };
    assert_eq!(age.cumulative_age_ms, 200);
    assert_eq!(age.checkpoint, Some(continuity.sample));
    assert_eq!(age.continuity_generation, continuity.generation);
    assert!(age.continuity_lost);
    let deadline = ttl_deadline_for_lifetime(
        BlobTransferId::new([0x93; 32]),
        TtlDeadlineKind::LivePublication,
        projected,
        Some(continuity),
        Some(continuity.sample),
    )
    .expect("deadline from persisted projection")
    .expect("sticky lower-bound deadline");
    assert_eq!(deadline.generation, continuity.generation);
    assert_eq!(deadline.deadline.tick_ms, 880);
}

#[test]
fn blob_lifecycle_codecs_reject_noncanonical_records() {
    assert_eq!(PublicationState::Live.encode(), [1]);
    assert_eq!(OperationState::Active.encode(), [1]);
    assert_eq!(VariantReferenceOwner::Publication.encode(), [1]);
    assert_eq!(VariantReferenceOwner::PendingSource.encode(), [2]);
    assert!(PublicationState::decode(&[0]).is_err());
    assert!(PublicationState::decode(&[1, 0]).is_err());
    assert!(OperationState::decode(&[2]).is_err());
    assert!(OperationState::decode(&[1, 0]).is_err());
    assert!(VariantReferenceOwner::decode(&[0]).is_err());
    assert!(VariantReferenceOwner::decode(&[1, 0]).is_err());

    let lineage = LineageFence::new([0x11; 32], [0x22; 32]);
    let mut expected_lineage = [0u8; 65];
    expected_lineage[0] = 1;
    expected_lineage[1..33].fill(0x11);
    expected_lineage[33..].fill(0x22);
    assert_eq!(lineage.encode(), expected_lineage);
    assert_eq!(
        LineageFence::decode(&expected_lineage).expect("canonical lineage"),
        lineage
    );
    assert!(LineageFence::decode(&expected_lineage[..64]).is_err());
    let mut reclaimed_lineage = expected_lineage;
    reclaimed_lineage[0] = RECLAIMED_LINEAGE_FENCE_VERSION;
    assert!(
        LineageFence::decode(&reclaimed_lineage)
            .expect("canonical reclaimed lineage")
            .bulk_reclamation_observed()
    );
    let mut lineage_with_unknown_version = expected_lineage;
    lineage_with_unknown_version[0] = 3;
    assert!(LineageFence::decode(&lineage_with_unknown_version).is_err());
    let mut lineage_with_trailing = expected_lineage.to_vec();
    lineage_with_trailing.push(0);
    assert!(LineageFence::decode(&lineage_with_trailing).is_err());

    let replay = ReplayFence::new(
        [0x33; 32],
        9,
        BlobSemanticId::new([0x44; 32]),
        BlobTransferId::new([0x55; 32]),
        123,
        [0x66; 32],
    );
    let mut expected_replay = [0u8; 145];
    expected_replay[0] = 1;
    expected_replay[1..33].fill(0x33);
    expected_replay[33..41].copy_from_slice(&9u64.to_be_bytes());
    expected_replay[41..73].fill(0x44);
    expected_replay[73..105].fill(0x55);
    expected_replay[105..113].copy_from_slice(&123u64.to_be_bytes());
    expected_replay[113..].fill(0x66);
    assert_eq!(replay.encode(), expected_replay);
    assert_eq!(
        ReplayFence::decode(&expected_replay).expect("canonical replay"),
        replay
    );
    assert!(ReplayFence::decode(&expected_replay[..144]).is_err());
    let mut replay_with_unknown_version = expected_replay;
    replay_with_unknown_version[0] = 2;
    assert!(ReplayFence::decode(&replay_with_unknown_version).is_err());
    let mut replay_with_trailing = expected_replay.to_vec();
    replay_with_trailing.push(0);
    assert!(ReplayFence::decode(&replay_with_trailing).is_err());
}

#[test]
fn publication_v3_collision_is_resolved_only_by_trusted_schema_generation() {
    let metadata_like = [3, 1, 3, 0xaa, 0xbb];
    // Mutation caught: content sniffing would unwrap this valid metadata-v3
    // prefix merely because its transfer bytes resemble a v1 wrapper.
    assert_eq!(
            publication_payload_for_encoding(
                &metadata_like,
                PublicationEncodingGeneration::RawCurrent,
            )
            .unwrap(),
            metadata_like
        );
    assert!(
        publication_payload_for_encoding(
            &metadata_like,
            PublicationEncodingGeneration::LifecycleV1,
        )
        .is_err(),
        "historical lifecycle-v1 authority cannot admit a metadata-v3 payload"
    );

    let malformed_wrapper_that_starts_like_metadata = [3, 0, 3, 0xcc];
    // Mutation caught: fallback parse order must not reinterpret malformed
    // lifecycle-v1 state as current metadata under a v1 schema authority.
    assert!(
        publication_payload_for_encoding(
            &malformed_wrapper_that_starts_like_metadata,
            PublicationEncodingGeneration::LifecycleV1,
        )
        .is_err()
    );
    assert_eq!(
        publication_payload_for_encoding(
            &malformed_wrapper_that_starts_like_metadata,
            PublicationEncodingGeneration::RawCurrent,
        )
        .unwrap(),
        malformed_wrapper_that_starts_like_metadata
    );
}

#[test]
fn blob_retirement_codecs_bind_reason_generation_digest_and_age_canonically() {
    // Break caught: retirement evidence must not admit an ambiguous reason,
    // generation, operation-key digest, clock sample, or trailing bytes.
    let sample = CustodySample {
        clock_id: [0x31; 16],
        tick_ms: 44,
    };
    let age = RetirementAge::new(55, sample, 123).expect("nonzero record retention");
    let publication = PublicationState::Retired {
        reason: RetirementReason::Evicted,
        generation: 66,
        age,
    };
    let operation = OperationState::Retired {
        reason: RetirementReason::Expired,
        generation: 77,
        operation_key_digest: [0x41; 32],
        intent_digest: [0x42; 32],
        age,
    };

    let publication_bytes = publication.encode();
    let operation_bytes = operation.encode();
    assert_eq!(
        PublicationState::decode(&publication_bytes).expect("publication retirement"),
        publication
    );
    assert_eq!(
        OperationState::decode(&operation_bytes).expect("operation retirement"),
        operation
    );
    assert_eq!(RetirementReason::decode(1), Some(RetirementReason::Expired));
    assert_eq!(
        RetirementReason::decode(2),
        Some(RetirementReason::Invalidated)
    );
    assert_eq!(RetirementReason::decode(3), Some(RetirementReason::Evicted));
    assert_eq!(RetirementReason::decode(0), None);
    assert_eq!(RetirementReason::decode(4), None);
    assert_eq!(age.retain_for_ms(), 123);
    assert!(RetirementAge::new(55, sample, 0).is_err());

    let mut trailing = publication_bytes.clone();
    trailing.push(0);
    assert!(PublicationState::decode(&trailing).is_err());
    let mut unknown_reason = operation_bytes;
    unknown_reason[1] = 0;
    assert!(OperationState::decode(&unknown_reason).is_err());
}

#[test]
fn blob_retirement_clock_projects_same_domain_restart_and_known_deadline() {
    // Break caught: reopening in the same suspend-inclusive domain must
    // include elapsed restart time and retain an exact deadline.
    let accepted = CustodySample {
        clock_id: [0x51; 16],
        tick_ms: 100,
    };
    let projection = RetirementAge::new(40, accepted, 200)
        .expect("nonzero record retention")
        .project(Some(CustodySample {
            clock_id: accepted.clock_id,
            tick_ms: 160,
        }))
        .expect("same-domain projection");
    assert_eq!(projection.age.cumulative_age_ms(), 100);
    assert!(!projection.is_lower_bound);
    assert!(!projection.retention_elapsed);
    assert_eq!(
        projection.deadline,
        Some(CustodySample {
            clock_id: accepted.clock_id,
            tick_ms: 260,
        })
    );
}

#[test]
fn blob_retirement_clock_loss_accumulates_lower_bound_across_domains_to_45_days() {
    // Break caught: a changed domain, rollback, or missing sample must not
    // invent freshness, and later measurable domains must still prove the
    // exact 45-day retirement bound.
    let retain_for_ms = DEFAULT_BLOB_RETIREMENT_RETENTION_MS;
    let domain_a = CustodySample {
        clock_id: [0xa1; 16],
        tick_ms: 10,
    };
    let first = RetirementAge::new(retain_for_ms - 30, domain_a, retain_for_ms)
        .expect("nonzero record retention")
        .project(Some(CustodySample {
            clock_id: domain_a.clock_id,
            tick_ms: 20,
        }))
        .expect("domain A interval");
    assert_eq!(first.age.cumulative_age_ms(), retain_for_ms - 20);
    assert!(!first.is_lower_bound);

    let domain_b = CustodySample {
        clock_id: [0xb2; 16],
        tick_ms: 500,
    };
    let changed = first.age.project(Some(domain_b)).expect("changed domain");
    assert!(changed.is_lower_bound);
    assert_eq!(changed.age.cumulative_age_ms(), retain_for_ms - 20);

    let rollback = changed
        .age
        .project(Some(CustodySample {
            clock_id: domain_b.clock_id,
            tick_ms: 400,
        }))
        .expect("rollback installs a conservative anchor");
    assert!(rollback.is_lower_bound);
    let missing = rollback
        .age
        .project(None)
        .expect("missing sample preserves lower bound");
    assert!(missing.is_lower_bound);
    assert_eq!(missing.deadline, None);

    let domain_c = CustodySample {
        clock_id: [0xc3; 16],
        tick_ms: 1_000,
    };
    let anchored = missing
        .age
        .project(Some(domain_c))
        .expect("new lower-bound anchor");
    let elapsed = anchored
        .age
        .project(Some(CustodySample {
            clock_id: domain_c.clock_id,
            tick_ms: 1_020,
        }))
        .expect("new measurable interval");
    assert_eq!(elapsed.age.cumulative_age_ms(), retain_for_ms);
    assert!(elapsed.is_lower_bound);
    assert!(elapsed.retention_elapsed);
    assert_eq!(elapsed.deadline, None);
}

#[test]
fn blob_retirement_clock_overflow_fails_closed_as_elapsed() {
    // Break caught: checked-age overflow must never retain a retry fence as
    // apparently young or synthesize a wrapping deadline.
    let sample = CustodySample {
        clock_id: [0xf1; 16],
        tick_ms: 1,
    };
    let projection = RetirementAge::new(u64::MAX - 1, sample, u64::MAX)
        .expect("nonzero record retention")
        .project(Some(CustodySample {
            clock_id: sample.clock_id,
            tick_ms: 3,
        }))
        .expect("overflow is a conservative elapsed result");
    assert_eq!(projection.age.cumulative_age_ms(), u64::MAX);
    assert!(projection.is_lower_bound);
    assert!(projection.retention_elapsed);
    assert_eq!(projection.deadline, None);
}

#[test]
fn blob_retired_rows_reconstruct_deadlines_counters_and_generation_across_reopen() {
    // Break caught: canonical retired rows and their exact deadline index
    // must be self-auditing; a restart must not reinterpret them as live or
    // require the retirement counters/high-water to remain zero.
    let sequence = NEXT_RETIREMENT_AUDIT_DB.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "aster-blob-retirement-audit-{}-{sequence}.redb",
        std::process::id()
    ));
    let transfer = BlobTransferId::new([0x71; 32]);
    let operation_key = b"retired-operation";
    let operation_digest: [u8; 32] = Sha256::digest(operation_key).into();
    let clock_id = [0x72; 16];
    let replay = ReplayFence::new(
        [0x74; 32],
        4,
        BlobSemanticId::new([0x75; 32]),
        transfer,
        321,
        [0x76; 32],
    );
    let replay_key = super::super::accepted_dot_key(crate::Dot {
        publisher: replay.publisher,
        counter: replay.counter,
    });
    let replay_value = replay.encode();
    let replay_bytes = entry_bytes(&replay_key, &replay_value).expect("replay bytes");
    let publication_age = RetirementAge::new(
        50,
        CustodySample {
            clock_id,
            tick_ms: 100,
        },
        200,
    )
    .expect("publication retention");
    let operation_age = RetirementAge::new(
        25,
        CustodySample {
            clock_id,
            tick_ms: 100,
        },
        200,
    )
    .expect("operation retention");
    let publication_state = PublicationState::Retired {
        reason: RetirementReason::Evicted,
        generation: 7,
        age: publication_age,
    };
    let operation_state = OperationState::Retired {
        reason: RetirementReason::Expired,
        generation: 9,
        operation_key_digest: operation_digest,
        intent_digest: [0x5a; 32],
        age: operation_age,
    };
    let mut publication_record = vec![CURRENT_PUBLICATION_RECORD_VERSION];
    publication_record.extend_from_slice(&publication_state.encode());
    let mut operation_record = vec![CURRENT_OPERATION_RECORD_VERSION];
    operation_record.extend_from_slice(&operation_state.encode());

    let database = Database::create(&path).expect("create retirement audit database");
    let write = database.begin_write().expect("retirement audit write");
    write
        .open_table(super::super::BLOB_PUBLICATIONS)
        .expect("publications")
        .insert(
            transfer.as_bytes().as_slice(),
            publication_record.as_slice(),
        )
        .expect("retired publication");
    write
        .open_table(super::super::BLOB_BYTES)
        .expect("source bytes");
    write
        .open_table(super::super::BLOB_OPERATIONS)
        .expect("operations")
        .insert(operation_key.as_slice(), operation_record.as_slice())
        .expect("retired operation");
    for table in [
        BLOB_VARIANT_REFERENCES,
        BLOB_LINEAGE_FENCES,
        BLOB_REPLAY_FENCES,
        BLOB_OPERATION_OWNERS,
        BLOB_DELIVERY_OWNERS,
        BLOB_RETENTION_DEADLINES,
        BLOB_RETIREMENT_RESOLVERS,
    ] {
        write.open_table(table).expect("lifecycle table");
    }
    write
        .open_table(BLOB_REPLAY_FENCES)
        .expect("replays")
        .insert(replay_key.as_slice(), replay_value.as_slice())
        .expect("permanent replay fence");
    initialize_maintenance_cursors(&write).expect("maintenance cursors");
    let publication_deadline = CustodySample {
        clock_id,
        tick_ms: 250,
    };
    let operation_deadline = CustodySample {
        clock_id,
        tick_ms: 275,
    };
    {
        let mut deadlines = write
            .open_table(BLOB_RETENTION_DEADLINES)
            .expect("retention deadlines");
        deadlines
            .insert(
                retention_deadline_key(
                    publication_deadline,
                    RetentionDeadlineOwner::Publication(transfer),
                )
                .as_slice(),
                &[][..],
            )
            .expect("publication deadline");
        deadlines
            .insert(
                retention_deadline_key(
                    operation_deadline,
                    RetentionDeadlineOwner::Operation(operation_digest),
                )
                .as_slice(),
                &[][..],
            )
            .expect("operation deadline");
    }
    {
        let mut resolvers = write
            .open_table(BLOB_RETIREMENT_RESOLVERS)
            .expect("retirement resolvers");
        resolvers
            .insert(
                retirement_resolver_key(RetentionDeadlineOwner::Publication(transfer)).as_slice(),
                &[][..],
            )
            .expect("publication resolver");
        resolvers
            .insert(
                retirement_resolver_key(RetentionDeadlineOwner::Operation(operation_digest))
                    .as_slice(),
                operation_key.as_slice(),
            )
            .expect("operation resolver");
    }
    {
        let mut metadata = write
            .open_table(BLOB_LIFECYCLE_METADATA)
            .expect("lifecycle metadata");
        for (field, value) in [
            (
                BLOB_LIFECYCLE_SCHEMA_VERSION_FIELD,
                BLOB_LIFECYCLE_SCHEMA_VERSION,
            ),
            (BLOB_LINEAGE_ROWS, 0),
            (BLOB_LINEAGE_BYTES, 0),
            (BLOB_REPLAY_ROWS, 1),
            (BLOB_REPLAY_BYTES, replay_bytes),
            (BLOB_PUBLICATION_ROWS, 1),
            (BLOB_REFERENCE_ROWS, 0),
            (BLOB_OPERATION_OWNER_ROWS, 0),
            (BLOB_DELIVERY_OWNER_ROWS, 0),
            (BLOB_DEADLINE_ROWS, 2),
            (BLOB_TTL_DEADLINE_ROWS, 0),
            (BLOB_RETIREMENT_RESOLVER_ROWS, 2),
            (BLOB_RETIRED_PUBLICATION_ROWS, 1),
            (BLOB_RETIRED_OPERATION_ROWS, 1),
            (BLOB_NEXT_RETIREMENT_GENERATION, 11),
        ] {
            metadata.insert(field, value).expect("metadata field");
        }
    }

    let expected = reconstruct_expected_image(
        &write
            .open_table(super::super::BLOB_PUBLICATIONS)
            .expect("publications"),
        &write
            .open_table(super::super::BLOB_BYTES)
            .expect("source bytes"),
        &write
            .open_table(super::super::BLOB_OPERATIONS)
            .expect("operations"),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        [0x73; 32],
        LifecycleSchemaState::Current,
        None,
        true,
    )
    .expect("reconstruct retired authority");
    assert_eq!(expected.usage.retired_publication_rows, 1);
    assert_eq!(expected.usage.retired_operation_rows, 1);
    assert_eq!(expected.usage.deadline_rows, 2);
    assert_eq!(expected.usage.next_retirement_generation, 9);
    let audited = audit_retired_test_image(&write, &expected).expect("audit retired authority");
    assert_eq!(audited.next_retirement_generation, 11);
    assert_eq!(audited.replay_rows, 1);
    assert_eq!(audited.replay_bytes, replay_bytes);

    write
        .open_table(BLOB_LIFECYCLE_METADATA)
        .expect("metadata")
        .insert(BLOB_NEXT_RETIREMENT_GENERATION, 8)
        .expect("lower generation high-water");
    assert!(audit_retired_test_image(&write, &expected).is_err());
    write
        .open_table(BLOB_LIFECYCLE_METADATA)
        .expect("metadata")
        .insert(BLOB_NEXT_RETIREMENT_GENERATION, 11)
        .expect("restore generation high-water");

    let publication_deadline_key = retention_deadline_key(
        publication_deadline,
        RetentionDeadlineOwner::Publication(transfer),
    );
    write
        .open_table(BLOB_RETENTION_DEADLINES)
        .expect("deadlines")
        .remove(publication_deadline_key.as_slice())
        .expect("remove deadline");
    assert!(audit_retired_test_image(&write, &expected).is_err());
    write
        .open_table(BLOB_RETENTION_DEADLINES)
        .expect("deadlines")
        .insert(publication_deadline_key.as_slice(), &[][..])
        .expect("restore deadline");

    let publication_resolver_key =
        retirement_resolver_key(RetentionDeadlineOwner::Publication(transfer));
    write
        .open_table(BLOB_RETIREMENT_RESOLVERS)
        .expect("retirement resolvers")
        .remove(publication_resolver_key.as_slice())
        .expect("remove publication resolver");
    assert!(
        audit_retired_test_image(&write, &expected).is_err(),
        "every retired record must remain exactly discoverable"
    );
    write
        .open_table(BLOB_RETIREMENT_RESOLVERS)
        .expect("retirement resolvers")
        .insert(publication_resolver_key.as_slice(), &[][..])
        .expect("restore publication resolver");
    write.commit().expect("commit retirement authority");
    drop(database);

    let database = Database::open(&path).expect("reopen retirement audit database");
    let read = database.begin_read().expect("retirement audit read");
    let expected = reconstruct_expected_image(
        &read
            .open_table(super::super::BLOB_PUBLICATIONS)
            .expect("publications"),
        &read
            .open_table(super::super::BLOB_BYTES)
            .expect("source bytes"),
        &read
            .open_table(super::super::BLOB_OPERATIONS)
            .expect("operations"),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        [0x73; 32],
        LifecycleSchemaState::Current,
        None,
        true,
    )
    .expect("reconstruct reopened retired authority");
    assert_eq!(expected.usage.deadline_rows, 2);
    audit_current_rows(
        &read.open_table(BLOB_LIFECYCLE_METADATA).expect("metadata"),
        &read
            .open_table(BLOB_VARIANT_REFERENCES)
            .expect("references"),
        &read.open_table(BLOB_LINEAGE_FENCES).expect("lineages"),
        &read.open_table(BLOB_REPLAY_FENCES).expect("replays"),
        &read.open_table(BLOB_MAINTENANCE_CURSORS).expect("cursors"),
        &read.open_table(BLOB_OPERATION_OWNERS).expect("owners"),
        &read
            .open_table(BLOB_DELIVERY_OWNERS)
            .expect("delivery owners"),
        &read
            .open_table(BLOB_RETENTION_DEADLINES)
            .expect("deadlines"),
        Some(
            table_map(&read.open_table(BLOB_TTL_DEADLINES).expect("TTL deadlines"))
                .expect("collect TTL deadlines"),
        ),
        Some(
            collect_retirement_resolvers(
                &read
                    .open_table(BLOB_RETIREMENT_RESOLVERS)
                    .expect("retirement resolvers"),
            )
            .expect("collect retirement resolvers"),
        ),
        &expected,
        [0x73; 32],
        BLOB_LIFECYCLE_SCHEMA_VERSION,
    )
    .expect("audit reopened retired authority");
    drop(read);
    drop(database);
    std::fs::remove_file(path).expect("remove retirement audit database");
}

#[test]
fn blob_maintenance_class_order_keys_reverse_mapping_and_wraparound_are_stable() {
    use BlobMaintenanceClass::{
        ExpiredPublicationsAndPendingSources, ExpiredRetirementRecords, InvalidPendingWork,
        ManifestBackedPhysicalDeletion, UnreferencedCompletedVariants,
        UnreferencedLocalImportStaging,
    };

    assert_eq!(
        BlobMaintenanceClass::ALL,
        [
            ExpiredPublicationsAndPendingSources,
            InvalidPendingWork,
            UnreferencedLocalImportStaging,
            UnreferencedCompletedVariants,
            ExpiredRetirementRecords,
            ManifestBackedPhysicalDeletion,
        ]
    );
    for (class, key, next) in [
        (ExpiredPublicationsAndPendingSources, 1, InvalidPendingWork),
        (InvalidPendingWork, 2, UnreferencedLocalImportStaging),
        (
            UnreferencedLocalImportStaging,
            3,
            UnreferencedCompletedVariants,
        ),
        (UnreferencedCompletedVariants, 4, ExpiredRetirementRecords),
        (ExpiredRetirementRecords, 5, ManifestBackedPhysicalDeletion),
        (
            ManifestBackedPhysicalDeletion,
            6,
            ExpiredPublicationsAndPendingSources,
        ),
    ] {
        assert_eq!(class.cursor_key(), key);
        assert_eq!(BlobMaintenanceClass::from_cursor_key(key), Some(class));
        assert_eq!(class.next(), next);
    }
    assert_eq!(BlobMaintenanceClass::from_cursor_key(0), None);
    assert_eq!(BlobMaintenanceClass::from_cursor_key(7), None);
    assert_eq!(BlobMaintenanceClass::from_cursor_key(u8::MAX), None);
}

#[test]
fn blob_manifest_deletion_cursor_accepts_canonical_work_and_resume_positions() {
    let class = BlobMaintenanceClass::ManifestBackedPhysicalDeletion;
    let mut manifest = [0x11; 33];
    manifest[0] = MAINTENANCE_DELETION_MANIFEST_TAG;
    let mut chunk = [0x22; 41];
    chunk[0] = MAINTENANCE_DELETION_CHUNK_TAG;
    let mut manifest_resume = manifest;
    manifest_resume[0] = MAINTENANCE_DELETION_MANIFEST_RESUME_TAG;
    let mut chunk_resume = chunk;
    chunk_resume[0] = MAINTENANCE_DELETION_CHUNK_RESUME_TAG;

    assert_eq!(
        decode_class_cursor(class, &encode_class_cursor(Some(&manifest)))
            .expect("canonical manifest cursor"),
        Some(manifest.to_vec())
    );
    assert_eq!(
        decode_class_cursor(class, &encode_class_cursor(Some(&chunk)))
            .expect("canonical chunk cursor"),
        Some(chunk.to_vec())
    );
    assert!(validate_class_position(class, &manifest_resume).is_ok());
    assert!(validate_class_position(class, &chunk_resume).is_ok());

    manifest[0] = MAINTENANCE_DELETION_CHUNK_TAG;
    chunk[0] = MAINTENANCE_DELETION_MANIFEST_TAG;
    assert!(validate_class_position(class, &manifest).is_err());
    assert!(validate_class_position(class, &chunk).is_err());
    assert!(validate_class_position(class, &[MAINTENANCE_DELETION_MANIFEST_TAG; 32]).is_err());
    assert!(validate_class_position(class, &[MAINTENANCE_DELETION_CHUNK_TAG; 40]).is_err());
}

#[test]
fn blob_lifecycle_v5_shape_distinguishes_v4_and_current_without_losing_history() {
    let v4 = lifecycle_v4_table_names()
        .into_iter()
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    let v5 = lifecycle_table_names()
        .into_iter()
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();

    assert_eq!(PREVIOUS_BLOB_LIFECYCLE_SCHEMA_VERSION, 4);
    assert_eq!(BLOB_LIFECYCLE_SCHEMA_VERSION, 5);
    assert_eq!(BLOB_LIFECYCLE_V4_METADATA_FIELDS.len(), 14);
    assert!(BLOB_LIFECYCLE_METADATA_FIELDS.contains(&BLOB_TTL_DEADLINE_ROWS));
    assert!(v5.contains(BLOB_TTL_DEADLINES.name()));
    assert!(v5.contains(BLOB_TTL_EXPIRY_CURSORS.name()));
    assert!(!v4.contains(BLOB_TTL_DEADLINES.name()));
    assert!(!v4.contains(BLOB_TTL_EXPIRY_CURSORS.name()));
}

mod blob_lifecycle_budget {
    use super::*;

    #[test]
    fn blob_maintenance_budget_requires_each_nonzero_bound() {
        assert_eq!(
            BlobMaintenanceBudget::new(5, 6, 7).expect("nonzero budget"),
            BlobMaintenanceBudget {
                rows: 5,
                files: 6,
                bytes: 7,
            }
        );
        assert!(BlobMaintenanceBudget::new(0, 1, 1).is_err());
        assert!(BlobMaintenanceBudget::new(1, 0, 1).is_err());
        assert!(BlobMaintenanceBudget::new(1, 1, 0).is_err());
    }
}
