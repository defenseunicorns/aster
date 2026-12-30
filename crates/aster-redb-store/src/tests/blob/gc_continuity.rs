use super::*;

#[test]
fn blob_gc_oldest_pending_age_is_conservative_across_clock_domain_loss() {
    // Break caught: loss of monotonic-domain continuity must preserve the
    // accumulated lower bound and mark it conservative, never synthesize
    // elapsed wall-clock time.
    let root = BlobTestRoot::new("gc-status-age-domain-loss");
    let services = blob_services(0xb5);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("GC age status store");
    let variant = install_unreferenced_variant(&store, &services, b"pending deletion age", 1, true);
    store
        .test_admit_blob_deletion_manifest(variant)
        .expect("admit deletion-age manifest");
    let first = CustodySample {
        clock_id: [0x31; 16],
        tick_ms: 10,
    };
    let write = store.database.begin_write().expect("age fixture write");
    let continuity = deletion::observe_blob_deletion_continuity_write(&write, first)
        .expect("initial deletion continuity");
    deletion::set_blob_deletion_age_for_test(
        &write,
        variant,
        deletion::BlobDeletionAge {
            cumulative_age_ms: 7,
            checkpoint: Some(first),
            continuity_generation: continuity.generation,
            continuity_lost: false,
        },
        Some(continuity),
    )
    .expect("set deletion age");
    write.commit().expect("commit deletion age");

    let same = store
        .blob_gc_status(Some(CustodySample {
            clock_id: first.clock_id,
            tick_ms: 43,
        }))
        .expect("same-domain deletion age");
    assert_eq!(same.oldest_pending_age_ms, Some(40));
    assert!(!same.oldest_pending_age_is_lower_bound);
    let lost = store
        .blob_gc_status(Some(CustodySample {
            clock_id: [0x32; 16],
            tick_ms: 9_999_999,
        }))
        .expect("lost-domain deletion age");
    assert_eq!(lost.oldest_pending_age_ms, Some(7));
    assert!(lost.oldest_pending_age_is_lower_bound);
}

#[test]
fn blob_gc_oldest_pending_age_flag_covers_any_lower_bound_manifest() {
    // Break caught: the aggregate flag describes the whole pending set,
    // not only the manifest with the numerically greatest age.
    let root = BlobTestRoot::new("gc-status-age-aggregate-lower-bound");
    let services = blob_services(0xb9);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("aggregate age status store");
    let exact = install_unreferenced_variant(&store, &services, b"older exact age", 1, true);
    let lower =
        install_unreferenced_variant(&store, &services, b"younger lower-bound age", 1, true);
    store
        .test_admit_blob_deletion_manifest(exact)
        .expect("admit exact age manifest");
    store
        .test_admit_blob_deletion_manifest(lower)
        .expect("admit lower-bound age manifest");
    let sample = CustodySample {
        clock_id: [0x41; 16],
        tick_ms: 10,
    };
    let write = store.database.begin_write().expect("aggregate age write");
    let continuity = deletion::observe_blob_deletion_continuity_write(&write, sample)
        .expect("aggregate age continuity");
    deletion::set_blob_deletion_age_for_test(
        &write,
        exact,
        deletion::BlobDeletionAge {
            cumulative_age_ms: 100,
            checkpoint: Some(sample),
            continuity_generation: continuity.generation,
            continuity_lost: false,
        },
        Some(continuity),
    )
    .expect("set exact age");
    deletion::set_blob_deletion_age_for_test(
        &write,
        lower,
        deletion::BlobDeletionAge {
            cumulative_age_ms: 10,
            checkpoint: Some(sample),
            continuity_generation: continuity.generation,
            continuity_lost: true,
        },
        Some(continuity),
    )
    .expect("set lower-bound age");
    write.commit().expect("commit aggregate ages");

    let status = store
        .blob_gc_status(Some(sample))
        .expect("aggregate status");
    assert_eq!(status.oldest_pending_age_ms, Some(100));
    assert!(status.oldest_pending_age_is_lower_bound);
}

#[test]
fn blob_gc_maintenance_durably_reanchors_pending_ages_within_budget() {
    // Break caught: a clock-domain change must checkpoint every pending
    // manifest's known old-domain elapsed time before the old anchor is
    // retired, then accumulate only trusted new-domain elapsed time.
    let root = BlobTestRoot::new("gc-age-production-reanchor");
    let services = blob_services(0xba);
    let mut store =
        Store::open_for_mission(&root.database, services.authority).expect("age reanchor store");
    let variants = [
        install_unreferenced_variant(&store, &services, b"age reanchor one", 1, true),
        install_unreferenced_variant(&store, &services, b"age reanchor two", 1, true),
        install_unreferenced_variant(&store, &services, b"age reanchor three", 1, true),
    ];
    for variant in variants {
        store
            .test_admit_blob_deletion_manifest(variant)
            .expect("admit age reanchor manifest");
    }
    let old_start = CustodySample {
        clock_id: [0x51; 16],
        tick_ms: 10,
    };
    let write = store.database.begin_write().expect("age reanchor fixture");
    let continuity = deletion::observe_blob_deletion_continuity_write(&write, old_start)
        .expect("initial age continuity");
    for variant in variants {
        deletion::set_blob_deletion_age_for_test(
            &write,
            variant,
            deletion::BlobDeletionAge {
                cumulative_age_ms: 7,
                checkpoint: Some(old_start),
                continuity_generation: continuity.generation,
                continuity_lost: false,
            },
            Some(continuity),
        )
        .expect("set initial manifest age");
    }
    write.commit().expect("commit initial ages");

    let old_high_water = CustodySample {
        clock_id: old_start.clock_id,
        tick_ms: 50,
    };
    store
        .run_blob_maintenance_turn_with_sample(
            BlobMaintenanceBudget::new(1, 1, 1).expect("continuity-only budget"),
            Some(old_high_water),
        )
        .expect("persist old high water");
    let new_anchor = CustodySample {
        clock_id: [0x52; 16],
        tick_ms: 5,
    };
    for index in 0..variants.len() {
        let progress = store
            .run_blob_maintenance_turn_with_sample(
                BlobMaintenanceBudget::new(1, 1, 2 * 1024 * 1024).expect("one-manifest age budget"),
                Some(new_anchor),
            )
            .expect("bounded age reanchor unit");
        assert_eq!(progress.rows_examined, 1);
        assert_eq!(progress.files_examined, 0);
        assert!(progress.bytes_examined <= 2 * 1024 * 1024);
        if index == 0 {
            drop(store);
            store = Store::open_for_mission(&root.database, services.authority)
                .expect("reopen valid mid-transition age checkpoint");
        }
    }
    for variant in variants {
        let manifest = deletion_manifest_for_test(&store, variant);
        assert_eq!(manifest.age.cumulative_age_ms, 47);
        assert_eq!(manifest.age.checkpoint, Some(new_anchor));
        assert!(manifest.age.continuity_lost);
    }

    let new_high_water = CustodySample {
        clock_id: new_anchor.clock_id,
        tick_ms: 25,
    };
    store
        .run_blob_maintenance_turn_with_sample(
            BlobMaintenanceBudget::new(1, 1, 1).expect("new continuity budget"),
            Some(new_high_water),
        )
        .expect("advance new-domain high water");
    let before_restart = store
        .blob_gc_status(Some(new_high_water))
        .expect("age before restart");
    assert_eq!(before_restart.oldest_pending_age_ms, Some(67));
    assert!(before_restart.oldest_pending_age_is_lower_bound);
    drop(store);

    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen age reanchor store");
    let after_restart = reopened
        .blob_gc_status(Some(new_high_water))
        .expect("age after restart");
    assert_eq!(after_restart.oldest_pending_age_ms, Some(67));
    assert!(after_restart.oldest_pending_age_is_lower_bound);
}

#[test]
fn blob_gc_recurring_clock_domain_churn_makes_bounded_restart_progress() {
    // Break caught: startup-style one-page turns supplied only by later
    // clock domains must keep draining frozen age transitions. Manifests
    // admitted after D and E appear start at zero, never join historical
    // A/B/C work, and survive reopen without requiring C to reappear.
    let root = BlobTestRoot::new("gc-age-recurring-domain-churn");
    let services = blob_services(0xca);
    let mut store =
        Store::open_for_mission(&root.database, services.authority).expect("domain-churn store");
    let old_variants = [
        install_unreferenced_variant(&store, &services, b"nested old one", 1, true),
        install_unreferenced_variant(&store, &services, b"nested old two", 1, true),
        install_unreferenced_variant(&store, &services, b"nested old three", 1, true),
        install_unreferenced_variant(&store, &services, b"nested old four", 1, true),
        install_unreferenced_variant(&store, &services, b"nested old five", 1, true),
    ];
    for variant in old_variants {
        store
            .test_admit_blob_deletion_manifest(variant)
            .expect("admit nested old manifest");
    }
    let a_start = CustodySample {
        clock_id: [0xa1; 16],
        tick_ms: 10,
    };
    let write = store.database.begin_write().expect("nested age fixture");
    let continuity = deletion::observe_blob_deletion_continuity_write(&write, a_start)
        .expect("anchor A continuity");
    for variant in old_variants {
        deletion::set_blob_deletion_age_for_test(
            &write,
            variant,
            deletion::BlobDeletionAge {
                cumulative_age_ms: 7,
                checkpoint: Some(a_start),
                continuity_generation: continuity.generation,
                continuity_lost: false,
            },
            Some(continuity),
        )
        .expect("set A-domain old age");
    }
    write.commit().expect("commit nested fixture");

    let a_high = CustodySample {
        clock_id: a_start.clock_id,
        tick_ms: 50,
    };
    store
        .run_blob_maintenance_turn_with_sample(maintenance_budget(1), Some(a_high))
        .expect("persist A high water");
    let b_anchor = CustodySample {
        clock_id: [0xb2; 16],
        tick_ms: 5,
    };
    let first_b_page = store
        .run_blob_maintenance_turn_with_sample(maintenance_budget(1), Some(b_anchor))
        .expect("start bounded A to B transition");
    assert_eq!(first_b_page.rows_examined, 1);
    assert!(first_b_page.class_has_more_work);
    let b_high = CustodySample {
        clock_id: b_anchor.clock_id,
        tick_ms: 100,
    };
    store
        .run_blob_maintenance_turn_with_sample(
            BlobMaintenanceBudget::new(1, 1, 1).expect("continuity-only budget"),
            Some(b_high),
        )
        .expect("advance B high water without finishing transition");
    drop(store);

    store = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen active A to B transition");
    let c_anchor = CustodySample {
        clock_id: [0xc3; 16],
        tick_ms: 7,
    };
    store
        .run_blob_maintenance_turn_with_sample(
            BlobMaintenanceBudget::new(1, 1, 1).expect("nested-domain observation budget"),
            Some(c_anchor),
        )
        .expect("persist C while A to B remains active");

    let new_variant = install_unreferenced_variant(&store, &services, b"admitted after C", 1, true);
    match store
        .admit_one_capacity_manifest(None, 16, 2 * 1024 * 1024, Some(c_anchor))
        .expect("production capacity admission after C")
    {
        BlobCapacityAdmissionStep::Admitted { .. } => {}
        _ => panic!("C-domain capacity admission must select its only import"),
    }
    let admitted = deletion_manifest_for_test(&store, new_variant);
    assert_eq!(admitted.age.cumulative_age_ms, 0);
    assert_eq!(admitted.age.checkpoint, Some(c_anchor));

    let c_high = CustodySample {
        clock_id: c_anchor.clock_id,
        tick_ms: 27,
    };
    store
        .run_blob_maintenance_turn_with_sample(
            BlobMaintenanceBudget::new(1, 1, 1).expect("C high-water budget"),
            Some(c_high),
        )
        .expect("advance frozen C high water");

    let d_anchor = CustodySample {
        clock_id: [0xd4; 16],
        tick_ms: 3,
    };
    let bounded = store
        .run_blob_maintenance_turn_with_sample(maintenance_budget(1), Some(d_anchor))
        .expect("D must continue the frozen transition without C returning");
    assert_eq!(bounded.rows_examined, 1);
    assert!(bounded.bytes_examined <= maintenance_budget(1).bytes);
    assert!(bounded.class_has_more_work);
    drop(store);
    store = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen after first D startup page");

    let d_variant = install_unreferenced_variant(&store, &services, b"admitted after D", 1, true);
    match store
        .admit_one_capacity_manifest(None, 16, 2 * 1024 * 1024, Some(d_anchor))
        .expect("production capacity admission after D")
    {
        BlobCapacityAdmissionStep::Admitted { .. } => {}
        _ => panic!("D-domain capacity admission must select its only import"),
    }
    let d_admitted = deletion_manifest_for_test(&store, d_variant);
    assert_eq!(d_admitted.age.cumulative_age_ms, 0);
    assert_eq!(d_admitted.age.checkpoint, None);

    let bounded = store
        .run_blob_maintenance_turn_with_sample(maintenance_budget(1), Some(d_anchor))
        .expect("recurring D must keep draining frozen work after admission");
    assert_eq!(bounded.rows_examined, 1);
    assert!(bounded.bytes_examined <= maintenance_budget(1).bytes);
    assert!(bounded.class_has_more_work);
    drop(store);
    store = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen after recurring D startup page");

    let e_anchor = CustodySample {
        clock_id: [0xe5; 16],
        tick_ms: 11,
    };
    let bounded = store
        .run_blob_maintenance_turn_with_sample(maintenance_budget(1), Some(e_anchor))
        .expect("E must continue frozen work while D is queued");
    assert_eq!(bounded.rows_examined, 1);
    assert!(bounded.bytes_examined <= maintenance_budget(1).bytes);
    assert!(bounded.class_has_more_work);
    drop(store);
    store = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen after first E startup page");

    let e_variant = install_unreferenced_variant(&store, &services, b"admitted after E", 1, true);
    match store
        .admit_one_capacity_manifest(None, 16, 2 * 1024 * 1024, Some(e_anchor))
        .expect("production capacity admission during unrepresentable E churn")
    {
        BlobCapacityAdmissionStep::Admitted { .. } => {}
        _ => panic!("E-domain capacity admission must select its only import"),
    }
    let e_admitted = deletion_manifest_for_test(&store, e_variant);
    assert_eq!(e_admitted.age.cumulative_age_ms, 0);
    assert_eq!(e_admitted.age.checkpoint, None);

    let mut completed = false;
    for turn in 0..64 {
        let progress = store
            .run_blob_maintenance_turn_with_sample(maintenance_budget(1), Some(e_anchor))
            .expect("recurring E must complete queued work one bounded row at a time");
        assert!(progress.rows_examined <= 1);
        assert!(progress.bytes_examined <= maintenance_budget(1).bytes);
        if progress.rows_examined != 0 && !progress.class_has_more_work {
            completed = true;
            break;
        }
        drop(store);
        store =
            Store::open_for_mission(&root.database, services.authority).unwrap_or_else(|error| {
                panic!("reopen between startup-style E pages at turn {turn}: {error:?}")
            });
    }
    assert!(
        completed,
        "recurring later-domain turns must complete every fixed membership"
    );

    let new_after = deletion_manifest_for_test(&store, new_variant);
    assert_eq!(new_after.age.cumulative_age_ms, 20);
    assert_eq!(new_after.age.checkpoint, Some(e_anchor));
    for variant in old_variants {
        let old = deletion_manifest_for_test(&store, variant);
        assert_eq!(old.age.cumulative_age_ms, 162);
        assert_eq!(old.age.checkpoint, Some(e_anchor));
        assert!(old.age.continuity_lost);
    }
    let d_after = deletion_manifest_for_test(&store, d_variant);
    assert_eq!(d_after.age.cumulative_age_ms, 0);
    assert_eq!(d_after.age.checkpoint, Some(e_anchor));
    let e_after = deletion_manifest_for_test(&store, e_variant);
    assert_eq!(e_after.age.cumulative_age_ms, 0);
    assert_eq!(e_after.age.checkpoint, Some(e_anchor));
    assert!(e_after.age.continuity_lost);

    let e_high = CustodySample {
        clock_id: e_anchor.clock_id,
        tick_ms: 31,
    };
    let read = store.database.begin_read().expect("read final nested ages");
    let projected_c = deletion::project_blob_deletion_age_read(&read, new_after.age, Some(e_high))
        .expect("project C-admitted age after E");
    assert_eq!(projected_c.cumulative_age_ms, 40);
    for variant in old_variants {
        let projected_old = deletion::project_blob_deletion_age_read(
            &read,
            deletion_manifest_for_test(&store, variant).age,
            Some(e_high),
        )
        .expect("project old nested age");
        assert_eq!(projected_old.cumulative_age_ms, 182);
    }
    let projected_d = deletion::project_blob_deletion_age_read(&read, d_after.age, Some(e_high))
        .expect("project D-admitted age after E");
    assert_eq!(projected_d.cumulative_age_ms, 20);
    let projected_e = deletion::project_blob_deletion_age_read(&read, e_after.age, Some(e_high))
        .expect("project E-admitted age after E");
    assert_eq!(projected_e.cumulative_age_ms, 20);
    drop(read);
    drop(store);

    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen after arbitrary-domain continuity completion");
    let after_restart = reopened
        .blob_gc_status(Some(e_high))
        .expect("audit completed arbitrary-domain continuity");
    assert_eq!(after_restart.oldest_pending_age_ms, Some(182));
    assert!(after_restart.oldest_pending_age_is_lower_bound);
}

#[test]
fn blob_gc_reopen_rejects_inconsistent_continuity_transition_membership() {
    // Break caught: a structurally valid v2 record is still corrupt when
    // its durable remaining membership or cursor disagrees with manifests.
    for (index, label) in [
        "remaining-overstated",
        "remaining-understated",
        "cursor-skips-old-row",
        "cursor-orders-after-old-row",
    ]
    .into_iter()
    .enumerate()
    {
        let root = BlobTestRoot::new(&format!("gc-transition-audit-{label}"));
        let services = blob_services(0xc4 + u8::try_from(index).expect("case index"));
        let store = Store::open_for_mission(&root.database, services.authority)
            .expect("transition audit store");
        let mut variants = [
            install_unreferenced_variant(&store, &services, &[0x71, index as u8], 1, true),
            install_unreferenced_variant(&store, &services, &[0x81, index as u8], 1, true),
        ];
        variants.sort_unstable();
        for variant in variants {
            store
                .test_admit_blob_deletion_manifest(variant)
                .expect("admit transition audit manifest");
        }
        let previous_sample = CustodySample {
            clock_id: [0x61; 16],
            tick_ms: 50,
        };
        let previous = deletion::BlobDeletionContinuity {
            generation: 1,
            last_sample: previous_sample,
        };
        let anchor = CustodySample {
            clock_id: [0x62; 16],
            tick_ms: 5,
        };
        let current = deletion::BlobDeletionContinuity {
            generation: 2,
            last_sample: anchor,
        };
        let write = store.database.begin_write().expect("transition fixture");
        for variant in variants {
            deletion::set_blob_deletion_age_for_test(
                &write,
                variant,
                deletion::BlobDeletionAge {
                    cumulative_age_ms: 10,
                    checkpoint: Some(previous_sample),
                    continuity_generation: previous.generation,
                    continuity_lost: false,
                },
                Some(previous),
            )
            .expect("set previous-generation age");
        }
        if label == "cursor-orders-after-old-row" {
            deletion::set_blob_deletion_age_for_test(
                &write,
                variants[1],
                deletion::BlobDeletionAge {
                    cumulative_age_ms: 10,
                    checkpoint: Some(anchor),
                    continuity_generation: current.generation,
                    continuity_lost: true,
                },
                Some(previous),
            )
            .expect("set checkpointed later row");
        }
        let (after, remaining) = match label {
            "remaining-overstated" => (None, 3),
            "remaining-understated" => (None, 1),
            "cursor-skips-old-row" => (Some(variants[0]), 2),
            "cursor-orders-after-old-row" => (Some(variants[1]), 1),
            _ => unreachable!(),
        };
        deletion::set_blob_deletion_continuity_transition_for_test(
            &write, previous, current, anchor, after, remaining,
        )
        .expect("write well-formed inconsistent transition");
        write.commit().expect("commit transition corruption");
        let read = store.database.begin_read().expect("full audit read");
        let audit_error =
            deletion::inspect_blob_deletion_read(&read, Some(store.blob_depot_owner_binding))
                .expect_err("full audit must reject inconsistent transition");
        assert_blob_schema_invariant(&audit_error);
        drop(read);
        drop(store);

        let error = match Store::open_for_mission(&root.database, services.authority) {
            Ok(_) => panic!("reopen must reject {label}"),
            Err(error) => error,
        };
        assert_blob_schema_invariant(&error);
    }
}

#[test]
fn blob_gc_reopen_rejects_inexact_deferred_continuity_membership() {
    // Break caught: the bounded v4 state must audit the exact set of
    // unanchored rows excluded from frozen active and queued transitions.
    for (index, durable_deferred) in [0u64, 2].into_iter().enumerate() {
        let root = BlobTestRoot::new(&format!("gc-deferred-audit-{durable_deferred}"));
        let services = blob_services(0xce + u8::try_from(index).expect("case index"));
        let store = Store::open_for_mission(&root.database, services.authority)
            .expect("deferred audit store");
        let variant = install_unreferenced_variant(
            &store,
            &services,
            &[0x91, u8::try_from(index).expect("fixture byte")],
            1,
            true,
        );
        store
            .test_admit_blob_deletion_manifest(variant)
            .expect("admit deferred audit manifest");
        let authority = deletion::BlobDeletionContinuity {
            generation: 1,
            last_sample: CustodySample {
                clock_id: [0x91; 16],
                tick_ms: 10,
            },
        };
        let write = store
            .database
            .begin_write()
            .expect("deferred audit fixture");
        deletion::set_blob_deletion_age_for_test(
            &write,
            variant,
            deletion::BlobDeletionAge {
                cumulative_age_ms: 0,
                checkpoint: None,
                continuity_generation: authority.generation,
                continuity_lost: true,
            },
            Some(authority),
        )
        .expect("set deferred manifest age");
        deletion::set_blob_deletion_deferred_count_for_test(&write, durable_deferred)
            .expect("corrupt deferred count");
        write.commit().expect("commit deferred corruption");

        let read = store
            .database
            .begin_read()
            .expect("deferred full audit read");
        let audit_error =
            deletion::inspect_blob_deletion_read(&read, Some(store.blob_depot_owner_binding))
                .expect_err("full audit must reject inexact deferred membership");
        assert_blob_schema_invariant(&audit_error);
        drop(read);
        drop(store);

        let error = match Store::open_for_mission(&root.database, services.authority) {
            Ok(_) => panic!("reopen must reject deferred count {durable_deferred}"),
            Err(error) => error,
        };
        assert_blob_schema_invariant(&error);
    }
}

#[test]
fn blob_gc_reopen_rejects_nonzero_deferred_age() {
    // Break caught: an exact-counted v4 deferred row is newly admitted at
    // age zero. Corrupt cumulative age must fail every full audit before
    // status can expose the fabricated lower bound.
    for (index, cumulative_age_ms) in [1u64, u64::MAX].into_iter().enumerate() {
        let root = BlobTestRoot::new(&format!("gc-deferred-age-canonical-{cumulative_age_ms}"));
        let services = blob_services(0xd8 + u8::try_from(index).expect("case index"));
        let store = Store::open_for_mission(&root.database, services.authority)
            .expect("deferred age canonicality store");
        let variant = install_unreferenced_variant(
            &store,
            &services,
            &[0xa1, u8::try_from(index).expect("fixture byte")],
            1,
            true,
        );
        store
            .test_admit_blob_deletion_manifest(variant)
            .expect("admit deferred age manifest");
        let authority = deletion::BlobDeletionContinuity {
            generation: 1,
            last_sample: CustodySample {
                clock_id: [0xa1; 16],
                tick_ms: 10,
            },
        };
        let write = store
            .database
            .begin_write()
            .expect("canonical deferred age fixture");
        deletion::set_blob_deletion_age_for_test(
            &write,
            variant,
            deletion::BlobDeletionAge {
                cumulative_age_ms: 0,
                checkpoint: None,
                continuity_generation: authority.generation,
                continuity_lost: true,
            },
            Some(authority),
        )
        .expect("set canonical deferred age");
        deletion::set_blob_deletion_deferred_count_for_test(&write, 1)
            .expect("set exact deferred membership");
        write.commit().expect("commit canonical deferred age");

        let canonical = store
            .blob_gc_status(None)
            .expect("canonical deferred age status");
        assert_eq!(canonical.oldest_pending_age_ms, Some(0));

        let write = store
            .database
            .begin_write()
            .expect("corrupt deferred cumulative age");
        deletion::corrupt_blob_deletion_cumulative_age_for_test(&write, variant, cumulative_age_ms)
            .expect("mutate only deferred cumulative age");
        write.commit().expect("commit deferred age corruption");

        let write = store
            .database
            .begin_write()
            .expect("writable deferred age audit");
        let write_error =
            deletion::audit_blob_deletion_write(&write, Some(store.blob_depot_owner_binding))
                .expect_err("writable audit must reject nonzero deferred age");
        assert_blob_schema_invariant(&write_error);
        drop(write);

        let read = store
            .database
            .begin_read()
            .expect("read deferred age audit");
        let read_error =
            deletion::inspect_blob_deletion_read(&read, Some(store.blob_depot_owner_binding))
                .expect_err("full read audit must reject nonzero deferred age");
        assert_blob_schema_invariant(&read_error);
        drop(read);

        let status_error = store
            .blob_gc_status(None)
            .expect_err("status must not expose nonzero deferred age");
        assert_blob_schema_invariant(&status_error);
        drop(store);

        let reopen_error = match Store::open_for_mission(&root.database, services.authority) {
            Ok(_) => panic!("reopen must reject deferred age {cumulative_age_ms}"),
            Err(error) => error,
        };
        assert_blob_schema_invariant(&reopen_error);
    }
}

#[test]
fn blob_gc_age_checkpoint_rejects_exhausted_inexact_transition() {
    // Break caught: an exhausted manifest range with a nonzero durable
    // remainder must fail closed, not report `has_more` forever.
    let root = BlobTestRoot::new("gc-transition-exhausted-range");
    let services = blob_services(0xc8);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("exhausted transition store");
    let variant = install_unreferenced_variant(&store, &services, b"one old age", 1, true);
    store
        .test_admit_blob_deletion_manifest(variant)
        .expect("admit exhausted transition manifest");
    let old_sample = CustodySample {
        clock_id: [0x71; 16],
        tick_ms: 10,
    };
    let previous = deletion::BlobDeletionContinuity {
        generation: 1,
        last_sample: old_sample,
    };
    let anchor = CustodySample {
        clock_id: [0x72; 16],
        tick_ms: 2,
    };
    let current = deletion::BlobDeletionContinuity {
        generation: 2,
        last_sample: anchor,
    };
    let write = store.database.begin_write().expect("exhausted fixture");
    deletion::set_blob_deletion_age_for_test(
        &write,
        variant,
        deletion::BlobDeletionAge {
            cumulative_age_ms: 1,
            checkpoint: Some(old_sample),
            continuity_generation: 1,
            continuity_lost: false,
        },
        Some(previous),
    )
    .expect("set exhausted old age");
    deletion::set_blob_deletion_continuity_transition_for_test(
        &write, previous, current, anchor, None, 2,
    )
    .expect("set inexact exhausted transition");
    let error = deletion::checkpoint_blob_deletion_ages_write(&write, anchor, 8, 8 * 1024 * 1024)
        .expect_err("exhausted inexact transition must fail closed");
    assert_blob_schema_invariant(&error);
}
