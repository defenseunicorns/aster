use super::*;

#[test]
fn regression_expired_native_profile5_pack_releases_capacity_for_next_publication() {
    let fixture = fixture(
        "expired-native-profile5-reclamation",
        0x73,
        BlobDepotLimits::new(1_000_000, 4, 1).expect("one-variant depot"),
    );
    let (request, _) = promote_profile5_fixture(&fixture, b"expired-native-profile5-reclamation");
    let budget = crate::blob::lifecycle::BlobMaintenanceBudget::new(4_096, 8, 32 * 1024 * 1024)
        .expect("maintenance budget");
    let expired = CustodySample {
        clock_id: [0x31; 16],
        tick_ms: 100_100,
    };

    for turn in 0..128 {
        fixture
            .store
            .run_blob_maintenance_turn_with_sample(budget, (turn == 0).then_some(expired))
            .expect("run expiry maintenance");
        fixture
            .store
            .run_blob_capacity_gc(budget, None)
            .expect("run physical maintenance");
    }

    assert!(matches!(
        fixture.store.blob_for_owner_with_policy(
            &fixture.store.control_policy_snapshot().expect("policy"),
            &request.owner,
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let replacement = remote_profile5_pack(
        &fixture,
        &fixture.other,
        b"replacement-after-expired-native-profile5-reclamation",
        0x62,
    );
    let (reservation, checkpoint, _) = fixture
        .store
        .reserve_received_profile5_upload_with_policy(
            &policy,
            &replacement.publication,
            &replacement.open,
        )
        .expect("expired native pack must release depot capacity");
    promote_received_profile5_pack(
        &fixture,
        &fixture.other,
        &policy,
        &reservation,
        checkpoint,
        &replacement,
    );
}

#[test]
fn regression_maximum_valid_operation_key_survives_blob_maintenance() {
    let fixture = fixture(
        "maximum-operation-key-maintenance",
        0x74,
        BlobDepotLimits::DEFAULT,
    );
    promote_profile5_fixture(&fixture, &[b'x'; 256]);
    let budget = crate::blob::lifecycle::BlobMaintenanceBudget::new(4_096, 8, 32 * 1024 * 1024)
        .expect("maintenance budget");

    for turn in 0..64 {
        fixture
            .store
            .run_blob_maintenance_turn(budget)
            .unwrap_or_else(|error| {
                panic!("valid 256-byte operation key failed maintenance turn {turn}: {error}")
            });
    }
}
#[test]
fn maintenance_accepts_unpublished_completed_pack() {
    let fixture = fixture(
        "review-pending-pack-maintenance",
        0x75,
        BlobDepotLimits::DEFAULT,
    );
    let policy = fixture.store.control_policy_snapshot().unwrap();
    let request = request(&fixture, b"review/pending-pack", 4096);
    let (reservation, initial, open) = reserve_profile5(&fixture, &request);
    let _completed = complete_profile5_pack(&fixture, &policy, &reservation, initial, &open, 0x55);
    let budget =
        crate::blob::lifecycle::BlobMaintenanceBudget::new(4096, 8, 32 * 1024 * 1024).unwrap();
    for turn in 0..64 {
        fixture
            .store
            .run_blob_maintenance_turn(budget)
            .unwrap_or_else(|error| {
                panic!("completed but unpublished pack blocks maintenance turn {turn}: {error}")
            });
    }
}
#[test]
fn maintenance_advances_past_deletion_pending_packs() {
    let fixture = fixture(
        "maintenance-deletion-pending",
        0x7b,
        BlobDepotLimits::DEFAULT,
    );
    let (_, original) = promote_profile5_fixture(&fixture, b"expire-original");
    let budget =
        crate::blob::lifecycle::BlobMaintenanceBudget::new(4096, 8, 32 * 1024 * 1024).unwrap();
    let expired = CustodySample {
        clock_id: [0x31; 16],
        tick_ms: 100_100,
    };
    let mut saw_pending = false;
    for turn in 0..128 {
        fixture
            .store
            .run_blob_maintenance_turn_with_sample(budget, (turn == 0).then_some(expired))
            .unwrap();
        let read = fixture.store.database.begin_read().unwrap();
        let pending =
            crate::blob::pack_lifecycle::load_read(&read, original.variant_id, Arc::new(()))
                .unwrap()
                .is_some_and(|pack| pack.deletion_pending());
        if pending {
            saw_pending = true;
            let tiny =
                crate::blob::lifecycle::BlobMaintenanceBudget::new(1, 1, 32 * 1024 * 1024).unwrap();
            let page =
                crate::blob::bounded_import_maintenance_page_read(&read, None, tiny).unwrap();
            assert_eq!(page.rows.len(), 1);
            assert!(matches!(
                page.rows[0].evidence,
                crate::blob::MaintenanceEvidence::IneligiblePhysical
            ));
        }
    }
    assert!(
        saw_pending,
        "fixture exercises the durable deletion-pending state"
    );
}
fn review_expired_unpublished_profile5_capacity(complete: bool) {
    let limits = BlobDepotLimits::new(1_000_000, 4, 1).unwrap();
    let mut fixture = fixture("review-expired-unpublished", 0x81, limits);
    let mut first = request(&fixture, b"review-expired-unpublished", 4096);
    first.priority = Priority::Routine;
    let policy = fixture.store.control_policy_snapshot().unwrap();
    let (reservation, initial, open) = reserve_profile5(&fixture, &first);
    let _completed = complete
        .then(|| complete_profile5_pack(&fixture, &policy, &reservation, initial, &open, 0x55));
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    fixture.store = Store::open_with_limits_and_blob_depot_limits_for_mission(
        fixture.root.database(),
        StoreLimits::default(),
        limits,
        authority,
    )
    .expect("reopen interrupted native upload");
    let expired = CustodySample {
        clock_id: [0x31; 16],
        tick_ms: 100_100,
    };
    let budget =
        crate::blob::lifecycle::BlobMaintenanceBudget::new(4096, 1, 32 * 1024 * 1024).unwrap();
    for _ in 0..128 {
        fixture
            .store
            .run_blob_maintenance_turn_with_sample(budget, Some(expired))
            .unwrap();
        fixture
            .store
            .run_blob_capacity_gc(budget, Some(expired))
            .unwrap();
        fixture
            .store
            .run_blob_pressure_recovery(
                crate::blob::pressure::BlobCapacityRecoveryDemand::new(
                    crate::blob::pressure::BlobCapacityPartition::DepotVariants,
                    Priority::Immediate,
                    1,
                )
                .unwrap(),
                crate::blob::pressure::BlobPressureRecoveryBudget::new(
                    4096,
                    32 * 1024 * 1024,
                    8,
                    8,
                    8,
                )
                .unwrap(),
                Some(expired),
            )
            .unwrap();
    }
    let replacement = remote_profile5_pack(
        &fixture,
        &fixture.other,
        b"review-after-expired-unpublished",
        0x62,
    );
    let (fresh, checkpoint, _) = fixture
        .store
        .reserve_received_profile5_upload_with_policy(
            &policy,
            &replacement.publication,
            &replacement.open,
        )
        .expect("expired unpublished upload must release capacity automatically");
    promote_received_profile5_pack(
        &fixture,
        &fixture.other,
        &policy,
        &fresh,
        checkpoint,
        &replacement,
    );
    assert!(
        fixture
            .store
            .resume_blob_upload(&first.owner)
            .unwrap()
            .is_none()
    );
}

#[test]
fn review_expired_unpublished_profile5_incomplete_releases_capacity() {
    review_expired_unpublished_profile5_capacity(false);
}

#[test]
fn review_expired_unpublished_profile5_completed_releases_capacity() {
    review_expired_unpublished_profile5_capacity(true);
}
