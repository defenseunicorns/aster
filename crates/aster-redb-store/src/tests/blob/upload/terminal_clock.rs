use super::*;

#[test]
fn terminal_upload_preserves_absent_changed_and_unexpired_clock_authority() {
    for sample in [
        None,
        Some(CustodySample {
            clock_id: [0x32; 16],
            tick_ms: 100_100,
        }),
        Some(CustodySample {
            clock_id: [0x31; 16],
            tick_ms: 12,
        }),
    ] {
        let fixture = fixture("terminal-clock-authority", 0x84, BlobDepotLimits::DEFAULT);
        let req = request(&fixture, b"clock-authority", 4096);
        let (reservation, checkpoint, _) = reserve_profile5(&fixture, &req);
        let before = upload_pack_root_snapshot(&fixture.root);
        terminal_upload_turns(&fixture, sample, 128);
        assert_eq!(before, upload_pack_root_snapshot(&fixture.root));
        drop(
            fixture
                .store
                .open_blob_upload_writer(&reservation, &checkpoint)
                .expect("viable upload retains writer admission"),
        );
    }
}

#[test]
fn terminal_upload_preserves_authority_after_clock_identity_reuse() {
    let fixture = fixture(
        "terminal-clock-identity-reuse",
        0x96,
        BlobDepotLimits::DEFAULT,
    );
    let req = request(&fixture, b"clock-identity-reuse", 4_096);
    let (reservation, initial, open) = reserve_profile5(&fixture, &req);
    let policy = fixture.store.control_policy_snapshot().unwrap();
    complete_profile5_pack(&fixture, &policy, &reservation, initial, &open, 0x55);

    terminal_upload_turns(
        &fixture,
        Some(CustodySample {
            clock_id: [0x32; 16],
            tick_ms: 20,
        }),
        128,
    );
    terminal_upload_turns(&fixture, Some(terminal_upload_sample()), 128);

    assert!(
        fixture
            .store
            .resume_blob_upload(&req.owner)
            .unwrap()
            .is_some(),
        "clock continuity loss must remain sticky when an identity reappears"
    );
}
#[test]
fn abandoned_received_upload_releases_capacity_after_idle_retention() {
    let capacity = profile5_upload_capacity(4_096).unwrap();
    let limits = BlobDepotLimits::new(capacity.bytes, capacity.chunks, capacity.variants).unwrap();
    let mut fixture = fixture("terminal-abandoned-received", 0x93, limits);
    let policy = fixture.store.control_policy_snapshot().unwrap();
    let abandoned = remote_profile5_pack(&fixture, &fixture.other, b"abandoned-received", 0x55);
    fixture
        .store
        .reserve_received_profile5_upload_with_policy(
            &policy,
            &abandoned.publication,
            &abandoned.open,
        )
        .unwrap();

    let clock_id = [0x33; 16];
    terminal_upload_turns(
        &fixture,
        Some(CustodySample {
            clock_id,
            tick_ms: 10,
        }),
        128,
    );
    terminal_upload_turns(
        &fixture,
        Some(CustodySample {
            clock_id,
            tick_ms: 10 + RECEIVED_PROFILE5_UPLOAD_IDLE_RETENTION_MS,
        }),
        128,
    );
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    fixture.store = Store::open_with_limits_and_blob_depot_limits_for_mission(
        fixture.root.database(),
        StoreLimits::default(),
        limits,
        authority,
    )
    .unwrap();

    let replacement =
        remote_profile5_pack(&fixture, &fixture.publisher, b"replacement-received", 0x56);
    fixture
        .store
        .reserve_received_profile5_upload_with_policy(
            &policy,
            &replacement.publication,
            &replacement.open,
        )
        .expect("idle received reservation must release depot capacity");
}

#[test]
fn terminal_upload_preserves_received_finite_and_local_durable_authority() {
    let source = fixture("terminal-received-source", 0x88, BlobDepotLimits::DEFAULT);
    let req = request(&source, b"received-finite-authority", 4096);
    let (reservation, initial, open) = reserve_profile5(&source, &req);
    let policy = source.store.control_policy_snapshot().unwrap();
    let completed = complete_profile5_pack(&source, &policy, &reservation, initial, &open, 0x55);
    let publication = profile5_publication(&source, &open, &completed);
    let target = fixture("terminal-received-target", 0x88, BlobDepotLimits::DEFAULT);
    let policy = target.store.control_policy_snapshot().unwrap();
    let (received, checkpoint, _) = target
        .store
        .reserve_received_profile5_upload_with_policy(&policy, &publication, &open)
        .unwrap();
    let mut durable = request(&target, b"local-durable-authority", 4096);
    durable.ttl_ms = None;
    let (durable_reservation, durable_checkpoint, _) = reserve_profile5(&target, &durable);
    terminal_upload_turns(&target, Some(terminal_upload_sample()), 128);
    drop(
        target
            .store
            .open_blob_upload_writer(&received, &checkpoint)
            .unwrap(),
    );
    drop(
        target
            .store
            .open_blob_upload_writer(&durable_reservation, &durable_checkpoint)
            .unwrap(),
    );
}
