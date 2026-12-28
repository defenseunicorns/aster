use super::*;

#[test]
fn custody_finalization_charge_is_exact_length_bounded_and_ttl_strict() {
    let tiny_charge = custody_finalization_charge_ms(1).expect("tiny charge");
    assert_eq!(tiny_charge, CUSTODY_FINALIZATION_FIXED_MS + 1);
    assert_eq!(
        custody_finalization_charge_ms(MAX_OBJECT_BYTES as u64).expect("maximum charge"),
        MAX_CUSTODY_FINALIZATION_CHARGE_MS
    );
    assert!(custody_finalization_charge_ms(MAX_OBJECT_BYTES as u64 + 1).is_err());
    assert!(custody_finalization_charge_ms(u64::MAX).is_err());

    let authenticated = charged_custody_finalization_age(7, 1, Some(7 + tiny_charge + 1))
        .expect("strictly before TTL");
    assert_eq!(authenticated, 7 + tiny_charge);
    assert!(charged_custody_finalization_age(7, 1, Some(authenticated)).is_err());
    assert!(charged_custody_finalization_age(u64::MAX, 1, None).is_err());
    assert_eq!(
        charged_custody_finalization_age(7, 1, None)
            .expect("durable transfer receives the same bounded age charge"),
        authenticated
    );
    require_finalization_within_charge(authenticated, authenticated)
        .expect("exact finalization boundary");
    assert!(require_finalization_within_charge(authenticated + 1, authenticated).is_err());
}

#[test]
fn custody_offer_age_uses_fresh_sample_from_the_lease_checkpoint() {
    let clock_id = [0x55; 16];
    let checkpoint = CustodySample {
        clock_id,
        tick_ms: 1_000,
    };
    let fresh = CustodySample {
        clock_id,
        tick_ms: 1_017,
    };
    assert_eq!(
        custody_age_at_sample(100, checkpoint, fresh, Some(151)).expect("fresh same-clock sample"),
        (117, fresh)
    );
    assert_eq!(
        custody_age_at_sample(100, checkpoint, fresh, None).expect("durable same-clock sample"),
        (100, fresh),
        "durable custody must preserve cumulative age while retaining a fresh sample"
    );

    assert_eq!(
        custody_age_at_sample(
            100,
            checkpoint,
            CustodySample {
                clock_id,
                tick_ms: 999,
            },
            Some(151),
        )
        .expect("delayed same-clock sample"),
        (100, checkpoint),
        "the lease's durable high-water must normalize a delayed local sample"
    );

    assert!(matches!(
        custody_age_at_sample(
            100,
            checkpoint,
            CustodySample {
                clock_id: [0x56; 16],
                tick_ms: 1_017,
            },
            Some(151),
        ),
        Err(NodeError::Store(StoreError::Custody(
            CustodyStoreError::ContinuityLost
        )))
    ));
    assert!(
        custody_age_at_sample(
            u64::MAX,
            checkpoint,
            CustodySample {
                clock_id,
                tick_ms: 1_001,
            },
            Some(151),
        )
        .is_err()
    );

    let charged = charged_custody_finalization_age(117, 256, Some(151))
        .expect("freshly observed age remains strictly before TTL after charge");
    assert_eq!(charged, 150);
    assert!(charged_custody_finalization_age(117, 256, Some(150)).is_err());
}

#[test]
fn v3_custody_schedule_uses_exact_codec_overheads_and_reserves_finish() {
    let id = EventTransferId::new([0x5a; 32]);
    assert_eq!(
        Frame::OfferV3 {
            direction: EventDirection::ToSessionResponder,
            id,
            exchange_id: 1,
            custody: vec![0; MAX_CUSTODY_WRAPPER_BYTES],
            bytes: Vec::new(),
        }
        .encode()
        .expect("maximum-wrapper offer encoding")
        .len(),
        OFFER_V3_PLAINTEXT_OVERHEAD_BYTES
    );
    assert_eq!(
        Frame::ApplyResultV3 {
            direction: EventDirection::ToSessionResponder,
            id,
            exchange_id: 1,
            inserted: true,
            disposition: EventApplyDisposition::Satisfied,
        }
        .encode()
        .expect("v3 apply-result encoding")
        .len(),
        APPLY_RESULT_V3_PLAINTEXT_BYTES
    );
    assert_eq!(
        Frame::Finish {
            direction: EventDirection::ToSessionResponder,
        }
        .encode()
        .expect("finish encoding")
        .len(),
        DIRECTION_ONLY_PLAINTEXT_BYTES
    );
    assert_eq!(
        Frame::FinishV3 {
            direction: EventDirection::ToSessionResponder,
            remaining: 7,
        }
        .encode()
        .expect("v3 finish encoding")
        .len(),
        FINISH_V3_PLAINTEXT_BYTES
    );
    assert_eq!(OFFER_V3_EXCHANGE_OVERHEAD_BYTES, 462);
    assert_eq!(FINISH_EXCHANGE_BYTES, 132);
    assert_eq!(EVENT_LANE_DEFER_EXCHANGE_BYTES, 116);

    let frame_limited = PeerReceipt {
        handshake_frames: MAX_CONTACT_FRAMES - EXCHANGE_FRAMES,
        ..PeerReceipt::default()
    };
    assert_eq!(
        v3_custody_schedule_budget(&frame_limited, 1, false, None)
            .expect("exact finish frame reserve")
            .max_offers,
        0
    );
    let first_lane_frame_limited = PeerReceipt {
        handshake_frames: MAX_CONTACT_FRAMES - 2 * EXCHANGE_FRAMES,
        ..PeerReceipt::default()
    };
    assert_eq!(
        v3_custody_schedule_budget(&first_lane_frame_limited, 1, true, None)
            .expect("first lane reserves its finish and the future defer")
            .max_offers,
        0
    );
    assert_eq!(
        v3_custody_schedule_budget(&first_lane_frame_limited, 1, false, None)
            .expect("last lane reserves only finish")
            .max_offers,
        1
    );
    let no_finish_frame = PeerReceipt {
        handshake_frames: MAX_CONTACT_FRAMES - 1,
        ..PeerReceipt::default()
    };
    assert!(v3_custody_schedule_budget(&no_finish_frame, 1, false, None).is_err());

    let byte_limited = PeerReceipt {
        handshake_bytes: MAX_CONTACT_BYTES - FINISH_EXCHANGE_BYTES,
        ..PeerReceipt::default()
    };
    assert_eq!(
        v3_custody_schedule_budget(&byte_limited, 1, false, None)
            .expect("exact finish byte reserve")
            .offer_wire_bytes,
        0
    );
    assert_eq!(
        v3_offer_exchange_wire_bytes(7).expect("bounded offer cost"),
        7 + u64::try_from(OFFER_V3_EXCHANGE_OVERHEAD_BYTES).expect("constant fits u64")
    );
}
