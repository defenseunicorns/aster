use super::*;

#[test]
fn mutable_lane_controls_bind_both_classes_directions_and_remaining() {
    for class in MUTABLE_V4_CLASSES {
        for direction in [
            EventDirection::ToSessionResponder,
            EventDirection::ToSessionInitiator,
        ] {
            assert_eq!(
                acknowledge_mutable_lane_deferred(
                    Frame::MutableLaneDeferred { class, direction },
                    class,
                    direction,
                )
                .expect("matching deferral"),
                Frame::MutableLaneDeferredAck { class, direction }
            );
            let other_class = match class {
                MutableClass::State => MutableClass::Record,
                MutableClass::Record => MutableClass::State,
                MutableClass::Blob => MutableClass::State,
            };
            assert!(
                acknowledge_mutable_lane_deferred(
                    Frame::MutableLaneDeferred { class, direction },
                    other_class,
                    direction,
                )
                .is_err()
            );
            let other_direction = match direction {
                EventDirection::ToSessionResponder => EventDirection::ToSessionInitiator,
                EventDirection::ToSessionInitiator => EventDirection::ToSessionResponder,
            };
            assert!(
                acknowledge_mutable_lane_deferred(
                    Frame::MutableLaneDeferred { class, direction },
                    class,
                    other_direction,
                )
                .is_err()
            );

            assert_eq!(
                require_mutable_finish(
                    Frame::MutableFinish {
                        class,
                        direction,
                        remaining: 7,
                    },
                    class,
                    direction,
                    7,
                    true,
                )
                .expect("matching finish"),
                7
            );
            assert!(
                require_mutable_finish(
                    Frame::MutableFinish {
                        class,
                        direction,
                        remaining: 8,
                    },
                    class,
                    direction,
                    7,
                    true,
                )
                .is_err()
            );
            assert!(
                require_mutable_finish(
                    Frame::MutableFinish {
                        class,
                        direction,
                        remaining: 7,
                    },
                    class,
                    direction,
                    7,
                    false,
                )
                .is_err()
            );
            assert!(
                require_mutable_finish(
                    Frame::MutableFinish {
                        class,
                        direction,
                        remaining: 8,
                    },
                    class,
                    direction,
                    7,
                    true,
                )
                .is_err()
            );
            assert!(
                require_mutable_finish(
                    Frame::MutableFinish {
                        class,
                        direction,
                        remaining: 6,
                    },
                    class,
                    direction,
                    7,
                    true,
                )
                .is_err()
            );
        }
    }
}

#[test]
fn mutable_cursor_selection_uses_strict_successor_then_wrap_and_rejects_bad_order() {
    let state = |byte| MutableTransferId::State(StateTransferId::new([byte; 32]));
    let record = |byte| MutableTransferId::Record(RecordTransferId::new([byte; 32]));
    let ids = vec![state(1), state(2), state(3)];

    assert_eq!(
        mutable_transfer_selection(&ids, MutableClass::State, None, 2)
            .expect("selection without cursor"),
        vec![state(1), state(2)]
    );
    assert_eq!(
        mutable_transfer_selection(&ids, MutableClass::State, Some([1; 32]), 2)
            .expect("strict successor"),
        vec![state(2), state(3)]
    );
    assert_eq!(
        mutable_transfer_selection(&ids, MutableClass::State, Some([2; 32]), 2)
            .expect("successor then wrap"),
        vec![state(3), state(1)]
    );
    assert_eq!(
        mutable_transfer_selection(&ids, MutableClass::State, Some([3; 32]), 2).expect("full wrap"),
        vec![state(1), state(2)]
    );
    assert!(
        mutable_transfer_selection(&[state(2), state(1)], MutableClass::State, None, 1,).is_err()
    );
    assert!(
        mutable_transfer_selection(&[state(1), state(1)], MutableClass::State, None, 1,).is_err()
    );
    assert!(mutable_transfer_selection(&[record(1)], MutableClass::State, None, 1).is_err());
}

#[test]
fn mutable_responder_authorizes_any_unique_difference_member_up_to_exact_quota() {
    let state = |byte| MutableTransferId::State(StateTransferId::new([byte; 32]));
    let difference = MutableDifference {
        local_only: vec![state(1), state(2), state(3)],
        remote_only: vec![state(4), state(5), state(6)],
    };

    let mut offers = MutableTransferAuthorization::for_peer(
        &difference,
        MutableClass::State,
        EventDirection::ToSessionResponder,
        1,
    )
    .expect("offer authorization");
    assert_eq!(offers.remaining, 2);
    assert!(offers.authorize(state(6)));
    assert!(offers.is_consumed());
    assert!(!offers.authorize(state(6)));
    assert!(!offers.authorize(state(4)));

    let mut fetches = MutableTransferAuthorization::for_peer(
        &difference,
        MutableClass::State,
        EventDirection::ToSessionInitiator,
        2,
    )
    .expect("fetch authorization");
    assert_eq!(fetches.remaining, 1);
    assert!(!fetches.authorize(state(9)));
    assert!(fetches.authorize(state(3)));
    assert!(!fetches.authorize(state(3)));
    assert!(!fetches.is_consumed());
    assert!(fetches.authorize(state(1)));
    assert!(fetches.is_consumed());

    let unsorted = MutableDifference {
        local_only: vec![state(2), state(1)],
        remote_only: Vec::new(),
    };
    assert!(
        MutableTransferAuthorization::for_peer(
            &unsorted,
            MutableClass::State,
            EventDirection::ToSessionInitiator,
            1,
        )
        .is_err()
    );
    let duplicate = MutableDifference {
        local_only: Vec::new(),
        remote_only: vec![state(4), state(4)],
    };
    assert!(
        MutableTransferAuthorization::for_peer(
            &duplicate,
            MutableClass::State,
            EventDirection::ToSessionResponder,
            1,
        )
        .is_err()
    );
}

#[test]
fn mutable_fetch_result_requires_exact_pending_tuple_and_echoes_disposition() {
    let id = MutableTransferId::State(StateTransferId::new([0x41; 32]));
    let other_id = MutableTransferId::State(StateTransferId::new([0x42; 32]));
    let cross_class = MutableTransferId::Record(RecordTransferId::new([0x41; 32]));
    let direction = EventDirection::ToSessionInitiator;
    let mut receipt = PeerReceipt::default();
    let mut settlement = MutableFetchSettlement::default();
    settlement.begin(id).expect("first pending fetch");
    assert!(settlement.begin(other_id).is_err());

    for wrong in [
        Frame::MutableFinish {
            class: MutableClass::State,
            direction,
            remaining: 0,
        },
        Frame::MutableFetchResult {
            direction: EventDirection::ToSessionResponder,
            id,
            disposition: MutableApplyDisposition::Duplicate,
        },
        Frame::MutableFetchResult {
            direction,
            id: other_id,
            disposition: MutableApplyDisposition::Duplicate,
        },
        Frame::MutableFetchResult {
            direction,
            id: cross_class,
            disposition: MutableApplyDisposition::Duplicate,
        },
    ] {
        assert!(
            settlement
                .acknowledge(wrong, MutableClass::State, direction, &mut receipt)
                .is_err()
        );
        assert!(settlement.is_pending());
    }

    let acknowledgement = settlement
        .acknowledge(
            Frame::MutableFetchResult {
                direction,
                id,
                disposition: MutableApplyDisposition::Duplicate,
            },
            MutableClass::State,
            direction,
            &mut receipt,
        )
        .expect("matching result");
    assert_eq!(receipt.duplicates, 1);
    assert!(!settlement.is_pending());
    assert_eq!(
        acknowledgement,
        Frame::MutableFetchResultAck {
            direction,
            id,
            disposition: MutableApplyDisposition::Duplicate,
        }
    );
    assert!(
        settlement
            .acknowledge(
                Frame::MutableFetchResult {
                    direction,
                    id,
                    disposition: MutableApplyDisposition::Duplicate,
                },
                MutableClass::State,
                direction,
                &mut receipt,
            )
            .is_err()
    );

    settlement.begin(other_id).expect("next fetch");
    let deferred_ack = settlement
        .acknowledge(
            Frame::MutableFetchResult {
                direction,
                id: other_id,
                disposition: MutableApplyDisposition::DeferredCapacity,
            },
            MutableClass::State,
            direction,
            &mut receipt,
        )
        .expect("deferred result");
    assert_eq!(settlement.deferred_capacity(), 1);
    assert_eq!(
        deferred_ack,
        Frame::MutableFetchResultAck {
            direction,
            id: other_id,
            disposition: MutableApplyDisposition::DeferredCapacity,
        }
    );
    require_mutable_fetch_result_ack(
        Frame::MutableFetchResultAck {
            direction,
            id: other_id,
            disposition: MutableApplyDisposition::DeferredCapacity,
        },
        direction,
        other_id,
        MutableApplyDisposition::DeferredCapacity,
    )
    .expect("exact acknowledgement");
    assert!(
        require_mutable_fetch_result_ack(
            Frame::MutableFetchResultAck {
                direction,
                id: other_id,
                disposition: MutableApplyDisposition::DeferredCapacity,
            },
            direction,
            other_id,
            MutableApplyDisposition::Duplicate,
        )
        .is_err()
    );
    for wrong in [
        Frame::MutableFetchResultAck {
            direction: EventDirection::ToSessionResponder,
            id: other_id,
            disposition: MutableApplyDisposition::DeferredCapacity,
        },
        Frame::MutableFetchResultAck {
            direction,
            id,
            disposition: MutableApplyDisposition::DeferredCapacity,
        },
        Frame::MutableFinished {
            class: MutableClass::State,
            direction,
            remaining: 1,
        },
    ] {
        assert!(
            require_mutable_fetch_result_ack(
                wrong,
                direction,
                other_id,
                MutableApplyDisposition::DeferredCapacity,
            )
            .is_err()
        );
    }
}

#[test]
fn mutable_apply_capacity_classification_keeps_integrity_and_policy_fatal() {
    for error in [
        StoreError::ItemLimitExceeded {
            current: 4_096,
            limit: 4_096,
        },
        StoreError::PayloadByteLimitExceeded {
            current: 16 * 1024 * 1024,
            incoming: 1,
            limit: 16 * 1024 * 1024,
        },
        StoreError::StateProjectionLimitExceeded {
            current: 1_024,
            limit: 1_024,
        },
        StoreError::RecordProjectionLimitExceeded {
            current: 1_024,
            limit: 1_024,
        },
        StoreError::StateCausalFrontierLimitExceeded {
            current: 4_096,
            limit: 4_096,
        },
        StoreError::RecordCausalFrontierLimitExceeded {
            current: 4_096,
            limit: 4_096,
        },
    ] {
        assert_eq!(
            mutable_apply_disposition(Err(error)).expect("capacity disposition"),
            MutableApplyDisposition::DeferredCapacity
        );
    }
    assert_eq!(
        mutable_apply_disposition(Ok(ApplyOutcome::Inserted {
            acceptance_marker: 1,
        }))
        .expect("inserted disposition"),
        MutableApplyDisposition::Inserted
    );
    assert_eq!(
        mutable_apply_disposition(Ok(ApplyOutcome::Duplicate {
            acceptance_marker: 1,
        }))
        .expect("duplicate disposition"),
        MutableApplyDisposition::Duplicate
    );
    assert!(matches!(
        mutable_apply_disposition(Err(StoreError::StatePublisherRevoked([0x91; 32]))),
        Err(NodeError::Store(StoreError::StatePublisherRevoked(_)))
    ));
    assert!(matches!(
        mutable_apply_disposition(Err(StoreError::StateInvariant("test integrity"))),
        Err(NodeError::Store(StoreError::StateInvariant(
            "test integrity"
        )))
    ));
}

#[test]
fn mutable_full_contact_reserve_guarantees_one_item_in_every_directed_class_lane() {
    let exact = PeerReceipt {
        handshake_frames: MAX_CONTACT_FRAMES - MUTABLE_CONTACT_RESERVE_EXCHANGES * EXCHANGE_FRAMES,
        handshake_bytes: MAX_CONTACT_BYTES - MUTABLE_CONTACT_RESERVE_BYTES,
        ..PeerReceipt::default()
    };
    assert!(mutable_class_can_start(&exact, 4, MutableClass::State).expect("exact reserve"));

    let byte_short = PeerReceipt {
        handshake_bytes: exact.handshake_bytes + 1,
        ..exact.clone()
    };
    assert!(!mutable_class_can_start(&byte_short, 4, MutableClass::State).expect("short reserve"));
    let mut skipped = byte_short;
    record_mutable_lane_deferred(&mut skipped).expect("first class lane deferral");
    record_mutable_lane_deferred(&mut skipped).expect("second class lane deferral");
    assert_eq!(skipped.deferred_mutable_lanes, 2);
    assert_eq!(skipped.remaining, 0);
    assert_eq!(skipped.deferred_event_lanes, 0);
    assert!(selected_event_contact_complete(&skipped));
    assert_eq!(contact_status(&skipped), "partial");

    let mut fair = PeerReceipt {
        offered: MAX_CONTACT_ITEMS - 4,
        ..PeerReceipt::default()
    };
    for (class, direction) in [
        (MutableClass::State, EventDirection::ToSessionResponder),
        (MutableClass::State, EventDirection::ToSessionInitiator),
        (MutableClass::Record, EventDirection::ToSessionResponder),
        (MutableClass::Record, EventDirection::ToSessionInitiator),
    ] {
        assert_eq!(
            mutable_transfer_capacity(&fair, 4, class, direction).expect("fair lane capacity"),
            1
        );
        fair.offered += 1;
    }
    assert_eq!(fair.offered, MAX_CONTACT_ITEMS);
}
