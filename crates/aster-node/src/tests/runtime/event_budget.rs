use super::*;

#[test]
fn received_event_page_entry_preserves_later_lane_item_reserve() {
    let reserve = event_turn_reserve(SEMANTIC_PROTOCOL_V7);
    let mut receipt = PeerReceipt {
        fetched: MAX_CONTACT_ITEMS - reserve.items - 1,
        ..PeerReceipt::default()
    };
    authorize_event_page_entry(&receipt).expect("last Event item before reserve");
    receipt.fetched += 1;
    assert!(authorize_event_page_entry(&receipt).is_err());
}

#[test]
fn zero_scheduled_page_plan_opens_no_uni_stream() {
    let zero = EventTurnPlanV1::PageActive {
        direction: EventDirection::ToSessionResponder,
        transfer_profile_digest: [1; 32],
        difference_count: 2,
        set_commitment: [2; 32],
        scheduled_count: 0,
        unscheduled_count: 2,
    };
    let one = EventTurnPlanV1::PageActive {
        direction: EventDirection::ToSessionResponder,
        transfer_profile_digest: [1; 32],
        difference_count: 2,
        set_commitment: [2; 32],
        scheduled_count: 1,
        unscheduled_count: 1,
    };
    assert!(!event_page_plan_requires_stream(&zero));
    assert!(event_page_plan_requires_stream(&one));
}

#[test]
fn directional_event_limits_reserve_plan_exchange_and_later_lanes() {
    for semantic_version in [
        SEMANTIC_PROTOCOL_V7,
        SEMANTIC_PROTOCOL_V8,
        SEMANTIC_PROTOCOL_V9,
    ] {
        let receipt = PeerReceipt {
            semantic_version,
            ..PeerReceipt::default()
        };
        let reserve = event_turn_reserve(semantic_version);
        assert_eq!(
            mutable_classes_for_semantic(semantic_version),
            &MUTABLE_V4_CLASSES
        );
        let (mutable_exchanges, mutable_bytes) =
            mutable_interest_reserve(semantic_version, MutableClass::State).unwrap();
        let (expected_exchanges, expected_bytes) = if semantic_version == SEMANTIC_PROTOCOL_V9 {
            (
                PROFILE5_POST_EVENT_RESERVE_EXCHANGES,
                PROFILE5_POST_EVENT_RESERVE_BYTES,
            )
        } else {
            (
                MUTABLE_CONTACT_RESERVE_EXCHANGES,
                MUTABLE_CONTACT_RESERVE_BYTES,
            )
        };
        assert_eq!(mutable_exchanges + 1, expected_exchanges);
        assert_eq!(
            mutable_bytes + MUTABLE_INTEREST_EXCHANGE_MAX_BYTES,
            expected_bytes
        );
        let (to_responder, to_initiator) = directional_event_schedule_limits(
            &receipt,
            MAX_CONTACT_ITEMS,
            MAX_CONTACT_ITEMS,
            1_024,
        )
        .expect("directional Event limits");

        assert_eq!(
            to_responder.item_capacity + to_initiator.item_capacity,
            event_transfer_capacity(&receipt, Some(semantic_version)).expect("Event item capacity")
        );
        assert_eq!(
            to_responder.frame_capacity
                + to_initiator.frame_capacity
                + reserve.protected_frames
                + 2,
            MAX_CONTACT_FRAMES
        );
        assert_eq!(
            to_responder.turn_bytes
                + to_initiator.turn_bytes
                + reserve.protected_bytes
                + 2 * EVENT_TURN_PLAN_MAX_PROTECTED_BYTES,
            MAX_CONTACT_BYTES
        );
        assert_eq!(to_responder.max_protected_frame_bytes, 1_024);
        assert_eq!(to_initiator.max_protected_frame_bytes, 1_024);

        let (only_responder, inactive) = directional_event_schedule_limits(&receipt, 7, 0, 512)
            .expect("one active Event direction");
        assert_eq!(only_responder.item_capacity, 7);
        assert_eq!(inactive.item_capacity, 0);
        assert_eq!(inactive.frame_capacity, 0);
        assert_eq!(inactive.turn_bytes, 0);
    }
}

#[test]
fn v7_receiver_caps_actual_turn_bytes_and_pathological_page_splitting_per_direction() {
    let receipt = PeerReceipt::default();
    let reserve = event_turn_reserve(SEMANTIC_PROTOCOL_V7);
    let (to_responder, to_initiator) =
        directional_event_schedule_limits(&receipt, MAX_CONTACT_ITEMS, MAX_CONTACT_ITEMS, 1_024)
            .expect("directional Event limits");
    let global = event_turn_wire_budget(&receipt, reserve).expect("global Event budget");

    assert!(global > to_responder.turn_bytes);
    assert_eq!(
        event_turn_receive_wire_budget(&receipt, reserve, to_responder)
            .expect("direction-local receive budget"),
        to_responder.turn_bytes
    );
    assert_eq!(
        to_initiator.turn_bytes,
        directional_event_schedule_limits(&receipt, MAX_CONTACT_ITEMS, MAX_CONTACT_ITEMS, 1_024,)
            .expect("stable reverse Event limits")
            .1
            .turn_bytes
    );

    let narrow = EventPageScheduleLimits {
        item_capacity: 1,
        frame_capacity: 3,
        turn_bytes: 1_024,
        max_protected_frame_bytes: 512,
        page_target_entries: 1,
        finite_page_target_entries: 1,
    };
    let mut frames_read = 0;
    account_event_turn_received_frame(&mut frames_read, narrow).expect("header");
    account_event_turn_received_frame(&mut frames_read, narrow).expect("one page");
    account_event_turn_received_frame(&mut frames_read, narrow).expect("terminal");
    assert!(account_event_turn_received_frame(&mut frames_read, narrow).is_err());
    assert_eq!(frames_read, narrow.frame_capacity);
}

#[test]
fn v7_legacy_direction_limit_hides_other_direction_and_restores_receipt() {
    let planning_receipt = PeerReceipt::default();
    let reserve = event_turn_reserve(SEMANTIC_PROTOCOL_V7);
    let (to_responder, _) = directional_event_schedule_limits(
        &planning_receipt,
        MAX_CONTACT_ITEMS,
        MAX_CONTACT_ITEMS,
        1_024,
    )
    .expect("directional Event limits");
    let mut receipt = PeerReceipt {
        protected_frames: 2,
        protected_bytes: 2 * EVENT_TURN_PLAN_MAX_PROTECTED_BYTES,
        ..PeerReceipt::default()
    };
    let original = receipt.clone();

    let adjustment = apply_event_direction_contact_limit(&mut receipt, to_responder)
        .expect("apply direction-local legacy limit");
    assert_eq!(
        MAX_CONTACT_FRAMES - receipt.handshake_frames - receipt.protected_frames,
        to_responder.frame_capacity + reserve.protected_frames
    );
    assert_eq!(
        MAX_CONTACT_BYTES - receipt.handshake_bytes - receipt.protected_bytes,
        to_responder.turn_bytes + reserve.protected_bytes
    );
    remove_event_direction_contact_limit(&mut receipt, adjustment)
        .expect("remove direction-local legacy limit");
    assert_eq!(receipt, original);
}

#[test]
fn apply_acknowledgements_are_version_and_exchange_bound() {
    let direction = EventDirection::ToSessionResponder;
    let id = EventTransferId::new([0x2a; 32]);
    let v3 = Frame::ApplyResultV3 {
        direction,
        id,
        exchange_id: 41,
        inserted: true,
        disposition: EventApplyDisposition::Satisfied,
    };
    assert_eq!(
        require_v3_apply_result(v3, direction, id, 41).expect("bound v3 apply result"),
        (true, EventApplyDisposition::Satisfied)
    );
    assert!(
        require_v3_apply_result(
            Frame::ApplyResultV3 {
                direction,
                id,
                exchange_id: 42,
                inserted: true,
                disposition: EventApplyDisposition::Satisfied,
            },
            direction,
            id,
            41,
        )
        .is_err()
    );
    assert!(
        require_v3_apply_result(
            Frame::ApplyResult {
                direction,
                id,
                inserted: true,
            },
            direction,
            id,
            41,
        )
        .is_err(),
        "semantic v3 must not accept the legacy acknowledgement"
    );
    assert!(
        require_legacy_apply_result(
            Frame::ApplyResultV3 {
                direction,
                id,
                exchange_id: 41,
                inserted: true,
                disposition: EventApplyDisposition::Satisfied,
            },
            direction,
            id,
        )
        .is_err(),
        "semantic v1/v2 must not accept the v3 acknowledgement"
    );
}

#[test]
fn v3_reconciliation_low_water_preserves_one_authenticated_defer() {
    let request = reconciliation_query_plaintext_bytes(17).expect("request length");
    let response = reconciliation_query_plaintext_bytes(DEFAULT_FRAME_SIZE_LIMIT)
        .expect("maximum selected response length");
    let required_bytes = request
        .checked_add(APPLICATION_PROTECTION_OVERHEAD_BYTES)
        .and_then(|bytes| bytes.checked_add(response))
        .and_then(|bytes| bytes.checked_add(APPLICATION_PROTECTION_OVERHEAD_BYTES))
        .and_then(|bytes| bytes.checked_add(EVENT_LANE_DEFER_EXCHANGE_BYTES))
        .expect("bounded reconciliation exchange");
    let exact = PeerReceipt {
        handshake_frames: MAX_CONTACT_FRAMES - 2 * EXCHANGE_FRAMES,
        handshake_bytes: MAX_CONTACT_BYTES - required_bytes,
        ..PeerReceipt::default()
    };
    assert!(
        reconciliation_exchange_preserves_defer(&exact, request, response, None)
            .expect("exact low-water budget")
    );

    let frame_short = PeerReceipt {
        handshake_frames: exact.handshake_frames + 1,
        ..exact.clone()
    };
    assert!(
        !reconciliation_exchange_preserves_defer(&frame_short, request, response, None)
            .expect("frame low-water decision")
    );
    let byte_short = PeerReceipt {
        handshake_bytes: exact.handshake_bytes + 1,
        ..exact
    };
    assert!(
        !reconciliation_exchange_preserves_defer(&byte_short, request, response, None)
            .expect("byte low-water decision")
    );
}

#[test]
fn selected_control_bounds_leave_one_v3_interest_and_defer_exchange() {
    const HANDSHAKE_FLIGHTS: usize = 4;
    const SELECTED_HANDSHAKE_FLIGHT_BYTES: u64 = 64 * 1024;
    const CONTROL_OBJECT_PLAINTEXT_OVERHEAD: u64 = 4 + 1 + 32 + 4;
    const CONTROL_APPLY_PLAINTEXT_BYTES: u64 = 4 + 1 + 32 + 1;

    let rounds = usize::try_from(ReconciliationLimits::default().rounds())
        .expect("selected reconciliation rounds fit usize");
    assert_eq!(rounds, 256);
    let reconciliation_exchanges = rounds
        .checked_mul(2)
        .expect("forward and reverse control reconciliation rounds");
    let fixed_control_exchanges = 3usize; // inventory complete, difference bound, finish
    let continuation_exchanges = 2usize; // EventInterest and EventLaneDeferred
    let frames_before_continuation = HANDSHAKE_FLIGHTS
        .checked_add(
            reconciliation_exchanges
                .checked_mul(EXCHANGE_FRAMES)
                .expect("control reconciliation frames"),
        )
        .and_then(|frames| {
            frames.checked_add(
                fixed_control_exchanges
                    .checked_mul(EXCHANGE_FRAMES)
                    .expect("fixed control frames"),
            )
        })
        .and_then(|frames| {
            frames.checked_add(
                MAX_CONTACT_ITEMS
                    .checked_mul(EXCHANGE_FRAMES)
                    .expect("control transfer frames"),
            )
        })
        .expect("selected pre-Event frame bound");
    let continuation_frames = continuation_exchanges
        .checked_mul(EXCHANGE_FRAMES)
        .expect("Event continuation frames");
    assert!(
        MAX_CONTACT_FRAMES - frames_before_continuation >= continuation_frames,
        "control must leave an EventInterest exchange and one authenticated defer"
    );
    assert_eq!(frames_before_continuation + continuation_frames, 8_038);

    // The largest protected control reconciliation frame is the v3
    // inventory reply: magic, tag, policy, revision, length, and a maximum
    // negentropy body. Charging that size for both sides of every forward
    // and reverse round is conservative.
    let reconciliation_frame_bytes = u64::try_from(
        4 + 1 + 1 + 8 + 4 + DEFAULT_FRAME_SIZE_LIMIT + APPLICATION_PROTECTION_OVERHEAD_BYTES,
    )
    .expect("reconciliation frame bound fits u64");
    let reconciliation_bytes = u64::try_from(reconciliation_exchanges)
        .expect("exchange count fits u64")
        .checked_mul(2)
        .and_then(|frames| frames.checked_mul(reconciliation_frame_bytes))
        .expect("control reconciliation byte bound");
    let fixed_control_bytes = u64::try_from(fixed_control_exchanges)
        .expect("fixed exchange count fits u64")
        .checked_mul(
            u64::try_from(EVENT_LANE_DEFER_EXCHANGE_BYTES)
                .expect("direction-only exchange bytes fit u64"),
        )
        .expect("fixed control byte bound");
    let control_transfer_overhead = CONTROL_OBJECT_PLAINTEXT_OVERHEAD
        .checked_add(
            u64::try_from(APPLICATION_PROTECTION_OVERHEAD_BYTES)
                .expect("protection overhead fits u64"),
        )
        .and_then(|bytes| bytes.checked_add(CONTROL_APPLY_PLAINTEXT_BYTES))
        .and_then(|bytes| {
            bytes.checked_add(
                u64::try_from(APPLICATION_PROTECTION_OVERHEAD_BYTES)
                    .expect("protection overhead fits u64"),
            )
        })
        .expect("control transfer overhead");
    assert_eq!(control_transfer_overhead, 183);
    let control_transfer_bytes = MAX_CONTROL_BYTES
        .checked_mul(2)
        .and_then(|bytes| {
            bytes.checked_add(
                u64::try_from(MAX_CONTACT_ITEMS)
                    .expect("contact item bound fits u64")
                    .checked_mul(control_transfer_overhead)
                    .expect("control transfer overhead bound"),
            )
        })
        .expect("control transfer byte bound");
    let handshake_bytes = u64::try_from(HANDSHAKE_FLIGHTS)
        .expect("handshake count fits u64")
        .checked_mul(SELECTED_HANDSHAKE_FLIGHT_BYTES)
        .expect("handshake byte bound");
    let event_interest_plaintext = u64::try_from(4 + 1 + 1 + 8 + 8 + MAX_EVENT_INTEREST_BYTES)
        .expect("Event interest bound fits u64");
    let event_interest_exchange_bytes = event_interest_plaintext
        .checked_add(
            u64::try_from(APPLICATION_PROTECTION_OVERHEAD_BYTES)
                .expect("protection overhead fits u64"),
        )
        .and_then(|bytes| bytes.checked_mul(2))
        .expect("Event interest exchange bound");
    let defer_bytes =
        u64::try_from(EVENT_LANE_DEFER_EXCHANGE_BYTES).expect("defer exchange bytes fit u64");
    let bytes_before_continuation = handshake_bytes
        .checked_add(reconciliation_bytes)
        .and_then(|bytes| bytes.checked_add(fixed_control_bytes))
        .and_then(|bytes| bytes.checked_add(control_transfer_bytes))
        .expect("selected pre-Event byte bound");
    let continuation_bytes = event_interest_exchange_bytes
        .checked_add(defer_bytes)
        .expect("Event continuation byte bound");
    assert!(
        u64::try_from(MAX_CONTACT_BYTES)
            .expect("contact byte limit fits u64")
            .checked_sub(bytes_before_continuation)
            .is_some_and(|remaining| remaining >= continuation_bytes),
        "control must leave byte budget for EventInterest and authenticated defer"
    );
}

#[test]
fn v3_receiver_authorizes_a_priority_winner_beyond_contact_capacity() {
    let ids = (0..=MAX_CONTACT_ITEMS)
        .map(|index| {
            let mut bytes = [0u8; 32];
            bytes[28..].copy_from_slice(
                &u32::try_from(index)
                    .expect("test index fits u32")
                    .to_be_bytes(),
            );
            EventTransferId::new(bytes)
        })
        .collect::<Vec<_>>();
    let priority_tail = *ids.last().expect("nonempty difference");

    // Initiator source -> responder receiver. The globally priority-ordered
    // sender may choose the final canonical ID instead of the lexicographic
    // prefix, and the receiver authorizes it from the full mirror set.
    let to_responder = EventDifference {
        local_only: Vec::new(),
        remote_only: ids.clone(),
    };
    let mut responder = TransferAuthorization::for_peer(
        &to_responder,
        EventDirection::ToSessionResponder,
        MAX_CONTACT_ITEMS,
    )
    .expect("ordered responder difference");
    assert_eq!(responder.finish_remaining(), MAX_CONTACT_ITEMS + 1);
    assert!(responder.authorize(priority_tail));
    assert!(
        !responder.authorize(priority_tail),
        "replay is not authorized"
    );
    for id in ids.iter().take(MAX_CONTACT_ITEMS - 1).copied() {
        assert!(responder.authorize(id));
    }
    assert_eq!(responder.finish_remaining(), 1);
    assert!(
        !responder.authorize(ids[MAX_CONTACT_ITEMS - 1]),
        "full-difference membership must not bypass the separate contact cap"
    );

    // Responder source -> initiator receiver uses the same full-set check
    // in its v3 source-push branch, independently of canonical ID rank.
    let mut initiator =
        TransferAuthorization::new(&ids, MAX_CONTACT_ITEMS).expect("ordered initiator difference");
    assert_eq!(initiator.finish_remaining(), MAX_CONTACT_ITEMS + 1);
    assert!(initiator.authorize(priority_tail));
    assert!(
        !initiator.authorize(priority_tail),
        "replay is not authorized"
    );
}
