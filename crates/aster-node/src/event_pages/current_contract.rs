use super::*;

#[test]
fn retired_active_wire_discriminant_is_rejected() {
    for mode in [1, 2] {
        let mut bytes = vec![1, 2, 2];
        bytes.extend([0x5a; 32]);
        bytes.push(mode);
        if mode == 1 {
            bytes.extend(1_u32.to_be_bytes());
            bytes.extend([0x36; 32]);
        }
        assert!(EventTurnPlanV1::decode(&bytes).is_err());
    }
}

#[test]
fn current_plans_preserve_scheduling_and_authenticated_context() {
    let offer = TransferProfileOfferV1::for_semantic_version(9).unwrap();
    let negotiated = negotiate_transfer_profiles_for_semantic_version(9, &offer, &offer).unwrap();
    let digest = transfer_profile_digest(&offer, &offer, &negotiated);
    let ids = [
        EventTransferId::new([1; 32]),
        EventTransferId::new([2; 32]),
        EventTransferId::new([3; 32]),
    ];
    let metadata = [
        AuthenticatedEventMetadata {
            id: ids[0],
            acceptance_order: 3,
            priority: Priority::Routine,
            ttl_ms: None,
            tombstone: false,
            source_bytes: 128,
        },
        AuthenticatedEventMetadata {
            id: ids[1],
            acceptance_order: 1,
            priority: Priority::Routine,
            ttl_ms: None,
            tombstone: false,
            source_bytes: 128,
        },
        AuthenticatedEventMetadata {
            id: ids[2],
            acceptance_order: 2,
            priority: Priority::Routine,
            ttl_ms: None,
            tombstone: false,
            source_bytes: 128,
        },
    ];
    let limits = EventPageScheduleLimits {
        item_capacity: 1,
        frame_capacity: 3,
        turn_bytes: 65536,
        max_protected_frame_bytes: MAX_CHANGE_PAGE_PROTECTED_BYTES,
        page_target_entries: 1,
        finite_page_target_entries: 1,
    };
    for direction in [
        EventDirection::ToSessionInitiator,
        EventDirection::ToSessionResponder,
    ] {
        for difference in [
            LocalEventSendDifference::Exact(&ids),
            LocalEventSendDifference::Blind,
        ] {
            let mut cursor = [None; 4];
            for index in [1, 2, 0, 1] {
                let built = build_local_event_send_plan_with_limits(
                    direction,
                    digest,
                    &negotiated,
                    difference,
                    &metadata,
                    false,
                    limits,
                    cursor,
                )
                .unwrap();
                assert_eq!(built.scheduled, vec![ids[index]]);
                assert_eq!(built.scheduled_metadata, vec![metadata[index]]);
                cursor = built.last_attempted_by_priority;
                assert_eq!(
                    cursor[Priority::Routine as usize],
                    Some(EventPageSchedulePosition {
                        acceptance_order: metadata[index].acceptance_order,
                        id: ids[index]
                    })
                );
                let tag = match &built.plan {
                    EventTurnPlanV1::PageActive {
                        difference_count,
                        scheduled_count,
                        unscheduled_count,
                        set_commitment,
                        ..
                    } => {
                        assert_eq!(
                            (*difference_count, *scheduled_count, *unscheduled_count),
                            (3, 1, 2)
                        );
                        assert_eq!(
                            *set_commitment,
                            event_difference_set_commitment(&ids).unwrap()
                        );
                        1
                    }
                    EventTurnPlanV1::PageBlindActive {
                        scheduled_count,
                        unscheduled_count,
                        ..
                    } => {
                        assert_eq!((*scheduled_count, *unscheduled_count), (1, 2));
                        5
                    }
                    other => panic!("unexpected plan: {other:?}"),
                };
                assert_eq!(
                    tag,
                    match difference {
                        LocalEventSendDifference::Exact(_) => 1,
                        LocalEventSendDifference::Blind => 5,
                    }
                );
                let bytes = built.plan.encode().unwrap();
                assert_eq!(bytes[1], tag);
                assert_eq!(EventTurnPlanV1::decode(&bytes).unwrap(), built.plan);
                validate_remote_event_send_plan(
                    &built.plan,
                    direction,
                    digest,
                    &negotiated,
                    difference,
                    false,
                )
                .unwrap();
                validate_remote_event_page_budget(&built.plan, limits).unwrap();
                assert!(
                    validate_remote_event_page_budget(
                        &built.plan,
                        EventPageScheduleLimits {
                            item_capacity: 0,
                            ..limits
                        }
                    )
                    .is_err()
                );
                assert!(
                    validate_remote_event_send_plan(
                        &built.plan,
                        direction,
                        [0; 32],
                        &negotiated,
                        difference,
                        false
                    )
                    .is_err()
                );
                let other_direction = match direction {
                    EventDirection::ToSessionInitiator => EventDirection::ToSessionResponder,
                    EventDirection::ToSessionResponder => EventDirection::ToSessionInitiator,
                };
                assert!(
                    validate_remote_event_send_plan(
                        &built.plan,
                        other_direction,
                        digest,
                        &negotiated,
                        difference,
                        false
                    )
                    .is_err()
                );
                assert!(
                    validate_remote_event_send_plan(
                        &built.plan,
                        direction,
                        digest,
                        &negotiated,
                        LocalEventSendDifference::Exact(&ids[..2]),
                        false
                    )
                    .is_err()
                );
            }
        }
        for suppressed in [false, true] {
            let built = build_local_event_send_plan_with_limits(
                direction,
                digest,
                &negotiated,
                LocalEventSendDifference::Exact(&[]),
                &[],
                suppressed,
                limits,
                [None; 4],
            )
            .unwrap();
            assert!(built.scheduled.is_empty());
            assert!(built.scheduled_metadata.is_empty());
            assert_eq!(built.last_attempted_by_priority, [None; 4]);
            let expected = if suppressed {
                EventTurnPlanV1::Suppressed {
                    direction,
                    transfer_profile_digest: digest,
                }
            } else {
                EventTurnPlanV1::Empty {
                    direction,
                    transfer_profile_digest: digest,
                    selected_profile: TransferProfileId::EventPagesV1,
                    set_commitment: empty_set_commitment(),
                }
            };
            assert_eq!(built.plan, expected);
            let bytes = built.plan.encode().unwrap();
            assert_eq!(bytes[1], if suppressed { 4 } else { 3 });
            assert_eq!(EventTurnPlanV1::decode(&bytes).unwrap(), expected);
            validate_remote_event_send_plan(
                &built.plan,
                direction,
                digest,
                &negotiated,
                LocalEventSendDifference::Exact(&[]),
                suppressed,
            )
            .unwrap();
        }
    }
}
