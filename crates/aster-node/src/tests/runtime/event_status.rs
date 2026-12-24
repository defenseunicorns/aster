use super::*;

#[test]
fn node_receipt_aggregates_data_counts_across_successful_contacts() {
    let mut total = NodeReceipt::default();
    let first = PeerReceipt {
        offered: 2,
        fetched: 3,
        inserted: 2,
        duplicates: 1,
        remaining: 4,
        event_uni_turns_sent: 1,
        event_pages_sent: 2,
        event_page_entries_sent: 3,
        event_page_bytes_sent: 4,
        event_page_unscheduled: 5,
        receiptful_event_offers: 6,
        mutable_remaining: 5,
        deferred_mutable_lanes: 1,
        ..PeerReceipt::default()
    };
    let second = PeerReceipt {
        offered: 7,
        fetched: 11,
        inserted: 6,
        duplicates: 5,
        remaining: 13,
        event_uni_turns_sent: 7,
        event_pages_sent: 11,
        event_page_entries_sent: 13,
        event_page_bytes_sent: 17,
        event_page_unscheduled: 19,
        receiptful_event_offers: 23,
        mutable_remaining: 17,
        deferred_mutable_lanes: 2,
        ..PeerReceipt::default()
    };

    account_data_receipt(&mut total, &first).expect("first successful contact");
    account_data_receipt(&mut total, &second).expect("second successful contact");

    assert_eq!(total.data_offered, 9);
    assert_eq!(total.data_fetched, 14);
    assert_eq!(total.data_inserted, 8);
    assert_eq!(total.data_duplicates, 6);
    assert_eq!(total.data_remaining, 17);
    assert_eq!(total.event_uni_turns_sent, 8);
    assert_eq!(total.event_pages_sent, 13);
    assert_eq!(total.event_page_entries_sent, 16);
    assert_eq!(total.event_page_bytes_sent, 21);
    assert_eq!(total.event_page_unscheduled, 24);
    assert_eq!(total.receiptful_event_offers, 29);
    assert_eq!(total.mutable_remaining, 22);
    assert_eq!(total.deferred_mutable_lanes, 3);
}

#[test]
fn node_receipt_data_accounting_fails_atomically_on_overflow() {
    let mut total = NodeReceipt {
        data_offered: 41,
        data_fetched: u64::MAX,
        ..NodeReceipt::default()
    };
    let before = total.clone();
    let contact = PeerReceipt {
        offered: 1,
        fetched: 1,
        ..PeerReceipt::default()
    };

    let error = account_data_receipt(&mut total, &contact).expect_err("overflow must fail");

    assert!(matches!(
        error,
        NodeError::Protocol(message)
            if message == "aggregate data fetched count overflow"
    ));
    assert_eq!(total, before);
}

#[test]
fn node_receipt_page_accounting_fails_atomically_on_overflow() {
    let mut total = NodeReceipt {
        data_offered: 41,
        event_page_entries_sent: u64::MAX,
        ..NodeReceipt::default()
    };
    let before = total.clone();
    let contact = PeerReceipt {
        offered: 1,
        event_page_entries_sent: 1,
        ..PeerReceipt::default()
    };

    let error = account_data_receipt(&mut total, &contact).expect_err("overflow must fail");

    assert!(matches!(
        error,
        NodeError::Protocol(message)
            if message == "aggregate Event page entries sent count overflow"
    ));
    assert_eq!(total, before);
}

#[test]
fn operation_audit_failed_status_retains_last_verified_metrics() {
    let state = root("operation-audit-cached-status");
    fs::create_dir_all(&state).unwrap();
    let store = Store::open_for_mission(
        state.join(STORE_FILE),
        test_mission().mission_authority_id(),
    )
    .unwrap();
    let policy = store.event_replication_policy_snapshot().unwrap();
    let mut tracker = SelectedEventStatusTracker::new(BTreeSet::new(), false);
    let before = tracker
        .snapshot(&store, &policy, 0, EventEmissionPolicy::Normal)
        .unwrap();
    store
        .apply(ItemId::new([0x19; 32]), b"later opaque work")
        .unwrap();
    assert_eq!(store.aggregate_usage().unwrap().items, 1);
    tracker.operation_audit.state = EventOperationAuditState::Failed;
    let failed = tracker
        .snapshot(&store, &policy, 3, EventEmissionPolicy::ReceiveOnly)
        .unwrap();
    assert_eq!(
        failed.store_usage, before.store_usage,
        "failed audit metrics must be last-known, not newly read authority"
    );
    assert_eq!(failed.failed_contact_attempts, 3);
    assert_eq!(failed.emission_policy, EventEmissionPolicy::ReceiveOnly);
    drop(store);
    fs::remove_dir_all(state).unwrap();
}

#[test]
fn selected_event_status_tracks_policy_work_contact_failure_and_revocation() {
    let state = root("selected-event-status-state-machine");
    fs::create_dir_all(&state).expect("status state root");
    let services = control_test_services([0xd2; 32]);
    let peer = services.member.identity();
    let store = Store::open_for_mission(
        state.join(STORE_FILE),
        services.authority.mission_authority_id(),
    )
    .expect("status store");
    let initial = store
        .event_replication_policy_snapshot()
        .expect("initial status policy");

    let offline = SelectedEventStatusTracker::new(BTreeSet::new(), false)
        .snapshot(&store, &initial, 0, EventEmissionPolicy::ReceiveOnly)
        .expect("offline status");
    assert_eq!(offline.sync, EventSyncStatus::Offline);
    assert_eq!(offline.emission_policy, EventEmissionPolicy::ReceiveOnly);
    assert_eq!(offline.store_usage.items, 0);
    assert_eq!(offline.store_usage.payload_bytes, 0);
    assert_eq!(offline.store_limits, store.limits());
    assert_eq!(offline.event_operation_capacity.stats.records_total, 0);
    assert_eq!(offline.event_operation_capacity.stats.logical_bytes, 0);
    assert_eq!(offline.pending_deliveries, 0);
    assert_eq!(offline.authenticated_contacts, 0);
    assert_eq!(offline.failed_contact_attempts, 0);
    assert!(offline.peers.is_empty());

    let mut tracker = SelectedEventStatusTracker::new(BTreeSet::from([peer]), false);
    let awaiting = tracker
        .snapshot(&store, &initial, 7, EventEmissionPolicy::Normal)
        .expect("awaiting status");
    assert_eq!(awaiting.sync, EventSyncStatus::AwaitingAuthenticatedContact);
    assert_eq!(awaiting.authenticated_contacts, 0);
    assert_eq!(awaiting.failed_contact_attempts, 7);
    assert!(awaiting.peers.is_empty());

    tracker
        .record(&CompletedPeerContact {
            receipt: PeerReceipt {
                mission_peer: Some(peer),
                remaining: 1,
                ..PeerReceipt::default()
            },
            event_policy: ContactEventPolicy::capture(&initial),
        })
        .expect("partial authenticated contact");
    let work_remained = tracker
        .snapshot(&store, &initial, 7, EventEmissionPolicy::Normal)
        .expect("partial-contact status");
    assert_eq!(work_remained.sync, EventSyncStatus::WorkRemained);
    assert_eq!(work_remained.authenticated_contacts, 1);
    assert_eq!(work_remained.failed_contact_attempts, 7);
    assert_eq!(
        work_remained.peers,
        vec![AuthenticatedPeerStatus {
            peer,
            contacts: 1,
            authorization: PeerAuthorization::Active,
            last_contact: ContactSyncStatus::WorkRemained,
        }]
    );

    let selector_key =
        EventSubscriptionKey::new(b"status/policy-change".to_vec()).expect("selector key");
    store
        .create_event_subscription_with_policy(
            &store.test_event_client_context().unwrap(),
            initial.control_policy(),
            &selector_key,
            EventSubscriptionSpec {
                mode: EventSubscriptionMode::Consume,
                topic: services.topic.clone(),
                scope: services.scope.clone(),
                include_descendant_scopes: false,
            },
        )
        .expect("advance selector generation");
    let changed = store
        .event_replication_policy_snapshot()
        .expect("changed status policy");
    let policy_changed = tracker
        .snapshot(&store, &changed, 7, EventEmissionPolicy::Normal)
        .expect("policy-changed status");
    assert_eq!(
        policy_changed.sync,
        EventSyncStatus::PolicyChangedSinceContact
    );
    assert_eq!(
        policy_changed.peers,
        vec![AuthenticatedPeerStatus {
            peer,
            contacts: 1,
            authorization: PeerAuthorization::Active,
            last_contact: ContactSyncStatus::PolicyChangedSinceContact,
        }]
    );

    tracker
        .record(&CompletedPeerContact {
            receipt: PeerReceipt {
                mission_peer: Some(peer),
                ..PeerReceipt::default()
            },
            event_policy: ContactEventPolicy::capture(&changed),
        })
        .expect("fresh completed authenticated contact");
    let complete = tracker
        .snapshot(&store, &changed, 7, EventEmissionPolicy::Normal)
        .expect("fresh complete status");
    assert_eq!(complete.sync, EventSyncStatus::LastContactComplete);
    assert_eq!(complete.authenticated_contacts, 2);
    assert_eq!(
        complete.peers,
        vec![AuthenticatedPeerStatus {
            peer,
            contacts: 2,
            authorization: PeerAuthorization::Active,
            last_contact: ContactSyncStatus::CompleteForLastNegotiatedContact,
        }]
    );

    publish_revocation_control_in_store(&store, &services.authority, peer, 1)
        .expect("revoke configured peer");
    let revoked_policy = store
        .event_replication_policy_snapshot()
        .expect("revoked status policy");
    let revoked = tracker
        .snapshot(&store, &revoked_policy, 7, EventEmissionPolicy::Normal)
        .expect("revoked-peer status");
    assert_eq!(revoked.sync, EventSyncStatus::NoActiveConfiguredPeers);
    assert_eq!(revoked.authenticated_contacts, 2);
    assert_eq!(revoked.failed_contact_attempts, 7);
    assert_eq!(
        revoked.peers,
        vec![AuthenticatedPeerStatus {
            peer,
            contacts: 2,
            authorization: PeerAuthorization::Revoked,
            last_contact: ContactSyncStatus::PolicyChangedSinceContact,
        }]
    );

    drop(store);
    fs::remove_dir_all(state).expect("cleanup status state");
}

#[test]
fn automatic_nearby_status_accepts_only_successfully_authenticated_mission_peers() {
    let peer = [0x7a; 32];
    let mut tracker = SelectedEventStatusTracker::new(BTreeSet::new(), true);
    tracker
        .record(&CompletedPeerContact {
            receipt: PeerReceipt {
                mission_peer: Some(peer),
                ..PeerReceipt::default()
            },
            event_policy: ContactEventPolicy {
                control_head: None,
                selector_generation: 0,
            },
        })
        .expect("authenticated automatic peer");
    assert!(tracker.configured_peers.contains(&peer));
    assert_eq!(
        tracker.authenticated.get(&peer).map(|entry| entry.contacts),
        Some(1)
    );

    let error = tracker
        .record(&CompletedPeerContact {
            receipt: PeerReceipt::default(),
            event_policy: ContactEventPolicy {
                control_head: None,
                selector_generation: 0,
            },
        })
        .expect_err("missing mission authentication must remain rejected");
    assert!(
        error
            .to_string()
            .contains("omitted its authenticated mission peer")
    );
}

#[test]
fn selected_event_status_rejects_invalid_contacts_and_count_overflow_without_mutation() {
    let state = root("selected-event-status-fail-closed");
    fs::create_dir_all(&state).expect("status failure root");
    let services = control_test_services([0xd3; 32]);
    let peer = services.member.identity();
    let other = services.other.identity();
    let store = Store::open_for_mission(
        state.join(STORE_FILE),
        services.authority.mission_authority_id(),
    )
    .expect("status failure store");
    let current = store
        .event_replication_policy_snapshot()
        .expect("status failure policy");
    let policy = ContactEventPolicy::capture(&current);
    let mut tracker = SelectedEventStatusTracker::new(BTreeSet::from([peer]), false);

    let missing = tracker
        .record(&CompletedPeerContact {
            receipt: PeerReceipt::default(),
            event_policy: policy,
        })
        .expect_err("missing authenticated mission peer must fail");
    assert!(matches!(
        missing,
        NodeError::Protocol(message)
            if message == "successful contact omitted its authenticated mission peer"
    ));
    assert!(tracker.authenticated.is_empty());

    let unconfigured = tracker
        .record(&CompletedPeerContact {
            receipt: PeerReceipt {
                mission_peer: Some(other),
                ..PeerReceipt::default()
            },
            event_policy: policy,
        })
        .expect_err("unconfigured authenticated mission peer must fail");
    assert!(matches!(
        unconfigured,
        NodeError::Protocol(message)
            if message == "successful contact identified an unconfigured mission peer"
    ));
    assert!(tracker.authenticated.is_empty());

    tracker.authenticated.insert(
        peer,
        AuthenticatedContactObservation {
            contacts: u64::MAX,
            complete: false,
            policy,
        },
    );
    let overflow = tracker
        .record(&CompletedPeerContact {
            receipt: PeerReceipt {
                mission_peer: Some(peer),
                ..PeerReceipt::default()
            },
            event_policy: policy,
        })
        .expect_err("per-peer authenticated contact overflow must fail");
    assert!(matches!(
        overflow,
        NodeError::Protocol(message) if message == "authenticated contact count overflow"
    ));
    let retained = tracker
        .authenticated
        .get(&peer)
        .expect("overflow preserves prior observation");
    assert_eq!(retained.contacts, u64::MAX);
    assert!(!retained.complete);
    assert_eq!(retained.policy, policy);

    tracker.configured_peers.insert(other);
    tracker.authenticated.insert(
        other,
        AuthenticatedContactObservation {
            contacts: 1,
            complete: true,
            policy,
        },
    );
    let aggregate = tracker
        .snapshot(&store, &current, usize::MAX, EventEmissionPolicy::Normal)
        .expect_err("aggregate authenticated contact overflow must fail");
    assert!(matches!(
        aggregate,
        NodeError::Protocol(message) if message == "authenticated contact count overflow"
    ));
    assert_eq!(tracker.authenticated.len(), 2);
    assert_eq!(tracker.authenticated[&peer].contacts, u64::MAX);
    assert_eq!(tracker.authenticated[&other].contacts, 1);

    drop(store);
    fs::remove_dir_all(state).expect("cleanup status failure state");
}

#[test]
fn selected_event_cardinality_covers_live_route_and_permanent_fence_bounds() {
    let selected = selected_reconciliation_limits().expect("selected limits");
    assert_eq!(selected.cardinality(), MAX_CARDINALITY_LIMIT);
    let reserved = MAX_ROUTE_CACHE_ITEMS
        .checked_add(MAX_CUSTODY_RETIREMENTS)
        .expect("fixed inventory reserves");
    let boundary = u64::try_from(MAX_CARDINALITY_LIMIT)
        .expect("cardinality fits u64")
        .checked_sub(reserved)
        .expect("selected bound covers fixed inventory reserves");
    let accepted = SelectedForwardingConfig::new(
        EventEmissionPolicy::Normal,
        StoreLimits::new(boundary, 1).expect("boundary store limits"),
    );
    validate_forwarding_config(&accepted).expect("exact cardinality boundary");

    let oversized = SelectedForwardingConfig::new(
        EventEmissionPolicy::Normal,
        StoreLimits::new(boundary + 1, 1).expect("oversized store limits"),
    );
    assert!(validate_forwarding_config(&oversized).is_err());

    let overflowing = SelectedForwardingConfig::new(
        EventEmissionPolicy::Normal,
        StoreLimits::new(u64::MAX, 1).expect("overflowing store limits"),
    );
    assert!(validate_forwarding_config(&overflowing).is_err());
}
