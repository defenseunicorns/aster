use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use aster_mesh::engine::EnvelopeHeader;
use aster_mesh::{
    BridgeAuthorizationLink, CausalStamp, DataClass, Dot, ProvisioningAccess,
    ReferenceEnvelopeSealer, ReferenceProvisioner, SelectedBridgeAuthorizationPolicy,
    SelectedBridgeNarrowingPolicy, SelectedEventBridgeAdapter, VersionVector,
};

use super::*;

static NEXT_PATH: AtomicU64 = AtomicU64::new(0);

struct TestFile(PathBuf);
impl TestFile {
    fn new(name: &str) -> Self {
        let sequence = NEXT_PATH.fetch_add(1, Ordering::Relaxed);
        Self(std::env::temp_dir().join(format!(
            "aster-redb-bridge-{name}-{}-{sequence}.redb",
            std::process::id()
        )))
    }
}
impl Drop for TestFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn auth(
    authority: NodeId,
    sequence: u64,
    previous: Option<[u8; 32]>,
    key: [u8; 32],
    generation: u64,
    enabled: bool,
    byte: u8,
) -> AuthorizationRecord {
    let exact_bytes = vec![byte; 64];
    AuthorizationRecord {
        envelope_id: digest(&exact_bytes),
        authority_id: authority,
        control_signer: [0x55; 32],
        control_sequence: sequence,
        previous_control_id: previous,
        authorization_key: key,
        generation,
        enabled,
        exact_bytes,
    }
}

fn route(
    authorization: [u8; 32],
    source_byte: u8,
    wrapper_byte: u8,
    route_byte: u8,
    hops: u8,
) -> EventRouteRecord {
    let exact_source_bytes = vec![source_byte; 96];
    let exact_wrapper_bytes = vec![wrapper_byte; 112];
    EventRouteRecord {
        wrapper_envelope_id: digest(&exact_wrapper_bytes),
        bridge_route_id: [route_byte; 32],
        origin_envelope_id: digest(&exact_source_bytes),
        source_item_id: [0x33; 32],
        publisher: [0x44; 32],
        origin_scope: Scope::new("demo/alpha").expect("scope"),
        origin_route_epoch: 1,
        current_scope: Scope::new("demo/root").expect("scope"),
        current_route_epoch: 2,
        topic: Topic::new("events").expect("topic"),
        priority: Priority::Priority,
        event_sequence: 7,
        ttl_ms: Some(60_000),
        hop_count: hops,
        authorization_envelope_ids: vec![authorization; usize::from(hops)],
        exact_wrapper_bytes: Arc::from(exact_wrapper_bytes),
        exact_source_bytes: Arc::from(exact_source_bytes),
    }
}

#[test]
fn contiguous_authorization_high_water_and_disable_are_atomic() {
    let file = TestFile::new("authorization");
    let authority = [0x11; 32];
    let store = Store::open_for_mission(&file.0, authority).expect("open");
    let first = auth(authority, 1, None, [0x77; 32], 1, true, 1);
    assert!(matches!(
        store.commit_bridge_authorization_record(&first),
        Ok(SelectedBridgeAuthorizationCommitOutcome::Applied { sequence: 1, .. })
    ));
    assert!(matches!(
        store.commit_bridge_authorization_record(&first),
        Ok(SelectedBridgeAuthorizationCommitOutcome::Duplicate { sequence: 1, .. })
    ));
    let active_route = route(first.envelope_id, 51, 52, 53, 1);
    store
        .commit_bridge_event_route_record(&active_route)
        .expect("active route");

    let rollback = auth(
        authority,
        2,
        Some(first.envelope_id),
        [0x77; 32],
        1,
        false,
        2,
    );
    assert!(matches!(
        store.commit_bridge_authorization_record(&rollback),
        Err(StoreError::Bridge(
            BridgeStoreError::AuthorizationGenerationRollback { .. }
        ))
    ));
    assert_eq!(
        store
            .selected_bridge_stats()
            .expect("stats")
            .authorization_head_sequence,
        1
    );
    assert!(
        store
            .active_selected_bridge_event_route_candidate(
                active_route.origin_envelope_id,
                &active_route.current_scope,
                active_route.current_route_epoch,
            )
            .expect("rollback keeps active route")
            .is_some()
    );

    let disable = auth(
        authority,
        2,
        Some(first.envelope_id),
        [0x77; 32],
        2,
        false,
        3,
    );
    store
        .commit_bridge_authorization_record(&disable)
        .expect("disable");
    let candidates = store
        .selected_bridge_authorization_candidates(8)
        .expect("candidates");
    assert_eq!(candidates.len(), 2);
    assert!(!candidates[1].is_enabled());
    assert_eq!(candidates[1].exact_bytes(), disable.exact_bytes);
    assert!(
        store
            .active_selected_bridge_event_route_candidate(
                active_route.origin_envelope_id,
                &active_route.current_scope,
                active_route.current_route_epoch,
            )
            .expect("disable clears active route")
            .is_none()
    );
}

#[test]
fn route_commit_deduplicates_source_and_selects_deterministic_rank() {
    let file = TestFile::new("routes");
    let authority = [0x12; 32];
    let store = Store::open_for_mission(&file.0, authority).expect("open");
    let control = auth(authority, 1, None, [0x70; 32], 1, true, 4);
    store
        .commit_bridge_authorization_record(&control)
        .expect("control");

    let longer = route(control.envelope_id, 8, 9, 9, 2);
    // Unit fixtures repeat one authorization solely to exercise rank length;
    // the production capability requires one exact authorization per hop.
    let mut longer = longer;
    longer.authorization_envelope_ids = vec![control.envelope_id, control.envelope_id];
    // Internal validation rejects duplicate hop authorization IDs, so use a
    // second independent authorization chain link/key for the second hop.
    let second = auth(
        authority,
        2,
        Some(control.envelope_id),
        [0x71; 32],
        1,
        true,
        5,
    );
    store
        .commit_bridge_authorization_record(&second)
        .expect("second control");
    longer.authorization_envelope_ids[1] = second.envelope_id;
    store
        .commit_bridge_event_route_record(&longer)
        .expect("long route");

    let shorter = route(control.envelope_id, 8, 10, 8, 1);
    assert!(matches!(
        store.commit_bridge_event_route_record(&shorter),
        Ok(SelectedBridgeEventRouteCommitOutcome::Active {
            replaced: Some(_),
            ..
        })
    ));
    let stats = store.selected_bridge_stats().expect("stats");
    assert_eq!(stats.event_sources, 1);
    assert_eq!(stats.event_routes, 2);
    let active = store
        .active_selected_bridge_event_route_candidate(
            shorter.origin_envelope_id,
            &shorter.current_scope,
            shorter.current_route_epoch,
        )
        .expect("active")
        .expect("route");
    assert_eq!(active.wrapper_envelope_id(), shorter.wrapper_envelope_id);
    assert_eq!(
        active.exact_source_bytes(),
        shorter.exact_source_bytes.as_ref()
    );
}

#[test]
fn reopen_keeps_candidates_but_requires_fresh_promotion_for_active_route() {
    let file = TestFile::new("reopen");
    let authority = [0x13; 32];
    let control = auth(authority, 1, None, [0x72; 32], 1, true, 6);
    let candidate = route(control.envelope_id, 11, 12, 7, 1);
    {
        let store = Store::open_for_mission(&file.0, authority).expect("open");
        store
            .commit_bridge_authorization_record(&control)
            .expect("control");
        store
            .commit_bridge_event_route_record(&candidate)
            .expect("route");
        assert!(
            store
                .active_selected_bridge_event_route_candidate(
                    candidate.origin_envelope_id,
                    &candidate.current_scope,
                    candidate.current_route_epoch
                )
                .expect("active")
                .is_some()
        );
    }
    let store = Store::open_for_mission(&file.0, authority).expect("reopen");
    assert!(
        store
            .active_selected_bridge_event_route_candidate(
                candidate.origin_envelope_id,
                &candidate.current_scope,
                candidate.current_route_epoch
            )
            .expect("inactive after restart")
            .is_none()
    );
    assert_eq!(
        store
            .selected_bridge_event_route_candidates(8)
            .expect("candidates")
            .len(),
        1
    );
    assert!(matches!(
        store.commit_bridge_event_route_record(&candidate),
        Ok(SelectedBridgeEventRouteCommitOutcome::Active { replaced: None, .. })
    ));
}

#[test]
fn ordinary_reserve_rejection_rolls_back_and_remains_reopenable() {
    let file = TestFile::new("quota");
    let authority = [0x14; 32];
    let limits = StoreLimits::new(
        crate::MAX_CONTROL_ITEMS + crate::custody::CUSTODY_EMERGENCY_ITEM_RESERVE + 1,
        crate::MAX_CONTROL_BYTES + crate::custody::CUSTODY_EMERGENCY_BYTE_RESERVE + 1_024,
    )
    .expect("limits");
    let store = Store::open_with_limits_for_mission(&file.0, limits, authority).expect("open");
    let control = auth(authority, 1, None, [0x73; 32], 1, true, 7);
    store
        .commit_bridge_authorization_record(&control)
        .expect("control");
    let candidate = route(control.envelope_id, 13, 14, 6, 1);
    assert!(matches!(
        store.commit_bridge_event_route_record(&candidate),
        Err(StoreError::ItemLimitExceeded { .. })
    ));
    let stats = store.selected_bridge_stats().expect("stats");
    assert_eq!(stats.authorizations, 1);
    assert_eq!(stats.event_sources, 0);
    assert_eq!(stats.event_routes, 0);
    drop(store);
    let reopened = Store::open_with_limits_for_mission(&file.0, limits, authority)
        .expect("reserve-aware state reopens");
    assert_eq!(
        reopened
            .selected_bridge_stats()
            .expect("reopened stats")
            .authorizations,
        1
    );
}

#[test]
fn open_audit_rejects_exact_source_corruption() {
    let file = TestFile::new("audit");
    let authority = [0x15; 32];
    let control = auth(authority, 1, None, [0x74; 32], 1, true, 8);
    let candidate = route(control.envelope_id, 15, 16, 5, 1);
    {
        let store = Store::open_for_mission(&file.0, authority).expect("open");
        store
            .commit_bridge_authorization_record(&control)
            .expect("control");
        store
            .commit_bridge_event_route_record(&candidate)
            .expect("route");
        let write = store.database.begin_write().expect("write");
        write
            .open_table(BRIDGE_EVENT_SOURCES)
            .expect("sources")
            .insert(
                candidate.origin_envelope_id.as_slice(),
                b"corrupt".as_slice(),
            )
            .expect("corrupt");
        write.commit().expect("commit corruption");
    }
    assert!(matches!(
        Store::open_for_mission(&file.0, authority),
        Err(StoreError::Bridge(BridgeStoreError::Invariant(_)))
    ));
}

#[test]
fn candidate_pages_reach_every_authorization_and_route() {
    let file = TestFile::new("candidate-pages");
    let authority = [0x16; 32];
    let store = Store::open_for_mission(&file.0, authority).expect("open");
    let first = auth(authority, 1, None, [0x81; 32], 1, true, 21);
    let second = auth(
        authority,
        2,
        Some(first.envelope_id),
        [0x82; 32],
        1,
        true,
        22,
    );
    let third = auth(
        authority,
        3,
        Some(second.envelope_id),
        [0x83; 32],
        1,
        true,
        23,
    );
    for control in [&first, &second, &third] {
        store
            .commit_bridge_authorization_record(control)
            .expect("control");
    }
    let first_page = store
        .selected_bridge_authorization_candidates_after(None, 2)
        .expect("first authorization page");
    let second_page = store
        .selected_bridge_authorization_candidates_after(Some(first_page[1].control_sequence()), 2)
        .expect("second authorization page");
    assert_eq!(
        first_page
            .iter()
            .chain(&second_page)
            .map(StoredSelectedBridgeAuthorizationCandidate::control_sequence)
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );

    let routes = [
        route(first.envelope_id, 31, 32, 41, 1),
        route(first.envelope_id, 31, 33, 42, 1),
        route(first.envelope_id, 31, 34, 43, 1),
    ];
    for candidate in &routes {
        store
            .commit_bridge_event_route_record(candidate)
            .expect("route");
    }
    let first_page = store
        .selected_bridge_event_route_candidates_after(None, 2)
        .expect("first route page");
    let second_page = store
        .selected_bridge_event_route_candidates_after(Some(first_page[1].wrapper_envelope_id()), 2)
        .expect("second route page");
    let mut expected = routes
        .iter()
        .map(|route| route.wrapper_envelope_id)
        .collect::<Vec<_>>();
    expected.sort_unstable();
    assert_eq!(
        first_page
            .iter()
            .chain(&second_page)
            .map(StoredSelectedBridgeEventRouteCandidate::wrapper_envelope_id)
            .collect::<Vec<_>>(),
        expected
    );
    assert!(std::sync::Arc::ptr_eq(
        &first_page[0].exact_source_bytes,
        &first_page[1].exact_source_bytes,
    ));
}

#[test]
fn core_verified_capabilities_gate_commit_and_reopen_promotion() {
    let file = TestFile::new("core-capability");
    let alpha = Scope::new("demo/alpha").expect("alpha scope");
    let parent = Scope::new("demo/parent").expect("parent scope");
    let topic = Topic::new("ops").expect("topic");
    let alpha_relay = ProvisioningAccess::relay(alpha.clone(), vec![1]).expect("alpha relay");
    let parent_relay = ProvisioningAccess::relay(parent.clone(), vec![2]).expect("parent relay");
    let mut provisioner = ReferenceProvisioner::from_seed([0xc8; 32]).expect("provisioner");
    let mut authority = provisioner
        .issue_control_authority(&[alpha_relay.clone(), parent_relay.clone()])
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("authority");
    let mut bridge = provisioner
        .issue_node(&[alpha_relay, parent_relay])
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("bridge");
    let mut publisher = provisioner
        .issue_node(&[
            ProvisioningAccess::member(alpha.clone(), vec![1], vec![topic.clone()])
                .expect("publisher access"),
        ])
        .and_then(ReferenceEnvelopeSealer::open)
        .expect("publisher");

    let enrollment = SelectedEventBridgeAdapter::create_enrollment(&bridge, &alpha, 1, &parent, 2)
        .expect("enrollment");
    let enrollment = SelectedEventBridgeAdapter::verify_enrollment(&authority, &enrollment)
        .expect("verified enrollment");
    let policy =
        SelectedBridgeAuthorizationPolicy::new(vec![topic.clone()], vec![Priority::Immediate], 1)
            .expect("policy");
    let authorization = SelectedEventBridgeAdapter::issue_authorization(
        &mut authority,
        &enrollment,
        BridgeAuthorizationLink::new(1, None, 1).expect("link"),
        &policy,
    )
    .expect("authorization");
    let authority_id = authorization.authority_id();
    let store = Store::open_for_mission(&file.0, authority_id).expect("store");
    store
        .commit_verified_selected_bridge_authorization(&authorization)
        .expect("commit authorization capability");

    let payload = b"opaque outside the source and target providers";
    let header = EnvelopeHeader {
        class: DataClass::Event,
        topic: topic.clone(),
        scope: alpha,
        priority: Priority::Immediate,
        stamp: CausalStamp {
            dot: Dot {
                publisher: publisher.identity(),
                counter: 1,
            },
            context: VersionVector::default(),
        },
        event_sequence: Some(1),
        logical_key: b"bridge-event".to_vec(),
        blob_route: None,
        ttl_ms: None,
        content_len: payload.len() as u64,
        tombstone: false,
        key_epoch: 1,
    };
    let source = publisher.seal_event(&header, payload).expect("source seal");
    let narrowing = SelectedBridgeNarrowingPolicy::new(vec![topic], vec![Priority::Immediate])
        .expect("narrowing");
    let route = SelectedEventBridgeAdapter::create_first_hop(
        &mut bridge,
        &source.bytes,
        authorization.envelope_id(),
        &[&authorization],
        &narrowing,
        0,
        false,
    )
    .expect("verified route");
    store
        .commit_verified_selected_bridge_event_route(&route)
        .expect("commit route capability");
    let origin = route.origin_envelope_id();
    let current_scope = route.current_scope().clone();
    let current_epoch = route.current_route_epoch();
    drop(store);

    let reopened = Store::open_for_mission(&file.0, authority_id).expect("reopen");
    assert!(
        reopened
            .active_selected_bridge_event_route_candidate(origin, &current_scope, current_epoch)
            .expect("inactive projection")
            .is_none()
    );
    let authorization_candidate = reopened
        .selected_bridge_authorization_candidates(1)
        .expect("authorization candidate")
        .pop()
        .expect("one authorization");
    let route_candidate = reopened
        .selected_bridge_event_route_candidates(1)
        .expect("route candidate")
        .pop()
        .expect("one route");
    let fresh_authorization = SelectedEventBridgeAdapter::verify_authorization(
        &authority,
        authorization_candidate.exact_bytes(),
    )
    .expect("fresh authorization verification");
    let fresh_route = SelectedEventBridgeAdapter::verify_event_route(
        &bridge,
        route_candidate.exact_wrapper_bytes(),
        route_candidate.exact_source_bytes(),
        &[&fresh_authorization],
    )
    .expect("fresh route verification");
    reopened
        .commit_verified_selected_bridge_event_route(&fresh_route)
        .expect("fresh promotion");
    assert!(
        reopened
            .active_selected_bridge_event_route_candidate(origin, &current_scope, current_epoch)
            .expect("active projection")
            .is_some()
    );
}
