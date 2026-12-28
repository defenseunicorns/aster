use super::*;

#[test]
fn mission_binding_precedes_cache_or_semantic_mutation_and_wrong_reopen_is_read_only() {
    let file = TestFile::new("mission-binding");
    let mut first = event_services(0x31);
    let mut second = event_services(0x32);
    let payload = b"mission-bound";
    let header = event_header(
        first.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"mission",
        payload,
        None,
    );
    let sealed = first
        .publisher
        .seal_event(&header, payload)
        .expect("seal Event");
    let route = first
        .relay
        .verify_event(&sealed.bytes)
        .expect("route token");

    let unbound = Store::open(&file.0).expect("unbound compatibility store");
    assert!(matches!(
        unbound.cache_route_verified_event(&route, &sealed.bytes),
        Err(StoreError::MissionNotBound)
    ));
    drop(unbound);

    let bound = Store::open_for_mission(&file.0, first.authority).expect("bind mission");
    assert_eq!(bound.mission_authority(), Some(first.authority));
    bound
        .cache_route_verified_event(&route, &sealed.bytes)
        .expect("cache bound route");

    let other_payload = b"other mission";
    let other_header = event_header(
        second.publisher.identity(),
        1,
        1,
        VersionVector::default(),
        b"other",
        other_payload,
        None,
    );
    let other = second
        .publisher
        .seal_event(&other_header, other_payload)
        .expect("seal other mission");
    let other_route = second
        .relay
        .verify_event(&other.bytes)
        .expect("other route token");
    assert!(matches!(
        bound.cache_route_verified_event(&other_route, &other.bytes),
        Err(StoreError::MissionAuthorityMismatch { .. })
    ));
    drop(bound);

    let bytes_before = std::fs::read(&file.0).expect("read bound store");
    assert!(matches!(
        Store::open_for_mission(&file.0, second.authority),
        Err(StoreError::MissionAuthorityMismatch { .. })
    ));
    assert_eq!(
        std::fs::read(&file.0).expect("read after rejected reopen"),
        bytes_before
    );
}

#[test]
fn numbered_wrong_mission_reopen_preserves_database_bytes() {
    let file = TestFile::new("numbered-wrong-mission");
    let open = |authority| {
        Store::open_numbered_for_mission(
            &file.0,
            StoreLimits::default(),
            BlobDepotLimits::default(),
            EventOperationLimits::DEFAULT,
            authority,
        )
    };
    let authority = [0x31; 32];
    let retained = item(0x42);
    let payload = b"retained across rejected numbered open";
    let store = open(authority).expect("create numbered store");
    store.apply(retained, payload).expect("retain item");
    drop(store);

    let before = std::fs::read(&file.0).expect("snapshot store");
    assert!(matches!(
        open([0x32; 32]),
        Err(StoreError::MissionAuthorityMismatch { bound, received })
            if bound == authority && received == [0x32; 32]
    ));
    assert!(
        std::fs::read(&file.0).expect("read rejected store") == before,
        "wrong-mission open changed database bytes"
    );
    let reopened = open(authority).expect("reopen original mission");
    assert_eq!(
        reopened.get(retained).expect("read item"),
        Some(payload.to_vec())
    );
}
