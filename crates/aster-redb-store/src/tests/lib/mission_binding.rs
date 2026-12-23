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

#[test]
fn security_profile_policy_binding_is_additive_to_legacy_store_bytes() {
    let file = TestFile::new("security-profile-policy-additive");
    let authority = [0xa1; 32];
    let retained = item(0xa2);

    let legacy = Store::open_for_mission(&file.0, authority).expect("legacy mission store");
    legacy
        .apply(retained, b"legacy retained bytes")
        .expect("retain legacy item");
    assert_eq!(
        legacy
            .security_profile_policy_binding()
            .expect("legacy binding read"),
        None
    );
    drop(legacy);

    let database = redb::Builder::new()
        .open_read_only(&file.0)
        .expect("legacy read-only store");
    let read = database.begin_read().expect("legacy read transaction");
    assert!(
        !read
            .list_tables()
            .expect("legacy table names")
            .any(|table| table.name() == SECURITY_PROFILE_POLICY.name()),
        "legacy open must not create the additive policy table"
    );
    drop(read);
    drop(database);

    let rebound = Store::open_for_mission(&file.0, authority).expect("legacy reopen");
    assert_eq!(
        rebound
            .security_profile_policy_binding()
            .expect("legacy reopen binding read"),
        None
    );
    assert_eq!(
        rebound.get(retained).expect("legacy retained item"),
        Some(b"legacy retained bytes".to_vec())
    );
    drop(rebound);

    let policy_bound =
        Store::open_for_mission_with_security_profile_policy(&file.0, authority, 0x0002, 7)
            .expect("additive policy bind");
    assert_eq!(
        policy_bound
            .security_profile_policy_binding()
            .expect("policy binding read"),
        Some(SecurityProfilePolicyBinding {
            mission_authority: authority,
            profile_id: 0x0002,
            policy_generation: 7,
        })
    );
    assert_eq!(
        policy_bound.get(retained).expect("retained after bind"),
        Some(b"legacy retained bytes".to_vec())
    );
}

#[test]
fn zero_security_policy_generation_is_rejected_without_creating_a_store() {
    let file = TestFile::new("security-profile-policy-zero-generation");
    assert!(matches!(
        Store::open_for_mission_with_security_profile_policy(&file.0, [0xa0; 32], 0x0002, 0,),
        Err(StoreError::SecurityProfilePolicyInvariant(
            "policy generation must be nonzero"
        ))
    ));
    assert!(!file.0.exists());
}

#[test]
fn wrong_security_profile_reopen_is_read_only_and_exact() {
    let file = TestFile::new("security-profile-policy-wrong-profile");
    let authority = [0xb1; 32];
    let store =
        Store::open_for_mission_with_security_profile_policy(&file.0, authority, 0x0002, 11)
            .expect("initial policy bind");
    let binding = store
        .security_profile_policy_binding()
        .expect("binding read")
        .expect("binding present");
    assert_eq!(binding.mission_authority(), authority);
    assert_eq!(binding.profile_id(), 0x0002);
    assert_eq!(binding.policy_generation(), 11);
    drop(store);

    let bytes_before = std::fs::read(&file.0).expect("bound store bytes");
    assert!(matches!(
        Store::open_for_mission_with_security_profile_policy(&file.0, authority, 0x0003, 11,),
        Err(StoreError::SecurityProfileMismatch {
            bound: 0x0002,
            received: 0x0003,
        })
    ));
    assert_eq!(
        std::fs::read(&file.0).expect("bytes after ordinary wrong-profile reopen"),
        bytes_before
    );

    assert!(matches!(
        Store::open_for_mission_and_bind_security_profile_policy(&file.0, authority, 0x0003, 12,),
        Err(StoreError::SecurityProfileMismatch {
            bound: 0x0002,
            received: 0x0003,
        })
    ));
    assert_eq!(
        std::fs::read(&file.0).expect("bytes after explicit wrong-profile bind"),
        bytes_before
    );

    let reopened =
        Store::open_for_mission_with_security_profile_policy(&file.0, authority, 0x0002, 11)
            .expect("exact policy reopen");
    assert_eq!(
        reopened
            .security_profile_policy_binding()
            .expect("reopened binding"),
        Some(binding)
    );
}

#[test]
fn security_policy_generation_high_water_advances_only_through_explicit_bind() {
    let file = TestFile::new("security-profile-policy-generation");
    let authority = [0xc1; 32];
    let initial =
        Store::open_for_mission_with_security_profile_policy(&file.0, authority, 0x0002, 21)
            .expect("initial policy bind");
    drop(initial);

    let same = Store::open_for_mission_with_security_profile_policy(&file.0, authority, 0x0002, 21)
        .expect("same-generation reopen");
    drop(same);

    let bytes_before_advance = std::fs::read(&file.0).expect("pre-advance store bytes");
    assert!(matches!(
        Store::open_for_mission_with_security_profile_policy(&file.0, authority, 0x0002, 22,),
        Err(StoreError::SecurityPolicyGenerationAdvanceRequired {
            high_water: 21,
            received: 22,
        })
    ));
    assert_eq!(
        std::fs::read(&file.0).expect("bytes after implicit advance rejection"),
        bytes_before_advance
    );

    let advanced =
        Store::open_for_mission_and_bind_security_profile_policy(&file.0, authority, 0x0002, 22)
            .expect("explicit policy advance");
    assert_eq!(
        advanced
            .security_profile_policy_binding()
            .expect("advanced binding")
            .expect("advanced binding present")
            .policy_generation(),
        22
    );
    drop(advanced);

    let same_explicit =
        Store::open_for_mission_and_bind_security_profile_policy(&file.0, authority, 0x0002, 22)
            .expect("same explicit bind is idempotent");
    drop(same_explicit);

    let bytes_before_rollback = std::fs::read(&file.0).expect("pre-rollback store bytes");
    assert!(matches!(
        Store::open_for_mission_with_security_profile_policy(&file.0, authority, 0x0002, 21,),
        Err(StoreError::SecurityPolicyGenerationRollback {
            high_water: 22,
            received: 21,
        })
    ));
    assert_eq!(
        std::fs::read(&file.0).expect("bytes after ordinary rollback rejection"),
        bytes_before_rollback
    );
    assert!(matches!(
        Store::open_for_mission_and_bind_security_profile_policy(&file.0, authority, 0x0002, 20,),
        Err(StoreError::SecurityPolicyGenerationRollback {
            high_water: 22,
            received: 20,
        })
    ));
    assert_eq!(
        std::fs::read(&file.0).expect("bytes after explicit rollback rejection"),
        bytes_before_rollback
    );
}
