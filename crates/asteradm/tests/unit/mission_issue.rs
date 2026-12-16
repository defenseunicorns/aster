use super::*;

#[test]
fn parses_grants_using_existing_name_rules() {
    for value in [
        "member:team/alpha:1:telemetry,messages",
        "relay:team/bravo:0,1,2",
        "content-only:team/charlie:1:telemetry",
    ] {
        assert!(Grant::parse(value).unwrap().access().is_ok());
    }
    for value in [
        "member:team/alpha:1",
        "content-only:team/alpha:1",
        "relay:team/bravo:1:telemetry",
        "unknown:team/alpha:1",
        "member:team/alpha:1:*",
        "relay:team/*:1",
        "relay:team/alpha:*",
        "relay:team/alpha:1,",
        "relay:team/alpha:",
        "relay:team//alpha:1",
        "member:team/alpha:1:telemetry:messages",
        "member:team/alpha:1:telemetry,",
        "member:team/alpha:18446744073709551616:telemetry",
    ] {
        assert!(Grant::parse(value).is_err());
    }
}

#[test]
fn grant_lists_have_canonical_order_and_no_duplicates() {
    assert_eq!(
        Grant::parse("member:team/alpha:2,1,1:telemetry,messages,telemetry").unwrap(),
        Grant::parse("member:team/alpha:1,2:messages,telemetry").unwrap()
    );
}
