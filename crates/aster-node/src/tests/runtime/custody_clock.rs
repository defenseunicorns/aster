use super::*;

#[test]
fn injected_custody_clock_clones_share_one_identity_and_tick_source() {
    let clock = NodeCustodyClock::injected([0x81; 16], 41, 1);
    let clone = clock.clone();
    assert!(clock.supports_finite_ttl());
    assert_eq!(clock.sample().expect("first sample").clock_id, [0x81; 16]);
    assert_eq!(clone.sample().expect("second sample").clock_id, [0x81; 16]);
    assert_eq!(clock.sample().expect("third sample").tick_ms, 43);
}

#[cfg(target_os = "macos")]
#[test]
fn platform_compat_macos_custody_clock_is_stable_and_monotonic() {
    let identity = [0x82; 32];
    let first = NodeCustodyClock::open(identity).expect("first macOS custody clock");
    let second = NodeCustodyClock::open(identity).expect("second macOS custody clock");

    assert_eq!(first.clock_id, second.clock_id);
    assert!(!first.supports_finite_ttl());
    let earlier = first.sample().expect("first monotonic sample");
    let later = first.sample().expect("second monotonic sample");
    assert_eq!(earlier.clock_id, later.clock_id);
    assert!(later.tick_ms >= earlier.tick_ms);
}

#[test]
fn canonical_linux_boot_id_decodes_to_one_nonzero_identity() {
    let canonical = b"00112233-4455-6677-8899-aabbccddeeff";
    let expected = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    assert_eq!(parse_linux_boot_id(canonical), Some(expected));
    assert_eq!(
        parse_linux_boot_id(b"00112233-4455-6677-8899-aabbccddeeff\n"),
        Some(expected)
    );

    let identity = [0x42; 32];
    let clock = NodeCustodyClock::open_from_linux_boot_id(
        identity,
        Some(b"00112233-4455-6677-8899-aabbccddeeff\n"),
    )
    .expect("validated Linux custody clock");
    assert!(clock.supports_finite_ttl());

    let mut established_domain = b"linux-boot-id\0".to_vec();
    established_domain.extend_from_slice(b"00112233-4455-6677-8899-aabbccddeeff\n");
    let established = NodeCustodyClock::from_domain(identity, established_domain, true)
        .expect("established Linux custody clock domain");
    assert_eq!(clock.clock_id, established.clock_id);
}

#[test]
fn empty_and_malformed_linux_boot_ids_are_rejected() {
    for malformed in [
        b"".as_slice(),
        b"\n".as_slice(),
        b"00000000-0000-0000-0000-000000000000".as_slice(),
        b"00000000-0000-0000-0000-000000000000\n".as_slice(),
        b"00112233445566778899aabbccddeeff\n".as_slice(),
        b"-0112233-4455-6677-8899-aabbccddeeff\n".as_slice(),
        b"00112233-4455-6677-8899-AABBCCDDEEFF\n".as_slice(),
        b"00112233-4455-6677-8899-aabbccddeefg\n".as_slice(),
        b" 00112233-4455-6677-8899-aabbccddeeff".as_slice(),
        b"00112233-4455-6677-8899-aabbccddeeff ".as_slice(),
        b"00112233-4455-6677-8899-aabbccddeeff\r\n".as_slice(),
        b"00112233-4455-6677-8899-aabbccddeeff\n\n".as_slice(),
    ] {
        assert_eq!(parse_linux_boot_id(malformed), None, "{malformed:?}");
    }
}

#[test]
fn unavailable_or_invalid_linux_boot_id_falls_back_without_finite_ttl_support() {
    let identity = [0x43; 32];
    let unavailable = NodeCustodyClock::open_from_linux_boot_id(identity, None)
        .expect("unavailable boot ID fallback");
    let malformed = NodeCustodyClock::open_from_linux_boot_id(identity, Some(b"malformed"))
        .expect("malformed boot ID fallback");
    assert!(!unavailable.supports_finite_ttl());
    assert!(!malformed.supports_finite_ttl());
    unavailable.sample().expect("durable-only fallback sample");
    malformed.sample().expect("malformed-ID fallback sample");
    assert!(
        !contact_supports_finite_ttl(),
        "a contact without a verified task-local clock must fail closed"
    );
}
