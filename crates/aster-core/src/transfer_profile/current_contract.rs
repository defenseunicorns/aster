use super::*;

#[test]
fn semantic_factory_is_current_only() {
    assert_eq!(
        TransferProfileOfferV1::for_semantic_version(9).unwrap(),
        TransferProfileOfferV1::stream_v9()
    );
    for version in [7, 8, 0, 6, 10] {
        assert!(
            TransferProfileOfferV1::for_semantic_version(version).is_err(),
            "accepted semantic version {version}"
        );
    }
}

#[test]
fn semantic_negotiation_is_current_only() {
    let offer = TransferProfileOfferV1::stream_v9();
    for version in [7, 8, 0, 6, 10] {
        assert!(
            negotiate_transfer_profiles_for_semantic_version(version, &offer, &offer).is_err(),
            "negotiated semantic version {version}"
        );
    }
}

#[test]
fn event_offer_requires_pages_without_retired_profile() {
    let current = TransferProfileOfferV1::stream_v9();
    for profiles in [vec![1], vec![2, 1]] {
        let mut offer = current.clone();
        offer.lanes.last_mut().unwrap().1 = profiles;
        // Serialize directly: the decoder must enforce admission too.
        let mut bytes = vec![1, 5];
        for (lane, profiles) in &offer.lanes {
            bytes.extend(lane.to_be_bytes());
            bytes.push(profiles.len() as u8);
            for profile in profiles {
                bytes.extend(profile.to_be_bytes());
            }
        }
        assert!(offer.encode().is_err());
        assert!(TransferProfileOfferV1::decode(&bytes).is_err());
        assert!(negotiate_transfer_profiles(&offer, &current).is_err());
        assert!(negotiate_transfer_profiles(&current, &offer).is_err());
    }
}

#[test]
fn current_matrix_and_digest_preserve_wire_contract() {
    let initiator = TransferProfileOfferV1::for_semantic_version(9).unwrap();
    let responder = TransferProfileOfferV1::stream_v9();
    let selected =
        negotiate_transfer_profiles_for_semantic_version(9, &initiator, &responder).unwrap();
    let bytes = vec![
        1, 5, 0, 5, 1, 0, 1, 0, 4, 1, 0, 5, 0, 3, 1, 0, 1, 0, 2, 1, 0, 1, 0, 1, 1, 0, 2,
    ];
    assert_eq!(initiator.encode().unwrap(), bytes);
    assert_eq!(responder.encode().unwrap(), bytes);
    assert_eq!(selected.encode(), bytes[1..]);
    for (lane, profile) in [
        (TransferLaneId::Event, 2),
        (TransferLaneId::State, 1),
        (TransferLaneId::Record, 1),
        (TransferLaneId::Blob, 5),
        (TransferLaneId::EventBridge, 1),
    ] {
        assert_eq!(selected.profile(lane).unwrap() as u16, profile);
    }
    let mut hash = Sha256::new();
    hash.update(b"ASTER/transfer-profile-digest/v1\0");
    for field in [&bytes[..], &bytes[..], &bytes[1..]] {
        hash.update((field.len() as u32).to_be_bytes());
        hash.update(field);
    }
    let expected: [u8; 32] = hash.finalize().into();
    assert_eq!(
        transfer_profile_digest(&initiator, &responder, &selected),
        expected
    );
}

#[test]
fn noncritical_extensions_are_skipped_but_authenticated() {
    let current = TransferProfileOfferV1::stream_v9();
    let mut extended = current.clone();
    extended.lanes.insert(0, (17, vec![23]));
    extended.lanes.last_mut().unwrap().1.insert(0, 19);
    let bytes = extended.encode().unwrap();
    assert_eq!(TransferProfileOfferV1::decode(&bytes).unwrap(), extended);
    let ordinary = negotiate_transfer_profiles(&current, &current).unwrap();
    let selected = negotiate_transfer_profiles(&extended, &current).unwrap();
    assert_eq!(selected, ordinary);
    let baseline = transfer_profile_digest(&current, &current, &ordinary);
    let left = transfer_profile_digest(&extended, &current, &selected);
    let right = transfer_profile_digest(&current, &extended, &selected);
    assert_ne!(left, baseline);
    assert_ne!(left, right);
}
