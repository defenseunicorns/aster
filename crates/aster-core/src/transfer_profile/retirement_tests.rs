use super::*;

#[test]
fn blob_admission_requires_native_profile() {
    for retired in [4, 1] {
        let mut offer = TransferProfileOfferV1::stream_v9();
        offer
            .lanes
            .iter_mut()
            .find(|(lane, _)| *lane == 4)
            .unwrap()
            .1 = vec![retired];
        assert!(offer.encode().is_err(), "accepted Blob profile {retired}");
    }
}

#[test]
fn optional_profile_is_digest_bound_without_changing_current_selection() {
    let current = TransferProfileOfferV1::stream_v9();
    let mut mixed = current.clone();
    mixed
        .lanes
        .iter_mut()
        .find(|(lane, _)| *lane == 4)
        .unwrap()
        .1 = vec![5, 4];
    let raw = mixed.encode().unwrap();
    let decoded = TransferProfileOfferV1::decode(&raw).unwrap();
    assert_eq!(decoded.encode().unwrap(), raw);
    let selected = negotiate_transfer_profiles_for_semantic_version(9, &decoded, &current).unwrap();
    for (lane, expected) in [
        (TransferLaneId::State, 1),
        (TransferLaneId::Record, 1),
        (TransferLaneId::EventBridge, 1),
        (TransferLaneId::Event, 2),
        (TransferLaneId::Blob, 5),
    ] {
        assert_eq!(
            selected.profile(lane).map(|profile| profile as u16),
            Some(expected)
        );
    }
    let baseline = negotiate_transfer_profiles_for_semantic_version(9, &current, &current).unwrap();
    assert_eq!(selected.encode(), baseline.encode());
    assert_ne!(
        transfer_profile_digest(&decoded, &current, &selected),
        transfer_profile_digest(&current, &current, &baseline),
    );
}
