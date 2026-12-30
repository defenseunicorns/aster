use super::*;
use crate::blob::lifecycle::RetirementReason;

#[test]
fn retirement_delivery_v3_codecs_and_token_v2_are_strict() {
    // Production mutations caught: ambiguous key ordering, accepting the
    // seed attempt as issued, or sharing token dispatch with content would
    // make retirement acknowledgement replayable across ledger classes.
    let subscription = BlobSubscriptionId::from_bytes([0x31; 32]);
    let semantic_id = BlobSemanticId::new([0x32; 32]);
    let transfer = BlobTransferId::new([0x33; 32]);
    let generation = 7;
    let marker = 11;
    let primary = blob_retirement_delivery_key(subscription, semantic_id, generation);
    assert_eq!(primary.len(), 72);
    assert_eq!(
        parse_blob_retirement_delivery_key(&primary).unwrap(),
        (subscription, semantic_id, generation)
    );
    let order = blob_retirement_delivery_order_key(subscription, marker, semantic_id, generation);
    assert_eq!(order.len(), 80);
    assert_eq!(
        parse_blob_retirement_delivery_order_key(&order).unwrap(),
        (subscription, marker, semantic_id, generation)
    );
    let owner = blob_retirement_delivery_owner_key(transfer, &primary);
    assert_eq!(owner.len(), 64);
    assert_eq!(&owner[..32], transfer.as_bytes());

    let active = BlobRetirementDeliveryRecord {
        subscription_incarnation: 3,
        acceptance_marker: marker,
        current_attempt: 1,
        reason: RetirementReason::Expired,
    };
    assert_eq!(
        decode_blob_retirement_delivery_record(&encode_blob_retirement_delivery_record(active))
            .unwrap(),
        active
    );
    let receipt = BlobRetirementAcknowledgementRecord {
        retirement_generation: generation,
        acknowledged_attempt: 2,
    };
    assert_eq!(
        decode_blob_retirement_acknowledgement_record(
            &encode_blob_retirement_acknowledgement_record(receipt)
        )
        .unwrap(),
        receipt
    );
    let mut invalid_receipt = encode_blob_retirement_acknowledgement_record(receipt);
    invalid_receipt[9..17].copy_from_slice(&1u64.to_be_bytes());
    assert!(decode_blob_retirement_acknowledgement_record(&invalid_receipt).is_err());

    let attempt_two = blob_retirement_delivery_token(
        subscription,
        semantic_id,
        active.subscription_incarnation,
        generation,
        2,
    );
    assert_eq!(attempt_two.as_bytes().len(), BLOB_DELIVERY_TOKEN_BYTES);
    assert_eq!(
        attempt_two.as_bytes()[0],
        BLOB_RETIREMENT_DELIVERY_TOKEN_VERSION
    );
    assert_eq!(
        BlobDeliveryToken::from_bytes(*attempt_two.as_bytes()).unwrap(),
        attempt_two
    );
    assert_eq!(
        BlobDeliveryToken::from_retirement_bytes(*attempt_two.as_bytes()).unwrap(),
        attempt_two
    );
    let parts =
        validate_blob_retirement_delivery_token_binding(subscription, semantic_id, attempt_two)
            .unwrap();
    assert_eq!(parts.retirement_generation, generation);
    assert_eq!(parts.retirement_attempt, 2);
    assert!(
        validate_blob_retirement_delivery_token_binding(
            BlobSubscriptionId::from_bytes([0x41; 32]),
            semantic_id,
            attempt_two,
        )
        .is_err()
    );
    assert!(
        validate_blob_retirement_delivery_token_binding(
            subscription,
            BlobSemanticId::new([0x42; 32]),
            attempt_two,
        )
        .is_err()
    );
    let synthesized_seed = blob_retirement_delivery_token(
        subscription,
        semantic_id,
        active.subscription_incarnation,
        generation,
        1,
    );
    assert!(BlobDeliveryToken::from_retirement_bytes(*synthesized_seed.as_bytes()).is_err());
}

#[test]
fn current_v3_rejects_every_content_retirement_identity_overlap() {
    let subscription = BlobSubscriptionId::from_bytes([0x51; 32]);
    let semantic = BlobSemanticId::new([0x52; 32]);
    let shared = (subscription, semantic);
    for (content, retirement) in [
        (BTreeSet::from([shared]), BTreeSet::from([shared])),
        (
            BTreeSet::from([shared, (subscription, BlobSemanticId::new([0x53; 32]))]),
            BTreeSet::from([shared]),
        ),
        (
            BTreeSet::from([shared]),
            BTreeSet::from([shared, (subscription, BlobSemanticId::new([0x54; 32]))]),
        ),
    ] {
        assert!(require_blob_delivery_families_disjoint(&content, &retirement).is_err());
    }
    assert!(
        require_blob_delivery_families_disjoint(
            &BTreeSet::from([shared]),
            &BTreeSet::from([(subscription, BlobSemanticId::new([0x55; 32]))]),
        )
        .is_ok()
    );
}
