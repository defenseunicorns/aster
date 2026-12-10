use super::*;

fn raw_mutable(tag: u8, class: u8, tail: &[u8]) -> Vec<u8> {
    let mut wire = b"ASM\x01".to_vec();
    wire.extend_from_slice(&[tag, class, 1]);
    wire.extend_from_slice(&[0x53; 32]);
    wire.extend_from_slice(tail);
    wire
}

#[test]
fn mutable_sources_exclude_blob_but_preserve_state_and_record_bytes() {
    for tag in [0x82, 0x83] {
        for class in [1, 2] {
            let wire = raw_mutable(tag, class, &[0, 0, 0, 3, 0x71, 0x72, 0x73]);
            let decoded = Frame::decode_for_semantic_version(&wire, 9).unwrap();
            assert_eq!(decoded.encode_for_semantic_version(9).unwrap(), wire);
        }
        let blob = raw_mutable(tag, 3, &[0, 0, 0, 3, 0x71, 0x72, 0x73, 0]);
        assert!(Frame::decode_for_semantic_version(&blob, 9).is_err());
    }
}

#[test]
fn current_settlement_and_empty_plan_keep_exact_bytes() {
    for tag in [0x84, 0x85, 0x86] {
        for class in [1, 2] {
            for disposition in [0, 1, 2] {
                let wire = raw_mutable(tag, class, &[disposition]);
                let decoded = Frame::decode_for_semantic_version(&wire, 9).unwrap();
                assert_eq!(decoded.encode_for_semantic_version(9).unwrap(), wire);
            }
        }
    }
    for direction in [1, 2] {
        let wire = [b'A', b'S', b'M', 1, 0xe1, direction, 0];
        let decoded = Frame::decode_for_semantic_version(&wire, 9).unwrap();
        assert!(matches!(
            decoded,
            Frame::BlobStreamPlan {
                attempt_nonce: None,
                source: None,
                ..
            }
        ));
        assert_eq!(decoded.encode_for_semantic_version(9).unwrap(), wire);
    }
}
