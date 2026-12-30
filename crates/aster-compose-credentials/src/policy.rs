use serde::Deserialize;

use crate::{
    ComposeActivation, ComposeCredentialError, ComposeCredentialGeneration, ComposeCredentialReason,
};

const MAX_POLICY_BYTES: usize = 4096;
const POLICY_SCHEMA: &str = "aster-compose-credential-policy/v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDocument {
    schema: String,
    generation: String,
}

/// Validates the fixed Compose policy record for one parsed activation.
pub fn validate_policy_for_activation(
    activation: &ComposeActivation,
) -> Result<(), ComposeCredentialError> {
    let encoded =
        crate::secret_file::read_fixed_secret(crate::CREDENTIAL_POLICY_PATH, MAX_POLICY_BYTES)
            .map_err(policy_read_error)?;
    validate_policy_bytes(&encoded, activation.generation())
}

fn validate_policy_bytes(
    encoded: &[u8],
    expected: ComposeCredentialGeneration,
) -> Result<(), ComposeCredentialError> {
    if encoded.len() > MAX_POLICY_BYTES {
        return Err(error(ComposeCredentialReason::InvalidPolicy));
    }
    let document: PolicyDocument = serde_json::from_slice(encoded)
        .map_err(|_| error(ComposeCredentialReason::InvalidPolicy))?;
    if document.schema != POLICY_SCHEMA {
        return Err(error(ComposeCredentialReason::InvalidPolicy));
    }
    let generation = decode_generation(&document.generation)
        .ok_or_else(|| error(ComposeCredentialReason::InvalidPolicy))?;
    if generation != expected {
        return Err(error(ComposeCredentialReason::PolicyMismatch));
    }
    Ok(())
}

fn decode_generation(encoded: &str) -> Option<ComposeCredentialGeneration> {
    if encoded.len() != 64 {
        return None;
    }
    let mut bytes = [0_u8; 32];
    for (index, pair) in encoded.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        bytes[index] = (hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?;
    }
    if bytes == [0; 32] {
        return None;
    }
    Some(ComposeCredentialGeneration::new(bytes))
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn policy_read_error(source: ComposeCredentialError) -> ComposeCredentialError {
    if source.reason() == ComposeCredentialReason::TooLarge {
        error(ComposeCredentialReason::InvalidPolicy)
    } else {
        error(ComposeCredentialReason::PolicyUnavailable)
    }
}

const fn error(reason: ComposeCredentialReason) -> ComposeCredentialError {
    ComposeCredentialError::new(reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ComposeCredentialError, ComposeCredentialGeneration, ComposeCredentialReason};

    const GENERATION: ComposeCredentialGeneration = ComposeCredentialGeneration::new([0x41; 32]);
    const GENERATION_TEXT: &str =
        "4141414141414141414141414141414141414141414141414141414141414141";

    #[test]
    fn matching_policy_authorizes_the_activation_generation() {
        let encoded = format!(
            r#"{{"schema":"aster-compose-credential-policy/v1","generation":"{GENERATION_TEXT}"}}"#
        );

        assert_eq!(
            validate_policy_bytes(encoded.as_bytes(), GENERATION),
            Ok(())
        );
    }

    #[test]
    fn invalid_policy_objects_are_rejected() {
        for encoded in [
            r#"{"schema":"wrong","generation":"4141414141414141414141414141414141414141414141414141414141414141"}"#,
            r#"{"schema":"aster-compose-credential-policy/v1","generation":"4141414141414141414141414141414141414141414141414141414141414141","extra":true}"#,
            r#"{"schema":"aster-compose-credential-policy/v1","schema":"aster-compose-credential-policy/v1","generation":"4141414141414141414141414141414141414141414141414141414141414141"}"#,
            r#"{"schema":"aster-compose-credential-policy/v1","generation":"4141414141414141414141414141414141414141414141414141414141414141""#,
        ] {
            assert_eq!(
                validate_policy_bytes(encoded.as_bytes(), GENERATION),
                Err(ComposeCredentialError::new(
                    ComposeCredentialReason::InvalidPolicy
                )),
                "input must be rejected: {encoded}"
            );
        }
    }

    #[test]
    fn invalid_generation_text_is_rejected() {
        for generation in [
            "414141414141414141414141414141414141414141414141414141414141414",
            "414141414141414141414141414141414141414141414141414141414141414G",
            "414141414141414141414141414141414141414141414141414141414141414A",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ] {
            let encoded = format!(
                r#"{{"schema":"aster-compose-credential-policy/v1","generation":"{generation}"}}"#
            );
            assert_eq!(
                validate_policy_bytes(encoded.as_bytes(), GENERATION),
                Err(ComposeCredentialError::new(
                    ComposeCredentialReason::InvalidPolicy
                )),
                "generation must be rejected: {generation}"
            );
        }
    }

    #[test]
    fn oversized_policy_is_rejected() {
        let encoded = vec![b'x'; MAX_POLICY_BYTES + 1];

        assert_eq!(
            validate_policy_bytes(&encoded, GENERATION),
            Err(ComposeCredentialError::new(
                ComposeCredentialReason::InvalidPolicy
            ))
        );
    }

    #[test]
    fn policy_for_another_generation_is_rejected() {
        let encoded = br#"{"schema":"aster-compose-credential-policy/v1","generation":"4242424242424242424242424242424242424242424242424242424242424242"}"#;

        assert_eq!(
            validate_policy_bytes(encoded, GENERATION),
            Err(ComposeCredentialError::new(
                ComposeCredentialReason::PolicyMismatch
            ))
        );
    }

    #[test]
    fn a_policy_read_failure_has_one_fixed_public_error() {
        let source = ComposeCredentialError::new(ComposeCredentialReason::Permissions);

        assert_eq!(
            policy_read_error(source),
            ComposeCredentialError::new(ComposeCredentialReason::PolicyUnavailable)
        );
        assert_eq!(
            policy_read_error(ComposeCredentialError::new(
                ComposeCredentialReason::TooLarge
            )),
            ComposeCredentialError::new(ComposeCredentialReason::InvalidPolicy)
        );
    }
}
