//! Docker Compose credential store provider for Aster provisioning.

#![forbid(unsafe_code)]

mod format;
mod generation;
#[cfg(target_os = "linux")]
mod mountinfo;
mod policy;
mod secret_file;

#[cfg(feature = "compose-btle")]
pub use btle_roster::ComposeBtleRosterCredentialLoader;
#[cfg(feature = "compose-btle")]
mod btle_roster;

pub use format::{
    ComposeActivation, ComposeClientToken, ComposeCredentialError, ComposeCredentialGeneration,
    ComposeCredentialReason, ComposeProvisioningLoader, MAX_ACTIVATION_BYTES,
    MAX_CLIENT_TOKEN_ENVELOPE_BYTES, MAX_ENVELOPE_BYTES, PROVIDER_CONTRACT, encode_activation,
    encode_client_token, encode_provisioning_envelope, provisioning_secret_ref,
};
pub use generation::{
    GenerationCreateError, GenerationCreateReason, GenerationCreateReceipt, create_generation,
};
pub use policy::validate_policy_for_activation;

/// Fixed Compose mount for the client bearer token.
pub const CLIENT_TOKEN_PATH: &str = "/run/secrets/aster-client-token";
/// Fixed Compose mount for the mission activation.
pub const MISSION_ACTIVATION_PATH: &str = "/run/secrets/aster-mission-activation";
/// Fixed Compose mount for the allowed credential generation.
pub const CREDENTIAL_POLICY_PATH: &str = "/run/secrets/aster-credential-policy";
/// Fixed Compose mount for the provisioning envelope.
pub const PROVISIONING_BUNDLE_PATH: &str = "/run/secrets/aster-provisioning-bundle";
/// Fixed Compose mount for the BTLE roster.
#[cfg(feature = "compose-btle")]
pub const BTLE_ROSTER_PATH: &str = "/run/secrets/aster-btle-roster";

/// Reads the fixed client-token mount through the fail-closed boundary.
pub fn read_client_token_file() -> Result<ComposeClientToken, ComposeCredentialError> {
    ComposeClientToken::from_fixed_file()
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "compose-btle")]
    use aster_host::{DiscoveryCredentialArtifactProvider, DiscoveryCredentialError};

    #[test]
    fn link_count_normalization_accepts_platform_source_widths() {
        assert_eq!(super::secret_file::normalize_link_count(7_u32), 7_u64);
        assert_eq!(super::secret_file::normalize_link_count(9_u64), 9_u64);
    }

    #[cfg(feature = "compose-btle")]
    #[test]
    fn btle_roster_loader_reads_only_once() {
        let mut loader = super::ComposeBtleRosterCredentialLoader::empty_for_test();

        assert!(loader.load_bounded_artifact().is_ok());
        assert!(matches!(
            loader.load_bounded_artifact(),
            Err(DiscoveryCredentialError::ArtifactUnavailable)
        ));
    }
}
