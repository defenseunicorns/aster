use std::fmt;

use aster_host::{
    BoundedDiscoveryCredentialArtifact, DiscoveryCredentialArtifactProvider,
    DiscoveryCredentialError, MAX_DISCOVERY_CREDENTIAL_ARTIFACT_BYTES,
};
use zeroize::Zeroizing;

use crate::{ComposeCredentialError, secret_file::read_fixed_secret};

type RosterReader = fn() -> Result<Zeroizing<Vec<u8>>, ComposeCredentialError>;

/// Reads one BTLE roster from its fixed Compose secret mount.
pub struct ComposeBtleRosterCredentialLoader {
    consumed: bool,
    reader: RosterReader,
}

impl ComposeBtleRosterCredentialLoader {
    /// Creates one loader for one runtime generation.
    pub const fn new() -> Self {
        Self {
            consumed: false,
            reader: read_roster,
        }
    }

    #[cfg(test)]
    pub(crate) const fn empty_for_test() -> Self {
        Self {
            consumed: false,
            reader: empty_roster,
        }
    }
}

impl Default for ComposeBtleRosterCredentialLoader {
    fn default() -> Self {
        Self::new()
    }
}

impl DiscoveryCredentialArtifactProvider for ComposeBtleRosterCredentialLoader {
    fn load_bounded_artifact(
        &mut self,
    ) -> Result<BoundedDiscoveryCredentialArtifact, DiscoveryCredentialError> {
        if std::mem::replace(&mut self.consumed, true) {
            return Err(DiscoveryCredentialError::ArtifactUnavailable);
        }
        let bytes = (self.reader)().map_err(|_| DiscoveryCredentialError::ArtifactUnavailable)?;
        BoundedDiscoveryCredentialArtifact::from_zeroizing(bytes)
            .map_err(|_| DiscoveryCredentialError::ArtifactUnavailable)
    }
}

impl fmt::Debug for ComposeBtleRosterCredentialLoader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ComposeBtleRosterCredentialLoader([REDACTED])")
    }
}

fn read_roster() -> Result<Zeroizing<Vec<u8>>, ComposeCredentialError> {
    read_fixed_secret(
        crate::BTLE_ROSTER_PATH,
        MAX_DISCOVERY_CREDENTIAL_ARTIFACT_BYTES,
    )
}

#[cfg(test)]
fn empty_roster() -> Result<Zeroizing<Vec<u8>>, ComposeCredentialError> {
    Ok(Zeroizing::new(Vec::new()))
}
