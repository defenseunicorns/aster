//! Plain node bundles and BTLE rosters supplied by the operator.
use std::path::Path;
#[cfg(all(feature = "linux-btle", target_os = "linux"))]
use std::path::PathBuf;

use aster_mesh::MAX_UNPROTECTED_PROVISIONING_BYTES;
use aster_node::{NodeBootstrapErrorKind, mission::UnprotectedReferenceMission};

use crate::{
    credentials::{ClientToken, StartupCredentials, read_file_credential},
    runtime::AgentRuntimeError,
};

pub fn load_credentials(
    bundle: &Path,
    token: &Path,
) -> Result<StartupCredentials, AgentRuntimeError> {
    let token =
        ClientToken::load(token).map_err(|error| AgentRuntimeError::Credential(error.reason()))?;
    let mut bytes = read_file_credential(bundle, MAX_UNPROTECTED_PROVISIONING_BYTES)
        .map_err(|error| AgentRuntimeError::Credential(error.reason()))?;
    let mission = UnprotectedReferenceMission::from_bytes(std::mem::take(&mut *bytes))
        .map_err(|_| AgentRuntimeError::Bootstrap(NodeBootstrapErrorKind::InvalidBundle))?;
    Ok(StartupCredentials::new(token, mission))
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
pub struct FileBtleRosterLoader {
    path: PathBuf,
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
impl FileBtleRosterLoader {
    pub const fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
impl aster_host::DiscoveryCredentialArtifactProvider for FileBtleRosterLoader {
    fn load_bounded_artifact(
        &mut self,
    ) -> Result<aster_host::BoundedDiscoveryCredentialArtifact, aster_host::DiscoveryCredentialError>
    {
        use aster_host::{
            BoundedDiscoveryCredentialArtifact, DiscoveryCredentialError,
            MAX_DISCOVERY_CREDENTIAL_ARTIFACT_BYTES,
        };
        let bytes = read_file_credential(&self.path, MAX_DISCOVERY_CREDENTIAL_ARTIFACT_BYTES)
            .map_err(|_| DiscoveryCredentialError::ArtifactUnavailable)?;
        BoundedDiscoveryCredentialArtifact::from_zeroizing(bytes)
            .map_err(|_| DiscoveryCredentialError::ArtifactUnavailable)
    }
}
