//! Plain node bundles and BTLE rosters supplied by the operator.
use std::path::{Path, PathBuf};

use aster_mesh::{
    MAX_UNPROTECTED_PROVISIONING_BYTES, ProvisioningBundle, ProvisioningLoadId,
    ProvisioningLoadReceipt, ProvisioningSecretLoader, ProvisioningSecretRef,
    ProvisioningSecretStoreError, UnprotectedProvisioning,
};

use crate::credentials::{
    ClientToken, CredentialError, StartupCredentials, read_owner_only_bounded,
};

pub struct FileMissionLoader {
    path: PathBuf,
    reference: ProvisioningSecretRef,
}

impl FileMissionLoader {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            reference: ProvisioningSecretRef::from_opaque(b"agent-file-bundle".to_vec())
                .expect("fixed file reference"),
        }
    }

    pub fn credentials(&self, token: &Path) -> Result<StartupCredentials, CredentialError> {
        Ok(StartupCredentials::new(
            ClientToken::load(token)?,
            self.reference.clone(),
            ProvisioningLoadId::new([1; 32]),
        ))
    }
}

impl ProvisioningSecretLoader for FileMissionLoader {
    fn load(
        &mut self,
        operation: ProvisioningLoadId,
        reference: &ProvisioningSecretRef,
    ) -> Result<ProvisioningLoadReceipt, ProvisioningSecretStoreError> {
        if reference != &self.reference {
            return Err(ProvisioningSecretStoreError::Rejected);
        }
        let mut bytes = read_owner_only_bounded(&self.path, MAX_UNPROTECTED_PROVISIONING_BYTES)
            .map_err(|_| ProvisioningSecretStoreError::Rejected)?;
        ProvisioningBundle::from_bytes(&bytes)
            .map_err(|_| ProvisioningSecretStoreError::Rejected)?;
        let plaintext = UnprotectedProvisioning::new(std::mem::take(&mut *bytes))
            .map_err(|_| ProvisioningSecretStoreError::Rejected)?;
        Ok(ProvisioningLoadReceipt::new(
            operation,
            reference.clone(),
            plaintext,
        ))
    }
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
pub struct FileBtleRosterLoader {
    path: PathBuf,
    consumed: bool,
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
impl FileBtleRosterLoader {
    pub const fn new(path: PathBuf) -> Self {
        Self {
            path,
            consumed: false,
        }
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
        if std::mem::replace(&mut self.consumed, true) {
            return Err(DiscoveryCredentialError::ArtifactUnavailable);
        }
        let bytes = read_owner_only_bounded(&self.path, MAX_DISCOVERY_CREDENTIAL_ARTIFACT_BYTES)
            .map_err(|_| DiscoveryCredentialError::ArtifactUnavailable)?;
        BoundedDiscoveryCredentialArtifact::from_zeroizing(bytes)
            .map_err(|_| DiscoveryCredentialError::ArtifactUnavailable)
    }
}
