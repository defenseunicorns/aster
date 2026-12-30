//! Stored receive interests, checked once at each transfer admission.

use std::sync::{Arc, Mutex};

use aster_mesh::{Scope, Topic};
use aster_redb_store::{BlobReceiveInterest, Store, StoreError};
use tokio::sync::mpsc;

use crate::application::{ApplicationError, ApplicationErrorKind, BlobReceivePolicyCommand};

#[derive(Clone, Default)]
pub(super) struct BlobReceivePolicy(Arc<Mutex<Vec<BlobReceiveInterest>>>);

impl BlobReceivePolicy {
    pub(super) fn load(store: &Store) -> Result<Self, StoreError> {
        Ok(Self(Arc::new(Mutex::new(store.blob_receive_interests()?))))
    }

    pub(super) fn snapshot(&self) -> Vec<BlobReceiveInterest> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// This lock is the admission boundary relative to a completed replacement.
    /// An accepted transfer keeps its decision; later updates affect only new offers.
    pub(super) fn admits(&self, topic: &Topic, scope: &Scope) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&BlobReceiveInterest::new(topic.clone(), scope.clone()))
    }

    pub(super) async fn replace(
        &self,
        store: Arc<Store>,
        mut interests: Vec<BlobReceiveInterest>,
    ) -> Result<(), ApplicationError> {
        interests.sort_unstable();
        let saved = interests.clone();
        tokio::task::spawn_blocking(move || store.replace_blob_receive_interests(&saved))
            .await
            .map_err(|_| policy_error(ApplicationErrorKind::StateUnavailable))?
            .map_err(|error| match error {
                StoreError::BlobReceiveInterests(_) => {
                    policy_error(ApplicationErrorKind::InvalidRequest)
                }
                _ => policy_error(ApplicationErrorKind::StateUnavailable),
            })?;
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = interests;
        Ok(())
    }
}

fn policy_error(kind: ApplicationErrorKind) -> ApplicationError {
    ApplicationError::new(kind, "blob receive interests")
}

/// One owned queue orders persistence and live updates even when a caller drops
/// its response waiter. Reads observe completed setters; no transfer is drained.
pub(super) async fn run(
    policy: BlobReceivePolicy,
    store: Arc<Store>,
    mut commands: mpsc::Receiver<BlobReceivePolicyCommand>,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) {
    let mut stopping = false;
    loop {
        let command = tokio::select! {
            biased;
            _ = &mut shutdown, if !stopping => {
                commands.close();
                stopping = true;
                continue;
            }
            command = commands.recv() => match command {
                Some(command) => command,
                None => break,
            },
        };
        match command {
            BlobReceivePolicyCommand::GetInterests { response } => {
                let _ = response.send(Ok(policy.snapshot()));
            }
            BlobReceivePolicyCommand::SetInterests {
                interests,
                response,
            } => {
                let result = policy.replace(Arc::clone(&store), interests).await;
                let _ = response.send(result);
            }
        }
    }
}

#[cfg(test)]
#[path = "blob_receive_policy_unit_tests.rs"]
mod tests;
