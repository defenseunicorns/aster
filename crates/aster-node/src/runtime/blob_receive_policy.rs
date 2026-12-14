//! Stored receive interests and cancellation, independent of contact policy leases.

use aster_mesh::{Scope, Topic};
use aster_redb_store::{BlobReceiveInterest, Store, StoreError};
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::{mpsc, watch};

use crate::application::{ApplicationError, ApplicationErrorKind, SelectedBlobCommand};

#[derive(Default)]
struct State {
    interests: Vec<BlobReceiveInterest>,
    active: Vec<Weak<Receive>>,
}

#[derive(Clone, Default)]
pub(super) struct BlobReceivePolicy(Arc<Mutex<State>>);

/// Every async worker and blocking commit retains this lease until it stops.
/// Switching policy signals cancellation without waiting for those workers.
pub(super) struct Receive {
    interest: BlobReceiveInterest,
    cancelled: watch::Sender<bool>,
    finished: watch::Sender<bool>,
    storage_started: Mutex<bool>,
    cancel_transport: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl Receive {
    pub(super) fn attach_transport(&self, cancel: Arc<dyn Fn() + Send + Sync>) {
        let mut transport = self
            .cancel_transport
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.is_cancelled() {
            cancel();
        }
        *transport = Some(cancel);
    }

    /// PLAN/ACK and transport acceptance hold no storage authority. A policy
    /// switch can quiesce them immediately; they must acquire it before writes.
    pub(super) fn begin_storage(&self) -> bool {
        let mut started = self
            .storage_started
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.is_cancelled() {
            return false;
        }
        *started = true;
        true
    }

    fn cancel(&self) {
        {
            let started = self
                .storage_started
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.cancelled.send_replace(true);
            if !*started {
                self.finished.send_replace(true);
            }
        }
        if let Some(cancel) = self
            .cancel_transport
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            cancel();
        }
    }

    pub(super) fn is_cancelled(&self) -> bool {
        *self.cancelled.borrow()
    }

    pub(super) async fn cancelled(&self) {
        let mut changed = self.cancelled.subscribe();
        let _ = changed.wait_for(|cancelled| *cancelled).await;
    }
}

impl Drop for Receive {
    fn drop(&mut self) {
        self.finished.send_replace(true);
    }
}

impl BlobReceivePolicy {
    #[cfg(test)]
    pub(super) fn seed_fixture(&self, interests: Vec<BlobReceiveInterest>) {
        let mut state = self.0.lock().unwrap();
        assert!(
            state
                .active
                .iter()
                .all(|receive| receive.strong_count() == 0)
        );
        state.interests = interests;
    }

    pub(super) fn load(store: &Store) -> Result<Self, StoreError> {
        Ok(Self(Arc::new(Mutex::new(State {
            interests: store.blob_receive_interests()?,
            active: Vec::new(),
        }))))
    }

    pub(super) fn snapshot(&self) -> Vec<BlobReceiveInterest> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .interests
            .clone()
    }

    #[cfg(test)]
    pub(super) fn register(&self, topic: &Topic, scope: &Scope) -> Option<Arc<Receive>> {
        let receive = self.register_pending(topic, scope)?;
        receive.begin_storage().then_some(receive)
    }

    pub(super) fn register_pending(&self, topic: &Topic, scope: &Scope) -> Option<Arc<Receive>> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let interest = BlobReceiveInterest::new(topic.clone(), scope.clone());
        if !state.interests.contains(&interest) {
            return None;
        }
        state.active.retain(|receive| receive.strong_count() != 0);
        let receive = Arc::new(Receive {
            interest,
            cancelled: watch::channel(false).0,
            finished: watch::channel(false).0,
            storage_started: Mutex::new(false),
            cancel_transport: Mutex::new(None),
        });
        state.active.push(Arc::downgrade(&receive));
        Some(receive)
    }

    async fn switch(&self, interests: Vec<BlobReceiveInterest>) {
        let waiting = {
            let mut state = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.interests = interests;
            let mut waiting = Vec::new();
            for receive in state.active.iter().filter_map(Weak::upgrade) {
                if !state.interests.contains(&receive.interest) {
                    receive.cancel();
                    waiting.push(receive.finished.subscribe());
                }
            }
            waiting
        };
        for mut finished in waiting {
            let _ = finished.wait_for(|finished| *finished).await;
        }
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
        self.switch(interests).await;
        Ok(())
    }
}

fn policy_error(kind: ApplicationErrorKind) -> ApplicationError {
    ApplicationError::new(kind, "blob receive interests")
}

/// One owned queue serializes writes through persistence and quiescence even
/// when a caller drops its response waiter. Reads observe completed setters.
pub(super) async fn run(
    policy: BlobReceivePolicy,
    store: Arc<Store>,
    mut commands: mpsc::Receiver<SelectedBlobCommand>,
) {
    while let Some(command) = commands.recv().await {
        match command {
            SelectedBlobCommand::GetInterests { response } => {
                let _ = response.send(Ok(policy.snapshot()));
            }
            SelectedBlobCommand::SetInterests {
                interests,
                response,
            } => {
                let result = policy.replace(Arc::clone(&store), interests).await;
                let _ = response.send(result);
            }
            command => command.reject(),
        }
    }
}

#[cfg(test)]
#[path = "blob_receive_policy_unit_tests.rs"]
mod tests;
