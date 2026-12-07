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

    pub(super) fn cancellation(&self) -> watch::Receiver<bool> {
        self.cancelled.subscribe()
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

    pub(super) fn register(&self, topic: &Topic, scope: &Scope) -> Option<Arc<Receive>> {
        self.register_inner(topic, scope, true)
    }

    pub(super) fn register_pending(&self, topic: &Topic, scope: &Scope) -> Option<Arc<Receive>> {
        self.register_inner(topic, scope, false)
    }

    fn register_inner(
        &self,
        topic: &Topic,
        scope: &Scope,
        storage_started: bool,
    ) -> Option<Arc<Receive>> {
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
            storage_started: Mutex::new(storage_started),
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
mod tests {
    use super::*;

    fn interest(topic: &str) -> BlobReceiveInterest {
        BlobReceiveInterest::new(Topic::new(topic).unwrap(), Scope::new("mission").unwrap())
    }

    #[tokio::test]
    async fn switch_signals_only_removed_receives_and_waits_for_last_worker() {
        let policy = BlobReceivePolicy::default();
        policy
            .switch(vec![interest("images"), interest("maps")])
            .await;
        let images = policy
            .register(interest("images").topic(), interest("images").scope())
            .unwrap();
        let maps = policy
            .register(interest("maps").topic(), interest("maps").scope())
            .unwrap();
        let worker = Arc::clone(&images);
        let task = tokio::spawn({
            let policy = policy.clone();
            async move { policy.switch(vec![interest("maps")]).await }
        });
        images.cancelled().await;
        assert!(!maps.is_cancelled());
        assert!(
            policy
                .register(interest("images").topic(), interest("images").scope())
                .is_none()
        );
        drop(images);
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        drop(worker);
        task.await.unwrap();
        assert!(!maps.is_cancelled());
    }
    #[tokio::test]
    async fn pending_network_work_quiesces_without_waiting_and_cannot_start_storage() {
        let policy = BlobReceivePolicy::default();
        policy.switch(vec![interest("images")]).await;
        let receive = policy
            .register_pending(interest("images").topic(), interest("images").scope())
            .unwrap();
        policy.switch(Vec::new()).await;
        assert!(receive.is_cancelled());
        assert!(!receive.begin_storage());
        let cancelled_transport = Arc::new(std::sync::atomic::AtomicBool::new(false));
        receive.attach_transport({
            let cancelled = cancelled_transport.clone();
            Arc::new(move || {
                cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
            })
        });
        assert!(cancelled_transport.load(std::sync::atomic::Ordering::SeqCst));
        policy.switch(vec![interest("images")]).await;
        assert!(
            !receive.begin_storage(),
            "retry cannot revive an old cancelled offer"
        );
        let retry = policy
            .register_pending(interest("images").topic(), interest("images").scope())
            .unwrap();
        assert!(retry.begin_storage());
        drop(retry);
    }

    #[tokio::test]
    async fn failed_persistence_preserves_live_policy_and_active_receive() {
        let path =
            std::env::temp_dir().join(format!("aster270-unbound-{}.redb", std::process::id()));
        let store = Arc::new(Store::open(&path).unwrap());
        let policy = BlobReceivePolicy::default();
        policy.switch(vec![interest("images")]).await;
        let receive = policy
            .register(interest("images").topic(), interest("images").scope())
            .unwrap();
        assert!(policy.replace(store.clone(), Vec::new()).await.is_err());
        assert!(!receive.is_cancelled());
        assert_eq!(policy.snapshot(), vec![interest("images")]);
        drop(receive);
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn update_queue_survives_dropped_waiter_failure_retry_and_restart() {
        let path = std::env::temp_dir().join(format!(
            "aster270-policy-{}-{}.redb",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = Arc::new(Store::open_for_mission(&path, [31; 32]).unwrap());
        let policy = BlobReceivePolicy::load(&store).unwrap();
        assert!(policy.snapshot().is_empty());
        let (tx, rx) = mpsc::channel(8);
        let task = tokio::spawn(run(policy.clone(), Arc::clone(&store), rx));
        let (response, dropped) = tokio::sync::oneshot::channel();
        tx.send(SelectedBlobCommand::SetInterests {
            interests: vec![interest("images")],
            response,
        })
        .await
        .unwrap();
        drop(dropped);
        let (response, read) = tokio::sync::oneshot::channel();
        tx.send(SelectedBlobCommand::GetInterests { response })
            .await
            .unwrap();
        assert_eq!(read.await.unwrap().unwrap(), vec![interest("images")]);
        let active = policy
            .register(interest("images").topic(), interest("images").scope())
            .unwrap();
        for replacement in [
            vec![interest("images"), interest("images")],
            (0..257).map(|i| interest(&format!("t{i}"))).collect(),
        ] {
            let (response, read) = tokio::sync::oneshot::channel();
            tx.send(SelectedBlobCommand::SetInterests {
                interests: replacement,
                response,
            })
            .await
            .unwrap();
            assert!(read.await.unwrap().is_err());
            assert!(!active.is_cancelled());
            assert_eq!(
                store.blob_receive_interests().unwrap(),
                vec![interest("images")]
            );
        }
        drop(active);
        let mut waiters = Vec::new();
        for interests in [vec![interest("maps")], vec![interest("maps")], Vec::new()] {
            let (response, read) = tokio::sync::oneshot::channel();
            tx.send(SelectedBlobCommand::SetInterests {
                interests,
                response,
            })
            .await
            .unwrap();
            waiters.push(read);
        }
        for waiter in waiters {
            waiter.await.unwrap().unwrap();
        }
        drop(tx);
        task.await.unwrap();
        assert!(policy.snapshot().is_empty());
        drop(store);
        let reopened = Store::open_for_mission(&path, [31; 32]).unwrap();
        assert!(
            BlobReceivePolicy::load(&reopened)
                .unwrap()
                .snapshot()
                .is_empty()
        );
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }
}
