//! Pause a test-owned sender after the receiver has admitted its transfer.
use std::sync::OnceLock;

use super::*;

#[derive(Default)]
pub(super) struct Gate {
    pub paused: tokio::sync::Notify,
    pub release: tokio::sync::Notify,
}

fn registry() -> &'static StdMutex<BTreeMap<usize, Arc<Gate>>> {
    static REGISTRY: OnceLock<StdMutex<BTreeMap<usize, Arc<Gate>>>> = OnceLock::new();
    REGISTRY.get_or_init(StdMutex::default)
}

pub(super) struct SenderGuard {
    gate: Arc<Gate>,
    store: usize,
}

impl std::ops::Deref for SenderGuard {
    type Target = Gate;
    fn deref(&self) -> &Gate {
        &self.gate
    }
}

impl Drop for SenderGuard {
    fn drop(&mut self) {
        self.gate.release.notify_one();
        registry()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.store);
    }
}

pub(super) fn pause_sender(store: &Store) -> SenderGuard {
    let gate = Arc::new(Gate::default());
    let store = store as *const Store as usize;
    assert!(
        registry()
            .lock()
            .unwrap()
            .insert(store, gate.clone())
            .is_none()
    );
    SenderGuard { gate, store }
}

pub(super) async fn after_accept(store: &Store) {
    let gate = registry()
        .lock()
        .unwrap()
        .get(&(store as *const Store as usize))
        .cloned();
    if let Some(gate) = gate {
        gate.paused.notify_one();
        gate.release.notified().await;
    }
}
