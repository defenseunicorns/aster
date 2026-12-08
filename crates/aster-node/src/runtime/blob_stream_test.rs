//! Controlled live-stream boundary fault, keyed by the test-owned Store allocation.
use super::*;
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Boundary {
    NativeReceivePolicy,
    NativeCheckpoint,
    NativeReceiveTerminal,
}

pub(super) struct Fault {
    pub sender_store: usize,
    pub fired: std::sync::atomic::AtomicBool,
    pub boundary: Boundary,
    pub sender_paused: tokio::sync::Notify,
    pub receiver_paused: tokio::sync::Notify,
    pub release_sender: tokio::sync::Notify,
    pub release_receiver: tokio::sync::Notify,
    pub storage_release: (StdMutex<bool>, std::sync::Condvar),
}

fn registry() -> &'static StdMutex<BTreeMap<usize, Arc<Fault>>> {
    static REGISTRY: OnceLock<StdMutex<BTreeMap<usize, Arc<Fault>>>> = OnceLock::new();
    REGISTRY.get_or_init(StdMutex::default)
}


pub(super) fn install_boundary(
    sender: &Store,
    receiver: &Store,
    _before_append: bool,
    boundary: Boundary,
) -> Arc<Fault> {
    let fault = Arc::new(Fault {
        sender_store: sender as *const Store as usize,
        fired: std::sync::atomic::AtomicBool::new(false),
        boundary,
        sender_paused: tokio::sync::Notify::new(),
        receiver_paused: tokio::sync::Notify::new(),
        release_sender: tokio::sync::Notify::new(),
        release_receiver: tokio::sync::Notify::new(),
        storage_release: (StdMutex::new(false), std::sync::Condvar::new()),
    });
    let mut registry = registry().lock().unwrap();
    registry.insert(sender as *const Store as usize, fault.clone());
    registry.insert(receiver as *const Store as usize, fault.clone());
    fault
}



pub(super) fn remove(store: &Store) {
    registry()
        .lock()
        .unwrap()
        .remove(&(store as *const Store as usize));
}

pub(super) fn get(store: &Store) -> Option<Arc<Fault>> {
    registry()
        .lock()
        .unwrap()
        .get(&(store as *const Store as usize))
        .cloned()
}






/// Holds an actual blocking checkpoint before its redb transaction begins.
pub(super) fn checkpoint_boundary(store: &Store) {
    if let Some(fault) = get(store)
        && fault.boundary == Boundary::NativeCheckpoint
        && !fault.fired.swap(true, Ordering::SeqCst)
    {
        fault.receiver_paused.notify_one();
        let (released, changed) = &fault.storage_release;
        let released = released.lock().unwrap();
        drop(changed.wait_while(released, |released| !*released).unwrap());
    }
}
