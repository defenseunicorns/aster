use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use super::BlobStoreError;
use super::{BlobTransferId, BlobVariantId};
use crate::StoreError;

/// Process-local bounds for Blob operations which must exclude reclamation.
///
/// These limits are deliberately not durable policy. They describe the
/// maximum concurrency of the embedding process and are reconstructed on
/// every open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct BlobLeaseLimits {
    application_pages: usize,
    network_sessions: usize,
    blob_workers: usize,
}

impl BlobLeaseLimits {
    pub const DEFAULT: Self = Self {
        application_pages: 1,
        network_sessions: 1,
        blob_workers: 1,
    };

    pub const fn new(
        application_pages: usize,
        network_sessions: usize,
        blob_workers: usize,
    ) -> Result<Self, BlobLeaseLimitError> {
        if application_pages == 0 || network_sessions == 0 || blob_workers == 0 {
            return Err(BlobLeaseLimitError);
        }
        let Some(partial) = application_pages.checked_add(network_sessions) else {
            return Err(BlobLeaseLimitError);
        };
        if partial.checked_add(blob_workers).is_none() {
            return Err(BlobLeaseLimitError);
        }
        Ok(Self {
            application_pages,
            network_sessions,
            blob_workers,
        })
    }

    pub const fn application_pages(self) -> usize {
        self.application_pages
    }

    pub const fn network_sessions(self) -> usize {
        self.network_sessions
    }

    pub const fn blob_workers(self) -> usize {
        self.blob_workers
    }
}

impl Default for BlobLeaseLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct BlobLeaseLimitError;

/// Opaque process-local lease retained by one local Blob publication attempt.
///
/// Dropping this value cancels the attempt's exclusion claim. It contains no
/// durable or wire-visible holder identity.
#[derive(Debug)]
pub(crate) struct BlobLocalImportLease {
    _handle: Arc<BlobLeaseHandle>,
}

impl BlobLocalImportLease {
    pub(crate) fn new(handle: Arc<BlobLeaseHandle>) -> Self {
        Self { _handle: handle }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[allow(dead_code)] // Staging generations become production admission inputs in Task 3.
pub(crate) enum BlobLeaseTarget {
    Variant(BlobVariantId),
    Staging(BlobTransferId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BlobLeaseKind {
    LocalImport,
    ApplicationPageRead,
    CarrierRange,
    InternalChunkWork,
}

impl BlobLeaseKind {
    const fn index(self) -> usize {
        match self {
            Self::LocalImport => 0,
            Self::ApplicationPageRead => 1,
            Self::CarrierRange => 2,
            Self::InternalChunkWork => 3,
        }
    }

    pub(crate) fn can_reuse_as(self, requested: Self) -> bool {
        self == requested
            || matches!(
                (self, requested),
                (Self::LocalImport, Self::InternalChunkWork)
                    | (Self::InternalChunkWork, Self::LocalImport)
            )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code)] // Admission-only errors become production paths in Task 3.
pub(crate) enum BlobLeaseAcquireError {
    Capacity,
    DeletePending,
    GenerationChanged,
    ActiveLeases,
    GenerationExhausted,
    Poisoned,
}

pub(crate) fn store_error(error: BlobLeaseAcquireError) -> StoreError {
    StoreError::Blob(match error {
        BlobLeaseAcquireError::DeletePending => BlobStoreError::VariantDeleting,
        BlobLeaseAcquireError::Capacity => BlobStoreError::LeaseCapacity,
        BlobLeaseAcquireError::GenerationChanged | BlobLeaseAcquireError::ActiveLeases => {
            BlobStoreError::VariantDeleting
        }
        BlobLeaseAcquireError::GenerationExhausted => {
            BlobStoreError::SchemaInvariant("Blob lease generation is exhausted")
        }
        BlobLeaseAcquireError::Poisoned => {
            BlobStoreError::SchemaInvariant("Blob lease registry is poisoned")
        }
    })
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct BlobLeaseGeneration(u64);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct BlobLeaseKey {
    owner: [u8; 32],
    target: BlobLeaseTarget,
}

#[derive(Clone, Copy, Debug)]
struct LeaseEntry {
    active: usize,
    active_by_kind: [usize; 4],
    delete_pending: bool,
    generation: BlobLeaseGeneration,
    watches: usize,
}

#[derive(Debug, Default)]
struct LeaseState {
    next_generation: u64,
    entries: HashMap<BlobLeaseKey, LeaseEntry>,
    watches: usize,
    application_pages: usize,
    network_sessions: usize,
    blob_workers: usize,
}

// One maintenance worker may inspect one exact deletion candidate at a time.
// Keeping this bound separate from operation slots prevents candidate scans
// from retaining an unbounded set of otherwise inactive target identities.
const MAX_DELETE_WATCHES: usize = 1;

#[derive(Debug)]
struct RegistryInner {
    limits: BlobLeaseLimits,
    state: Mutex<LeaseState>,
}

/// Bounded, process-local exclusion authority for Blob reads and mutation work.
#[derive(Clone, Debug)]
pub(crate) struct BlobLifecycleLeaseRegistry {
    inner: Arc<RegistryInner>,
}

impl BlobLifecycleLeaseRegistry {
    pub(crate) fn new(limits: BlobLeaseLimits) -> Self {
        Self {
            inner: Arc::new(RegistryInner {
                limits,
                state: Mutex::new(LeaseState::default()),
            }),
        }
    }

    pub(crate) fn acquire(
        &self,
        owner: [u8; 32],
        target: BlobLeaseTarget,
        kind: BlobLeaseKind,
    ) -> Result<BlobLeaseGuard, BlobLeaseAcquireError> {
        let key = BlobLeaseKey { owner, target };
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| BlobLeaseAcquireError::Poisoned)?;
        if state
            .entries
            .get(&key)
            .is_some_and(|entry| entry.delete_pending)
        {
            return Err(BlobLeaseAcquireError::DeletePending);
        }
        let (used, limit) = match kind {
            BlobLeaseKind::ApplicationPageRead => {
                (state.application_pages, self.inner.limits.application_pages)
            }
            BlobLeaseKind::CarrierRange => {
                (state.network_sessions, self.inner.limits.network_sessions)
            }
            BlobLeaseKind::LocalImport | BlobLeaseKind::InternalChunkWork => {
                (state.blob_workers, self.inner.limits.blob_workers)
            }
        };
        if used >= limit {
            return Err(BlobLeaseAcquireError::Capacity);
        }
        let generation = allocate_generation(&mut state)?;
        let entry = state.entries.entry(key).or_insert(LeaseEntry {
            active: 0,
            active_by_kind: [0; 4],
            delete_pending: false,
            generation,
            watches: 0,
        });
        entry.generation = generation;
        entry.active = entry
            .active
            .checked_add(1)
            .ok_or(BlobLeaseAcquireError::Capacity)?;
        entry.active_by_kind[kind.index()] = entry.active_by_kind[kind.index()]
            .checked_add(1)
            .ok_or(BlobLeaseAcquireError::Capacity)?;
        match kind {
            BlobLeaseKind::ApplicationPageRead => state.application_pages += 1,
            BlobLeaseKind::CarrierRange => state.network_sessions += 1,
            BlobLeaseKind::LocalImport | BlobLeaseKind::InternalChunkWork => {
                state.blob_workers += 1;
            }
        }
        Ok(BlobLeaseGuard {
            registry: self.clone(),
            key,
            kind,
            generation,
            released: false,
        })
    }

    /// Pins one exact target identity while a deletion candidate is checked.
    ///
    /// Only this target's generation participates in admission. Unrelated
    /// traffic cannot invalidate the token, and the fixed watch bound prevents
    /// candidate scans from retaining unbounded inactive identities.
    #[allow(dead_code)] // Consumed by exact manifest admission in Task 3.
    pub(crate) fn snapshot(
        &self,
        owner: [u8; 32],
        target: BlobLeaseTarget,
    ) -> Result<BlobLeaseSnapshot, BlobLeaseAcquireError> {
        let key = BlobLeaseKey { owner, target };
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| BlobLeaseAcquireError::Poisoned)?;
        if state.watches >= MAX_DELETE_WATCHES {
            return Err(BlobLeaseAcquireError::Capacity);
        }
        let generation = match state.entries.get(&key) {
            Some(entry) if entry.delete_pending => {
                return Err(BlobLeaseAcquireError::DeletePending);
            }
            Some(entry) => entry.generation,
            None => allocate_generation(&mut state)?,
        };
        let entry = state.entries.entry(key).or_insert(LeaseEntry {
            active: 0,
            active_by_kind: [0; 4],
            delete_pending: false,
            generation,
            watches: 0,
        });
        entry.watches = entry
            .watches
            .checked_add(1)
            .ok_or(BlobLeaseAcquireError::Capacity)?;
        state.watches += 1;
        Ok(BlobLeaseSnapshot {
            registry: self.clone(),
            key,
            generation,
            consumed: false,
        })
    }

    /// Provisionally closes process-local acquisition for one exact target.
    ///
    /// The returned guard restores the exact target entry on drop until the
    /// caller confirms that the durable manifest transaction committed. The
    /// depot coordination lock must span snapshot, admission, commit, and
    /// confirmation, so there is never an acquisition window between the
    /// process-local fence and the durable authority.
    #[allow(dead_code)] // Consumed by exact manifest admission in Task 3.
    pub(crate) fn try_mark_delete_pending(
        &self,
        mut snapshot: BlobLeaseSnapshot,
    ) -> Result<BlobDeleteAdmissionGuard, BlobLeaseAcquireError> {
        if !Arc::ptr_eq(&self.inner, &snapshot.registry.inner) {
            return Err(BlobLeaseAcquireError::GenerationChanged);
        }
        let key = snapshot.key;
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| BlobLeaseAcquireError::Poisoned)?;
        let current = state
            .entries
            .get(&key)
            .copied()
            .ok_or(BlobLeaseAcquireError::GenerationChanged)?;
        if current.generation != snapshot.generation || current.watches != 1 || state.watches != 1 {
            return Err(BlobLeaseAcquireError::GenerationChanged);
        }
        if current.active != 0 {
            return Err(BlobLeaseAcquireError::ActiveLeases);
        }
        if current.delete_pending {
            return Err(BlobLeaseAcquireError::DeletePending);
        }
        let generation = allocate_generation(&mut state)?;
        let mut before = current;
        before.watches -= 1;
        let entry = state
            .entries
            .get_mut(&key)
            .expect("validated watched entry remains under registry lock");
        entry.delete_pending = true;
        entry.generation = generation;
        snapshot.consumed = true;
        Ok(BlobDeleteAdmissionGuard {
            registry: self.clone(),
            key,
            before: Some(before),
            generation,
            durable: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn active_leases(&self, owner: [u8; 32], target: BlobLeaseTarget) -> usize {
        self.inner
            .state
            .lock()
            .expect("lease registry")
            .entries
            .get(&BlobLeaseKey { owner, target })
            .map_or(0, |entry| entry.active)
    }

    #[cfg(test)]
    pub(crate) fn active_leases_of_kind(
        &self,
        owner: [u8; 32],
        target: BlobLeaseTarget,
        kind: BlobLeaseKind,
    ) -> usize {
        let state = self.inner.state.lock().expect("lease registry");
        let Some(entry) = state.entries.get(&BlobLeaseKey { owner, target }) else {
            return 0;
        };
        entry.active_by_kind[kind.index()]
    }

    #[cfg(test)]
    fn total_active(&self) -> usize {
        let state = self.inner.state.lock().expect("lease registry");
        state.application_pages + state.network_sessions + state.blob_workers
    }

    #[cfg(test)]
    pub(crate) fn stored_entries(&self) -> usize {
        self.inner
            .state
            .lock()
            .expect("lease registry")
            .entries
            .len()
    }

    #[cfg(test)]
    pub(crate) fn active_watches(&self) -> usize {
        self.inner.state.lock().expect("lease registry").watches
    }
}

fn allocate_generation(
    state: &mut LeaseState,
) -> Result<BlobLeaseGeneration, BlobLeaseAcquireError> {
    state.next_generation = state
        .next_generation
        .checked_add(1)
        .ok_or(BlobLeaseAcquireError::GenerationExhausted)?;
    Ok(BlobLeaseGeneration(state.next_generation))
}

/// Exact-target comparison token retained across deletion-candidate checks.
#[derive(Debug)]
pub(crate) struct BlobLeaseSnapshot {
    registry: BlobLifecycleLeaseRegistry,
    key: BlobLeaseKey,
    generation: BlobLeaseGeneration,
    consumed: bool,
}

impl Drop for BlobLeaseSnapshot {
    fn drop(&mut self) {
        if self.consumed {
            return;
        }
        let Ok(mut state) = self.registry.inner.state.lock() else {
            return;
        };
        if state.watches == 0 {
            return;
        }
        let remove = {
            let Some(entry) = state.entries.get_mut(&self.key) else {
                return;
            };
            if entry.watches == 0 {
                return;
            }
            entry.watches -= 1;
            entry.active == 0 && !entry.delete_pending && entry.watches == 0
        };
        state.watches -= 1;
        if remove {
            state.entries.remove(&self.key);
        }
    }
}

/// Reversible process-local half of durable deletion admission.
#[derive(Debug)]
pub(crate) struct BlobDeleteAdmissionGuard {
    registry: BlobLifecycleLeaseRegistry,
    key: BlobLeaseKey,
    before: Option<LeaseEntry>,
    #[allow(dead_code)] // Retained for admission diagnostics in the next increment.
    generation: BlobLeaseGeneration,
    durable: bool,
}

impl BlobDeleteAdmissionGuard {
    /// Hands authority to the already-committed durable manifest.
    #[allow(dead_code)] // Used by the Task 2 store race seam and Task 3 production admission.
    pub(crate) fn durable_committed(mut self) -> Result<(), BlobLeaseAcquireError> {
        let mut state = self
            .registry
            .inner
            .state
            .lock()
            .map_err(|_| BlobLeaseAcquireError::Poisoned)?;
        let pending = state.entries.get(&self.key).is_some_and(|entry| {
            entry.delete_pending
                && entry.active == 0
                && entry.active_by_kind == [0; 4]
                && entry.watches == 1
                && entry.generation == self.generation
        }) && state.watches == 1;
        if !pending {
            return Err(BlobLeaseAcquireError::GenerationChanged);
        }
        state.entries.remove(&self.key);
        state.watches -= 1;
        self.durable = true;
        Ok(())
    }
}

impl Drop for BlobDeleteAdmissionGuard {
    fn drop(&mut self) {
        if self.durable {
            return;
        }
        let Ok(mut state) = self.registry.inner.state.lock() else {
            // A poisoned registry fails closed for the remaining process. The
            // store cannot safely admit further deletion work in this state.
            return;
        };
        let pending = state.entries.get(&self.key).is_some_and(|entry| {
            entry.delete_pending
                && entry.active == 0
                && entry.active_by_kind == [0; 4]
                && entry.watches == 1
                && entry.generation == self.generation
        }) && state.watches == 1;
        if pending {
            let Some(mut before) = self.before else {
                return;
            };
            let Ok(generation) = allocate_generation(&mut state) else {
                // Exhaustion is fail-closed: retain both the provisional
                // deletion fence and its watch slot for this process.
                return;
            };
            if before.active != 0 || before.watches != 0 {
                before.generation = generation;
                state.entries.insert(self.key, before);
            } else {
                state.entries.remove(&self.key);
            }
            state.watches -= 1;
        }
    }
}

#[derive(Debug)]
pub(crate) struct BlobLeaseGuard {
    registry: BlobLifecycleLeaseRegistry,
    key: BlobLeaseKey,
    kind: BlobLeaseKind,
    #[allow(dead_code)] // Exposed to Task 3 admission/recheck diagnostics.
    generation: BlobLeaseGeneration,
    released: bool,
}

#[derive(Debug)]
pub(crate) struct BlobLeaseHandle {
    guard: Mutex<BlobLeaseGuard>,
}

impl BlobLeaseHandle {
    pub(crate) fn new(guard: BlobLeaseGuard) -> Self {
        Self {
            guard: Mutex::new(guard),
        }
    }

    pub(crate) fn target(&self) -> Result<BlobLeaseTarget, BlobLeaseAcquireError> {
        self.guard
            .lock()
            .map(|guard| guard.target())
            .map_err(|_| BlobLeaseAcquireError::Poisoned)
    }

    pub(crate) fn kind(&self) -> Result<BlobLeaseKind, BlobLeaseAcquireError> {
        self.guard
            .lock()
            .map(|guard| guard.kind())
            .map_err(|_| BlobLeaseAcquireError::Poisoned)
    }

    pub(crate) fn rebind_target(
        &self,
        target: BlobLeaseTarget,
    ) -> Result<(), BlobLeaseAcquireError> {
        self.guard
            .lock()
            .map_err(|_| BlobLeaseAcquireError::Poisoned)?
            .rebind_target(target)
    }
}

impl BlobLeaseGuard {
    #[allow(dead_code)] // Exposed to Task 3 admission/recheck diagnostics.
    pub(crate) const fn generation(&self) -> BlobLeaseGeneration {
        self.generation
    }

    pub(crate) const fn target(&self) -> BlobLeaseTarget {
        self.key.target
    }

    pub(crate) const fn kind(&self) -> BlobLeaseKind {
        self.kind
    }

    fn rebind_target(&mut self, target: BlobLeaseTarget) -> Result<(), BlobLeaseAcquireError> {
        if self.key.target == target {
            return Ok(());
        }
        if self.released || self.kind != BlobLeaseKind::LocalImport {
            return Err(BlobLeaseAcquireError::ActiveLeases);
        }
        let next_key = BlobLeaseKey {
            owner: self.key.owner,
            target,
        };
        let mut state = self
            .registry
            .inner
            .state
            .lock()
            .map_err(|_| BlobLeaseAcquireError::Poisoned)?;
        if state
            .entries
            .get(&next_key)
            .is_some_and(|entry| entry.delete_pending)
        {
            return Err(BlobLeaseAcquireError::DeletePending);
        }
        let old = state
            .entries
            .get(&self.key)
            .copied()
            .ok_or(BlobLeaseAcquireError::GenerationChanged)?;
        if old.delete_pending || old.active == 0 || old.active_by_kind[self.kind.index()] == 0 {
            return Err(BlobLeaseAcquireError::GenerationChanged);
        }
        let old_generation = allocate_generation(&mut state)?;
        let next_generation = allocate_generation(&mut state)?;
        let old = state
            .entries
            .get_mut(&self.key)
            .expect("validated lease entry remains under registry lock");
        old.active -= 1;
        old.active_by_kind[self.kind.index()] -= 1;
        old.generation = old_generation;
        if old.active == 0 && old.watches == 0 {
            state.entries.remove(&self.key);
        }
        let next = state.entries.entry(next_key).or_insert(LeaseEntry {
            active: 0,
            active_by_kind: [0; 4],
            delete_pending: false,
            generation: next_generation,
            watches: 0,
        });
        next.generation = next_generation;
        next.active = next
            .active
            .checked_add(1)
            .ok_or(BlobLeaseAcquireError::Capacity)?;
        next.active_by_kind[self.kind.index()] = next.active_by_kind[self.kind.index()]
            .checked_add(1)
            .ok_or(BlobLeaseAcquireError::Capacity)?;
        self.key = next_key;
        self.generation = next_generation;
        Ok(())
    }

    fn release(&mut self) {
        if self.released {
            return;
        }
        let Ok(mut state) = self.registry.inner.state.lock() else {
            // Poisoning is process-local only. The durable manifest remains the
            // authority after restart; leaking the slot fails closed in-process.
            return;
        };
        let Ok(generation) = allocate_generation(&mut state) else {
            // Generation exhaustion is fail-closed: retain the active entry
            // and its capacity slot for the remainder of this process.
            return;
        };
        let inactive = {
            let Some(entry) = state.entries.get_mut(&self.key) else {
                return;
            };
            if entry.active == 0 || entry.delete_pending {
                return;
            }
            entry.active -= 1;
            entry.active_by_kind[self.kind.index()] -= 1;
            entry.generation = generation;
            entry.active == 0 && entry.watches == 0
        };
        match self.kind {
            BlobLeaseKind::ApplicationPageRead => state.application_pages -= 1,
            BlobLeaseKind::CarrierRange => state.network_sessions -= 1,
            BlobLeaseKind::LocalImport | BlobLeaseKind::InternalChunkWork => {
                state.blob_workers -= 1;
            }
        }
        if inactive {
            state.entries.remove(&self.key);
        }
        self.released = true;
    }
}

impl Drop for BlobLeaseGuard {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
#[path = "../tests/blob/lease.rs"]
mod tests;
