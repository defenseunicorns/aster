use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Condvar, Mutex, OnceLock, Weak},
    thread,
    time::{Duration, Instant},
};

use futures::FutureExt;
use tokio::sync::{
    Mutex as AsyncMutex,
    mpsc::{Receiver, Sender, error::TrySendError},
};

use crate::runtime::{Retirement, RuntimePayload};

#[cfg(test)]
use crate::test_support::ExecutorFaults;

const PROCESS_QUARANTINE_CAPACITY: usize = 16;
const RETRY_INITIAL: Duration = Duration::from_millis(5);
const RETRY_MAX: Duration = Duration::from_millis(100);
const EXECUTOR_READY_TIMEOUT: Duration = Duration::from_secs(1);

static PROCESS_QUARANTINE: OnceLock<CleanupQuarantine> = OnceLock::new();

#[derive(Clone)]
pub(crate) struct CleanupQuarantine {
    inner: Arc<QuarantineInner>,
}

struct QuarantineInner {
    slots: Mutex<Vec<Slot>>,
    changed: Condvar,
    executor: ExecutorHandle,
    #[cfg(test)]
    faults: ExecutorFaults,
}

struct ExecutorHandle {
    state: Mutex<ExecutorState>,
    changed: Condvar,
    queue_capacity: usize,
}

struct ExecutorState {
    generation: u64,
    sender: Option<Sender<CleanupToken>>,
    status: ExecutorStatus,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ExecutorStatus {
    Starting,
    Ready,
    Closed,
}

enum Slot {
    Vacant {
        generation: u64,
    },
    Reserved {
        generation: u64,
    },
    Occupied {
        generation: u64,
        job: Arc<CleanupJob>,
    },
}

struct CleanupJob {
    payload: AsyncMutex<Option<RuntimePayload>>,
    dispatch: Mutex<DispatchState>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum DispatchState {
    Idle,
    Queued(u64),
    Running(u64),
    Backoff(u64),
    Quiescent,
}

fn has_active_cleanup(slots: &[Slot]) -> bool {
    slots.iter().any(|slot| match slot {
        Slot::Occupied { job, .. } => {
            *job.dispatch.lock().expect("cleanup dispatch lock") != DispatchState::Quiescent
        }
        Slot::Reserved { .. } => true,
        Slot::Vacant { .. } => false,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CleanupToken {
    slot: usize,
    generation: u64,
}

pub(crate) struct CleanupLease {
    inner: Arc<QuarantineInner>,
    token: CleanupToken,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct CleanupCapacityError;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum CleanupLeaseError {
    Stale,
    WrongState,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum SubmissionResult {
    Queued,
    AlreadyActive,
    Backpressured,
    Closed,
}

impl CleanupQuarantine {
    fn new(capacity: usize) -> Self {
        Self::build(
            capacity,
            ExecutorSettings {
                queue_capacity: capacity.max(1),
                #[cfg(test)]
                faults: ExecutorFaults::default(),
            },
        )
    }

    fn build(capacity: usize, settings: ExecutorSettings) -> Self {
        let inner = Arc::new(QuarantineInner {
            slots: Mutex::new(
                (0..capacity)
                    .map(|_| Slot::Vacant { generation: 0 })
                    .collect(),
            ),
            changed: Condvar::new(),
            executor: ExecutorHandle {
                state: Mutex::new(ExecutorState {
                    generation: 0,
                    sender: None,
                    status: ExecutorStatus::Closed,
                }),
                changed: Condvar::new(),
                queue_capacity: settings.queue_capacity,
            },
            #[cfg(test)]
            faults: settings.faults,
        });
        let worker_inner = Arc::downgrade(&inner);
        thread::Builder::new()
            .name("aster-cleanup".to_owned())
            .spawn(move || executor_manager(worker_inner))
            .expect("start cleanup executor");
        inner.executor.wait_until_ready();
        Self { inner }
    }

    pub(crate) fn reserve(&self) -> Result<CleanupLease, CleanupCapacityError> {
        let mut slots = self.inner.slots.lock().expect("cleanup slots lock");
        for (index, slot) in slots.iter_mut().enumerate() {
            let Slot::Vacant { generation } = slot else {
                continue;
            };
            let Some(next_generation) = generation.checked_add(1) else {
                continue;
            };
            *slot = Slot::Reserved {
                generation: next_generation,
            };
            self.inner.changed.notify_all();
            return Ok(CleanupLease {
                inner: Arc::clone(&self.inner),
                token: CleanupToken {
                    slot: index,
                    generation: next_generation,
                },
            });
        }
        Err(CleanupCapacityError)
    }

    #[cfg(test)]
    pub(crate) fn isolated(capacity: usize) -> Self {
        Self::new(capacity)
    }

    #[cfg(test)]
    pub(crate) fn isolated_with_faults(
        capacity: usize,
        queue_capacity: usize,
        faults: ExecutorFaults,
    ) -> Self {
        Self::build(
            capacity,
            ExecutorSettings {
                queue_capacity,
                faults,
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn assert_counts_for_test(&self, vacant: usize, reserved: usize, occupied: usize) {
        let slots = self.inner.slots.lock().expect("cleanup slots lock");
        assert_slot_counts(&slots, vacant, reserved, occupied);
    }

    #[cfg(test)]
    pub(crate) fn wait_for_counts_for_test(&self, vacant: usize, reserved: usize, occupied: usize) {
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut slots = self.inner.slots.lock().expect("cleanup slots lock");
        while slot_counts(&slots) != (vacant, reserved, occupied) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "cleanup slot counts did not converge");
            let (next, result) = self
                .inner
                .changed
                .wait_timeout(slots, remaining)
                .expect("cleanup slots lock");
            slots = next;
            assert!(
                !result.timed_out() || slot_counts(&slots) == (vacant, reserved, occupied),
                "cleanup slot counts did not converge"
            );
        }
    }

    #[cfg(test)]
    pub(crate) fn wait_until_vacant_for_test(&self) {
        self.wait_until_vacant();
    }

    #[cfg(test)]
    pub(crate) fn wait_until_quiescent_for_test(&self) {
        self.wait_until_quiescent();
    }

    #[cfg(test)]
    pub(crate) fn wait_until_quiescent_observed_for_test(
        &self,
        waiting: std::sync::mpsc::Sender<()>,
    ) {
        let mut slots = self.inner.slots.lock().expect("cleanup slots lock");
        while has_active_cleanup(&slots) {
            waiting.send(()).expect("announce cleanup wait");
            slots = self.inner.changed.wait(slots).expect("cleanup slots lock");
        }
    }

    #[cfg(test)]
    fn wait_until_vacant(&self) {
        let mut slots = self.inner.slots.lock().expect("cleanup slots lock");
        while slots
            .iter()
            .any(|slot| !matches!(slot, Slot::Vacant { .. }))
        {
            slots = self.inner.changed.wait(slots).expect("cleanup slots lock");
        }
    }

    pub(crate) fn wait_until_quiescent(&self) {
        let mut slots = self.inner.slots.lock().expect("cleanup slots lock");
        while has_active_cleanup(&slots) {
            slots = self.inner.changed.wait(slots).expect("cleanup slots lock");
        }
    }

    #[cfg(test)]
    pub(crate) fn release_for_test(&self, lease: CleanupLease) -> Result<(), CleanupLeaseError> {
        lease.release()
    }

    #[cfg(test)]
    pub(crate) fn occupy_empty_for_test(
        &self,
        lease: CleanupLease,
    ) -> Result<(), CleanupLeaseError> {
        lease
            .retain(RuntimePayload::for_test(
                crate::test_support::CleanupGate::confirmed(),
            ))
            .map_err(|(error, _payload)| error)
    }
}

struct ExecutorSettings {
    queue_capacity: usize,
    #[cfg(test)]
    faults: ExecutorFaults,
}

impl CleanupLease {
    pub(crate) fn retain(
        self,
        payload: RuntimePayload,
    ) -> Result<(), (CleanupLeaseError, Box<RuntimePayload>)> {
        self.inner.occupy(self.token, payload)
    }

    pub(crate) fn release(self) -> Result<(), CleanupLeaseError> {
        self.inner.release(self.token)
    }

    #[cfg(test)]
    pub(crate) fn duplicate_for_test(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            token: self.token,
        }
    }
}

impl ExecutorHandle {
    fn install_sender(&self, sender: Sender<CleanupToken>) -> u64 {
        let mut state = self.state.lock().expect("cleanup executor lock");
        state.generation = state
            .generation
            .checked_add(1)
            .expect("cleanup executor generation exhausted");
        state.sender = Some(sender);
        state.status = ExecutorStatus::Starting;
        self.changed.notify_all();
        state.generation
    }

    fn mark_ready(&self, generation: u64) {
        let mut state = self.state.lock().expect("cleanup executor lock");
        if state.generation == generation {
            state.status = ExecutorStatus::Ready;
            self.changed.notify_all();
        }
    }

    fn mark_closed(&self, generation: u64) {
        let mut state = self.state.lock().expect("cleanup executor lock");
        if state.generation == generation {
            state.status = ExecutorStatus::Closed;
            self.changed.notify_all();
        }
    }

    fn wait_until_ready(&self) {
        let deadline = Instant::now() + EXECUTOR_READY_TIMEOUT;
        let mut state = self.state.lock().expect("cleanup executor lock");
        while state.status != ExecutorStatus::Ready {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "cleanup executor did not become ready"
            );
            let (next, result) = self
                .changed
                .wait_timeout(state, remaining)
                .expect("cleanup executor lock");
            state = next;
            assert!(
                !result.timed_out() || state.status == ExecutorStatus::Ready,
                "cleanup executor did not become ready"
            );
        }
    }

    fn snapshot(&self) -> Option<(u64, Sender<CleanupToken>)> {
        let state = self.state.lock().expect("cleanup executor lock");
        state
            .sender
            .as_ref()
            .map(|sender| (state.generation, sender.clone()))
    }
}

impl QuarantineInner {
    fn occupy(
        &self,
        token: CleanupToken,
        payload: RuntimePayload,
    ) -> Result<(), (CleanupLeaseError, Box<RuntimePayload>)> {
        let mut slots = self.slots.lock().expect("cleanup slots lock");
        let Some(slot) = slots.get_mut(token.slot) else {
            return Err((CleanupLeaseError::Stale, Box::new(payload)));
        };
        match slot {
            Slot::Reserved { generation } => {
                if *generation != token.generation {
                    return Err((CleanupLeaseError::Stale, Box::new(payload)));
                }
            }
            Slot::Vacant { generation } | Slot::Occupied { generation, .. } => {
                let error = if *generation == token.generation {
                    CleanupLeaseError::WrongState
                } else {
                    CleanupLeaseError::Stale
                };
                return Err((error, Box::new(payload)));
            }
        }

        *slot = Slot::Occupied {
            generation: token.generation,
            job: Arc::new(CleanupJob {
                payload: AsyncMutex::new(Some(payload)),
                dispatch: Mutex::new(DispatchState::Idle),
            }),
        };
        self.changed.notify_all();
        drop(slots);
        self.dispatch(token);
        Ok(())
    }

    fn release(&self, token: CleanupToken) -> Result<(), CleanupLeaseError> {
        let mut slots = self.slots.lock().expect("cleanup slots lock");
        let Some(slot) = slots.get_mut(token.slot) else {
            return Err(CleanupLeaseError::Stale);
        };
        match slot {
            Slot::Reserved { generation } => {
                if *generation != token.generation {
                    return Err(CleanupLeaseError::Stale);
                }
                *slot = Slot::Vacant {
                    generation: token.generation,
                };
                self.changed.notify_all();
                Ok(())
            }
            Slot::Vacant { generation } | Slot::Occupied { generation, .. } => {
                if *generation == token.generation {
                    Err(CleanupLeaseError::WrongState)
                } else {
                    Err(CleanupLeaseError::Stale)
                }
            }
        }
    }

    fn dispatch(&self, token: CleanupToken) {
        match self.submit(token) {
            SubmissionResult::Queued | SubmissionResult::AlreadyActive => {}
            SubmissionResult::Backpressured => {
                #[cfg(test)]
                self.faults.record_backpressure();
            }
            SubmissionResult::Closed => {
                #[cfg(test)]
                self.faults.record_closed_submission();
            }
        }
    }

    fn submit(&self, token: CleanupToken) -> SubmissionResult {
        let Some(job) = self.occupied_job(token) else {
            return SubmissionResult::AlreadyActive;
        };
        let mut dispatch = job.dispatch.lock().expect("cleanup dispatch lock");
        if *dispatch != DispatchState::Idle {
            return SubmissionResult::AlreadyActive;
        }
        let Some((executor_generation, sender)) = self.executor.snapshot() else {
            return SubmissionResult::Closed;
        };
        *dispatch = DispatchState::Queued(executor_generation);
        match sender.try_send(token) {
            Ok(()) => SubmissionResult::Queued,
            Err(TrySendError::Full(_)) => {
                *dispatch = DispatchState::Idle;
                SubmissionResult::Backpressured
            }
            Err(TrySendError::Closed(_)) => {
                *dispatch = DispatchState::Idle;
                SubmissionResult::Closed
            }
        }
    }

    fn dispatch_idle(&self) {
        let tokens = {
            let slots = self.slots.lock().expect("cleanup slots lock");
            slots
                .iter()
                .enumerate()
                .filter_map(|(slot, state)| match state {
                    Slot::Occupied { generation, .. } => Some(CleanupToken {
                        slot,
                        generation: *generation,
                    }),
                    Slot::Vacant { .. } | Slot::Reserved { .. } => None,
                })
                .collect::<Vec<_>>()
        };
        for token in tokens {
            self.dispatch(token);
        }
    }

    fn start_job(&self, token: CleanupToken, executor_generation: u64) -> Option<Arc<CleanupJob>> {
        let job = self.occupied_job(token)?;
        let mut dispatch = job.dispatch.lock().expect("cleanup dispatch lock");
        if *dispatch != DispatchState::Queued(executor_generation) {
            return None;
        }
        *dispatch = DispatchState::Running(executor_generation);
        drop(dispatch);
        Some(job)
    }

    fn enter_backoff(
        &self,
        token: CleanupToken,
        job: &Arc<CleanupJob>,
        executor_generation: u64,
    ) -> bool {
        if !self.is_current_job(token, job) {
            return false;
        }
        let mut dispatch = job.dispatch.lock().expect("cleanup dispatch lock");
        if *dispatch != DispatchState::Running(executor_generation) {
            return false;
        }
        *dispatch = DispatchState::Backoff(executor_generation);
        true
    }

    fn resume_from_backoff(
        &self,
        token: CleanupToken,
        job: &Arc<CleanupJob>,
        executor_generation: u64,
    ) -> bool {
        if !self.is_current_job(token, job) {
            return false;
        }
        let mut dispatch = job.dispatch.lock().expect("cleanup dispatch lock");
        if *dispatch != DispatchState::Backoff(executor_generation) {
            return false;
        }
        *dispatch = DispatchState::Running(executor_generation);
        true
    }

    fn reset_generation(&self, executor_generation: u64) {
        let jobs = {
            let slots = self.slots.lock().expect("cleanup slots lock");
            slots
                .iter()
                .filter_map(|slot| match slot {
                    Slot::Occupied { job, .. } => Some(Arc::clone(job)),
                    Slot::Vacant { .. } | Slot::Reserved { .. } => None,
                })
                .collect::<Vec<_>>()
        };
        for job in jobs {
            let mut dispatch = job.dispatch.lock().expect("cleanup dispatch lock");
            if matches!(
                *dispatch,
                DispatchState::Queued(generation)
                    | DispatchState::Running(generation)
                    | DispatchState::Backoff(generation)
                    if generation == executor_generation
            ) {
                *dispatch = DispatchState::Idle;
            }
        }
    }

    fn occupied_job(&self, token: CleanupToken) -> Option<Arc<CleanupJob>> {
        let slots = self.slots.lock().expect("cleanup slots lock");
        match slots.get(token.slot) {
            Some(Slot::Occupied { generation, job }) if *generation == token.generation => {
                Some(Arc::clone(job))
            }
            Some(Slot::Vacant { .. })
            | Some(Slot::Reserved { .. })
            | Some(Slot::Occupied { .. })
            | None => None,
        }
    }

    fn is_current_job(&self, token: CleanupToken, job: &Arc<CleanupJob>) -> bool {
        self.occupied_job(token)
            .is_some_and(|current| Arc::ptr_eq(&current, job))
    }

    fn complete(&self, token: CleanupToken, job: &Arc<CleanupJob>) {
        let mut slots = self.slots.lock().expect("cleanup slots lock");
        let Some(slot) = slots.get_mut(token.slot) else {
            return;
        };
        let Slot::Occupied {
            generation,
            job: current,
        } = slot
        else {
            return;
        };
        if *generation != token.generation || !Arc::ptr_eq(current, job) {
            return;
        }
        *slot = Slot::Vacant {
            generation: token.generation,
        };
        self.changed.notify_all();
    }

    fn mark_quiescent(&self, token: CleanupToken, job: &Arc<CleanupJob>) {
        let slots = self.slots.lock().expect("cleanup slots lock");
        let Some(Slot::Occupied {
            generation,
            job: current,
        }) = slots.get(token.slot)
        else {
            return;
        };
        if *generation != token.generation || !Arc::ptr_eq(current, job) {
            return;
        }
        *job.dispatch.lock().expect("cleanup dispatch lock") = DispatchState::Quiescent;
        self.changed.notify_all();
    }
}

pub(crate) fn process_quarantine() -> &'static CleanupQuarantine {
    PROCESS_QUARANTINE.get_or_init(|| CleanupQuarantine::new(PROCESS_QUARANTINE_CAPACITY))
}

pub(crate) fn wait_for_process_cleanup() {
    process_quarantine().wait_until_quiescent();
}

fn executor_manager(inner: Weak<QuarantineInner>) {
    let mut restart_backoff = RetryBackoff::new();
    loop {
        let Some(current) = inner.upgrade() else {
            return;
        };
        let (sender, receiver) = tokio::sync::mpsc::channel(current.executor.queue_capacity);
        let generation = current.executor.install_sender(sender);
        #[cfg(test)]
        if current.faults.take_startup_failure() {
            current.executor.mark_closed(generation);
            current.faults.record_receiver_closed();
            drop(current);
            thread::sleep(restart_backoff.next());
            continue;
        }
        drop(current);

        let result = catch_unwind(AssertUnwindSafe(|| {
            run_executor_generation(&inner, receiver, generation);
        }));
        let Some(current) = inner.upgrade() else {
            return;
        };
        current.executor.mark_closed(generation);
        current.reset_generation(generation);
        #[cfg(test)]
        {
            current.faults.record_receiver_closed();
            current.faults.wait_for_recovery();
        }
        drop(current);
        if result.is_ok() {
            restart_backoff.reset();
        }
        thread::sleep(restart_backoff.next());
    }
}

fn run_executor_generation(
    inner: &Weak<QuarantineInner>,
    receiver: Receiver<CleanupToken>,
    generation: u64,
) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("build cleanup executor");
    let Some(current) = inner.upgrade() else {
        return;
    };
    current.executor.mark_ready(generation);
    #[cfg(test)]
    current.faults.record_ready();
    current.dispatch_idle();
    drop(current);
    runtime.block_on(worker_loop(inner.clone(), receiver, generation));
}

async fn worker_loop(
    inner: Weak<QuarantineInner>,
    mut receiver: Receiver<CleanupToken>,
    generation: u64,
) {
    #[cfg(test)]
    if let Some(current) = inner.upgrade() {
        current.faults.wait_for_dispatch().await;
    }

    loop {
        #[cfg(test)]
        let token = tokio::select! {
            token = receiver.recv() => token,
            () = async {
                if let Some(current) = inner.upgrade() {
                    current.faults.wait_for_stop_request().await;
                }
            } => return,
        };
        #[cfg(not(test))]
        let token = receiver.recv().await;

        let Some(token) = token else {
            return;
        };
        let Some(current) = inner.upgrade() else {
            return;
        };
        let Some(job) = current.start_job(token, generation) else {
            current.dispatch_idle();
            continue;
        };
        let job_inner = Arc::clone(&current);
        tokio::spawn(async move {
            run_cleanup_job(job_inner, token, job, generation).await;
        });
        current.dispatch_idle();
    }
}

async fn run_cleanup_job(
    inner: Arc<QuarantineInner>,
    token: CleanupToken,
    job: Arc<CleanupJob>,
    executor_generation: u64,
) {
    let mut retry = RetryBackoff::new();
    loop {
        let retirement = AssertUnwindSafe(async {
            let mut payload = job.payload.lock().await;
            let retirement = payload
                .as_mut()
                .expect("active cleanup payload")
                .retire()
                .await;
            if retirement == Retirement::Confirmed {
                payload.take();
            }
            retirement
        })
        .catch_unwind()
        .await;

        match retirement {
            Ok(Retirement::Confirmed) => {
                inner.complete(token, &job);
                return;
            }
            Ok(Retirement::Quarantined) => {
                inner.mark_quiescent(token, &job);
                return;
            }
            Ok(Retirement::Unconfirmed) | Err(_) => {}
        }
        if !inner.enter_backoff(token, &job, executor_generation) {
            return;
        }
        tokio::time::sleep(retry.next()).await;
        if !inner.resume_from_backoff(token, &job, executor_generation) {
            return;
        }
    }
}

struct RetryBackoff {
    next: Duration,
}

impl RetryBackoff {
    fn new() -> Self {
        Self {
            next: RETRY_INITIAL,
        }
    }

    fn next(&mut self) -> Duration {
        let current = self.next;
        self.next = self.next.saturating_mul(2).min(RETRY_MAX);
        current
    }

    fn reset(&mut self) {
        self.next = RETRY_INITIAL;
    }
}

#[cfg(test)]
fn slot_counts(slots: &[Slot]) -> (usize, usize, usize) {
    let vacant = slots
        .iter()
        .filter(|slot| matches!(slot, Slot::Vacant { .. }))
        .count();
    let reserved = slots
        .iter()
        .filter(|slot| matches!(slot, Slot::Reserved { .. }))
        .count();
    let occupied = slots.len() - vacant - reserved;
    (vacant, reserved, occupied)
}

#[cfg(test)]
fn assert_slot_counts(slots: &[Slot], vacant: usize, reserved: usize, occupied: usize) {
    assert_eq!(slot_counts(slots), (vacant, reserved, occupied));
}
