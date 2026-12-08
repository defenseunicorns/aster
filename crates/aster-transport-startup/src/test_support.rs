use std::{
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};

use tokio::sync::Notify;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CleanupOutcome {
    Confirmed,
    Panic,
    Pending,
    Quarantined,
    Unconfirmed,
}

#[derive(Clone)]
pub(crate) struct CleanupGate {
    inner: Arc<CleanupGateInner>,
}

struct CleanupGateInner {
    outcome: Mutex<CleanupOutcome>,
    attempts: Mutex<usize>,
    attempted: Condvar,
    changed: Notify,
}

impl CleanupGate {
    pub(crate) fn confirmed() -> Self {
        Self::new(CleanupOutcome::Confirmed)
    }

    pub(crate) fn pending() -> Self {
        Self::new(CleanupOutcome::Pending)
    }

    pub(crate) fn unconfirmed() -> Self {
        Self::new(CleanupOutcome::Unconfirmed)
    }

    pub(crate) fn quarantined() -> Self {
        Self::new(CleanupOutcome::Quarantined)
    }

    pub(crate) fn panic_once_then_pending() -> Self {
        Self::new(CleanupOutcome::Panic)
    }

    fn new(outcome: CleanupOutcome) -> Self {
        Self {
            inner: Arc::new(CleanupGateInner {
                outcome: Mutex::new(outcome),
                attempts: Mutex::new(0),
                attempted: Condvar::new(),
                changed: Notify::new(),
            }),
        }
    }

    pub(crate) fn set(&self, outcome: CleanupOutcome) {
        *self.inner.outcome.lock().expect("cleanup outcome lock") = outcome;
        self.inner.changed.notify_waiters();
    }

    pub(crate) async fn retire(&self) -> CleanupOutcome {
        {
            let mut attempts = self.inner.attempts.lock().expect("cleanup attempts lock");
            *attempts += 1;
            self.inner.attempted.notify_all();
        }

        loop {
            let notified = self.inner.changed.notified();
            let outcome = {
                let mut outcome = self.inner.outcome.lock().expect("cleanup outcome lock");
                if *outcome == CleanupOutcome::Panic {
                    *outcome = CleanupOutcome::Pending;
                    CleanupOutcome::Panic
                } else {
                    *outcome
                }
            };
            match outcome {
                CleanupOutcome::Panic => {
                    panic!("cleanup attempt failpoint");
                }
                CleanupOutcome::Pending => {}
                CleanupOutcome::Confirmed
                | CleanupOutcome::Quarantined
                | CleanupOutcome::Unconfirmed => return outcome,
            }
            notified.await;
        }
    }

    pub(crate) fn wait_for_attempts(&self, expected: usize) {
        assert!(
            self.wait_for_attempts_within(expected, Duration::from_secs(1)),
            "cleanup attempt did not start"
        );
    }

    pub(crate) fn wait_for_attempts_within(&self, expected: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut attempts = self.inner.attempts.lock().expect("cleanup attempts lock");
        while *attempts < expected {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next, result) = self
                .inner
                .attempted
                .wait_timeout(attempts, remaining)
                .expect("cleanup attempts lock");
            attempts = next;
            if result.timed_out() {
                return *attempts >= expected;
            }
        }
        true
    }

    pub(crate) fn attempts(&self) -> usize {
        *self.inner.attempts.lock().expect("cleanup attempts lock")
    }
}

#[derive(Clone, Default)]
pub(crate) struct ExecutorFaults {
    inner: Arc<ExecutorFaultsInner>,
}

#[derive(Default)]
struct ExecutorFaultsInner {
    state: Mutex<ExecutorFaultState>,
    changed: Condvar,
    stop_changed: Notify,
    dispatch_changed: Notify,
}

#[derive(Default)]
struct ExecutorFaultState {
    startup_failures_left: usize,
    startup_failures_seen: usize,
    ready_generations: usize,
    stop_requests: usize,
    pause_recovery: bool,
    closed_generations: usize,
    closed_submissions: usize,
    pause_dispatch: bool,
    backpressure: usize,
}

impl ExecutorFaults {
    pub(crate) fn fail_next_startup(&self) {
        self.inner
            .state
            .lock()
            .expect("executor fault lock")
            .startup_failures_left += 1;
    }

    pub(crate) fn take_startup_failure(&self) -> bool {
        let mut state = self.inner.state.lock().expect("executor fault lock");
        if state.startup_failures_left == 0 {
            return false;
        }
        state.startup_failures_left -= 1;
        state.startup_failures_seen += 1;
        self.inner.changed.notify_all();
        true
    }

    pub(crate) fn assert_startup_failures(&self, expected: usize) {
        let state = self.inner.state.lock().expect("executor fault lock");
        assert_eq!(state.startup_failures_seen, expected);
    }

    pub(crate) fn record_ready(&self) {
        let mut state = self.inner.state.lock().expect("executor fault lock");
        state.ready_generations += 1;
        self.inner.changed.notify_all();
    }

    pub(crate) fn assert_ready_generations(&self, expected: usize) {
        let state = self.inner.state.lock().expect("executor fault lock");
        assert_eq!(state.ready_generations, expected);
    }

    pub(crate) fn wait_for_ready_generations(&self, expected: usize) {
        self.wait_for(
            |state| state.ready_generations >= expected,
            "executor did not restart",
        );
    }

    pub(crate) fn stop_worker(&self) {
        let mut state = self.inner.state.lock().expect("executor fault lock");
        state.stop_requests += 1;
        drop(state);
        self.inner.stop_changed.notify_waiters();
    }

    pub(crate) async fn wait_for_stop_request(&self) {
        loop {
            let notified = self.inner.stop_changed.notified();
            let requested = {
                let mut state = self.inner.state.lock().expect("executor fault lock");
                if state.stop_requests == 0 {
                    false
                } else {
                    state.stop_requests -= 1;
                    true
                }
            };
            if requested {
                return;
            }
            notified.await;
        }
    }

    pub(crate) fn pause_recovery_after_worker_exit(&self) {
        self.inner
            .state
            .lock()
            .expect("executor fault lock")
            .pause_recovery = true;
    }

    pub(crate) fn record_receiver_closed(&self) {
        let mut state = self.inner.state.lock().expect("executor fault lock");
        state.closed_generations += 1;
        self.inner.changed.notify_all();
    }

    pub(crate) fn wait_until_receiver_closed(&self) {
        self.wait_for(
            |state| state.closed_generations != 0,
            "executor receiver did not close",
        );
    }

    pub(crate) fn wait_for_recovery(&self) {
        let mut state = self.inner.state.lock().expect("executor fault lock");
        while state.pause_recovery {
            state = self.inner.changed.wait(state).expect("executor fault lock");
        }
    }

    pub(crate) fn resume_recovery(&self) {
        self.inner
            .state
            .lock()
            .expect("executor fault lock")
            .pause_recovery = false;
        self.inner.changed.notify_all();
    }

    pub(crate) fn record_closed_submission(&self) {
        let mut state = self.inner.state.lock().expect("executor fault lock");
        state.closed_submissions += 1;
        self.inner.changed.notify_all();
    }

    pub(crate) fn wait_for_closed_submission(&self) {
        self.wait_for(
            |state| state.closed_submissions != 0,
            "closed submission was not observed",
        );
    }

    pub(crate) fn pause_dispatch(&self) {
        self.inner
            .state
            .lock()
            .expect("executor fault lock")
            .pause_dispatch = true;
    }

    pub(crate) async fn wait_for_dispatch(&self) {
        loop {
            let notified = self.inner.dispatch_changed.notified();
            if !self
                .inner
                .state
                .lock()
                .expect("executor fault lock")
                .pause_dispatch
            {
                return;
            }
            notified.await;
        }
    }

    pub(crate) fn resume_dispatch(&self) {
        self.inner
            .state
            .lock()
            .expect("executor fault lock")
            .pause_dispatch = false;
        self.inner.dispatch_changed.notify_waiters();
    }

    pub(crate) fn record_backpressure(&self) {
        let mut state = self.inner.state.lock().expect("executor fault lock");
        state.backpressure += 1;
        self.inner.changed.notify_all();
    }

    pub(crate) fn wait_for_backpressure(&self) {
        self.wait_for(
            |state| state.backpressure != 0,
            "queue backpressure was not observed",
        );
    }

    fn wait_for(&self, predicate: impl Fn(&ExecutorFaultState) -> bool, message: &str) {
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut state = self.inner.state.lock().expect("executor fault lock");
        while !predicate(&state) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "{message}");
            let (next, result) = self
                .inner
                .changed
                .wait_timeout(state, remaining)
                .expect("executor fault lock");
            state = next;
            assert!(!result.timed_out() || predicate(&state), "{message}");
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct ResourceProbe {
    counts: Arc<Mutex<ResourceCounts>>,
}

#[derive(Default)]
struct ResourceCounts {
    live: usize,
    retired: usize,
    abandoned: usize,
}

impl ResourceProbe {
    pub(crate) fn acquire(&self) -> TestResource {
        self.counts.lock().expect("resource counts lock").live += 1;
        TestResource {
            counts: Arc::clone(&self.counts),
            retired: false,
        }
    }

    pub(crate) fn assert_counts(&self, live: usize, retired: usize, abandoned: usize) {
        let counts = self.counts.lock().expect("resource counts lock");
        assert_eq!(counts.live, live, "live resources");
        assert_eq!(counts.retired, retired, "retired resources");
        assert_eq!(counts.abandoned, abandoned, "abandoned resources");
    }
}

pub(crate) struct TestResource {
    counts: Arc<Mutex<ResourceCounts>>,
    retired: bool,
}

impl TestResource {
    pub(crate) fn confirm_retired(&mut self) {
        self.retired = true;
    }
}

impl Drop for TestResource {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().expect("resource counts lock");
        counts.live -= 1;
        if self.retired {
            counts.retired += 1;
        } else {
            counts.abandoned += 1;
        }
    }
}
