use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::time::timeout;

use crate::{
    cleanup::CleanupQuarantine,
    runtime::{
        AsterRuntimeShutdownError, AsterRuntimeStartupError, RetainedResource, Retirement,
        RuntimePayload, StartingAsterRuntime,
    },
    test_support::{CleanupGate, CleanupOutcome, ExecutorFaults, ResourceProbe},
};

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
use crate::{btle::LinuxBtleStartupError, runtime::linux_btle_cleanup_retirement};
#[cfg(all(feature = "linux-btle", target_os = "linux"))]
use aster_ble_linux::SupervisorError;

#[tokio::test]
async fn resource_retirement_keeps_owner_when_wait_is_cancelled() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Notify::new());
    let mut owner = RetainedResource::new(Arc::clone(&dropped));

    let first = timeout(
        Duration::from_millis(10),
        owner.retire_with({
            let release = Arc::clone(&release);
            move |dropped| async move {
                release.notified().await;
                dropped.fetch_add(1, Ordering::SeqCst);
                Ok::<(), ()>(())
            }
        }),
    )
    .await;

    assert!(
        first.is_err(),
        "the first waiter is intentionally cancelled"
    );
    assert_eq!(dropped.load(Ordering::SeqCst), 0, "owner remains retained");

    release.notify_waiters();
    assert_eq!(
        owner
            .retire_with(|_| async {
                panic!("retirement must resume its stored future");
                #[allow(unreachable_code)]
                Ok::<(), ()>(())
            })
            .await,
        Ok(Retirement::Confirmed)
    );
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn resource_retirement_returns_the_concrete_cleanup_error() {
    let mut owner = RetainedResource::new(());

    let error = owner
        .retire_with(|()| async { Err::<(), _>("node cleanup failed") })
        .await
        .expect_err("return the concrete cleanup error");

    assert_eq!(error, "node cleanup failed");
}

#[tokio::test]
async fn unconfirmed_resource_cleanup_stays_quarantined() {
    let mut owner = RetainedResource::new(());

    let error = owner
        .retire_with_quarantine_if(
            |()| async { Err::<(), _>("platform cleanup was not confirmed") },
            |_| true,
        )
        .await
        .expect_err("return the concrete cleanup error");

    assert_eq!(error, "platform cleanup was not confirmed");
    assert_eq!(
        owner
            .retire_with_quarantine_if(
                |()| async {
                    panic!("quarantined cleanup must not start again");
                    #[allow(unreachable_code)]
                    Ok::<(), &str>(())
                },
                |_| false,
            )
            .await,
        Ok(Retirement::Quarantined)
    );
}

#[test]
#[cfg(all(feature = "linux-btle", target_os = "linux"))]
fn linux_platform_cleanup_error_requires_quarantine() {
    assert_eq!(
        linux_btle_cleanup_retirement(&LinuxBtleStartupError::Carrier(
            SupervisorError::PlatformCleanupUnconfirmed,
        )),
        Retirement::Quarantined
    );
    assert_eq!(
        linux_btle_cleanup_retirement(&LinuxBtleStartupError::Carrier(
            SupervisorError::TaskStopped,
        )),
        Retirement::Quarantined
    );
    assert_eq!(
        linux_btle_cleanup_retirement(&LinuxBtleStartupError::Cleanup),
        Retirement::Quarantined
    );
}

#[tokio::test]
async fn concrete_error_stays_with_payload_across_later_cancellation() {
    let gate = CleanupGate::pending();
    let mut payload = RuntimePayload::for_test(gate.clone());
    payload.record_cleanup_error_for_test(AsterRuntimeShutdownError::CleanupLease);

    let first = timeout(Duration::from_millis(10), payload.retire()).await;
    assert!(first.is_err());
    assert!(payload.has_cleanup_error_for_test());

    gate.set(CleanupOutcome::Confirmed);
    assert_eq!(payload.retire().await, Retirement::Confirmed);
    assert!(matches!(
        payload.take_cleanup_error_for_test(),
        Some(AsterRuntimeShutdownError::CleanupLease)
    ));
}

#[test]
fn cleanup_capacity_exhaustion_precedes_acquisition() {
    let quarantine = CleanupQuarantine::isolated(1);
    let held_gate = CleanupGate::pending();
    let held =
        StartingAsterRuntime::for_test(&quarantine, held_gate.clone()).expect("first reservation");
    let acquisitions = Arc::new(AtomicUsize::new(0));
    let probe = ResourceProbe::default();

    let result =
        StartingAsterRuntime::acquire_first_for_test(&quarantine, CleanupGate::confirmed(), {
            let acquisitions = Arc::clone(&acquisitions);
            move || {
                acquisitions.fetch_add(1, Ordering::SeqCst);
                probe.acquire()
            }
        });

    assert!(result.is_err());
    assert_eq!(acquisitions.load(Ordering::SeqCst), 0);
    drop(held);
    held_gate.wait_for_attempts(1);
    held_gate.set(CleanupOutcome::Confirmed);
    quarantine.wait_until_vacant_for_test();
}

#[test]
fn cleanup_rolls_back_after_every_acquisition_boundary() {
    for acquired in 1..=3 {
        let quarantine = CleanupQuarantine::isolated(1);
        let gate = CleanupGate::pending();
        let probe = ResourceProbe::default();
        let mut starting =
            StartingAsterRuntime::for_test(&quarantine, gate.clone()).expect("cleanup reservation");
        for _ in 0..acquired {
            starting.acquire_for_test(probe.acquire());
        }

        drop(starting);

        gate.wait_for_attempts(1);
        quarantine.assert_counts_for_test(0, 0, 1);
        probe.assert_counts(acquired, 0, 0);
        gate.set(CleanupOutcome::Confirmed);
        quarantine.wait_until_vacant_for_test();
        probe.assert_counts(0, acquired, 0);
    }
}

#[test]
fn cleanup_startup_panic_transfers_complete_payload() {
    let quarantine = CleanupQuarantine::isolated(1);
    let gate = CleanupGate::pending();
    let probe = ResourceProbe::default();

    let result = catch_unwind(AssertUnwindSafe({
        let quarantine = quarantine.clone();
        let gate = gate.clone();
        let probe = probe.clone();
        move || {
            let mut starting =
                StartingAsterRuntime::for_test(&quarantine, gate).expect("cleanup reservation");
            starting.acquire_for_test(probe.acquire());
            panic!("startup failpoint");
        }
    }));

    assert!(result.is_err());
    gate.wait_for_attempts(1);
    quarantine.assert_counts_for_test(0, 0, 1);
    probe.assert_counts(1, 0, 0);
    gate.set(CleanupOutcome::Confirmed);
    quarantine.wait_until_vacant_for_test();
    probe.assert_counts(0, 1, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cleanup_shutdown_cancellation_transfers_complete_payload() {
    let quarantine = CleanupQuarantine::isolated(1);
    let gate = CleanupGate::pending();
    let probe = ResourceProbe::default();
    let mut starting =
        StartingAsterRuntime::for_test(&quarantine, gate.clone()).expect("cleanup reservation");
    starting.acquire_for_test(probe.acquire());
    let running = starting.commit();

    let shutdown = tokio::spawn(running.shutdown());
    gate.wait_for_attempts(1);
    shutdown.abort();
    assert!(
        shutdown
            .await
            .expect_err("shutdown cancelled")
            .is_cancelled()
    );

    gate.wait_for_attempts(2);
    quarantine.assert_counts_for_test(0, 0, 1);
    probe.assert_counts(1, 0, 0);
    gate.set(CleanupOutcome::Confirmed);
    quarantine.wait_until_vacant_for_test();
    probe.assert_counts(0, 1, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cleanup_shutdown_timeout_retains_custody() {
    let quarantine = CleanupQuarantine::isolated(1);
    let gate = CleanupGate::pending();
    let probe = ResourceProbe::default();
    let mut starting =
        StartingAsterRuntime::for_test(&quarantine, gate.clone()).expect("cleanup reservation");
    starting.acquire_for_test(probe.acquire());

    let result = timeout(Duration::from_millis(25), starting.commit().shutdown()).await;

    assert!(result.is_err());
    gate.wait_for_attempts(2);
    quarantine.assert_counts_for_test(0, 0, 1);
    probe.assert_counts(1, 0, 0);
    gate.set(CleanupOutcome::Confirmed);
    quarantine.wait_until_vacant_for_test();
    probe.assert_counts(0, 1, 0);
}

#[tokio::test(start_paused = true)]
async fn aggregate_shutdown_returns_at_its_bound_and_retains_cleanup() {
    let quarantine = CleanupQuarantine::isolated(1);
    let gate = CleanupGate::pending();
    let probe = ResourceProbe::default();
    let mut starting =
        StartingAsterRuntime::for_test(&quarantine, gate.clone()).expect("cleanup reservation");
    starting.acquire_for_test(probe.acquire());
    let shutdown = tokio::spawn(starting.commit().shutdown());
    tokio::task::yield_now().await;
    gate.wait_for_attempts(1);

    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    assert!(
        shutdown.is_finished(),
        "aggregate shutdown must return at its caller bound"
    );
    assert!(matches!(
        shutdown.await.expect("shutdown task"),
        Err(AsterRuntimeShutdownError::RetirementUnconfirmed)
    ));
    gate.wait_for_attempts(2);
    quarantine.assert_counts_for_test(0, 0, 1);
    probe.assert_counts(1, 0, 0);

    gate.set(CleanupOutcome::Confirmed);
    quarantine.wait_until_vacant_for_test();
    probe.assert_counts(0, 1, 0);
}

#[test]
fn cleanup_retained_job_owns_every_acquired_resource() {
    let quarantine = CleanupQuarantine::isolated(1);
    let gate = CleanupGate::pending();
    let probe = ResourceProbe::default();
    let mut starting =
        StartingAsterRuntime::for_test(&quarantine, gate.clone()).expect("cleanup reservation");
    for _ in 0..3 {
        starting.acquire_for_test(probe.acquire());
    }

    drop(starting.commit());

    gate.wait_for_attempts(1);
    quarantine.assert_counts_for_test(0, 0, 1);
    probe.assert_counts(3, 0, 0);
    gate.set(CleanupOutcome::Confirmed);
    quarantine.wait_until_vacant_for_test();
    probe.assert_counts(0, 3, 0);
}

#[test]
fn cleanup_pending_job_does_not_block_another_slot() {
    let quarantine = CleanupQuarantine::isolated(2);
    let blocked_gate = CleanupGate::pending();
    let ready_gate = CleanupGate::confirmed();
    let blocked = StartingAsterRuntime::for_test(&quarantine, blocked_gate.clone())
        .expect("first cleanup reservation");
    let ready = StartingAsterRuntime::for_test(&quarantine, ready_gate.clone())
        .expect("second cleanup reservation");

    drop(blocked);
    drop(ready);

    blocked_gate.wait_for_attempts(1);
    ready_gate.wait_for_attempts(1);
    quarantine.wait_for_counts_for_test(1, 0, 1);
    let replacement = StartingAsterRuntime::for_test(&quarantine, CleanupGate::confirmed())
        .expect("ready slot was released");
    blocked_gate.set(CleanupOutcome::Confirmed);
    drop(replacement);
    quarantine.wait_until_vacant_for_test();
}

#[tokio::test]
async fn cleanup_slot_is_released_only_after_confirmed_retirement() {
    let quarantine = CleanupQuarantine::isolated(1);
    let gate = CleanupGate::confirmed();
    let probe = ResourceProbe::default();
    let mut starting =
        StartingAsterRuntime::for_test(&quarantine, gate).expect("cleanup reservation");
    starting.acquire_for_test(probe.acquire());
    quarantine.assert_counts_for_test(0, 1, 0);

    starting
        .commit()
        .shutdown()
        .await
        .expect("confirmed cleanup");

    quarantine.assert_counts_for_test(1, 0, 0);
    probe.assert_counts(0, 1, 0);
}

#[test]
fn cleanup_stale_generation_cannot_mutate_or_release_reused_slot() {
    let quarantine = CleanupQuarantine::isolated(1);
    let first_gate = CleanupGate::confirmed();
    let first =
        StartingAsterRuntime::for_test(&quarantine, first_gate.clone()).expect("first reservation");
    let stale_release = first.duplicate_lease_for_test();
    let stale_occupy = first.duplicate_lease_for_test();
    drop(first);
    first_gate.wait_for_attempts(1);
    quarantine.wait_until_vacant_for_test();

    let second_gate = CleanupGate::pending();
    let second = StartingAsterRuntime::for_test(&quarantine, second_gate.clone())
        .expect("second reservation");
    assert!(quarantine.release_for_test(stale_release).is_err());
    assert!(quarantine.occupy_empty_for_test(stale_occupy).is_err());
    quarantine.assert_counts_for_test(0, 1, 0);

    drop(second);
    second_gate.wait_for_attempts(1);
    second_gate.set(CleanupOutcome::Confirmed);
    quarantine.wait_until_vacant_for_test();
}

#[tokio::test]
async fn cleanup_unconfirmed_retirement_retries_without_test_requeue() {
    let quarantine = CleanupQuarantine::isolated(1);
    let gate = CleanupGate::unconfirmed();
    let probe = ResourceProbe::default();
    let mut starting =
        StartingAsterRuntime::for_test(&quarantine, gate.clone()).expect("cleanup reservation");
    starting.acquire_for_test(probe.acquire());

    assert!(starting.commit().shutdown().await.is_err());

    gate.wait_for_attempts(2);
    quarantine.assert_counts_for_test(0, 0, 1);
    probe.assert_counts(1, 0, 0);
    gate.set(CleanupOutcome::Confirmed);
    gate.wait_for_attempts(3);
    quarantine.wait_until_vacant_for_test();
    probe.assert_counts(0, 1, 0);
}

#[tokio::test]
async fn cleanup_quarantine_keeps_a_permanent_unconfirmed_slot_without_retry() {
    let quarantine = CleanupQuarantine::isolated(1);
    let gate = CleanupGate::quarantined();
    let starting =
        StartingAsterRuntime::for_test(&quarantine, gate.clone()).expect("cleanup reservation");

    assert!(starting.commit().shutdown().await.is_err());

    gate.wait_for_attempts(2);
    quarantine.wait_for_counts_for_test(0, 0, 1);
    let attempts = gate.attempts();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        gate.attempts(),
        attempts,
        "quarantined cleanup does not retry"
    );
}

#[test]
fn cleanup_startup_failure_recovers_before_quarantine_is_published() {
    let faults = ExecutorFaults::default();
    faults.fail_next_startup();

    let quarantine = CleanupQuarantine::isolated_with_faults(1, 1, faults.clone());

    faults.assert_startup_failures(1);
    faults.assert_ready_generations(1);
    let gate = CleanupGate::confirmed();
    let starting =
        StartingAsterRuntime::for_test(&quarantine, gate.clone()).expect("cleanup reservation");
    drop(starting);
    gate.wait_for_attempts(1);
    quarantine.wait_until_vacant_for_test();
}

#[test]
fn cleanup_closed_submission_recovers_and_retires_payload() {
    let faults = ExecutorFaults::default();
    let quarantine = CleanupQuarantine::isolated_with_faults(1, 1, faults.clone());
    faults.pause_recovery_after_worker_exit();
    faults.stop_worker();
    faults.wait_until_receiver_closed();
    let gate = CleanupGate::confirmed();
    let probe = ResourceProbe::default();
    let mut starting =
        StartingAsterRuntime::for_test(&quarantine, gate.clone()).expect("cleanup reservation");
    starting.acquire_for_test(probe.acquire());

    drop(starting);

    faults.wait_for_closed_submission();
    quarantine.assert_counts_for_test(0, 0, 1);
    probe.assert_counts(1, 0, 0);
    faults.resume_recovery();
    gate.wait_for_attempts(1);
    quarantine.wait_until_vacant_for_test();
    probe.assert_counts(0, 1, 0);
}

#[test]
fn cleanup_worker_death_recovers_occupied_job() {
    let faults = ExecutorFaults::default();
    let quarantine = CleanupQuarantine::isolated_with_faults(1, 1, faults.clone());
    let gate = CleanupGate::pending();
    let probe = ResourceProbe::default();
    let mut starting =
        StartingAsterRuntime::for_test(&quarantine, gate.clone()).expect("cleanup reservation");
    starting.acquire_for_test(probe.acquire());
    drop(starting);
    gate.wait_for_attempts(1);

    faults.stop_worker();
    faults.wait_for_ready_generations(2);
    gate.set(CleanupOutcome::Confirmed);

    gate.wait_for_attempts(2);
    quarantine.wait_until_vacant_for_test();
    probe.assert_counts(0, 1, 0);
}

#[test]
fn cleanup_task_panic_retries_without_blocking_other_slot() {
    let quarantine = CleanupQuarantine::isolated(2);
    let panic_gate = CleanupGate::panic_once_then_pending();
    let ready_gate = CleanupGate::confirmed();
    let panic_probe = ResourceProbe::default();
    let ready_probe = ResourceProbe::default();
    let mut panicking = StartingAsterRuntime::for_test(&quarantine, panic_gate.clone())
        .expect("first cleanup reservation");
    panicking.acquire_for_test(panic_probe.acquire());
    let mut ready = StartingAsterRuntime::for_test(&quarantine, ready_gate.clone())
        .expect("second cleanup reservation");
    ready.acquire_for_test(ready_probe.acquire());

    drop(panicking);
    drop(ready);

    panic_gate.wait_for_attempts(2);
    ready_gate.wait_for_attempts(1);
    quarantine.wait_for_counts_for_test(1, 0, 1);
    panic_probe.assert_counts(1, 0, 0);
    ready_probe.assert_counts(0, 1, 0);
    panic_gate.set(CleanupOutcome::Confirmed);
    quarantine.wait_until_vacant_for_test();
    panic_probe.assert_counts(0, 1, 0);
}

#[test]
fn cleanup_backpressure_preserves_jobs_until_dispatch() {
    let faults = ExecutorFaults::default();
    faults.pause_dispatch();
    let quarantine = CleanupQuarantine::isolated_with_faults(2, 1, faults.clone());
    let first_gate = CleanupGate::confirmed();
    let second_gate = CleanupGate::confirmed();
    let first_probe = ResourceProbe::default();
    let second_probe = ResourceProbe::default();
    let mut first = StartingAsterRuntime::for_test(&quarantine, first_gate.clone())
        .expect("first cleanup reservation");
    first.acquire_for_test(first_probe.acquire());
    let mut second = StartingAsterRuntime::for_test(&quarantine, second_gate.clone())
        .expect("second cleanup reservation");
    second.acquire_for_test(second_probe.acquire());

    drop(first);
    drop(second);

    faults.wait_for_backpressure();
    quarantine.assert_counts_for_test(0, 0, 2);
    first_probe.assert_counts(1, 0, 0);
    second_probe.assert_counts(1, 0, 0);
    faults.resume_dispatch();
    first_gate.wait_for_attempts(1);
    second_gate.wait_for_attempts(1);
    quarantine.wait_until_vacant_for_test();
    first_probe.assert_counts(0, 1, 0);
    second_probe.assert_counts(0, 1, 0);
}

#[test]
fn process_boundary_waits_until_retained_cleanup_is_quiescent() {
    // Break caught: dropping the source Tokio runtime while an occupied slot
    // still owns its join handles strands cleanup on the independent executor.
    let quarantine = CleanupQuarantine::isolated(1);
    let gate = CleanupGate::pending();
    let starting =
        StartingAsterRuntime::for_test(&quarantine, gate.clone()).expect("cleanup reservation");
    drop(starting);
    gate.wait_for_attempts(1);

    let waiting = std::thread::spawn({
        let quarantine = quarantine.clone();
        move || quarantine.wait_until_quiescent()
    });
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert!(
        !waiting.is_finished(),
        "process boundary retains the source runtime"
    );

    gate.set(CleanupOutcome::Confirmed);
    waiting.join().expect("cleanup boundary wait");
}

#[test]
fn process_boundary_releases_source_runtime_after_terminal_quarantine() {
    // Break caught: waiting for permanent custody to become vacant prevents a
    // failed process from returning after all source-runtime work has joined.
    let quarantine = CleanupQuarantine::isolated(1);
    let gate = CleanupGate::pending();
    let probe = ResourceProbe::default();
    let mut starting =
        StartingAsterRuntime::for_test(&quarantine, gate.clone()).expect("cleanup reservation");
    starting.acquire_for_test(probe.acquire());
    drop(starting);
    gate.wait_for_attempts(1);

    let (waiting, observed) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn({
        let quarantine = quarantine.clone();
        move || quarantine.wait_until_quiescent_observed_for_test(waiting)
    });
    observed
        .recv_timeout(std::time::Duration::from_secs(1))
        .expect("process boundary waits before terminal quarantine");
    gate.set(CleanupOutcome::Quarantined);
    waiter.join().expect("cleanup boundary wait");

    quarantine.assert_counts_for_test(0, 0, 1);
    probe.assert_counts(1, 0, 0);
}

#[test]
fn process_boundary_waits_for_a_reserved_generation() {
    let quarantine = CleanupQuarantine::isolated(1);
    let lease = quarantine.reserve().expect("cleanup reservation");
    let (waiting, observed) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn({
        let quarantine = quarantine.clone();
        move || quarantine.wait_until_quiescent_observed_for_test(waiting)
    });

    observed
        .recv_timeout(std::time::Duration::from_secs(1))
        .expect("reserved generation must block source-runtime exit");
    quarantine
        .release_for_test(lease)
        .expect("release cleanup reservation");
    waiter.join().expect("cleanup boundary wait");
}

#[tokio::test]
async fn cancelled_startup_reports_unconfirmed_rollback_instead_of_clean_cancellation() {
    // Break caught: a terminal signal must not turn uncertain startup cleanup
    // into a confirmed cancellation result.
    let quarantine = CleanupQuarantine::isolated(1);
    let starting = StartingAsterRuntime::for_test(&quarantine, CleanupGate::quarantined())
        .expect("cleanup reservation");

    assert!(matches!(
        starting.cancel_for_test().await,
        Err(AsterRuntimeStartupError::RollbackUnconfirmed)
    ));
    quarantine.wait_until_quiescent_for_test();
    quarantine.assert_counts_for_test(0, 0, 1);
}
