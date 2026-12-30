use std::{
    error::Error,
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use aster_ble_linux::{
    AutomaticBtleCarrierInbound, AutomaticBtleCarrierOutbound, AutomaticBtleCarrierPort,
    AutomaticBtleCarrierReadiness, AutomaticBtleCarrierReadinessMonitor, BtleAvailability,
    DriverErrorKind, FixedRole, LinuxBtleCarrierContact, LinuxBtleCarrierContactFuture,
    LinuxBtleCarrierContactOperation, LinuxRosteredBtleSupervisor, OpenCancellation,
    SupervisorError, ValidatedAutomaticRosteredSupervisorConfig,
    spawn_resolving_linux_rostered_btle_carrier_supervisor,
};
use aster_contact::{OrderedContact, TransientLocator};
use aster_node::{
    AuthorizedEventAdapterPort, AutomaticEventAttemptOutcome, ContactDisposition,
    EventAdapterControl, EventAdapterRegistration, EventAdapterSnapshot, EventAdapterState,
    EventAttemptReceiver, EventOutboundAttempt, EventRouteAuthorizationError, EventRouteCapability,
    EventTransportKind, OrderedEventContactRole, RunningNode, UnauthenticatedCarrierOpenFailure,
};
use tokio::{
    sync::watch,
    task::{JoinHandle, JoinSet},
};

const INITIAL_AVAILABILITY_EPOCH: u64 = 0;

/// Attaches one Linux BLE route using only move-only authority issued by the node.
pub fn attach_linux_btle_event_route(
    node: &RunningNode,
    capability: EventRouteCapability,
    observed_locator: TransientLocator,
) -> Result<AuthorizedEventAdapterPort, EventRouteAuthorizationError> {
    node.attach_event_route(
        capability,
        aster_contact::CarrierPeerEvidence::UnauthenticatedLocator {
            transient_locator: observed_locator,
        },
    )
}

/// Cadence carried by the concrete Linux startup configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BtleAttemptSchedule {
    cadence: Duration,
}

impl BtleAttemptSchedule {
    pub fn new(cadence: Duration) -> Result<Self, LinuxBtleStartupError> {
        if cadence.is_zero() {
            return Err(LinuxBtleStartupError::Configuration);
        }
        Ok(Self { cadence })
    }

    pub const fn cadence(self) -> Duration {
        self.cadence
    }
}

/// Concrete Linux carrier and Event-route startup request.
pub struct LinuxBtleStartup {
    pub carrier: ValidatedAutomaticRosteredSupervisorConfig,
    pub cadence: BtleAttemptSchedule,
    pub configured_priority: u16,
    credential_authority: Option<Box<dyn Send>>,
}

impl LinuxBtleStartup {
    pub fn new(
        carrier: ValidatedAutomaticRosteredSupervisorConfig,
        cadence: BtleAttemptSchedule,
        configured_priority: u16,
    ) -> Self {
        Self {
            carrier,
            cadence,
            configured_priority,
            credential_authority: None,
        }
    }

    pub fn with_credential_authority(mut self, authority: impl Send + 'static) -> Self {
        self.credential_authority = Some(Box::new(authority));
        self
    }

    pub(crate) fn take_credential_authority(&mut self) -> Option<Box<dyn Send>> {
        self.credential_authority.take()
    }

    pub(crate) fn validate_authority(
        &self,
        local_mission: aster_mesh::NodeId,
        local_mission_authority: aster_mesh::NodeId,
    ) -> Result<(), LinuxBtleStartupError> {
        if self.configured_priority == 0 {
            return Err(LinuxBtleStartupError::Configuration);
        }
        if self.carrier.local_mission_id() != local_mission
            || self.carrier.local_mission_authority_id() != local_mission_authority
        {
            return Err(LinuxBtleStartupError::Authority);
        }
        Ok(())
    }

    pub(crate) async fn start(
        self,
        route: AuthorizedEventAdapterPort,
    ) -> Result<RunningLinuxBtle, LinuxBtleStartupError> {
        if route.transport_kind() != EventTransportKind::BLE_L2CAP_V1
            || route.mission_peer_expectation().mission_id() != self.carrier.peer_mission_id()
        {
            return Err(LinuxBtleStartupError::Authority);
        }
        let route = Arc::new(route);
        let role = self.carrier.role();
        let prepared_coordinator =
            LinuxBtleCoordinator::prepare(Arc::clone(&route), self.configured_priority, role)?;
        let (supervisor, status, carrier_port) =
            spawn_resolving_linux_rostered_btle_carrier_supervisor(self.carrier);
        let (status_stop, status_stopped) = watch::channel(false);
        let status_task = tokio::spawn(consume_operator_status(
            status,
            status_stopped,
            Duration::from_millis(250),
            emit_operator_status,
        ));
        let coordinator = LinuxBtleCoordinator::start_prepared(carrier_port, prepared_coordinator);
        let schedule_owner = (role == FixedRole::Initiator)
            .then(|| LinuxBtleAttemptSchedule::start(Arc::clone(&route), self.cadence));
        Ok(RunningLinuxBtle {
            supervisor,
            coordinator,
            schedule_owner,
            status_stop,
            status_task,
        })
    }
}

/// Owned Linux BTLE carrier, node registration, and coordinator.
pub(crate) struct RunningLinuxBtle {
    supervisor: LinuxRosteredBtleSupervisor,
    coordinator: LinuxBtleCoordinator,
    schedule_owner: Option<LinuxBtleAttemptSchedule>,
    status_stop: watch::Sender<bool>,
    status_task: JoinHandle<()>,
}

impl RunningLinuxBtle {
    pub(crate) fn has_software_fault(&self) -> bool {
        *self.supervisor.completion().borrow()
            || self.coordinator.task.is_finished()
            || self
                .schedule_owner
                .as_ref()
                .is_some_and(|schedule| schedule.task.is_finished())
    }

    #[cfg(test)]
    pub(crate) fn inject_owner_exit_for_test(&self) {
        self.supervisor.cancel();
    }

    pub(crate) async fn shutdown(self) -> Result<(), LinuxBtleStartupError> {
        let RunningLinuxBtle {
            supervisor,
            coordinator,
            schedule_owner,
            status_stop,
            status_task,
        } = self;
        supervisor.cancel();
        if let Some(schedule) = &schedule_owner {
            schedule.cancel();
        }
        let coordinator_result = coordinator.shutdown().await;
        let schedule_result = match schedule_owner {
            Some(schedule) => schedule.shutdown().await,
            None => Ok(()),
        };
        let carrier_result = supervisor
            .shutdown_retaining_custody()
            .await
            .map_err(LinuxBtleStartupError::Carrier);
        status_stop.send_replace(true);
        let status_result = status_task
            .await
            .map_err(|_| LinuxBtleStartupError::Cleanup);
        combine_shutdown_results([
            coordinator_result,
            schedule_result,
            status_result,
            carrier_result,
        ])
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinuxBtleStartupError {
    Configuration,
    Authority,
    Registration,
    Coordinator,
    Cleanup,
    Carrier(SupervisorError),
}

impl fmt::Display for LinuxBtleStartupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration => formatter.write_str("invalid Linux BTLE startup configuration"),
            Self::Authority => formatter.write_str("Linux BTLE route authority mismatch"),
            Self::Registration => formatter.write_str("Linux BTLE Event registration failed"),
            Self::Coordinator => formatter.write_str("Linux BTLE coordinator stopped"),
            Self::Cleanup => formatter.write_str("Linux BTLE cleanup was not confirmed"),
            Self::Carrier(error) => write!(formatter, "{error}"),
        }
    }
}

impl Error for LinuxBtleStartupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Carrier(error) => Some(error),
            Self::Configuration
            | Self::Authority
            | Self::Registration
            | Self::Coordinator
            | Self::Cleanup => None,
        }
    }
}

impl LinuxBtleStartupError {
    pub(crate) const fn cleanup_is_unconfirmed(&self) -> bool {
        matches!(
            self,
            Self::Cleanup
                | Self::Carrier(
                    SupervisorError::PlatformCleanupUnconfirmed | SupervisorError::TaskStopped
                )
        )
    }
}

fn combine_shutdown_results<const N: usize>(
    results: [Result<(), LinuxBtleStartupError>; N],
) -> Result<(), LinuxBtleStartupError> {
    if let Some(error) = results.iter().find_map(|result| match result {
        Err(error) if error.cleanup_is_unconfirmed() => Some(*error),
        Ok(()) | Err(_) => None,
    }) {
        return Err(error);
    }
    results.into_iter().find(Result::is_err).unwrap_or(Ok(()))
}

async fn consume_operator_status(
    mut status: watch::Receiver<aster_ble_linux::BtleCurrentStatus>,
    stop: watch::Receiver<bool>,
    minimum_interval: Duration,
    mut emit: impl FnMut(aster_ble_linux::BtleCurrentStatus) + Send + 'static,
) {
    let mut last = *status.borrow_and_update();
    emit(last);
    loop {
        tokio::select! {
            biased;
            _ = wait_for_cancellation(stop.clone()) => {
                flush_operator_status(&mut status, &mut last, &mut emit);
                return;
            },
            changed = status.changed() => {
                if changed.is_err() {
                    flush_operator_status(&mut status, &mut last, &mut emit);
                    return;
                }
            }
        }
        let mut pending = *status.borrow_and_update();
        if pending == last {
            continue;
        }
        let delay = tokio::time::sleep(minimum_interval);
        tokio::pin!(delay);
        loop {
            tokio::select! {
                biased;
                _ = wait_for_cancellation(stop.clone()) => {
                    flush_operator_status(&mut status, &mut last, &mut emit);
                    return;
                },
                () = &mut delay => break,
                changed = status.changed() => {
                    if changed.is_err() {
                        pending = *status.borrow_and_update();
                        break;
                    }
                    pending = *status.borrow_and_update();
                }
            }
        }
        if pending != last {
            emit(pending);
            last = pending;
        }
    }
}

fn flush_operator_status(
    status: &mut watch::Receiver<aster_ble_linux::BtleCurrentStatus>,
    last: &mut aster_ble_linux::BtleCurrentStatus,
    emit: &mut impl FnMut(aster_ble_linux::BtleCurrentStatus),
) {
    let latest = *status.borrow_and_update();
    if latest != *last {
        emit(latest);
        *last = latest;
    }
}

fn emit_operator_status(status: aster_ble_linux::BtleCurrentStatus) {
    match status {
        aster_ble_linux::BtleCurrentStatus::Available { support } => {
            eprintln!("BTLE status=available support={support:?}");
        }
        aster_ble_linux::BtleCurrentStatus::Unavailable { reason, support } => {
            eprintln!("BTLE status=unavailable reason={reason:?} support={support:?}");
        }
    }
}

/// Commits a fully composed externally supervised BTLE node to contact admission.
pub fn commit_linux_btle_transport_admission(
    node: &RunningNode,
) -> Result<(), LinuxBtleStartupError> {
    node.open_transport_admission()
        .then_some(())
        .ok_or(LinuxBtleStartupError::Authority)
}

struct LinuxBtleAttemptSchedule {
    cancellation: watch::Sender<bool>,
    task: JoinHandle<Result<(), LinuxBtleStartupError>>,
}

impl LinuxBtleAttemptSchedule {
    fn start(route: Arc<AuthorizedEventAdapterPort>, schedule: BtleAttemptSchedule) -> Self {
        let (cancellation, requested) = watch::channel(false);
        let task = tokio::spawn(run_attempt_schedule(route, schedule, requested));
        Self { cancellation, task }
    }

    fn cancel(&self) {
        self.cancellation.send_replace(true);
    }

    async fn shutdown(self) -> Result<(), LinuxBtleStartupError> {
        self.cancel();
        self.task
            .await
            .map_err(|_| LinuxBtleStartupError::Cleanup)?
    }
}

async fn run_attempt_schedule(
    route: Arc<AuthorizedEventAdapterPort>,
    schedule: BtleAttemptSchedule,
    cancellation: watch::Receiver<bool>,
) -> Result<(), LinuxBtleStartupError> {
    let peer = route.mission_peer_expectation().mission_id();
    run_attempt_schedule_with(peer, schedule, cancellation, move || {
        let route = Arc::clone(&route);
        async move { classify_attempt_outcome(route.run_scheduled_attempt().await) }
    })
    .await
}

async fn run_attempt_schedule_with<F, Fut>(
    peer: [u8; 32],
    schedule: BtleAttemptSchedule,
    cancellation: watch::Receiver<bool>,
    mut run_attempt: F,
) -> Result<(), LinuxBtleStartupError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = AttemptScheduleResult>,
{
    let mut failures = 0_u32;
    loop {
        let outcome = tokio::select! {
            biased;
            () = wait_for_cancellation(cancellation.clone()) => return Ok(()),
            outcome = run_attempt() => outcome,
        };
        let action = match outcome {
            AttemptScheduleResult::Completed(result) => {
                next_attempt_action(peer, &mut failures, schedule.cadence(), result)
            }
            AttemptScheduleResult::AuthorityClosed => {
                return Err(LinuxBtleStartupError::Authority);
            }
        };
        match action {
            AttemptScheduleAction::After(delay) => {
                tokio::select! {
                    biased;
                    () = wait_for_cancellation(cancellation.clone()) => return Ok(()),
                    () = tokio::time::sleep(delay) => {}
                }
            }
            AttemptScheduleAction::Reselect => tokio::task::yield_now().await,
            AttemptScheduleAction::Park => {
                wait_for_cancellation(cancellation).await;
                return Ok(());
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AttemptScheduleResult {
    Completed(Result<(), ContactDisposition>),
    AuthorityClosed,
}

fn classify_attempt_outcome(outcome: AutomaticEventAttemptOutcome) -> AttemptScheduleResult {
    match outcome {
        AutomaticEventAttemptOutcome::Completed(result) => {
            AttemptScheduleResult::Completed(result.map_err(|outcome| outcome.disposition()))
        }
        AutomaticEventAttemptOutcome::AdmissionClosed
        | AutomaticEventAttemptOutcome::PeerUnavailable
        | AutomaticEventAttemptOutcome::SecureRosterRequired => {
            AttemptScheduleResult::AuthorityClosed
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AttemptScheduleAction {
    After(Duration),
    Reselect,
    Park,
}

fn next_attempt_action(
    peer: [u8; 32],
    failures: &mut u32,
    cadence: Duration,
    result: Result<(), ContactDisposition>,
) -> AttemptScheduleAction {
    match result {
        Ok(()) => {
            *failures = 0;
            AttemptScheduleAction::After(cadence)
        }
        Err(ContactDisposition::RetryLater) => {
            *failures = failures.saturating_add(1);
            AttemptScheduleAction::After(retry_delay(peer, *failures))
        }
        Err(ContactDisposition::Reselect) => AttemptScheduleAction::Reselect,
        Err(
            ContactDisposition::Suppress
            | ContactDisposition::Terminal
            | ContactDisposition::Cancelled,
        ) => AttemptScheduleAction::Park,
    }
}

fn retry_delay(peer: [u8; 32], failures: u32) -> Duration {
    const INITIAL: Duration = Duration::from_secs(5);
    const MAXIMUM: Duration = Duration::from_secs(48);
    let shift = failures.saturating_sub(1).min(4);
    let base = INITIAL
        .checked_mul(1_u32 << shift)
        .unwrap_or(MAXIMUM)
        .min(MAXIMUM);
    let mut peer_prefix = [0_u8; 8];
    peer_prefix.copy_from_slice(&peer[..8]);
    let seed =
        u64::from_le_bytes(peer_prefix) ^ u64::from(failures).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let base_millis = u64::try_from(base.as_millis()).unwrap_or(u64::MAX);
    let jitter_window = base_millis / 4;
    Duration::from_millis(base_millis.saturating_add(seed % (jitter_window + 1)))
}

#[cfg(test)]
mod attempt_schedule_tests {
    use tokio::sync::{mpsc, oneshot};

    use super::*;

    const PEER: [u8; 32] = [0x22; 32];

    struct ControlledAttempt {
        result: oneshot::Sender<AttemptScheduleResult>,
        observed: oneshot::Receiver<()>,
    }

    impl ControlledAttempt {
        async fn finish(self, result: AttemptScheduleResult) {
            self.result.send(result).expect("live schedule attempt");
            self.observed.await.expect("schedule observed completion");
            tokio::task::yield_now().await;
        }
    }

    fn controlled_schedule(
        cadence: Duration,
    ) -> (
        watch::Sender<bool>,
        JoinHandle<Result<(), LinuxBtleStartupError>>,
        mpsc::UnboundedReceiver<ControlledAttempt>,
    ) {
        let (cancellation, requested) = watch::channel(false);
        let (attempts, receiver) = mpsc::unbounded_channel();
        let schedule = BtleAttemptSchedule::new(cadence).expect("valid test cadence");
        let task = tokio::spawn(run_attempt_schedule_with(
            PEER,
            schedule,
            requested,
            move || {
                let attempts = attempts.clone();
                async move {
                    let (result, result_receiver) = oneshot::channel();
                    let (observed, observed_receiver) = oneshot::channel();
                    attempts
                        .send(ControlledAttempt {
                            result,
                            observed: observed_receiver,
                        })
                        .expect("controlled attempt receiver");
                    let result = result_receiver.await.expect("controlled attempt result");
                    let _ = observed.send(());
                    result
                }
            },
        ));
        (cancellation, task, receiver)
    }

    async fn stop_schedule(
        cancellation: watch::Sender<bool>,
        task: JoinHandle<Result<(), LinuxBtleStartupError>>,
    ) {
        cancellation.send_replace(true);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("schedule cancellation deadline")
            .expect("schedule task")
            .expect("clean schedule cancellation");
    }

    #[tokio::test(start_paused = true)]
    async fn success_rearms_at_the_cadence_after_completion() {
        let cadence = Duration::from_secs(60);
        let (cancellation, task, mut attempts) = controlled_schedule(cadence);
        let first = attempts.recv().await.expect("first attempt");
        tokio::time::advance(Duration::from_secs(17)).await;
        let completed = tokio::time::Instant::now();
        first.finish(AttemptScheduleResult::Completed(Ok(()))).await;

        tokio::time::advance(cadence - Duration::from_millis(1)).await;
        assert!(attempts.try_recv().is_err());
        tokio::time::advance(Duration::from_millis(1)).await;
        let _second = attempts.recv().await.expect("post-success attempt");
        assert_eq!(
            tokio::time::Instant::now() - completed,
            cadence,
            "cadence must start after completion"
        );
        stop_schedule(cancellation, task).await;
    }

    #[tokio::test(start_paused = true)]
    async fn retry_later_waits_for_the_bounded_deterministic_delay() {
        let expected = retry_delay(PEER, 1);
        assert!(expected >= Duration::from_secs(5));
        assert!(expected <= Duration::from_millis(6_250));
        assert_eq!(expected, retry_delay(PEER, 1));

        let (cancellation, task, mut attempts) = controlled_schedule(Duration::from_secs(60));
        let first = attempts.recv().await.expect("first attempt");
        let completed = tokio::time::Instant::now();
        first
            .finish(AttemptScheduleResult::Completed(Err(
                ContactDisposition::RetryLater,
            )))
            .await;
        tokio::time::advance(expected - Duration::from_millis(1)).await;
        assert!(attempts.try_recv().is_err());
        tokio::time::advance(Duration::from_millis(1)).await;
        let _retry = attempts.recv().await.expect("retry attempt");
        assert_eq!(tokio::time::Instant::now() - completed, expected);
        stop_schedule(cancellation, task).await;
    }

    #[tokio::test(start_paused = true)]
    async fn reselect_submits_one_immediate_attempt() {
        let (cancellation, task, mut attempts) = controlled_schedule(Duration::from_secs(60));
        let first = attempts.recv().await.expect("first attempt");
        let completed = tokio::time::Instant::now();
        first
            .finish(AttemptScheduleResult::Completed(Err(
                ContactDisposition::Reselect,
            )))
            .await;
        let _replacement = attempts.recv().await.expect("immediate replacement");
        assert_eq!(
            tokio::time::Instant::now() - completed,
            Duration::ZERO,
            "reselection must not use a timer"
        );
        assert!(attempts.try_recv().is_err());
        stop_schedule(cancellation, task).await;
    }

    #[tokio::test(start_paused = true)]
    async fn parked_outcomes_wait_for_owner_cancellation() {
        for disposition in [
            ContactDisposition::Suppress,
            ContactDisposition::Terminal,
            ContactDisposition::Cancelled,
        ] {
            let (cancellation, task, mut attempts) = controlled_schedule(Duration::from_secs(60));
            attempts
                .recv()
                .await
                .expect("first attempt")
                .finish(AttemptScheduleResult::Completed(Err(disposition)))
                .await;
            tokio::time::advance(Duration::from_secs(3_600)).await;
            assert!(attempts.try_recv().is_err());
            assert!(!task.is_finished());
            stop_schedule(cancellation, task).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn closed_authority_outcomes_stop_the_schedule() {
        for outcome in [
            AutomaticEventAttemptOutcome::AdmissionClosed,
            AutomaticEventAttemptOutcome::PeerUnavailable,
            AutomaticEventAttemptOutcome::SecureRosterRequired,
        ] {
            assert_eq!(
                classify_attempt_outcome(outcome),
                AttemptScheduleResult::AuthorityClosed
            );
        }

        let (_cancellation, task, mut attempts) = controlled_schedule(Duration::from_secs(60));
        attempts
            .recv()
            .await
            .expect("first attempt")
            .finish(AttemptScheduleResult::AuthorityClosed)
            .await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("authority failure deadline")
                .expect("schedule task"),
            Err(LinuxBtleStartupError::Authority)
        );
        assert!(attempts.try_recv().is_err());
    }
}

/// Node-facing bridge for fixed and rostered evaluation contacts.
pub struct LinuxBtleNodeContact {
    route: Arc<AuthorizedEventAdapterPort>,
}

impl LinuxBtleNodeContact {
    pub fn new(route: Arc<AuthorizedEventAdapterPort>) -> Result<Self, LinuxBtleStartupError> {
        if route.transport_kind() != EventTransportKind::BLE_L2CAP_V1 {
            return Err(LinuxBtleStartupError::Authority);
        }
        Ok(Self { route })
    }
}

impl LinuxBtleCarrierContact for LinuxBtleNodeContact {
    fn run(
        &self,
        role: FixedRole,
        contact: Arc<dyn OrderedContact>,
    ) -> LinuxBtleCarrierContactFuture {
        let route = Arc::clone(&self.route);
        let role = match role {
            FixedRole::Initiator => OrderedEventContactRole::Initiator,
            FixedRole::Listener => OrderedEventContactRole::Responder,
        };
        Box::pin(async move {
            match route.run_contact(role, contact).await {
                Ok(_) => LinuxBtleCarrierContactOperation::Complete,
                Err(outcome) => map_node_contact_outcome(outcome),
            }
        })
    }
}

fn map_node_contact_outcome(
    outcome: aster_node::ContactOutcome,
) -> LinuxBtleCarrierContactOperation {
    use aster_node::{ContactDisposition, ContactReason};
    match outcome.reason() {
        ContactReason::AdmissionBusy => LinuxBtleCarrierContactOperation::ReopenAfterBackoff,
        ContactReason::AdmissionClosed
        | ContactReason::ActorUnavailable
        | ContactReason::ActorStopped => LinuxBtleCarrierContactOperation::StopOwner,
        _ => match outcome.disposition() {
            ContactDisposition::RetryLater => LinuxBtleCarrierContactOperation::ReopenAfterBackoff,
            ContactDisposition::Reselect => LinuxBtleCarrierContactOperation::ReopenImmediately,
            ContactDisposition::Suppress => LinuxBtleCarrierContactOperation::SuspendOwner,
            ContactDisposition::Terminal | ContactDisposition::Cancelled => {
                LinuxBtleCarrierContactOperation::StopOwner
            }
        },
    }
}

struct ReadinessEpochMapping {
    linux_observation: Option<(u64, BtleAvailability)>,
    event_epoch: u64,
    event_available: bool,
}

impl ReadinessEpochMapping {
    const fn new() -> Self {
        Self {
            linux_observation: None,
            event_epoch: INITIAL_AVAILABILITY_EPOCH,
            event_available: false,
        }
    }

    fn observe(
        &mut self,
        observation: AutomaticBtleCarrierReadiness,
        can_originate: bool,
    ) -> Result<Option<(u64, bool)>, LinuxBtleStartupError> {
        let generation = observation.generation();
        let availability = observation.availability();
        let force_epoch = match self.linux_observation {
            None => false,
            Some((current_generation, _)) if generation < current_generation => {
                return Err(LinuxBtleStartupError::Coordinator);
            }
            Some((current_generation, current_availability))
                if generation == current_generation =>
            {
                if availability == current_availability {
                    return Ok(None);
                }
                return Err(LinuxBtleStartupError::Coordinator);
            }
            Some(_) => {
                self.event_available && can_originate && availability == BtleAvailability::Available
            }
        };
        self.linux_observation = Some((generation, availability));
        self.transition(
            can_originate && availability == BtleAvailability::Available,
            force_epoch,
        )
    }

    fn park(&mut self) -> Result<Option<(u64, bool)>, LinuxBtleStartupError> {
        self.transition(false, false)
    }

    fn transition(
        &mut self,
        available: bool,
        force_epoch: bool,
    ) -> Result<Option<(u64, bool)>, LinuxBtleStartupError> {
        if !force_epoch && available == self.event_available {
            return Ok(None);
        }
        self.event_epoch = self
            .event_epoch
            .checked_add(1)
            .ok_or(LinuxBtleStartupError::Coordinator)?;
        self.event_available = available;
        Ok(Some((self.event_epoch, available)))
    }
}

struct AvailabilityPublication {
    control: EventAdapterControl,
    configured_priority: u16,
    can_originate: bool,
    mapping: Mutex<ReadinessEpochMapping>,
}

impl AvailabilityPublication {
    fn observe(
        &self,
        readiness: AutomaticBtleCarrierReadiness,
    ) -> Result<(), LinuxBtleStartupError> {
        let transition = self
            .mapping
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .observe(readiness, self.can_originate)?;
        self.publish(transition)
    }

    fn park(&self) -> Result<(), LinuxBtleStartupError> {
        let transition = self
            .mapping
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .park()?;
        self.publish(transition)
    }

    fn publish(&self, transition: Option<(u64, bool)>) -> Result<(), LinuxBtleStartupError> {
        let Some((epoch, available)) = transition else {
            return Ok(());
        };
        let state = if available {
            EventAdapterState::Available
        } else {
            EventAdapterState::Unavailable
        };
        self.control
            .publish_availability(EventAdapterSnapshot::new(
                EventTransportKind::BLE_L2CAP_V1,
                epoch,
                state,
                true,
                self.configured_priority,
            ))
            .then_some(())
            .ok_or(LinuxBtleStartupError::Cleanup)
    }
}

pub(crate) struct LinuxBtleCoordinator {
    cancellation: watch::Sender<bool>,
    #[cfg(test)]
    completion: watch::Receiver<bool>,
    task: JoinHandle<Result<(), LinuxBtleStartupError>>,
}

struct PreparedLinuxBtleCoordinator {
    route: Arc<AuthorizedEventAdapterPort>,
    availability: Arc<AvailabilityPublication>,
    attempts: EventAttemptReceiver,
}

impl LinuxBtleCoordinator {
    #[cfg(test)]
    pub(crate) fn start(
        carrier: AutomaticBtleCarrierPort,
        route: Arc<AuthorizedEventAdapterPort>,
        configured_priority: u16,
        role: FixedRole,
    ) -> Result<Self, LinuxBtleStartupError> {
        let prepared = Self::prepare(route, configured_priority, role)?;
        Ok(Self::start_prepared(carrier, prepared))
    }

    fn prepare(
        route: Arc<AuthorizedEventAdapterPort>,
        configured_priority: u16,
        role: FixedRole,
    ) -> Result<PreparedLinuxBtleCoordinator, LinuxBtleStartupError> {
        let can_originate = role == FixedRole::Initiator;
        let registration = route
            .register_paired(EventAdapterSnapshot::new(
                EventTransportKind::BLE_L2CAP_V1,
                INITIAL_AVAILABILITY_EPOCH,
                EventAdapterState::Unavailable,
                true,
                configured_priority,
            ))
            .map_err(|_| LinuxBtleStartupError::Registration)?;
        let (control, attempts) = validate_registration(registration)?;
        let availability = Arc::new(AvailabilityPublication {
            control,
            configured_priority,
            can_originate,
            mapping: Mutex::new(ReadinessEpochMapping::new()),
        });
        Ok(PreparedLinuxBtleCoordinator {
            route,
            availability,
            attempts,
        })
    }

    fn start_prepared(
        carrier: AutomaticBtleCarrierPort,
        prepared: PreparedLinuxBtleCoordinator,
    ) -> Self {
        let PreparedLinuxBtleCoordinator {
            route,
            availability,
            attempts,
        } = prepared;
        let (readiness, outbound, inbound) = carrier.into_parts();
        let (cancellation, requested) = watch::channel(false);
        #[cfg(test)]
        let (completion_updates, completion) = watch::channel(false);
        let task = tokio::spawn(async move {
            let result = run_coordinator(
                readiness,
                outbound,
                inbound,
                attempts,
                route,
                Arc::clone(&availability),
                requested,
            )
            .await;
            let parked = availability.park();
            #[cfg(test)]
            completion_updates.send_replace(true);
            result.and(parked)
        });
        Self {
            cancellation,
            #[cfg(test)]
            completion,
            task,
        }
    }

    #[cfg(test)]
    pub(crate) fn completion(&self) -> watch::Receiver<bool> {
        self.completion.clone()
    }

    pub(crate) async fn shutdown(self) -> Result<(), LinuxBtleStartupError> {
        self.cancellation.send_replace(true);
        self.task
            .await
            .map_err(|_| LinuxBtleStartupError::Cleanup)?
    }
}

fn validate_registration(
    registration: EventAdapterRegistration,
) -> Result<(EventAdapterControl, EventAttemptReceiver), LinuxBtleStartupError> {
    let snapshot = registration.initial_snapshot();
    if snapshot.kind() != EventTransportKind::BLE_L2CAP_V1
        || snapshot.availability_epoch() != INITIAL_AVAILABILITY_EPOCH
        || snapshot.state() != EventAdapterState::Unavailable
        || !snapshot.event_capable()
    {
        return Err(LinuxBtleStartupError::Registration);
    }
    let (_, control, attempts) = registration.into_parts();
    Ok((control, attempts))
}

async fn run_coordinator(
    readiness: AutomaticBtleCarrierReadinessMonitor,
    outbound: AutomaticBtleCarrierOutbound,
    inbound: AutomaticBtleCarrierInbound,
    attempts: EventAttemptReceiver,
    route: Arc<AuthorizedEventAdapterPort>,
    availability: Arc<AvailabilityPublication>,
    cancellation: watch::Receiver<bool>,
) -> Result<(), LinuxBtleStartupError> {
    let (stop, stop_requested) = watch::channel(false);
    let mut tasks = JoinSet::new();
    tasks.spawn(run_readiness(
        readiness,
        availability,
        stop_requested.clone(),
    ));
    tasks.spawn(run_outbound(outbound, attempts, stop_requested.clone()));
    tasks.spawn(run_inbound(inbound, route, stop_requested));
    let first = tokio::select! {
        result = tasks.join_next() => joined_loop_result(result),
        () = wait_for_cancellation(cancellation) => Ok(()),
    };
    stop.send_replace(true);
    let remaining = drain_tasks(tasks).await;
    first.and(remaining)
}

async fn drain_tasks(
    mut tasks: JoinSet<Result<(), LinuxBtleStartupError>>,
) -> Result<(), LinuxBtleStartupError> {
    let mut first_error = None;
    while let Some(result) = tasks.join_next().await {
        if let Err(error) = joined_loop_result(Some(result)) {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn joined_loop_result(
    result: Option<Result<Result<(), LinuxBtleStartupError>, tokio::task::JoinError>>,
) -> Result<(), LinuxBtleStartupError> {
    result
        .ok_or(LinuxBtleStartupError::Coordinator)?
        .map_err(|_| LinuxBtleStartupError::Coordinator)?
}

async fn run_readiness(
    mut readiness: AutomaticBtleCarrierReadinessMonitor,
    availability: Arc<AvailabilityPublication>,
    cancellation: watch::Receiver<bool>,
) -> Result<(), LinuxBtleStartupError> {
    availability.observe(readiness.current())?;
    loop {
        tokio::select! {
            biased;
            () = wait_for_cancellation(cancellation.clone()) => return Ok(()),
            observation = readiness.changed() => match observation {
                Some(observation) => availability.observe(observation)?,
                None => return Ok(()),
            }
        }
    }
}

async fn run_outbound(
    outbound: AutomaticBtleCarrierOutbound,
    mut attempts: EventAttemptReceiver,
    cancellation: watch::Receiver<bool>,
) -> Result<(), LinuxBtleStartupError> {
    loop {
        let attempt = tokio::select! {
            biased;
            () = wait_for_cancellation(cancellation.clone()) => return Ok(()),
            attempt = attempts.recv() => attempt.ok_or(LinuxBtleStartupError::Coordinator)?,
        };
        run_outbound_attempt(&outbound, attempt, cancellation.clone()).await?;
    }
}

async fn run_outbound_attempt(
    outbound: &AutomaticBtleCarrierOutbound,
    mut attempt: EventOutboundAttempt,
    cancellation: watch::Receiver<bool>,
) -> Result<(), LinuxBtleStartupError> {
    if attempt.transport_kind() != EventTransportKind::BLE_L2CAP_V1 {
        let _ = attempt.cancel_carrier_open();
        return Err(LinuxBtleStartupError::Authority);
    }
    let open_cancellation = OpenCancellation::new();
    let open = outbound.open(open_cancellation.clone());
    tokio::pin!(open);
    enum OpenResult<T> {
        Opened(T),
        Revoked,
        Cancelled,
    }
    let result = {
        let revocation = attempt.revocation_outcome();
        tokio::pin!(revocation);
        tokio::select! {
            biased;
            _ = &mut revocation => OpenResult::Revoked,
            () = wait_for_cancellation(cancellation.clone()) => OpenResult::Cancelled,
            result = &mut open => OpenResult::Opened(result),
        }
    };
    match result {
        OpenResult::Revoked => {
            cancel_and_drain_open(&open_cancellation, open.as_mut()).await?;
            attempt.finish_revoked();
        }
        OpenResult::Cancelled => {
            cancel_and_drain_open(&open_cancellation, open.as_mut()).await?;
            let _ = attempt.cancel_carrier_open();
        }
        OpenResult::Opened(Ok(carrier)) => {
            let contact = carrier.into_contact();
            run_contact_to_completion(Arc::clone(&contact), attempt.run(contact), cancellation)
                .await?;
        }
        OpenResult::Opened(Err(error)) => match error.kind() {
            DriverErrorKind::Configuration => {
                let _ = attempt.cancel_carrier_open();
                return Err(LinuxBtleStartupError::Coordinator);
            }
            DriverErrorKind::Unavailable if error.authorizes_reselection() => {
                let _ = attempt.fail_carrier_open();
            }
            DriverErrorKind::Timeout => {
                let _ = attempt
                    .fail_unauthenticated_carrier_open(UnauthenticatedCarrierOpenFailure::TimedOut);
            }
            DriverErrorKind::Cancelled => {
                let _ = attempt.cancel_carrier_open();
            }
            DriverErrorKind::Unavailable
            | DriverErrorKind::Transport
            | DriverErrorKind::PeerRejected => {
                let _ = attempt.fail_unauthenticated_carrier_open(
                    UnauthenticatedCarrierOpenFailure::Interrupted,
                );
            }
        },
    }
    Ok(())
}

async fn cancel_and_drain_open<T>(
    cancellation: &OpenCancellation,
    open: Pin<&mut (impl Future<Output = T> + ?Sized)>,
) -> Result<(), LinuxBtleStartupError> {
    cancellation.cancel();
    open.await;
    Ok(())
}

async fn run_inbound(
    mut inbound: AutomaticBtleCarrierInbound,
    route: Arc<AuthorizedEventAdapterPort>,
    cancellation: watch::Receiver<bool>,
) -> Result<(), LinuxBtleStartupError> {
    loop {
        let carrier = tokio::select! {
            biased;
            () = wait_for_cancellation(cancellation.clone()) => return Ok(()),
            carrier = inbound.recv() => match carrier { Some(carrier) => carrier, None => return Ok(()) },
        };
        let contact = carrier.into_contact();
        let work = route.run_contact(OrderedEventContactRole::Responder, Arc::clone(&contact));
        run_contact_to_completion(contact, work, cancellation.clone()).await?;
    }
}

async fn run_contact_to_completion<T>(
    contact: Arc<dyn OrderedContact>,
    work: impl Future<Output = T>,
    cancellation: watch::Receiver<bool>,
) -> Result<(), LinuxBtleStartupError> {
    tokio::pin!(work);
    tokio::select! {
        biased;
        () = wait_for_cancellation(cancellation) => {
            contact.close();
            work.await;
            Ok(())
        }
        _ = &mut work => { contact.close(); Ok(()) }
    }
}

async fn wait_for_cancellation(mut cancellation: watch::Receiver<bool>) {
    while !*cancellation.borrow_and_update() && cancellation.changed().await.is_ok() {}
}

#[cfg(test)]
mod shutdown_tests {
    use std::sync::{Arc, Mutex};

    use aster_ble_linux::{
        AvailabilityReason, BtleCurrentStatus, BtleSupport,
        test_support::controlled_linux_supervisor,
    };
    use tokio::{
        sync::oneshot,
        time::{Duration, timeout},
    };

    use super::*;

    #[tokio::test]
    async fn aggregate_shutdown_fences_supervisor_before_joining_coordinator() {
        let (supervisor, _status, terminal) = controlled_linux_supervisor();
        let mut supervisor_cancelled = terminal.cancellation();
        let (coordinator_release, released) = oneshot::channel();
        let (coordinator_cancellation, _) = watch::channel(false);
        let (_completion_updates, completion) = watch::channel(false);
        let (status_stop, status_stopped) = watch::channel(false);
        let status_task = tokio::spawn(wait_for_cancellation(status_stopped));
        let coordinator = LinuxBtleCoordinator {
            cancellation: coordinator_cancellation,
            completion,
            task: tokio::spawn(async move {
                let _ = released.await;
                Ok(())
            }),
        };
        let running = RunningLinuxBtle {
            supervisor,
            coordinator,
            schedule_owner: None,
            status_stop,
            status_task,
        };

        let shutdown = tokio::spawn(running.shutdown());
        timeout(Duration::from_millis(100), async {
            while !*supervisor_cancelled.borrow_and_update() {
                supervisor_cancelled
                    .changed()
                    .await
                    .expect("supervisor cancellation signal");
            }
        })
        .await
        .expect("supervisor must be fenced before coordinator join");

        coordinator_release
            .send(())
            .expect("release coordinator join");
        terminal.release_cleanup().expect("release supervisor join");
        shutdown
            .await
            .expect("join aggregate shutdown")
            .expect("aggregate shutdown");
    }

    #[tokio::test(start_paused = true)]
    async fn aggregate_shutdown_reports_terminal_cleanup_before_stopping_status_consumer() {
        // Break caught: stopping the concrete status sink before supervisor
        // shutdown loses its authoritative CleanupUnconfirmed publication.
        let (supervisor, status, terminal) = controlled_linux_supervisor();
        let (coordinator_cancellation, _) = watch::channel(false);
        let (_completion_updates, completion) = watch::channel(false);
        let (status_stop, status_stopped) = watch::channel(false);
        let observed = Arc::new(Mutex::new(Vec::new()));
        let emitted = Arc::clone(&observed);
        let status_task = tokio::spawn(consume_operator_status(
            status,
            status_stopped,
            Duration::ZERO,
            move |status| emitted.lock().expect("operator output lock").push(status),
        ));
        let running = RunningLinuxBtle {
            supervisor,
            coordinator: LinuxBtleCoordinator {
                cancellation: coordinator_cancellation,
                completion,
                task: tokio::spawn(async { Ok(()) }),
            },
            schedule_owner: None,
            status_stop,
            status_task,
        };

        let shutdown = tokio::spawn(running.shutdown());
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(35)).await;
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            observed.lock().expect("operator output lock").last(),
            Some(&BtleCurrentStatus::Unavailable {
                reason: AvailabilityReason::CleanupUnconfirmed,
                support: BtleSupport::NotEvaluated,
            })
        );

        terminal.release_cleanup().expect("release supervisor join");
        assert!(shutdown.await.expect("join shutdown").is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn aggregate_shutdown_flushes_terminal_cleanup_at_production_rate() {
        let (supervisor, status, terminal) = controlled_linux_supervisor();
        let mut terminal_status = status.clone();
        let (coordinator_cancellation, _) = watch::channel(false);
        let (_completion_updates, completion) = watch::channel(false);
        let (status_stop, status_stopped) = watch::channel(false);
        let observed = Arc::new(Mutex::new(Vec::new()));
        let emitted = Arc::clone(&observed);
        let status_task = tokio::spawn(consume_operator_status(
            status,
            status_stopped,
            Duration::from_millis(250),
            move |status| emitted.lock().expect("operator output lock").push(status),
        ));
        let running = RunningLinuxBtle {
            supervisor,
            coordinator: LinuxBtleCoordinator {
                cancellation: coordinator_cancellation,
                completion,
                task: tokio::spawn(async { Ok(()) }),
            },
            schedule_owner: None,
            status_stop,
            status_task,
        };

        let shutdown = tokio::spawn(running.shutdown());
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(35)).await;
        while !matches!(
            *terminal_status.borrow_and_update(),
            BtleCurrentStatus::Unavailable {
                reason: AvailabilityReason::CleanupUnconfirmed,
                ..
            }
        ) {
            terminal_status
                .changed()
                .await
                .expect("terminal cleanup status");
        }
        terminal.release_cleanup().expect("release supervisor join");
        assert!(shutdown.await.expect("join shutdown").is_ok());
        assert_eq!(
            observed.lock().expect("operator output lock").last(),
            Some(&BtleCurrentStatus::Unavailable {
                reason: AvailabilityReason::CleanupUnconfirmed,
                support: BtleSupport::NotEvaluated,
            })
        );
        assert_eq!(
            observed
                .lock()
                .expect("operator output lock")
                .iter()
                .filter(|status| {
                    matches!(
                        status,
                        BtleCurrentStatus::Unavailable {
                            reason: AvailabilityReason::CleanupUnconfirmed,
                            ..
                        }
                    )
                })
                .count(),
            1,
            "terminal cleanup status is emitted once"
        );
    }
}

#[cfg(test)]
mod operator_status_tests {
    use aster_ble_linux::{AvailabilityReason, BtleCurrentStatus, BtleSupport};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn operator_status_is_deduplicated_and_coalesced_with_a_rate_limit() {
        let initial = BtleCurrentStatus::Unavailable {
            reason: AvailabilityReason::Activating,
            support: BtleSupport::NotEvaluated,
        };
        let latest = BtleCurrentStatus::Unavailable {
            reason: AvailabilityReason::BluezUnavailable,
            support: BtleSupport::NotEvaluated,
        };
        let (updates, status) = watch::channel(initial);
        let (stop, stopped) = watch::channel(false);
        let observed = Arc::new(Mutex::new(Vec::new()));
        let emitted = Arc::clone(&observed);
        let task = tokio::spawn(consume_operator_status(
            status,
            stopped,
            Duration::from_millis(250),
            move |status| {
                emitted.lock().expect("operator output lock").push(status);
            },
        ));

        tokio::task::yield_now().await;
        updates.send_replace(initial);
        updates.send_replace(latest);
        tokio::task::yield_now().await;
        assert_eq!(
            *observed.lock().expect("operator output lock"),
            vec![initial]
        );

        tokio::time::advance(Duration::from_millis(250)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            *observed.lock().expect("operator output lock"),
            vec![initial, latest]
        );
        stop.send_replace(true);
        task.await.expect("operator status task");
    }
}

#[cfg(test)]
mod custody_tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use aster_contact::{
        CarrierPeerEvidence, ContactError, ContactErrorKind, ContactFuture, ContactPreflight,
        ContactRequestHandler, TransientLocator,
    };
    use tokio::sync::Notify;

    use super::*;

    #[test]
    fn unconfirmed_cleanup_is_not_hidden_by_an_earlier_error() {
        let cleanup = LinuxBtleStartupError::Carrier(SupervisorError::PlatformCleanupUnconfirmed);

        assert_eq!(
            combine_shutdown_results([
                Err(LinuxBtleStartupError::Coordinator),
                Ok(()),
                Err(cleanup),
            ]),
            Err(cleanup)
        );
    }

    struct Contact {
        closed: Arc<AtomicBool>,
    }

    impl Contact {
        fn unused<T>() -> ContactFuture<'static, T> {
            Box::pin(async {
                Err(ContactError::new(
                    ContactErrorKind::Unsupported,
                    "unused contact operation",
                ))
            })
        }
    }

    impl OrderedContact for Contact {
        fn peer_evidence(&self) -> CarrierPeerEvidence {
            CarrierPeerEvidence::UnauthenticatedLocator {
                transient_locator: TransientLocator::new(vec![1]).expect("test locator"),
            }
        }

        fn max_frame_bytes(&self) -> usize {
            1
        }

        fn request_with_total_limit<'a>(
            &'a self,
            _request: &'a [u8],
            _total_limit: usize,
        ) -> ContactFuture<'a, Vec<u8>> {
            Self::unused()
        }

        fn request_with_total_limit_checked<'a>(
            &'a self,
            _request: &'a [u8],
            _total_limit: usize,
            _before_write: ContactPreflight<'a>,
        ) -> ContactFuture<'a, Vec<u8>> {
            Self::unused()
        }

        fn respond_once_with_total_limit<'a>(
            &'a self,
            _total_limit: usize,
            _handler: ContactRequestHandler<'a>,
        ) -> ContactFuture<'a, bool> {
            Self::unused()
        }

        fn finish_as_initiator(&self) -> ContactFuture<'_, ()> {
            Self::unused()
        }

        fn finish_as_responder(&self) -> ContactFuture<'_, ()> {
            Self::unused()
        }

        fn close(&self) {
            self.closed.store(true, Ordering::Release);
        }
    }

    struct DropWitness(Arc<AtomicBool>);

    impl Drop for DropWitness {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn contact_shutdown_retains_work_until_it_finishes() {
        let closed = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let release = Arc::new(Notify::new());
        let contact: Arc<dyn OrderedContact> = Arc::new(Contact {
            closed: Arc::clone(&closed),
        });
        let witness = DropWitness(Arc::clone(&dropped));
        let work_release = Arc::clone(&release);
        let work = async move {
            let _witness = witness;
            work_release.notified().await;
        };
        let (cancel, cancelled) = watch::channel(false);
        let task = tokio::spawn(run_contact_to_completion(contact, work, cancelled));

        tokio::task::yield_now().await;
        cancel.send_replace(true);
        tokio::task::yield_now().await;
        assert!(closed.load(Ordering::Acquire));

        tokio::time::advance(Duration::from_secs(7)).await;
        tokio::task::yield_now().await;
        assert!(
            !task.is_finished(),
            "cleanup must keep the exact contact work"
        );
        assert!(!dropped.load(Ordering::Acquire));

        release.notify_one();
        task.await.expect("contact task").expect("contact cleanup");
        assert!(dropped.load(Ordering::Acquire));
    }
}
