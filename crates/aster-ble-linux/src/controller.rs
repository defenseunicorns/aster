use crate::{
    DriverError, FixedRole, OpenRequest, ValidatedLinkConfig,
    bluez::{BluezClient, BluezError, BluezSignal, SignalScope},
    policy::{CappedBackoff, LifecycleCancellation, RetryJitter},
};
use bluer::{Address, AddressType};
use futures::{Stream, StreamExt, stream};
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::{mpsc, watch};

const INITIAL_SESSION_RETRY: Duration = Duration::from_millis(250);
const MAXIMUM_SESSION_RETRY: Duration = Duration::from_secs(30);

/// Coarse observation of the configured Linux BTLE controller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BtleAvailability {
    /// BlueZ or the provisioned controller cannot currently support a contact.
    Unavailable(AvailabilityReason),
    /// The provisioned controller exists, is powered, and has the expected identity.
    Available,
}

/// Release-evidence classification for the selected Linux BTLE controller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BtleSupport {
    /// No compatible controller has been evaluated for the current state.
    NotEvaluated,
    /// The exact controller fingerprint has retained release evidence.
    Qualified,
    /// The compatible controller has no exact retained release evidence.
    Unqualified,
}

/// Authoritative current status for the automatic Linux BTLE carrier owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BtleCurrentStatus {
    /// The carrier owner is operational for its configured direction.
    Available { support: BtleSupport },
    /// The carrier owner cannot currently provide a selected contact.
    Unavailable {
        reason: AvailabilityReason,
        support: BtleSupport,
    },
}

/// Closed, sanitized reason why a Linux BTLE adapter is unavailable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AvailabilityReason {
    /// A compatible controller is starting its operational owners.
    Activating,
    /// The controller address family cannot carry LE contacts.
    UnsupportedAddressFamily,
    /// The required Bluetooth protocol is unavailable.
    UnsupportedProtocol,
    /// LE L2CAP connection-oriented channels are unavailable.
    UnsupportedLeCoc,
    /// The BlueZ service or its D-Bus session cannot be observed.
    BluezUnavailable,
    /// The configured controller name is not present.
    ControllerAbsent,
    /// The configured controller is present but powered off.
    ControllerUnpowered,
    /// BlueZ denied observation of the configured controller.
    ControllerUnauthorized,
    /// The named controller does not have the provisioned address and address type.
    ControllerIdentityMismatch,
    /// A bounded platform resource was exhausted.
    ResourceExhausted,
    /// A bounded platform operation exceeded its deadline.
    DeadlineExceeded,
    /// The current attempt was cancelled.
    Cancelled,
    /// The platform returned an unclassified typed failure.
    PlatformFailure,
    /// Local policy requires an exact qualified support row.
    QualifiedOnly,
    /// The controller matched an exact known-unsafe rule.
    KnownUnsafe,
    /// Missing fingerprint fields could overlap a known-unsafe rule.
    AmbiguousUnsafeOverlap,
    /// The discovery credential lease expired.
    CredentialExpired,
    /// The discovery authority can no longer be trusted.
    CredentialUnavailable,
    /// Platform cleanup could not be confirmed within its hard bound.
    CleanupUnconfirmed,
    /// Local emission policy keeps the adapter radio-inert.
    ReceiveOnlyPolicy,
}

/// Closed, sanitized events emitted by Linux BTLE lifecycle owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BtleOperatorEvent {
    /// The BTLE carrier owner can open contacts.
    AdapterAvailable,
    /// The BTLE carrier owner cannot open contacts for one coarse reason.
    AdapterUnavailable(AvailabilityReason),
    /// The lifecycle owner stopped after joining its work.
    Stopped,
    /// Platform owner loss was required to unblock cleanup.
    CleanupForced,
    /// Cleanup could not be confirmed within its hard bound.
    CleanupUnconfirmed,
}

/// Fixed number of sanitized operator events retained without blocking owners.
pub const BTLE_OPERATOR_OUTPUT_CAPACITY: usize = 32;

/// Nonblocking, bounded redaction boundary for Linux BTLE operator output.
#[derive(Clone, Debug, Default)]
pub struct BtleOperatorOutput {
    events: Option<mpsc::Sender<BtleOperatorEvent>>,
    status: Option<Arc<CurrentStatusOutput>>,
}

#[derive(Debug)]
struct CurrentStatusOutput {
    updates: watch::Sender<BtleCurrentStatus>,
    state: Mutex<CurrentStatusState>,
}

#[derive(Clone, Copy, Debug)]
struct CurrentStatusState {
    current: BtleCurrentStatus,
    terminal: Option<TerminalAvailability>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TerminalAvailability {
    PlatformFailure,
    CredentialExpired,
    CredentialUnavailable,
    CleanupUnconfirmed,
}

impl TerminalAvailability {
    const fn reason(self) -> AvailabilityReason {
        match self {
            Self::PlatformFailure => AvailabilityReason::PlatformFailure,
            Self::CredentialExpired => AvailabilityReason::CredentialExpired,
            Self::CredentialUnavailable => AvailabilityReason::CredentialUnavailable,
            Self::CleanupUnconfirmed => AvailabilityReason::CleanupUnconfirmed,
        }
    }

    const fn priority(self) -> u8 {
        match self {
            Self::CleanupUnconfirmed => 2,
            Self::PlatformFailure | Self::CredentialExpired | Self::CredentialUnavailable => 1,
        }
    }
}

impl BtleOperatorOutput {
    /// Creates a bounded output and its single consumer.
    pub fn bounded() -> (Self, mpsc::Receiver<BtleOperatorEvent>) {
        let (events, receiver) = mpsc::channel(BTLE_OPERATOR_OUTPUT_CAPACITY);
        (
            Self {
                events: Some(events),
                status: None,
            },
            receiver,
        )
    }

    /// Creates an authoritative latest-status output and its consumer.
    pub fn current_status(
        initial: BtleCurrentStatus,
    ) -> (Self, watch::Receiver<BtleCurrentStatus>) {
        let (updates, receiver) = watch::channel(initial);
        (
            Self {
                events: None,
                status: Some(Arc::new(CurrentStatusOutput {
                    updates,
                    state: Mutex::new(CurrentStatusState {
                        current: initial,
                        terminal: None,
                    }),
                })),
            },
            receiver,
        )
    }

    /// Creates an output that intentionally discards every event.
    pub const fn discard() -> Self {
        Self {
            events: None,
            status: None,
        }
    }

    pub(crate) fn emit(&self, event: BtleOperatorEvent) {
        if let Some(events) = &self.events {
            let _ = events.try_send(event);
        }
    }

    pub(crate) fn publish_status(&self, next: BtleCurrentStatus) {
        if let Some(status) = &self.status {
            let mut state = status
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.terminal.is_none() && state.current != next {
                state.current = next;
                status.updates.send_replace(next);
            }
        }
    }

    pub(crate) fn publish_terminal(&self, terminal: TerminalAvailability) {
        if let Some(status) = &self.status {
            let mut state = status
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state
                .terminal
                .is_some_and(|current| current.priority() >= terminal.priority())
            {
                return;
            }
            let support = match state.current {
                BtleCurrentStatus::Available { support }
                | BtleCurrentStatus::Unavailable { support, .. } => support,
            };
            let next = BtleCurrentStatus::Unavailable {
                reason: terminal.reason(),
                support,
            };
            state.current = next;
            state.terminal = Some(terminal);
            status.updates.send_replace(next);
        }
    }
}

pub(crate) const fn availability_event(availability: BtleAvailability) -> BtleOperatorEvent {
    match availability {
        BtleAvailability::Available => BtleOperatorEvent::AdapterAvailable,
        BtleAvailability::Unavailable(reason) => BtleOperatorEvent::AdapterUnavailable(reason),
    }
}

pub(crate) type MonitorFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(), DriverError>> + Send + 'a>>;
pub(crate) type BluezFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, BluezFailure>> + Send + 'a>>;
pub(crate) type SessionStream = Pin<Box<dyn Stream<Item = SessionSignal> + Send>>;
pub(crate) type AdapterStream = Pin<Box<dyn Stream<Item = AdapterSignal> + Send>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BluezFailure {
    BluezUnavailable,
    ControllerAbsent,
    ControllerUnauthorized,
}

impl BluezFailure {
    const fn availability(self) -> BtleAvailability {
        let reason = match self {
            Self::BluezUnavailable => AvailabilityReason::BluezUnavailable,
            Self::ControllerAbsent => AvailabilityReason::ControllerAbsent,
            Self::ControllerUnauthorized => AvailabilityReason::ControllerUnauthorized,
        };
        BtleAvailability::Unavailable(reason)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SessionSignal {
    AdapterAdded(String),
    AdapterRemoved(String),
    Overflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdapterSignal {
    PropertiesChanged,
    Overflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AdapterSnapshot {
    pub(crate) powered: bool,
    pub(crate) address: Address,
    pub(crate) address_type: AddressType,
}

pub(crate) trait BluezBackend: Send + Sync {
    fn open_session(&self) -> BluezFuture<'_, Box<dyn BluezSession>>;
}

pub(crate) trait BluezSession: Send + Sync {
    fn subscribe(&self) -> BluezFuture<'_, SessionStream>;
    fn adapter_names(&self) -> BluezFuture<'_, Vec<String>>;
    fn adapter<'a>(&'a self, name: &'a str) -> BluezFuture<'a, Box<dyn BluezAdapter>>;
    fn signal_overflowed(&self) -> bool {
        false
    }
}

pub(crate) trait BluezAdapter: Send + Sync {
    fn subscribe(&self) -> BluezFuture<'_, AdapterStream>;
    fn snapshot(&self) -> BluezFuture<'_, AdapterSnapshot>;
}

pub(crate) trait AvailabilityMonitor: Send + Sync {
    fn run<'a>(
        &'a self,
        link: &'a ValidatedLinkConfig,
        updates: watch::Sender<BtleAvailability>,
        cancellation: LifecycleCancellation,
    ) -> MonitorFuture<'a>;
}

pub(crate) struct BluezAvailabilityMonitor {
    backend: Arc<dyn BluezBackend>,
    output: BtleOperatorOutput,
    retry_jitter: Option<RetryJitter>,
}

impl BluezAvailabilityMonitor {
    pub(crate) fn new() -> Self {
        Self {
            backend: Arc::new(ProductionBluez),
            output: BtleOperatorOutput::discard(),
            retry_jitter: Some(RetryJitter::random()),
        }
    }

    #[cfg(test)]
    fn with_backend(backend: Arc<dyn BluezBackend>) -> Self {
        Self {
            backend,
            output: BtleOperatorOutput::discard(),
            retry_jitter: None,
        }
    }

    #[cfg(test)]
    fn with_backend_and_output(backend: Arc<dyn BluezBackend>, output: BtleOperatorOutput) -> Self {
        Self {
            backend,
            output,
            retry_jitter: None,
        }
    }

    async fn retry_session(
        &self,
        updates: &watch::Sender<BtleAvailability>,
        cancellation: &LifecycleCancellation,
        backoff: &mut CappedBackoff,
        retry_jitter: &mut Option<RetryJitter>,
        failure: BluezFailure,
    ) -> bool {
        publish(updates, &self.output, failure.availability());
        let delay = backoff.next_delay();
        let delay = retry_jitter
            .as_mut()
            .map_or(delay, |jitter| jitter.apply(delay));
        wait_delay(cancellation, delay).await
    }

    async fn run_monitor(
        &self,
        link: &ValidatedLinkConfig,
        updates: watch::Sender<BtleAvailability>,
        cancellation: LifecycleCancellation,
    ) -> Result<(), DriverError> {
        let configured = ConfiguredController::from_link(link);
        let mut backoff = CappedBackoff::new(INITIAL_SESSION_RETRY, MAXIMUM_SESSION_RETRY);
        let mut retry_jitter = self.retry_jitter;
        self.output.emit(BtleOperatorEvent::AdapterUnavailable(
            AvailabilityReason::BluezUnavailable,
        ));

        loop {
            if cancellation.is_cancelled() {
                return Ok(());
            }

            let session = match wait_for(&cancellation, self.backend.open_session()).await {
                WaitResult::Value(Ok(session)) => session,
                WaitResult::Value(Err(failure)) => {
                    if self
                        .retry_session(
                            &updates,
                            &cancellation,
                            &mut backoff,
                            &mut retry_jitter,
                            failure,
                        )
                        .await
                    {
                        return Ok(());
                    }
                    continue;
                }
                WaitResult::Cancelled => return Ok(()),
            };
            let session_events = match wait_for(&cancellation, session.subscribe()).await {
                WaitResult::Value(Ok(events)) => events,
                WaitResult::Value(Err(failure)) => {
                    if self
                        .retry_session(
                            &updates,
                            &cancellation,
                            &mut backoff,
                            &mut retry_jitter,
                            failure,
                        )
                        .await
                    {
                        return Ok(());
                    }
                    continue;
                }
                WaitResult::Cancelled => return Ok(()),
            };
            let names = wait_for(&cancellation, session.adapter_names()).await;
            if !matches!(names, WaitResult::Cancelled) && session.signal_overflowed() {
                return report_signal_overflow(&updates, &self.output);
            }
            let adapter_names = match names {
                WaitResult::Value(Ok(names)) => names,
                WaitResult::Value(Err(failure)) => {
                    if self
                        .retry_session(
                            &updates,
                            &cancellation,
                            &mut backoff,
                            &mut retry_jitter,
                            failure,
                        )
                        .await
                    {
                        return Ok(());
                    }
                    continue;
                }
                WaitResult::Cancelled => return Ok(()),
            };

            backoff.reset();
            let present = adapter_names.iter().any(|name| name == &configured.name);
            let outcome = monitor_session(
                session.as_ref(),
                session_events,
                &configured,
                present,
                &updates,
                &self.output,
                &cancellation,
            )
            .await;
            if !matches!(outcome, SessionOutcome::Cancelled) && session.signal_overflowed() {
                return report_signal_overflow(&updates, &self.output);
            }
            match outcome {
                SessionOutcome::Cancelled => return Ok(()),
                SessionOutcome::Overflow => return report_signal_overflow(&updates, &self.output),
                SessionOutcome::Lost(failure) => {
                    if self
                        .retry_session(
                            &updates,
                            &cancellation,
                            &mut backoff,
                            &mut retry_jitter,
                            failure,
                        )
                        .await
                    {
                        return Ok(());
                    }
                }
            }
        }
    }
}

impl Default for BluezAvailabilityMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl AvailabilityMonitor for BluezAvailabilityMonitor {
    fn run<'a>(
        &'a self,
        link: &'a ValidatedLinkConfig,
        updates: watch::Sender<BtleAvailability>,
        cancellation: LifecycleCancellation,
    ) -> MonitorFuture<'a> {
        Box::pin(self.run_monitor(link, updates, cancellation))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ConfiguredController {
    name: String,
    address: Address,
    address_type: AddressType,
}

impl ConfiguredController {
    fn from_link(link: &ValidatedLinkConfig) -> Self {
        match link.for_role(FixedRole::Initiator).open_request() {
            OpenRequest::Initiator {
                adapter_name,
                local,
                ..
            } => Self {
                name: adapter_name,
                address: local.addr,
                address_type: local.addr_type,
            },
            OpenRequest::Listener { .. } => unreachable!("initiator role requested"),
        }
    }

    fn classify(&self, snapshot: AdapterSnapshot) -> BtleAvailability {
        if !snapshot.powered {
            BtleAvailability::Unavailable(AvailabilityReason::ControllerUnpowered)
        } else if snapshot.address != self.address || snapshot.address_type != self.address_type {
            BtleAvailability::Unavailable(AvailabilityReason::ControllerIdentityMismatch)
        } else {
            BtleAvailability::Available
        }
    }
}

enum SessionOutcome {
    Cancelled,
    Lost(BluezFailure),
    Overflow,
}

pub(crate) fn signal_overflow_error() -> DriverError {
    DriverError::platform_signal_overflow()
}

fn report_signal_overflow(
    updates: &watch::Sender<BtleAvailability>,
    output: &BtleOperatorOutput,
) -> Result<(), DriverError> {
    publish(
        updates,
        output,
        BtleAvailability::Unavailable(AvailabilityReason::ResourceExhausted),
    );
    Err(signal_overflow_error())
}

async fn monitor_session(
    session: &dyn BluezSession,
    mut session_events: SessionStream,
    configured: &ConfiguredController,
    mut present: bool,
    updates: &watch::Sender<BtleAvailability>,
    output: &BtleOperatorOutput,
    cancellation: &LifecycleCancellation,
) -> SessionOutcome {
    loop {
        if session.signal_overflowed() {
            return SessionOutcome::Overflow;
        }
        if !present {
            publish(
                updates,
                output,
                BtleAvailability::Unavailable(AvailabilityReason::ControllerAbsent),
            );
            present = match next_configured_session_event(
                &mut session_events,
                &configured.name,
                cancellation,
            )
            .await
            {
                SessionEventOutcome::Added => true,
                SessionEventOutcome::Removed => false,
                SessionEventOutcome::Ended => {
                    return SessionOutcome::Lost(BluezFailure::BluezUnavailable);
                }
                SessionEventOutcome::Overflow => return SessionOutcome::Overflow,
                SessionEventOutcome::Cancelled => return SessionOutcome::Cancelled,
            };
            if !present {
                continue;
            }
        }

        let adapter = match wait_for(cancellation, session.adapter(&configured.name)).await {
            WaitResult::Value(Ok(adapter)) => adapter,
            WaitResult::Value(Err(BluezFailure::ControllerAbsent)) => {
                present = false;
                continue;
            }
            WaitResult::Value(Err(failure)) => return SessionOutcome::Lost(failure),
            WaitResult::Cancelled => return SessionOutcome::Cancelled,
        };
        let adapter_events = match wait_for(cancellation, adapter.subscribe()).await {
            WaitResult::Value(Ok(events)) => events,
            WaitResult::Value(Err(BluezFailure::ControllerAbsent)) => {
                present = false;
                continue;
            }
            WaitResult::Value(Err(failure)) => return SessionOutcome::Lost(failure),
            WaitResult::Cancelled => return SessionOutcome::Cancelled,
        };
        let initial = match wait_for(cancellation, adapter.snapshot()).await {
            WaitResult::Value(Ok(snapshot)) => snapshot,
            WaitResult::Value(Err(BluezFailure::ControllerAbsent)) => {
                present = false;
                continue;
            }
            WaitResult::Value(Err(failure)) => return SessionOutcome::Lost(failure),
            WaitResult::Cancelled => return SessionOutcome::Cancelled,
        };
        if session.signal_overflowed() {
            return SessionOutcome::Overflow;
        }
        publish(updates, output, configured.classify(initial));

        let session_observations = session_events
            .by_ref()
            .map(|event| ControllerEvent::Session(Some(event)))
            .chain(stream::iter([ControllerEvent::Session(None)]));
        let adapter_observations = adapter_events
            .map(|event| ControllerEvent::Adapter(Some(event)))
            .chain(stream::iter([ControllerEvent::Adapter(None)]));
        // Round-robin source selection prevents starvation; only cancellation is prioritized.
        let mut events = stream::select(session_observations, adapter_observations);
        loop {
            let event = tokio::select! {
                biased;
                () = cancellation.cancelled() => return SessionOutcome::Cancelled,
                event = events.next() => event,
            };
            match event {
                Some(ControllerEvent::Session(session_event)) => match session_event {
                    Some(SessionSignal::Overflow) => return SessionOutcome::Overflow,
                    Some(SessionSignal::AdapterRemoved(name)) if name == configured.name => {
                        publish(
                            updates,
                            output,
                            BtleAvailability::Unavailable(AvailabilityReason::ControllerAbsent),
                        );
                        present = false;
                        break;
                    }
                    Some(_) => {}
                    None => return SessionOutcome::Lost(BluezFailure::BluezUnavailable),
                },
                Some(ControllerEvent::Adapter(adapter_event)) => match adapter_event {
                    Some(AdapterSignal::PropertiesChanged) => {
                        match wait_for(cancellation, adapter.snapshot()).await {
                            WaitResult::Value(Ok(snapshot)) => {
                                if session.signal_overflowed() {
                                    return SessionOutcome::Overflow;
                                }
                                publish(updates, output, configured.classify(snapshot));
                            }
                            WaitResult::Value(Err(BluezFailure::ControllerAbsent)) => {
                                publish(
                                    updates,
                                    output,
                                    BtleAvailability::Unavailable(
                                        AvailabilityReason::ControllerAbsent,
                                    ),
                                );
                                present = false;
                                break;
                            }
                            WaitResult::Value(Err(failure)) => {
                                return SessionOutcome::Lost(failure);
                            }
                            WaitResult::Cancelled => return SessionOutcome::Cancelled,
                        }
                    }
                    Some(AdapterSignal::Overflow) => return SessionOutcome::Overflow,
                    None => return SessionOutcome::Lost(BluezFailure::BluezUnavailable),
                },
                None => return SessionOutcome::Lost(BluezFailure::BluezUnavailable),
            }
        }
    }
}

enum ControllerEvent {
    Session(Option<SessionSignal>),
    Adapter(Option<AdapterSignal>),
}

enum SessionEventOutcome {
    Added,
    Removed,
    Ended,
    Overflow,
    Cancelled,
}

async fn next_configured_session_event(
    events: &mut SessionStream,
    configured_name: &str,
    cancellation: &LifecycleCancellation,
) -> SessionEventOutcome {
    loop {
        tokio::select! {
            () = cancellation.cancelled() => return SessionEventOutcome::Cancelled,
            event = events.next() => match event {
                Some(SessionSignal::AdapterAdded(name)) if name == configured_name => {
                    return SessionEventOutcome::Added;
                }
                Some(SessionSignal::AdapterRemoved(name)) if name == configured_name => {
                    return SessionEventOutcome::Removed;
                }
                Some(SessionSignal::Overflow) => return SessionEventOutcome::Overflow,
                Some(_) => {}
                None => return SessionEventOutcome::Ended,
            }
        }
    }
}

enum WaitResult<T> {
    Value(T),
    Cancelled,
}

async fn wait_for<T>(
    cancellation: &LifecycleCancellation,
    future: impl Future<Output = T>,
) -> WaitResult<T> {
    tokio::select! {
        value = future => WaitResult::Value(value),
        () = cancellation.cancelled() => WaitResult::Cancelled,
    }
}

async fn wait_delay(cancellation: &LifecycleCancellation, delay: Duration) -> bool {
    tokio::select! {
        () = tokio::time::sleep(delay) => false,
        () = cancellation.cancelled() => true,
    }
}

fn publish(
    updates: &watch::Sender<BtleAvailability>,
    output: &BtleOperatorOutput,
    availability: BtleAvailability,
) {
    let changed = updates.send_if_modified(|current| {
        if *current == availability {
            false
        } else {
            *current = availability;
            true
        }
    });
    if changed {
        output.emit(availability_event(availability));
    }
}

pub(crate) struct ProductionBluez;

impl BluezBackend for ProductionBluez {
    fn open_session(&self) -> BluezFuture<'_, Box<dyn BluezSession>> {
        Box::pin(async {
            BluezClient::open_observer()
                .await
                .map(|session| Box::new(ProductionSession(session)) as Box<dyn BluezSession>)
                .map_err(session_failure)
        })
    }
}

struct ProductionSession(BluezClient);

impl BluezSession for ProductionSession {
    fn signal_overflowed(&self) -> bool {
        self.0.signal_overflowed()
    }

    fn subscribe(&self) -> BluezFuture<'_, SessionStream> {
        Box::pin(async move {
            let events = self
                .0
                .subscribe(SignalScope::Controllers)
                .await
                .map_err(session_failure)?;
            Ok(events
                .take_while(|event| {
                    futures::future::ready(!matches!(event, BluezSignal::OwnerLost))
                })
                .filter_map(|event| async move {
                    match event {
                        BluezSignal::AdapterAdded(name) => Some(SessionSignal::AdapterAdded(name)),
                        BluezSignal::AdapterRemoved(name) => {
                            Some(SessionSignal::AdapterRemoved(name))
                        }
                        BluezSignal::Overflow => Some(SessionSignal::Overflow),
                        BluezSignal::AdapterChanged(_)
                        | BluezSignal::DeviceAdded { .. }
                        | BluezSignal::DiscoveryStopped { .. }
                        | BluezSignal::DeviceChanged { .. }
                        | BluezSignal::OwnerLost => None,
                    }
                })
                .boxed())
        })
    }

    fn adapter_names(&self) -> BluezFuture<'_, Vec<String>> {
        Box::pin(async move { self.0.adapter_names().await.map_err(session_failure) })
    }

    fn adapter<'a>(&'a self, name: &'a str) -> BluezFuture<'a, Box<dyn BluezAdapter>> {
        Box::pin(async move {
            Ok(Box::new(ProductionAdapter {
                client: self.0.clone(),
                name: name.to_owned(),
            }) as Box<dyn BluezAdapter>)
        })
    }
}

struct ProductionAdapter {
    client: BluezClient,
    name: String,
}

impl BluezAdapter for ProductionAdapter {
    fn subscribe(&self) -> BluezFuture<'_, AdapterStream> {
        Box::pin(async move {
            let events = self
                .client
                .subscribe(SignalScope::Adapter(self.name.clone()))
                .await
                .map_err(adapter_failure)?;
            Ok(events
                .take_while(|event| {
                    futures::future::ready(!matches!(
                        event,
                        BluezSignal::OwnerLost | BluezSignal::AdapterRemoved(_)
                    ))
                })
                .filter_map(|event| async move {
                    match event {
                        BluezSignal::AdapterChanged(_)
                        | BluezSignal::DiscoveryStopped {
                            controller_changed: true,
                            ..
                        } => Some(AdapterSignal::PropertiesChanged),
                        BluezSignal::Overflow => Some(AdapterSignal::Overflow),
                        BluezSignal::AdapterAdded(_)
                        | BluezSignal::AdapterRemoved(_)
                        | BluezSignal::DeviceAdded { .. }
                        | BluezSignal::DiscoveryStopped {
                            controller_changed: false,
                            ..
                        }
                        | BluezSignal::DeviceChanged { .. }
                        | BluezSignal::OwnerLost => None,
                    }
                })
                .boxed())
        })
    }

    fn snapshot(&self) -> BluezFuture<'_, AdapterSnapshot> {
        Box::pin(async move {
            let snapshot = self
                .client
                .adapter_snapshot(&self.name)
                .await
                .map_err(adapter_failure)?;
            Ok(AdapterSnapshot {
                powered: snapshot.powered,
                address: snapshot.address,
                address_type: snapshot.address_type,
            })
        })
    }
}

fn session_failure(error: BluezError) -> BluezFailure {
    match error {
        BluezError::Unauthorized => BluezFailure::ControllerUnauthorized,
        BluezError::Unavailable
        | BluezError::CleanupUnconfirmed
        | BluezError::Absent
        | BluezError::Rejected
        | BluezError::Unsupported
        | BluezError::CapacityExceeded
        | BluezError::InvalidData => BluezFailure::BluezUnavailable,
    }
}

fn adapter_failure(error: BluezError) -> BluezFailure {
    match error {
        BluezError::Unauthorized => BluezFailure::ControllerUnauthorized,
        BluezError::Absent => BluezFailure::ControllerAbsent,
        BluezError::Unavailable
        | BluezError::CleanupUnconfirmed
        | BluezError::Rejected
        | BluezError::Unsupported
        | BluezError::CapacityExceeded
        | BluezError::InvalidData => BluezFailure::BluezUnavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LinkConfig, RING1_MAXIMUM_EXCHANGE_BYTES, policy::LifecycleCancellation};
    use bluer::{Address, AddressType};
    use std::{
        collections::VecDeque,
        str::FromStr,
        sync::{Arc, Mutex},
        time::Duration,
    };
    use tokio::sync::{Notify, mpsc, watch};

    #[test]
    fn production_bluez_boundaries_map_to_closed_failures() {
        assert_eq!(
            session_failure(crate::bluez::BluezError::Unauthorized),
            BluezFailure::ControllerUnauthorized
        );
        assert_eq!(
            session_failure(crate::bluez::BluezError::Absent),
            BluezFailure::BluezUnavailable
        );
        assert_eq!(
            adapter_failure(crate::bluez::BluezError::Unauthorized),
            BluezFailure::ControllerUnauthorized
        );
        assert_eq!(
            adapter_failure(crate::bluez::BluezError::Absent),
            BluezFailure::ControllerAbsent
        );
        assert_eq!(
            adapter_failure(crate::bluez::BluezError::Unavailable),
            BluezFailure::BluezUnavailable
        );
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Call {
        OpenSession,
        SubscribeSession,
        SnapshotAdapterNames,
        ConstructAdapter,
        SubscribeAdapter,
        SnapshotAdapter,
    }

    struct Script {
        opens: VecDeque<Result<(), BluezFailure>>,
        session_events: VecDeque<mpsc::UnboundedReceiver<SessionSignal>>,
        adapter_names: VecDeque<Result<Vec<String>, BluezFailure>>,
        adapter_events: VecDeque<mpsc::UnboundedReceiver<AdapterSignal>>,
        snapshots: VecDeque<Result<AdapterSnapshot, BluezFailure>>,
        calls: Vec<Call>,
    }

    #[derive(Clone)]
    struct ScriptedBluez {
        script: Arc<Mutex<Script>>,
        changed: Arc<Notify>,
    }

    impl ScriptedBluez {
        fn new(
            opens: impl IntoIterator<Item = Result<(), BluezFailure>>,
            session_events: impl IntoIterator<Item = mpsc::UnboundedReceiver<SessionSignal>>,
            adapter_names: impl IntoIterator<Item = Result<Vec<String>, BluezFailure>>,
            adapter_events: impl IntoIterator<Item = mpsc::UnboundedReceiver<AdapterSignal>>,
            snapshots: impl IntoIterator<Item = Result<AdapterSnapshot, BluezFailure>>,
        ) -> Self {
            Self {
                script: Arc::new(Mutex::new(Script {
                    opens: opens.into_iter().collect(),
                    session_events: session_events.into_iter().collect(),
                    adapter_names: adapter_names.into_iter().collect(),
                    adapter_events: adapter_events.into_iter().collect(),
                    snapshots: snapshots.into_iter().collect(),
                    calls: Vec::new(),
                })),
                changed: Arc::new(Notify::new()),
            }
        }

        fn record(&self, call: Call) {
            self.script.lock().unwrap().calls.push(call);
            self.changed.notify_waiters();
        }

        async fn wait_for_calls(&self, count: usize) {
            loop {
                let notified = self.changed.notified();
                if self.script.lock().unwrap().calls.len() >= count {
                    return;
                }
                notified.await;
            }
        }

        fn calls(&self) -> Vec<Call> {
            self.script.lock().unwrap().calls.clone()
        }
    }

    impl BluezBackend for ScriptedBluez {
        fn open_session(&self) -> BluezFuture<'_, Box<dyn BluezSession>> {
            Box::pin(async move {
                self.record(Call::OpenSession);
                self.script
                    .lock()
                    .unwrap()
                    .opens
                    .pop_front()
                    .expect("scripted session result")?;
                Ok(Box::new(ScriptedSession(self.clone())) as Box<dyn BluezSession>)
            })
        }
    }

    struct ScriptedSession(ScriptedBluez);

    impl BluezSession for ScriptedSession {
        fn subscribe(&self) -> BluezFuture<'_, SessionStream> {
            Box::pin(async move {
                self.0.record(Call::SubscribeSession);
                let events = self
                    .0
                    .script
                    .lock()
                    .unwrap()
                    .session_events
                    .pop_front()
                    .expect("scripted session events");
                Ok(Box::pin(tokio_stream(events)) as SessionStream)
            })
        }

        fn adapter_names(&self) -> BluezFuture<'_, Vec<String>> {
            Box::pin(async move {
                self.0.record(Call::SnapshotAdapterNames);
                self.0
                    .script
                    .lock()
                    .unwrap()
                    .adapter_names
                    .pop_front()
                    .expect("scripted adapter-name snapshot")
            })
        }

        fn adapter(&self, _name: &str) -> BluezFuture<'_, Box<dyn BluezAdapter>> {
            Box::pin(async move {
                self.0.record(Call::ConstructAdapter);
                Ok(Box::new(ScriptedAdapter(self.0.clone())) as Box<dyn BluezAdapter>)
            })
        }
    }

    struct ScriptedAdapter(ScriptedBluez);

    impl BluezAdapter for ScriptedAdapter {
        fn subscribe(&self) -> BluezFuture<'_, AdapterStream> {
            Box::pin(async move {
                self.0.record(Call::SubscribeAdapter);
                let events = self
                    .0
                    .script
                    .lock()
                    .unwrap()
                    .adapter_events
                    .pop_front()
                    .expect("scripted adapter events");
                Ok(Box::pin(tokio_stream(events)) as AdapterStream)
            })
        }

        fn snapshot(&self) -> BluezFuture<'_, AdapterSnapshot> {
            Box::pin(async move {
                self.0.record(Call::SnapshotAdapter);
                self.0
                    .script
                    .lock()
                    .unwrap()
                    .snapshots
                    .pop_front()
                    .expect("scripted adapter snapshot")
            })
        }
    }

    fn tokio_stream<T: Send + 'static>(
        receiver: mpsc::UnboundedReceiver<T>,
    ) -> impl futures::Stream<Item = T> + Send {
        futures::stream::unfold(receiver, |mut receiver| async move {
            receiver.recv().await.map(|item| (item, receiver))
        })
    }

    #[test]
    fn operator_output_is_nonblocking_and_fixed_capacity() {
        let (output, mut events) = BtleOperatorOutput::bounded();

        for _ in 0..=BTLE_OPERATOR_OUTPUT_CAPACITY {
            output.emit(BtleOperatorEvent::AdapterAvailable);
        }

        for _ in 0..BTLE_OPERATOR_OUTPUT_CAPACITY {
            assert_eq!(
                events.try_recv().unwrap(),
                BtleOperatorEvent::AdapterAvailable
            );
        }
        assert!(events.try_recv().is_err(), "overflow must be dropped");

        BtleOperatorOutput::discard().emit(BtleOperatorEvent::Stopped);
    }

    #[test]
    fn current_status_coalesces_to_the_latest_value_without_a_queue() {
        // Break caught: using the bounded lifecycle-event queue as current
        // state loses the final transition when its consumer is paused.
        let initial = BtleCurrentStatus::Unavailable {
            reason: AvailabilityReason::BluezUnavailable,
            support: BtleSupport::NotEvaluated,
        };
        let (output, mut status) = BtleOperatorOutput::current_status(initial);

        for index in 0..=BTLE_OPERATOR_OUTPUT_CAPACITY {
            let next = if index == BTLE_OPERATOR_OUTPUT_CAPACITY {
                BtleCurrentStatus::Available {
                    support: BtleSupport::Qualified,
                }
            } else if index % 2 == 0 {
                BtleCurrentStatus::Unavailable {
                    reason: AvailabilityReason::DeadlineExceeded,
                    support: BtleSupport::Unqualified,
                }
            } else {
                BtleCurrentStatus::Unavailable {
                    reason: AvailabilityReason::BluezUnavailable,
                    support: BtleSupport::NotEvaluated,
                }
            };
            output.publish_status(next);
        }

        assert!(status.has_changed().unwrap());
        assert_eq!(
            *status.borrow_and_update(),
            BtleCurrentStatus::Available {
                support: BtleSupport::Qualified,
            }
        );
        assert!(!status.has_changed().unwrap());
    }

    #[test]
    fn terminal_status_rejects_late_available_and_retains_support() {
        let (output, status) = BtleOperatorOutput::current_status(BtleCurrentStatus::Available {
            support: BtleSupport::Qualified,
        });

        output.publish_terminal(TerminalAvailability::CredentialExpired);
        output.publish_status(BtleCurrentStatus::Available {
            support: BtleSupport::Unqualified,
        });

        assert_eq!(
            *status.borrow(),
            BtleCurrentStatus::Unavailable {
                reason: AvailabilityReason::CredentialExpired,
                support: BtleSupport::Qualified,
            }
        );
    }

    fn address(value: &str) -> Address {
        Address::from_str(value).expect("test Bluetooth address")
    }

    fn link() -> crate::ValidatedLinkConfig {
        LinkConfig {
            adapter_name: "hci7".to_owned(),
            local_address: address("02:00:00:00:00:01"),
            local_address_type: AddressType::LeRandom,
            peer_address: address("02:00:00:00:00:02"),
            peer_address_type: AddressType::LePublic,
            psm: 0x0081,
            maximum_frame_bytes: 2 * 1024 * 1024,
            maximum_exchange_bytes: RING1_MAXIMUM_EXCHANGE_BYTES,
            open_timeout: Duration::from_secs(5),
            operation_timeout: Duration::from_secs(30),
        }
        .validate()
        .unwrap()
    }

    fn snapshot(powered: bool, address: Address, address_type: AddressType) -> AdapterSnapshot {
        AdapterSnapshot {
            powered,
            address,
            address_type,
        }
    }

    fn expected_snapshot(powered: bool) -> AdapterSnapshot {
        snapshot(powered, address("02:00:00:00:00:01"), AddressType::LeRandom)
    }

    fn spawn_monitor(
        bluez: ScriptedBluez,
    ) -> (
        watch::Receiver<BtleAvailability>,
        LifecycleCancellation,
        tokio::task::JoinHandle<Result<(), crate::DriverError>>,
    ) {
        let monitor = BluezAvailabilityMonitor::with_backend(Arc::new(bluez));
        let (updates, receiver) = watch::channel(BtleAvailability::Unavailable(
            AvailabilityReason::BluezUnavailable,
        ));
        let cancellation = LifecycleCancellation::new();
        let worker_cancellation = cancellation.clone();
        let link = link();
        let task =
            tokio::spawn(async move { monitor.run(&link, updates, worker_cancellation).await });
        (receiver, cancellation, task)
    }

    async fn next_update(receiver: &mut watch::Receiver<BtleAvailability>) -> BtleAvailability {
        receiver.changed().await.expect("monitor still running");
        *receiver.borrow_and_update()
    }

    async fn stop(
        cancellation: LifecycleCancellation,
        task: tokio::task::JoinHandle<Result<(), crate::DriverError>>,
    ) {
        cancellation.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn monitor_emits_initial_unavailable_once_while_retries_coalesce() {
        let bluez = ScriptedBluez::new([Err(BluezFailure::BluezUnavailable)], [], [], [], []);
        let (output, mut output_events) = BtleOperatorOutput::bounded();
        let monitor = BluezAvailabilityMonitor::with_backend_and_output(Arc::new(bluez), output);
        let (updates, receiver) = watch::channel(BtleAvailability::Unavailable(
            AvailabilityReason::BluezUnavailable,
        ));
        let cancellation = LifecycleCancellation::new();
        let worker_cancellation = cancellation.clone();
        let link = link();
        let task =
            tokio::spawn(async move { monitor.run(&link, updates, worker_cancellation).await });

        assert_eq!(
            output_events.recv().await,
            Some(BtleOperatorEvent::AdapterUnavailable(
                AvailabilityReason::BluezUnavailable
            ))
        );
        tokio::task::yield_now().await;

        assert!(output_events.try_recv().is_err());
        assert_eq!(
            *receiver.borrow(),
            BtleAvailability::Unavailable(AvailabilityReason::BluezUnavailable)
        );
        assert!(!receiver.has_changed().unwrap());
        stop(cancellation, task).await;
    }

    #[tokio::test(start_paused = true)]
    async fn monitor_subscribes_before_snapshot() {
        let (_session_tx, session_rx) = mpsc::unbounded_channel();
        let (_adapter_tx, adapter_rx) = mpsc::unbounded_channel();
        let bluez = ScriptedBluez::new(
            [Ok(())],
            [session_rx],
            [Ok(vec!["hci7".to_owned()])],
            [adapter_rx],
            [Ok(expected_snapshot(true))],
        );
        let (mut updates, cancellation, task) = spawn_monitor(bluez.clone());

        bluez.wait_for_calls(6).await;

        assert_eq!(
            bluez.calls(),
            vec![
                Call::OpenSession,
                Call::SubscribeSession,
                Call::SnapshotAdapterNames,
                Call::ConstructAdapter,
                Call::SubscribeAdapter,
                Call::SnapshotAdapter,
            ]
        );
        assert_eq!(next_update(&mut updates).await, BtleAvailability::Available);
        stop(cancellation, task).await;
    }

    #[tokio::test(start_paused = true)]
    async fn monitor_tracks_add_power_identity_and_removal() {
        let (session_tx, session_rx) = mpsc::unbounded_channel();
        let (adapter_tx, adapter_rx) = mpsc::unbounded_channel();
        let bluez = ScriptedBluez::new(
            [Ok(())],
            [session_rx],
            [Ok(vec![])],
            [adapter_rx],
            [
                Ok(expected_snapshot(false)),
                Ok(expected_snapshot(false)),
                Ok(snapshot(
                    true,
                    address("02:00:00:00:00:09"),
                    AddressType::LeRandom,
                )),
                Ok(expected_snapshot(true)),
            ],
        );
        let (mut updates, cancellation, task) = spawn_monitor(bluez.clone());

        bluez.wait_for_calls(3).await;
        assert_eq!(
            next_update(&mut updates).await,
            BtleAvailability::Unavailable(AvailabilityReason::ControllerAbsent)
        );

        session_tx
            .send(SessionSignal::AdapterAdded("hci7".to_owned()))
            .unwrap();
        bluez.wait_for_calls(6).await;
        assert_eq!(
            next_update(&mut updates).await,
            BtleAvailability::Unavailable(AvailabilityReason::ControllerUnpowered)
        );

        adapter_tx.send(AdapterSignal::PropertiesChanged).unwrap();
        bluez.wait_for_calls(7).await;
        assert!(!updates.has_changed().unwrap());

        adapter_tx.send(AdapterSignal::PropertiesChanged).unwrap();
        bluez.wait_for_calls(8).await;
        assert_eq!(
            next_update(&mut updates).await,
            BtleAvailability::Unavailable(AvailabilityReason::ControllerIdentityMismatch)
        );

        adapter_tx.send(AdapterSignal::PropertiesChanged).unwrap();
        bluez.wait_for_calls(9).await;
        assert_eq!(next_update(&mut updates).await, BtleAvailability::Available);

        session_tx
            .send(SessionSignal::AdapterRemoved("hci7".to_owned()))
            .unwrap();
        assert_eq!(
            next_update(&mut updates).await,
            BtleAvailability::Unavailable(AvailabilityReason::ControllerAbsent)
        );
        stop(cancellation, task).await;
    }

    #[tokio::test(start_paused = true)]
    async fn monitor_terminates_on_session_signal_overflow() {
        let (session_tx, session_rx) = mpsc::unbounded_channel();
        let (_adapter_tx, adapter_rx) = mpsc::unbounded_channel();
        let bluez = ScriptedBluez::new(
            [Ok(())],
            [session_rx],
            [Ok(vec!["hci7".to_owned()])],
            [adapter_rx],
            [Ok(expected_snapshot(true))],
        );
        let (mut updates, _cancellation, task) = spawn_monitor(bluez.clone());
        bluez.wait_for_calls(6).await;
        assert_eq!(next_update(&mut updates).await, BtleAvailability::Available);

        session_tx.send(SessionSignal::Overflow).unwrap();

        assert_eq!(
            next_update(&mut updates).await,
            BtleAvailability::Unavailable(AvailabilityReason::ResourceExhausted)
        );
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            crate::DriverErrorKind::Transport
        );
        assert_eq!(bluez.calls().len(), 6);
    }

    #[tokio::test(start_paused = true)]
    async fn monitor_terminates_on_adapter_signal_overflow() {
        let (_session_tx, session_rx) = mpsc::unbounded_channel();
        let (adapter_tx, adapter_rx) = mpsc::unbounded_channel();
        let bluez = ScriptedBluez::new(
            [Ok(())],
            [session_rx],
            [Ok(vec!["hci7".to_owned()])],
            [adapter_rx],
            [Ok(expected_snapshot(true))],
        );
        let (mut updates, _cancellation, task) = spawn_monitor(bluez.clone());
        bluez.wait_for_calls(6).await;
        assert_eq!(next_update(&mut updates).await, BtleAvailability::Available);

        adapter_tx.send(AdapterSignal::Overflow).unwrap();

        assert_eq!(
            next_update(&mut updates).await,
            BtleAvailability::Unavailable(AvailabilityReason::ResourceExhausted)
        );
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            crate::DriverErrorKind::Transport
        );
        assert_eq!(bluez.calls().len(), 6);
    }

    #[tokio::test(start_paused = true)]
    async fn monitor_resnapshots_all_properties_after_relevant_change() {
        let (_session_tx, session_rx) = mpsc::unbounded_channel();
        let (adapter_tx, adapter_rx) = mpsc::unbounded_channel();
        let bluez = ScriptedBluez::new(
            [Ok(())],
            [session_rx],
            [Ok(vec!["hci7".to_owned()])],
            [adapter_rx],
            [
                Ok(expected_snapshot(true)),
                Ok(snapshot(
                    true,
                    address("02:00:00:00:00:01"),
                    AddressType::LePublic,
                )),
            ],
        );
        let (mut updates, cancellation, task) = spawn_monitor(bluez.clone());
        bluez.wait_for_calls(6).await;
        assert_eq!(next_update(&mut updates).await, BtleAvailability::Available);

        adapter_tx.send(AdapterSignal::PropertiesChanged).unwrap();
        bluez.wait_for_calls(7).await;

        assert_eq!(
            next_update(&mut updates).await,
            BtleAvailability::Unavailable(AvailabilityReason::ControllerIdentityMismatch)
        );
        assert_eq!(
            bluez
                .calls()
                .iter()
                .filter(|call| **call == Call::SnapshotAdapter)
                .count(),
            2
        );
        stop(cancellation, task).await;
    }

    #[tokio::test(start_paused = true)]
    async fn monitor_ignores_unrelated_events() {
        let (session_tx, session_rx) = mpsc::unbounded_channel();
        let (_adapter_tx, adapter_rx) = mpsc::unbounded_channel();
        let bluez = ScriptedBluez::new(
            [Ok(())],
            [session_rx],
            [Ok(vec!["hci7".to_owned()])],
            [adapter_rx],
            [Ok(expected_snapshot(true))],
        );
        let (mut updates, cancellation, task) = spawn_monitor(bluez.clone());
        bluez.wait_for_calls(6).await;
        assert_eq!(next_update(&mut updates).await, BtleAvailability::Available);

        session_tx
            .send(SessionSignal::AdapterAdded("hci0".to_owned()))
            .unwrap();
        session_tx
            .send(SessionSignal::AdapterRemoved("hci1".to_owned()))
            .unwrap();
        tokio::task::yield_now().await;

        assert_eq!(bluez.calls().len(), 6);
        assert!(!updates.has_changed().unwrap());
        stop(cancellation, task).await;
    }

    #[tokio::test(start_paused = true)]
    async fn monitor_does_not_starve_adapter_events_during_unrelated_session_flood() {
        let (session_tx, session_rx) = mpsc::unbounded_channel();
        let (adapter_tx, adapter_rx) = mpsc::unbounded_channel();
        let bluez = ScriptedBluez::new(
            [Ok(())],
            [session_rx],
            [Ok(vec!["hci7".to_owned()])],
            [adapter_rx],
            [Ok(expected_snapshot(false)), Ok(expected_snapshot(true))],
        );
        for _ in 0..4096 {
            session_tx
                .send(SessionSignal::AdapterAdded("hci0".to_owned()))
                .unwrap();
        }
        adapter_tx.send(AdapterSignal::PropertiesChanged).unwrap();
        let (mut updates, cancellation, task) = spawn_monitor(bluez.clone());
        bluez.wait_for_calls(6).await;

        for _ in 0..4 {
            tokio::task::yield_now().await;
        }

        assert_eq!(
            bluez
                .calls()
                .iter()
                .filter(|call| **call == Call::SnapshotAdapter)
                .count(),
            2
        );
        assert_eq!(*updates.borrow_and_update(), BtleAvailability::Available);
        stop(cancellation, task).await;
    }

    #[tokio::test(start_paused = true)]
    async fn monitor_reconnects_when_adapter_stream_ends_while_controller_remains_present() {
        let (_first_session_tx, first_session_rx) = mpsc::unbounded_channel();
        let (_second_session_tx, second_session_rx) = mpsc::unbounded_channel();
        let (first_adapter_tx, first_adapter_rx) = mpsc::unbounded_channel();
        let (_second_adapter_tx, second_adapter_rx) = mpsc::unbounded_channel();
        let bluez = ScriptedBluez::new(
            [Ok(()), Ok(())],
            [first_session_rx, second_session_rx],
            [Ok(vec!["hci7".to_owned()]), Ok(vec!["hci7".to_owned()])],
            [first_adapter_rx, second_adapter_rx],
            [Ok(expected_snapshot(true)), Ok(expected_snapshot(true))],
        );
        let (mut updates, cancellation, task) = spawn_monitor(bluez.clone());
        bluez.wait_for_calls(6).await;
        assert_eq!(next_update(&mut updates).await, BtleAvailability::Available);

        drop(first_adapter_tx);
        assert_eq!(
            next_update(&mut updates).await,
            BtleAvailability::Unavailable(AvailabilityReason::BluezUnavailable)
        );
        tokio::time::advance(Duration::from_millis(250)).await;
        bluez.wait_for_calls(12).await;

        assert_eq!(next_update(&mut updates).await, BtleAvailability::Available);
        assert_eq!(
            bluez
                .calls()
                .iter()
                .filter(|call| **call == Call::OpenSession)
                .count(),
            2
        );
        stop(cancellation, task).await;
    }

    #[tokio::test(start_paused = true)]
    async fn monitor_reconnects_session_with_independent_capped_backoff() {
        let (session_tx, session_rx) = mpsc::unbounded_channel();
        let (_final_tx, final_rx) = mpsc::unbounded_channel();
        let bluez = ScriptedBluez::new(
            [
                Err(BluezFailure::BluezUnavailable),
                Err(BluezFailure::BluezUnavailable),
                Ok(()),
                Ok(()),
            ],
            [session_rx, final_rx],
            [Ok(vec![]), Ok(vec![])],
            [],
            [],
        );
        let (_updates, cancellation, task) = spawn_monitor(bluez.clone());

        bluez.wait_for_calls(1).await;
        tokio::time::advance(Duration::from_millis(249)).await;
        assert_eq!(bluez.calls().len(), 1);
        tokio::time::advance(Duration::from_millis(1)).await;
        bluez.wait_for_calls(2).await;
        tokio::time::advance(Duration::from_millis(499)).await;
        assert_eq!(bluez.calls().len(), 2);
        tokio::time::advance(Duration::from_millis(1)).await;
        bluez.wait_for_calls(5).await;

        drop(session_tx);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(249)).await;
        assert_eq!(
            bluez
                .calls()
                .iter()
                .filter(|call| **call == Call::OpenSession)
                .count(),
            3
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        bluez.wait_for_calls(8).await;
        assert_eq!(
            bluez
                .calls()
                .iter()
                .filter(|call| **call == Call::OpenSession)
                .count(),
            4
        );
        stop(cancellation, task).await;
    }
}
