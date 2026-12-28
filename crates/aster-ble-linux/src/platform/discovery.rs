use crate::{
    ASTER_ROSTER_BEACON_V1_BYTES, ASTER_ROSTER_SERVICE_UUID, CanonicalLocator, DriverError,
    DriverErrorKind, ValidatedControllerConfig,
    bluez::{
        AdvertisementSpec, AdvertisementTermination, AdvertisementTerminationFuture,
        BluezAdvertisement, BluezClient, BluezDiscovery, BluezError, DeviceSnapshot,
        DiscoverySignal, DiscoveryTermination, RosterData,
    },
};
use bluer::Address;
#[cfg(test)]
use bluer::AddressType;
use std::{collections::VecDeque, fmt, future::Future, pin::Pin, time::Duration};
use tokio::{
    sync::{mpsc, oneshot, watch},
    time::timeout,
};

pub(crate) const DISCOVERY_OBSERVATION_QUEUE_CAPACITY: usize = 64;
const SCAN_DRAIN_DEADLINE: Duration = Duration::from_secs(5);

pub(crate) type PlatformFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, DriverError>> + Send + 'a>>;
pub(crate) type TerminationFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
pub(crate) type ScanTerminationFuture<'a> =
    Pin<Box<dyn Future<Output = ScanTermination> + Send + 'a>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ScanTermination {
    Requested,
    CapacityExceeded,
    SignalOverflow,
    DaemonStopped,
    Unexpected,
}

#[derive(Clone, Copy)]
enum BoundedRecord {
    Exact([u8; ASTER_ROSTER_BEACON_V1_BYTES]),
    WrongLength,
}

/// One bounded live Service Data observation from the owned scan.
#[derive(Clone, Copy)]
pub(crate) struct DiscoveryObservation {
    locator: CanonicalLocator,
    record: BoundedRecord,
}

impl DiscoveryObservation {
    #[cfg(test)]
    pub(crate) fn new(
        address: Address,
        address_type: AddressType,
        record: &[u8],
    ) -> Result<Self, DiscoveryObservationError> {
        let locator = CanonicalLocator::new(address, address_type)
            .map_err(|_| DiscoveryObservationError::NonLeLocator)?;
        let record = record
            .try_into()
            .map(BoundedRecord::Exact)
            .unwrap_or(BoundedRecord::WrongLength);
        Ok(Self { locator, record })
    }

    pub(crate) const fn locator(&self) -> CanonicalLocator {
        self.locator
    }

    pub(crate) fn record(&self) -> &[u8] {
        match &self.record {
            BoundedRecord::Exact(record) => record,
            BoundedRecord::WrongLength => &[],
        }
    }
}

impl fmt::Debug for DiscoveryObservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DiscoveryObservation([REDACTED])")
    }
}

/// Closed translation failure before an observation enters the bounded queue.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DiscoveryObservationError {
    NonLeLocator,
}

/// Exact private service UUID and authenticated record advertised together.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct RosterAdvertisement {
    record: [u8; ASTER_ROSTER_BEACON_V1_BYTES],
}

impl fmt::Debug for RosterAdvertisement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RosterAdvertisement([REDACTED])")
    }
}

impl RosterAdvertisement {
    pub(crate) const fn new(record: [u8; ASTER_ROSTER_BEACON_V1_BYTES]) -> Self {
        Self { record }
    }

    #[cfg(test)]
    pub(crate) const fn service_uuid(&self) -> [u8; 16] {
        ASTER_ROSTER_SERVICE_UUID
    }

    pub(crate) const fn record(&self) -> &[u8; ASTER_ROSTER_BEACON_V1_BYTES] {
        &self.record
    }
}

pub(crate) trait OwnedAdvertisement: Send {
    fn release(&mut self) -> PlatformFuture<'_, ()>;
    fn terminated(&self) -> TerminationFuture<'static>;
}

pub(crate) trait OwnedScan: Send {
    fn stop(&mut self) -> PlatformFuture<'_, ()>;
    fn termination(&self) -> ScanTerminationFuture<'static>;
}

trait AdvertisementBackend: Send + 'static {
    fn release(&mut self) -> PlatformFuture<'_, ()>;
    fn terminated(&self) -> AdvertisementTerminationFuture;
}

struct BluezAdvertisementBackend {
    advertisement: BluezAdvertisement,
    forced_loss: Option<watch::Receiver<bool>>,
}

impl BluezAdvertisementBackend {
    const fn new(
        advertisement: BluezAdvertisement,
        forced_loss: Option<watch::Receiver<bool>>,
    ) -> Self {
        Self {
            advertisement,
            forced_loss,
        }
    }
}

impl AdvertisementBackend for BluezAdvertisementBackend {
    fn release(&mut self) -> PlatformFuture<'_, ()> {
        Box::pin(async {
            self.advertisement
                .unregister()
                .await
                .map_err(map_advertisement_error)
        })
    }

    fn terminated(&self) -> AdvertisementTerminationFuture {
        let termination = self.advertisement.termination();
        let Some(forced_loss) = self.forced_loss.clone() else {
            return termination;
        };
        let forced_termination = wait_for_owner_loss(forced_loss);
        Box::pin(async move {
            tokio::select! {
                reason = termination => reason,
                () = forced_termination => AdvertisementTermination::OwnerLost,
            }
        })
    }
}

fn map_advertisement_error(error: BluezError) -> DriverError {
    if error == BluezError::CleanupUnconfirmed {
        return DriverError::platform_cleanup_unconfirmed(
            "BlueZ advertisement operation cleanup was not confirmed",
        );
    }
    let kind = match error {
        BluezError::Unavailable
        | BluezError::Absent
        | BluezError::Unauthorized
        | BluezError::Rejected
        | BluezError::Unsupported
        | BluezError::CapacityExceeded => DriverErrorKind::Unavailable,
        BluezError::InvalidData => DriverErrorKind::Transport,
        BluezError::CleanupUnconfirmed => unreachable!("handled above"),
    };
    DriverError::new(kind, "BlueZ advertisement operation failed")
}

pub(crate) async fn start_fixed_advertisement(
    client: BluezClient,
    adapter_name: &str,
) -> Result<Box<dyn OwnedAdvertisement>, DriverError> {
    let advertisement =
        BluezAdvertisement::register(client, adapter_name, AdvertisementSpec::Fixed)
            .await
            .map_err(map_advertisement_error)?;
    Ok(Box::new(spawn_advertisement_owner(
        BluezAdvertisementBackend::new(advertisement, None),
    )))
}

enum AdvertisementCommand {
    Release(oneshot::Sender<Result<(), DriverError>>),
}

struct AdvertisementOwner {
    commands: mpsc::Sender<AdvertisementCommand>,
    ceased: watch::Receiver<Option<AdvertisementCeased>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AdvertisementCeased {
    Requested,
    Removed,
    Unexpected,
}

fn completed_advertisement_release(ceased: Option<AdvertisementCeased>) -> Result<(), DriverError> {
    match ceased {
        Some(AdvertisementCeased::Requested | AdvertisementCeased::Removed) => Ok(()),
        Some(AdvertisementCeased::Unexpected) | None => Err(owner_lost()),
    }
}

impl OwnedAdvertisement for AdvertisementOwner {
    fn release(&mut self) -> PlatformFuture<'_, ()> {
        let commands = self.commands.clone();
        let ceased = self.ceased.clone();
        Box::pin(async move {
            let outcome = *ceased.borrow();
            if outcome.is_some() {
                return completed_advertisement_release(outcome);
            }
            let (reply, result) = oneshot::channel();
            if commands
                .send(AdvertisementCommand::Release(reply))
                .await
                .is_err()
            {
                return completed_advertisement_release(*ceased.borrow());
            }
            match result.await {
                Ok(result) => result,
                Err(_) => completed_advertisement_release(*ceased.borrow()),
            }
        })
    }

    fn terminated(&self) -> TerminationFuture<'static> {
        let mut ceased = self.ceased.clone();
        Box::pin(async move {
            loop {
                if ceased.borrow_and_update().is_some() || ceased.changed().await.is_err() {
                    return;
                }
            }
        })
    }
}

fn spawn_advertisement_owner<B>(backend: B) -> AdvertisementOwner
where
    B: AdvertisementBackend,
{
    let (commands, receiver) = mpsc::channel(1);
    let (ceased, ceased_receiver) = watch::channel(None);
    tokio::spawn(run_advertisement_owner(backend, receiver, ceased));
    AdvertisementOwner {
        commands,
        ceased: ceased_receiver,
    }
}

async fn run_advertisement_owner<B>(
    mut backend: B,
    mut commands: mpsc::Receiver<AdvertisementCommand>,
    ceased: watch::Sender<Option<AdvertisementCeased>>,
) where
    B: AdvertisementBackend,
{
    let mut terminated = backend.terminated();
    enum OwnerEvent {
        Command(Option<AdvertisementCommand>),
        Terminated(AdvertisementTermination),
    }
    let event = tokio::select! {
        biased;
        reason = terminated.as_mut() => OwnerEvent::Terminated(reason),
        command = commands.recv() => OwnerEvent::Command(command),
    };
    let outcome = match event {
        OwnerEvent::Command(command) => {
            let mut release = backend.release();
            let result = tokio::select! {
                biased;
                result = release.as_mut() => result,
                reason = terminated.as_mut() => match reason {
                    // This callback confirms removal, but the in-flight request still needs a reply.
                    AdvertisementTermination::Released => release.await,
                    AdvertisementTermination::OwnerLost => Err(owner_lost()),
                },
            };
            let outcome = if result.is_ok() {
                AdvertisementCeased::Requested
            } else {
                AdvertisementCeased::Unexpected
            };
            if let Some(AdvertisementCommand::Release(reply)) = command {
                let _ = reply.send(result);
            }
            outcome
        }
        OwnerEvent::Terminated(AdvertisementTermination::Released) => AdvertisementCeased::Removed,
        OwnerEvent::Terminated(AdvertisementTermination::OwnerLost) => {
            AdvertisementCeased::Unexpected
        }
    };
    ceased.send_replace(Some(outcome));
}

fn owner_lost() -> DriverError {
    DriverError::new(
        DriverErrorKind::Transport,
        "owned BlueZ advertisement task ended unexpectedly",
    )
}

enum ScanBackendEvent {
    Observation(DiscoveryObservation),
    NeedsDrain,
    DaemonStopped,
    Terminated,
}

type ScanEventFuture<'a> = Pin<Box<dyn Future<Output = ScanBackendEvent> + Send + 'a>>;
type ScanInitializationFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(), ScanInitializationError>> + Send + 'a>>;

enum ScanInitializationError {
    CapacityExceeded,
    Failed(DriverError),
}

trait ScanBackend: Send + 'static {
    fn initialize(&mut self) -> ScanInitializationFuture<'_> {
        Box::pin(async { Ok(()) })
    }

    fn stop(&mut self) -> PlatformFuture<'_, ()>;
    fn terminated(&self) -> TerminationFuture<'static>;
    fn next_event(&mut self) -> ScanEventFuture<'_>;
    fn signal_overflowed(&self) -> bool {
        false
    }
}

enum ScanCommand {
    Stop(oneshot::Sender<Result<(), DriverError>>),
}

struct ScanOwner {
    commands: mpsc::Sender<ScanCommand>,
    termination: watch::Receiver<Option<ScanTermination>>,
}

fn completed_scan_stop(reason: Option<ScanTermination>) -> Result<(), DriverError> {
    match reason {
        Some(ScanTermination::Requested | ScanTermination::DaemonStopped) => Ok(()),
        Some(ScanTermination::SignalOverflow) => Err(DriverError::platform_signal_overflow()),
        Some(ScanTermination::CapacityExceeded | ScanTermination::Unexpected) | None => {
            Err(scan_owner_lost())
        }
    }
}

impl OwnedScan for ScanOwner {
    fn stop(&mut self) -> PlatformFuture<'_, ()> {
        let commands = self.commands.clone();
        let termination = self.termination.clone();
        Box::pin(async move {
            let reason = *termination.borrow();
            if reason.is_some() {
                return completed_scan_stop(reason);
            }
            let (reply, result) = oneshot::channel();
            if commands.send(ScanCommand::Stop(reply)).await.is_err() {
                return completed_scan_stop(*termination.borrow());
            }
            match result.await {
                Ok(result) => result,
                Err(_) => completed_scan_stop(*termination.borrow()),
            }
        })
    }

    fn termination(&self) -> ScanTerminationFuture<'static> {
        let mut termination = self.termination.clone();
        Box::pin(async move {
            loop {
                if let Some(reason) = *termination.borrow_and_update() {
                    return reason;
                }
                if termination.changed().await.is_err() {
                    return ScanTermination::Unexpected;
                }
            }
        })
    }
}

fn spawn_scan_owner<B>(backend: B) -> StartedScan
where
    B: ScanBackend,
{
    let (commands, receiver) = mpsc::channel(1);
    let (observations, observation_receiver) = mpsc::channel(DISCOVERY_OBSERVATION_QUEUE_CAPACITY);
    let (termination, termination_receiver) = watch::channel(None);
    let (readiness, readiness_receiver) = oneshot::channel();
    tokio::spawn(run_scan_owner(
        backend,
        receiver,
        observations,
        termination,
        readiness,
    ));
    StartedScan::awaiting_readiness(
        Box::new(ScanOwner {
            commands,
            termination: termination_receiver,
        }),
        observation_receiver,
        readiness_receiver,
    )
}

async fn run_scan_owner<B>(
    mut backend: B,
    mut commands: mpsc::Receiver<ScanCommand>,
    observations: mpsc::Sender<DiscoveryObservation>,
    termination: watch::Sender<Option<ScanTermination>>,
    readiness: oneshot::Sender<Result<(), DriverError>>,
) where
    B: ScanBackend,
{
    let mut readiness = Some(readiness);
    let mut terminated = backend.terminated();
    enum Initialization {
        Ready(Result<(), ScanInitializationError>),
        Command(Option<ScanCommand>),
        Terminated,
    }
    let initialization = {
        let mut initialize = backend.initialize();
        tokio::select! {
            result = initialize.as_mut() => Initialization::Ready(result),
            command = commands.recv() => Initialization::Command(command),
            () = terminated.as_mut() => Initialization::Terminated,
        }
    };
    let initialization = match initialization {
        Initialization::Ready(_) if backend.signal_overflowed() => Initialization::Ready(Err(
            ScanInitializationError::Failed(DriverError::platform_signal_overflow()),
        )),
        result => result,
    };
    match initialization {
        Initialization::Ready(Ok(())) => {
            send_scan_readiness(&mut readiness, Ok(()));
        }
        Initialization::Ready(Err(error)) => {
            let (error, confirmed_reason) = match error {
                ScanInitializationError::CapacityExceeded => (
                    DriverError::new(
                        DriverErrorKind::Unavailable,
                        "initial BlueZ device capacity was exceeded",
                    ),
                    ScanTermination::CapacityExceeded,
                ),
                ScanInitializationError::Failed(error) => (error, ScanTermination::Unexpected),
            };
            let cleanup = drain_scan_backend(&mut backend, || {
                send_scan_readiness(
                    &mut readiness,
                    Err(DriverError::platform_cleanup_unconfirmed(
                        "initial BlueZ scan cleanup exceeded its deadline",
                    )),
                );
                termination.send_replace(Some(ScanTermination::Unexpected));
            })
            .await;
            let reason = scan_stop_reason(&cleanup, confirmed_reason);
            let result = match cleanup {
                Ok(()) => Err(error),
                Err(error) if error.signal_overflowed() => Err(error),
                Err(_) => Err(DriverError::platform_cleanup_unconfirmed(
                    "initial BlueZ scan cleanup was not confirmed",
                )),
            };
            send_scan_readiness(&mut readiness, result);
            termination.send_replace(Some(reason));
            return;
        }
        Initialization::Command(command) => {
            let cleanup = drain_scan_backend(&mut backend, || {
                send_scan_readiness(
                    &mut readiness,
                    Err(DriverError::platform_cleanup_unconfirmed(
                        "cancelled BlueZ scan cleanup exceeded its deadline",
                    )),
                );
                termination.send_replace(Some(ScanTermination::Unexpected));
            })
            .await;
            let reason = scan_stop_reason(&cleanup, ScanTermination::Requested);
            send_scan_readiness(
                &mut readiness,
                match &cleanup {
                    Ok(()) => Err(DriverError::new(
                        DriverErrorKind::Cancelled,
                        "BlueZ scan start was cancelled",
                    )),
                    Err(error) if error.signal_overflowed() => Err(error.clone()),
                    Err(_) => Err(DriverError::platform_cleanup_unconfirmed(
                        "cancelled BlueZ scan cleanup was not confirmed",
                    )),
                },
            );
            if let Some(ScanCommand::Stop(reply)) = command {
                let _ = reply.send(cleanup);
            }
            termination.send_replace(Some(reason));
            return;
        }
        Initialization::Terminated => {
            send_scan_readiness(
                &mut readiness,
                Err(DriverError::platform_cleanup_unconfirmed(
                    "BlueZ scan ended during initial snapshot",
                )),
            );
            termination.send_replace(Some(ScanTermination::Unexpected));
            return;
        }
    }
    let reason = loop {
        enum OwnerEvent {
            Command(Option<ScanCommand>),
            Backend(ScanBackendEvent),
            Terminated,
        }
        let event = tokio::select! {
            command = commands.recv() => OwnerEvent::Command(command),
            event = backend.next_event() => OwnerEvent::Backend(event),
            () = terminated.as_mut() => OwnerEvent::Terminated,
        };
        match event {
            OwnerEvent::Command(Some(ScanCommand::Stop(reply))) => {
                let result = stop_scan_backend(&mut backend, &mut terminated).await;
                let reason = scan_stop_reason(&result, ScanTermination::Requested);
                let _ = reply.send(result);
                break reason;
            }
            OwnerEvent::Command(None) => {
                let result = drain_scan_backend(&mut backend, || {
                    termination.send_replace(Some(ScanTermination::Unexpected));
                })
                .await;
                break scan_stop_reason(&result, ScanTermination::Requested);
            }
            OwnerEvent::Backend(ScanBackendEvent::Observation(observation)) => {
                match observations.try_send(observation) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        let result = drain_scan_backend(&mut backend, || {
                            termination.send_replace(Some(ScanTermination::Unexpected));
                        })
                        .await;
                        break scan_stop_reason(&result, ScanTermination::CapacityExceeded);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        let result = drain_scan_backend(&mut backend, || {
                            termination.send_replace(Some(ScanTermination::Unexpected));
                        })
                        .await;
                        break scan_stop_reason(&result, ScanTermination::Requested);
                    }
                }
            }
            OwnerEvent::Backend(ScanBackendEvent::NeedsDrain) => {
                let result = drain_scan_backend(&mut backend, || {
                    termination.send_replace(Some(ScanTermination::Unexpected));
                })
                .await;
                break scan_stop_reason(&result, ScanTermination::Unexpected);
            }
            OwnerEvent::Backend(ScanBackendEvent::DaemonStopped) => {
                break if backend.signal_overflowed() {
                    ScanTermination::SignalOverflow
                } else {
                    ScanTermination::DaemonStopped
                };
            }
            OwnerEvent::Backend(ScanBackendEvent::Terminated) => {
                break ScanTermination::Unexpected;
            }
            OwnerEvent::Terminated => break ScanTermination::Unexpected,
        }
    };
    termination.send_replace(Some(reason));
}

fn send_scan_readiness(
    readiness: &mut Option<oneshot::Sender<Result<(), DriverError>>>,
    result: Result<(), DriverError>,
) {
    if let Some(readiness) = readiness.take() {
        let _ = readiness.send(result);
    }
}

fn scan_stop_reason(result: &Result<(), DriverError>, clean: ScanTermination) -> ScanTermination {
    match result {
        Ok(()) => clean,
        Err(error) if error.signal_overflowed() => ScanTermination::SignalOverflow,
        Err(_) => ScanTermination::Unexpected,
    }
}

async fn stop_scan_backend(
    backend: &mut dyn ScanBackend,
    terminated: &mut TerminationFuture<'static>,
) -> Result<(), DriverError> {
    {
        let mut stop = backend.stop();
        tokio::select! {
            biased;
            result = stop.as_mut() => result?,
            () = terminated.as_mut() => return Err(scan_owner_lost()),
        }
    }
    if backend.signal_overflowed() {
        return Err(DriverError::platform_signal_overflow());
    }
    Ok(())
}

async fn drain_scan_backend(
    backend: &mut dyn ScanBackend,
    on_deadline: impl FnOnce(),
) -> Result<(), DriverError> {
    let mut terminated = backend.terminated();
    let completion = stop_scan_backend(backend, &mut terminated);
    tokio::pin!(completion);
    match timeout(SCAN_DRAIN_DEADLINE, &mut completion).await {
        Ok(result) => result,
        Err(_) => {
            on_deadline();
            let _ = completion.await;
            Err(scan_owner_lost())
        }
    }
}

fn scan_owner_lost() -> DriverError {
    DriverError::new(
        DriverErrorKind::Transport,
        "owned BlueZ scan task ended unexpectedly",
    )
}

struct BluezScanBackend {
    discovery: BluezDiscovery,
    initial_devices: Option<VecDeque<Address>>,
    forced_loss: watch::Receiver<bool>,
}

impl BluezScanBackend {
    async fn start(
        client: BluezClient,
        adapter: &str,
        forced_loss: watch::Receiver<bool>,
    ) -> Result<Self, DriverError> {
        let discovery = BluezDiscovery::start(client, adapter, ASTER_ROSTER_SERVICE_UUID)
            .await
            .map_err(map_discovery_error)?;
        Ok(Self {
            discovery,
            initial_devices: None,
            forced_loss,
        })
    }

    async fn snapshot(&self, address: Address) -> Result<Option<DiscoveryObservation>, BluezError> {
        self.discovery
            .snapshot(address)
            .await
            .map(|snapshot| observation_from_snapshot(address, snapshot))
    }

    async fn next_bluez_event(&mut self) -> ScanBackendEvent {
        if self.initial_devices.is_none() {
            return ScanBackendEvent::NeedsDrain;
        }
        while let Some(address) = self.initial_devices.as_mut().and_then(VecDeque::pop_front) {
            match self.snapshot(address).await {
                Ok(Some(observation)) => return ScanBackendEvent::Observation(observation),
                Ok(None) | Err(BluezError::Absent) => {}
                Err(_) => return ScanBackendEvent::NeedsDrain,
            }
        }
        loop {
            match self.discovery.next_signal().await {
                DiscoverySignal::Snapshot(address) => match self.snapshot(address).await {
                    Ok(Some(observation)) => return ScanBackendEvent::Observation(observation),
                    Ok(None) | Err(BluezError::Absent) => {}
                    Err(_) => return ScanBackendEvent::NeedsDrain,
                },
                DiscoverySignal::Terminated(DiscoveryTermination::DaemonStopped) => {
                    self.discovery.close_signals();
                    return ScanBackendEvent::DaemonStopped;
                }
                DiscoverySignal::Terminated(DiscoveryTermination::IngressOverflow) => {
                    return ScanBackendEvent::NeedsDrain;
                }
                DiscoverySignal::Terminated(DiscoveryTermination::OwnerLost) => {
                    return ScanBackendEvent::Terminated;
                }
            }
        }
    }
}

impl ScanBackend for BluezScanBackend {
    fn initialize(&mut self) -> ScanInitializationFuture<'_> {
        Box::pin(async move {
            self.initial_devices = Some(match self.discovery.initial_devices().await {
                Ok(devices) => devices.into(),
                Err(BluezError::CapacityExceeded) => {
                    return Err(ScanInitializationError::CapacityExceeded);
                }
                Err(error) => {
                    return Err(ScanInitializationError::Failed(map_discovery_error(error)));
                }
            });
            Ok(())
        })
    }

    fn stop(&mut self) -> PlatformFuture<'_, ()> {
        Box::pin(async { self.discovery.stop().await.map_err(map_discovery_error) })
    }

    fn terminated(&self) -> TerminationFuture<'static> {
        wait_for_owner_loss(self.forced_loss.clone())
    }

    fn next_event(&mut self) -> ScanEventFuture<'_> {
        Box::pin(self.next_bluez_event())
    }

    fn signal_overflowed(&self) -> bool {
        self.discovery.signal_overflowed()
    }
}

fn observation_from_snapshot(
    address: Address,
    snapshot: DeviceSnapshot,
) -> Option<DiscoveryObservation> {
    let locator = CanonicalLocator::new(address, snapshot.address_type).ok()?;
    let record = match snapshot.roster_data {
        RosterData::Absent => return None,
        RosterData::Exact(record) => BoundedRecord::Exact(record),
        RosterData::WrongLength => BoundedRecord::WrongLength,
    };
    Some(DiscoveryObservation { locator, record })
}

fn map_discovery_error(error: BluezError) -> DriverError {
    if error == BluezError::CleanupUnconfirmed {
        return DriverError::platform_cleanup_unconfirmed(
            "BlueZ discovery operation cleanup was not confirmed",
        );
    }
    let kind = match error {
        BluezError::Unavailable
        | BluezError::Absent
        | BluezError::Unauthorized
        | BluezError::Rejected
        | BluezError::Unsupported
        | BluezError::CapacityExceeded => DriverErrorKind::Unavailable,
        BluezError::InvalidData => DriverErrorKind::Transport,
        BluezError::CleanupUnconfirmed => unreachable!("handled above"),
    };
    DriverError::new(kind, "BlueZ discovery operation failed")
}

pub(crate) struct BluezDiscoveryPlatform {
    owner_loss: BluezOwnerLoss,
}

#[derive(Clone)]
pub(crate) struct BluezOwnerLoss(watch::Sender<bool>);

impl BluezOwnerLoss {
    fn channel() -> (Self, watch::Receiver<bool>) {
        let (sender, receiver) = watch::channel(false);
        (Self(sender), receiver)
    }

    fn subscribe(&self) -> watch::Receiver<bool> {
        self.0.subscribe()
    }

    pub(crate) fn force(&self) {
        self.0.send_replace(true);
    }
}

fn wait_for_owner_loss(mut owner_loss: watch::Receiver<bool>) -> TerminationFuture<'static> {
    Box::pin(async move {
        loop {
            if *owner_loss.borrow_and_update() || owner_loss.changed().await.is_err() {
                return;
            }
        }
    })
}

impl BluezDiscoveryPlatform {
    pub(crate) fn new() -> Self {
        let (owner_loss, _) = BluezOwnerLoss::channel();
        Self { owner_loss }
    }

    pub(crate) fn owner_loss(&self) -> BluezOwnerLoss {
        self.owner_loss.clone()
    }
}

impl DiscoveryPlatform for BluezDiscoveryPlatform {
    fn start_advertisement<'a>(
        &'a self,
        controller: &'a ValidatedControllerConfig,
        advertisement: RosterAdvertisement,
    ) -> PlatformFuture<'a, Box<dyn OwnedAdvertisement>> {
        Box::pin(async move {
            let binding = controller.operation_binding();
            binding.ensure_current()?;
            let client = BluezClient::open().await.map_err(map_advertisement_error)?;
            let snapshot = client
                .adapter_snapshot(binding.adapter_name())
                .await
                .map_err(map_advertisement_error)?;
            binding.ensure_current()?;
            if !snapshot.powered
                || snapshot.address != binding.local_address()
                || snapshot.address_type != binding.local_address_type()
            {
                return Err(controller_unavailable());
            }
            let handle = BluezAdvertisement::register(
                client,
                binding.adapter_name(),
                AdvertisementSpec::Rostered(*advertisement.record()),
            )
            .await
            .map_err(map_advertisement_error)?;
            let mut owner = Box::new(spawn_advertisement_owner(BluezAdvertisementBackend::new(
                handle,
                Some(self.owner_loss.subscribe()),
            ))) as Box<dyn OwnedAdvertisement>;
            if let Err(error) = binding.ensure_current() {
                if owner.release().await.is_err() {
                    return Err(DriverError::platform_cleanup_unconfirmed(
                        "stale BlueZ advertisement cleanup was not confirmed",
                    ));
                }
                return Err(error);
            }
            Ok(owner)
        })
    }

    fn start_scan<'a>(
        &'a self,
        controller: &'a ValidatedControllerConfig,
    ) -> PlatformFuture<'a, StartedScan> {
        Box::pin(async move {
            let binding = controller.operation_binding();
            binding.ensure_current()?;
            let client = BluezClient::open_observer()
                .await
                .map_err(map_discovery_error)?;
            let snapshot = client
                .adapter_snapshot(binding.adapter_name())
                .await
                .map_err(map_discovery_error)?;
            binding.ensure_current()?;
            if !snapshot.powered
                || snapshot.address != binding.local_address()
                || snapshot.address_type != binding.local_address_type()
            {
                return Err(controller_unavailable());
            }
            let backend = BluezScanBackend::start(
                client,
                binding.adapter_name(),
                self.owner_loss.subscribe(),
            )
            .await?;
            let mut started = spawn_scan_owner(backend);
            started.wait_until_ready().await?;
            if let Err(error) = binding.ensure_current() {
                let (mut owner, _observations) = started.into_parts();
                if owner.stop().await.is_err() {
                    return Err(DriverError::platform_cleanup_unconfirmed(
                        "stale BlueZ scan cleanup was not confirmed",
                    ));
                }
                return Err(error);
            }
            Ok(started)
        })
    }

    fn force_owner_loss(&self) {
        self.owner_loss.force();
    }
}

fn controller_unavailable() -> DriverError {
    DriverError::new(
        DriverErrorKind::Unavailable,
        "configured Bluetooth controller is unavailable",
    )
}

pub(crate) struct StartedScan {
    owner: Box<dyn OwnedScan>,
    observations: mpsc::Receiver<DiscoveryObservation>,
    readiness: Option<oneshot::Receiver<Result<(), DriverError>>>,
}

impl StartedScan {
    #[cfg(test)]
    pub(crate) const fn new(
        owner: Box<dyn OwnedScan>,
        observations: mpsc::Receiver<DiscoveryObservation>,
    ) -> Self {
        Self {
            owner,
            observations,
            readiness: None,
        }
    }

    fn awaiting_readiness(
        owner: Box<dyn OwnedScan>,
        observations: mpsc::Receiver<DiscoveryObservation>,
        readiness: oneshot::Receiver<Result<(), DriverError>>,
    ) -> Self {
        Self {
            owner,
            observations,
            readiness: Some(readiness),
        }
    }

    pub(crate) async fn wait_until_ready(&mut self) -> Result<(), DriverError> {
        let Some(readiness) = self.readiness.take() else {
            return Ok(());
        };
        match readiness.await {
            Ok(result) => result,
            Err(_) => Err(DriverError::platform_cleanup_unconfirmed(
                "BlueZ scan owner ended before readiness",
            )),
        }
    }

    pub(crate) fn into_parts(self) -> (Box<dyn OwnedScan>, mpsc::Receiver<DiscoveryObservation>) {
        (self.owner, self.observations)
    }
}

pub(crate) trait DiscoveryPlatform: Send + Sync {
    fn start_advertisement<'a>(
        &'a self,
        controller: &'a ValidatedControllerConfig,
        advertisement: RosterAdvertisement,
    ) -> PlatformFuture<'a, Box<dyn OwnedAdvertisement>>;

    fn start_scan<'a>(
        &'a self,
        controller: &'a ValidatedControllerConfig,
    ) -> PlatformFuture<'a, StartedScan>;

    fn force_owner_loss(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ContactLimits, ControllerConfig, DiscoveryCredential, DiscoveryGeneration, DiscoverySecret,
        LeasedDiscoveryCredentialSet, RING1_MAXIMUM_EXCHANGE_BYTES, RING1_MAXIMUM_FRAME_BYTES,
        RosteredAdapterConfig, RosteredDiscoveryConfig, RosteredSupervisorConfig,
        ValidatedRosteredSupervisorConfig,
    };
    use bluer::{Address, AddressType};
    use std::{
        collections::VecDeque,
        future::pending,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };
    use tokio::sync::{Notify, mpsc};

    fn config() -> ValidatedRosteredSupervisorConfig {
        let credentials = LeasedDiscoveryCredentialSet::new(
            DiscoveryCredential::new(
                DiscoveryGeneration::new(7).unwrap(),
                DiscoverySecret::new([0x42; 32]).unwrap(),
            ),
            None,
            Instant::now() + Duration::from_secs(60),
        )
        .unwrap();
        RosteredAdapterConfig::Enabled(Box::new(RosteredSupervisorConfig {
            controller: ControllerConfig {
                adapter_name: "hci7".to_owned(),
                local_address: Address::new([2, 0, 0, 0, 0, 1]),
                local_address_type: AddressType::LeRandom,
            },
            discovery: RosteredDiscoveryConfig { credentials },
            local_mission_id: [0x11; 32],
            peer_mission_id: [0x22; 32],
            contact_cadence: Duration::from_secs(60),
            contact_limits: ContactLimits {
                maximum_frame_bytes: RING1_MAXIMUM_FRAME_BYTES,
                maximum_exchange_bytes: RING1_MAXIMUM_EXCHANGE_BYTES,
                open_timeout: Duration::from_secs(5),
                operation_timeout: Duration::from_secs(30),
            },
        }))
        .validate()
        .unwrap()
        .unwrap()
    }

    struct FakeOwner {
        stopped: Arc<AtomicBool>,
        terminated: Arc<Notify>,
    }

    impl OwnedAdvertisement for FakeOwner {
        fn release(&mut self) -> PlatformFuture<'_, ()> {
            Box::pin(async {
                self.stopped.store(true, Ordering::Release);
                Ok(())
            })
        }

        fn terminated(&self) -> TerminationFuture<'static> {
            let terminated = self.terminated.clone();
            Box::pin(async move { terminated.notified().await })
        }
    }

    impl OwnedScan for FakeOwner {
        fn stop(&mut self) -> PlatformFuture<'_, ()> {
            Box::pin(async {
                self.stopped.store(true, Ordering::Release);
                Ok(())
            })
        }

        fn termination(&self) -> ScanTerminationFuture<'static> {
            let terminated = self.terminated.clone();
            Box::pin(async move {
                terminated.notified().await;
                ScanTermination::Unexpected
            })
        }
    }

    struct FakePlatform {
        advertisement: Mutex<Option<RosterAdvertisement>>,
        sender: Mutex<Option<mpsc::Sender<DiscoveryObservation>>>,
        advertisement_released: Arc<AtomicBool>,
        advertisement_terminated: Arc<Notify>,
        scan_stopped: Arc<AtomicBool>,
        scan_terminated: Arc<Notify>,
    }

    impl DiscoveryPlatform for FakePlatform {
        fn start_advertisement<'a>(
            &'a self,
            _controller: &'a ValidatedControllerConfig,
            advertisement: RosterAdvertisement,
        ) -> PlatformFuture<'a, Box<dyn OwnedAdvertisement>> {
            *self.advertisement.lock().unwrap() = Some(advertisement);
            let owner = FakeOwner {
                stopped: self.advertisement_released.clone(),
                terminated: self.advertisement_terminated.clone(),
            };
            Box::pin(async move { Ok(Box::new(owner) as Box<dyn OwnedAdvertisement>) })
        }

        fn start_scan<'a>(
            &'a self,
            _controller: &'a ValidatedControllerConfig,
        ) -> PlatformFuture<'a, StartedScan> {
            let (sender, receiver) = mpsc::channel(DISCOVERY_OBSERVATION_QUEUE_CAPACITY);
            *self.sender.lock().unwrap() = Some(sender);
            let owner = FakeOwner {
                stopped: self.scan_stopped.clone(),
                terminated: self.scan_terminated.clone(),
            };
            Box::pin(async move {
                Ok(StartedScan::new(
                    Box::new(owner) as Box<dyn OwnedScan>,
                    receiver,
                ))
            })
        }
    }

    #[test]
    fn observation_translation_is_canonical_and_bounds_service_data() {
        let public = DiscoveryObservation::new(
            Address::new([2, 0, 0, 0, 0, 1]),
            AddressType::LePublic,
            &[0x55; 40],
        )
        .unwrap();
        let random = DiscoveryObservation::new(
            Address::new([2, 0, 0, 0, 0, 2]),
            AddressType::LeRandom,
            &[0x66; 40],
        )
        .unwrap();
        assert_eq!(public.locator().address_type(), AddressType::LePublic);
        assert_eq!(random.locator().address_type(), AddressType::LeRandom);
        assert_eq!(public.record(), &[0x55; 40]);
        assert_eq!(
            DiscoveryObservation::new(Address::new([1; 6]), AddressType::BrEdr, &[0; 40])
                .unwrap_err(),
            DiscoveryObservationError::NonLeLocator
        );

        let oversized = DiscoveryObservation::new(
            Address::new([2, 0, 0, 0, 0, 3]),
            AddressType::LeRandom,
            &[0x77; 41],
        )
        .unwrap();
        assert!(oversized.record().is_empty());
    }

    #[test]
    fn discovery_snapshot_uses_current_le_identity_and_bounded_roster_data() {
        let address = Address::new([2, 0, 0, 0, 0, 9]);
        let exact = observation_from_snapshot(
            address,
            DeviceSnapshot {
                address_type: AddressType::LeRandom,
                roster_data: RosterData::Exact([0x55; ASTER_ROSTER_BEACON_V1_BYTES]),
            },
        )
        .unwrap();
        assert_eq!(exact.locator().address(), address);
        assert_eq!(exact.locator().address_type(), AddressType::LeRandom);
        assert_eq!(exact.record(), &[0x55; ASTER_ROSTER_BEACON_V1_BYTES]);

        let wrong_length = observation_from_snapshot(
            address,
            DeviceSnapshot {
                address_type: AddressType::LePublic,
                roster_data: RosterData::WrongLength,
            },
        )
        .unwrap();
        assert!(wrong_length.record().is_empty());

        assert!(
            observation_from_snapshot(
                address,
                DeviceSnapshot {
                    address_type: AddressType::LePublic,
                    roster_data: RosterData::Absent,
                },
            )
            .is_none()
        );
        assert!(
            observation_from_snapshot(
                address,
                DeviceSnapshot {
                    address_type: AddressType::BrEdr,
                    roster_data: RosterData::Exact([0x55; ASTER_ROSTER_BEACON_V1_BYTES]),
                },
            )
            .is_none()
        );
    }

    #[test]
    fn discovery_errors_preserve_operational_categories() {
        assert_eq!(
            map_discovery_error(BluezError::Rejected),
            DriverError::new(
                DriverErrorKind::Unavailable,
                "BlueZ discovery operation failed"
            )
        );
        assert_eq!(
            map_discovery_error(BluezError::InvalidData),
            DriverError::new(
                DriverErrorKind::Transport,
                "BlueZ discovery operation failed"
            )
        );
        assert!(map_discovery_error(BluezError::CleanupUnconfirmed).cleanup_unconfirmed());
    }

    #[test]
    fn advertisement_registration_errors_preserve_operational_categories() {
        assert_eq!(
            map_advertisement_error(BluezError::Rejected),
            DriverError::new(
                DriverErrorKind::Unavailable,
                "BlueZ advertisement operation failed"
            )
        );
        assert_eq!(
            map_advertisement_error(BluezError::InvalidData),
            DriverError::new(
                DriverErrorKind::Transport,
                "BlueZ advertisement operation failed"
            )
        );
        assert!(map_advertisement_error(BluezError::CleanupUnconfirmed).cleanup_unconfirmed());
    }

    struct BlockingAdvertisementBackend {
        release_calls: Arc<AtomicUsize>,
        release_completed: Arc<Notify>,
    }

    struct TerminatingAdvertisementBackend {
        release_started: Arc<Notify>,
        terminated: Arc<Notify>,
    }

    struct RetainedAdvertisementBackend {
        release_started: Arc<Notify>,
        release_allowed: Arc<Notify>,
        release_completed: Arc<Notify>,
        removed: Option<(Arc<Notify>, Arc<Notify>)>,
    }

    impl AdvertisementBackend for TerminatingAdvertisementBackend {
        fn release(&mut self) -> PlatformFuture<'_, ()> {
            Box::pin(async {
                self.release_started.notify_one();
                pending().await
            })
        }

        fn terminated(&self) -> AdvertisementTerminationFuture {
            let terminated = self.terminated.clone();
            Box::pin(async move {
                terminated.notified().await;
                AdvertisementTermination::OwnerLost
            })
        }
    }

    impl AdvertisementBackend for BlockingAdvertisementBackend {
        fn release(&mut self) -> PlatformFuture<'_, ()> {
            Box::pin(async {
                self.release_calls.fetch_add(1, Ordering::AcqRel);
                self.release_completed.notified().await;
                Ok(())
            })
        }

        fn terminated(&self) -> AdvertisementTerminationFuture {
            Box::pin(pending())
        }
    }

    impl AdvertisementBackend for RetainedAdvertisementBackend {
        fn release(&mut self) -> PlatformFuture<'_, ()> {
            Box::pin(async {
                self.release_started.notify_one();
                self.release_allowed.notified().await;
                self.release_completed.notify_one();
                Ok(())
            })
        }

        fn terminated(&self) -> AdvertisementTerminationFuture {
            let removed = self.removed.clone();
            Box::pin(async move {
                match removed {
                    Some((removed, observed)) => {
                        removed.notified().await;
                        observed.notify_one();
                        AdvertisementTermination::Released
                    }
                    None => pending().await,
                }
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn advertisement_owner_completes_local_release_after_waiter_deadline() {
        let release_calls = Arc::new(AtomicUsize::new(0));
        let release_completed = Arc::new(Notify::new());
        let mut owner = spawn_advertisement_owner(BlockingAdvertisementBackend {
            release_calls: release_calls.clone(),
            release_completed: release_completed.clone(),
        });

        let result = tokio::time::timeout(Duration::from_secs(5), owner.release()).await;
        assert!(result.is_err());
        assert_eq!(release_calls.load(Ordering::Acquire), 1);

        release_completed.notify_one();
        owner.terminated().await;
        assert_eq!(release_calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn advertisement_owner_observes_termination_while_release_is_blocked() {
        let release_started = Arc::new(Notify::new());
        let terminated = Arc::new(Notify::new());
        let mut owner = spawn_advertisement_owner(TerminatingAdvertisementBackend {
            release_started: release_started.clone(),
            terminated: terminated.clone(),
        });
        let release = tokio::spawn(async move {
            release_started.notified().await;
            terminated.notify_one();
        });

        let error = owner.release().await.unwrap_err();
        assert_eq!(error.kind(), DriverErrorKind::Transport);
        release.await.unwrap();
        owner.terminated().await;
    }

    #[tokio::test]
    async fn advertisement_owner_retains_cleanup_after_handle_drop() {
        let release_started = Arc::new(Notify::new());
        let release_allowed = Arc::new(Notify::new());
        let release_completed = Arc::new(Notify::new());
        let owner = spawn_advertisement_owner(RetainedAdvertisementBackend {
            release_started: release_started.clone(),
            release_allowed: release_allowed.clone(),
            release_completed: release_completed.clone(),
            removed: None,
        });

        drop(owner);
        tokio::time::timeout(Duration::from_secs(1), release_started.notified())
            .await
            .unwrap();
        release_allowed.notify_one();
        tokio::time::timeout(Duration::from_secs(1), release_completed.notified())
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn release_callback_does_not_cancel_the_unregister_reply() {
        let release_started = Arc::new(Notify::new());
        let release_allowed = Arc::new(Notify::new());
        let removed = Arc::new(Notify::new());
        let observed = Arc::new(Notify::new());
        let mut owner = spawn_advertisement_owner(RetainedAdvertisementBackend {
            release_started: release_started.clone(),
            release_allowed: release_allowed.clone(),
            release_completed: Arc::new(Notify::new()),
            removed: Some((removed.clone(), observed.clone())),
        });
        let mut ceased = owner.terminated();
        let release = tokio::spawn(async move { owner.release().await });
        release_started.notified().await;
        removed.notify_one();
        observed.notified().await;
        assert!(futures::poll!(&mut ceased).is_pending());
        release_allowed.notify_one();
        assert_eq!(release.await.unwrap(), Ok(()));
    }

    #[tokio::test]
    async fn unsolicited_release_needs_no_unregister_request() {
        let release_started = Arc::new(Notify::new());
        let removed = Arc::new(Notify::new());
        let mut owner = spawn_advertisement_owner(RetainedAdvertisementBackend {
            release_started: release_started.clone(),
            release_allowed: Arc::new(Notify::new()),
            release_completed: Arc::new(Notify::new()),
            removed: Some((removed.clone(), Arc::new(Notify::new()))),
        });
        removed.notify_one();
        timeout(Duration::from_secs(1), owner.terminated())
            .await
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(1), owner.release())
                .await
                .unwrap(),
            Ok(())
        );
        let started = release_started.notified();
        tokio::pin!(started);
        assert!(futures::poll!(&mut started).is_pending());
    }

    #[tokio::test]
    async fn bluez_owner_loss_ends_local_waiters() {
        let (owner_loss, receiver) = BluezOwnerLoss::channel();
        let waiter = tokio::spawn(wait_for_owner_loss(receiver));

        owner_loss.force();

        waiter.await.unwrap();
    }

    struct QueuedScanBackend {
        events: VecDeque<ScanBackendEvent>,
        stop_calls: Arc<AtomicUsize>,
    }

    struct TerminatingScanBackend {
        stop_started: Arc<Notify>,
        terminated: Arc<Notify>,
    }

    struct RetainedScanBackend {
        stop_started: Arc<Notify>,
        stop_allowed: Arc<Notify>,
        stop_completed: Arc<Notify>,
        overflowed: Arc<AtomicBool>,
    }

    struct BlockingDrainScanBackend {
        stop_started: Arc<Notify>,
        stop_allowed: Arc<Notify>,
    }

    struct InitialCapacityScanBackend {
        stop_calls: Arc<AtomicUsize>,
    }

    struct GatedInitializationBackend {
        initialization_started: Arc<Notify>,
        initialization_allowed: Arc<Notify>,
    }

    impl ScanBackend for GatedInitializationBackend {
        fn initialize(&mut self) -> ScanInitializationFuture<'_> {
            Box::pin(async {
                self.initialization_started.notify_one();
                self.initialization_allowed.notified().await;
                Ok(())
            })
        }

        fn stop(&mut self) -> PlatformFuture<'_, ()> {
            Box::pin(async { Ok(()) })
        }

        fn terminated(&self) -> TerminationFuture<'static> {
            Box::pin(pending())
        }

        fn next_event(&mut self) -> ScanEventFuture<'_> {
            Box::pin(pending())
        }
    }

    impl ScanBackend for BlockingDrainScanBackend {
        fn initialize(&mut self) -> ScanInitializationFuture<'_> {
            Box::pin(async { Err(ScanInitializationError::CapacityExceeded) })
        }

        fn stop(&mut self) -> PlatformFuture<'_, ()> {
            Box::pin(async {
                self.stop_started.notify_one();
                self.stop_allowed.notified().await;
                Ok(())
            })
        }

        fn terminated(&self) -> TerminationFuture<'static> {
            Box::pin(pending())
        }

        fn next_event(&mut self) -> ScanEventFuture<'_> {
            Box::pin(pending())
        }
    }

    impl ScanBackend for InitialCapacityScanBackend {
        fn initialize(&mut self) -> ScanInitializationFuture<'_> {
            Box::pin(async { Err(ScanInitializationError::CapacityExceeded) })
        }

        fn stop(&mut self) -> PlatformFuture<'_, ()> {
            Box::pin(async {
                self.stop_calls.fetch_add(1, Ordering::AcqRel);
                Ok(())
            })
        }

        fn terminated(&self) -> TerminationFuture<'static> {
            Box::pin(pending())
        }

        fn next_event(&mut self) -> ScanEventFuture<'_> {
            Box::pin(pending())
        }
    }

    impl ScanBackend for TerminatingScanBackend {
        fn stop(&mut self) -> PlatformFuture<'_, ()> {
            Box::pin(async {
                self.stop_started.notify_one();
                pending().await
            })
        }

        fn terminated(&self) -> TerminationFuture<'static> {
            let terminated = self.terminated.clone();
            Box::pin(async move { terminated.notified().await })
        }

        fn next_event(&mut self) -> ScanEventFuture<'_> {
            Box::pin(pending())
        }
    }

    impl ScanBackend for RetainedScanBackend {
        fn signal_overflowed(&self) -> bool {
            self.overflowed.load(Ordering::Acquire)
        }

        fn stop(&mut self) -> PlatformFuture<'_, ()> {
            Box::pin(async {
                self.stop_started.notify_one();
                self.stop_allowed.notified().await;
                self.stop_completed.notify_one();
                Ok(())
            })
        }

        fn terminated(&self) -> TerminationFuture<'static> {
            Box::pin(pending())
        }

        fn next_event(&mut self) -> ScanEventFuture<'_> {
            Box::pin(pending())
        }
    }

    impl ScanBackend for QueuedScanBackend {
        fn stop(&mut self) -> PlatformFuture<'_, ()> {
            Box::pin(async {
                self.stop_calls.fetch_add(1, Ordering::AcqRel);
                Ok(())
            })
        }

        fn terminated(&self) -> TerminationFuture<'static> {
            Box::pin(pending())
        }

        fn next_event(&mut self) -> ScanEventFuture<'_> {
            match self.events.pop_front() {
                Some(event) => Box::pin(async move { event }),
                None => Box::pin(pending()),
            }
        }
    }

    #[tokio::test]
    async fn scan_queue_overflow_stops_the_owned_window_without_dropping_and_continuing() {
        let stop_calls = Arc::new(AtomicUsize::new(0));
        let events = (0..=DISCOVERY_OBSERVATION_QUEUE_CAPACITY)
            .map(|index| {
                ScanBackendEvent::Observation(
                    DiscoveryObservation::new(
                        Address::new([2, 0, 0, 0, 0, index as u8]),
                        AddressType::LeRandom,
                        &[index as u8; ASTER_ROSTER_BEACON_V1_BYTES],
                    )
                    .unwrap(),
                )
            })
            .collect();
        let started = spawn_scan_owner(QueuedScanBackend {
            events,
            stop_calls: stop_calls.clone(),
        });
        let (owner, mut observations) = started.into_parts();

        assert_eq!(owner.termination().await, ScanTermination::CapacityExceeded);
        assert_eq!(stop_calls.load(Ordering::Acquire), 1);
        let mut count = 0;
        while observations.try_recv().is_ok() {
            count += 1;
        }
        assert_eq!(count, DISCOVERY_OBSERVATION_QUEUE_CAPACITY);
    }

    #[tokio::test]
    async fn initial_device_capacity_stops_and_reports_bounded_idle_reason() {
        let stop_calls = Arc::new(AtomicUsize::new(0));
        let started = spawn_scan_owner(InitialCapacityScanBackend {
            stop_calls: stop_calls.clone(),
        });
        let (owner, _observations) = started.into_parts();

        assert_eq!(owner.termination().await, ScanTermination::CapacityExceeded);
        assert_eq!(stop_calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_scan_drain_reports_uncertainty_at_the_owner_deadline() {
        let stop_started = Arc::new(Notify::new());
        let stop_allowed = Arc::new(Notify::new());
        let started = spawn_scan_owner(BlockingDrainScanBackend {
            stop_started: stop_started.clone(),
            stop_allowed: stop_allowed.clone(),
        });
        let (owner, _observations) = started.into_parts();
        let termination = tokio::spawn(async move { owner.termination().await });

        stop_started.notified().await;
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert!(termination.is_finished());

        assert_eq!(termination.await.unwrap(), ScanTermination::Unexpected);
        stop_allowed.notify_one();
    }

    #[tokio::test]
    async fn scan_start_waits_for_initial_snapshot_readiness() {
        let initialization_started = Arc::new(Notify::new());
        let initialization_allowed = Arc::new(Notify::new());
        let mut started = spawn_scan_owner(GatedInitializationBackend {
            initialization_started: initialization_started.clone(),
            initialization_allowed: initialization_allowed.clone(),
        });
        let task = tokio::spawn(async move { started.wait_until_ready().await });

        initialization_started.notified().await;
        assert!(!task.is_finished());
        initialization_allowed.notify_one();

        assert_eq!(task.await.unwrap(), Ok(()));
    }

    #[tokio::test]
    async fn scan_owner_observes_termination_while_stop_is_blocked() {
        let stop_started = Arc::new(Notify::new());
        let terminated = Arc::new(Notify::new());
        let started = spawn_scan_owner(TerminatingScanBackend {
            stop_started: stop_started.clone(),
            terminated: terminated.clone(),
        });
        let (mut owner, _observations) = started.into_parts();
        let release = tokio::spawn(async move {
            stop_started.notified().await;
            terminated.notify_one();
        });

        let error = owner.stop().await.unwrap_err();
        assert_eq!(error.kind(), DriverErrorKind::Transport);
        release.await.unwrap();
        assert_eq!(owner.termination().await, ScanTermination::Unexpected);
    }

    #[tokio::test]
    async fn scan_owner_retains_stop_after_handle_drop() {
        let stop_started = Arc::new(Notify::new());
        let stop_allowed = Arc::new(Notify::new());
        let stop_completed = Arc::new(Notify::new());
        let started = spawn_scan_owner(RetainedScanBackend {
            stop_started: stop_started.clone(),
            stop_allowed: stop_allowed.clone(),
            stop_completed: stop_completed.clone(),
            overflowed: Arc::new(AtomicBool::new(false)),
        });
        let (owner, _observations) = started.into_parts();

        drop(owner);
        tokio::time::timeout(Duration::from_secs(1), stop_started.notified())
            .await
            .unwrap();
        stop_allowed.notify_one();
        tokio::time::timeout(Duration::from_secs(1), stop_completed.notified())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn scan_owner_retains_stop_after_waiter_cancellation() {
        let stop_started = Arc::new(Notify::new());
        let stop_allowed = Arc::new(Notify::new());
        let stop_completed = Arc::new(Notify::new());
        let started = spawn_scan_owner(RetainedScanBackend {
            stop_started: stop_started.clone(),
            stop_allowed: stop_allowed.clone(),
            stop_completed: stop_completed.clone(),
            overflowed: Arc::new(AtomicBool::new(false)),
        });
        let (mut owner, _observations) = started.into_parts();

        {
            let stop = owner.stop();
            tokio::pin!(stop);
            tokio::time::timeout(Duration::from_secs(1), async {
                tokio::select! {
                    () = stop_started.notified() => {}
                    result = stop.as_mut() => panic!("stop completed before acknowledgement: {result:?}"),
                }
            })
            .await
            .unwrap();
        }
        stop_allowed.notify_one();
        tokio::time::timeout(Duration::from_secs(1), stop_completed.notified())
            .await
            .unwrap();
        assert_eq!(owner.termination().await, ScanTermination::Requested);
    }

    #[tokio::test(start_paused = true)]
    async fn scan_stop_acknowledgement_does_not_hide_an_ingress_gap() {
        let stop_started = Arc::new(Notify::new());
        let stop_allowed = Arc::new(Notify::new());
        let overflowed = Arc::new(AtomicBool::new(false));
        let scan = spawn_scan_owner(RetainedScanBackend {
            stop_started: stop_started.clone(),
            stop_allowed: stop_allowed.clone(),
            stop_completed: Arc::new(Notify::new()),
            overflowed: overflowed.clone(),
        });
        let (mut owner, _observations) = scan.into_parts();
        let end = owner.termination();
        let stop = tokio::spawn(async move { owner.stop().await });
        stop_started.notified().await;
        overflowed.store(true, Ordering::Release);
        stop_allowed.notify_one();
        assert!(stop.await.unwrap().unwrap_err().signal_overflowed());
        assert_eq!(end.await, ScanTermination::SignalOverflow);
    }

    #[tokio::test]
    async fn daemon_stopped_scan_ends_without_a_redundant_stop_request() {
        let stop_calls = Arc::new(AtomicUsize::new(0));
        let scan = spawn_scan_owner(QueuedScanBackend {
            events: VecDeque::from([ScanBackendEvent::DaemonStopped]),
            stop_calls: stop_calls.clone(),
        });
        let (mut owner, _observations) = scan.into_parts();
        assert_eq!(owner.termination().await, ScanTermination::DaemonStopped);
        assert_eq!(owner.stop().await, Ok(()));
        assert_eq!(stop_calls.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn fake_platform_preserves_exact_advertisement_queue_and_owned_release() {
        let platform = FakePlatform {
            advertisement: Mutex::new(None),
            sender: Mutex::new(None),
            advertisement_released: Arc::new(AtomicBool::new(false)),
            advertisement_terminated: Arc::new(Notify::new()),
            scan_stopped: Arc::new(AtomicBool::new(false)),
            scan_terminated: Arc::new(Notify::new()),
        };
        let record = [0x55; 40];
        let advertisement = RosterAdvertisement::new(record);
        let mut owned_advertisement = platform
            .start_advertisement(config().controller(), advertisement)
            .await
            .unwrap();
        assert_eq!(
            platform
                .advertisement
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .service_uuid(),
            ASTER_ROSTER_SERVICE_UUID
        );
        assert_eq!(
            platform
                .advertisement
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .record(),
            &record
        );
        let debug = format!("{advertisement:?}");
        assert_eq!(debug, "RosterAdvertisement([REDACTED])");
        assert!(!debug.contains("55"));
        platform.advertisement_terminated.notify_one();
        owned_advertisement.terminated().await;
        owned_advertisement.release().await.unwrap();
        assert!(platform.advertisement_released.load(Ordering::Acquire));

        let started_scan = platform.start_scan(config().controller()).await.unwrap();
        let (mut owned_scan, _receiver) = started_scan.into_parts();
        let sender = platform.sender.lock().unwrap().take().unwrap();
        for index in 0..DISCOVERY_OBSERVATION_QUEUE_CAPACITY {
            sender
                .try_send(
                    DiscoveryObservation::new(
                        Address::new([2, 0, 0, 0, 0, index as u8]),
                        AddressType::LeRandom,
                        &[index as u8; 40],
                    )
                    .unwrap(),
                )
                .unwrap();
        }
        assert!(matches!(
            sender.try_send(
                DiscoveryObservation::new(
                    Address::new([2, 0, 0, 0, 0, 99]),
                    AddressType::LeRandom,
                    &[0x99; 40],
                )
                .unwrap()
            ),
            Err(mpsc::error::TrySendError::Full(_))
        ));
        platform.scan_terminated.notify_one();
        assert_eq!(owned_scan.termination().await, ScanTermination::Unexpected);
        owned_scan.stop().await.unwrap();
        assert!(platform.scan_stopped.load(Ordering::Acquire));
    }
}
