use crate::{
    ASTER_ROSTER_BEACON_V1_BYTES, ASTER_ROSTER_SERVICE_UUID, CanonicalLocator, DriverError,
    DriverErrorKind, ValidatedControllerConfig,
    bluez::{
        AdvertisementSpec, BluezAdvertisement, BluezClient, BluezDiscovery, BluezError,
        DeviceSnapshot, DiscoverySignal, DiscoveryTermination, RosterData,
    },
};
use bluer::Address;
#[cfg(test)]
use bluer::AddressType;
use std::{collections::VecDeque, fmt, future::Future, pin::Pin, time::Duration};
use tokio::sync::{mpsc, oneshot, watch};

pub(crate) const DISCOVERY_OBSERVATION_QUEUE_CAPACITY: usize = 64;
const BACKEND_DRAIN_DEADLINE: Duration = Duration::from_secs(5);

pub(crate) type PlatformFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, DriverError>> + Send + 'a>>;
pub(crate) type TerminationFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
pub(crate) type ScanTerminationFuture<'a> =
    Pin<Box<dyn Future<Output = ScanTermination> + Send + 'a>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ScanTermination {
    Requested,
    CapacityExceeded,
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
    fn terminated(&self) -> TerminationFuture<'static>;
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

    fn terminated(&self) -> TerminationFuture<'static> {
        let termination = self.advertisement.termination();
        let Some(forced_loss) = self.forced_loss.clone() else {
            return Box::pin(async move {
                let _ = termination.await;
            });
        };
        let forced_termination = wait_for_owner_loss(forced_loss);
        Box::pin(async move {
            tokio::select! {
                _ = termination => {}
                _ = forced_termination => {}
            }
        })
    }
}

fn map_advertisement_error(error: BluezError) -> DriverError {
    let kind = match error {
        BluezError::Unavailable
        | BluezError::Absent
        | BluezError::Unauthorized
        | BluezError::Rejected
        | BluezError::Unsupported
        | BluezError::CapacityExceeded => DriverErrorKind::Unavailable,
        BluezError::InvalidData => DriverErrorKind::Transport,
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
    Unexpected,
}

fn completed_advertisement_release(ceased: Option<AdvertisementCeased>) -> Result<(), DriverError> {
    match ceased {
        Some(AdvertisementCeased::Requested) => Ok(()),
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
        Terminated,
    }
    let event = tokio::select! {
        command = commands.recv() => OwnerEvent::Command(command),
        () = terminated.as_mut() => OwnerEvent::Terminated,
    };
    let outcome = match event {
        OwnerEvent::Command(Some(AdvertisementCommand::Release(reply))) => {
            let mut release = backend.release();
            tokio::select! {
                result = release.as_mut() => match result {
                    Ok(()) => {
                        let _ = reply.send(Ok(()));
                        AdvertisementCeased::Requested
                    }
                    Err(error) => {
                        let _ = reply.send(Err(error));
                        AdvertisementCeased::Unexpected
                    }
                },
                () = terminated.as_mut() => {
                    let _ = reply.send(Err(owner_lost()));
                    AdvertisementCeased::Unexpected
                }
            }
        }
        OwnerEvent::Command(None) => {
            let mut release = backend.release();
            tokio::select! {
                result = release.as_mut() => match result {
                    Ok(()) => AdvertisementCeased::Requested,
                    Err(_) => AdvertisementCeased::Unexpected,
                },
                () = terminated.as_mut() => AdvertisementCeased::Unexpected,
            }
        }
        OwnerEvent::Terminated => AdvertisementCeased::Unexpected,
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
    CapacityExceeded,
    NeedsDrain,
    Terminated,
}

type ScanEventFuture<'a> = Pin<Box<dyn Future<Output = ScanBackendEvent> + Send + 'a>>;

trait ScanBackend: Send + 'static {
    fn stop(&mut self) -> PlatformFuture<'_, ()>;
    fn terminated(&self) -> TerminationFuture<'static>;
    fn next_event(&mut self) -> ScanEventFuture<'_>;
    fn force_owner_loss(&self) {}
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
        Some(ScanTermination::Requested) => Ok(()),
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
    tokio::spawn(run_scan_owner(backend, receiver, observations, termination));
    StartedScan::new(
        Box::new(ScanOwner {
            commands,
            termination: termination_receiver,
        }),
        observation_receiver,
    )
}

async fn run_scan_owner<B>(
    mut backend: B,
    mut commands: mpsc::Receiver<ScanCommand>,
    observations: mpsc::Sender<DiscoveryObservation>,
    termination: watch::Sender<Option<ScanTermination>>,
) where
    B: ScanBackend,
{
    let mut terminated = backend.terminated();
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
                let mut stop = backend.stop();
                tokio::select! {
                    result = stop.as_mut() => match result {
                        Ok(()) => {
                            let _ = reply.send(Ok(()));
                            break ScanTermination::Requested;
                        }
                        Err(error) => {
                            let _ = reply.send(Err(error));
                            break ScanTermination::Unexpected;
                        }
                    },
                    () = terminated.as_mut() => {
                        let _ = reply.send(Err(scan_owner_lost()));
                        break ScanTermination::Unexpected;
                    }
                }
            }
            OwnerEvent::Command(None) => {
                break if drain_scan_backend(&mut backend).await {
                    ScanTermination::Requested
                } else {
                    ScanTermination::Unexpected
                };
            }
            OwnerEvent::Backend(ScanBackendEvent::Observation(observation)) => {
                match observations.try_send(observation) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        break if drain_scan_backend(&mut backend).await {
                            ScanTermination::CapacityExceeded
                        } else {
                            ScanTermination::Unexpected
                        };
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        break if drain_scan_backend(&mut backend).await {
                            ScanTermination::Requested
                        } else {
                            ScanTermination::Unexpected
                        };
                    }
                }
            }
            OwnerEvent::Backend(ScanBackendEvent::CapacityExceeded) => {
                break if drain_scan_backend(&mut backend).await {
                    ScanTermination::CapacityExceeded
                } else {
                    ScanTermination::Unexpected
                };
            }
            OwnerEvent::Backend(ScanBackendEvent::NeedsDrain) => {
                drain_scan_backend(&mut backend).await;
                break ScanTermination::Unexpected;
            }
            OwnerEvent::Backend(ScanBackendEvent::Terminated) => {
                break ScanTermination::Unexpected;
            }
            OwnerEvent::Terminated => break ScanTermination::Unexpected,
        }
    };
    termination.send_replace(Some(reason));
}

async fn drain_scan_backend(backend: &mut dyn ScanBackend) -> bool {
    let result = {
        let mut terminated = backend.terminated();
        let mut stop = backend.stop();
        tokio::time::timeout(BACKEND_DRAIN_DEADLINE, async {
            tokio::select! {
                result = stop.as_mut() => result.is_ok(),
                () = terminated.as_mut() => false,
            }
        })
        .await
    };
    match result {
        Ok(acknowledged) => acknowledged,
        Err(_) => {
            backend.force_owner_loss();
            false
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
    initial_devices: VecDeque<Address>,
    initial_capacity_exceeded: bool,
    forced_loss: watch::Receiver<bool>,
}

impl BluezScanBackend {
    async fn start(
        client: BluezClient,
        adapter: &str,
        forced_loss: watch::Receiver<bool>,
    ) -> Result<Self, DriverError> {
        let mut discovery = BluezDiscovery::start(client, adapter, ASTER_ROSTER_SERVICE_UUID)
            .await
            .map_err(map_discovery_error)?;
        let initial_devices = discovery.initial_devices().into();
        let initial_capacity_exceeded = discovery.initial_capacity_exceeded();
        Ok(Self {
            discovery,
            initial_devices,
            initial_capacity_exceeded,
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
        if std::mem::take(&mut self.initial_capacity_exceeded) {
            return ScanBackendEvent::CapacityExceeded;
        }
        while let Some(address) = self.initial_devices.pop_front() {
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
                DiscoverySignal::Removed(_) => {}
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
    fn stop(&mut self) -> PlatformFuture<'_, ()> {
        Box::pin(async { self.discovery.stop().await.map_err(map_discovery_error) })
    }

    fn terminated(&self) -> TerminationFuture<'static> {
        wait_for_owner_loss(self.forced_loss.clone())
    }

    fn next_event(&mut self) -> ScanEventFuture<'_> {
        Box::pin(self.next_bluez_event())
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
    let kind = match error {
        BluezError::Unavailable
        | BluezError::Absent
        | BluezError::Unauthorized
        | BluezError::Rejected
        | BluezError::Unsupported
        | BluezError::CapacityExceeded => DriverErrorKind::Unavailable,
        BluezError::InvalidData => DriverErrorKind::Transport,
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
    pub(crate) async fn open() -> Result<Self, DriverError> {
        let (owner_loss, _) = BluezOwnerLoss::channel();
        Ok(Self { owner_loss })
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
            let mut handle = BluezAdvertisement::register(
                client,
                binding.adapter_name(),
                AdvertisementSpec::Rostered(*advertisement.record()),
            )
            .await
            .map_err(map_advertisement_error)?;
            if let Err(error) = binding.ensure_current() {
                handle.unregister().await.map_err(map_advertisement_error)?;
                return Err(error);
            }
            Ok(
                Box::new(spawn_advertisement_owner(BluezAdvertisementBackend::new(
                    handle,
                    Some(self.owner_loss.subscribe()),
                ))) as Box<dyn OwnedAdvertisement>,
            )
        })
    }

    fn start_scan<'a>(
        &'a self,
        controller: &'a ValidatedControllerConfig,
    ) -> PlatformFuture<'a, StartedScan> {
        Box::pin(async move {
            let binding = controller.operation_binding();
            binding.ensure_current()?;
            let client = BluezClient::open().await.map_err(map_discovery_error)?;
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
            let mut backend = BluezScanBackend::start(
                client,
                binding.adapter_name(),
                self.owner_loss.subscribe(),
            )
            .await?;
            if let Err(error) = binding.ensure_current() {
                backend.stop().await?;
                return Err(error);
            }
            Ok(spawn_scan_owner(backend))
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
}

impl StartedScan {
    pub(crate) const fn new(
        owner: Box<dyn OwnedScan>,
        observations: mpsc::Receiver<DiscoveryObservation>,
    ) -> Self {
        Self {
            owner,
            observations,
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
                connected: false,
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
                connected: false,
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
                    connected: false,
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
                    connected: false,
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
    }

    impl AdvertisementBackend for TerminatingAdvertisementBackend {
        fn release(&mut self) -> PlatformFuture<'_, ()> {
            Box::pin(async {
                self.release_started.notify_one();
                pending().await
            })
        }

        fn terminated(&self) -> TerminationFuture<'static> {
            let terminated = self.terminated.clone();
            Box::pin(async move { terminated.notified().await })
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

        fn terminated(&self) -> TerminationFuture<'static> {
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

        fn terminated(&self) -> TerminationFuture<'static> {
            Box::pin(pending())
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
    }

    struct BlockingDrainScanBackend {
        event: Option<ScanBackendEvent>,
        owner_loss_forced: Arc<AtomicBool>,
    }

    impl ScanBackend for BlockingDrainScanBackend {
        fn stop(&mut self) -> PlatformFuture<'_, ()> {
            Box::pin(pending())
        }

        fn terminated(&self) -> TerminationFuture<'static> {
            Box::pin(pending())
        }

        fn next_event(&mut self) -> ScanEventFuture<'_> {
            match self.event.take() {
                Some(event) => Box::pin(async move { event }),
                None => Box::pin(pending()),
            }
        }

        fn force_owner_loss(&self) {
            self.owner_loss_forced.store(true, Ordering::Release);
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
        let started = spawn_scan_owner(QueuedScanBackend {
            events: [ScanBackendEvent::CapacityExceeded].into_iter().collect(),
            stop_calls: stop_calls.clone(),
        });
        let (owner, _observations) = started.into_parts();

        assert_eq!(owner.termination().await, ScanTermination::CapacityExceeded);
        assert_eq!(stop_calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_scan_drain_forces_owner_loss_at_the_platform_deadline() {
        let owner_loss_forced = Arc::new(AtomicBool::new(false));
        let started = spawn_scan_owner(BlockingDrainScanBackend {
            event: Some(ScanBackendEvent::CapacityExceeded),
            owner_loss_forced: owner_loss_forced.clone(),
        });
        let (owner, _observations) = started.into_parts();
        let termination = tokio::spawn(async move { owner.termination().await });

        tokio::time::advance(BACKEND_DRAIN_DEADLINE).await;

        assert_eq!(termination.await.unwrap(), ScanTermination::Unexpected);
        assert!(owner_loss_forced.load(Ordering::Acquire));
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
