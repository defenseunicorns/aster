#[cfg(test)]
use super::map_bluer_error;
use super::map_io_error;
use crate::{
    BTLE_EVENT_MINIMUM_DIRECTIONAL_MTU_BYTES, CanonicalLocator, DriverError, DriverErrorKind,
    OpenCancellation, OpenRequest, ValidatedConfig, ValidatedControllerConfig,
    ValidatedRosteredSupervisorConfig,
    bluez::{BluezClient, BluezError},
    config::{ControllerOperationBinding, RING1_MAXIMUM_DEADLINE},
    configuration,
    controller_probe::ControllerProbeError,
    platform::discovery::{OwnedAdvertisement, start_fixed_advertisement},
    stream::{MtuBoundedStream, MtuProbe, NegotiatedMtu, SocketOpen},
};
use aster_ble_l2cap::BleL2capContact;
use aster_contact::TransientLocator;
use bluer::{
    Address, AddressType,
    l2cap::{PSM_LE_DYN_START, PSM_LE_MAX, Socket, SocketAddr, Stream, StreamListener},
};
use std::{fmt, future::Future, io, pin::Pin, sync::Arc, time::Duration};
use tokio::time::{Instant, sleep, timeout};

const L2CAP_READINESS_POLL_INTERVAL: Duration = Duration::from_millis(1);
const FIXED_ADVERTISEMENT_CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded asynchronous socket-open result.
pub type OpenFuture<'a> =
    Pin<Box<dyn Future<Output = Result<SocketOpen, DriverError>> + Send + 'a>>;

/// Injected Linux socket boundary used by deterministic tests and the system BlueZ adapter.
pub trait SocketFactory: Send + Sync {
    /// Opens one stream for the already-validated exact request.
    fn open(&self, request: OpenRequest) -> OpenFuture<'_>;

    /// Opens one stream under the caller's cancellation and deadline bounds.
    fn open_bounded<'a>(
        &'a self,
        request: OpenRequest,
        cancellation: &'a OpenCancellation,
        open_timeout: Duration,
    ) -> OpenFuture<'a> {
        Box::pin(async move {
            finish_platform_open(self.open(request), cancellation, open_timeout).await
        })
    }
}

pub(crate) type RosteredBindFuture<'a, L> =
    Pin<Box<dyn Future<Output = Result<BoundRosteredListener<L>, DriverError>> + Send + 'a>>;
pub(crate) type RosteredAcceptFuture<'a> = Pin<
    Box<dyn Future<Output = Result<(AcceptedSocket, CanonicalLocator), DriverError>> + Send + 'a>,
>;

pub(crate) struct AcceptedSocket {
    readiness: OpenFuture<'static>,
}

impl AcceptedSocket {
    fn from_bluez(stream: Stream) -> Self {
        Self {
            readiness: Box::pin(async move {
                wait_for_l2cap_readiness(|| stream.as_ref().send_mtu()).await?;
                Ok(SocketOpen::from_bluez(stream))
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn ready(socket: SocketOpen) -> Self {
        Self {
            readiness: Box::pin(async move { Ok(socket) }),
        }
    }

    pub(crate) async fn finish(
        self,
        readiness_timeout: Duration,
    ) -> Result<SocketOpen, DriverError> {
        match timeout(readiness_timeout, self.readiness).await {
            Ok(result) => result,
            Err(_) => Err(DriverError::new(
                DriverErrorKind::PeerRejected,
                "accepted LE L2CAP socket did not become ready within its admission bound",
            )),
        }
    }
}

pub(crate) trait RosteredSocketFactory: Send + Sync {
    type Listener: Send + Sync + 'static;

    fn bind_dynamic_listener<'a>(
        &'a self,
        controller: &'a ValidatedControllerConfig,
    ) -> RosteredBindFuture<'a, Self::Listener>;

    fn connect<'a>(
        &'a self,
        controller: &'a ValidatedControllerConfig,
        locator: CanonicalLocator,
        advertised_psm: u16,
    ) -> OpenFuture<'a>;

    fn accept<'a>(&'a self, listener: &'a Self::Listener) -> RosteredAcceptFuture<'a>;
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BluezRosteredSocketFactory;

impl RosteredSocketFactory for BluezRosteredSocketFactory {
    type Listener = BluezRosteredListener;

    fn bind_dynamic_listener<'a>(
        &'a self,
        controller: &'a ValidatedControllerConfig,
    ) -> RosteredBindFuture<'a, Self::Listener> {
        Box::pin(async move {
            controller.ensure_current()?;
            let binding = controller.operation_binding();
            let client = BluezClient::open().await.map_err(map_bluez_control_error)?;
            let local = rostered_local_address(controller);
            let socket = Socket::<Stream>::new_stream().map_err(map_io_error)?;
            final_controller_io(
                &binding,
                || async { verify_adapter(&client, binding.adapter_name(), local).await },
                || async { socket.bind(local).map_err(map_io_error) },
            )
            .await?;
            let allocated_psm = socket.local_addr().map_err(map_io_error)?.psm;
            let listener = final_controller_io(
                &binding,
                || async { verify_adapter(&client, binding.adapter_name(), local).await },
                || async { socket.listen(1).map_err(map_io_error) },
            )
            .await?;
            BoundRosteredListener::new(
                BluezRosteredListener {
                    listener,
                    controller: controller.operation_binding(),
                },
                allocated_psm,
            )
        })
    }

    fn connect<'a>(
        &'a self,
        controller: &'a ValidatedControllerConfig,
        locator: CanonicalLocator,
        advertised_psm: u16,
    ) -> OpenFuture<'a> {
        Box::pin(async move {
            if !(PSM_LE_DYN_START..=PSM_LE_MAX).contains(&advertised_psm) {
                return Err(configuration(
                    "advertised LE PSM is outside the dynamic range",
                ));
            }
            controller.ensure_current()?;
            let binding = controller.operation_binding();
            let client = BluezClient::open().await.map_err(map_bluez_control_error)?;
            let (local, peer) = rostered_socket_addresses(controller, locator, advertised_psm);
            let socket = Socket::<Stream>::new_stream().map_err(map_io_error)?;
            final_controller_io(
                &binding,
                || async { verify_adapter(&client, binding.adapter_name(), local).await },
                || async { socket.bind(local).map_err(map_io_error) },
            )
            .await?;
            let stream = final_controller_io(
                &binding,
                || async { verify_adapter(&client, binding.adapter_name(), local).await },
                || async { socket.connect(peer).await.map_err(map_io_error) },
            )
            .await?;
            wait_for_l2cap_readiness(|| stream.as_ref().send_mtu()).await?;
            Ok(SocketOpen::from_bluez(stream))
        })
    }

    fn accept<'a>(&'a self, listener: &'a Self::Listener) -> RosteredAcceptFuture<'a> {
        Box::pin(async move {
            listener.controller.ensure_current()?;
            let client = BluezClient::open().await.map_err(map_bluez_control_error)?;
            let local = rostered_binding_address(&listener.controller);
            let (stream, peer) = final_controller_io(
                &listener.controller,
                || async {
                    verify_adapter(&client, listener.controller.adapter_name(), local).await
                },
                || async { listener.listener.accept().await.map_err(map_io_error) },
            )
            .await?;
            let locator = CanonicalLocator::new(peer.addr, peer.addr_type).map_err(|_| {
                DriverError::new(
                    DriverErrorKind::Transport,
                    "accepted rostered peer locator is invalid",
                )
            })?;
            Ok((AcceptedSocket::from_bluez(stream), locator))
        })
    }
}

async fn final_controller_io<T, Verify, VerifyFuture, Operation, OperationFuture>(
    controller: &ControllerOperationBinding,
    verify: Verify,
    operation: Operation,
) -> Result<T, DriverError>
where
    Verify: FnOnce() -> VerifyFuture,
    VerifyFuture: Future<Output = Result<(), DriverError>>,
    Operation: FnOnce() -> OperationFuture,
    OperationFuture: Future<Output = Result<T, DriverError>>,
{
    controller.ensure_current()?;
    verify().await?;
    controller.ensure_current()?;
    operation().await
}

pub(crate) struct BluezRosteredListener {
    listener: StreamListener,
    controller: ControllerOperationBinding,
}

fn rostered_socket_addresses(
    controller: &ValidatedControllerConfig,
    locator: CanonicalLocator,
    advertised_psm: u16,
) -> (SocketAddr, SocketAddr) {
    (
        rostered_local_address(controller),
        SocketAddr::new(locator.address(), locator.address_type(), advertised_psm),
    )
}

fn rostered_local_address(controller: &ValidatedControllerConfig) -> SocketAddr {
    SocketAddr::new(
        controller.local_address(),
        controller.local_address_type(),
        0,
    )
}

fn rostered_binding_address(controller: &ControllerOperationBinding) -> SocketAddr {
    SocketAddr::new(
        controller.local_address(),
        controller.local_address_type(),
        0,
    )
}

pub(crate) struct BoundRosteredListener<L> {
    listener: L,
    allocated_psm: u16,
}

impl<L> BoundRosteredListener<L> {
    pub(crate) fn new(listener: L, allocated_psm: u16) -> Result<Self, DriverError> {
        if validate_dynamic_le_psm(allocated_psm).is_err() {
            return Err(configuration(
                "kernel allocated LE PSM is outside the dynamic range",
            ));
        }
        Ok(Self {
            listener,
            allocated_psm,
        })
    }

    pub(crate) const fn allocated_psm(&self) -> u16 {
        self.allocated_psm
    }

    pub(crate) fn into_listener(self) -> L {
        self.listener
    }
}

/// Validates the unprivileged dynamically allocated LE PSM range.
pub(crate) fn validate_dynamic_le_psm(psm: u16) -> Result<(), ()> {
    if (PSM_LE_DYN_START..=PSM_LE_MAX).contains(&psm) {
        Ok(())
    } else {
        Err(())
    }
}

/// Maps a kernel error into the closed passive controller-probe boundary.
pub(crate) fn map_probe_io_error(error: io::Error) -> ControllerProbeError {
    match error.kind() {
        io::ErrorKind::PermissionDenied => ControllerProbeError::PermissionDenied,
        io::ErrorKind::TimedOut => ControllerProbeError::DeadlineExceeded,
        io::ErrorKind::AddrInUse | io::ErrorKind::WouldBlock => {
            ControllerProbeError::ResourceExhausted
        }
        io::ErrorKind::Unsupported => ControllerProbeError::UnsupportedLeCoc,
        io::ErrorKind::AddrNotAvailable
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::NotConnected
        | io::ErrorKind::NotFound => ControllerProbeError::Removed,
        _ => ControllerProbeError::UnknownPlatformError,
    }
}

/// One connected common carrier plus its complete-exchange ceiling.
pub struct OpenedContact {
    contact: Arc<BleL2capContact>,
    maximum_exchange_bytes: usize,
    mtu: MtuProbe,
}

impl fmt::Debug for OpenedContact {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenedContact")
            .field("contact", &"[REDACTED]")
            .field("maximum_exchange_bytes", &self.maximum_exchange_bytes)
            .field("negotiated_mtu", &self.negotiated_mtu())
            .finish()
    }
}

impl OpenedContact {
    /// Borrows the common ordered contact.
    pub fn contact(&self) -> &Arc<BleL2capContact> {
        &self.contact
    }

    /// Converts the driver result into the adapter-neutral runtime contact.
    pub fn into_contact(self) -> Arc<BleL2capContact> {
        self.contact
    }

    /// Maximum total bytes for the complete runtime exchange.
    pub const fn maximum_exchange_bytes(&self) -> usize {
        self.maximum_exchange_bytes
    }

    /// Returns both kernel-reported MTUs once they have been observed.
    ///
    /// Linux may not expose the send MTU immediately after connect. The
    /// measured stream refreshes this value after successful carrier I/O.
    pub fn negotiated_mtu(&self) -> Option<NegotiatedMtu> {
        self.mtu.observation()
    }
}

/// Opens a contact through an injected socket factory under cancellation and deadline.
pub async fn open_contact_with_factory(
    config: &ValidatedConfig,
    factory: &dyn SocketFactory,
    cancellation: &OpenCancellation,
) -> Result<OpenedContact, DriverError> {
    let opened_socket = factory
        .open_bounded(config.open_request(), cancellation, config.open_timeout())
        .await?;
    opened_contact(
        opened_socket,
        config.peer_locator()?,
        config.maximum_frame_bytes(),
        config.maximum_exchange_bytes(),
        config.operation_timeout(),
    )
}

async fn finish_platform_open<T>(
    open: impl Future<Output = Result<T, DriverError>>,
    cancellation: &OpenCancellation,
    open_timeout: Duration,
) -> Result<T, DriverError> {
    tokio::select! {
        biased;
        () = cancellation.cancelled() => {
            Err(DriverError::new(
                DriverErrorKind::Cancelled,
                "platform open was cancelled",
            ))
        }
        result = timeout(open_timeout, open) => match result {
            Ok(result) => result,
            Err(_) => Err(DriverError::new(
                DriverErrorKind::Timeout,
                "platform open exceeded its deadline",
            )),
        }
    }
}

async fn finish_fixed_listener_open<T>(
    open: impl Future<Output = Result<T, DriverError>>,
    advertisement: &mut dyn OwnedAdvertisement,
    cancellation: &OpenCancellation,
    open_timeout: Duration,
) -> Result<T, DriverError> {
    let result = finish_platform_open(open, cancellation, open_timeout).await;
    match timeout(FIXED_ADVERTISEMENT_CLEANUP_TIMEOUT, advertisement.release()).await {
        Ok(Ok(())) => result,
        Ok(Err(_)) => Err(DriverError::platform_cleanup_unconfirmed(
            "fixed listener advertisement cleanup was not confirmed",
        )),
        Err(_) => Err(DriverError::platform_cleanup_unconfirmed(
            "fixed listener advertisement cleanup exceeded its deadline",
        )),
    }
}

async fn finish_fixed_advertisement_registration<F>(
    registration: F,
    cancellation: &OpenCancellation,
    open_timeout: Duration,
) -> Result<Box<dyn OwnedAdvertisement>, DriverError>
where
    F: Future<Output = Result<Box<dyn OwnedAdvertisement>, DriverError>>,
{
    if cancellation.is_cancelled() {
        return Err(DriverError::new(
            DriverErrorKind::Cancelled,
            "platform open was cancelled",
        ));
    }
    tokio::pin!(registration);
    if let Some(result) =
        std::future::poll_fn(|context| match registration.as_mut().poll(context) {
            std::task::Poll::Ready(result) => std::task::Poll::Ready(Some(result)),
            std::task::Poll::Pending => std::task::Poll::Ready(None),
        })
        .await
    {
        return result;
    }
    let interrupted = tokio::select! {
        biased;
        () = cancellation.cancelled() => DriverError::new(
            DriverErrorKind::Cancelled,
            "platform open was cancelled",
        ),
        result = timeout(open_timeout, registration.as_mut()) => match result {
            Ok(result) => return result,
            Err(_) => DriverError::new(
                DriverErrorKind::Timeout,
                "platform open exceeded its deadline",
            ),
        },
    };
    let cleanup = async {
        match registration.await {
            Ok(mut advertisement) => advertisement.release().await,
            Err(error) if error.cleanup_unconfirmed() => Err(error),
            Err(_) => Ok(()),
        }
    };
    match timeout(FIXED_ADVERTISEMENT_CLEANUP_TIMEOUT, cleanup).await {
        Ok(Ok(())) => Err(interrupted),
        Ok(Err(_)) => Err(DriverError::platform_cleanup_unconfirmed(
            "fixed advertisement registration cleanup was not confirmed",
        )),
        Err(_) => Err(DriverError::platform_cleanup_unconfirmed(
            "fixed advertisement registration did not settle",
        )),
    }
}

pub(crate) fn opened_rostered_contact(
    config: &ValidatedRosteredSupervisorConfig,
    locator: CanonicalLocator,
    opened_socket: SocketOpen,
) -> Result<OpenedContact, DriverError> {
    let peer_locator = TransientLocator::new(
        format!("btle:{}:{}", locator.address(), locator.address_type()).into_bytes(),
    )
    .map_err(|_| configuration("peer locator is outside its carrier bound"))?;
    opened_contact(
        opened_socket,
        peer_locator,
        config.maximum_frame_bytes(),
        config.maximum_exchange_bytes(),
        config.operation_timeout(),
    )
}

fn opened_contact(
    opened_socket: SocketOpen,
    peer_locator: TransientLocator,
    maximum_frame_bytes: usize,
    maximum_exchange_bytes: usize,
    operation_timeout: Duration,
) -> Result<OpenedContact, DriverError> {
    let SocketOpen { stream, mtu } = opened_socket;
    let negotiated_mtu = mtu.observation().ok_or_else(|| {
        DriverError::new(
            DriverErrorKind::Transport,
            "negotiated LE L2CAP MTU was unavailable after socket readiness",
        )
    })?;
    if negotiated_mtu.send_bytes() < BTLE_EVENT_MINIMUM_DIRECTIONAL_MTU_BYTES {
        return Err(DriverError::new(
            DriverErrorKind::PeerRejected,
            "peer receive MTU is below the Event contact minimum",
        ));
    }
    if negotiated_mtu.receive_bytes() < BTLE_EVENT_MINIMUM_DIRECTIONAL_MTU_BYTES {
        return Err(DriverError::new(
            DriverErrorKind::Transport,
            "local receive MTU is below the Event contact minimum",
        ));
    }
    let stream = Box::new(MtuBoundedStream {
        stream,
        mtu: mtu.clone(),
        maximum_write_bytes: usize::MAX,
        largest_successful_write_bytes: 0,
    });
    let contact =
        BleL2capContact::new(stream, peer_locator, maximum_frame_bytes, operation_timeout)
            .map_err(|_| configuration("validated carrier contact bounds were rejected"))?;
    Ok(OpenedContact {
        contact: Arc::new(contact),
        maximum_exchange_bytes,
        mtu,
    })
}

/// BlueZ and kernel L2CAP socket implementation.
#[derive(Clone, Copy, Debug, Default)]
pub struct BluezSocketFactory;

impl SocketFactory for BluezSocketFactory {
    fn open(&self, request: OpenRequest) -> OpenFuture<'_> {
        Box::pin(async move {
            open_bluez_bounded(request, &OpenCancellation::new(), RING1_MAXIMUM_DEADLINE).await
        })
    }

    fn open_bounded<'a>(
        &'a self,
        request: OpenRequest,
        cancellation: &'a OpenCancellation,
        open_timeout: Duration,
    ) -> OpenFuture<'a> {
        Box::pin(open_bluez_bounded(request, cancellation, open_timeout))
    }
}

/// Opens the configured contact using the system BlueZ daemon and kernel L2CAP.
///
/// This function observes controller power but never changes it.
pub async fn open_contact(
    config: &ValidatedConfig,
    cancellation: &OpenCancellation,
) -> Result<OpenedContact, DriverError> {
    open_contact_with_factory(config, &BluezSocketFactory, cancellation).await
}

async fn open_bluez_initiator(
    adapter_name: String,
    local: SocketAddr,
    peer: SocketAddr,
) -> Result<SocketOpen, DriverError> {
    let client = BluezClient::open().await.map_err(map_bluez_control_error)?;
    verify_adapter(&client, &adapter_name, local).await?;
    let socket = Socket::<Stream>::new_stream().map_err(map_io_error)?;
    socket.bind(local).map_err(map_io_error)?;
    let stream = socket.connect(peer).await.map_err(map_io_error)?;
    // BlueR may complete the async connect before the LE channel is ready for
    // I/O. The kernel exposes the send MTU once it is ready.
    wait_for_l2cap_readiness(|| stream.as_ref().send_mtu()).await?;
    Ok(SocketOpen::from_bluez(stream))
}

async fn open_bluez_bounded(
    request: OpenRequest,
    cancellation: &OpenCancellation,
    open_timeout: Duration,
) -> Result<SocketOpen, DriverError> {
    match request {
        OpenRequest::Listener {
            adapter_name,
            local,
            expected_peer_address,
            expected_peer_address_type,
        } => {
            open_bluez_listener_bounded(
                adapter_name,
                local,
                expected_peer_address,
                expected_peer_address_type,
                cancellation,
                open_timeout,
            )
            .await
        }
        OpenRequest::Initiator {
            adapter_name,
            local,
            peer,
        } => {
            finish_platform_open(
                open_bluez_initiator(adapter_name, local, peer),
                cancellation,
                open_timeout,
            )
            .await
        }
    }
}

async fn prepare_fixed_listener_socket(
    adapter_name: &str,
    local: SocketAddr,
) -> Result<(BluezClient, StreamListener), DriverError> {
    let client = BluezClient::open().await.map_err(map_bluez_control_error)?;
    verify_adapter(&client, adapter_name, local).await?;
    let socket = Socket::<Stream>::new_stream().map_err(map_io_error)?;
    socket.bind(local).map_err(map_io_error)?;
    let listener = socket.listen(1).map_err(map_io_error)?;
    Ok((client, listener))
}

async fn register_fixed_advertisement(
    client: BluezClient,
    adapter_name: &str,
) -> Result<Box<dyn OwnedAdvertisement>, DriverError> {
    // Peripheral advertisements are connectable. Ring 1 provisions the
    // address and PSM out of band, so no discovery payload is emitted.
    start_fixed_advertisement(client, adapter_name).await
}

async fn accept_fixed_stream(
    listener: StreamListener,
    expected_peer_address: Address,
    expected_peer_address_type: AddressType,
) -> Result<Stream, DriverError> {
    let (stream, peer) = listener.accept().await.map_err(map_io_error)?;
    if peer.addr != expected_peer_address || peer.addr_type != expected_peer_address_type {
        return Err(DriverError::new(
            DriverErrorKind::PeerRejected,
            "listener rejected a non-provisioned Bluetooth peer",
        ));
    }
    Ok(stream)
}

async fn open_bluez_listener_bounded(
    adapter_name: String,
    local: SocketAddr,
    expected_peer_address: Address,
    expected_peer_address_type: AddressType,
    cancellation: &OpenCancellation,
    open_timeout: Duration,
) -> Result<SocketOpen, DriverError> {
    let deadline = Instant::now() + open_timeout;
    let (client, listener) = finish_platform_open(
        prepare_fixed_listener_socket(&adapter_name, local),
        cancellation,
        deadline.saturating_duration_since(Instant::now()),
    )
    .await?;
    let mut advertisement = finish_fixed_advertisement_registration(
        register_fixed_advertisement(client, &adapter_name),
        cancellation,
        deadline.saturating_duration_since(Instant::now()),
    )
    .await?;
    let stream = finish_fixed_listener_open(
        accept_fixed_stream(listener, expected_peer_address, expected_peer_address_type),
        advertisement.as_mut(),
        cancellation,
        deadline.saturating_duration_since(Instant::now()),
    )
    .await?;
    finish_platform_open(
        async move {
            wait_for_l2cap_readiness(|| stream.as_ref().send_mtu()).await?;
            Ok(SocketOpen::from_bluez(stream))
        },
        cancellation,
        deadline.saturating_duration_since(Instant::now()),
    )
    .await
}

async fn wait_for_l2cap_readiness(
    mut probe_send_mtu: impl FnMut() -> io::Result<u16>,
) -> Result<(), DriverError> {
    loop {
        match probe_send_mtu() {
            Ok(_) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotConnected => {
                sleep(L2CAP_READINESS_POLL_INTERVAL).await;
            }
            Err(error) => return Err(map_io_error(error)),
        }
    }
}

async fn verify_adapter(
    client: &BluezClient,
    adapter_name: &str,
    local: SocketAddr,
) -> Result<(), DriverError> {
    let names = client
        .adapter_names()
        .await
        .map_err(map_bluez_control_error)?;
    classify_adapter_presence(&names, adapter_name)?;
    let snapshot = client
        .adapter_snapshot(adapter_name)
        .await
        .map_err(map_bluez_control_error)?;
    classify_adapter_power(snapshot.powered)?;
    classify_adapter_identity(local, snapshot.address, snapshot.address_type)
}

fn map_bluez_control_error(error: BluezError) -> DriverError {
    if error == BluezError::CleanupUnconfirmed {
        return DriverError::platform_cleanup_unconfirmed(
            "BlueZ control operation cleanup was not confirmed",
        );
    }
    let kind = match error {
        BluezError::Unavailable
        | BluezError::Absent
        | BluezError::Unauthorized
        | BluezError::Unsupported
        | BluezError::CapacityExceeded => DriverErrorKind::Unavailable,
        BluezError::Rejected | BluezError::InvalidData => DriverErrorKind::Transport,
        BluezError::CleanupUnconfirmed => unreachable!("handled above"),
    };
    DriverError::new(kind, "BlueZ operation failed")
}

fn classify_adapter_presence(names: &[String], adapter_name: &str) -> Result<(), DriverError> {
    if !names.iter().any(|name| name == adapter_name) {
        return Err(DriverError::new(
            DriverErrorKind::Unavailable,
            "configured Bluetooth controller is unavailable",
        ));
    }
    Ok(())
}

fn classify_adapter_power(powered: bool) -> Result<(), DriverError> {
    if !powered {
        return Err(DriverError::new(
            DriverErrorKind::Unavailable,
            "configured Bluetooth controller is not powered",
        ));
    }
    Ok(())
}

fn classify_adapter_identity(
    expected: SocketAddr,
    observed_address: Address,
    observed_address_type: AddressType,
) -> Result<(), DriverError> {
    if observed_address != expected.addr || observed_address_type != expected.addr_type {
        return Err(DriverError::new(
            DriverErrorKind::Unavailable,
            "configured Bluetooth controller identity is unavailable",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ContactLimits, ControllerConfig, DiscoveryCredential, DiscoveryGeneration, DiscoverySecret,
        DriverConfig, FixedRole, LeasedDiscoveryCredentialSet, LinkConfig, OpenFuture,
        RING1_MAXIMUM_EXCHANGE_BYTES, RING1_MAXIMUM_FRAME_BYTES, RosteredAdapterConfig,
        RosteredDiscoveryConfig, RosteredSupervisorConfig, SocketFactory,
        ValidatedRosteredSupervisorConfig,
    };
    use std::{
        str::FromStr,
        sync::{
            Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Instant,
    };
    use tokio::sync::Notify;

    fn automatic_controller(
        cancellation: &crate::LifecycleCancellation,
    ) -> ValidatedControllerConfig {
        ValidatedControllerConfig::for_epoch(
            "hci7".to_owned(),
            address("02:00:00:00:00:01"),
            AddressType::LeRandom,
            1,
            cancellation.observer(),
        )
        .unwrap()
    }

    fn address(value: &str) -> Address {
        Address::from_str(value).expect("test Bluetooth address")
    }

    fn config(role: FixedRole) -> DriverConfig {
        DriverConfig {
            link: LinkConfig {
                adapter_name: "hci7".to_owned(),
                local_address: address("02:00:00:00:00:01"),
                local_address_type: AddressType::LeRandom,
                peer_address: address("02:00:00:00:00:02"),
                peer_address_type: AddressType::LePublic,
                psm: 0x0081,
                maximum_frame_bytes: 2 * 1024 * 1024,
                maximum_exchange_bytes: 64 * 1024 * 1024,
                open_timeout: Duration::from_secs(5),
                operation_timeout: Duration::from_secs(30),
            },
            role,
        }
    }

    fn rostered_config() -> ValidatedRosteredSupervisorConfig {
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
                local_address: address("02:00:00:00:00:01"),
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

    struct FakeRosteredFactory {
        allocated_psm: u16,
        connected: Mutex<Option<(CanonicalLocator, u16)>>,
    }

    impl RosteredSocketFactory for FakeRosteredFactory {
        type Listener = u8;

        fn bind_dynamic_listener<'a>(
            &'a self,
            _controller: &'a ValidatedControllerConfig,
        ) -> RosteredBindFuture<'a, Self::Listener> {
            let allocated_psm = self.allocated_psm;
            Box::pin(async move { BoundRosteredListener::new(7, allocated_psm) })
        }

        fn connect<'a>(
            &'a self,
            _controller: &'a ValidatedControllerConfig,
            locator: CanonicalLocator,
            advertised_psm: u16,
        ) -> OpenFuture<'a> {
            *self.connected.lock().unwrap() = Some((locator, advertised_psm));
            Box::pin(async move {
                let (stream, _peer) = tokio::io::duplex(4096);
                SocketOpen::with_observed_mtu(Box::new(stream), 128, 96)
            })
        }

        fn accept<'a>(&'a self, _listener: &'a Self::Listener) -> RosteredAcceptFuture<'a> {
            Box::pin(std::future::pending())
        }
    }

    #[tokio::test]
    async fn rostered_factory_owns_dynamic_psm_and_exact_connect_target() {
        let factory = FakeRosteredFactory {
            allocated_psm: 0x0081,
            connected: Mutex::new(None),
        };
        let config = rostered_config();
        let bound = factory
            .bind_dynamic_listener(config.controller())
            .await
            .unwrap();

        assert_eq!(bound.allocated_psm(), 0x0081);
        assert_eq!(bound.into_listener(), 7);
        assert!(BoundRosteredListener::new((), PSM_LE_DYN_START - 1).is_err());

        let locator =
            CanonicalLocator::new(address("02:00:00:00:00:02"), AddressType::LePublic).unwrap();
        factory
            .connect(config.controller(), locator, 0x0083)
            .await
            .unwrap();

        assert_eq!(*factory.connected.lock().unwrap(), Some((locator, 0x0083)));
    }

    #[test]
    fn rostered_socket_addresses_preserve_exact_controller_and_candidate() {
        let config = rostered_config();
        let locator =
            CanonicalLocator::new(address("02:00:00:00:00:09"), AddressType::LeRandom).unwrap();

        let (local, peer) = rostered_socket_addresses(config.controller(), locator, 0x0081);

        assert_eq!(local.addr, config.controller().local_address());
        assert_eq!(local.addr_type, config.controller().local_address_type());
        assert_eq!(local.psm, 0);
        assert_eq!(peer.addr, locator.address());
        assert_eq!(peer.addr_type, locator.address_type());
        assert_eq!(peer.psm, 0x0081);
    }

    #[tokio::test]
    async fn cancelled_between_exact_verification_and_socket_io_blocks_platform_call() {
        let cancellation = crate::LifecycleCancellation::new();
        let binding = automatic_controller(&cancellation).operation_binding();
        let calls = AtomicUsize::new(0);

        let result = final_controller_io(
            &binding,
            || async {
                cancellation.cancel();
                Ok(())
            },
            || async {
                calls.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
        )
        .await;

        assert_eq!(result.unwrap_err().kind(), DriverErrorKind::Cancelled);
        assert_eq!(calls.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn exact_identity_change_before_socket_io_blocks_platform_call() {
        let cancellation = crate::LifecycleCancellation::new();
        let binding = automatic_controller(&cancellation).operation_binding();
        let calls = AtomicUsize::new(0);

        let result = final_controller_io(
            &binding,
            || async {
                Err(DriverError::new(
                    DriverErrorKind::Unavailable,
                    "test controller identity changed",
                ))
            },
            || async {
                calls.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
        )
        .await;

        assert_eq!(result.unwrap_err().kind(), DriverErrorKind::Unavailable);
        assert_eq!(calls.load(Ordering::Acquire), 0);
    }

    #[test]
    fn rostered_socket_builds_a_bounded_contact_with_transient_locator_evidence() {
        use aster_contact::{CarrierPeerEvidence, OrderedContact};

        let config = rostered_config();
        let locator =
            CanonicalLocator::new(address("02:00:00:00:00:09"), AddressType::LeRandom).unwrap();
        let (stream, _peer) = tokio::io::duplex(4096);
        let socket = SocketOpen::with_observed_mtu(Box::new(stream), 128, 96).unwrap();

        let opened = opened_rostered_contact(&config, locator, socket).unwrap();

        assert_eq!(
            opened.maximum_exchange_bytes(),
            RING1_MAXIMUM_EXCHANGE_BYTES
        );
        assert_eq!(
            opened.contact().max_frame_bytes(),
            RING1_MAXIMUM_FRAME_BYTES
        );
        assert_eq!(
            opened.contact().peer_evidence(),
            CarrierPeerEvidence::UnauthenticatedLocator {
                transient_locator: aster_contact::TransientLocator::new(
                    b"btle:02:00:00:00:00:09:random".to_vec()
                )
                .unwrap(),
            }
        );
    }

    #[test]
    fn rostered_contact_accepts_the_le_coc_directional_mtu_floor() {
        let config = rostered_config();
        let locator =
            CanonicalLocator::new(address("02:00:00:00:00:09"), AddressType::LeRandom).unwrap();
        let (stream, _peer) = tokio::io::duplex(4096);
        let socket = SocketOpen::with_observed_mtu(Box::new(stream), 23, 23).unwrap();

        let opened = opened_rostered_contact(&config, locator, socket).unwrap();

        assert_eq!(opened.negotiated_mtu().unwrap().send_bytes(), 23);
        assert_eq!(opened.negotiated_mtu().unwrap().receive_bytes(), 23);
    }

    #[test]
    fn rostered_contact_rejects_either_direction_below_the_le_coc_mtu_floor() {
        let config = rostered_config();
        let locator =
            CanonicalLocator::new(address("02:00:00:00:00:09"), AddressType::LeRandom).unwrap();

        for (send_bytes, receive_bytes, expected) in [
            (22, 23, DriverErrorKind::PeerRejected),
            (23, 22, DriverErrorKind::Transport),
        ] {
            let (stream, _peer) = tokio::io::duplex(4096);
            let socket =
                SocketOpen::with_observed_mtu(Box::new(stream), send_bytes, receive_bytes).unwrap();

            let error = opened_rostered_contact(&config, locator, socket).unwrap_err();

            assert_eq!(error.kind(), expected);
        }
    }

    struct ResultFactory {
        request: Mutex<Option<OpenRequest>>,
        result: Mutex<Option<Result<SocketOpen, DriverError>>>,
    }

    impl SocketFactory for ResultFactory {
        fn open(&self, request: OpenRequest) -> OpenFuture<'_> {
            *self.request.lock().unwrap() = Some(request);
            let result = self.result.lock().unwrap().take().unwrap();
            Box::pin(async move { result })
        }
    }

    struct BoundedHookFactory {
        used: Arc<AtomicBool>,
    }

    impl SocketFactory for BoundedHookFactory {
        fn open(&self, _request: OpenRequest) -> OpenFuture<'_> {
            panic!("the generic open path must not run")
        }

        fn open_bounded<'a>(
            &'a self,
            _request: OpenRequest,
            _cancellation: &'a OpenCancellation,
            _open_timeout: Duration,
        ) -> OpenFuture<'a> {
            let used = self.used.clone();
            Box::pin(async move {
                used.store(true, Ordering::Release);
                let (stream, _peer) = tokio::io::duplex(4096);
                SocketOpen::with_observed_mtu(Box::new(stream), 128, 96)
            })
        }
    }

    #[tokio::test]
    async fn injected_factory_builds_a_bounded_contact_without_bluez() {
        let (stream, _peer) = tokio::io::duplex(4096);
        let factory = ResultFactory {
            request: Mutex::new(None),
            result: Mutex::new(Some(Ok(SocketOpen::with_observed_mtu(
                Box::new(stream),
                128,
                96,
            )
            .unwrap()))),
        };
        let config = config(FixedRole::Initiator).validate().unwrap();

        let opened = open_contact_with_factory(&config, &factory, &OpenCancellation::new())
            .await
            .unwrap();

        assert_eq!(opened.maximum_exchange_bytes(), 64 * 1024 * 1024);
        let mtu = opened.negotiated_mtu().unwrap();
        assert_eq!(mtu.send_bytes(), 128);
        assert_eq!(mtu.receive_bytes(), 96);
        assert_eq!(
            factory.request.lock().unwrap().as_ref(),
            Some(&config.open_request())
        );
    }

    #[tokio::test]
    async fn contact_open_uses_the_factory_bounded_hook() {
        let used = Arc::new(AtomicBool::new(false));
        let factory = BoundedHookFactory { used: used.clone() };
        let config = config(FixedRole::Initiator).validate().unwrap();

        open_contact_with_factory(&config, &factory, &OpenCancellation::new())
            .await
            .unwrap();

        assert!(used.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn connection_readiness_retries_not_connected_until_send_mtu_exists() {
        let attempts = AtomicUsize::new(0);

        wait_for_l2cap_readiness(|| {
            if attempts.fetch_add(1, Ordering::AcqRel) == 0 {
                Err(io::Error::from(io::ErrorKind::NotConnected))
            } else {
                Ok(128)
            }
        })
        .await
        .unwrap();

        assert_eq!(attempts.load(Ordering::Acquire), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn accepted_socket_readiness_is_bounded_as_a_peer_rejection() {
        let accepted = AcceptedSocket {
            readiness: Box::pin(std::future::pending()),
        };

        let error = match accepted.finish(Duration::from_secs(5)).await {
            Ok(_) => panic!("pending accepted socket must not become ready"),
            Err(error) => error,
        };

        assert_eq!(error.kind(), DriverErrorKind::PeerRejected);
    }

    #[tokio::test]
    async fn accepted_socket_preserves_typed_readiness_failure() {
        let accepted = AcceptedSocket {
            readiness: Box::pin(async {
                Err(DriverError::new(
                    DriverErrorKind::Unavailable,
                    "test readiness failure",
                ))
            }),
        };

        let error = match accepted.finish(Duration::from_secs(5)).await {
            Ok(_) => panic!("failed accepted socket must not become ready"),
            Err(error) => error,
        };

        assert_eq!(error.kind(), DriverErrorKind::Unavailable);
    }

    #[test]
    fn controller_selection_classifies_absence_and_power_without_dbus() {
        let names = vec!["hci0".to_owned(), "hci2".to_owned()];
        let missing = classify_adapter_presence(&names, "hci7").unwrap_err();
        let unpowered = classify_adapter_power(false).unwrap_err();

        assert_eq!(missing.kind(), DriverErrorKind::Unavailable);
        assert_eq!(unpowered.kind(), DriverErrorKind::Unavailable);
        assert!(classify_adapter_presence(&names, "hci2").is_ok());
        assert!(classify_adapter_power(true).is_ok());
    }

    #[test]
    fn io_errors_map_to_closed_driver_categories() {
        assert_eq!(
            map_io_error(io::Error::from(io::ErrorKind::NotFound)).kind(),
            DriverErrorKind::Unavailable
        );
        assert_eq!(
            map_io_error(io::Error::from(io::ErrorKind::ConnectionRefused)).kind(),
            DriverErrorKind::Unavailable
        );
        assert_eq!(
            map_io_error(io::Error::from(io::ErrorKind::TimedOut)).kind(),
            DriverErrorKind::Timeout
        );
        assert_eq!(
            map_io_error(io::Error::from(io::ErrorKind::InvalidInput)).kind(),
            DriverErrorKind::Configuration
        );
        assert_eq!(
            map_io_error(io::Error::from(io::ErrorKind::Other)).kind(),
            DriverErrorKind::Transport
        );
    }

    #[test]
    fn bluez_loss_and_internal_io_absence_map_to_unavailable() {
        let daemon_loss = bluer::Error {
            kind: bluer::ErrorKind::Internal(bluer::InternalErrorKind::DBusConnectionLost),
            message: "sensitive daemon detail".to_owned(),
        };
        let controller_loss = bluer::Error {
            kind: bluer::ErrorKind::Internal(bluer::InternalErrorKind::Io(io::ErrorKind::NotFound)),
            message: "sensitive controller detail".to_owned(),
        };

        assert_eq!(
            map_bluer_error(daemon_loss).kind(),
            DriverErrorKind::Unavailable
        );
        assert_eq!(
            map_bluer_error(controller_loss).kind(),
            DriverErrorKind::Unavailable
        );
        assert_eq!(
            map_bluer_error(bluer::Error {
                kind: bluer::ErrorKind::InvalidArguments,
                message: "sensitive invalid detail".to_owned(),
            }),
            DriverError::new(DriverErrorKind::Configuration, "BlueZ operation failed")
        );
    }

    #[test]
    fn direct_bluez_failures_map_to_closed_driver_errors() {
        assert_eq!(
            map_bluez_control_error(crate::bluez::BluezError::Absent).kind(),
            DriverErrorKind::Unavailable
        );
        assert_eq!(
            map_bluez_control_error(crate::bluez::BluezError::Unauthorized).kind(),
            DriverErrorKind::Unavailable
        );
        assert_eq!(
            map_bluez_control_error(crate::bluez::BluezError::InvalidData).kind(),
            DriverErrorKind::Transport
        );
        assert!(
            map_bluez_control_error(crate::bluez::BluezError::CleanupUnconfirmed)
                .cleanup_unconfirmed()
        );
    }

    #[test]
    fn passive_probe_maps_socket_and_bluez_failures_to_closed_errors() {
        for (kind, expected) in [
            (
                io::ErrorKind::PermissionDenied,
                ControllerProbeError::PermissionDenied,
            ),
            (
                io::ErrorKind::TimedOut,
                ControllerProbeError::DeadlineExceeded,
            ),
            (
                io::ErrorKind::AddrInUse,
                ControllerProbeError::ResourceExhausted,
            ),
            (
                io::ErrorKind::Unsupported,
                ControllerProbeError::UnsupportedLeCoc,
            ),
            (io::ErrorKind::NotFound, ControllerProbeError::Removed),
            (
                io::ErrorKind::Other,
                ControllerProbeError::UnknownPlatformError,
            ),
        ] {
            assert_eq!(map_probe_io_error(io::Error::from(kind)), expected);
        }
    }

    #[test]
    fn replaced_controller_identity_is_unavailable_not_invalid_configuration() {
        let expected = bluer::l2cap::SocketAddr::new(
            address("02:00:00:00:00:01"),
            AddressType::LeRandom,
            0x81,
        );
        let wrong_address = classify_adapter_identity(
            expected,
            address("02:00:00:00:00:09"),
            AddressType::LeRandom,
        )
        .unwrap_err();
        let wrong_type = classify_adapter_identity(
            expected,
            address("02:00:00:00:00:01"),
            AddressType::LePublic,
        )
        .unwrap_err();

        assert_eq!(wrong_address.kind(), DriverErrorKind::Unavailable);
        assert_eq!(wrong_type.kind(), DriverErrorKind::Unavailable);
    }

    struct PendingFactory {
        started: Arc<Notify>,
        dropped: Arc<AtomicBool>,
    }

    struct GatedAdvertisement {
        release_started: Arc<Notify>,
        release_allowed: Arc<Notify>,
    }

    impl OwnedAdvertisement for GatedAdvertisement {
        fn release(&mut self) -> crate::platform::discovery::PlatformFuture<'_, ()> {
            Box::pin(async {
                self.release_started.notify_one();
                self.release_allowed.notified().await;
                Ok(())
            })
        }

        fn terminated(&self) -> crate::platform::discovery::TerminationFuture<'static> {
            Box::pin(std::future::pending())
        }
    }

    struct DropWitness(Arc<AtomicBool>);

    impl Drop for DropWitness {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    impl SocketFactory for PendingFactory {
        fn open(&self, _request: OpenRequest) -> OpenFuture<'_> {
            let started = self.started.clone();
            let witness = DropWitness(self.dropped.clone());
            Box::pin(async move {
                let _witness = witness;
                started.notify_one();
                std::future::pending::<Result<SocketOpen, DriverError>>().await
            })
        }
    }

    #[tokio::test]
    async fn cancellation_drops_the_inflight_platform_operation() {
        let dropped = Arc::new(AtomicBool::new(false));
        let started = Arc::new(Notify::new());
        let factory = PendingFactory {
            started: started.clone(),
            dropped: dropped.clone(),
        };
        let cancellation = OpenCancellation::new();
        let cancel_after_start = cancellation.clone();
        let task = tokio::spawn(async move {
            open_contact_with_factory(
                &config(FixedRole::Initiator).validate().unwrap(),
                &factory,
                &cancel_after_start,
            )
            .await
        });
        started.notified().await;
        cancellation.cancel();

        let error = match task.await.unwrap() {
            Err(error) => error,
            Ok(_) => panic!("registration must not survive cancellation"),
        };

        assert_eq!(error.kind(), DriverErrorKind::Cancelled);
        assert!(dropped.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn fixed_listener_cancellation_waits_for_advertisement_release() {
        let release_started = Arc::new(Notify::new());
        let release_allowed = Arc::new(Notify::new());
        let cancellation = OpenCancellation::new();
        let task_cancellation = cancellation.clone();
        let task = tokio::spawn({
            let release_started = release_started.clone();
            let release_allowed = release_allowed.clone();
            async move {
                let mut advertisement = GatedAdvertisement {
                    release_started,
                    release_allowed,
                };
                finish_fixed_listener_open(
                    std::future::pending::<Result<(), DriverError>>(),
                    &mut advertisement,
                    &task_cancellation,
                    Duration::from_secs(30),
                )
                .await
            }
        });

        cancellation.cancel();
        tokio::time::timeout(Duration::from_secs(1), release_started.notified())
            .await
            .expect("advertisement release must start before cancellation returns");
        assert!(!task.is_finished());
        release_allowed.notify_one();

        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            DriverErrorKind::Cancelled
        );
    }

    #[tokio::test]
    async fn fixed_listener_cancellation_retains_inflight_registration() {
        let registration_started = Arc::new(Notify::new());
        let registration_allowed = Arc::new(Notify::new());
        let release_started = Arc::new(Notify::new());
        let release_allowed = Arc::new(Notify::new());
        let cancellation = OpenCancellation::new();
        let task_cancellation = cancellation.clone();
        let task = tokio::spawn({
            let registration_started = registration_started.clone();
            let registration_allowed = registration_allowed.clone();
            let release_started = release_started.clone();
            let release_allowed = release_allowed.clone();
            async move {
                finish_fixed_advertisement_registration(
                    async move {
                        registration_started.notify_one();
                        registration_allowed.notified().await;
                        Ok(Box::new(GatedAdvertisement {
                            release_started,
                            release_allowed,
                        }) as Box<dyn OwnedAdvertisement>)
                    },
                    &task_cancellation,
                    Duration::from_secs(30),
                )
                .await
            }
        });

        registration_started.notified().await;
        cancellation.cancel();
        assert!(!task.is_finished());
        registration_allowed.notify_one();
        release_started.notified().await;
        assert!(!task.is_finished());
        release_allowed.notify_one();

        let error = match task.await.unwrap() {
            Err(error) => error,
            Ok(_) => panic!("unresolved registration must fail"),
        };
        assert_eq!(error.kind(), DriverErrorKind::Cancelled);
        assert!(!error.cleanup_unconfirmed());
    }

    #[tokio::test(start_paused = true)]
    async fn unresolved_fixed_registration_is_terminal_cleanup_uncertainty() {
        let task = tokio::spawn(async {
            finish_fixed_advertisement_registration(
                std::future::pending::<Result<Box<dyn OwnedAdvertisement>, DriverError>>(),
                &OpenCancellation::new(),
                Duration::from_secs(1),
            )
            .await
        });

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::advance(FIXED_ADVERTISEMENT_CLEANUP_TIMEOUT).await;

        let error = match task.await.unwrap() {
            Err(error) => error,
            Ok(_) => panic!("unresolved registration must fail"),
        };
        assert_eq!(error.kind(), DriverErrorKind::Transport);
        assert!(error.cleanup_unconfirmed());
    }

    #[tokio::test(start_paused = true)]
    async fn unresolved_fixed_release_is_terminal_cleanup_uncertainty() {
        let mut advertisement = GatedAdvertisement {
            release_started: Arc::new(Notify::new()),
            release_allowed: Arc::new(Notify::new()),
        };
        let cancellation = OpenCancellation::new();
        cancellation.cancel();
        let task = tokio::spawn(async move {
            finish_fixed_listener_open(
                std::future::pending::<Result<(), DriverError>>(),
                &mut advertisement,
                &cancellation,
                Duration::from_secs(30),
            )
            .await
        });

        tokio::time::advance(FIXED_ADVERTISEMENT_CLEANUP_TIMEOUT).await;

        let error = task.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), DriverErrorKind::Transport);
        assert!(error.cleanup_unconfirmed());
    }

    #[tokio::test]
    async fn open_timeout_drops_the_started_platform_operation() {
        let dropped = Arc::new(AtomicBool::new(false));
        let factory = PendingFactory {
            started: Arc::new(Notify::new()),
            dropped: dropped.clone(),
        };
        let mut config = config(FixedRole::Listener);
        config.link.open_timeout = Duration::from_millis(1);

        let error = open_contact_with_factory(
            &config.validate().unwrap(),
            &factory,
            &OpenCancellation::new(),
        )
        .await
        .unwrap_err();

        assert_eq!(error.kind(), DriverErrorKind::Timeout);
        assert!(dropped.load(Ordering::Acquire));
    }
}
