use crate::{BtleAvailability, DriverError, DriverErrorKind, OpenCancellation, OpenedContact};
use aster_contact::{
    CarrierPeerEvidence, ContactError, ContactErrorKind, ContactFuture, ContactPreflight,
    ContactRequestHandler, FramedContact, FramedContactCapabilities, FramedRecordHeader,
    OrderedContact,
};
use std::sync::{Arc, Mutex};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};

const CARRIER_CHANNEL_CAPACITY: usize = 1;

/// Move-only agent access to automatic Linux BTLE carrier operations.
///
/// The port carries no Event registration, attempt, admission, or outcome
/// authority. Its three handles can be awaited concurrently by the agent.
pub struct AutomaticBtleCarrierPort {
    readiness: AutomaticBtleCarrierReadinessMonitor,
    outbound: AutomaticBtleCarrierOutbound,
    inbound: AutomaticBtleCarrierInbound,
}

/// One opened Linux BTLE carrier leased to the agent.
///
/// Consuming the lease yields only the adapter-neutral ordered contact. Linux
/// retains the ability to close the carrier and observes when the contact is
/// closed or dropped so it can preserve its one-contact bound.
pub struct AutomaticBtleCarrier {
    contact: Option<Arc<dyn OrderedContact>>,
    lease: Option<CarrierLease>,
}

impl AutomaticBtleCarrier {
    /// Consumes this lease and transfers its ordered contact to the agent.
    pub fn into_contact(mut self) -> Arc<dyn OrderedContact> {
        let contact = self.contact.take().expect("leased carrier retained");
        let lease = self.lease.take().expect("carrier lease retained");
        Arc::new(LeasedOrderedContact {
            contact,
            lease: Mutex::new(Some(lease)),
        })
    }

    fn close(&self) {
        if let (Some(contact), Some(lease)) = (&self.contact, &self.lease) {
            lease.close_ordered(contact);
        }
    }
}

impl Drop for AutomaticBtleCarrier {
    fn drop(&mut self) {
        self.close();
    }
}

struct LeasedOrderedContact {
    contact: Arc<dyn OrderedContact>,
    lease: Mutex<Option<CarrierLease>>,
}

impl OrderedContact for LeasedOrderedContact {
    fn peer_evidence(&self) -> CarrierPeerEvidence {
        self.contact.peer_evidence()
    }

    fn max_frame_bytes(&self) -> usize {
        self.contact.max_frame_bytes()
    }

    fn framed_capabilities(&self) -> Option<FramedContactCapabilities> {
        self.contact.framed_capabilities()
    }

    fn activate_framed(self: Arc<Self>) -> Result<Arc<dyn FramedContact>, ContactError> {
        let mut lease_slot = self.lease.lock().map_err(|_| {
            ContactError::new(
                ContactErrorKind::Invariant,
                "automatic BTLE carrier lease lock is poisoned",
            )
        })?;
        let lease = lease_slot.as_ref().cloned().ok_or_else(|| {
            ContactError::new(
                ContactErrorKind::Invariant,
                "automatic BTLE carrier lease already moved",
            )
        })?;
        let mut close = lease
            .0
            .close
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if close.closed {
            return Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "automatic BTLE carrier closed before framed activation",
            ));
        }
        let framed = Arc::clone(&self.contact).activate_framed()?;
        close.framed_handoff = true;
        let lease = lease_slot.take().expect("checked carrier lease");
        drop(close);
        drop(lease_slot);
        Ok(Arc::new(LeasedFramedContact {
            contact: framed,
            lease,
        }))
    }

    fn request_with_total_limit<'a>(
        &'a self,
        request: &'a [u8],
        total_limit: usize,
    ) -> ContactFuture<'a, Vec<u8>> {
        self.contact.request_with_total_limit(request, total_limit)
    }

    fn request_with_total_limit_checked<'a>(
        &'a self,
        request: &'a [u8],
        total_limit: usize,
        before_write: ContactPreflight<'a>,
    ) -> ContactFuture<'a, Vec<u8>> {
        self.contact
            .request_with_total_limit_checked(request, total_limit, before_write)
    }

    fn respond_once_with_total_limit<'a>(
        &'a self,
        total_limit: usize,
        handler: ContactRequestHandler<'a>,
    ) -> ContactFuture<'a, bool> {
        let lease = self
            .lease
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .cloned();
        let response = self
            .contact
            .respond_once_with_total_limit(total_limit, handler);
        Box::pin(async move {
            let complete = response.await?;
            if complete && let Some(lease) = lease {
                lease.mark_responder_exchange_completed();
            }
            Ok(complete)
        })
    }

    fn finish_as_initiator(&self) -> ContactFuture<'_, ()> {
        self.contact.finish_as_initiator()
    }

    fn finish_as_responder(&self) -> ContactFuture<'_, ()> {
        self.contact.finish_as_responder()
    }

    fn close(&self) {
        let lease = self
            .lease
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(lease) = lease.as_ref() {
            lease.close_ordered(&self.contact);
        } else {
            self.contact.close();
        }
    }
}

impl Drop for LeasedOrderedContact {
    fn drop(&mut self) {
        let lease = self
            .lease
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(lease) = lease.as_ref() {
            lease.close_ordered(&self.contact);
        }
    }
}

struct LeasedFramedContact {
    contact: Arc<dyn FramedContact>,
    lease: CarrierLease,
}

impl FramedContact for LeasedFramedContact {
    fn read_header(&self) -> ContactFuture<'_, FramedRecordHeader> {
        self.contact.read_header()
    }

    fn read_body_exact(&self, declared_length: u32) -> ContactFuture<'_, Vec<u8>> {
        self.contact.read_body_exact(declared_length)
    }

    fn write_record<'a>(&'a self, tag: u8, body: &'a [u8]) -> ContactFuture<'a, ()> {
        self.contact.write_record(tag, body)
    }

    fn max_frame_bytes(&self) -> usize {
        self.contact.max_frame_bytes()
    }

    fn operation_timeout(&self) -> std::time::Duration {
        self.contact.operation_timeout()
    }

    fn close(&self) {
        self.lease.close_framed(&self.contact);
    }
}

impl Drop for LeasedFramedContact {
    fn drop(&mut self) {
        self.lease.release_framed(&self.contact);
    }
}

struct CarrierLeaseState {
    close: Mutex<CarrierLeaseCloseState>,
}

struct CarrierLeaseCloseState {
    closed: bool,
    framed_handoff: bool,
    responder_exchange_completed: bool,
    released: Option<oneshot::Sender<bool>>,
}

#[derive(Clone)]
struct CarrierLease(Arc<CarrierLeaseState>);

impl CarrierLease {
    fn mark_responder_exchange_completed(&self) {
        let mut close = self
            .0
            .close
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        close.responder_exchange_completed = true;
    }

    fn close_ordered(&self, contact: &Arc<dyn OrderedContact>) {
        let mut close = self
            .0
            .close
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !close.closed {
            contact.close();
            close.closed = true;
        }
        if !close.framed_handoff {
            release_carrier(&mut close);
        }
    }

    fn close_framed(&self, contact: &Arc<dyn FramedContact>) {
        let mut close = self
            .0
            .close
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !close.closed {
            contact.close();
            close.closed = true;
        }
    }

    fn release_framed(&self, contact: &Arc<dyn FramedContact>) {
        let mut close = self
            .0
            .close
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !close.closed {
            contact.close();
            close.closed = true;
        }
        release_carrier(&mut close);
    }
}

fn release_carrier(close: &mut CarrierLeaseCloseState) {
    if let Some(released) = close.released.take() {
        let _ = released.send(close.responder_exchange_completed);
    }
}

pub(crate) struct AutomaticBtleCarrierRelease {
    contact: Arc<dyn OrderedContact>,
    lease: CarrierLease,
    released: oneshot::Receiver<bool>,
}

impl AutomaticBtleCarrierRelease {
    pub(crate) fn close(&self) {
        self.lease.close_ordered(&self.contact);
    }

    pub(crate) async fn wait(&mut self) -> bool {
        (&mut self.released).await.unwrap_or(false)
    }
}

impl Drop for AutomaticBtleCarrierRelease {
    fn drop(&mut self) {
        self.close();
    }
}

fn lease_ordered_contact(
    contact: Arc<dyn OrderedContact>,
) -> (AutomaticBtleCarrier, AutomaticBtleCarrierRelease) {
    let (released, release_observation) = oneshot::channel();
    let lease = CarrierLease(Arc::new(CarrierLeaseState {
        close: Mutex::new(CarrierLeaseCloseState {
            closed: false,
            framed_handoff: false,
            responder_exchange_completed: false,
            released: Some(released),
        }),
    }));
    (
        AutomaticBtleCarrier {
            contact: Some(contact.clone()),
            lease: Some(lease.clone()),
        },
        AutomaticBtleCarrierRelease {
            contact,
            lease,
            released: release_observation,
        },
    )
}

fn lease_opened_contact(
    contact: OpenedContact,
) -> (AutomaticBtleCarrier, AutomaticBtleCarrierRelease) {
    let contact: Arc<dyn OrderedContact> = contact.into_contact();
    lease_ordered_contact(contact)
}

impl AutomaticBtleCarrierPort {
    /// Separates the single-owner readiness, outbound, and inbound handles.
    pub fn into_parts(
        self,
    ) -> (
        AutomaticBtleCarrierReadinessMonitor,
        AutomaticBtleCarrierOutbound,
        AutomaticBtleCarrierInbound,
    ) {
        (self.readiness, self.outbound, self.inbound)
    }
}

/// One generation-stamped Linux carrier readiness observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AutomaticBtleCarrierReadiness {
    availability: BtleAvailability,
    generation: u64,
}

impl AutomaticBtleCarrierReadiness {
    /// Current coarse Linux carrier readiness.
    pub const fn availability(self) -> BtleAvailability {
        self.availability
    }

    /// Monotonic generation advanced for every distinct readiness transition.
    pub const fn generation(self) -> u64 {
        self.generation
    }
}

/// Single-owner readiness monitor for the automatic Linux carrier.
pub struct AutomaticBtleCarrierReadinessMonitor {
    readiness: watch::Receiver<AutomaticBtleCarrierReadiness>,
}

impl AutomaticBtleCarrierReadinessMonitor {
    /// Returns and acknowledges the current readiness observation.
    pub fn current(&mut self) -> AutomaticBtleCarrierReadiness {
        *self.readiness.borrow_and_update()
    }

    /// Waits for a newer readiness generation.
    pub async fn changed(&mut self) -> Option<AutomaticBtleCarrierReadiness> {
        self.readiness.changed().await.ok()?;
        Some(*self.readiness.borrow_and_update())
    }
}

/// Outbound-open handle for the automatic Linux carrier.
pub struct AutomaticBtleCarrierOutbound {
    requests: mpsc::Sender<OutboundCarrierRequest>,
    permit: Arc<Semaphore>,
}

impl AutomaticBtleCarrierOutbound {
    /// Requests one outbound carrier from this peer-scoped Linux owner.
    pub async fn open(
        &self,
        cancellation: OpenCancellation,
    ) -> Result<AutomaticBtleCarrier, DriverError> {
        let permit = self.permit.clone().try_acquire_owned().map_err(|_| {
            DriverError::new(
                DriverErrorKind::Unavailable,
                "an automatic carrier open is already pending",
            )
        })?;
        let mut cancel_on_drop = CancelOnDrop::new(cancellation.clone());
        let (result, completion) = oneshot::channel();
        let send = self.requests.send(OutboundCarrierRequest {
            cancellation: cancellation.clone(),
            result,
            _permit: permit,
        });
        tokio::pin!(send);
        let sent = tokio::select! {
            biased;
            () = cancellation.cancelled() => false,
            result = &mut send => {
                if result.is_err() {
                    cancel_on_drop.disarm();
                    return Err(DriverError::owner_unavailable(
                        "automatic carrier owner is unavailable",
                    ));
                }
                true
            }
        };
        if !sent {
            return Err(DriverError::new(
                DriverErrorKind::Cancelled,
                "automatic carrier open was cancelled",
            ));
        }
        tokio::pin!(completion);
        tokio::select! {
            biased;
            () = cancellation.cancelled() => {
                let _ = completion.await;
                cancel_on_drop.disarm();
                Err(DriverError::new(
                    DriverErrorKind::Cancelled,
                    "automatic carrier open was cancelled",
                ))
            },
            result = &mut completion => {
                cancel_on_drop.disarm();
                match result {
                    Ok(Ok(contact)) => Ok(contact),
                    Ok(Err(error)) => Err(error),
                    Err(_) => Err(DriverError::owner_unavailable(
                        "automatic carrier owner stopped before completing the open",
                    )),
                }
            }
        }
    }
}

/// Single-owner inbound carrier stream from Linux.
pub struct AutomaticBtleCarrierInbound {
    contacts: mpsc::Receiver<AutomaticBtleCarrier>,
}

impl AutomaticBtleCarrierInbound {
    /// Receives the next bounded inbound carrier opened by Linux.
    pub async fn recv(&mut self) -> Option<AutomaticBtleCarrier> {
        self.contacts.recv().await
    }
}

struct CancelOnDrop(Option<OpenCancellation>);

impl CancelOnDrop {
    fn new(cancellation: OpenCancellation) -> Self {
        Self(Some(cancellation))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(cancellation) = self.0.take() {
            cancellation.cancel();
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReadinessPublishError {
    GenerationExhausted,
    PortClosed,
}

#[derive(Clone)]
pub(crate) struct AutomaticBtleCarrierReadinessPublisher {
    readiness: watch::Sender<AutomaticBtleCarrierReadiness>,
}

impl AutomaticBtleCarrierReadinessPublisher {
    pub(crate) fn publish(
        &self,
        availability: BtleAvailability,
    ) -> Result<bool, ReadinessPublishError> {
        if self.readiness.receiver_count() == 0 {
            return Err(ReadinessPublishError::PortClosed);
        }
        let mut exhausted = false;
        let changed = self.readiness.send_if_modified(|current| {
            if current.availability == availability {
                return false;
            }
            let Some(generation) = current.generation.checked_add(1) else {
                exhausted = true;
                return false;
            };
            *current = AutomaticBtleCarrierReadiness {
                availability,
                generation,
            };
            true
        });
        if exhausted {
            Err(ReadinessPublishError::GenerationExhausted)
        } else {
            Ok(changed)
        }
    }
}

pub(crate) struct AutomaticBtleCarrierBackend {
    readiness: AutomaticBtleCarrierReadinessPublisher,
    outbound: mpsc::Receiver<OutboundCarrierRequest>,
    inbound: mpsc::Sender<AutomaticBtleCarrier>,
}

impl AutomaticBtleCarrierBackend {
    pub(crate) fn readiness_publisher(&self) -> AutomaticBtleCarrierReadinessPublisher {
        self.readiness.clone()
    }

    pub(crate) async fn recv_outbound(&mut self) -> Option<OutboundCarrierRequest> {
        self.outbound.recv().await
    }

    pub(crate) fn deliver_inbound(
        &self,
        contact: OpenedContact,
    ) -> Option<AutomaticBtleCarrierRelease> {
        let (carrier, release) = lease_opened_contact(contact);
        deliver_carrier(&self.inbound, carrier).then_some(release)
    }
}

pub(crate) struct OutboundCarrierRequest {
    cancellation: OpenCancellation,
    result: oneshot::Sender<Result<AutomaticBtleCarrier, DriverError>>,
    _permit: OwnedSemaphorePermit,
}

impl OutboundCarrierRequest {
    pub(crate) fn cancellation(&self) -> OpenCancellation {
        self.cancellation.clone()
    }

    pub(crate) fn complete_error(self, error: DriverError) -> bool {
        self.result.send(Err(error)).is_ok()
    }

    pub(crate) fn complete_contact(
        self,
        contact: OpenedContact,
    ) -> Option<AutomaticBtleCarrierRelease> {
        let (carrier, release) = lease_opened_contact(contact);
        complete_carrier(self.result, Ok(carrier)).then_some(release)
    }
}

fn complete_carrier(
    completion: oneshot::Sender<Result<AutomaticBtleCarrier, DriverError>>,
    result: Result<AutomaticBtleCarrier, DriverError>,
) -> bool {
    completion.send(result).is_ok()
}

fn deliver_carrier(
    delivery: &mpsc::Sender<AutomaticBtleCarrier>,
    carrier: AutomaticBtleCarrier,
) -> bool {
    delivery.try_send(carrier).is_ok()
}

pub(crate) fn automatic_btle_carrier_channel(
    initial: BtleAvailability,
) -> (AutomaticBtleCarrierBackend, AutomaticBtleCarrierPort) {
    let initial = AutomaticBtleCarrierReadiness {
        availability: initial,
        generation: 0,
    };
    let (readiness, readiness_updates) = watch::channel(initial);
    let (outbound_requests, outbound) = mpsc::channel(CARRIER_CHANNEL_CAPACITY);
    let (inbound, inbound_contacts) = mpsc::channel(CARRIER_CHANNEL_CAPACITY);
    (
        AutomaticBtleCarrierBackend {
            readiness: AutomaticBtleCarrierReadinessPublisher { readiness },
            outbound,
            inbound,
        },
        AutomaticBtleCarrierPort {
            readiness: AutomaticBtleCarrierReadinessMonitor {
                readiness: readiness_updates,
            },
            outbound: AutomaticBtleCarrierOutbound {
                requests: outbound_requests,
                permit: Arc::new(Semaphore::new(CARRIER_CHANNEL_CAPACITY)),
            },
            inbound: AutomaticBtleCarrierInbound {
                contacts: inbound_contacts,
            },
        },
    )
}

/// Deterministic owner-side driver for the real automatic carrier port.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub struct AutomaticBtleCarrierTestDriver {
    backend: AutomaticBtleCarrierBackend,
}

/// One real outbound request issued through the automatic carrier port.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub struct AutomaticBtleCarrierTestRequest {
    request: OutboundCarrierRequest,
}

/// Creates the production carrier channel with a deterministic owner driver.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn automatic_carrier_test_channel(
    initial: BtleAvailability,
) -> (AutomaticBtleCarrierTestDriver, AutomaticBtleCarrierPort) {
    let (backend, port) = automatic_btle_carrier_channel(initial);
    (AutomaticBtleCarrierTestDriver { backend }, port)
}

#[cfg(feature = "test-support")]
impl AutomaticBtleCarrierTestDriver {
    /// Publishes one readiness transition through the production monitor.
    pub fn publish_readiness(&self, availability: BtleAvailability) -> Result<bool, &'static str> {
        self.backend
            .readiness
            .publish(availability)
            .map_err(|_| "carrier readiness receiver closed")
    }

    /// Waits for the next production outbound request.
    pub async fn recv_outbound(&mut self) -> Option<AutomaticBtleCarrierTestRequest> {
        self.backend
            .recv_outbound()
            .await
            .map(|request| AutomaticBtleCarrierTestRequest { request })
    }
}

#[cfg(feature = "test-support")]
impl AutomaticBtleCarrierTestRequest {
    /// Completes with ambiguous socket-style unavailability.
    pub fn fail_ambiguous_unavailable(self) -> Result<(), &'static str> {
        self.request
            .complete_error(DriverError::new(
                DriverErrorKind::Unavailable,
                "test ambiguous socket unavailability",
            ))
            .then_some(())
            .ok_or("outbound request receiver closed")
    }

    /// Completes with carrier-owner-proven adapter/epoch absence.
    pub fn fail_owner_unavailable(self) -> Result<(), &'static str> {
        self.request
            .complete_error(DriverError::owner_unavailable(
                "test carrier owner unavailable",
            ))
            .then_some(())
            .ok_or("outbound request receiver closed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AvailabilityReason;
    use aster_contact::{
        CarrierPeerEvidence, ContactError, ContactErrorKind, ContactFuture, ContactPreflight,
        ContactRequestHandler, FramedContact, FramedContactCapabilities, FramedRecordHeader,
        OrderedContact, TransientLocator,
    };
    use std::{
        future::Future,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        time::Duration,
    };

    const TEST_WAIT: Duration = Duration::from_secs(1);

    async fn bounded<T>(future: impl Future<Output = T>) -> T {
        tokio::time::timeout(TEST_WAIT, future)
            .await
            .expect("automatic carrier test wait exceeded one second")
    }

    struct TestOrderedContact {
        closes: Arc<AtomicUsize>,
        framed: Option<Arc<TestFramedContact>>,
        responds: bool,
    }

    impl TestOrderedContact {
        fn tracked() -> (Arc<dyn OrderedContact>, Arc<AtomicUsize>) {
            let closes = Arc::new(AtomicUsize::new(0));
            (
                Arc::new(Self {
                    closes: closes.clone(),
                    framed: None,
                    responds: false,
                }),
                closes,
            )
        }

        fn tracked_framed() -> (
            Arc<dyn OrderedContact>,
            Arc<AtomicUsize>,
            Arc<TestFramedContact>,
        ) {
            let closes = Arc::new(AtomicUsize::new(0));
            let framed = Arc::new(TestFramedContact::new());
            (
                Arc::new(Self {
                    closes: Arc::clone(&closes),
                    framed: Some(Arc::clone(&framed)),
                    responds: false,
                }),
                closes,
                framed,
            )
        }

        fn responding() -> (Arc<dyn OrderedContact>, Arc<AtomicUsize>) {
            let closes = Arc::new(AtomicUsize::new(0));
            (
                Arc::new(Self {
                    closes: Arc::clone(&closes),
                    framed: None,
                    responds: true,
                }),
                closes,
            )
        }

        fn unsupported<T>() -> ContactFuture<'static, T> {
            Box::pin(async {
                Err(ContactError::new(
                    ContactErrorKind::Unsupported,
                    "unused test operation",
                ))
            })
        }
    }

    impl OrderedContact for TestOrderedContact {
        fn peer_evidence(&self) -> CarrierPeerEvidence {
            CarrierPeerEvidence::UnauthenticatedLocator {
                transient_locator: TransientLocator::new(vec![1]).unwrap(),
            }
        }

        fn max_frame_bytes(&self) -> usize {
            self.framed.as_ref().map_or(1, |_| 4096 + 17)
        }

        fn framed_capabilities(&self) -> Option<FramedContactCapabilities> {
            self.framed.as_ref().map(|_| FramedContactCapabilities {
                offered_fragment_bytes: 4096,
            })
        }

        fn activate_framed(self: Arc<Self>) -> Result<Arc<dyn FramedContact>, ContactError> {
            self.framed
                .as_ref()
                .map(|framed| Arc::clone(framed) as Arc<dyn FramedContact>)
                .ok_or_else(|| {
                    ContactError::new(
                        ContactErrorKind::Unsupported,
                        "test contact does not support framed mode",
                    )
                })
        }

        fn request_with_total_limit<'a>(
            &'a self,
            _request: &'a [u8],
            _total_limit: usize,
        ) -> ContactFuture<'a, Vec<u8>> {
            Self::unsupported()
        }

        fn request_with_total_limit_checked<'a>(
            &'a self,
            _request: &'a [u8],
            _total_limit: usize,
            _before_write: ContactPreflight<'a>,
        ) -> ContactFuture<'a, Vec<u8>> {
            Self::unsupported()
        }

        fn respond_once_with_total_limit<'a>(
            &'a self,
            _total_limit: usize,
            handler: ContactRequestHandler<'a>,
        ) -> ContactFuture<'a, bool> {
            if !self.responds {
                return Self::unsupported();
            }
            Box::pin(async move {
                let (_, complete) = handler(&[])?;
                Ok(complete)
            })
        }

        fn finish_as_initiator(&self) -> ContactFuture<'_, ()> {
            Self::unsupported()
        }

        fn finish_as_responder(&self) -> ContactFuture<'_, ()> {
            Self::unsupported()
        }

        fn close(&self) {
            self.closes.fetch_add(1, Ordering::SeqCst);
            if let Some(framed) = &self.framed {
                framed.close();
            }
        }
    }

    struct TestFramedContact {
        closed: AtomicBool,
        closes: Arc<AtomicUsize>,
        signal: watch::Sender<bool>,
    }

    impl TestFramedContact {
        fn new() -> Self {
            let (signal, _) = watch::channel(false);
            Self {
                closed: AtomicBool::new(false),
                closes: Arc::new(AtomicUsize::new(0)),
                signal,
            }
        }

        fn wait_for_close<T>(&self) -> ContactFuture<'_, T> {
            Box::pin(async move {
                let mut closed = self.signal.subscribe();
                if !*closed.borrow() {
                    let _ = closed.changed().await;
                }
                Err(ContactError::new(
                    ContactErrorKind::Unavailable,
                    "test framed contact closed",
                ))
            })
        }
    }

    impl FramedContact for TestFramedContact {
        fn read_header(&self) -> ContactFuture<'_, FramedRecordHeader> {
            self.wait_for_close()
        }

        fn read_body_exact(&self, _declared_length: u32) -> ContactFuture<'_, Vec<u8>> {
            self.wait_for_close()
        }

        fn write_record<'a>(&'a self, _tag: u8, _body: &'a [u8]) -> ContactFuture<'a, ()> {
            self.wait_for_close()
        }

        fn max_frame_bytes(&self) -> usize {
            4096 + 17
        }

        fn operation_timeout(&self) -> Duration {
            TEST_WAIT
        }

        fn close(&self) {
            if !self.closed.swap(true, Ordering::SeqCst) {
                self.closes.fetch_add(1, Ordering::SeqCst);
                self.signal.send_replace(true);
            }
        }
    }

    fn activating_channel() -> (AutomaticBtleCarrierBackend, AutomaticBtleCarrierPort) {
        automatic_btle_carrier_channel(BtleAvailability::Unavailable(
            AvailabilityReason::Activating,
        ))
    }

    #[tokio::test]
    async fn one_outbound_request_owns_the_port_until_backend_completion() {
        let (mut backend, port) = activating_channel();
        let (_, outbound, _) = port.into_parts();
        let outbound = Arc::new(outbound);
        let first = tokio::spawn({
            let outbound = outbound.clone();
            async move { outbound.open(OpenCancellation::new()).await }
        });
        let request = bounded(backend.recv_outbound()).await.unwrap();

        let Err(second) = bounded(outbound.open(OpenCancellation::new())).await else {
            panic!("a second outbound request must be rejected");
        };
        assert_eq!(second.kind(), DriverErrorKind::Unavailable);

        assert!(request.complete_error(DriverError::new(
            DriverErrorKind::Transport,
            "test carrier failure",
        )));
        let Err(first) = bounded(first).await.unwrap() else {
            panic!("the backend failure must finish the first request");
        };
        assert_eq!(first.kind(), DriverErrorKind::Transport);

        let next = tokio::spawn({
            let outbound = outbound.clone();
            async move { outbound.open(OpenCancellation::new()).await }
        });
        let request = bounded(backend.recv_outbound()).await.unwrap();
        assert!(request.complete_error(DriverError::new(
            DriverErrorKind::Transport,
            "next carrier failure",
        )));
        let Err(next) = bounded(next).await.unwrap() else {
            panic!("backend retirement must release the outbound permit");
        };
        assert_eq!(next.kind(), DriverErrorKind::Transport);
    }

    #[tokio::test]
    async fn cancelled_outbound_keeps_ownership_until_backend_retires_it() {
        let (mut backend, port) = activating_channel();
        let (_, outbound, _) = port.into_parts();
        let cancellation = OpenCancellation::new();
        let opened = outbound.open(cancellation.clone());
        tokio::pin!(opened);
        assert!(futures::poll!(&mut opened).is_pending());
        let request = bounded(backend.recv_outbound()).await.unwrap();
        let backend_cancellation = request.cancellation();

        cancellation.cancel();
        bounded(backend_cancellation.cancelled()).await;
        assert!(futures::poll!(&mut opened).is_pending());
        let Err(second) = bounded(outbound.open(OpenCancellation::new())).await else {
            panic!("backend retirement must retain single-request ownership");
        };
        assert_eq!(second.kind(), DriverErrorKind::Unavailable);
        assert!(request.complete_error(DriverError::new(
            DriverErrorKind::Transport,
            "late carrier result",
        )));
        let Err(error) = bounded(opened.as_mut()).await else {
            panic!("a cancelled outbound request must fail");
        };
        assert_eq!(error.kind(), DriverErrorKind::Cancelled);
    }

    #[tokio::test]
    async fn aborting_outbound_cancels_backend_work() {
        let (mut backend, port) = activating_channel();
        let (_, outbound, _) = port.into_parts();
        let opened = tokio::spawn(async move { outbound.open(OpenCancellation::new()).await });
        let request = bounded(backend.recv_outbound()).await.unwrap();
        let cancellation = request.cancellation();

        opened.abort();
        let _ = bounded(opened).await;
        bounded(cancellation.cancelled()).await;
    }

    #[tokio::test]
    async fn closed_backend_fails_outbound_without_waiting() {
        let (backend, port) = activating_channel();
        let (_, outbound, _) = port.into_parts();
        drop(backend);

        let Err(error) = bounded(outbound.open(OpenCancellation::new())).await else {
            panic!("a closed backend must fail the outbound request");
        };
        assert_eq!(error.kind(), DriverErrorKind::Unavailable);
        assert!(error.authorizes_reselection());
    }

    #[tokio::test]
    async fn backend_socket_unavailable_does_not_authorize_reselection() {
        let (mut backend, port) = activating_channel();
        let (_, outbound, _) = port.into_parts();
        let opened = tokio::spawn(async move { outbound.open(OpenCancellation::new()).await });
        let request = bounded(backend.recv_outbound()).await.unwrap();
        assert!(request.complete_error(DriverError::new(
            DriverErrorKind::Unavailable,
            "ambiguous socket failure",
        )));

        let Err(error) = bounded(opened).await.unwrap() else {
            panic!("an ambiguous backend failure must fail the open");
        };
        assert_eq!(error.kind(), DriverErrorKind::Unavailable);
        assert!(!error.authorizes_reselection());
    }

    #[tokio::test]
    async fn readiness_generation_exposes_coalesced_loss() {
        let (backend, port) = activating_channel();
        let publisher = backend.readiness_publisher();
        let (mut readiness, _, _) = port.into_parts();
        assert_eq!(readiness.current().generation(), 0);
        assert_eq!(publisher.publish(BtleAvailability::Available), Ok(true));
        assert_eq!(
            publisher.publish(BtleAvailability::Unavailable(
                AvailabilityReason::BluezUnavailable,
            )),
            Ok(true)
        );
        assert_eq!(publisher.publish(BtleAvailability::Available), Ok(true));

        let observed = bounded(readiness.changed()).await.unwrap();
        assert_eq!(observed.availability(), BtleAvailability::Available);
        assert_eq!(observed.generation(), 3);
    }

    #[test]
    fn duplicate_readiness_does_not_advance_generation() {
        let (backend, port) = activating_channel();
        let publisher = backend.readiness_publisher();
        let (mut readiness, _, _) = port.into_parts();
        assert_eq!(
            publisher.publish(BtleAvailability::Unavailable(
                AvailabilityReason::Activating,
            )),
            Ok(false)
        );
        assert_eq!(readiness.current().generation(), 0);
    }

    #[test]
    fn readiness_publication_fails_closed_on_exhaustion_or_port_loss() {
        let (backend, port) = activating_channel();
        let publisher = backend.readiness_publisher();
        backend
            .readiness
            .readiness
            .send_replace(AutomaticBtleCarrierReadiness {
                availability: BtleAvailability::Unavailable(AvailabilityReason::Activating),
                generation: u64::MAX,
            });
        assert_eq!(
            publisher.publish(BtleAvailability::Available),
            Err(ReadinessPublishError::GenerationExhausted)
        );

        drop(port);
        assert_eq!(
            publisher.publish(BtleAvailability::Available),
            Err(ReadinessPublishError::PortClosed)
        );
    }

    #[test]
    fn queued_inbound_carrier_closes_when_receiver_drops() {
        let (delivery, receiver) = mpsc::channel(1);
        let (contact, closes) = TestOrderedContact::tracked();
        let (carrier, mut release) = lease_ordered_contact(contact);
        assert!(deliver_carrier(&delivery, carrier));

        drop(receiver);
        assert_eq!(release.released.try_recv(), Ok(false));
        assert_eq!(closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn full_inbound_queue_closes_rejected_carrier() {
        let (delivery, _receiver) = mpsc::channel(1);
        let (first_contact, first_closes) = TestOrderedContact::tracked();
        let (first, mut first_release) = lease_ordered_contact(first_contact);
        let (second_contact, second_closes) = TestOrderedContact::tracked();
        let (second, mut second_release) = lease_ordered_contact(second_contact);
        assert!(deliver_carrier(&delivery, first));
        assert!(!deliver_carrier(&delivery, second));

        assert!(matches!(
            first_release.released.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(second_release.released.try_recv(), Ok(false));
        assert_eq!(first_closes.load(Ordering::SeqCst), 0);
        assert_eq!(second_closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn completed_outbound_carrier_closes_if_waiter_disappears() {
        let (completion, receiver) = oneshot::channel();
        let (contact, closes) = TestOrderedContact::tracked();
        let (carrier, mut release) = lease_ordered_contact(contact);
        assert!(complete_carrier(completion, Ok(carrier)));

        drop(receiver);
        assert_eq!(release.released.try_recv(), Ok(false));
        assert_eq!(closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn leased_contact_releases_when_agent_closes_or_drops_it() {
        for close_explicitly in [true, false] {
            let (contact, closes) = TestOrderedContact::tracked();
            let (carrier, mut release) = lease_ordered_contact(contact);
            let contact = carrier.into_contact();
            assert!(matches!(
                release.released.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));

            if close_explicitly {
                contact.close();
            } else {
                drop(contact);
            }

            assert_eq!(release.released.try_recv(), Ok(false));
            assert_eq!(closes.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn release_distinguishes_completed_responder_exchange() {
        let (contact, _closes) = TestOrderedContact::responding();
        let (carrier, mut release) = lease_ordered_contact(contact);
        let contact = carrier.into_contact();

        assert!(
            contact
                .respond_once_with_total_limit(1, Box::new(|_| Ok((Vec::new(), true))))
                .await
                .unwrap()
        );
        drop(contact);

        assert!(release.wait().await);
    }

    #[tokio::test]
    async fn release_reports_close_before_completed_responder_exchange() {
        let (contact, _closes) = TestOrderedContact::tracked();
        let (carrier, mut release) = lease_ordered_contact(contact);
        drop(carrier.into_contact());

        assert!(!release.wait().await);
    }

    #[test]
    fn linux_and_agent_close_one_leased_contact_only_once() {
        let (contact, closes) = TestOrderedContact::tracked();
        let (carrier, mut release) = lease_ordered_contact(contact);
        let contact = carrier.into_contact();

        release.close();
        contact.close();
        drop(contact);

        assert_eq!(release.released.try_recv(), Ok(false));
        assert_eq!(closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn dropping_linux_release_closes_agent_held_contact_once() {
        let (contact, closes) = TestOrderedContact::tracked();
        let (carrier, release) = lease_ordered_contact(contact);
        let contact = carrier.into_contact();

        drop(release);
        assert_eq!(closes.load(Ordering::SeqCst), 1);

        contact.close();
        drop(contact);
        assert_eq!(closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn framed_handoff_releases_only_after_the_last_framed_owner_drops() {
        // Mutations caught: keeping the lease in the ordered wrapper releases
        // it on old-wrapper drop; releasing on framed close can let Linux open
        // a second carrier while actor queues still hold the first one.
        let (contact, ordered_closes, framed_probe) = TestOrderedContact::tracked_framed();
        let (carrier, mut release) = lease_ordered_contact(contact);
        let ordered = carrier.into_contact();
        let framed = Arc::clone(&ordered)
            .activate_framed()
            .expect("framed handoff");
        let retained = Arc::clone(&framed);

        drop(ordered);
        assert!(matches!(
            release.released.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(ordered_closes.load(Ordering::SeqCst), 0);

        framed.close();
        drop(framed);
        assert!(matches!(
            release.released.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(framed_probe.closes.load(Ordering::SeqCst), 1);

        drop(retained);
        assert_eq!(release.released.try_recv(), Ok(false));
        assert_eq!(framed_probe.closes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn external_close_wakes_framed_waiters_before_the_lease_releases() {
        // Mutation caught: external close must stop both split halves, but it
        // must not release the Linux slot before the framed owner is gone.
        let (contact, ordered_closes, framed_probe) = TestOrderedContact::tracked_framed();
        let (carrier, mut release) = lease_ordered_contact(contact);
        let ordered = carrier.into_contact();
        let framed = ordered.activate_framed().expect("framed handoff");
        let read = tokio::spawn({
            let framed = Arc::clone(&framed);
            async move { framed.read_header().await }
        });
        let write = tokio::spawn({
            let framed = Arc::clone(&framed);
            async move { framed.write_record(10, b"blocked").await }
        });
        tokio::task::yield_now().await;

        release.close();
        assert_eq!(
            bounded(read).await.unwrap().unwrap_err().kind(),
            ContactErrorKind::Unavailable
        );
        assert_eq!(
            bounded(write).await.unwrap().unwrap_err().kind(),
            ContactErrorKind::Unavailable
        );
        assert!(matches!(
            release.released.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(ordered_closes.load(Ordering::SeqCst), 1);
        assert_eq!(framed_probe.closes.load(Ordering::SeqCst), 1);

        drop(framed);
        assert_eq!(release.released.try_recv(), Ok(false));
        assert_eq!(ordered_closes.load(Ordering::SeqCst), 1);
        assert_eq!(framed_probe.closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn failed_activation_keeps_the_ordered_lease_until_ordered_drop() {
        // Mutation caught: taking the lease before activation succeeds can
        // leak or release it when the capability is unsupported.
        let (contact, closes) = TestOrderedContact::tracked();
        let (carrier, mut release) = lease_ordered_contact(contact);
        let ordered = carrier.into_contact();

        let Err(error) = Arc::clone(&ordered).activate_framed() else {
            panic!("unsupported activation must fail");
        };
        assert_eq!(error.kind(), ContactErrorKind::Unsupported);
        assert!(matches!(
            release.released.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));

        drop(ordered);
        assert_eq!(release.released.try_recv(), Ok(false));
        assert_eq!(closes.load(Ordering::SeqCst), 1);
    }
}
