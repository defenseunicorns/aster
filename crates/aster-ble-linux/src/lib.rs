//! Linux BlueZ LE L2CAP transport implementation.

#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]

mod automatic_carrier;
mod bluez;
mod carrier_contact;
mod config;
mod controller;
mod controller_fingerprint;
mod controller_probe;
mod controller_resolver;
mod controller_selection;
mod discovery;
mod lifecycle;
mod peer;
mod platform;
mod policy;
mod rostered_lifecycle;
mod stream;

pub use aster_ble::{
    ASTER_ROSTER_BEACON_V1_BYTES, ASTER_ROSTER_SERVICE_UUID, AsterRosterBeaconV1,
    DiscoveryCredential, DiscoveryCredentialError, DiscoveryGeneration, DiscoveryRecordError,
    DiscoverySecret, LeasedDiscoveryCredentialSet,
};
pub use automatic_carrier::{
    AutomaticBtleCarrier, AutomaticBtleCarrierInbound, AutomaticBtleCarrierOutbound,
    AutomaticBtleCarrierPort, AutomaticBtleCarrierReadiness, AutomaticBtleCarrierReadinessMonitor,
};
pub use carrier_contact::{
    LinuxBtleCarrierContact, LinuxBtleCarrierContactFuture, LinuxBtleCarrierContactOperation,
};
pub use config::{
    AutomaticRosteredSupervisorConfig, BTLE_EVENT_MINIMUM_DIRECTIONAL_MTU_BYTES, ContactLimits,
    ControllerConfig, DriverConfig, FixedRole, LinkConfig, OpenRequest, RING1_MAXIMUM_DEADLINE,
    RING1_MAXIMUM_EXCHANGE_BYTES, RING1_MAXIMUM_FRAME_BYTES, RosteredAdapterConfig,
    RosteredDiscoveryConfig, RosteredSupervisorConfig, SupervisorConfig,
    ValidatedAutomaticRosteredSupervisorConfig, ValidatedConfig, ValidatedContactLimits,
    ValidatedControllerConfig, ValidatedLinkConfig, ValidatedRosteredDiscoveryConfig,
    ValidatedRosteredSupervisorConfig, ValidatedSupervisorConfig,
};
pub use controller::{
    AvailabilityReason, BTLE_OPERATOR_OUTPUT_CAPACITY, BtleAvailability, BtleCurrentStatus,
    BtleOperatorEvent, BtleOperatorOutput, BtleSupport,
};
pub use controller_probe::ControllerProbeLimits;
pub(crate) use controller_selection::{
    ControllerAdmission, ControllerCandidate, ControllerSnapshot, ProbeDisposition, ProbeReason,
    SupportTag,
};
pub use controller_selection::{
    ControllerAdmissionPolicy, ControllerFingerprint, ControllerSupportRow, ControllerUnsafeRule,
};
pub use discovery::{
    AttemptKind, CanonicalLocator, CanonicalLocatorError, DiscoveryAdmission, DiscoveryCandidate,
    ObservationOutcome, ObservationRejection, ScanSchedule, ScanStartOutcome, ScanState,
    ScanStopReason, ScanWindowCounters,
};
pub use lifecycle::{
    LinuxBtleCarrierSupervisor, SupervisorError, spawn_linux_btle_carrier_supervisor,
};
pub use platform::{
    BluezSocketFactory, OpenFuture, OpenedContact, SocketFactory, open_contact,
    open_contact_with_factory,
};
pub(crate) use policy::LifecycleCancellation;
pub use rostered_lifecycle::{
    LinuxRosteredBtleSupervisor, spawn_linux_rostered_btle_carrier_supervisor,
    spawn_resolving_linux_rostered_btle_carrier_supervisor,
};
pub use stream::{NegotiatedMtu, SocketOpen};

/// Deterministic production-boundary drivers for SDK integration tests.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod test_support {
    pub use crate::automatic_carrier::{
        AutomaticBtleCarrierTestDriver, AutomaticBtleCarrierTestRequest,
        automatic_carrier_test_channel,
    };
    pub use crate::rostered_lifecycle::{LinuxSupervisorTestTerminal, controlled_linux_supervisor};
}

use std::{
    error::Error,
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Notify,
};

/// Closed failure categories surfaced by the Linux platform driver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DriverErrorKind {
    /// Invalid local configuration.
    Configuration,
    /// Configured controller, permission, or peer is currently unavailable.
    Unavailable,
    /// A bounded platform operation exceeded its deadline.
    Timeout,
    /// The caller cancelled the in-flight platform operation.
    Cancelled,
    /// An unexpected transport or BlueZ failure occurred.
    Transport,
    /// An unauthenticated connection failed local peer or link admission.
    PeerRejected,
}

/// Sanitized Linux driver error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DriverError {
    kind: DriverErrorKind,
    detail: &'static str,
    reselection_authority: bool,
    platform_failure: Option<PlatformFailure>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PlatformFailure {
    CleanupUnconfirmed,
    SignalOverflow,
}

impl DriverError {
    /// Creates an error from a closed category and non-sensitive static detail.
    pub const fn new(kind: DriverErrorKind, detail: &'static str) -> Self {
        Self {
            kind,
            detail,
            reselection_authority: false,
            platform_failure: None,
        }
    }

    pub(crate) const fn owner_unavailable(detail: &'static str) -> Self {
        Self {
            kind: DriverErrorKind::Unavailable,
            detail,
            reselection_authority: true,
            platform_failure: None,
        }
    }

    pub(crate) const fn platform_cleanup_unconfirmed(detail: &'static str) -> Self {
        Self {
            kind: DriverErrorKind::Transport,
            detail,
            reselection_authority: false,
            platform_failure: Some(PlatformFailure::CleanupUnconfirmed),
        }
    }

    pub(crate) const fn platform_signal_overflow() -> Self {
        Self {
            kind: DriverErrorKind::Transport,
            detail: "BlueZ signal capacity was exceeded",
            reselection_authority: false,
            platform_failure: Some(PlatformFailure::SignalOverflow),
        }
    }

    /// Closed error category.
    pub const fn kind(&self) -> DriverErrorKind {
        self.kind
    }

    /// Sanitized diagnostic without controller or peer locators.
    pub const fn detail(&self) -> &'static str {
        self.detail
    }

    /// Whether the carrier owner proved adapter/epoch absence and therefore
    /// authorizes Event to reselect another adapter.
    pub const fn authorizes_reselection(&self) -> bool {
        self.reselection_authority
    }

    /// Whether the platform can still own a resource after this failure.
    pub(crate) const fn cleanup_unconfirmed(&self) -> bool {
        matches!(
            self.platform_failure,
            Some(PlatformFailure::CleanupUnconfirmed)
        )
    }

    pub(crate) const fn signal_overflowed(&self) -> bool {
        matches!(self.platform_failure, Some(PlatformFailure::SignalOverflow))
    }
}

impl fmt::Display for DriverError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Linux BTLE {:?}: {}", self.kind, self.detail)
    }
}

impl Error for DriverError {}

const fn configuration(detail: &'static str) -> DriverError {
    DriverError::new(DriverErrorKind::Configuration, detail)
}

/// Async byte stream accepted by the adapter-neutral carrier.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

/// Type-erased platform byte stream used at the injected factory seam.
pub type BoxedStream = Box<dyn AsyncStream>;

/// Cloneable cancellation signal for one platform-open attempt.
#[derive(Clone, Debug, Default)]
pub struct OpenCancellation {
    inner: Arc<OpenCancellationInner>,
}

#[derive(Debug, Default)]
struct OpenCancellationInner {
    cancelled: AtomicBool,
    notify: Notify,
}

impl OpenCancellation {
    /// Creates a signal in the active state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancels current and future waiters.
    pub fn cancel(&self) {
        if !self.inner.cancelled.swap(true, Ordering::AcqRel) {
            self.inner.notify.notify_waiters();
        }
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    pub(crate) async fn cancelled(&self) {
        loop {
            let notified = self.inner.notify.notified();
            if self.inner.cancelled.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }
}
