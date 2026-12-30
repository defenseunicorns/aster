use crate::cleanup::{
    CleanupCapacityError, CleanupLease, CleanupLeaseError, CleanupQuarantine, process_quarantine,
};
#[cfg(all(feature = "linux-btle", target_os = "linux"))]
use aster_contact::TransientLocator;
use aster_node::{
    AuthorizedEventAdapterPort, AuthorizedEventRoster, EventCarrierConstraint,
    EventRouteAuthorizationError, EventTransportKind, NodeError, NodeOperatorOutputPolicy,
    PendingNode, RunningNode, SelectedForwardingConfig, StableCarrierId,
    TransportNeutralNodeConfig, begin_externally_supervised_transport_neutral_node_with_forwarding,
    begin_supervised_node_with_pending_iroh_event_peer,
};
use std::{error::Error, fmt, sync::Arc, time::Duration};
use std::{future::Future, pin::Pin};

#[cfg(test)]
use crate::test_support::{CleanupGate, CleanupOutcome, TestResource};

const INLINE_RETIREMENT_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct StartupCancellation {
    inner: Arc<StartupCancellationInner>,
}

struct StartupCancellationInner {
    cancelled: std::sync::Mutex<bool>,
    changed: tokio::sync::watch::Sender<bool>,
}

impl StartupCancellation {
    // Construction is explicit at agent startup; exposing `Default` would
    // recreate part of the generic public surface this integration avoids.
    #[cfg(any(test, feature = "agent-startup-internal"))]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        let (changed, _) = tokio::sync::watch::channel(false);
        Self {
            inner: Arc::new(StartupCancellationInner {
                cancelled: std::sync::Mutex::new(false),
                changed,
            }),
        }
    }

    #[cfg(any(test, feature = "agent-startup-internal"))]
    pub fn cancel(&self) {
        let mut cancelled = self
            .inner
            .cancelled
            .lock()
            .expect("startup cancellation lock");
        if !*cancelled {
            *cancelled = true;
            self.inner.changed.send_replace(true);
        }
    }

    #[cfg(feature = "agent-startup-internal")]
    pub fn is_cancelled(&self) -> bool {
        *self
            .inner
            .cancelled
            .lock()
            .expect("startup cancellation lock")
    }

    pub(crate) fn commit<T, U>(&self, value: T, commit: impl FnOnce(T) -> U) -> Result<U, T> {
        let cancelled = self
            .inner
            .cancelled
            .lock()
            .expect("startup cancellation lock");
        if *cancelled {
            return Err(value);
        }
        Ok(commit(value))
    }

    #[cfg(feature = "agent-startup-internal")]
    pub fn commit_server_spawn(&self, spawn: Box<dyn FnOnce() + '_>) -> bool {
        self.commit((), |_| spawn()).is_ok()
    }

    #[cfg(feature = "agent-startup-internal")]
    pub fn commit_ready_publication(
        &self,
        publish: Box<dyn FnOnce() -> bool + '_>,
    ) -> Option<bool> {
        self.commit((), |_| publish()).ok()
    }

    async fn cancelled(&self) {
        let mut changed = self.inner.changed.subscribe();
        while !*changed.borrow_and_update() && changed.changed().await.is_ok() {}
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Retirement {
    Confirmed,
    #[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
    Unconfirmed,
    Quarantined,
}

pub(crate) enum RetainedResource<T, E> {
    Owned(Option<T>),
    Retiring(Pin<Box<dyn Future<Output = Result<(), E>> + Send>>),
    Quarantined,
    Confirmed,
}

impl<T, E> RetainedResource<T, E>
where
    T: Send + 'static,
    E: Send + 'static,
{
    pub(crate) fn new(owner: T) -> Self {
        Self::Owned(Some(owner))
    }

    fn as_ref(&self) -> Option<&T> {
        match self {
            Self::Owned(Some(owner)) => Some(owner),
            Self::Owned(None) | Self::Retiring(_) | Self::Quarantined | Self::Confirmed => None,
        }
    }

    fn as_mut(&mut self) -> Option<&mut T> {
        match self {
            Self::Owned(Some(owner)) => Some(owner),
            Self::Owned(None) | Self::Retiring(_) | Self::Quarantined | Self::Confirmed => None,
        }
    }

    fn take_owned(&mut self) -> Option<T> {
        match self {
            Self::Owned(owner) => owner.take(),
            Self::Retiring(_) | Self::Quarantined | Self::Confirmed => None,
        }
    }

    pub(crate) async fn retire_with<F, Fut>(&mut self, start: F) -> Result<Retirement, E>
    where
        F: FnOnce(T) -> Fut,
        Fut: Future<Output = Result<(), E>> + Send + 'static,
    {
        self.retire_with_quarantine_if(start, |_| false).await
    }

    pub(crate) async fn retire_with_quarantine_if<F, Fut, C>(
        &mut self,
        start: F,
        quarantine_error: C,
    ) -> Result<Retirement, E>
    where
        F: FnOnce(T) -> Fut,
        Fut: Future<Output = Result<(), E>> + Send + 'static,
        C: FnOnce(&E) -> bool,
    {
        if let Self::Owned(owner) = self {
            let owner = owner.take().expect("owned retirement resource");
            *self = Self::Retiring(Box::pin(start(owner)));
        }
        let result = match self {
            Self::Retiring(retirement) => retirement.as_mut().await,
            Self::Quarantined => return Ok(Retirement::Quarantined),
            Self::Confirmed => return Ok(Retirement::Confirmed),
            Self::Owned(_) => unreachable!("retirement future installed above"),
        };
        match result {
            Ok(()) => {
                *self = Self::Confirmed;
                Ok(Retirement::Confirmed)
            }
            Err(error) => {
                *self = if quarantine_error(&error) {
                    Self::Quarantined
                } else {
                    Self::Confirmed
                };
                Err(error)
            }
        }
    }
}

pub(crate) struct RuntimePayload {
    node: Option<RetainedResource<RunningNode, NodeError>>,
    pending_node: Option<RetainedResource<PendingNode, NodeError>>,
    iroh_owner: Option<RetainedResource<aster_iroh::IrohEndpointOwner, aster_iroh::IrohError>>,
    iroh_port: Option<aster_iroh::IrohNodePort>,
    iroh_route: Option<AuthorizedEventAdapterPort>,
    #[cfg(all(feature = "linux-btle", target_os = "linux"))]
    btle:
        Option<RetainedResource<crate::btle::RunningLinuxBtle, crate::btle::LinuxBtleStartupError>>,
    #[cfg(all(feature = "linux-btle", target_os = "linux"))]
    btle_credential_authority: Option<Box<dyn Send>>,
    cleanup_error: Option<AsterRuntimeShutdownError>,
    #[cfg(test)]
    cleanup: CleanupGate,
    #[cfg(test)]
    resources: Vec<TestResource>,
    #[cfg(any(test, feature = "test-support"))]
    injected_software_fault: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(any(test, feature = "test-support"))]
    injected_unconfirmed_retirement: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl RuntimePayload {
    fn empty() -> Self {
        Self {
            node: None,
            pending_node: None,
            iroh_owner: None,
            iroh_port: None,
            iroh_route: None,
            #[cfg(all(feature = "linux-btle", target_os = "linux"))]
            btle: None,
            #[cfg(all(feature = "linux-btle", target_os = "linux"))]
            btle_credential_authority: None,
            cleanup_error: None,
            #[cfg(test)]
            cleanup: CleanupGate::confirmed(),
            #[cfg(test)]
            resources: Vec::new(),
            #[cfg(any(test, feature = "test-support"))]
            injected_software_fault: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(any(test, feature = "test-support"))]
            injected_unconfirmed_retirement: std::sync::Arc::new(
                std::sync::atomic::AtomicBool::new(false),
            ),
        }
    }

    pub(crate) async fn retire(&mut self) -> Retirement {
        self.close_admission();
        #[cfg(any(test, feature = "test-support"))]
        if self
            .injected_unconfirmed_retirement
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Retirement::Unconfirmed;
        }
        #[cfg(all(feature = "linux-btle", target_os = "linux"))]
        let mut aggregate_retirement = Retirement::Confirmed;
        #[cfg(not(all(feature = "linux-btle", target_os = "linux")))]
        let aggregate_retirement = Retirement::Confirmed;

        #[cfg(test)]
        {
            match self.cleanup.retire().await {
                CleanupOutcome::Confirmed => {}
                CleanupOutcome::Panic | CleanupOutcome::Pending => {
                    unreachable!("incomplete cleanup must not return")
                }
                CleanupOutcome::Unconfirmed => return Retirement::Unconfirmed,
                CleanupOutcome::Quarantined => return Retirement::Quarantined,
            }
        }

        #[cfg(all(feature = "linux-btle", target_os = "linux"))]
        if let Some(btle) = self.btle.as_mut() {
            let result = btle
                .retire_with_quarantine_if(
                    |btle| btle.shutdown(),
                    |error| linux_btle_cleanup_retirement(error) == Retirement::Quarantined,
                )
                .await;
            match result {
                Ok(Retirement::Quarantined) => {
                    aggregate_retirement = Retirement::Quarantined;
                }
                Ok(Retirement::Confirmed | Retirement::Unconfirmed) => {}
                Err(error) => {
                    let retirement = linux_btle_cleanup_retirement(&error);
                    self.record_cleanup_error(AsterRuntimeShutdownError::LinuxBtle(error));
                    if retirement == Retirement::Quarantined {
                        aggregate_retirement = retirement;
                    }
                }
            }
        }
        let node_error = if let Some(pending) = self.pending_node.as_mut() {
            pending
                .retire_with(|pending| pending.shutdown())
                .await
                .err()
        } else if let Some(node) = self.node.as_mut() {
            node.retire_with(|node| async move { node.shutdown().await.map(|_receipt| ()) })
                .await
                .err()
        } else {
            None
        };
        if let Some(error) = node_error {
            self.record_cleanup_error(AsterRuntimeShutdownError::Node(error));
        }
        self.iroh_route.take();
        self.iroh_port.take();
        if let Some(owner) = self.iroh_owner.as_mut()
            && let Err(error) = owner.retire_with(|owner| owner.shutdown()).await
        {
            self.record_cleanup_error(AsterRuntimeShutdownError::Iroh(error));
        }

        #[cfg(test)]
        for resource in &mut self.resources {
            resource.confirm_retired();
        }

        aggregate_retirement
    }

    fn record_cleanup_error(&mut self, error: AsterRuntimeShutdownError) {
        if self.cleanup_error.is_none() {
            self.cleanup_error = Some(error);
        }
    }

    fn take_cleanup_error(&mut self) -> Option<AsterRuntimeShutdownError> {
        self.cleanup_error.take()
    }

    fn copy_unconfirmed_cleanup_error(&self) -> Option<AsterRuntimeShutdownError> {
        match self.cleanup_error.as_ref()? {
            #[cfg(all(feature = "linux-btle", target_os = "linux"))]
            AsterRuntimeShutdownError::LinuxBtle(error)
                if linux_btle_cleanup_retirement(error) == Retirement::Quarantined =>
            {
                Some(AsterRuntimeShutdownError::LinuxBtle(*error))
            }
            AsterRuntimeShutdownError::RetirementUnconfirmed
            | AsterRuntimeShutdownError::CleanupLease
            | AsterRuntimeShutdownError::Node(_)
            | AsterRuntimeShutdownError::Iroh(_) => None,
            #[cfg(all(feature = "linux-btle", target_os = "linux"))]
            AsterRuntimeShutdownError::LinuxBtle(_) => None,
        }
    }

    fn close_admission(&self) {
        if let Some(pending) = self
            .pending_node
            .as_ref()
            .and_then(RetainedResource::as_ref)
        {
            pending.close_admission();
        }
        if let Some(node) = self.node.as_ref().and_then(RetainedResource::as_ref) {
            node.close_admission();
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(cleanup: CleanupGate) -> Self {
        let mut payload = Self::empty();
        payload.cleanup = cleanup;
        payload
    }

    #[cfg(test)]
    pub(crate) fn record_cleanup_error_for_test(&mut self, error: AsterRuntimeShutdownError) {
        self.record_cleanup_error(error);
    }

    #[cfg(test)]
    pub(crate) fn has_cleanup_error_for_test(&self) -> bool {
        self.cleanup_error.is_some()
    }

    #[cfg(test)]
    pub(crate) fn take_cleanup_error_for_test(&mut self) -> Option<AsterRuntimeShutdownError> {
        self.take_cleanup_error()
    }

    #[cfg(test)]
    fn acquire_for_test(&mut self, resource: TestResource) {
        self.resources.push(resource);
    }

    fn install_node(&mut self, node: RunningNode) {
        debug_assert!(self.node.is_none());
        debug_assert!(self.pending_node.is_none());
        self.node = Some(RetainedResource::new(node));
    }

    fn install_pending_node(&mut self, node: PendingNode) {
        debug_assert!(self.node.is_none());
        debug_assert!(self.pending_node.is_none());
        self.pending_node = Some(RetainedResource::new(node));
    }

    fn node(&self) -> &RunningNode {
        self.node
            .as_ref()
            .and_then(RetainedResource::as_ref)
            .expect("running runtime node")
    }

    fn install_iroh(
        &mut self,
        owner: aster_iroh::IrohEndpointOwner,
        port: aster_iroh::IrohNodePort,
    ) {
        debug_assert!(self.iroh_owner.is_none());
        debug_assert!(self.iroh_port.is_none());
        self.iroh_owner = Some(RetainedResource::new(owner));
        self.iroh_port = Some(port);
    }

    fn install_iroh_route(&mut self, route: AuthorizedEventAdapterPort) {
        debug_assert!(self.iroh_route.is_none());
        self.iroh_route = Some(route);
    }

    #[cfg(test)]
    fn iroh_port(&self) -> Option<&aster_iroh::IrohNodePort> {
        self.iroh_port.as_ref()
    }

    fn confirm_transport_custody(&self) -> Result<(), AsterRuntimeStartupError> {
        if let Some(port) = self.iroh_port.as_ref() {
            port.validate_live()
                .map_err(crate::iroh::IrohStartupError::Carrier)
                .map_err(AsterRuntimeStartupError::Iroh)?;
        }
        Ok(())
    }

    #[cfg(all(feature = "linux-btle", target_os = "linux"))]
    fn install_btle(&mut self, btle: crate::btle::RunningLinuxBtle) {
        debug_assert!(self.btle.is_none());
        self.btle = Some(RetainedResource::new(btle));
    }

    #[cfg(all(feature = "linux-btle", target_os = "linux"))]
    fn install_btle_credential_authority(&mut self, authority: Option<Box<dyn Send>>) {
        debug_assert!(self.btle_credential_authority.is_none());
        self.btle_credential_authority = authority;
    }

    #[cfg(all(test, feature = "linux-btle", target_os = "linux"))]
    fn btle(&self) -> Option<&crate::btle::RunningLinuxBtle> {
        self.btle.as_ref().and_then(RetainedResource::as_ref)
    }
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
pub(crate) fn linux_btle_cleanup_retirement(
    error: &crate::btle::LinuxBtleStartupError,
) -> Retirement {
    if error.cleanup_is_unconfirmed() {
        Retirement::Quarantined
    } else {
        Retirement::Confirmed
    }
}

pub(crate) struct StartingAsterRuntime {
    lease: Option<CleanupLease>,
    payload: Option<RuntimePayload>,
}

pub struct RunningAsterRuntime {
    lease: Option<CleanupLease>,
    payload: Option<RuntimePayload>,
}

/// Feature-gated deterministic fault control for integration tests.
#[cfg(feature = "test-support")]
#[doc(hidden)]
#[derive(Clone)]
pub struct RuntimeTestControl {
    software_fault: std::sync::Arc<std::sync::atomic::AtomicBool>,
    unconfirmed_retirement: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(feature = "test-support")]
impl RuntimeTestControl {
    pub fn inject_software_fault(&self) {
        self.software_fault
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub fn force_unconfirmed_retirement(&self) {
        self.unconfirmed_retirement
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

struct ShutdownAsterRuntime {
    lease: Option<CleanupLease>,
    payload: Option<RuntimePayload>,
}

#[derive(Debug)]
pub enum AsterRuntimeShutdownError {
    RetirementUnconfirmed,
    CleanupLease,
    Node(NodeError),
    Iroh(aster_iroh::IrohError),
    #[cfg(all(feature = "linux-btle", target_os = "linux"))]
    LinuxBtle(crate::btle::LinuxBtleStartupError),
}

impl fmt::Display for AsterRuntimeShutdownError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RetirementUnconfirmed => formatter.write_str("runtime cleanup is unconfirmed"),
            Self::CleanupLease => formatter.write_str("runtime cleanup lease release failed"),
            Self::Node(error) => write!(formatter, "{error}"),
            Self::Iroh(error) => write!(formatter, "{error}"),
            #[cfg(all(feature = "linux-btle", target_os = "linux"))]
            Self::LinuxBtle(error) => write!(formatter, "{error}"),
        }
    }
}

impl Error for AsterRuntimeShutdownError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Node(error) => Some(error),
            Self::Iroh(error) => Some(error),
            #[cfg(all(feature = "linux-btle", target_os = "linux"))]
            Self::LinuxBtle(error) => Some(error),
            Self::RetirementUnconfirmed | Self::CleanupLease => None,
        }
    }
}

impl AsterRuntimeShutdownError {
    /// Reports whether aggregate ownership was retired despite a cleanup error.
    pub const fn retirement_is_confirmed(&self) -> bool {
        match self {
            Self::Node(_) | Self::Iroh(_) => true,
            Self::RetirementUnconfirmed | Self::CleanupLease => false,
            #[cfg(all(feature = "linux-btle", target_os = "linux"))]
            Self::LinuxBtle(error) => !error.cleanup_is_unconfirmed(),
        }
    }
}

impl StartingAsterRuntime {
    pub(crate) fn reserve_process() -> Result<Self, CleanupCapacityError> {
        Self::reserve(process_quarantine(), RuntimePayload::empty())
    }

    fn reserve(
        quarantine: &CleanupQuarantine,
        payload: RuntimePayload,
    ) -> Result<Self, CleanupCapacityError> {
        let lease = quarantine.reserve()?;
        Ok(Self {
            lease: Some(lease),
            payload: Some(payload),
        })
    }

    pub(crate) fn commit(mut self) -> RunningAsterRuntime {
        RunningAsterRuntime {
            lease: self.lease.take(),
            payload: self.payload.take(),
        }
    }

    #[cfg(test)]
    fn install_node(&mut self, node: RunningNode) {
        self.payload
            .as_mut()
            .expect("starting runtime payload")
            .install_node(node);
    }

    fn install_pending_node(&mut self, node: PendingNode) {
        self.payload
            .as_mut()
            .expect("starting runtime payload")
            .install_pending_node(node);
    }

    async fn wait_for_pending_iroh_port(&mut self) -> Result<(), NodeError> {
        self.payload
            .as_mut()
            .expect("starting runtime payload")
            .pending_node
            .as_mut()
            .and_then(RetainedResource::as_mut)
            .expect("pending Iroh node")
            .wait_until_ready_for_port()
            .await
    }

    async fn supply_pending_iroh_port(
        &mut self,
        port: aster_iroh::IrohNodePort,
    ) -> Result<(), NodeError> {
        let payload = self.payload.as_mut().expect("starting runtime payload");
        payload
            .pending_node
            .as_mut()
            .and_then(RetainedResource::as_mut)
            .expect("pending Iroh node")
            .supply_port_in_place(port)
            .await?;
        let pending = payload
            .pending_node
            .as_mut()
            .and_then(RetainedResource::take_owned)
            .expect("completed pending Iroh node");
        payload.pending_node = None;
        payload.install_node(pending.into_running()?);
        Ok(())
    }

    async fn finish_pending_node(&mut self) -> Result<(), NodeError> {
        let payload = self.payload.as_mut().expect("starting runtime payload");
        payload
            .pending_node
            .as_mut()
            .and_then(RetainedResource::as_mut)
            .expect("pending node")
            .wait_until_ready()
            .await?;
        let pending = payload
            .pending_node
            .as_mut()
            .and_then(RetainedResource::take_owned)
            .expect("completed pending node");
        payload.pending_node = None;
        payload.install_node(pending.into_running()?);
        Ok(())
    }

    fn install_iroh(
        &mut self,
        owner: aster_iroh::IrohEndpointOwner,
        port: aster_iroh::IrohNodePort,
    ) {
        self.payload
            .as_mut()
            .expect("starting runtime payload")
            .install_iroh(owner, port);
    }

    fn install_iroh_route(&mut self, route: AuthorizedEventAdapterPort) {
        self.payload
            .as_mut()
            .expect("starting runtime payload")
            .install_iroh_route(route);
    }

    fn node(&self) -> &RunningNode {
        self.payload
            .as_ref()
            .expect("starting runtime payload")
            .node()
    }

    #[cfg(all(feature = "linux-btle", target_os = "linux"))]
    fn install_btle(&mut self, btle: crate::btle::RunningLinuxBtle) {
        self.payload
            .as_mut()
            .expect("starting runtime payload")
            .install_btle(btle);
    }

    #[cfg(all(feature = "linux-btle", target_os = "linux"))]
    fn install_btle_credential_authority(&mut self, authority: Option<Box<dyn Send>>) {
        self.payload
            .as_mut()
            .expect("starting runtime payload")
            .install_btle_credential_authority(authority);
    }

    #[cfg(all(test, feature = "linux-btle", target_os = "linux"))]
    pub(crate) fn install_btle_credential_authority_for_test(
        &mut self,
        authority: impl Send + 'static,
    ) {
        self.install_btle_credential_authority(Some(Box::new(authority)));
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        quarantine: &CleanupQuarantine,
        cleanup: CleanupGate,
    ) -> Result<Self, CleanupCapacityError> {
        Self::reserve(quarantine, RuntimePayload::for_test(cleanup))
    }

    #[cfg(test)]
    pub(crate) fn acquire_first_for_test(
        quarantine: &CleanupQuarantine,
        cleanup: CleanupGate,
        acquire: impl FnOnce() -> TestResource,
    ) -> Result<Self, CleanupCapacityError> {
        let mut starting = Self::for_test(quarantine, cleanup)?;
        starting.acquire_for_test(acquire());
        Ok(starting)
    }

    #[cfg(test)]
    pub(crate) fn acquire_for_test(&mut self, resource: TestResource) {
        self.payload
            .as_mut()
            .expect("starting runtime payload")
            .acquire_for_test(resource);
    }

    #[cfg(test)]
    pub(crate) fn install_node_for_test(&mut self, node: RunningNode) {
        self.install_node(node);
    }

    #[cfg(test)]
    pub(crate) fn install_pending_node_for_test(&mut self, node: PendingNode) {
        self.install_pending_node(node);
    }

    #[cfg(test)]
    pub(crate) fn duplicate_lease_for_test(&self) -> CleanupLease {
        self.lease
            .as_ref()
            .expect("starting runtime cleanup lease")
            .duplicate_for_test()
    }

    async fn rollback(mut self) -> Result<(), AsterRuntimeShutdownError> {
        let mut shutdown = ShutdownAsterRuntime {
            lease: self.lease.take(),
            payload: self.payload.take(),
        };
        shutdown.finish().await
    }

    #[cfg(test)]
    pub(crate) async fn cancel_for_test(self) -> Result<(), AsterRuntimeStartupError> {
        Err(classify_startup_rollback(self, AsterRuntimeStartupError::Cancelled).await)
    }
}

impl Drop for StartingAsterRuntime {
    fn drop(&mut self) {
        retain_on_drop(&mut self.lease, &mut self.payload);
    }
}

impl RunningAsterRuntime {
    pub fn node(&self) -> &RunningNode {
        self.payload
            .as_ref()
            .expect("running runtime payload")
            .node()
    }

    #[cfg(test)]
    pub(crate) fn iroh_port(&self) -> Option<&aster_iroh::IrohNodePort> {
        self.payload
            .as_ref()
            .expect("running runtime payload")
            .iroh_port()
    }

    #[cfg(all(test, feature = "linux-btle", target_os = "linux"))]
    pub(crate) fn linux_btle(&self) -> Option<&crate::btle::RunningLinuxBtle> {
        self.payload
            .as_ref()
            .expect("running runtime payload")
            .btle()
    }

    /// Waits until a node or concrete adapter owner exits unexpectedly.
    ///
    /// Adapter availability changes do not complete this monitor.
    pub async fn wait_for_software_fault(&mut self) {
        const CHECK_INTERVAL: Duration = Duration::from_millis(25);

        loop {
            let payload = self.payload.as_ref().expect("running runtime payload");
            let owner_fault = payload.node().software_owner_is_finished()
                || payload
                    .iroh_port
                    .as_ref()
                    .is_some_and(|port| port.validate_live().is_err());
            #[cfg(any(
                test,
                feature = "test-support",
                all(feature = "linux-btle", target_os = "linux")
            ))]
            let mut owner_fault = owner_fault;
            #[cfg(any(test, feature = "test-support"))]
            {
                owner_fault |= payload
                    .injected_software_fault
                    .load(std::sync::atomic::Ordering::Acquire);
            }
            #[cfg(all(feature = "linux-btle", target_os = "linux"))]
            {
                owner_fault |= payload
                    .btle
                    .as_ref()
                    .and_then(RetainedResource::as_ref)
                    .is_some_and(crate::btle::RunningLinuxBtle::has_software_fault);
            }
            if owner_fault {
                return;
            }
            tokio::time::sleep(CHECK_INTERVAL).await;
        }
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn test_control(&self) -> RuntimeTestControl {
        let payload = self.payload.as_ref().expect("running runtime payload");
        RuntimeTestControl {
            software_fault: payload.injected_software_fault.clone(),
            unconfirmed_retirement: payload.injected_unconfirmed_retirement.clone(),
        }
    }

    #[cfg(all(test, feature = "linux-btle", target_os = "linux"))]
    pub(crate) fn inject_linux_btle_owner_exit_for_test(&self) {
        self.payload
            .as_ref()
            .expect("running runtime payload")
            .btle()
            .expect("running Linux BTLE owner")
            .inject_owner_exit_for_test();
    }

    #[cfg(test)]
    pub(crate) fn inject_node_owner_exit_for_test(&self) {
        self.payload
            .as_ref()
            .expect("running runtime payload")
            .node()
            .inject_software_owner_exit_for_test();
    }

    pub async fn shutdown(mut self) -> Result<(), AsterRuntimeShutdownError> {
        let mut shutdown = ShutdownAsterRuntime {
            lease: self.lease.take(),
            payload: self.payload.take(),
        };
        shutdown.finish().await
    }
}

pub struct AsterRuntimeConfig {
    pub node: TransportNeutralNodeConfig,
    pub authorized_events: AuthorizedEventRoster,
    pub iroh: Option<crate::iroh::IrohStartup>,
    #[cfg(all(feature = "linux-btle", target_os = "linux"))]
    pub btle: Option<crate::btle::LinuxBtleStartup>,
}

#[derive(Debug)]
pub enum AsterRuntimeStartupError {
    CleanupCapacity,
    RollbackUnconfirmed,
    Cancelled,
    Node(NodeError),
    EventRoutes(EventRouteAuthorizationError),
    Iroh(crate::iroh::IrohStartupError),
    #[cfg(all(feature = "linux-btle", target_os = "linux"))]
    LinuxBtle(crate::btle::LinuxBtleStartupError),
    AdmissionCommit,
}

impl fmt::Display for AsterRuntimeStartupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CleanupCapacity => formatter.write_str("cleanup custody is at capacity"),
            Self::RollbackUnconfirmed => formatter.write_str("startup rollback is unconfirmed"),
            Self::Cancelled => formatter.write_str("runtime startup was cancelled"),
            Self::Node(error) => write!(formatter, "{error}"),
            Self::EventRoutes(error) => write!(formatter, "{error}"),
            Self::Iroh(error) => write!(formatter, "{error}"),
            #[cfg(all(feature = "linux-btle", target_os = "linux"))]
            Self::LinuxBtle(error) => write!(formatter, "{error}"),
            Self::AdmissionCommit => formatter.write_str("transport admission commit failed"),
        }
    }
}

impl Error for AsterRuntimeStartupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Node(error) => Some(error),
            Self::EventRoutes(error) => Some(error),
            Self::Iroh(error) => Some(error),
            #[cfg(all(feature = "linux-btle", target_os = "linux"))]
            Self::LinuxBtle(error) => Some(error),
            Self::CleanupCapacity
            | Self::RollbackUnconfirmed
            | Self::Cancelled
            | Self::AdmissionCommit => None,
        }
    }
}

pub async fn start_aster_runtime(
    config: AsterRuntimeConfig,
) -> Result<RunningAsterRuntime, AsterRuntimeStartupError> {
    start_aster_runtime_with(
        config,
        SelectedForwardingConfig::default(),
        StartingAsterRuntime::reserve_process,
        None,
    )
    .await
}

#[doc(hidden)]
pub async fn start_aster_runtime_with_forwarding(
    config: AsterRuntimeConfig,
    forwarding: SelectedForwardingConfig,
) -> Result<RunningAsterRuntime, AsterRuntimeStartupError> {
    start_aster_runtime_with(
        config,
        forwarding,
        StartingAsterRuntime::reserve_process,
        None,
    )
    .await
}

#[cfg(feature = "agent-startup-internal")]
pub async fn start_aster_runtime_with_cancellation_and_forwarding(
    config: AsterRuntimeConfig,
    forwarding: SelectedForwardingConfig,
    cancellation: StartupCancellation,
) -> Result<RunningAsterRuntime, AsterRuntimeStartupError> {
    start_aster_runtime_with(
        config,
        forwarding,
        StartingAsterRuntime::reserve_process,
        Some(cancellation),
    )
    .await
}

#[cfg(test)]
pub(crate) async fn start_aster_runtime_with_quarantine(
    config: AsterRuntimeConfig,
    quarantine: &CleanupQuarantine,
) -> Result<RunningAsterRuntime, AsterRuntimeStartupError> {
    start_aster_runtime_with(
        config,
        SelectedForwardingConfig::default(),
        || StartingAsterRuntime::reserve(quarantine, RuntimePayload::empty()),
        None,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn start_aster_runtime_with_quarantine_and_cancellation(
    config: AsterRuntimeConfig,
    quarantine: &CleanupQuarantine,
    cancellation: StartupCancellation,
) -> Result<RunningAsterRuntime, AsterRuntimeStartupError> {
    start_aster_runtime_with(
        config,
        SelectedForwardingConfig::default(),
        || StartingAsterRuntime::reserve(quarantine, RuntimePayload::empty()),
        Some(cancellation),
    )
    .await
}

async fn start_aster_runtime_with(
    config: AsterRuntimeConfig,
    forwarding: SelectedForwardingConfig,
    reserve: impl FnOnce() -> Result<StartingAsterRuntime, CleanupCapacityError>,
    cancellation: Option<StartupCancellation>,
) -> Result<RunningAsterRuntime, AsterRuntimeStartupError> {
    if let Some(iroh) = config.iroh.as_ref() {
        iroh.validate_configuration()
            .map_err(AsterRuntimeStartupError::Iroh)?;
    }
    #[cfg(all(feature = "linux-btle", target_os = "linux"))]
    if let Some(btle) = config.btle.as_ref() {
        btle.validate_authority(
            config.node.mission.identity(),
            config.node.mission.mission_authority_id(),
        )
        .map_err(AsterRuntimeStartupError::LinuxBtle)?;
    }
    validate_exact_event_routes(&config)?;
    let mut starting = reserve().map_err(|_error| AsterRuntimeStartupError::CleanupCapacity)?;
    let assembly = if let Some(cancellation) = cancellation.as_ref() {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => {
                Err(AsterRuntimeStartupError::Cancelled)
            }
            result = assemble_reserved_runtime(config, forwarding, &mut starting) => result,
        }
    } else {
        assemble_reserved_runtime(config, forwarding, &mut starting).await
    };
    if let Err(error) = assembly {
        return Err(classify_startup_rollback(starting, error).await);
    }
    match cancellation.as_ref() {
        Some(cancellation) => match cancellation.commit(starting, commit_starting_runtime) {
            Ok(Ok(runtime)) => Ok(runtime),
            Ok(Err(rejected)) => {
                let (starting, error) = *rejected;
                Err(classify_startup_rollback(starting, error).await)
            }
            Err(starting) => {
                Err(classify_startup_rollback(starting, AsterRuntimeStartupError::Cancelled).await)
            }
        },
        None => match commit_starting_runtime(starting) {
            Ok(runtime) => Ok(runtime),
            Err(rejected) => {
                let (starting, error) = *rejected;
                Err(classify_startup_rollback(starting, error).await)
            }
        },
    }
}

fn commit_starting_runtime(
    starting: StartingAsterRuntime,
) -> Result<RunningAsterRuntime, Box<(StartingAsterRuntime, AsterRuntimeStartupError)>> {
    if !starting.node().open_transport_admission() {
        return Err(Box::new((
            starting,
            AsterRuntimeStartupError::AdmissionCommit,
        )));
    }
    Ok(starting.commit())
}

async fn classify_startup_rollback(
    starting: StartingAsterRuntime,
    startup_error: AsterRuntimeStartupError,
) -> AsterRuntimeStartupError {
    match starting.rollback().await {
        Ok(()) => startup_error,
        Err(rollback) if rollback.retirement_is_confirmed() => startup_error,
        Err(_) => AsterRuntimeStartupError::RollbackUnconfirmed,
    }
}

async fn assemble_reserved_runtime(
    config: AsterRuntimeConfig,
    forwarding: SelectedForwardingConfig,
    starting: &mut StartingAsterRuntime,
) -> Result<(), AsterRuntimeStartupError> {
    let AsterRuntimeConfig {
        node,
        authorized_events,
        iroh,
        #[cfg(all(feature = "linux-btle", target_os = "linux"))]
        btle,
    } = config;
    let iroh_binding = if let Some(iroh) = iroh {
        let prepared = iroh
            .into_node_config(node)
            .map_err(AsterRuntimeStartupError::Iroh)?;
        let event_peer = prepared.event_peer;
        let binding = event_peer.map(|event_peer| {
            let carrier = prepared
                .node
                .peers
                .iter()
                .find(|peer| peer.mission == event_peer)
                .expect("validated exact Iroh Event peer")
                .carrier
                .id;
            (event_peer, carrier)
        });
        let expected_local_endpoint = prepared.secret.public();
        let pending = begin_supervised_node_with_pending_iroh_event_peer(
            prepared.node,
            prepared.forwarding,
            NodeOperatorOutputPolicy::CustomerSafe,
            event_peer,
            expected_local_endpoint,
        )
        .map_err(AsterRuntimeStartupError::Node)?;
        starting.install_pending_node(pending);
        starting
            .wait_for_pending_iroh_port()
            .await
            .map_err(AsterRuntimeStartupError::Node)?;
        let (owner, port) = aster_iroh::bind_owned(prepared.secret, prepared.endpoint)
            .await
            .map_err(crate::iroh::IrohStartupError::Carrier)
            .map_err(AsterRuntimeStartupError::Iroh)?;
        starting.install_iroh(owner, port.clone());
        starting
            .supply_pending_iroh_port(port)
            .await
            .map_err(AsterRuntimeStartupError::Node)?;
        binding
    } else {
        let pending = begin_externally_supervised_transport_neutral_node_with_forwarding(
            node,
            forwarding,
            NodeOperatorOutputPolicy::CustomerSafe,
        )
        .map_err(AsterRuntimeStartupError::Node)?;
        starting.install_pending_node(pending);
        starting
            .finish_pending_node()
            .await
            .map_err(AsterRuntimeStartupError::Node)?;
        None
    };
    let mut capabilities = starting
        .node()
        .authorize_event_routes(authorized_events)
        .map_err(AsterRuntimeStartupError::EventRoutes)?;
    if let Some((peer, carrier)) = iroh_binding {
        let position = capabilities
            .iter()
            .position(|capability| {
                capability.mission_peer() == peer
                    && capability.transport_kind() == aster_node::EventTransportKind::IROH_QUIC_V1
            })
            .ok_or(AsterRuntimeStartupError::EventRoutes(
                EventRouteAuthorizationError::EligibilityRejected,
            ))?;
        let capability = capabilities.swap_remove(position);
        let route = starting
            .node()
            .attach_automatic_iroh_event_route(capability, carrier)
            .map_err(AsterRuntimeStartupError::EventRoutes)?;
        starting.install_iroh_route(route);
    }
    #[cfg(all(feature = "linux-btle", target_os = "linux"))]
    if let Some(mut btle) = btle {
        starting.install_btle_credential_authority(btle.take_credential_authority());
        let peer = btle.carrier.peer_mission_id();
        let position = capabilities
            .iter()
            .position(|capability| {
                capability.mission_peer() == peer
                    && capability.transport_kind() == aster_node::EventTransportKind::BLE_L2CAP_V1
            })
            .ok_or(AsterRuntimeStartupError::LinuxBtle(
                crate::btle::LinuxBtleStartupError::Authority,
            ))?;
        let capability = capabilities.swap_remove(position);
        let route = crate::btle::attach_linux_btle_event_route(
            starting.node(),
            capability,
            TransientLocator::new(vec![0]).expect("fixed bounded startup locator"),
        )
        .map_err(AsterRuntimeStartupError::EventRoutes)?;
        let running = btle
            .start(route)
            .await
            .map_err(AsterRuntimeStartupError::LinuxBtle)?;
        starting.install_btle(running);
    }
    if !capabilities.is_empty() {
        return Err(AsterRuntimeStartupError::EventRoutes(
            EventRouteAuthorizationError::EligibilityRejected,
        ));
    }
    starting
        .payload
        .as_ref()
        .expect("starting runtime payload")
        .confirm_transport_custody()?;
    Ok(())
}

fn validate_exact_event_routes(
    config: &AsterRuntimeConfig,
) -> Result<(), AsterRuntimeStartupError> {
    let mut expected = 0_usize;
    let actual = config.authorized_events.routes();
    let expected_emission = config
        .iroh
        .as_ref()
        .map(|iroh| iroh.forwarding.emission_policy());
    if let Some(iroh) = config.iroh.as_ref()
        && let Some(event_peer) = iroh.event_peer
    {
        expected += 1;
        let carrier = iroh
            .peers
            .iter()
            .find(|peer| peer.mission == event_peer)
            .expect("validated exact Iroh Event peer")
            .carrier
            .id;
        if !actual.iter().any(|route| {
            route.peer == event_peer
                && route.transport == EventTransportKind::IROH_QUIC_V1
                && route.carrier
                    == EventCarrierConstraint::Authenticated(StableCarrierId::new(
                        *carrier.as_bytes(),
                    ))
                && Some(route.emission) == expected_emission
        }) {
            return Err(AsterRuntimeStartupError::EventRoutes(
                EventRouteAuthorizationError::EligibilityRejected,
            ));
        }
    }
    #[cfg(all(feature = "linux-btle", target_os = "linux"))]
    if let Some(btle) = config.btle.as_ref() {
        expected += 1;
        let peer = btle.carrier.peer_mission_id();
        if !actual.iter().any(|route| {
            route.peer == peer
                && route.transport == EventTransportKind::BLE_L2CAP_V1
                && route.carrier == EventCarrierConstraint::MissionAuthenticatedLocator
                && expected_emission.is_none_or(|emission| route.emission == emission)
        }) {
            return Err(AsterRuntimeStartupError::EventRoutes(
                EventRouteAuthorizationError::EligibilityRejected,
            ));
        }
    }
    if actual.len() != expected {
        return Err(AsterRuntimeStartupError::EventRoutes(
            EventRouteAuthorizationError::EligibilityRejected,
        ));
    }
    Ok(())
}

impl Drop for RunningAsterRuntime {
    fn drop(&mut self) {
        retain_on_drop(&mut self.lease, &mut self.payload);
    }
}

impl ShutdownAsterRuntime {
    async fn finish(&mut self) -> Result<(), AsterRuntimeShutdownError> {
        let retirement = tokio::time::timeout(
            INLINE_RETIREMENT_DEADLINE,
            self.payload
                .as_mut()
                .expect("shutdown runtime payload")
                .retire(),
        )
        .await;
        let retirement = match retirement {
            Ok(retirement) => retirement,
            Err(_) => {
                retain_on_drop(&mut self.lease, &mut self.payload);
                return Err(AsterRuntimeShutdownError::RetirementUnconfirmed);
            }
        };
        if retirement != Retirement::Confirmed {
            let error = self
                .payload
                .as_ref()
                .and_then(RuntimePayload::copy_unconfirmed_cleanup_error)
                .unwrap_or(AsterRuntimeShutdownError::RetirementUnconfirmed);
            retain_on_drop(&mut self.lease, &mut self.payload);
            return Err(error);
        }

        let cleanup_error = self
            .payload
            .as_mut()
            .expect("shutdown runtime payload")
            .take_cleanup_error();
        let _retired = self.payload.take();
        self.lease
            .take()
            .expect("shutdown runtime cleanup lease")
            .release()
            .map_err(|_error: CleanupLeaseError| AsterRuntimeShutdownError::CleanupLease)?;
        match cleanup_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

impl Drop for ShutdownAsterRuntime {
    fn drop(&mut self) {
        retain_on_drop(&mut self.lease, &mut self.payload);
    }
}

fn retain_on_drop(lease: &mut Option<CleanupLease>, payload: &mut Option<RuntimePayload>) {
    let (Some(lease), Some(payload)) = (lease.take(), payload.take()) else {
        return;
    };
    payload.close_admission();
    if let Err((_error, payload)) = lease.retain(payload) {
        let _ = Box::leak(payload);
    }
}
