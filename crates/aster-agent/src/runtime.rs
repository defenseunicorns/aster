//! Customer runtime supervision for the protected selected Event and Blob service.

use std::{error::Error, fmt, path::PathBuf, time::Duration};

use aster_mesh::ProvisioningSecretLoader;
use aster_node::{
    AuthorizedEventRoster, AuthorizedEventRoute, EventCarrierConstraint, EventTransportKind,
    NodeBootstrapErrorKind, NodeConfig, StableCarrierId, TransportNeutralNodeConfig,
};
use aster_transport_startup::{
    AsterRuntimeConfig, AsterRuntimeShutdownError, AsterRuntimeStartupError, IrohStartup,
    RunningAsterRuntime,
    agent_startup_internal::{
        StartupCancellation, start_aster_runtime_with_cancellation_and_forwarding,
    },
    start_aster_runtime_with_forwarding,
};
use tokio::{sync::mpsc, task::JoinHandle};

#[cfg(all(feature = "systemd-provider", target_os = "linux"))]
use aster_ble_linux::{
    AutomaticRosteredSupervisorConfig, ContactLimits, ControllerAdmissionPolicy,
    ControllerProbeLimits, DiscoveryCredential, DiscoveryGeneration, DiscoverySecret,
    LeasedDiscoveryCredentialSet, RING1_MAXIMUM_DEADLINE, RING1_MAXIMUM_EXCHANGE_BYTES,
    RING1_MAXIMUM_FRAME_BYTES, RosteredDiscoveryConfig,
};
#[cfg(all(feature = "systemd-provider", target_os = "linux"))]
use aster_host::{
    BoundedDiscoveryCredentialArtifact, DiscoveryCredentialArtifactProvider,
    DiscoveryCredentialError, TrustedClock, TrustedClockSample, prepare_discovery_credential,
};
#[cfg(all(feature = "systemd-provider", target_os = "linux"))]
use aster_systemd_credentials::SystemdBtleRosterCredentialLoader;
#[cfg(all(feature = "systemd-provider", target_os = "linux"))]
use aster_transport_startup::btle::BtleAttemptSchedule;
#[cfg(all(feature = "systemd-provider", target_os = "linux"))]
use aster_transport_startup::btle::LinuxBtleStartup;

use crate::{
    blob_progress::{RunningBlobProgress, spawn_progress},
    config::{ConfigReason, ValidatedRuntimeConfig, ValidatedSystemdAgentConfig},
    credentials::{
        CredentialReason, StartupCredentials, load_startup_credentials, open_node_config,
    },
    event_service::application_service_with_blobs_and_progress,
    health::BoundHealth,
    lifecycle::{FailureReason, LifecycleState, ServiceStatus, credential_generation_hex},
    server::{BoundAgent, ServerStop},
};

const RECONSTRUCTION_RETRY_INITIAL: Duration = Duration::from_millis(250);
const RECONSTRUCTION_RETRY_MAXIMUM: Duration = Duration::from_secs(30);
#[cfg(all(feature = "systemd-provider", target_os = "linux"))]
const BTLE_EVENT_CONTACT_CADENCE: Duration = Duration::from_secs(60);

/// Keeps this process runtime alive until retained cleanup no longer needs it.
/// Terminal custody can remain after this function returns.
pub fn wait_for_retained_runtime_cleanup() {
    aster_transport_startup::wait_for_retained_cleanup();
}

/// One process-control signal after platform-specific translation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgentSignal {
    /// Reload the configured client bearer-token file.
    Hangup,
    /// Begin or force process shutdown.
    Terminate,
}

pub enum TokenReloadPolicy {
    Disabled,
    ReloadFrom(PathBuf),
}

#[derive(Default)]
struct TokenReloadObserver {
    #[cfg(feature = "sdk-test-support")]
    handled: Option<mpsc::UnboundedSender<()>>,
}

impl TokenReloadObserver {
    #[cfg(feature = "sdk-test-support")]
    fn for_test(handled: mpsc::UnboundedSender<()>) -> Self {
        Self {
            handled: Some(handled),
        }
    }

    fn handled(&self) {
        #[cfg(feature = "sdk-test-support")]
        if let Some(handled) = &self.handled {
            let _ = handled.send(());
        }
    }
}

#[derive(Default)]
pub(crate) struct GenerationObserver {
    #[cfg(feature = "sdk-test-support")]
    started: Option<mpsc::UnboundedSender<aster_transport_startup::RuntimeTestControl>>,
}

#[derive(Default)]
struct GenerationOptions {
    #[cfg(all(feature = "systemd-provider", target_os = "linux"))]
    btle_provider_factory: Option<Box<BtleArtifactProviderFactory>>,
    #[cfg(all(
        feature = "sdk-test-support",
        feature = "systemd-provider",
        target_os = "linux"
    ))]
    btle_factory: Option<Box<TestBtleFactory>>,
    #[cfg(feature = "sdk-test-support")]
    replacement_gate: Option<ReplacementGate>,
}

#[cfg(feature = "sdk-test-support")]
struct ReplacementGate {
    boundary: ReplacementBoundary,
    entered: mpsc::UnboundedSender<aster_transport_startup::RuntimeTestControl>,
    release: Option<tokio::sync::oneshot::Receiver<()>>,
}

#[cfg(feature = "sdk-test-support")]
#[derive(Clone, Copy, Eq, PartialEq)]
enum ReplacementBoundary {
    BeforeServerSpawn,
    BeforeReady,
}

#[cfg(all(
    feature = "sdk-test-support",
    feature = "systemd-provider",
    target_os = "linux"
))]
type TestBtleFactory = dyn FnMut(
        &TransportNeutralNodeConfig,
        crate::config::ValidatedBtlePolicy,
    ) -> Result<LinuxBtleStartup, AgentRuntimeError>
    + Send;

#[cfg(all(feature = "systemd-provider", target_os = "linux"))]
type BtleArtifactProviderFactory = dyn FnMut() -> Result<Box<dyn DiscoveryCredentialArtifactProvider + Send>, AgentRuntimeError>
    + Send;

#[derive(Default)]
struct RuntimeControls {
    reload_observer: TokenReloadObserver,
    generation_observer: GenerationObserver,
    generation_options: GenerationOptions,
}

impl GenerationObserver {
    #[cfg(feature = "sdk-test-support")]
    pub(crate) fn for_test(
        started: mpsc::UnboundedSender<aster_transport_startup::RuntimeTestControl>,
    ) -> Self {
        Self {
            started: Some(started),
        }
    }

    pub(crate) fn started(&self, runtime: &RunningAsterRuntime) {
        #[cfg(feature = "sdk-test-support")]
        if let Some(started) = &self.started {
            let _ = started.send(runtime.test_control());
        }
        #[cfg(not(feature = "sdk-test-support"))]
        let _ = runtime;
    }
}

impl fmt::Debug for TokenReloadPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => formatter.write_str("Disabled"),
            Self::ReloadFrom(_) => formatter.write_str("ReloadFrom([REDACTED])"),
        }
    }
}

/// Bounded process outcome returned to the customer binary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgentExit {
    /// Every owned server and runtime resource stopped cleanly.
    Clean,
    /// A second signal or the configured grace deadline forced termination.
    Forced,
    /// A runtime task failed with only a fixed public category retained.
    Failed(FailureReason),
}

/// Sanitized startup or supervision failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgentRuntimeError {
    Configuration(ConfigReason),
    Credential(CredentialReason),
    Bootstrap(NodeBootstrapErrorKind),
    Listener(FailureReason),
    Lifecycle(FailureReason),
}

impl fmt::Display for AgentRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(_) => formatter.write_str("agent configuration failed"),
            Self::Credential(_) => formatter.write_str("agent credential validation failed"),
            Self::Bootstrap(_) => formatter.write_str("agent node bootstrap failed"),
            Self::Listener(_) => formatter.write_str("agent listener failed"),
            Self::Lifecycle(_) => formatter.write_str("agent lifecycle failed"),
        }
    }
}

impl Error for AgentRuntimeError {}

/// Runs one protected customer agent until a translated terminal signal or a
/// bounded fatal task transition.
pub async fn run_customer_agent<L, F>(
    config: ValidatedSystemdAgentConfig,
    mut new_loader: F,
    signals: mpsc::Receiver<AgentSignal>,
) -> Result<AgentExit, AgentRuntimeError>
where
    L: ProvisioningSecretLoader,
    F: FnMut() -> Result<L, AgentRuntimeError>,
{
    let token_path = PathBuf::from(config.credential_paths().client_token_file());
    let (runtime, paths) = config.into_parts();
    let source = move || {
        let credentials = load_startup_credentials(&paths)
            .map_err(|error| AgentRuntimeError::Credential(error.reason()))?;
        Ok((credentials, new_loader()?))
    };
    Box::pin(run_customer_agent_inner(
        runtime,
        source,
        signals,
        TokenReloadPolicy::ReloadFrom(token_path),
        RuntimeControls::default(),
    ))
    .await
}

/// Runs the configured customer agent and exposes feature-gated generation fault controls.
#[cfg(feature = "sdk-test-support")]
#[doc(hidden)]
pub async fn run_customer_agent_with_runtime_observer<L, F>(
    config: ValidatedSystemdAgentConfig,
    mut new_loader: F,
    signals: mpsc::Receiver<AgentSignal>,
    started: mpsc::UnboundedSender<aster_transport_startup::RuntimeTestControl>,
) -> Result<AgentExit, AgentRuntimeError>
where
    L: ProvisioningSecretLoader,
    F: FnMut() -> Result<L, AgentRuntimeError>,
{
    let token_path = PathBuf::from(config.credential_paths().client_token_file());
    let (runtime, paths) = config.into_parts();
    let source = move || {
        let credentials = load_startup_credentials(&paths)
            .map_err(|error| AgentRuntimeError::Credential(error.reason()))?;
        Ok((credentials, new_loader()?))
    };
    Box::pin(run_customer_agent_inner(
        runtime,
        source,
        signals,
        TokenReloadPolicy::ReloadFrom(token_path),
        RuntimeControls {
            generation_observer: GenerationObserver::for_test(started),
            ..RuntimeControls::default()
        },
    ))
    .await
}

/// Runs the agent with a feature-gated replacement pre-Ready boundary.
#[cfg(feature = "sdk-test-support")]
#[doc(hidden)]
pub async fn run_customer_agent_with_runtime_observer_and_replacement_gate<L, F>(
    config: ValidatedSystemdAgentConfig,
    loader_factory: F,
    signals: mpsc::Receiver<AgentSignal>,
    started: mpsc::UnboundedSender<aster_transport_startup::RuntimeTestControl>,
    replacement_entered: mpsc::UnboundedSender<aster_transport_startup::RuntimeTestControl>,
    replacement_release: tokio::sync::oneshot::Receiver<()>,
) -> Result<AgentExit, AgentRuntimeError>
where
    L: ProvisioningSecretLoader,
    F: FnMut() -> Result<L, AgentRuntimeError>,
{
    run_customer_agent_with_replacement_gate(
        config,
        loader_factory,
        signals,
        started,
        replacement_entered,
        replacement_release,
        ReplacementBoundary::BeforeReady,
    )
    .await
}

/// Runs the agent with a feature-gated replacement pre-server boundary.
#[cfg(feature = "sdk-test-support")]
#[doc(hidden)]
pub async fn run_customer_agent_with_runtime_observer_and_replacement_server_gate<L, F>(
    config: ValidatedSystemdAgentConfig,
    loader_factory: F,
    signals: mpsc::Receiver<AgentSignal>,
    started: mpsc::UnboundedSender<aster_transport_startup::RuntimeTestControl>,
    replacement_entered: mpsc::UnboundedSender<aster_transport_startup::RuntimeTestControl>,
    replacement_release: tokio::sync::oneshot::Receiver<()>,
) -> Result<AgentExit, AgentRuntimeError>
where
    L: ProvisioningSecretLoader,
    F: FnMut() -> Result<L, AgentRuntimeError>,
{
    run_customer_agent_with_replacement_gate(
        config,
        loader_factory,
        signals,
        started,
        replacement_entered,
        replacement_release,
        ReplacementBoundary::BeforeServerSpawn,
    )
    .await
}

#[cfg(feature = "sdk-test-support")]
async fn run_customer_agent_with_replacement_gate<L, F>(
    config: ValidatedSystemdAgentConfig,
    mut loader_factory: F,
    signals: mpsc::Receiver<AgentSignal>,
    started: mpsc::UnboundedSender<aster_transport_startup::RuntimeTestControl>,
    replacement_entered: mpsc::UnboundedSender<aster_transport_startup::RuntimeTestControl>,
    replacement_release: tokio::sync::oneshot::Receiver<()>,
    boundary: ReplacementBoundary,
) -> Result<AgentExit, AgentRuntimeError>
where
    L: ProvisioningSecretLoader,
    F: FnMut() -> Result<L, AgentRuntimeError>,
{
    let token_path = PathBuf::from(config.credential_paths().client_token_file());
    let (runtime, credential_paths) = config.into_parts();
    let source = move || {
        let credentials = load_startup_credentials(&credential_paths)
            .map_err(|error| AgentRuntimeError::Credential(error.reason()))?;
        Ok((credentials, loader_factory()?))
    };
    Box::pin(run_customer_agent_inner(
        runtime,
        source,
        signals,
        TokenReloadPolicy::ReloadFrom(token_path),
        RuntimeControls {
            generation_observer: GenerationObserver::for_test(started),
            generation_options: GenerationOptions {
                replacement_gate: Some(ReplacementGate {
                    boundary,
                    entered: replacement_entered,
                    release: Some(replacement_release),
                }),
                #[cfg(all(feature = "systemd-provider", target_os = "linux"))]
                btle_factory: None,
                #[cfg(all(feature = "systemd-provider", target_os = "linux"))]
                btle_provider_factory: None,
            },
            ..RuntimeControls::default()
        },
    ))
    .await
}

pub async fn run_customer_agent_with_credentials<L, F>(
    config: ValidatedRuntimeConfig,
    source: F,
    signals: mpsc::Receiver<AgentSignal>,
    reload: TokenReloadPolicy,
) -> Result<AgentExit, AgentRuntimeError>
where
    L: ProvisioningSecretLoader,
    F: FnMut() -> Result<(StartupCredentials, L), AgentRuntimeError>,
{
    Box::pin(run_customer_agent_inner(
        config,
        source,
        signals,
        reload,
        RuntimeControls::default(),
    ))
    .await
}

#[cfg(all(feature = "systemd-provider", target_os = "linux"))]
pub async fn run_customer_agent_with_credentials_and_btle_provider_factory<L, S, P, F>(
    config: ValidatedRuntimeConfig,
    source: S,
    signals: mpsc::Receiver<AgentSignal>,
    mut provider_factory: F,
) -> Result<AgentExit, AgentRuntimeError>
where
    L: ProvisioningSecretLoader,
    S: FnMut() -> Result<(StartupCredentials, L), AgentRuntimeError>,
    P: DiscoveryCredentialArtifactProvider + Send + 'static,
    F: FnMut() -> Result<P, AgentRuntimeError> + Send + 'static,
{
    let btle_provider_factory: Box<BtleArtifactProviderFactory> = Box::new(move || {
        provider_factory().map(|provider| {
            Box::new(provider) as Box<dyn DiscoveryCredentialArtifactProvider + Send>
        })
    });
    #[cfg(not(feature = "sdk-test-support"))]
    let generation_options = GenerationOptions {
        btle_provider_factory: Some(btle_provider_factory),
    };
    #[cfg(feature = "sdk-test-support")]
    let generation_options = GenerationOptions {
        btle_provider_factory: Some(btle_provider_factory),
        ..GenerationOptions::default()
    };
    Box::pin(run_customer_agent_inner(
        config,
        source,
        signals,
        TokenReloadPolicy::Disabled,
        RuntimeControls {
            generation_options,
            ..RuntimeControls::default()
        },
    ))
    .await
}

/// Runs the credential-ready customer agent and acknowledges handled reloads.
#[cfg(feature = "sdk-test-support")]
#[doc(hidden)]
pub async fn run_customer_agent_with_credentials_and_reload_observer<L, F>(
    config: ValidatedRuntimeConfig,
    source: F,
    signals: mpsc::Receiver<AgentSignal>,
    reload: TokenReloadPolicy,
    reload_handled: mpsc::UnboundedSender<()>,
) -> Result<AgentExit, AgentRuntimeError>
where
    L: ProvisioningSecretLoader,
    F: FnMut() -> Result<(StartupCredentials, L), AgentRuntimeError>,
{
    Box::pin(run_customer_agent_inner(
        config,
        source,
        signals,
        reload,
        RuntimeControls {
            reload_observer: TokenReloadObserver::for_test(reload_handled),
            ..RuntimeControls::default()
        },
    ))
    .await
}

/// Runs the credential-ready agent and exposes feature-gated generation fault controls.
#[cfg(feature = "sdk-test-support")]
#[doc(hidden)]
pub async fn run_customer_agent_with_credentials_and_runtime_observer<L, F>(
    config: ValidatedRuntimeConfig,
    source: F,
    signals: mpsc::Receiver<AgentSignal>,
    started: mpsc::UnboundedSender<aster_transport_startup::RuntimeTestControl>,
) -> Result<AgentExit, AgentRuntimeError>
where
    L: ProvisioningSecretLoader,
    F: FnMut() -> Result<(StartupCredentials, L), AgentRuntimeError>,
{
    Box::pin(run_customer_agent_inner(
        config,
        source,
        signals,
        TokenReloadPolicy::Disabled,
        RuntimeControls {
            generation_observer: GenerationObserver::for_test(started),
            ..RuntimeControls::default()
        },
    ))
    .await
}

#[cfg(all(
    feature = "sdk-test-support",
    feature = "systemd-provider",
    target_os = "linux"
))]
#[doc(hidden)]
pub async fn run_customer_agent_with_credentials_and_btle_factory<L, S, F>(
    config: ValidatedRuntimeConfig,
    source: S,
    signals: mpsc::Receiver<AgentSignal>,
    factory: F,
) -> Result<AgentExit, AgentRuntimeError>
where
    L: ProvisioningSecretLoader,
    S: FnMut() -> Result<(StartupCredentials, L), AgentRuntimeError>,
    F: FnMut(
            &TransportNeutralNodeConfig,
            crate::config::ValidatedBtlePolicy,
        ) -> Result<LinuxBtleStartup, AgentRuntimeError>
        + Send
        + 'static,
{
    Box::pin(run_customer_agent_inner(
        config,
        source,
        signals,
        TokenReloadPolicy::Disabled,
        RuntimeControls {
            generation_options: GenerationOptions {
                btle_factory: Some(Box::new(factory)),
                ..GenerationOptions::default()
            },
            ..RuntimeControls::default()
        },
    ))
    .await
}

struct Generation {
    runtime: RunningAsterRuntime,
    progress: RunningBlobProgress,
    stream_stop: tokio::sync::watch::Sender<bool>,
    server_stop: tokio::sync::watch::Sender<ServerStop>,
    server_task: JoinHandle<Result<(), crate::server::ServerError>>,
}

type ServerTask = JoinHandle<Result<(), crate::server::ServerError>>;

enum GenerationStartup {
    Running(Box<Generation>),
    Cancelled,
}

enum RunningTransition {
    Reconstruct,
    Drain,
    Fatal { health_completed: bool },
}

async fn run_customer_agent_inner<L, F>(
    config: ValidatedRuntimeConfig,
    mut credential_source: F,
    mut signals: mpsc::Receiver<AgentSignal>,
    reload: TokenReloadPolicy,
    mut controls: RuntimeControls,
) -> Result<AgentExit, AgentRuntimeError>
where
    L: ProvisioningSecretLoader,
    F: FnMut() -> Result<(StartupCredentials, L), AgentRuntimeError>,
{
    let (mut credentials, mut loader) = credential_source()?;
    let (initial_runtime_config, initial_forwarding) = {
        compose_runtime_config(
            &config,
            &credentials,
            &mut loader,
            &mut controls.generation_options,
        )?
    };
    let health = BoundHealth::bind(config.health())
        .await
        .map_err(|_| AgentRuntimeError::Listener(FailureReason::Startup))?;
    let status = ServiceStatus::starting();
    let (health_stop, health_stop_receive) = tokio::sync::watch::channel(false);
    let mut health_task = tokio::spawn(health.serve(status.clone(), health_stop_receive));
    emit_lifecycle(LifecycleState::Starting, "startup", "started", false, 0);

    let mut generation = match Box::pin(start_prepared_generation(
        &config,
        &credentials,
        status.clone(),
        initial_runtime_config,
        initial_forwarding,
        None,
        #[cfg(feature = "sdk-test-support")]
        None,
    ))
    .await
    {
        Ok(GenerationStartup::Running(generation)) => *generation,
        Ok(GenerationStartup::Cancelled) => {
            fail_startup(&status, &health_stop, &mut health_task).await;
            return Err(AgentRuntimeError::Lifecycle(FailureReason::Startup));
        }
        Err(error) => {
            fail_startup(&status, &health_stop, &mut health_task).await;
            return Err(error);
        }
    };
    controls.generation_observer.started(&generation.runtime);
    status
        .transition(LifecycleState::Ready)
        .map_err(|_| AgentRuntimeError::Lifecycle(FailureReason::Startup))?;
    emit_ready_lifecycle(credentials.generation());

    loop {
        let transition = tokio::select! {
            biased;
            signal = signals.recv() => match signal {
                Some(AgentSignal::Hangup) => {
                    let (reason, retryable, response_code) =
                        apply_token_reload(&reload, &credentials);
                    emit_lifecycle(
                        LifecycleState::Ready,
                        "token_reload",
                        reason,
                        retryable,
                        response_code,
                    );
                    controls.reload_observer.handled();
                    continue;
                }
                Some(AgentSignal::Terminate) => RunningTransition::Drain,
                None => RunningTransition::Fatal { health_completed: false },
            },
            () = generation.runtime.wait_for_software_fault() => RunningTransition::Reconstruct,
            _ = &mut generation.server_task => RunningTransition::Fatal { health_completed: false },
            _ = &mut health_task => RunningTransition::Fatal { health_completed: true },
        };

        match transition {
            RunningTransition::Reconstruct => {
                status
                    .transition(LifecycleState::Starting)
                    .map_err(|_| AgentRuntimeError::Lifecycle(FailureReason::Runtime))?;
                emit_lifecycle(
                    LifecycleState::Starting,
                    "reconstruction",
                    "retiring",
                    true,
                    503,
                );
                if retire_generation(generation, config.limits().shutdown_grace())
                    .await
                    .is_err_and(|error| !error.retirement_is_confirmed())
                {
                    return fail_runtime(status, health_stop, health_task).await;
                }

                if termination_is_pending(&mut signals) {
                    return stop_without_generation(status, health_stop, health_task).await;
                }

                let mut attempt = 0_u32;
                loop {
                    if termination_is_pending(&mut signals) {
                        return stop_without_generation(status, health_stop, health_task).await;
                    }
                    let (replacement_credentials, mut replacement_loader) =
                        match credential_source() {
                            Ok(generation_credentials) => generation_credentials,
                            Err(_) => {
                                if wait_for_reconstruction_retry(
                                    &mut signals,
                                    attempt,
                                    reconstruction_jitter_seed(),
                                )
                                .await
                                {
                                    return stop_without_generation(
                                        status,
                                        health_stop,
                                        health_task,
                                    )
                                    .await;
                                }
                                attempt = attempt.saturating_add(1);
                                continue;
                            }
                        };
                    if termination_is_pending(&mut signals) {
                        return stop_without_generation(status, health_stop, health_task).await;
                    }
                    let cancellation = StartupCancellation::new();
                    let mut startup = Box::pin(start_generation(
                        &config,
                        &replacement_credentials,
                        &mut replacement_loader,
                        status.clone(),
                        &mut controls.generation_options,
                        Some(cancellation.clone()),
                    ));
                    let (terminated, startup_result) = loop {
                        tokio::select! {
                            biased;
                            signal = signals.recv() => match signal {
                                Some(AgentSignal::Terminate) | None => {
                                    cancellation.cancel();
                                    break (true, startup.as_mut().await);
                                }
                                Some(AgentSignal::Hangup) => {}
                            },
                            result = &mut startup => break (false, result),
                        }
                    };
                    drop(startup);
                    if terminated {
                        return finish_terminated_startup(
                            startup_result,
                            status,
                            health_stop,
                            health_task,
                            config.limits().shutdown_grace(),
                        )
                        .await;
                    }
                    match startup_result {
                        Ok(GenerationStartup::Running(replacement)) => {
                            if termination_is_pending(&mut signals) {
                                cancellation.cancel();
                                return stop_after_replacement_retirement(
                                    *replacement,
                                    status,
                                    health_stop,
                                    health_task,
                                    config.limits().shutdown_grace(),
                                )
                                .await;
                            }
                            if commit_ready_publication(
                                &cancellation,
                                &status,
                                &controls.generation_observer,
                                &replacement.runtime,
                                &replacement_credentials,
                            ) != Some(true)
                            {
                                let _ = cancel_generation(*replacement).await;
                                return fail_runtime(status, health_stop, health_task).await;
                            }
                            credentials = replacement_credentials;
                            generation = *replacement;
                            break;
                        }
                        Ok(GenerationStartup::Cancelled) => {
                            return fail_runtime(status, health_stop, health_task).await;
                        }
                        Err(AgentRuntimeError::Lifecycle(FailureReason::Runtime)) => {
                            return fail_runtime(status, health_stop, health_task).await;
                        }
                        Err(_) => {
                            if wait_for_reconstruction_retry(
                                &mut signals,
                                attempt,
                                reconstruction_jitter_seed(),
                            )
                            .await
                            {
                                return stop_without_generation(status, health_stop, health_task)
                                    .await;
                            }
                            attempt = attempt.saturating_add(1);
                        }
                    }
                }
            }
            RunningTransition::Drain => {
                return drain_generation(
                    status,
                    signals,
                    generation,
                    health_stop,
                    health_task,
                    config.limits().shutdown_grace(),
                )
                .await;
            }
            RunningTransition::Fatal { health_completed } => {
                let _ = retire_generation(generation, config.limits().shutdown_grace()).await;
                let _ = status.fail(FailureReason::Runtime);
                emit_lifecycle(
                    LifecycleState::Failed,
                    "fatal_transition",
                    "runtime",
                    false,
                    500,
                );
                if !health_completed {
                    stop_health(health_stop, health_task).await;
                }
                return Ok(AgentExit::Failed(FailureReason::Runtime));
            }
        }
    }
}

pub(crate) fn termination_is_pending(signals: &mut mpsc::Receiver<AgentSignal>) -> bool {
    loop {
        match signals.try_recv() {
            Ok(AgentSignal::Terminate) | Err(mpsc::error::TryRecvError::Disconnected) => {
                return true;
            }
            Ok(AgentSignal::Hangup) => {}
            Err(mpsc::error::TryRecvError::Empty) => return false,
        }
    }
}

async fn start_generation<L>(
    config: &ValidatedRuntimeConfig,
    credentials: &StartupCredentials,
    loader: &mut L,
    status: ServiceStatus,
    generation_options: &mut GenerationOptions,
    cancellation: Option<StartupCancellation>,
) -> Result<GenerationStartup, AgentRuntimeError>
where
    L: ProvisioningSecretLoader + ?Sized,
{
    let (runtime_config, forwarding) =
        compose_runtime_config(config, credentials, loader, generation_options)?;
    #[cfg(feature = "sdk-test-support")]
    let replacement_gate = generation_options.replacement_gate.as_mut();
    let outcome = Box::pin(start_prepared_generation(
        config,
        credentials,
        status.clone(),
        runtime_config,
        forwarding,
        cancellation.clone(),
        #[cfg(feature = "sdk-test-support")]
        replacement_gate,
    ))
    .await?;
    #[cfg(feature = "sdk-test-support")]
    if let (GenerationStartup::Running(generation), Some(gate)) =
        (&outcome, generation_options.replacement_gate.as_mut())
        && gate.boundary == ReplacementBoundary::BeforeReady
    {
        let _ = gate.entered.send(generation.runtime.test_control());
        if let Some(release) = gate.release.take() {
            let _ = release.await;
        }
    }
    Ok(outcome)
}

fn commit_ready_publication(
    cancellation: &StartupCancellation,
    status: &ServiceStatus,
    observer: &GenerationObserver,
    runtime: &RunningAsterRuntime,
    credentials: &StartupCredentials,
) -> Option<bool> {
    cancellation.commit_ready_publication(Box::new(|| {
        if status.transition(LifecycleState::Ready).is_err() {
            false
        } else {
            observer.started(runtime);
            emit_ready_lifecycle(credentials.generation());
            true
        }
    }))
}

pub(crate) async fn start_runtime(
    runtime_config: AsterRuntimeConfig,
    forwarding: aster_node::SelectedForwardingConfig,
    cancellation: Option<StartupCancellation>,
) -> Result<Option<RunningAsterRuntime>, AgentRuntimeError> {
    let runtime_result = match cancellation.clone() {
        Some(cancellation) => {
            start_aster_runtime_with_cancellation_and_forwarding(
                runtime_config,
                forwarding,
                cancellation,
            )
            .await
        }
        None => start_aster_runtime_with_forwarding(runtime_config, forwarding).await,
    };
    let runtime = match runtime_result {
        Ok(runtime) => runtime,
        Err(AsterRuntimeStartupError::Cancelled) => return Ok(None),
        Err(error) => return Err(classify_runtime_startup(error)),
    };
    if cancellation_requested(&cancellation) {
        rollback_runtime(runtime).await?;
        return Ok(None);
    }
    Ok(Some(runtime))
}

async fn start_prepared_generation(
    config: &ValidatedRuntimeConfig,
    credentials: &StartupCredentials,
    status: ServiceStatus,
    runtime_config: AsterRuntimeConfig,
    forwarding: aster_node::SelectedForwardingConfig,
    cancellation: Option<StartupCancellation>,
    #[cfg(feature = "sdk-test-support")] replacement_gate: Option<&mut ReplacementGate>,
) -> Result<GenerationStartup, AgentRuntimeError> {
    let application = BoundAgent::bind(config.application())
        .await
        .map_err(|_| AgentRuntimeError::Listener(FailureReason::Startup))?;
    let Some(runtime) = start_runtime(runtime_config, forwarding, cancellation.clone()).await?
    else {
        return Ok(GenerationStartup::Cancelled);
    };
    let state_root = runtime.node().state_root().to_path_buf();
    let (stream_stop, stream_stop_receive) = tokio::sync::watch::channel(false);
    let progress = spawn_progress(
        runtime.node().selected_events(),
        runtime.node().selected_blobs(),
        config.blob_progress(),
    );
    let progress_handle = Some(progress.handle());
    let service = match application_service_with_blobs_and_progress(
        runtime.node().selected_events(),
        runtime.node().selected_blobs(),
        state_root,
        config.emission_policy(),
        credentials.generation(),
        stream_stop_receive,
        progress_handle,
    ) {
        Ok(service) => service,
        Err(_) => {
            progress.shutdown().await;
            rollback_runtime(runtime).await?;
            return Err(AgentRuntimeError::Listener(FailureReason::Startup));
        }
    };
    #[cfg(feature = "sdk-test-support")]
    if let Some(gate) = replacement_gate
        && gate.boundary == ReplacementBoundary::BeforeServerSpawn
    {
        let _ = gate.entered.send(runtime.test_control());
        if let Some(release) = gate.release.take() {
            let _ = release.await;
        }
    }
    let (server_stop, server_stop_receive) = tokio::sync::watch::channel(ServerStop::Run);
    let server_task = commit_server_spawn(cancellation.as_ref(), move || {
        tokio::spawn(application.serve(
            service,
            credentials.token().clone(),
            status,
            *config.limits(),
            server_stop_receive,
        ))
    });
    let Some(server_task) = server_task else {
        progress.shutdown().await;
        rollback_runtime(runtime).await?;
        return Ok(GenerationStartup::Cancelled);
    };
    let generation = Generation {
        runtime,
        progress,
        stream_stop,
        server_stop,
        server_task,
    };
    tokio::task::yield_now().await;
    if cancellation_requested(&cancellation) {
        return cancel_generation(generation).await;
    }
    if generation.server_task.is_finished() {
        let Generation {
            runtime, progress, ..
        } = generation;
        progress.shutdown().await;
        rollback_runtime(runtime).await?;
        return Err(AgentRuntimeError::Listener(FailureReason::Startup));
    }
    Ok(GenerationStartup::Running(Box::new(generation)))
}

fn cancellation_requested(cancellation: &Option<StartupCancellation>) -> bool {
    cancellation
        .as_ref()
        .is_some_and(StartupCancellation::is_cancelled)
}

fn commit_server_spawn(
    cancellation: Option<&StartupCancellation>,
    spawn: impl FnOnce() -> ServerTask,
) -> Option<ServerTask> {
    let Some(cancellation) = cancellation else {
        return Some(spawn());
    };
    let mut server_task = None;
    let committed = cancellation.commit_server_spawn(Box::new(|| {
        server_task = Some(spawn());
    }));
    committed.then_some(server_task).flatten()
}

async fn cancel_generation(generation: Generation) -> Result<GenerationStartup, AgentRuntimeError> {
    match retire_generation(generation, Duration::ZERO).await {
        Ok(()) => Ok(GenerationStartup::Cancelled),
        Err(error) if error.retirement_is_confirmed() => Ok(GenerationStartup::Cancelled),
        Err(_) => Err(AgentRuntimeError::Lifecycle(FailureReason::Runtime)),
    }
}

pub(crate) async fn rollback_runtime(
    runtime: RunningAsterRuntime,
) -> Result<(), AgentRuntimeError> {
    tokio::spawn(async move { runtime.shutdown().await })
        .await
        .map_err(|_| AgentRuntimeError::Lifecycle(FailureReason::Runtime))?
        .map_err(|_| AgentRuntimeError::Lifecycle(FailureReason::Runtime))
}

fn compose_runtime_config<L>(
    config: &ValidatedRuntimeConfig,
    credentials: &StartupCredentials,
    loader: &mut L,
    _generation_options: &mut GenerationOptions,
) -> Result<(AsterRuntimeConfig, aster_node::SelectedForwardingConfig), AgentRuntimeError>
where
    L: ProvisioningSecretLoader + ?Sized,
{
    let node = open_node_config(config, credentials, loader)
        .map_err(|error| AgentRuntimeError::Bootstrap(error.kind()))?;
    compose_node_runtime_config(config, node, _generation_options)
}

pub(crate) fn compose_directory_runtime_config(
    config: &ValidatedRuntimeConfig,
    node: NodeConfig,
) -> Result<(AsterRuntimeConfig, aster_node::SelectedForwardingConfig), AgentRuntimeError> {
    compose_node_runtime_config(config, node, &mut GenerationOptions::default())
}

fn compose_node_runtime_config(
    config: &ValidatedRuntimeConfig,
    node: NodeConfig,
    _generation_options: &mut GenerationOptions,
) -> Result<(AsterRuntimeConfig, aster_node::SelectedForwardingConfig), AgentRuntimeError> {
    let NodeConfig {
        state,
        bind,
        mission,
        peers,
        mutable_interests,
        sync_interval,
        run_for,
        application,
    } = node;
    let node = TransportNeutralNodeConfig {
        state: state.clone(),
        mission,
        mutable_interests,
        sync_interval,
        run_for,
        application,
    };
    let iroh_event_peer = config
        .automatic_iroh_event_peer()
        .or_else(|| peers.first().map(|peer| peer.mission));
    let mut routes = Vec::with_capacity(usize::from(iroh_event_peer.is_some()) + 1);
    let iroh = if let Some(event_peer) = iroh_event_peer {
        let carrier = peers
            .iter()
            .find(|peer| peer.mission == event_peer)
            .expect("selected Iroh Event peer is configured")
            .carrier
            .id;
        routes.push(AuthorizedEventRoute {
            peer: event_peer,
            transport: EventTransportKind::IROH_QUIC_V1,
            carrier: EventCarrierConstraint::Authenticated(StableCarrierId::new(
                *carrier.as_bytes(),
            )),
            emission: config.emission_policy(),
        });
        Some(IrohStartup::new(
            aster_iroh::IrohEndpointStartupConfig {
                endpoint: aster_iroh::EndpointConfig::direct(bind),
                pinned_relay: config.forwarding().controlled_relay().cloned(),
                relay_only: config.forwarding().controlled_relay_only(),
            },
            peers,
            config.forwarding(),
            event_peer,
        ))
    } else {
        None
    };

    #[cfg(all(feature = "systemd-provider", target_os = "linux"))]
    let btle = compose_linux_btle(config, &node, &mut routes, _generation_options)?;
    #[cfg(not(all(feature = "systemd-provider", target_os = "linux")))]
    if config.btle_policy().is_some() {
        return Err(AgentRuntimeError::Configuration(
            ConfigReason::InvalidBtlePolicy,
        ));
    }

    let authorized_events = AuthorizedEventRoster::try_new(routes)
        .map_err(|_| AgentRuntimeError::Lifecycle(FailureReason::Startup))?;
    Ok((
        AsterRuntimeConfig {
            node,
            authorized_events,
            iroh,
            #[cfg(all(feature = "systemd-provider", target_os = "linux"))]
            btle,
        },
        config.forwarding().clone(),
    ))
}

#[cfg(all(feature = "systemd-provider", target_os = "linux"))]
fn compose_linux_btle(
    config: &ValidatedRuntimeConfig,
    node: &TransportNeutralNodeConfig,
    routes: &mut Vec<AuthorizedEventRoute>,
    generation_options: &mut GenerationOptions,
) -> Result<Option<LinuxBtleStartup>, AgentRuntimeError> {
    let Some(policy) = config.btle_policy().copied() else {
        return Ok(None);
    };
    routes.push(AuthorizedEventRoute {
        peer: policy.peer(),
        transport: EventTransportKind::BLE_L2CAP_V1,
        carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
        emission: policy.emission_policy(),
    });
    #[cfg(feature = "sdk-test-support")]
    if let Some(factory) = generation_options.btle_factory.as_mut() {
        return factory(node, policy).map(Some);
    }
    let provider = if let Some(factory) = generation_options.btle_provider_factory.as_mut() {
        factory()?
    } else {
        let provider = SystemdBtleRosterCredentialLoader::from_environment()
            .map(SystemdBtleArtifactLoader)
            .map_err(|_| AgentRuntimeError::Credential(CredentialReason::FileAccess))?;
        Box::new(provider)
    };
    let prepared = prepare_discovery_credential(
        BtleArtifactLoader(provider),
        SystemTrustedClock,
        *policy.deployment_scope_id(),
        config.state(),
    )
    .map_err(|_| AgentRuntimeError::Credential(CredentialReason::FileAccess))?;
    if !prepared
        .matches_binding(*policy.deployment_scope_id(), config.state())
        .map_err(|_| AgentRuntimeError::Credential(CredentialReason::Changed))?
    {
        return Err(AgentRuntimeError::Credential(CredentialReason::Changed));
    }
    let (material, authority) = prepared.into_parts();
    let credentials = adopt_discovery_credentials(material)?;
    let carrier = AutomaticRosteredSupervisorConfig {
        controller_policy: ControllerAdmissionPolicy::default(),
        controller_probe_limits: ControllerProbeLimits::new(
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_secs(8),
        ),
        discovery: RosteredDiscoveryConfig { credentials },
        local_mission_id: node.mission.identity(),
        local_mission_authority_id: node.mission.mission_authority_id(),
        peer_mission_id: policy.peer(),
        contact_cadence: BTLE_EVENT_CONTACT_CADENCE,
        contact_limits: ContactLimits {
            maximum_frame_bytes: RING1_MAXIMUM_FRAME_BYTES,
            maximum_exchange_bytes: RING1_MAXIMUM_EXCHANGE_BYTES,
            open_timeout: Duration::from_secs(5),
            operation_timeout: RING1_MAXIMUM_DEADLINE,
        },
    }
    .validate()
    .map_err(|_| AgentRuntimeError::Lifecycle(FailureReason::Startup))?;
    Ok(Some(
        LinuxBtleStartup::new(
            carrier,
            BtleAttemptSchedule::new(BTLE_EVENT_CONTACT_CADENCE)
                .map_err(|_| AgentRuntimeError::Lifecycle(FailureReason::Startup))?,
            policy.configured_priority(),
        )
        .with_credential_authority(authority),
    ))
}

#[cfg(all(feature = "systemd-provider", target_os = "linux"))]
struct BtleArtifactLoader(Box<dyn DiscoveryCredentialArtifactProvider + Send>);

#[cfg(all(feature = "systemd-provider", target_os = "linux"))]
impl DiscoveryCredentialArtifactProvider for BtleArtifactLoader {
    fn load_bounded_artifact(
        &mut self,
    ) -> Result<BoundedDiscoveryCredentialArtifact, DiscoveryCredentialError> {
        self.0.load_bounded_artifact()
    }
}

#[cfg(all(feature = "systemd-provider", target_os = "linux"))]
struct SystemdBtleArtifactLoader(SystemdBtleRosterCredentialLoader);

#[cfg(all(feature = "systemd-provider", target_os = "linux"))]
impl DiscoveryCredentialArtifactProvider for SystemdBtleArtifactLoader {
    fn load_bounded_artifact(
        &mut self,
    ) -> Result<BoundedDiscoveryCredentialArtifact, DiscoveryCredentialError> {
        let bytes = self
            .0
            .load_artifact()
            .map_err(|_| DiscoveryCredentialError::ArtifactUnavailable)?;
        BoundedDiscoveryCredentialArtifact::from_zeroizing(bytes)
            .map_err(|_| DiscoveryCredentialError::ArtifactUnavailable)
    }
}

#[cfg(all(feature = "systemd-provider", target_os = "linux"))]
struct SystemTrustedClock;

#[cfg(all(feature = "systemd-provider", target_os = "linux"))]
impl TrustedClock for SystemTrustedClock {
    fn sample(&mut self) -> Result<TrustedClockSample, DiscoveryCredentialError> {
        let wall_unix_seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| DiscoveryCredentialError::ClockDiscontinuity)?
            .as_secs();
        Ok(TrustedClockSample::new(
            wall_unix_seconds,
            std::time::Instant::now(),
        ))
    }
}

#[cfg(all(feature = "systemd-provider", target_os = "linux"))]
fn adopt_discovery_credentials(
    material: aster_host::DiscoveryCredentialMaterialParts,
) -> Result<LeasedDiscoveryCredentialSet, AgentRuntimeError> {
    let (emitting, overlap, expires_at) = material.into_adapter_parts();
    let adopt = |(generation, secret)| {
        let generation = DiscoveryGeneration::new(generation)
            .map_err(|_| AgentRuntimeError::Credential(CredentialReason::Changed))?;
        let secret = DiscoverySecret::from_zeroizing(secret)
            .map_err(|_| AgentRuntimeError::Credential(CredentialReason::Changed))?;
        Ok(DiscoveryCredential::new(generation, secret))
    };
    LeasedDiscoveryCredentialSet::new(
        adopt(emitting)?,
        overlap.map(adopt).transpose()?,
        expires_at,
    )
    .map_err(|_| AgentRuntimeError::Credential(CredentialReason::Changed))
}

async fn retire_generation(
    generation: Generation,
    _grace: Duration,
) -> Result<(), AsterRuntimeShutdownError> {
    begin_retirement(generation, ServerStop::Force)
        .finish()
        .await
}

struct RetirementSupervisor {
    force: tokio::sync::watch::Sender<bool>,
    task: JoinHandle<Result<(), AsterRuntimeShutdownError>>,
}

impl RetirementSupervisor {
    fn force(&self) {
        let _ = self.force.send(true);
    }

    async fn finish(self) -> Result<(), AsterRuntimeShutdownError> {
        self.task
            .await
            .unwrap_or(Err(AsterRuntimeShutdownError::RetirementUnconfirmed))
    }
}

fn begin_retirement(generation: Generation, initial_stop: ServerStop) -> RetirementSupervisor {
    let (force, mut force_receive) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        let Generation {
            runtime,
            progress,
            stream_stop,
            server_stop,
            mut server_task,
        } = generation;
        let _ = stream_stop.send(true);
        let _ = server_stop.send(initial_stop);
        if initial_stop == ServerStop::Force {
            server_task.abort();
            let _ = server_task.await;
        } else {
            tokio::select! {
                _ = &mut server_task => {}
                changed = force_receive.changed() => {
                    if changed.is_ok() && *force_receive.borrow() {
                        let _ = server_stop.send(ServerStop::Force);
                        server_task.abort();
                    }
                    let _ = server_task.await;
                }
            }
        }
        progress.shutdown().await;
        runtime.shutdown().await
    });
    RetirementSupervisor { force, task }
}

async fn drain_generation(
    status: ServiceStatus,
    mut signals: mpsc::Receiver<AgentSignal>,
    generation: Generation,
    health_stop: tokio::sync::watch::Sender<bool>,
    health_task: JoinHandle<Result<(), crate::health::HealthError>>,
    grace: Duration,
) -> Result<AgentExit, AgentRuntimeError> {
    status
        .transition(LifecycleState::Draining)
        .map_err(|_| AgentRuntimeError::Lifecycle(FailureReason::Shutdown))?;
    emit_lifecycle(
        LifecycleState::Draining,
        "drain_start",
        "terminating",
        false,
        503,
    );
    let deadline = tokio::time::sleep(grace);
    tokio::pin!(deadline);
    let mut retirement = begin_retirement(generation, ServerStop::Drain);
    let mut forced = false;
    loop {
        tokio::select! {
            result = &mut retirement.task => {
                let result = result.unwrap_or(Err(AsterRuntimeShutdownError::RetirementUnconfirmed));
                if result.is_err() {
                    let _ = status.fail(FailureReason::Shutdown);
                    stop_health(health_stop, health_task).await;
                    return Ok(AgentExit::Failed(FailureReason::Shutdown));
                }
                status.transition(LifecycleState::Stopped)
                    .map_err(|_| AgentRuntimeError::Lifecycle(FailureReason::Shutdown))?;
                let reason = if forced { "forced" } else { "clean" };
                emit_lifecycle(LifecycleState::Stopped, "shutdown_result", reason, false, 200);
                stop_health(health_stop, health_task).await;
                return Ok(if forced { AgentExit::Forced } else { AgentExit::Clean });
            }
            signal = signals.recv(), if !forced => {
                if matches!(signal, Some(AgentSignal::Terminate) | None) {
                    forced = true;
                    retirement.force();
                }
            }
            () = &mut deadline, if !forced => {
                forced = true;
                retirement.force();
            }
        }
    }
}

async fn finish_terminated_startup(
    result: Result<GenerationStartup, AgentRuntimeError>,
    status: ServiceStatus,
    health_stop: tokio::sync::watch::Sender<bool>,
    health_task: JoinHandle<Result<(), crate::health::HealthError>>,
    grace: Duration,
) -> Result<AgentExit, AgentRuntimeError> {
    match result {
        Ok(GenerationStartup::Cancelled) | Err(AgentRuntimeError::Credential(_)) => {
            stop_without_generation(status, health_stop, health_task).await
        }
        Ok(GenerationStartup::Running(generation)) => {
            stop_after_replacement_retirement(*generation, status, health_stop, health_task, grace)
                .await
        }
        Err(AgentRuntimeError::Lifecycle(FailureReason::Runtime)) => {
            fail_runtime(status, health_stop, health_task).await
        }
        Err(_) => stop_without_generation(status, health_stop, health_task).await,
    }
}

async fn stop_after_replacement_retirement(
    generation: Generation,
    status: ServiceStatus,
    health_stop: tokio::sync::watch::Sender<bool>,
    health_task: JoinHandle<Result<(), crate::health::HealthError>>,
    grace: Duration,
) -> Result<AgentExit, AgentRuntimeError> {
    match retire_generation(generation, grace).await {
        Ok(()) => stop_without_generation(status, health_stop, health_task).await,
        Err(error) if error.retirement_is_confirmed() => {
            stop_without_generation(status, health_stop, health_task).await
        }
        Err(_) => fail_runtime(status, health_stop, health_task).await,
    }
}

async fn stop_without_generation(
    status: ServiceStatus,
    health_stop: tokio::sync::watch::Sender<bool>,
    health_task: JoinHandle<Result<(), crate::health::HealthError>>,
) -> Result<AgentExit, AgentRuntimeError> {
    status
        .transition(LifecycleState::Draining)
        .map_err(|_| AgentRuntimeError::Lifecycle(FailureReason::Shutdown))?;
    status
        .transition(LifecycleState::Stopped)
        .map_err(|_| AgentRuntimeError::Lifecycle(FailureReason::Shutdown))?;
    stop_health(health_stop, health_task).await;
    Ok(AgentExit::Clean)
}

async fn fail_runtime(
    status: ServiceStatus,
    health_stop: tokio::sync::watch::Sender<bool>,
    health_task: JoinHandle<Result<(), crate::health::HealthError>>,
) -> Result<AgentExit, AgentRuntimeError> {
    let _ = status.fail(FailureReason::Runtime);
    emit_lifecycle(
        LifecycleState::Failed,
        "fatal_transition",
        "runtime",
        false,
        500,
    );
    stop_health(health_stop, health_task).await;
    Ok(AgentExit::Failed(FailureReason::Runtime))
}

pub(crate) async fn wait_for_reconstruction_retry(
    signals: &mut mpsc::Receiver<AgentSignal>,
    attempt: u32,
    jitter_seed: u64,
) -> bool {
    let delay = reconstruction_retry_delay(attempt, jitter_seed);
    let retry = tokio::time::sleep(delay);
    tokio::pin!(retry);
    loop {
        tokio::select! {
            () = &mut retry => return false,
            signal = signals.recv() => match signal {
                Some(AgentSignal::Terminate) | None => return true,
                Some(AgentSignal::Hangup) => {}
            }
        }
    }
}

pub(crate) fn reconstruction_jitter_seed() -> u64 {
    static SEQUENCE: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0x9e37_79b9_7f4a_7c15);
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let sequence = SEQUENCE.fetch_add(0x9e37_79b9_7f4a_7c15, std::sync::atomic::Ordering::Relaxed);
    (elapsed.as_nanos() as u64) ^ sequence.rotate_left(17)
}

pub(crate) fn reconstruction_retry_delay(attempt: u32, jitter_seed: u64) -> Duration {
    let shift = attempt.min(31);
    let base = RECONSTRUCTION_RETRY_INITIAL
        .checked_mul(1_u32 << shift)
        .unwrap_or(RECONSTRUCTION_RETRY_MAXIMUM)
        .min(RECONSTRUCTION_RETRY_MAXIMUM);
    let base_millis = u64::try_from(base.as_millis()).unwrap_or(u64::MAX);
    let jitter_window = (base_millis / 4).max(1);
    Duration::from_millis(base_millis.saturating_sub(jitter_seed % (jitter_window + 1)))
}

fn classify_runtime_startup(error: AsterRuntimeStartupError) -> AgentRuntimeError {
    match error {
        AsterRuntimeStartupError::CleanupCapacity
        | AsterRuntimeStartupError::RollbackUnconfirmed
        | AsterRuntimeStartupError::Cancelled => {
            AgentRuntimeError::Lifecycle(FailureReason::Runtime)
        }
        AsterRuntimeStartupError::Node(error) => AgentRuntimeError::Bootstrap(match error {
            aster_node::NodeError::Configuration(_) => NodeBootstrapErrorKind::InvalidConfiguration,
            _ => NodeBootstrapErrorKind::StateUnavailable,
        }),
        AsterRuntimeStartupError::EventRoutes(_)
        | AsterRuntimeStartupError::Iroh(_)
        | AsterRuntimeStartupError::AdmissionCommit => {
            AgentRuntimeError::Lifecycle(FailureReason::Startup)
        }
        #[cfg(all(feature = "systemd-provider", target_os = "linux"))]
        AsterRuntimeStartupError::LinuxBtle(_) => {
            AgentRuntimeError::Lifecycle(FailureReason::Startup)
        }
    }
}

fn apply_token_reload(
    policy: &TokenReloadPolicy,
    credentials: &StartupCredentials,
) -> (&'static str, bool, u16) {
    match policy {
        TokenReloadPolicy::Disabled => ("unsupported", false, 501),
        TokenReloadPolicy::ReloadFrom(token_path) => {
            if credentials.token().reload_from(token_path).is_ok() {
                ("reloaded", false, 200)
            } else {
                ("rejected", true, 503)
            }
        }
    }
}

async fn fail_startup(
    status: &ServiceStatus,
    health_stop: &tokio::sync::watch::Sender<bool>,
    health_task: &mut JoinHandle<Result<(), crate::health::HealthError>>,
) {
    let _ = status.fail(FailureReason::Startup);
    emit_lifecycle(
        LifecycleState::Failed,
        "fatal_transition",
        "startup",
        false,
        500,
    );
    let _ = health_stop.send(true);
    let _ = health_task.await;
}

async fn stop_health(
    health_stop: tokio::sync::watch::Sender<bool>,
    mut health_task: JoinHandle<Result<(), crate::health::HealthError>>,
) {
    let _ = health_stop.send(true);
    let _ = (&mut health_task).await;
}

fn emit_lifecycle(
    state: LifecycleState,
    operation: &'static str,
    reason: &'static str,
    retryable: bool,
    response_code: u16,
) {
    println!(
        "{}",
        lifecycle_record(state, operation, reason, retryable, response_code)
    );
}

fn emit_ready_lifecycle(generation: Option<crate::credentials::CredentialGeneration>) {
    let mut record = lifecycle_record(LifecycleState::Ready, "readiness", "ready", false, 200);
    if let Some(generation) = generation {
        record
            .as_object_mut()
            .expect("lifecycle record is an object")
            .insert(
                "credential_generation".to_owned(),
                credential_generation_hex(generation).into(),
            );
    }
    println!("{record}");
}

fn lifecycle_record(
    state: LifecycleState,
    operation: &'static str,
    reason: &'static str,
    retryable: bool,
    response_code: u16,
) -> serde_json::Value {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    serde_json::json!({
        "timestamp": timestamp,
        "lifecycle_state": lifecycle_state_name(state),
        "operation": operation,
        "reason": reason,
        "retryable": retryable,
        "response_code": response_code,
        "latency_bucket": "not_applicable",
        "correlation_id": "agent-lifecycle",
    })
}

const fn lifecycle_state_name(state: LifecycleState) -> &'static str {
    match state {
        LifecycleState::Starting => "starting",
        LifecycleState::Ready => "ready",
        LifecycleState::Draining => "draining",
        LifecycleState::Stopped => "stopped",
        LifecycleState::Failed => "failed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_errors_render_without_variant_details() {
        assert_eq!(
            AgentRuntimeError::Bootstrap(NodeBootstrapErrorKind::Rejected).to_string(),
            "agent node bootstrap failed"
        );
        assert_eq!(
            AgentRuntimeError::Credential(CredentialReason::FileAccess).to_string(),
            "agent credential validation failed"
        );
    }

    #[test]
    fn reconstruction_retry_delay_is_jittered_and_capped() {
        let first_low = reconstruction_retry_delay(1, 0);
        let first_high = reconstruction_retry_delay(1, u64::MAX);
        assert_ne!(first_low, first_high, "retry delay includes jitter");
        assert!(first_low > Duration::ZERO);
        assert!(first_high <= RECONSTRUCTION_RETRY_MAXIMUM);
        let capped_low = reconstruction_retry_delay(u32::MAX, 0);
        let capped_high = reconstruction_retry_delay(u32::MAX, u64::MAX);
        assert_ne!(capped_low, capped_high, "capped retries retain jitter");
        assert!(capped_low > Duration::ZERO);
        assert!(capped_high <= RECONSTRUCTION_RETRY_MAXIMUM);
    }

    #[tokio::test(start_paused = true)]
    async fn hangup_does_not_extend_reconstruction_retry_deadline() {
        let (signal_tx, mut signal_rx) = mpsc::channel(1);
        let original_delay = Duration::from_millis(250);
        let retry =
            tokio::spawn(async move { wait_for_reconstruction_retry(&mut signal_rx, 0, 0).await });
        tokio::task::yield_now().await;

        tokio::time::advance(original_delay - Duration::from_millis(1)).await;
        signal_tx
            .send(AgentSignal::Hangup)
            .await
            .expect("retry signal receiver remains open");
        tokio::task::yield_now().await;
        assert!(!retry.is_finished(), "retry ended before its deadline");

        tokio::time::advance(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert!(
            retry.is_finished(),
            "hangup moved the original retry deadline"
        );
        assert!(!retry.await.expect("retry task joins"));
    }
}
