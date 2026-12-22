//! Single-mission directory reconciliation.

use crate::{
    lifecycle::FailureReason,
    runtime::{self, AgentRuntimeError},
};
use aster_node::mission::UnprotectedReferenceMission;
use aster_transport_startup::agent_startup_internal::StartupCancellation;
use std::path::Path;

/// The operator-selected source of decrypted mission bundles.
pub struct MissionDirectory {
    path: std::path::PathBuf,
    #[cfg(feature = "systemd-provider")]
    systemd: Option<crate::config::CredentialPaths>,
}

impl MissionDirectory {
    pub fn plain(path: std::path::PathBuf) -> Self {
        Self {
            path,
            #[cfg(feature = "systemd-provider")]
            systemd: None,
        }
    }

    #[cfg(feature = "systemd-provider")]
    pub fn systemd(path: std::path::PathBuf, credentials: crate::config::CredentialPaths) -> Self {
        Self {
            path,
            systemd: Some(credentials),
        }
    }

    fn load(&self) -> Result<Option<Candidate>, &'static str> {
        #[cfg(feature = "systemd-provider")]
        if let Some(paths) = &self.systemd {
            if std::env::var_os("CREDENTIALS_DIRECTORY").as_deref() != Some(self.path.as_os_str()) {
                return Err("mission directory does not match the systemd credential directory");
            }
            let mut loader = aster_systemd_credentials::SystemdCredentialLoader::from_environment()
                .map_err(|_| "systemd credential directory is unavailable")?;
            let Some(path) = bundle_path(&self.path)? else {
                return Ok(None);
            };
            if path.file_name()
                != Some(std::ffi::OsStr::new(
                    aster_systemd_credentials::CREDENTIAL_NAME,
                ))
            {
                return Err("systemd mission credential has an unexpected name");
            }
            let reference =
                crate::credentials::load_mission_reference(paths.mission_secret_ref_file())
                    .map_err(|_| "mission reference is invalid or unreadable")?;
            let receipt = aster_mesh::load_provisioning_secret(
                paths.mission_load_id(),
                &reference,
                &mut loader,
            )
            .map_err(|_| "systemd mission credential was rejected")?;
            let bytes = zeroize::Zeroizing::new(receipt.plaintext().expose().to_vec());
            let mission = UnprotectedReferenceMission::from_bytes(bytes.to_vec())
                .map_err(|_| "mission bundle is invalid")?;
            return Ok(Some(Candidate {
                mission,
                bytes,
                receipt: Some(receipt),
            }));
        }
        load_plain(&self.path)
    }
}

// Transfers an already validated provider receipt through the node's existing
// reference/load-ID checks without reopening or weakening the provider.
struct RetainedReceipt(Option<aster_mesh::ProvisioningLoadReceipt>);
impl aster_mesh::ProvisioningSecretLoader for RetainedReceipt {
    fn load(
        &mut self,
        operation: aster_mesh::ProvisioningLoadId,
        reference: &aster_mesh::ProvisioningSecretRef,
    ) -> Result<aster_mesh::ProvisioningLoadReceipt, aster_mesh::ProvisioningSecretStoreError> {
        let receipt = self
            .0
            .take()
            .ok_or(aster_mesh::ProvisioningSecretStoreError::OperationConflict)?;
        if receipt.operation() != operation || receipt.secret_ref() != reference {
            return Err(aster_mesh::ProvisioningSecretStoreError::Rejected);
        }
        Ok(receipt)
    }
}

struct Candidate {
    mission: UnprotectedReferenceMission,
    bytes: zeroize::Zeroizing<Vec<u8>>,
    receipt: Option<aster_mesh::ProvisioningLoadReceipt>,
}

fn load_plain(directory: &Path) -> Result<Option<Candidate>, &'static str> {
    let selected = bundle_path(directory)?;
    selected
        .map(|path| {
            let bytes = crate::credentials::read_mission_bundle(&path)
                .map_err(|_| "mission bundle is invalid or unreadable")?;
            let mission = UnprotectedReferenceMission::from_bytes(bytes.to_vec())
                .map_err(|_| "mission bundle is invalid or unreadable")?;
            Ok(Candidate {
                mission,
                bytes,
                receipt: None,
            })
        })
        .transpose()
}

fn bundle_path(directory: &Path) -> Result<Option<std::path::PathBuf>, &'static str> {
    let mut selected = None;
    for entry in std::fs::read_dir(directory).map_err(|_| "mission directory cannot be read")? {
        let entry = entry.map_err(|_| "mission directory cannot be read")?;
        if entry
            .path()
            .extension()
            .is_some_and(|extension| extension == "bundle")
        {
            if selected.is_some() {
                return Err("mission directory contains multiple bundles");
            }
            selected = Some(entry.path());
        }
    }
    Ok(selected)
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

fn empty_service() -> connectrpc::ConnectRpcService<connectrpc::Router> {
    crate::event_service::configured_service(connectrpc::Router::new().route(
        crate::api::ASTER_APPLICATION_SERVICE_SERVICE_NAME,
        "GetStatus",
        connectrpc::handler_fn(|_, _: crate::api::GetStatusRequest| async {
            Ok(connectrpc::Response::new(
                crate::api::GetStatusResponse::default(),
            ))
        }),
    ))
}

type ServiceSlot =
    std::sync::Arc<std::sync::RwLock<connectrpc::ConnectRpcService<connectrpc::Router>>>;

struct ActiveMission {
    runtime: aster_transport_startup::RunningAsterRuntime,
    progress: crate::blob_progress::RunningBlobProgress,
    stream_stop: tokio::sync::watch::Sender<bool>,
    bytes: zeroize::Zeroizing<Vec<u8>>,
    service: connectrpc::ConnectRpcService<connectrpc::Router>,
}

impl ActiveMission {
    fn publish(&self, slot: &ServiceSlot) {
        *slot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = self.service.clone();
    }

    async fn stop(self) -> Result<(), aster_transport_startup::AsterRuntimeShutdownError> {
        self.stream_stop.send_replace(true);
        self.progress.shutdown().await;
        self.runtime.shutdown().await
    }
}

async fn start_mission(
    config: &crate::config::ValidatedRuntimeConfig,
    candidate: Candidate,
    cancellation: Option<StartupCancellation>,
) -> Result<Option<ActiveMission>, AgentRuntimeError> {
    // Never silently replace the legacy root store with a new empty store.
    if config
        .state()
        .join("mesh.redb")
        .try_exists()
        .map_err(|_| AgentRuntimeError::Configuration(crate::config::ConfigReason::FileAccess))?
    {
        return Err(AgentRuntimeError::Lifecycle(FailureReason::Startup));
    }
    let mut node = config.directory_node(candidate.mission);
    if let Some(receipt) = candidate.receipt {
        let operation = receipt.operation();
        let reference = receipt.secret_ref().clone();
        node = aster_node::NodeConfig::open_secret_ref(
            &node.state,
            &reference,
            operation,
            config.node_options(),
            &mut RetainedReceipt(Some(receipt)),
        )
        .map_err(|error| AgentRuntimeError::Bootstrap(error.kind()))?;
    }
    let (runtime_config, forwarding) =
        crate::runtime::compose_directory_runtime_config(config, node)?;
    let Some(runtime) = runtime::start_runtime(runtime_config, forwarding, cancellation).await?
    else {
        return Ok(None);
    };
    let progress = crate::blob_progress::spawn_progress(
        runtime.node().selected_events(),
        runtime.node().selected_blobs(),
        config.blob_progress(),
    );
    let (stream_stop, stopped) = tokio::sync::watch::channel(false);
    let service = crate::event_service::application_service_with_blobs_and_progress(
        runtime.node().selected_events(),
        runtime.node().selected_blobs(),
        runtime.node().state_root().to_path_buf(),
        config.emission_policy(),
        None,
        stopped,
        Some(progress.handle()),
    );
    let service = match service {
        Ok(service) => service,
        Err(_) => {
            progress.shutdown().await;
            runtime::rollback_runtime(runtime).await?;
            return Err(AgentRuntimeError::Listener(FailureReason::Startup));
        }
    };
    Ok(Some(ActiveMission {
        runtime,
        progress,
        stream_stop,
        bytes: candidate.bytes,
        service,
    }))
}

enum Reconstruction {
    Active(Box<ActiveMission>),
    Unloaded,
    Terminated,
}

fn reconstruction_signal(
    signal: Option<runtime::AgentSignal>,
    source: &MissionDirectory,
) -> Option<Reconstruction> {
    match signal {
        Some(runtime::AgentSignal::Terminate) | None => Some(Reconstruction::Terminated),
        Some(runtime::AgentSignal::Hangup) if matches!(source.load(), Ok(None)) => {
            Some(Reconstruction::Unloaded)
        }
        Some(runtime::AgentSignal::Hangup) => None,
    }
}

fn pending_reconstruction_signal(
    signals: &mut tokio::sync::mpsc::Receiver<runtime::AgentSignal>,
    source: &MissionDirectory,
) -> Option<Reconstruction> {
    let mut pending = None;
    loop {
        match signals.try_recv() {
            Ok(signal) => match reconstruction_signal(Some(signal), source) {
                Some(Reconstruction::Terminated) => return Some(Reconstruction::Terminated),
                Some(outcome) => pending = Some(outcome),
                None => {}
            },
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => return pending,
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                return Some(Reconstruction::Terminated);
            }
        }
    }
}

async fn reconstruct_mission(
    config: &crate::config::ValidatedRuntimeConfig,
    source: &MissionDirectory,
    expected_bytes: &[u8],
    token_path: &Path,
    token: &crate::credentials::ReloadableClientToken,
    signals: &mut tokio::sync::mpsc::Receiver<runtime::AgentSignal>,
) -> Result<Reconstruction, AgentRuntimeError> {
    let mut attempt = 0_u32;
    loop {
        if let Some(outcome) = pending_reconstruction_signal(signals, source) {
            return Ok(outcome);
        }
        // Revalidate the source on every attempt. Recovery must not install an
        // active replacement that a SIGHUP would reject.
        let candidate = source
            .load()
            .ok()
            .flatten()
            .filter(|candidate| candidate.bytes.as_slice() == expected_bytes);
        if let Some(candidate) = candidate
            && token.reload_from(token_path).is_ok()
        {
            if let Some(outcome) = pending_reconstruction_signal(signals, source) {
                return Ok(outcome);
            }
            let cancellation = StartupCancellation::new();
            let mut startup =
                Box::pin(start_mission(config, candidate, Some(cancellation.clone())));
            let (interrupted, result) = loop {
                tokio::select! {
                    biased;
                    signal = signals.recv() => {
                        if let Some(outcome) = reconstruction_signal(signal, source) {
                            cancellation.cancel();
                            break (Some(outcome), startup.as_mut().await);
                        }
                    },
                    result = &mut startup => break (None, result),
                }
            };
            drop(startup);
            if let Some(outcome) =
                interrupted.or_else(|| pending_reconstruction_signal(signals, source))
            {
                match result {
                    Ok(Some(mission)) => {
                        if mission
                            .stop()
                            .await
                            .is_err_and(|error| !error.retirement_is_confirmed())
                        {
                            return Err(AgentRuntimeError::Lifecycle(FailureReason::Runtime));
                        }
                    }
                    Err(AgentRuntimeError::Lifecycle(FailureReason::Runtime)) => {
                        return Err(AgentRuntimeError::Lifecycle(FailureReason::Runtime));
                    }
                    Ok(None) | Err(_) => {}
                }
                return Ok(outcome);
            }
            match result {
                Ok(Some(mission)) => return Ok(Reconstruction::Active(Box::new(mission))),
                Ok(None) | Err(AgentRuntimeError::Lifecycle(FailureReason::Runtime)) => {
                    return Err(AgentRuntimeError::Lifecycle(FailureReason::Runtime));
                }
                Err(_) => {}
            }
        }
        let retry = tokio::time::sleep(runtime::reconstruction_retry_delay(
            attempt,
            runtime::reconstruction_jitter_seed(),
        ));
        tokio::pin!(retry);
        loop {
            tokio::select! {
                signal = signals.recv() => {
                    if let Some(outcome) = reconstruction_signal(signal, source) {
                        return Ok(outcome);
                    }
                },
                () = &mut retry => break,
            }
        }
        attempt = attempt.saturating_add(1);
    }
}

pub async fn run(
    config: crate::config::ValidatedRuntimeConfig,
    token_path: std::path::PathBuf,
    source: MissionDirectory,
    signals: tokio::sync::mpsc::Receiver<crate::runtime::AgentSignal>,
) -> Result<crate::runtime::AgentExit, BoxError> {
    run_inner(config, token_path, source, signals, Default::default()).await
}

#[cfg(feature = "sdk-test-support")]
#[doc(hidden)]
pub async fn run_with_runtime_observer(
    config: crate::config::ValidatedRuntimeConfig,
    token_path: std::path::PathBuf,
    source: MissionDirectory,
    signals: tokio::sync::mpsc::Receiver<crate::runtime::AgentSignal>,
    started: tokio::sync::mpsc::UnboundedSender<aster_transport_startup::RuntimeTestControl>,
) -> Result<crate::runtime::AgentExit, BoxError> {
    run_inner(
        config,
        token_path,
        source,
        signals,
        crate::runtime::GenerationObserver::for_test(started),
    )
    .await
}

async fn run_inner(
    config: crate::config::ValidatedRuntimeConfig,
    token_path: std::path::PathBuf,
    source: MissionDirectory,
    mut signals: tokio::sync::mpsc::Receiver<crate::runtime::AgentSignal>,
    observer: crate::runtime::GenerationObserver,
) -> Result<crate::runtime::AgentExit, BoxError> {
    use crate::{
        credentials::{ClientToken, ReloadableClientToken},
        lifecycle::{LifecycleState, ServiceStatus},
        runtime::{AgentExit, AgentSignal},
        server::{BoundAgent, ServerStop},
    };
    let initial = source.load()?;
    let token = ReloadableClientToken::new(ClientToken::load(&token_path)?);
    let status = ServiceStatus::starting();
    let application = BoundAgent::bind(config.application()).await?;
    let health = crate::health::BoundHealth::bind(config.health()).await?;
    let (stop, stopped) = tokio::sync::watch::channel(ServerStop::Run);
    let (health_stop, health_stopped) = tokio::sync::watch::channel(false);
    status.transition(LifecycleState::Ready)?;
    let service = std::sync::Arc::new(std::sync::RwLock::new(empty_service()));
    let mut active = None;
    if let Some(candidate) = initial {
        let mission = start_mission(&config, candidate, None)
            .await?
            .ok_or("mission startup cancelled")?;
        mission.publish(&service);
        observer.started(&mission.runtime);
        active = Some(mission);
    }
    let mut server = tokio::spawn(application.serve_replaceable(
        empty_service(),
        Some(service.clone()),
        token.clone(),
        status.clone(),
        *config.limits(),
        stopped,
    ));
    let mut health_task = tokio::spawn(health.serve(status.clone(), health_stopped));
    let mut result = loop {
        tokio::select! {
            biased;
            signal = signals.recv() => match signal {
                Some(AgentSignal::Hangup) => {
                    match source.load() {
                        Ok(Some(candidate)) if active.is_none() => match start_mission(&config, candidate, None).await {
                            Ok(Some(mission)) => {
                                mission.publish(&service);
                                observer.started(&mission.runtime);
                                active = Some(mission);
                            },
                            Ok(None) | Err(_) => eprintln!("ERROR mission could not start"),
                        },
                        Ok(None) => {
                            if let Some(mission) = active.take() {
                                *service.write().unwrap_or_else(std::sync::PoisonError::into_inner) = empty_service();
                                if mission.stop().await.is_err() {
                                    break AgentExit::Failed(crate::lifecycle::FailureReason::Shutdown);
                                }
                            }
                        },
                        Ok(Some(candidate)) => {
                            if active.as_ref().is_some_and(|mission| mission.bytes.as_slice() != candidate.bytes.as_slice()) {
                                eprintln!("ERROR active mission replacement requires removal and reload first");
                            }
                        },
                        Err(error) => eprintln!("ERROR {error}"),
                    }
                    if token.reload_from(&token_path).is_err() { eprintln!("ERROR API token reload failed"); }
                }
                Some(AgentSignal::Terminate) => break AgentExit::Clean,
                None => break AgentExit::Failed(crate::lifecycle::FailureReason::Runtime),
            },
            _ = async {
                match active.as_mut() {
                    Some(mission) => { mission.runtime.wait_for_software_fault().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {
                status.transition(LifecycleState::Starting)?;
                let mission = active.take().expect("fault requires an active mission");
                let expected_bytes = mission.bytes.clone();
                *service.write().unwrap_or_else(std::sync::PoisonError::into_inner) = empty_service();
                if mission.stop().await.is_err_and(|error| !error.retirement_is_confirmed()) {
                    break AgentExit::Failed(FailureReason::Runtime);
                }
                match reconstruct_mission(&config, &source, &expected_bytes, &token_path, &token, &mut signals).await {
                    Ok(Reconstruction::Active(mission)) => {
                        mission.publish(&service);
                        status.transition(LifecycleState::Ready)?;
                        observer.started(&mission.runtime);
                        active = Some(*mission);
                    }
                    Ok(Reconstruction::Unloaded) => {
                        if token.reload_from(&token_path).is_err() { eprintln!("ERROR API token reload failed"); }
                        status.transition(LifecycleState::Ready)?;
                    }
                    Ok(Reconstruction::Terminated) => break AgentExit::Clean,
                    Err(_) => break AgentExit::Failed(FailureReason::Runtime),
                }
            },
            _ = &mut server => break AgentExit::Failed(crate::lifecycle::FailureReason::Runtime),
            _ = &mut health_task => break AgentExit::Failed(crate::lifecycle::FailureReason::Runtime),
        }
    };
    status.transition(LifecycleState::Draining)?;
    if let Some(mission) = &active {
        mission.stream_stop.send_replace(true);
    }
    stop.send_replace(ServerStop::Drain);
    let deadline = tokio::time::sleep(config.limits().shutdown_grace());
    tokio::pin!(deadline);
    while !server.is_finished() {
        tokio::select! {
            _ = &mut server => break,
            _ = &mut deadline => {
                stop.send_replace(ServerStop::Force);
                result = AgentExit::Forced;
                break;
            }
            signal = signals.recv() => match signal {
                Some(AgentSignal::Hangup) => (),
                _ => {
                    stop.send_replace(ServerStop::Force);
                    result = AgentExit::Forced;
                    break;
                }
            }
        }
    }
    if !server.is_finished() {
        let _ = server.await;
    }
    if let Some(active) = active
        && active.stop().await.is_err()
    {
        result = AgentExit::Failed(crate::lifecycle::FailureReason::Shutdown);
    }
    health_stop.send_replace(true);
    if !health_task.is_finished() {
        let _ = health_task.await;
    }
    status.transition(LifecycleState::Stopped)?;
    Ok(result)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn recovery_requires_hangup_and_successful_empty_scan() {
        let root =
            std::env::temp_dir().join(format!("aster-recovery-unload-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let source = MissionDirectory::plain(root.join("missions"));
        let result = std::panic::catch_unwind(|| {
            let (send, mut signals) = tokio::sync::mpsc::channel(4);
            // A missing source is not an operator-requested unload.
            send.try_send(runtime::AgentSignal::Hangup).unwrap();
            assert!(pending_reconstruction_signal(&mut signals, &source).is_none());
            fs::create_dir(&source.path).unwrap();
            fs::set_permissions(&source.path, fs::Permissions::from_mode(0o000)).unwrap();
            assert!(source.load().is_err());
            send.try_send(runtime::AgentSignal::Hangup).unwrap();
            assert!(pending_reconstruction_signal(&mut signals, &source).is_none());
            fs::set_permissions(&source.path, fs::Permissions::from_mode(0o700)).unwrap();

            // Neither a transient empty directory nor an earlier rejected HUP
            // may implicitly abandon recovery.
            assert!(pending_reconstruction_signal(&mut signals, &source).is_none());
            let bundle = source.path.join("member.bundle");
            fs::write(&bundle, b"invalid bundle").unwrap();
            send.try_send(runtime::AgentSignal::Hangup).unwrap();
            assert!(pending_reconstruction_signal(&mut signals, &source).is_none());
            fs::remove_file(bundle).unwrap();
            send.try_send(runtime::AgentSignal::Hangup).unwrap();
            assert!(matches!(
                pending_reconstruction_signal(&mut signals, &source),
                Some(Reconstruction::Unloaded)
            ));
            send.try_send(runtime::AgentSignal::Hangup).unwrap();
            send.try_send(runtime::AgentSignal::Terminate).unwrap();
            assert!(matches!(
                pending_reconstruction_signal(&mut signals, &source),
                Some(Reconstruction::Terminated)
            ));
        });
        if source.path.exists() {
            fs::set_permissions(&source.path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::remove_dir_all(root).unwrap();
        result.unwrap();
    }

    #[test]
    fn loads_issued_bundle_and_ignores_other_credentials() {
        let root =
            std::env::temp_dir().join(format!("aster-mission-directory-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let result = std::panic::catch_unwind(|| {
            fs::write(root.join("api-token"), b"unrelated").unwrap();
            fs::write(
                root.join("member.bundle"),
                include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle"),
            )
            .unwrap();
            fs::set_permissions(
                root.join("member.bundle"),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            assert!(load_plain(&root).unwrap().is_some());
            fs::remove_file(root.join("member.bundle")).unwrap();
            assert!(load_plain(&root).unwrap().is_none());
            fs::create_dir(root.join("directory.bundle")).unwrap();
            assert!(load_plain(&root).is_err());
            fs::remove_dir(root.join("directory.bundle")).unwrap();
            std::os::unix::fs::symlink(root.join("api-token"), root.join("symlink.bundle"))
                .unwrap();
            assert!(load_plain(&root).is_err());
            fs::remove_file(root.join("symlink.bundle")).unwrap();
            assert!(load_plain(&root.join("missing")).is_err());
        });
        fs::remove_dir_all(root).unwrap();
        result.unwrap();
    }
}
