use std::{env, net::SocketAddr, path::PathBuf, process::ExitCode, time::Duration};

#[cfg(feature = "systemd-provider")]
use aster_agent::runtime::run_customer_agent;
use aster_agent::{
    BoundAgent, ClientToken,
    config::{ConfigPathOverrides, load_and_validate_config_with_paths},
    paths::Paths,
    runtime::{AgentExit, AgentRuntimeError, AgentSignal, wait_for_retained_runtime_cleanup},
};
#[cfg(feature = "nearby-discovery")]
use aster_node::MissionNearbyPeer;
use aster_node::application::{Scope, Topic};
use aster_node::mission::UnprotectedReferenceMission;
use aster_node::{
    MissionExpectedPeer, MutableSourceInterests, NodeApplication, NodeConfig,
    SelectedForwardingConfig, SourceInterestSelector, ensure_state_accepts_normal_operation,
    format_path_field, start_node_with_forwarding,
};
#[cfg(feature = "systemd-provider")]
use aster_systemd_credentials::SystemdCredentialLoader;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

enum Invocation {
    CheckConfig(PathBuf, Paths, ConfigPathOverrides),
    CustomerConfig(PathBuf, Paths, ConfigPathOverrides),
    FileConfig {
        config: PathBuf,
        paths: Paths,
        overrides: ConfigPathOverrides,
        bundle: PathBuf,
        roster: Option<PathBuf>,
        check: bool,
    },
    LegacyDevelopment(Arguments, Paths),
}

impl Invocation {
    fn parse(mut arguments: Arguments) -> Result<Self, BoxError> {
        let paths = Paths::new(arguments.switch("--system")?);
        if arguments
            .values
            .iter()
            .any(|value| matches!(value.as_str(), "--help" | "-h"))
        {
            return Ok(Self::LegacyDevelopment(arguments, paths));
        }
        let config = arguments.optional("--config")?;
        let check_config = arguments.optional("--check-config")?;
        if config.is_some() && check_config.is_some() {
            return Err("--config cannot be combined with --check-config".into());
        }
        if config.is_none()
            && check_config.is_none()
            && arguments
                .values
                .iter()
                .any(|value| value == "--mission-bundle-unprotected-reference")
        {
            return Ok(Self::LegacyDevelopment(arguments, paths));
        }
        let overrides = ConfigPathOverrides {
            state: arguments.optional("--state")?.map(PathBuf::from),
            identity_key_file: arguments
                .optional("--identity-key-file")?
                .map(PathBuf::from),
            client_token_file: arguments
                .optional("--client-token-file")?
                .map(PathBuf::from),
        };
        let bundle = arguments.optional("--mission-bundle")?.map(PathBuf::from);
        let roster = arguments.optional("--btle-roster")?.map(PathBuf::from);
        arguments.finish()?;
        if let Some(bundle) = bundle {
            let check = check_config.is_some();
            let config = check_config
                .or(config)
                .map(PathBuf::from)
                .map_or_else(|| paths.config_file(), Ok)?;
            return Ok(Self::FileConfig {
                config,
                paths,
                overrides,
                bundle,
                roster,
                check,
            });
        }
        if roster.is_some() {
            return Err("--btle-roster requires --mission-bundle".into());
        }
        if let Some(path) = check_config {
            return Ok(Self::CheckConfig(path.into(), paths, overrides));
        }
        let path = config
            .map(PathBuf::from)
            .map_or_else(|| paths.config_file(), Ok)?;
        Ok(Self::CustomerConfig(path, paths, overrides))
    }
}

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("failed to start runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(run());
    wait_for_retained_runtime_cleanup();
    match result {
        Ok(Some(exit)) => ExitCode::from(agent_exit_code(exit)),
        Ok(None) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ERROR {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<Option<AgentExit>, BoxError> {
    match Invocation::parse(Arguments::new(env::args().skip(1)))? {
        Invocation::CheckConfig(path, paths, overrides) => {
            load_and_validate_config_with_paths(&path, paths, overrides)?;
            Ok(None)
        }
        #[cfg(feature = "systemd-provider")]
        Invocation::CustomerConfig(path, paths, overrides) => {
            let config = load_and_validate_config_with_paths(&path, paths, overrides)?;
            let signals = translated_signals()?;
            Ok(Some(
                run_customer_agent(
                    config,
                    || {
                        SystemdCredentialLoader::from_environment().map_err(|_| {
                            AgentRuntimeError::Credential(
                                aster_agent::credentials::CredentialReason::FileAccess,
                            )
                        })
                    },
                    signals,
                )
                .await?,
            ))
        }
        #[cfg(not(feature = "systemd-provider"))]
        Invocation::CustomerConfig(path, paths, overrides) => {
            let _ = (path, paths, overrides);
            Err("this build requires --mission-bundle FILE".into())
        }
        Invocation::FileConfig {
            config,
            paths,
            overrides,
            bundle,
            roster,
            check,
        } => {
            let (config, token) =
                aster_agent::config::load_and_validate_file_config(&config, paths, overrides)?;
            if config.btle_policy().is_some() != roster.is_some() {
                return Err("an enabled BTLE policy requires --btle-roster FILE".into());
            }
            #[cfg(not(all(feature = "linux-btle", target_os = "linux")))]
            if roster.is_some() {
                return Err("this build does not support BTLE".into());
            }
            let source = move || -> Result<_, AgentRuntimeError> {
                let loader = aster_agent::file_credentials::FileMissionLoader::new(bundle.clone());
                let credentials = loader
                    .credentials(&token)
                    .map_err(|error| AgentRuntimeError::Credential(error.reason()))?;
                Ok((credentials, loader))
            };
            if check {
                use aster_mesh::ProvisioningSecretLoader as _;
                let (credentials, mut loader) = source()?;
                loader.load(credentials.mission_load(), credentials.mission_reference())?;
                #[cfg(all(feature = "linux-btle", target_os = "linux"))]
                if let Some(roster) = roster {
                    use aster_host::DiscoveryCredentialArtifactProvider as _;
                    aster_agent::file_credentials::FileBtleRosterLoader::new(roster)
                        .load_bounded_artifact()
                        .map_err(|_| {
                            AgentRuntimeError::Credential(
                                aster_agent::credentials::CredentialReason::FileAccess,
                            )
                        })?;
                }
                return Ok(None);
            }
            let signals = translated_signals()?;
            #[cfg(all(feature = "linux-btle", target_os = "linux"))]
            if let Some(roster) = roster {
                use aster_agent::{
                    file_credentials::FileBtleRosterLoader,
                    runtime::run_customer_agent_with_credentials_and_btle_provider_factory,
                };
                return Ok(Some(
                    run_customer_agent_with_credentials_and_btle_provider_factory(
                        config,
                        source,
                        signals,
                        move || Ok(FileBtleRosterLoader::new(roster.clone())),
                    )
                    .await?,
                ));
            }
            Ok(Some(
                aster_agent::runtime::run_customer_agent_with_credentials(
                    config,
                    source,
                    signals,
                    aster_agent::runtime::TokenReloadPolicy::Disabled,
                )
                .await?,
            ))
        }
        Invocation::LegacyDevelopment(mut arguments, paths) => {
            if arguments.take_flag("--help") || arguments.take_flag("-h") {
                print_help();
                return Ok(None);
            }
            run_legacy(arguments, paths).await?;
            Ok(None)
        }
    }
}

fn agent_exit_code(exit: AgentExit) -> u8 {
    match exit {
        AgentExit::Clean => 0,
        AgentExit::Failed(_) => 1,
        AgentExit::Forced => 2,
    }
}

async fn run_legacy(mut arguments: Arguments, paths: Paths) -> Result<(), BoxError> {
    let state = arguments
        .optional("--state")?
        .map(PathBuf::from)
        .map_or_else(|| paths.node_directory(), Ok)?;
    let identity_file = arguments
        .optional("--identity-key-file")?
        .map(PathBuf::from)
        .map_or_else(|| paths.identity_file(), Ok)?;
    let mesh_bind: SocketAddr = arguments.required("--mesh-bind")?.parse()?;
    let listen: SocketAddr = arguments
        .optional("--listen")?
        .unwrap_or_else(|| "127.0.0.1:8181".to_owned())
        .parse()?;
    let mission_bundle = arguments.required_path("--mission-bundle-unprotected-reference")?;
    let client_token_file = arguments
        .optional("--client-token-file")?
        .map(PathBuf::from)
        .map_or_else(|| paths.token_file(), Ok)?;
    let peers = arguments
        .repeated("--peer")?
        .into_iter()
        .map(|peer| peer.parse::<MissionExpectedPeer>())
        .collect::<Result<Vec<_>, _>>()?;
    #[cfg(feature = "nearby-discovery")]
    let nearby_peers = arguments
        .repeated("--nearby-peer")?
        .into_iter()
        .map(|peer| peer.parse::<MissionNearbyPeer>())
        .collect::<Result<Vec<_>, _>>()?;
    #[cfg(feature = "nearby-discovery")]
    let nearby_window = arguments
        .optional("--nearby-window")?
        .map(|seconds| seconds.parse::<u64>())
        .transpose()?;
    #[cfg(feature = "nearby-discovery")]
    let discover_lan = arguments.switch("--discover-lan")?;
    let mutable_interests = parse_legacy_mutable_interests(&mut arguments)?;
    let sync_interval = Duration::from_millis(
        arguments
            .optional("--sync-ms")?
            .map_or(Ok(500_u64), |value| value.parse())?,
    );
    arguments.finish()?;

    #[cfg(feature = "nearby-discovery")]
    let (forwarding, _) = apply_nearby_cli(
        SelectedForwardingConfig::default(),
        peers.len(),
        nearby_peers,
        discover_lan,
        nearby_window,
    )?;

    ensure_state_accepts_normal_operation(&state)?;
    let agent = BoundAgent::bind(listen).await?;
    let listen = agent.local_addr()?;
    let client_token = ClientToken::load(&client_token_file)?;
    let mission = UnprotectedReferenceMission::load(&mission_bundle)?;
    let config = NodeConfig {
        state: state.clone(),
        bind: mesh_bind,
        mission,
        peers,
        mutable_interests,
        sync_interval,
        run_for: None,
        application: NodeApplication::Relay,
    };
    #[cfg(not(feature = "nearby-discovery"))]
    let forwarding = SelectedForwardingConfig::default();
    let forwarding = forwarding.with_identity_file(identity_file);
    let node = start_node_with_forwarding(config, forwarding).await?;
    let pinned_state = node.state_root().to_path_buf();
    let events = node.selected_events();
    let blobs = node.selected_blobs();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    // Construct every fallible route before announcing readiness.
    let server = agent.serve_with_blobs(events, blobs, pinned_state, client_token, shutdown_rx)?;

    println!(
        "AGENT status=ready listen=http://{listen} mesh_bind={mesh_bind} state={} protocol=connect+grpc+grpc-web api=aster.application.v1alpha1 event_live=true blob_live={} state_live=false record_live=false plaintext=loopback-only",
        format_path_field(&state),
        cfg!(target_os = "linux"),
    );

    let mut signals = translated_signals()?;
    let signal = tokio::spawn(async move {
        while let Some(signal) = signals.recv().await {
            if signal == AgentSignal::Terminate {
                let _ = shutdown_tx.send(true);
                return;
            }
        }
    });
    let server_result = server.await;
    signal.abort();
    let node_result = node.shutdown().await;
    server_result?;
    node_result?;
    Ok(())
}

#[cfg(unix)]
fn translated_signals() -> Result<tokio::sync::mpsc::Receiver<AgentSignal>, BoxError> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut hangup = signal(SignalKind::hangup())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        loop {
            let translated = tokio::select! {
                received = hangup.recv() => received.map(|()| AgentSignal::Hangup),
                received = interrupt.recv() => received.map(|()| AgentSignal::Terminate),
                received = terminate.recv() => received.map(|()| AgentSignal::Terminate),
            };
            let Some(translated) = translated else {
                return;
            };
            if sender.send(translated).await.is_err() {
                return;
            }
        }
    });
    Ok(receiver)
}

#[cfg(not(unix))]
fn translated_signals() -> Result<tokio::sync::mpsc::Receiver<AgentSignal>, BoxError> {
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = sender.send(AgentSignal::Terminate).await;
        }
    });
    Ok(receiver)
}

fn parse_source_interest(value: &str, class: &str) -> Result<SourceInterestSelector, BoxError> {
    let (topic, scope) = value
        .split_once('@')
        .ok_or_else(|| format!("{class} interest must use exact TOPIC@SCOPE syntax"))?;
    if scope.contains('@') {
        return Err(format!("{class} interest contains more than one separator").into());
    }
    let topic = Topic::new(topic)?;
    let scope = Scope::new(scope)?;
    Ok(SourceInterestSelector::new(topic, scope, false))
}

fn parse_legacy_mutable_interests(
    arguments: &mut Arguments,
) -> Result<MutableSourceInterests, BoxError> {
    let state_interests = arguments
        .repeated("--state-interest")?
        .into_iter()
        .map(|value| parse_source_interest(&value, "State"))
        .collect::<Result<Vec<_>, _>>()?;
    let record_interests = arguments
        .repeated("--record-interest")?
        .into_iter()
        .map(|value| parse_source_interest(&value, "Record"))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(MutableSourceInterests::new(
        state_interests,
        record_interests,
    ))
}

#[cfg(feature = "nearby-discovery")]
fn validate_discover_lan_conflicts(
    discover_lan: bool,
    direct_peer_count: usize,
    nearby_peer_count: usize,
) -> Result<(), BoxError> {
    if discover_lan && direct_peer_count != 0 {
        return Err("--discover-lan cannot be combined with --peer".into());
    }
    if discover_lan && nearby_peer_count != 0 {
        return Err("--discover-lan cannot be combined with --nearby-peer".into());
    }
    Ok(())
}

#[cfg(feature = "nearby-discovery")]
fn apply_nearby_cli(
    forwarding: SelectedForwardingConfig,
    direct_peer_count: usize,
    nearby_peers: Vec<MissionNearbyPeer>,
    discover_lan: bool,
    nearby_window: Option<u64>,
) -> Result<(SelectedForwardingConfig, bool), BoxError> {
    validate_discover_lan_conflicts(discover_lan, direct_peer_count, nearby_peers.len())?;
    let window = Duration::from_secs(nearby_window.unwrap_or(10));
    if discover_lan {
        return Ok((forwarding.with_automatic_nearby_discovery(window)?, true));
    }
    if nearby_peers.is_empty() {
        if nearby_window.is_some() {
            return Err("--nearby-window requires at least one --nearby-peer".into());
        }
        return Ok((forwarding, false));
    }
    Ok((
        forwarding.with_nearby_discovery(nearby_peers, window)?,
        true,
    ))
}

const HELP: &str = r#"Aster process-local ConnectRPC agent

Usage:
  aster-agent [--system] [--config FILE] [--mission-bundle FILE] [--btle-roster FILE]
  aster-agent [--system] --check-config FILE
  aster-agent [--system] --mesh-bind IP:PORT \
    --mission-bundle-unprotected-reference FILE \
    [--state DIR] [--identity-key-file FILE] [--client-token-file FILE] \
    [--listen 127.0.0.1:8181] \
    [--peer CARRIER_ID@IP:PORT=MISSION_NODE_ID_HEX64 ...] \
    [--nearby-peer CARRIER_ID=MISSION_NODE_ID_HEX64 ...] \
    [--discover-lan] [--nearby-window SECONDS] \
    [--state-interest TOPIC@SCOPE ...] \
    [--record-interest TOPIC@SCOPE ...] \
    [--sync-ms N]

Default configuration: $XDG_CONFIG_HOME/aster/agent.json ($HOME/.config fallback).
Default data: $XDG_DATA_HOME/aster ($HOME/.local/share fallback).
Unset, empty, or relative XDG roots use the fallback.
--system selects /etc/aster/agent.json and /var/lib/aster.
--config FILE selects a configuration.
--mission-bundle FILE loads a plain node bundle with that configuration.
--btle-roster FILE loads the plain roster for an enabled BTLE policy.
File-mode credentials reload when the runtime restarts. Protect files with mode 0600.
Kubernetes images also accept root-owned mode 0440 files in the process group.
--state DIR, --identity-key-file FILE, and --client-token-file FILE override its paths.
Run asteradm node init to create keys/identity.key and keys/api-token.
Node data defaults to the node directory below the data root.

The plaintext application listener is restricted to loopback and every RPC
requires an owner-provisioned bearer token from an owner-only regular file.
This makes the deployment unit suitable for a same-host process or Kubernetes
sidecar, not a remotely exposed service. State and Record interests configure
mesh carriage; their live application RPCs remain unavailable until
handle-backed APIs exist. The Blob API sets receive interests in the mission database;
they do not grant or configure application API access. The explicitly named
unprotected-reference mission
bundle is non-production provisioning and must remain owner-only on supported
Unix platforms. Nearby flags are available only in explicitly discovery-enabled
demo/evaluation builds; they publish carrier identity and direct address hints
for a bounded window, never mission or application metadata. --discover-lan
takes no peer identity or address, cannot be combined with --peer or
--nearby-peer, and admits an mDNS candidate only after the independent mission
handshake authenticates it and current mission authorization succeeds."#;

fn print_help() {
    println!("{HELP}");
}

struct Arguments {
    values: Vec<String>,
}

impl Arguments {
    fn new(values: impl Iterator<Item = String>) -> Self {
        Self {
            values: values.collect(),
        }
    }

    fn take_flag(&mut self, flag: &str) -> bool {
        let Some(index) = self.values.iter().position(|value| value == flag) else {
            return false;
        };
        self.values.remove(index);
        true
    }

    fn required(&mut self, flag: &str) -> Result<String, BoxError> {
        self.optional(flag)?
            .ok_or_else(|| format!("missing required {flag}").into())
    }

    fn required_path(&mut self, flag: &str) -> Result<PathBuf, BoxError> {
        self.required(flag).map(PathBuf::from)
    }

    fn optional(&mut self, flag: &str) -> Result<Option<String>, BoxError> {
        let Some(index) = self.values.iter().position(|value| value == flag) else {
            return Ok(None);
        };
        if index + 1 >= self.values.len() || self.values[index + 1].starts_with("--") {
            return Err(format!("{flag} requires a value").into());
        }
        self.values.remove(index);
        Ok(Some(self.values.remove(index)))
    }

    fn repeated(&mut self, flag: &str) -> Result<Vec<String>, BoxError> {
        let mut output = Vec::new();
        while let Some(value) = self.optional(flag)? {
            output.push(value);
        }
        Ok(output)
    }

    fn switch(&mut self, flag: &str) -> Result<bool, BoxError> {
        let matches = self.values.iter().filter(|value| *value == flag).count();
        if matches > 1 {
            return Err(format!("{flag} may be specified at most once").into());
        }
        let Some(index) = self.values.iter().position(|value| value == flag) else {
            return Ok(false);
        };
        self.values.remove(index);
        Ok(true)
    }

    fn finish(self) -> Result<(), BoxError> {
        if self.values.is_empty() {
            Ok(())
        } else {
            Err(format!("unexpected arguments: {}", self.values.join(" ")).into())
        }
    }
}

#[cfg(test)]
#[path = "tests/main.rs"]
mod tests;
