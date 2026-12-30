use std::{
    collections::BTreeSet,
    error::Error,
    fmt,
    io::Read as _,
    net::SocketAddr,
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

use aster_iroh::{PinnedRelay, RelayUrl};
use aster_mesh::{NodeId, ProvisioningLoadId};
use aster_node::{
    BlobDepotLimits, EventEmissionPolicy, MissionExpectedPeer, MutableSourceInterests,
    NodeConfigOptions, SelectedForwardingConfig, StoreLimits,
};
use aster_redb_store::{
    CUSTODY_EMERGENCY_BYTE_RESERVE, CUSTODY_EMERGENCY_ITEM_RESERVE, CustodyQuota,
    EventOperationLimits, MAX_CONTROL_BYTES, MAX_CONTROL_ITEMS,
};
use serde::Deserialize;

use crate::{
    MAX_AGENT_MESSAGE_BYTES,
    blob_progress::{
        DEFAULT_INTERVAL_MS, DEFAULT_MAXIMUM_ACTIVE_REQUESTS, DEFAULT_MAXIMUM_LEASE_MS,
        MAX_INTERVAL_MS, MAX_LEASE_MS, MAXIMUM_ACTIVE_REQUESTS, MIN_INTERVAL_MS, MIN_LEASE_MS,
    },
};

const SYSTEMD_SCHEMA_VERSION: u32 = 1;
const COMPOSE_SCHEMA_VERSION: u32 = 2;
const COMPOSE_CLIENT_TOKEN_PATH: &str = "/run/secrets/aster-client-token";
const COMPOSE_MISSION_ACTIVATION_PATH: &str = "/run/secrets/aster-mission-activation";
const COMPOSE_STATE_PATH: &str = "/var/lib/aster";
const MAX_CONFIGURED_PEERS: usize = 256;
const MAX_SYNC_INTERVAL_MS: u64 = 60_000;
const MAX_APPLICATION_CONNECTIONS: usize = 64;
const MAX_UNAUTHENTICATED_APPLICATION_CONNECTIONS: usize = 8;
const MAX_APPLICATION_HEADER_BYTES: usize = 16 * 1024;
const MAX_FIRST_AUTHENTICATION_TIMEOUT_MS: u64 = 5_000;
const MAX_IN_FLIGHT_APPLICATION_REQUESTS: usize = 64;
const MAX_SHUTDOWN_GRACE_MS: u64 = 30_000;
// Keep portable configuration independent of the Linux credential provider.
// The packaged systemd entrypoint compile-time checks this schema name against
// its provider constant without contaminating other binaries when Cargo
// unifies package features across a workspace build.
pub const BTLE_ROSTER_CREDENTIAL_NAME: &str = "aster-btle-roster";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigReason {
    AbsolutePathRequired,
    BtleEmissionPolicyConflict,
    DuplicateField,
    DistinctListenersRequired,
    DuplicatePeerCarrier,
    DuplicatePeerMission,
    CredentialBoundary,
    FileAccess,
    InvalidMissionLoadId,
    InvalidEmissionPolicy,
    InvalidBlobDepot,
    InvalidBtlePolicy,
    InvalidPeer,
    InvalidRelay,
    InvalidStorage,
    InvalidOperationStorage,
    LimitOutOfRange,
    LoopbackListenerRequired,
    MissingField,
    StorageTooSmall,
    StateBoundary,
    SyncIntervalOutOfRange,
    Syntax,
    TooManyPeers,
    UnknownField,
    UnsupportedSchemaVersion,
}

impl ConfigReason {
    const fn message(self) -> &'static str {
        match self {
            Self::AbsolutePathRequired => "configuration path must be absolute",
            Self::BtleEmissionPolicyConflict => {
                "configuration BTLE emission policy conflicts with node policy"
            }
            Self::DuplicateField => "configuration contains a duplicate field",
            Self::DistinctListenersRequired => "configuration listeners must be distinct",
            Self::DuplicatePeerCarrier => "configuration contains a duplicate peer carrier",
            Self::DuplicatePeerMission => "configuration contains a duplicate peer mission",
            Self::CredentialBoundary => "credential file boundary is invalid",
            Self::FileAccess => "configuration file cannot be read",
            Self::InvalidMissionLoadId => "configuration mission load id is invalid",
            Self::InvalidEmissionPolicy => "configuration emission policy is invalid",
            Self::InvalidBlobDepot => "configuration Blob depot limits are invalid",
            Self::InvalidBtlePolicy => "configuration BTLE policy is invalid",
            Self::InvalidPeer => "configuration peer is invalid",
            Self::InvalidRelay => "configuration relay is invalid",
            Self::InvalidStorage => "configuration storage limits are invalid",
            Self::InvalidOperationStorage => {
                "configuration storage.operations requires nonzero limits, emergency_reserve < max_records, and max_logical_bytes >= emergency_reserve * 162 without overflow"
            }
            Self::LimitOutOfRange => "configuration limit is out of range",
            Self::LoopbackListenerRequired => "configuration listener must be loopback",
            Self::MissingField => "configuration is missing a required field",
            Self::StorageTooSmall => "configuration storage cannot preserve required reserves",
            Self::StateBoundary => "configuration state boundary is invalid",
            Self::SyncIntervalOutOfRange => {
                "configuration synchronization interval is out of range"
            }
            Self::Syntax => "configuration syntax is invalid",
            Self::TooManyPeers => "configuration has too many peers",
            Self::UnknownField => "configuration contains an unknown field",
            Self::UnsupportedSchemaVersion => "configuration schema version is unsupported",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigError {
    reason: ConfigReason,
}

impl ConfigError {
    const fn new(reason: ConfigReason) -> Self {
        Self { reason }
    }

    pub const fn reason(&self) -> ConfigReason {
        self.reason
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.reason.message())
    }
}

impl Error for ConfigError {}

#[derive(Clone)]
pub struct CredentialPaths {
    client_token_file: PathBuf,
    mission_secret_ref_file: PathBuf,
    mission_load_id: ProvisioningLoadId,
}

impl CredentialPaths {
    pub fn client_token_file(&self) -> &Path {
        &self.client_token_file
    }

    pub fn mission_secret_ref_file(&self) -> &Path {
        &self.mission_secret_ref_file
    }

    pub const fn mission_load_id(&self) -> ProvisioningLoadId {
        self.mission_load_id
    }
}

impl fmt::Debug for CredentialPaths {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CredentialPaths([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AgentLimits {
    max_connections: usize,
    max_unauthenticated_connections: usize,
    max_header_bytes: usize,
    first_authentication_timeout: Duration,
    max_in_flight_requests: usize,
    shutdown_grace: Duration,
}

impl Default for AgentLimits {
    fn default() -> Self {
        Self {
            max_connections: MAX_APPLICATION_CONNECTIONS,
            max_unauthenticated_connections: MAX_UNAUTHENTICATED_APPLICATION_CONNECTIONS,
            max_header_bytes: MAX_APPLICATION_HEADER_BYTES,
            first_authentication_timeout: Duration::from_millis(
                MAX_FIRST_AUTHENTICATION_TIMEOUT_MS,
            ),
            max_in_flight_requests: MAX_IN_FLIGHT_APPLICATION_REQUESTS,
            shutdown_grace: Duration::from_millis(MAX_SHUTDOWN_GRACE_MS),
        }
    }
}

impl AgentLimits {
    pub const fn max_connections(&self) -> usize {
        self.max_connections
    }

    pub const fn max_unauthenticated_connections(&self) -> usize {
        self.max_unauthenticated_connections
    }

    pub const fn max_header_bytes(&self) -> usize {
        self.max_header_bytes
    }

    pub const fn first_authentication_timeout(&self) -> Duration {
        self.first_authentication_timeout
    }

    pub const fn max_in_flight_requests(&self) -> usize {
        self.max_in_flight_requests
    }

    pub const fn shutdown_grace(&self) -> Duration {
        self.shutdown_grace
    }
}

pub struct ValidatedRuntimeConfig {
    state: PathBuf,
    application: SocketAddr,
    health: SocketAddr,
    mesh_bind: SocketAddr,
    peers: Vec<MissionExpectedPeer>,
    mutable_interests: MutableSourceInterests,
    forwarding: SelectedForwardingConfig,
    limits: AgentLimits,
    sync_interval: Duration,
    btle: Option<ValidatedBtlePolicy>,
    #[cfg(feature = "server")]
    blob_progress: BlobProgressConfig,
}

impl ValidatedRuntimeConfig {
    pub fn node_options(&self) -> NodeConfigOptions {
        NodeConfigOptions::new(self.mesh_bind, self.sync_interval)
            .with_peers(self.peers.clone())
            .with_mutable_interests(self.mutable_interests.clone())
    }

    pub fn forwarding(&self) -> SelectedForwardingConfig {
        self.forwarding.clone()
    }

    pub const fn emission_policy(&self) -> EventEmissionPolicy {
        self.forwarding.emission_policy()
    }

    pub fn limits(&self) -> &AgentLimits {
        &self.limits
    }

    pub fn state(&self) -> &Path {
        &self.state
    }

    pub const fn application(&self) -> SocketAddr {
        self.application
    }

    pub const fn health(&self) -> SocketAddr {
        self.health
    }

    pub const fn btle_policy(&self) -> Option<&ValidatedBtlePolicy> {
        self.btle.as_ref()
    }

    #[cfg(feature = "server")]
    pub(crate) fn blob_progress(&self) -> BlobProgressConfig {
        self.blob_progress.clone()
    }

    pub(crate) fn automatic_iroh_event_peer(&self) -> Option<NodeId> {
        self.btle.as_ref().and_then(|policy| {
            self.peers
                .iter()
                .any(|peer| peer.mission == policy.peer())
                .then_some(policy.peer())
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct BlobProgressConfig {
    default_request_interval_ms: u32,
    minimum_report_interval_ms: u32,
    maximum_lease_ms: u64,
    maximum_active_requests: usize,
}

impl Default for BlobProgressConfig {
    fn default() -> Self {
        Self {
            default_request_interval_ms: DEFAULT_INTERVAL_MS,
            minimum_report_interval_ms: DEFAULT_INTERVAL_MS,
            maximum_lease_ms: DEFAULT_MAXIMUM_LEASE_MS,
            maximum_active_requests: DEFAULT_MAXIMUM_ACTIVE_REQUESTS,
        }
    }
}

impl BlobProgressConfig {
    pub(crate) const fn default_request_interval_ms(&self) -> u32 {
        self.default_request_interval_ms
    }

    pub(crate) const fn minimum_report_interval_ms(&self) -> u32 {
        self.minimum_report_interval_ms
    }

    pub(crate) const fn maximum_lease_ms(&self) -> u64 {
        self.maximum_lease_ms
    }

    pub(crate) const fn maximum_active_requests(&self) -> usize {
        self.maximum_active_requests
    }
}

/// Exact Linux rostered-BTLE startup policy for one runtime generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ValidatedBtlePolicy {
    peer: NodeId,
    deployment_scope_id: [u8; 32],
    emission_policy: EventEmissionPolicy,
    configured_priority: u16,
}

impl fmt::Debug for ValidatedBtlePolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ValidatedBtlePolicy([REDACTED])")
    }
}

impl ValidatedBtlePolicy {
    pub const fn peer(&self) -> NodeId {
        self.peer
    }

    pub const fn deployment_scope_id(&self) -> &[u8; 32] {
        &self.deployment_scope_id
    }

    pub const fn emission_policy(&self) -> EventEmissionPolicy {
        self.emission_policy
    }

    pub const fn configured_priority(&self) -> u16 {
        self.configured_priority
    }

    pub const fn credential_name(&self) -> &'static str {
        BTLE_ROSTER_CREDENTIAL_NAME
    }
}

pub struct ValidatedSystemdAgentConfig {
    runtime: ValidatedRuntimeConfig,
    credentials: CredentialPaths,
}

impl ValidatedSystemdAgentConfig {
    pub const fn runtime(&self) -> &ValidatedRuntimeConfig {
        &self.runtime
    }

    pub const fn credential_paths(&self) -> &CredentialPaths {
        &self.credentials
    }

    pub fn into_parts(self) -> (ValidatedRuntimeConfig, CredentialPaths) {
        (self.runtime, self.credentials)
    }
}

impl std::ops::Deref for ValidatedSystemdAgentConfig {
    type Target = ValidatedRuntimeConfig;

    fn deref(&self) -> &Self::Target {
        &self.runtime
    }
}

pub struct ValidatedComposeAgentConfig {
    runtime: ValidatedRuntimeConfig,
}

impl ValidatedComposeAgentConfig {
    pub const fn runtime(&self) -> &ValidatedRuntimeConfig {
        &self.runtime
    }

    pub fn into_runtime(self) -> ValidatedRuntimeConfig {
        self.runtime
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAgentConfig<C, S = RawState> {
    schema_version: u32,
    state: S,
    application: RawListener,
    health: RawListener,
    mesh: RawMesh,
    credentials: C,
    storage: RawStorage,
    #[serde(default)]
    limits: RawLimits,
    #[serde(default)]
    btle: Option<RawBtlePolicy>,
    #[serde(default)]
    blob_progress: RawBlobProgressConfig,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBlobProgressConfig {
    #[serde(default)]
    default_request_interval_ms: Option<u32>,
    #[serde(default)]
    minimum_report_interval_ms: Option<u32>,
    #[serde(default)]
    maximum_lease_ms: Option<u64>,
    #[serde(default)]
    maximum_active_requests: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBtlePolicy {
    #[serde(default = "default_btle_policy_enabled")]
    enabled: bool,
    #[serde(default)]
    peer: Option<String>,
    #[serde(default)]
    deployment_scope_id: Option<String>,
    #[serde(default)]
    policy: Option<String>,
    #[serde(default)]
    emission_policy: Option<String>,
    #[serde(default)]
    priority: Option<u16>,
    #[serde(default)]
    credential: Option<String>,
}

const fn default_btle_policy_enabled() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawState {
    directory: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSystemdState {
    directory: Option<PathBuf>,
    identity_key_file: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawListener {
    listen: SocketAddr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMesh {
    bind: SocketAddr,
    sync_interval_ms: u64,
    emission_policy: RawEmissionPolicy,
    peers: Vec<String>,
    #[serde(default)]
    relay: Option<RawRelay>,
}

#[derive(Clone, Copy)]
enum RawEmissionPolicy {
    Normal,
    ReceiveOnly,
}

impl<'de> Deserialize<'de> for RawEmissionPolicy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        match String::deserialize(deserializer)?.as_str() {
            "normal" => Ok(Self::Normal),
            "receive_only" => Ok(Self::ReceiveOnly),
            _ => Err(serde::de::Error::custom("invalid emission policy")),
        }
    }
}

impl From<RawEmissionPolicy> for EventEmissionPolicy {
    fn from(policy: RawEmissionPolicy) -> Self {
        match policy {
            RawEmissionPolicy::Normal => Self::Normal,
            RawEmissionPolicy::ReceiveOnly => Self::ReceiveOnly,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRelay {
    url: String,
    trust: RawRelayTrust,
    route_policy: RawRelayRoutePolicy,
    #[serde(default)]
    der_roots: Vec<PathBuf>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawRelayTrust {
    Webpki,
    DerRoots,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawRelayRoutePolicy {
    DirectPreferred,
    RelayOnly,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSystemdCredentials {
    client_token_file: Option<PathBuf>,
    mission_secret_ref_file: PathBuf,
    mission_load_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawComposeCredentials {
    client_token_file: PathBuf,
    mission_activation_file: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStorage {
    max_items: u64,
    max_payload_bytes: u64,
    operations: RawOperationStorage,
    #[serde(default)]
    blob_depot: Option<RawBlobDepot>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBlobDepot {
    max_bytes: u64,
    max_chunks: u64,
    max_variants: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOperationStorage {
    max_records: u64,
    max_logical_bytes: u64,
    emergency_reserve: u64,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLimits {
    #[serde(default)]
    max_connections: Option<usize>,
    #[serde(default)]
    max_unauthenticated_connections: Option<usize>,
    #[serde(default)]
    max_header_bytes: Option<usize>,
    #[serde(default)]
    first_authentication_timeout_ms: Option<u64>,
    #[serde(default)]
    max_in_flight_requests: Option<usize>,
    #[serde(default)]
    shutdown_grace_ms: Option<u64>,
}

/// Explicit command-line path overrides, applied before validation.
#[derive(Default, Debug)]
pub struct ConfigPathOverrides {
    pub state: Option<PathBuf>,
    pub identity_key_file: Option<PathBuf>,
    pub client_token_file: Option<PathBuf>,
}

pub fn load_and_validate_config(path: &Path) -> Result<ValidatedSystemdAgentConfig, ConfigError> {
    load_and_validate_config_with_paths(
        path,
        crate::paths::Paths::default(),
        ConfigPathOverrides::default(),
    )
}

pub fn load_and_validate_config_with_paths(
    path: &Path,
    paths: crate::paths::Paths,
    overrides: ConfigPathOverrides,
) -> Result<ValidatedSystemdAgentConfig, ConfigError> {
    let bytes = std::fs::read(path).map_err(|_| ConfigError::new(ConfigReason::FileAccess))?;
    let raw: RawAgentConfig<RawSystemdCredentials, Option<RawSystemdState>> =
        serde_json::from_slice(&bytes).map_err(classify_json_error)?;
    validate_systemd(raw, paths, overrides)
}

pub fn load_and_validate_compose_config(
    path: &Path,
) -> Result<ValidatedComposeAgentConfig, ConfigError> {
    let bytes = std::fs::read(path).map_err(|_| ConfigError::new(ConfigReason::FileAccess))?;
    validate_compose_config_bytes(&bytes)
}

pub fn validate_compose_config_bytes(
    bytes: &[u8],
) -> Result<ValidatedComposeAgentConfig, ConfigError> {
    let raw: RawAgentConfig<RawComposeCredentials> =
        serde_json::from_slice(bytes).map_err(classify_json_error)?;
    validate_compose(raw, false)
}

pub fn load_and_validate_compose_btle_config(
    path: &Path,
) -> Result<ValidatedComposeAgentConfig, ConfigError> {
    let bytes = std::fs::read(path).map_err(|_| ConfigError::new(ConfigReason::FileAccess))?;
    validate_compose_btle_config_bytes(&bytes)
}

pub fn validate_compose_btle_config_bytes(
    bytes: &[u8],
) -> Result<ValidatedComposeAgentConfig, ConfigError> {
    let raw: RawAgentConfig<RawComposeCredentials> =
        serde_json::from_slice(bytes).map_err(classify_json_error)?;
    validate_compose(raw, true)
}

pub fn check_config(path: &Path) -> Result<(), ConfigError> {
    load_and_validate_config(path).map(|_| ())
}

fn classify_json_error(error: serde_json::Error) -> ConfigError {
    let message = error.to_string();
    let reason = if message.starts_with("invalid emission policy") {
        ConfigReason::InvalidEmissionPolicy
    } else if message.starts_with("unknown field") {
        ConfigReason::UnknownField
    } else if message.starts_with("duplicate field") {
        ConfigReason::DuplicateField
    } else if message.starts_with("missing field") {
        ConfigReason::MissingField
    } else {
        ConfigReason::Syntax
    };
    ConfigError::new(reason)
}

fn validate_systemd(
    raw: RawAgentConfig<RawSystemdCredentials, Option<RawSystemdState>>,
    paths: crate::paths::Paths,
    overrides: ConfigPathOverrides,
) -> Result<ValidatedSystemdAgentConfig, ConfigError> {
    if raw.schema_version != SYSTEMD_SCHEMA_VERSION {
        return Err(ConfigError::new(ConfigReason::UnsupportedSchemaVersion));
    }
    let state = raw.state.as_ref();
    let directory = overrides
        .state
        .or_else(|| state.and_then(|state| state.directory.clone()))
        .map_or_else(|| paths.node_directory(), Ok)
        .map_err(|_| ConfigError::new(ConfigReason::FileAccess))?;
    let identity_file = overrides
        .identity_key_file
        .or_else(|| state.and_then(|state| state.identity_key_file.clone()))
        .map_or_else(|| paths.identity_file(), Ok)
        .map_err(|_| ConfigError::new(ConfigReason::FileAccess))?;
    let client_token_file = overrides
        .client_token_file
        .or(raw.credentials.client_token_file.clone())
        .map_or_else(|| paths.token_file(), Ok)
        .map_err(|_| ConfigError::new(ConfigReason::FileAccess))?;
    require_absolute(&identity_file)?;
    require_absolute(&client_token_file)?;
    require_absolute(&raw.credentials.mission_secret_ref_file)?;
    let credentials = CredentialPaths {
        client_token_file,
        mission_secret_ref_file: raw.credentials.mission_secret_ref_file.clone(),
        mission_load_id: parse_mission_load_id(&raw.credentials.mission_load_id)?,
    };
    let raw = RawAgentConfig {
        state: RawState { directory },
        schema_version: raw.schema_version,
        application: raw.application,
        health: raw.health,
        mesh: raw.mesh,
        credentials: raw.credentials,
        storage: raw.storage,
        limits: raw.limits,
        btle: raw.btle,
        blob_progress: raw.blob_progress,
    };
    let mut runtime = validate_runtime(raw)?;
    runtime.forwarding = runtime.forwarding.with_identity_file(identity_file);
    Ok(ValidatedSystemdAgentConfig {
        runtime,
        credentials,
    })
}

fn validate_compose(
    raw: RawAgentConfig<RawComposeCredentials>,
    allow_btle: bool,
) -> Result<ValidatedComposeAgentConfig, ConfigError> {
    if raw.schema_version != COMPOSE_SCHEMA_VERSION {
        return Err(ConfigError::new(ConfigReason::UnsupportedSchemaVersion));
    }
    if raw.credentials.client_token_file != Path::new(COMPOSE_CLIENT_TOKEN_PATH)
        || raw.credentials.mission_activation_file != Path::new(COMPOSE_MISSION_ACTIVATION_PATH)
    {
        return Err(ConfigError::new(ConfigReason::CredentialBoundary));
    }
    if raw.state.directory != Path::new(COMPOSE_STATE_PATH) {
        return Err(ConfigError::new(ConfigReason::StateBoundary));
    }
    if raw.btle.is_some() && !allow_btle {
        return Err(ConfigError::new(ConfigReason::InvalidBtlePolicy));
    }
    if allow_btle && raw.mesh.relay.is_some() {
        return Err(ConfigError::new(ConfigReason::InvalidRelay));
    }
    let runtime = validate_runtime(raw)?;
    if allow_btle && runtime.btle_policy().is_none() {
        return Err(ConfigError::new(ConfigReason::InvalidBtlePolicy));
    }
    Ok(ValidatedComposeAgentConfig { runtime })
}

fn validate_runtime<C>(raw: RawAgentConfig<C>) -> Result<ValidatedRuntimeConfig, ConfigError> {
    require_absolute(&raw.state.directory)?;
    validate_listeners(raw.application.listen, raw.health.listen)?;
    let sync_interval = validate_sync_interval(raw.mesh.sync_interval_ms)?;
    let peers = validate_peers(raw.mesh.peers)?;
    let mutable_interests = MutableSourceInterests::default();
    let emission_policy = raw.mesh.emission_policy.into();
    let btle = validate_btle_policy(raw.btle, emission_policy)?;
    if btle
        .as_ref()
        .is_some_and(|policy| policy.emission_policy() != emission_policy)
    {
        return Err(ConfigError::new(ConfigReason::BtleEmissionPolicyConflict));
    }
    let btle_adds_peer = btle
        .as_ref()
        .is_some_and(|policy| peers.iter().all(|peer| peer.mission != policy.peer()));
    if btle_adds_peer && peers.len() >= MAX_CONFIGURED_PEERS {
        return Err(ConfigError::new(ConfigReason::TooManyPeers));
    }
    let forwarding = validate_forwarding(raw.storage, emission_policy, raw.mesh.relay)?;
    let limits = validate_limits(raw.limits)?;
    let blob_progress = validate_blob_progress(raw.blob_progress)?;
    #[cfg(not(feature = "server"))]
    let _ = blob_progress;

    Ok(ValidatedRuntimeConfig {
        state: raw.state.directory,
        application: raw.application.listen,
        health: raw.health.listen,
        mesh_bind: raw.mesh.bind,
        peers,
        mutable_interests,
        forwarding,
        limits,
        sync_interval,
        btle,
        #[cfg(feature = "server")]
        blob_progress,
    })
}

fn validate_blob_progress(raw: RawBlobProgressConfig) -> Result<BlobProgressConfig, ConfigError> {
    let default_request_interval_ms = raw
        .default_request_interval_ms
        .unwrap_or(DEFAULT_INTERVAL_MS);
    let minimum_report_interval_ms = raw
        .minimum_report_interval_ms
        .unwrap_or(DEFAULT_INTERVAL_MS);
    let maximum_lease_ms = raw.maximum_lease_ms.unwrap_or(DEFAULT_MAXIMUM_LEASE_MS);
    let maximum_active_requests = raw
        .maximum_active_requests
        .unwrap_or(DEFAULT_MAXIMUM_ACTIVE_REQUESTS);
    if !(MIN_INTERVAL_MS..=MAX_INTERVAL_MS).contains(&default_request_interval_ms)
        || !(MIN_INTERVAL_MS..=MAX_INTERVAL_MS).contains(&minimum_report_interval_ms)
        || !(MIN_LEASE_MS..=MAX_LEASE_MS).contains(&maximum_lease_ms)
        || !(1..=MAXIMUM_ACTIVE_REQUESTS).contains(&maximum_active_requests)
    {
        return Err(ConfigError::new(ConfigReason::LimitOutOfRange));
    }
    Ok(BlobProgressConfig {
        default_request_interval_ms,
        minimum_report_interval_ms,
        maximum_lease_ms,
        maximum_active_requests,
    })
}

fn validate_btle_policy(
    raw: Option<RawBtlePolicy>,
    node_emission: EventEmissionPolicy,
) -> Result<Option<ValidatedBtlePolicy>, ConfigError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if !raw.enabled {
        if raw.peer.is_some()
            || raw.deployment_scope_id.is_some()
            || raw.policy.is_some()
            || raw.emission_policy.is_some()
            || raw.priority.is_some()
            || raw.credential.is_some()
        {
            return Err(ConfigError::new(ConfigReason::InvalidBtlePolicy));
        }
        return Ok(None);
    }

    let peer = raw
        .peer
        .as_deref()
        .ok_or_else(|| ConfigError::new(ConfigReason::InvalidBtlePolicy))
        .and_then(|value| {
            aster_node::parse_node_id(value)
                .map_err(|_| ConfigError::new(ConfigReason::InvalidBtlePolicy))
        })?;
    let deployment_scope_id = raw
        .deployment_scope_id
        .as_deref()
        .and_then(parse_hex_32)
        .filter(|scope| *scope != [0; 32])
        .ok_or_else(|| ConfigError::new(ConfigReason::InvalidBtlePolicy))?;
    if raw.policy.as_deref() != Some("rostered")
        || raw.credential.as_deref() != Some(BTLE_ROSTER_CREDENTIAL_NAME)
    {
        return Err(ConfigError::new(ConfigReason::InvalidBtlePolicy));
    }
    let emission_policy = match raw.emission_policy.as_deref() {
        Some("normal") => EventEmissionPolicy::Normal,
        Some("receive_only") => EventEmissionPolicy::ReceiveOnly,
        _ => return Err(ConfigError::new(ConfigReason::InvalidBtlePolicy)),
    };
    if node_emission == EventEmissionPolicy::ReceiveOnly
        && emission_policy != EventEmissionPolicy::ReceiveOnly
    {
        return Err(ConfigError::new(ConfigReason::BtleEmissionPolicyConflict));
    }
    let configured_priority = raw
        .priority
        .filter(|priority| *priority != 0)
        .ok_or_else(|| ConfigError::new(ConfigReason::InvalidBtlePolicy))?;
    Ok(Some(ValidatedBtlePolicy {
        peer,
        deployment_scope_id,
        emission_policy,
        configured_priority,
    }))
}

fn parse_hex_32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0_u8; 32];
    for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        bytes[index] = (hex_digit(pair[0])? << 4) | hex_digit(pair[1])?;
    }
    Some(bytes)
}

fn validate_limits(raw: RawLimits) -> Result<AgentLimits, ConfigError> {
    Ok(AgentLimits {
        max_connections: tighten_usize(raw.max_connections, MAX_APPLICATION_CONNECTIONS)?,
        max_unauthenticated_connections: tighten_usize(
            raw.max_unauthenticated_connections,
            MAX_UNAUTHENTICATED_APPLICATION_CONNECTIONS,
        )?,
        max_header_bytes: tighten_usize(raw.max_header_bytes, MAX_APPLICATION_HEADER_BYTES)?,
        first_authentication_timeout: Duration::from_millis(tighten_u64(
            raw.first_authentication_timeout_ms,
            MAX_FIRST_AUTHENTICATION_TIMEOUT_MS,
        )?),
        max_in_flight_requests: tighten_usize(
            raw.max_in_flight_requests,
            MAX_IN_FLIGHT_APPLICATION_REQUESTS,
        )?,
        shutdown_grace: Duration::from_millis(tighten_u64(
            raw.shutdown_grace_ms,
            MAX_SHUTDOWN_GRACE_MS,
        )?),
    })
}

fn tighten_usize(value: Option<usize>, ceiling: usize) -> Result<usize, ConfigError> {
    let value = value.unwrap_or(ceiling);
    if value == 0 || value > ceiling {
        return Err(ConfigError::new(ConfigReason::LimitOutOfRange));
    }
    Ok(value)
}

fn tighten_u64(value: Option<u64>, ceiling: u64) -> Result<u64, ConfigError> {
    let value = value.unwrap_or(ceiling);
    if value == 0 || value > ceiling {
        return Err(ConfigError::new(ConfigReason::LimitOutOfRange));
    }
    Ok(value)
}

fn require_absolute(path: &Path) -> Result<(), ConfigError> {
    if !path.is_absolute() || has_lexical_non_normal_component(path) {
        Err(ConfigError::new(ConfigReason::AbsolutePathRequired))
    } else {
        Ok(())
    }
}

#[cfg(unix)]
fn has_lexical_non_normal_component(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;

    let bytes = path.as_os_str().as_bytes();
    bytes != b"/"
        && bytes.strip_prefix(b"/").is_none_or(|relative| {
            relative
                .split(|byte| *byte == b'/')
                .any(|component| matches!(component, b"." | b".."))
        })
}

#[cfg(not(unix))]
fn has_lexical_non_normal_component(path: &Path) -> bool {
    use std::path::Component;

    path.components()
        .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
}

fn validate_listeners(application: SocketAddr, health: SocketAddr) -> Result<(), ConfigError> {
    if !application.ip().is_loopback() || !health.ip().is_loopback() {
        return Err(ConfigError::new(ConfigReason::LoopbackListenerRequired));
    }
    if application == health {
        return Err(ConfigError::new(ConfigReason::DistinctListenersRequired));
    }
    Ok(())
}

fn validate_sync_interval(milliseconds: u64) -> Result<Duration, ConfigError> {
    if !(1..=MAX_SYNC_INTERVAL_MS).contains(&milliseconds) {
        return Err(ConfigError::new(ConfigReason::SyncIntervalOutOfRange));
    }
    Ok(Duration::from_millis(milliseconds))
}

fn validate_peers(raw_peers: Vec<String>) -> Result<Vec<MissionExpectedPeer>, ConfigError> {
    if raw_peers.len() > MAX_CONFIGURED_PEERS {
        return Err(ConfigError::new(ConfigReason::TooManyPeers));
    }
    let mut carrier_ids = BTreeSet::new();
    let mut missions = BTreeSet::new();
    let mut peers = Vec::with_capacity(raw_peers.len());
    for raw_peer in raw_peers {
        let peer = MissionExpectedPeer::from_str(&raw_peer)
            .map_err(|_| ConfigError::new(ConfigReason::InvalidPeer))?;
        if !carrier_ids.insert(peer.carrier.id) {
            return Err(ConfigError::new(ConfigReason::DuplicatePeerCarrier));
        }
        if !missions.insert(peer.mission) {
            return Err(ConfigError::new(ConfigReason::DuplicatePeerMission));
        }
        peers.push(peer);
    }
    Ok(peers)
}

fn validate_forwarding(
    raw_storage: RawStorage,
    emission_policy: EventEmissionPolicy,
    raw_relay: Option<RawRelay>,
) -> Result<SelectedForwardingConfig, ConfigError> {
    let blob_depot_limits = match raw_storage.blob_depot {
        Some(raw) => BlobDepotLimits::new(raw.max_bytes, raw.max_chunks, raw.max_variants)
            .map_err(|_| ConfigError::new(ConfigReason::InvalidBlobDepot))?,
        None => BlobDepotLimits::DEFAULT,
    };
    let limits = StoreLimits::new(raw_storage.max_items, raw_storage.max_payload_bytes)
        .map_err(|_| ConfigError::new(ConfigReason::InvalidStorage))?;
    let minimum_items = MAX_CONTROL_ITEMS + CUSTODY_EMERGENCY_ITEM_RESERVE + 1;
    let minimum_bytes = MAX_CONTROL_BYTES
        + CUSTODY_EMERGENCY_BYTE_RESERVE
        + u64::try_from(MAX_AGENT_MESSAGE_BYTES).expect("agent message limit fits u64");
    if limits.max_items() < minimum_items || limits.max_total_payload_bytes() < minimum_bytes {
        return Err(ConfigError::new(ConfigReason::StorageTooSmall));
    }
    CustodyQuota::for_store_limits(limits)
        .map_err(|_| ConfigError::new(ConfigReason::StorageTooSmall))?;
    let operations = raw_storage.operations;
    let operation_limits = EventOperationLimits::new(
        operations.max_records,
        operations.max_logical_bytes,
        operations.emergency_reserve,
    )
    .map_err(|_| ConfigError::new(ConfigReason::InvalidOperationStorage))?;
    let forwarding = SelectedForwardingConfig::default()
        .with_emission_policy(emission_policy)
        .with_store_limits(limits)
        .with_operation_limits(operation_limits)
        .with_blob_depot_limits(blob_depot_limits);
    let Some(raw_relay) = raw_relay else {
        return Ok(forwarding);
    };
    let relay = validate_relay(raw_relay)?;
    Ok(match relay.1 {
        RawRelayRoutePolicy::DirectPreferred => forwarding.with_controlled_relay(relay.0),
        RawRelayRoutePolicy::RelayOnly => forwarding.with_controlled_relay_only(relay.0),
    })
}

fn validate_relay(raw: RawRelay) -> Result<(PinnedRelay, RawRelayRoutePolicy), ConfigError> {
    let url =
        RelayUrl::from_str(&raw.url).map_err(|_| ConfigError::new(ConfigReason::InvalidRelay))?;
    let relay = match raw.trust {
        RawRelayTrust::Webpki => {
            if !raw.der_roots.is_empty() {
                return Err(ConfigError::new(ConfigReason::InvalidRelay));
            }
            PinnedRelay::new(url).map_err(|_| ConfigError::new(ConfigReason::InvalidRelay))?
        }
        RawRelayTrust::DerRoots => {
            if raw.der_roots.is_empty() {
                return Err(ConfigError::new(ConfigReason::InvalidRelay));
            }
            for root in &raw.der_roots {
                require_absolute(root).map_err(|_| ConfigError::new(ConfigReason::InvalidRelay))?;
            }
            let roots = read_bounded_der_roots(&raw.der_roots)?;
            PinnedRelay::with_ca_roots(url, roots)
                .map_err(|_| ConfigError::new(ConfigReason::InvalidRelay))?
        }
    };
    Ok((relay, raw.route_policy))
}

fn read_bounded_der_roots(paths: &[PathBuf]) -> Result<Vec<Vec<u8>>, ConfigError> {
    if paths.len() > aster_iroh::MAX_RELAY_CA_ROOTS {
        return Err(ConfigError::new(ConfigReason::InvalidRelay));
    }
    let mut total = 0usize;
    for path in paths {
        let length = der_root_length(path)?;
        total = total
            .checked_add(length)
            .filter(|total| *total <= aster_iroh::MAX_RELAY_CA_ROOT_TOTAL_BYTES)
            .ok_or_else(|| ConfigError::new(ConfigReason::InvalidRelay))?;
    }
    let mut roots = Vec::with_capacity(paths.len());
    let mut actual_total = 0usize;
    for path in paths {
        let root = read_bounded_der_root(path)?;
        actual_total = actual_total
            .checked_add(root.len())
            .filter(|total| *total <= aster_iroh::MAX_RELAY_CA_ROOT_TOTAL_BYTES)
            .ok_or_else(|| ConfigError::new(ConfigReason::InvalidRelay))?;
        roots.push(root);
    }
    Ok(roots)
}

fn read_bounded_der_root(path: &Path) -> Result<Vec<u8>, ConfigError> {
    let length = der_root_length(path)?;
    let file =
        std::fs::File::open(path).map_err(|_| ConfigError::new(ConfigReason::InvalidRelay))?;
    let mut root = Vec::with_capacity(length);
    file.take((aster_iroh::MAX_RELAY_CA_ROOT_BYTES + 1) as u64)
        .read_to_end(&mut root)
        .map_err(|_| ConfigError::new(ConfigReason::InvalidRelay))?;
    if root.len() != length || root.len() > aster_iroh::MAX_RELAY_CA_ROOT_BYTES {
        return Err(ConfigError::new(ConfigReason::InvalidRelay));
    }
    Ok(root)
}

fn der_root_length(path: &Path) -> Result<usize, ConfigError> {
    let metadata =
        std::fs::metadata(path).map_err(|_| ConfigError::new(ConfigReason::InvalidRelay))?;
    let length = usize::try_from(metadata.len())
        .map_err(|_| ConfigError::new(ConfigReason::InvalidRelay))?;
    if !metadata.is_file() || length == 0 || length > aster_iroh::MAX_RELAY_CA_ROOT_BYTES {
        return Err(ConfigError::new(ConfigReason::InvalidRelay));
    }
    Ok(length)
}

fn parse_mission_load_id(value: &str) -> Result<ProvisioningLoadId, ConfigError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ConfigError::new(ConfigReason::InvalidMissionLoadId));
    }
    let mut bytes = [0u8; 32];
    for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = hex_digit(pair[0])
            .ok_or_else(|| ConfigError::new(ConfigReason::InvalidMissionLoadId))?;
        let low = hex_digit(pair[1])
            .ok_or_else(|| ConfigError::new(ConfigReason::InvalidMissionLoadId))?;
        bytes[index] = (high << 4) | low;
    }
    Ok(ProvisioningLoadId::new(bytes))
}

const fn hex_digit(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
        time::Duration,
    };

    use aster_node::{BlobDepotLimits, EventEmissionPolicy};
    use aster_redb_store::{
        CUSTODY_EMERGENCY_BYTE_RESERVE, CUSTODY_EMERGENCY_ITEM_RESERVE, MAX_CONTROL_BYTES,
        MAX_CONTROL_ITEMS,
    };

    use super::{
        ConfigReason, MAX_CONFIGURED_PEERS, MAXIMUM_ACTIVE_REQUESTS, load_and_validate_config,
    };
    use crate::MAX_AGENT_MESSAGE_BYTES;

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn v1_rejects_unknown_duplicate_and_bridge_fields() {
        assert_reason(json_with("unknown", "true"), ConfigReason::UnknownField);
        assert_reason(
            json_with_duplicate("schema_version", "1"),
            ConfigReason::DuplicateField,
        );
        assert_reason(json_with("event_bridge", "{}"), ConfigReason::UnknownField);
    }

    #[test]
    fn quota_must_leave_reserves_and_one_maximum_event() {
        let minimum_items = MAX_CONTROL_ITEMS + CUSTODY_EMERGENCY_ITEM_RESERVE + 1;
        let minimum_bytes =
            MAX_CONTROL_BYTES + CUSTODY_EMERGENCY_BYTE_RESERVE + MAX_AGENT_MESSAGE_BYTES as u64;
        assert_reason(
            config_with_storage(minimum_items - 1, minimum_bytes),
            ConfigReason::StorageTooSmall,
        );
        assert!(validate_storage(minimum_items, minimum_bytes).is_ok());
    }

    #[test]
    fn v1_accepts_valid_config_and_derives_node_and_forwarding_options() {
        let config = validate_json(config_with_storage(4_161, 17_891_328))
            .expect("hand-checked minimum configuration");
        assert_eq!(config.forwarding().store_limits().max_items(), 4_161);
        assert_eq!(
            config.forwarding().store_limits().max_total_payload_bytes(),
            17_891_328
        );
        let _options = config.node_options();
    }

    #[test]
    fn blob_progress_defaults_and_valid_values_reach_runtime_config() {
        let default = validate_json(config_with_storage(4_161, 17_891_328))
            .expect("configuration with progress defaults");
        assert_eq!(
            default
                .runtime()
                .blob_progress()
                .default_request_interval_ms(),
            1_000
        );
        assert_eq!(
            default
                .runtime()
                .blob_progress()
                .minimum_report_interval_ms(),
            1_000
        );
        assert_eq!(
            default.runtime().blob_progress().maximum_lease_ms(),
            86_400_000
        );

        let mut configured: serde_json::Value =
            serde_json::from_str(&config_with_storage(4_161, 17_891_328)).unwrap();
        configured["blob_progress"] = serde_json::json!({
            "default_request_interval_ms": 250,
            "minimum_report_interval_ms": 500,
            "maximum_lease_ms": 60_000,
            "maximum_active_requests": 64
        });
        let configured = validate_json(configured.to_string()).expect("valid progress limits");
        assert_eq!(
            configured
                .runtime()
                .blob_progress()
                .default_request_interval_ms(),
            250
        );
        assert_eq!(
            configured
                .runtime()
                .blob_progress()
                .minimum_report_interval_ms(),
            500
        );
        assert_eq!(
            configured.runtime().blob_progress().maximum_lease_ms(),
            60_000
        );
        assert_eq!(
            configured
                .runtime()
                .blob_progress()
                .maximum_active_requests(),
            64
        );
    }

    #[test]
    fn blob_progress_rejects_out_of_range_and_unknown_values() {
        for (field, value) in [
            ("default_request_interval_ms", 99),
            ("default_request_interval_ms", 60_001),
            ("minimum_report_interval_ms", 99),
            ("minimum_report_interval_ms", 60_001),
            ("maximum_lease_ms", 99),
            ("maximum_lease_ms", 86_400_001),
            ("maximum_active_requests", 0),
            ("maximum_active_requests", MAXIMUM_ACTIVE_REQUESTS + 1),
        ] {
            let mut config: serde_json::Value =
                serde_json::from_str(&config_with_storage(4_161, 17_891_328)).unwrap();
            config["blob_progress"] = serde_json::json!({field: value});
            assert_reason(config.to_string(), ConfigReason::LimitOutOfRange);
        }

        let mut config: serde_json::Value =
            serde_json::from_str(&config_with_storage(4_161, 17_891_328)).unwrap();
        config["blob_progress"] = serde_json::json!({"unknown": 1});
        assert_reason(config.to_string(), ConfigReason::UnknownField);
    }

    #[test]
    fn btle_policy_absence_and_explicit_off_require_no_btle_authority() {
        // Break caught: adding BTLE support must not require credentials for
        // an existing systemd-v1 deployment or an explicit opt-out.
        let absent = validate_json(config_with_storage(4_161, 17_891_328))
            .expect("legacy configuration without BTLE policy");
        assert!(absent.btle_policy().is_none());

        let off = validate_json(config_with_btle(serde_json::json!({"enabled": false})))
            .expect("explicitly disabled BTLE policy");
        assert!(off.btle_policy().is_none());
    }

    #[test]
    fn systemd_state_directory_rejects_dot_and_parent_components() {
        // Break caught: an absolute state path containing lexical traversal
        // must not reach the descriptor-pinned checkpoint authority.
        for state in [
            "/var/lib/./aster-agent",
            "/var/lib/aster-agent/../aster-agent",
        ] {
            let mut config: serde_json::Value =
                serde_json::from_str(&config_with_storage(4_161, 17_891_328)).unwrap();
            config["state"]["directory"] = serde_json::json!(state);
            assert_reason(config.to_string(), ConfigReason::AbsolutePathRequired);
        }
    }

    #[test]
    fn systemd_state_directory_accepts_repeated_and_trailing_separators() {
        // Break caught: empty path segments are harmless separators, not
        // traversal components, and legacy configurations may
        // already contain them.
        for state in ["/var//lib/aster-agent", "/var/lib/aster-agent/"] {
            let mut config: serde_json::Value =
                serde_json::from_str(&config_with_storage(4_161, 17_891_328)).unwrap();
            config["state"]["directory"] = serde_json::json!(state);
            let validated =
                validate_json(config.to_string()).expect("harmless repeated or trailing separator");
            assert!(validated.btle_policy().is_none());
        }
    }

    #[test]
    fn btle_policy_names_exact_peer_scope_rostered_emission_priority_and_credential() {
        // Break caught: accepting a controller locator or dropping an exact
        // authority/policy field would let hardware discovery alter mission
        // authorization or local selection policy.
        let config = validate_json(config_with_btle(valid_btle_policy()))
            .expect("complete rostered BTLE policy");
        let policy = config.btle_policy().expect("enabled BTLE policy");
        assert_eq!(policy.peer(), [0xaa; 32]);
        assert_eq!(policy.deployment_scope_id(), &[0x42; 32]);
        assert_eq!(policy.emission_policy(), EventEmissionPolicy::Normal);
        assert_eq!(policy.configured_priority(), 100);
        assert_eq!(policy.credential_name(), "aster-btle-roster");
        assert_eq!(format!("{policy:?}"), "ValidatedBtlePolicy([REDACTED])");

        let mut with_controller = valid_btle_policy();
        with_controller["controller"] = serde_json::json!("hci0");
        assert_reason(
            config_with_btle(with_controller),
            ConfigReason::UnknownField,
        );
    }

    #[test]
    fn same_mission_peer_may_authorize_iroh_and_btle() {
        let config = validate_json(config_with_btle_and_iroh_peer("aa"))
            .expect("one exact peer may be eligible through both transports");
        assert_eq!(config.runtime.peers.len(), 1);
        assert_eq!(
            config.btle_policy().expect("enabled BTLE policy").peer(),
            config.runtime.peers[0].mission
        );
        assert_eq!(config.automatic_iroh_event_peer(), Some([0xaa; 32]));
    }

    #[test]
    fn receive_only_overlap_selects_the_btle_peer_for_iroh_ingress() {
        // Break caught: filtering overlap by origination capability can leave
        // one receive-only peer admitted through both legacy Iroh and BTLE.
        let first_carrier = aster_iroh::SecretKey::from_bytes(&[0x31; 32]).public();
        let overlap_carrier = aster_iroh::SecretKey::from_bytes(&[0x32; 32]).public();
        let mut config: serde_json::Value =
            serde_json::from_str(&config_with_btle(valid_btle_policy())).unwrap();
        config["mesh"]["emission_policy"] = serde_json::json!("receive_only");
        config["mesh"]["peers"] = serde_json::json!([
            format!("{first_carrier}@127.0.0.1:9001={}", "bb".repeat(32)),
            format!("{overlap_carrier}@127.0.0.1:9002={}", "aa".repeat(32)),
        ]);
        config["btle"]["emission_policy"] = serde_json::json!("receive_only");

        let validated = validate_json(config.to_string()).expect("receive-only overlap");

        assert_eq!(validated.automatic_iroh_event_peer(), Some([0xaa; 32]));
    }

    #[test]
    fn node_and_btle_routes_require_matching_emission_policy() {
        // Break caught: accepting either direction of a node/BTLE mismatch
        // would give one transport different origination authority.
        for (node_policy, btle_policy) in [("normal", "receive_only"), ("receive_only", "normal")] {
            let mut config: serde_json::Value =
                serde_json::from_str(&config_with_btle_and_iroh_peer("aa")).unwrap();
            config["mesh"]["emission_policy"] = serde_json::json!(node_policy);
            config["btle"]["emission_policy"] = serde_json::json!(btle_policy);

            assert_reason(config.to_string(), ConfigReason::BtleEmissionPolicyConflict);
        }
    }

    #[test]
    fn btle_policy_accepts_distinct_iroh_peer() {
        // Break caught: the duplicate-peer guard must not disable mixed
        // transport deployments whose roster entries name different peers.
        let config = validate_json(config_with_btle_and_iroh_peer("bb"))
            .expect("distinct Iroh and BTLE mission peers");
        assert_eq!(
            config.btle_policy().expect("enabled BTLE policy").peer(),
            [0xaa; 32]
        );
        assert_eq!(config.automatic_iroh_event_peer(), None);
    }

    #[test]
    fn enabled_btle_policy_reserves_one_shared_peer_slot() {
        // Break caught: accepting 256 Iroh peers plus BTLE exceeds the node's
        // shared configured-peer admission bound.
        validate_json(config_with_iroh_peers(256, None)).expect("256 Iroh peers without BTLE");
        assert_reason(
            config_with_iroh_peers(256, Some(valid_btle_policy())),
            ConfigReason::TooManyPeers,
        );
        validate_json(config_with_iroh_peers(255, Some(valid_btle_policy())))
            .expect("255 Iroh peers plus one BTLE peer");
        let mut overlapping: serde_json::Value =
            serde_json::from_str(&config_with_iroh_peers(255, Some(valid_btle_policy()))).unwrap();
        let carrier = aster_iroh::SecretKey::from_bytes(&[0x7a; 32]).public();
        overlapping["mesh"]["peers"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!(format!(
                "{carrier}@127.0.0.1:9001={}",
                "aa".repeat(32)
            )));
        validate_json(overlapping.to_string())
            .expect("BTLE on an existing Iroh mission peer consumes one shared slot");
        validate_json(config_with_iroh_peers(
            256,
            Some(serde_json::json!({"enabled": false})),
        ))
        .expect("disabled BTLE does not reserve a peer slot");
    }

    #[test]
    fn receive_only_btle_policy_still_reserves_one_shared_peer_slot() {
        // Break caught: receive-only changes emission, not the exact peer
        // authority admitted through the shared runtime roster.
        let mut policy = valid_btle_policy();
        policy["emission_policy"] = serde_json::json!("receive_only");
        let mut config: serde_json::Value =
            serde_json::from_str(&config_with_iroh_peers(256, Some(policy))).unwrap();
        config["mesh"]["emission_policy"] = serde_json::json!("receive_only");
        assert_reason(config.to_string(), ConfigReason::TooManyPeers);
    }

    #[test]
    fn overlapping_btle_transport_uses_existing_peer_at_capacity() {
        let mut config: serde_json::Value =
            serde_json::from_str(&config_with_iroh_peers(256, Some(valid_btle_policy()))).unwrap();
        let peer = config["mesh"]["peers"][0]
            .as_str()
            .expect("generated Iroh peer");
        let (carrier, _) = peer.rsplit_once('=').expect("mission-qualified peer");
        config["mesh"]["peers"][0] = serde_json::json!(format!("{carrier}={}", "aa".repeat(32)));

        let validated = validate_json(config.to_string())
            .expect("a second transport for an existing peer consumes no peer slot");
        assert_eq!(validated.runtime.peers.len(), MAX_CONFIGURED_PEERS);
        assert_eq!(validated.automatic_iroh_event_peer(), Some([0xaa; 32]));
    }

    #[test]
    fn btle_complete_policy_defaults_to_enabled_composition_without_enable_flag() {
        // Break caught: requiring a redundant positive switch silently omits a
        // configured adapter from composition before availability is assessed.
        let mut policy = valid_btle_policy();
        policy
            .as_object_mut()
            .expect("BTLE policy object")
            .remove("enabled");

        let config = validate_json(config_with_btle(policy))
            .expect("complete BTLE authority defaults to enabled composition");
        assert!(config.btle_policy().is_some());
    }

    #[test]
    fn btle_policy_rejects_unknown_duplicate_inexact_authority_and_credential_aliases() {
        // Break caught: permissive decoding could ignore an operator typo,
        // truncate authority, or reuse the mission credential as BTLE proof.
        let mut unknown = valid_btle_policy();
        unknown["unknown"] = serde_json::json!(true);
        assert_reason(config_with_btle(unknown), ConfigReason::UnknownField);

        let duplicate = config_with_btle(valid_btle_policy()).replacen(
            "\"priority\":100",
            "\"priority\":100,\"priority\":101",
            1,
        );
        assert_reason(duplicate, ConfigReason::DuplicateField);

        for (field, value) in [
            ("peer", serde_json::json!("aa")),
            ("deployment_scope_id", serde_json::json!("42")),
            ("deployment_scope_id", serde_json::json!("00".repeat(32))),
            ("policy", serde_json::json!("mission")),
            ("credential", serde_json::json!("aster-provisioning.bundle")),
            ("priority", serde_json::json!(0)),
        ] {
            let mut policy = valid_btle_policy();
            policy[field] = value;
            assert_reason(config_with_btle(policy), ConfigReason::InvalidBtlePolicy);
        }
    }

    #[test]
    fn check_config_is_pure_and_does_not_open_credentials_or_platform_services() {
        // Break caught: --check-config must remain usable in packaging and CI
        // without a systemd credential mount, BlueZ, D-Bus, or a controller.
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aster-agent-pure-check-config-{}-{sequence}.json",
            std::process::id()
        ));
        fs::write(&path, config_with_btle(valid_btle_policy())).expect("write config fixture");
        super::check_config(&path).expect("pure structural validation");
        fs::remove_file(path).expect("remove config fixture");
    }

    #[test]
    fn legacy_v1_and_v2_configs_preserve_default_blob_depot_limits() {
        // Break caught: making the new optional Blob configuration replace the
        // established depot limits for existing systemd-v1 or Compose-v2 files.
        let systemd = validate_json(config_with_storage(4_161, 17_891_328))
            .expect("legacy systemd-v1 configuration");
        let compose = validate_compose_json(compose_config_with_state("/var/lib/aster"))
            .expect("legacy Compose-v2 configuration");
        assert_eq!(
            systemd.forwarding().blob_depot_limits(),
            BlobDepotLimits::DEFAULT
        );
        assert_eq!(
            compose.runtime().forwarding().blob_depot_limits(),
            BlobDepotLimits::DEFAULT
        );
    }

    #[test]
    fn compose_v2_config_keeps_state_and_record_defaults() {
        let compose = validate_compose_json(compose_config_with_state("/var/lib/aster"))
            .expect("legacy Compose-v2 configuration");
        assert_eq!(
            compose.runtime().mutable_interests,
            aster_node::MutableSourceInterests::default()
        );
        let _options = compose.runtime().node_options();
    }

    #[test]
    fn explicit_blob_depot_limits_reach_forwarding_configuration() {
        // Break caught: validating operator limits but silently opening the
        // selected forwarding stack with its compiled defaults.
        let config = validate_json(config_with_blob_depot(Some(serde_json::json!({
            "max_bytes": 33_554_432,
            "max_chunks": 4_096,
            "max_variants": 64,
        }))))
        .expect("explicit Blob depot configuration");
        assert_eq!(
            config.forwarding().blob_depot_limits(),
            BlobDepotLimits::new(33_554_432, 4_096, 64).expect("literal nonzero limits")
        );
    }

    #[test]
    fn zero_blob_depot_dimensions_are_rejected_without_echoing_input() {
        // Break caught: a zero physical bound disables useful Blob receipt or
        // causes an input-dependent lower-layer failure.
        for (field, canary) in [
            ("max_bytes", "blob-bytes-canary"),
            ("max_chunks", "blob-chunks-canary"),
            ("max_variants", "blob-variants-canary"),
        ] {
            let mut depot = valid_blob_depot();
            depot[field] = 0.into();
            let error = rejected(
                validate_json(config_with_blob_depot(Some(depot))),
                "zero Blob depot dimension must be rejected",
            );
            assert_eq!(error.reason(), ConfigReason::InvalidBlobDepot);
            assert!(!error.to_string().contains(canary));
        }
    }

    #[test]
    fn v2_accepts_only_the_compose_state_mount() {
        let accepted = validate_compose_json(compose_config_with_state("/var/lib/aster"))
            .expect("exact Compose state mount");
        assert_eq!(
            accepted.into_runtime().state(),
            std::path::Path::new("/var/lib/aster")
        );

        for state in [
            "/tmp/aster",
            "/var/lib/aster/../aster",
            "/var/lib/aster-agent",
        ] {
            let error = rejected(
                validate_compose_json(compose_config_with_state(state)),
                "alternate Compose state path must be rejected",
            );
            assert_eq!(error.reason(), ConfigReason::StateBoundary, "state {state}");
        }
    }

    #[test]
    fn compose_rejects_enabled_and_explicitly_disabled_btle_blocks() {
        // Break caught: adding even an off BTLE block to the Compose schema
        // must not create a second deployment or credential boundary.
        for btle in [serde_json::json!({"enabled": false}), valid_btle_policy()] {
            let mut config: serde_json::Value =
                serde_json::from_str(&compose_config_with_state("/var/lib/aster")).unwrap();
            config["btle"] = btle;
            let error = rejected(
                validate_compose_json(config.to_string()),
                "Compose BTLE policy must be rejected",
            );
            assert_eq!(error.reason(), ConfigReason::InvalidBtlePolicy);
        }
    }

    #[test]
    fn compose_btle_validator_accepts_the_existing_rostered_policy() {
        // Break caught: the BTLE image uses the normal Compose validator and
        // rejects the only supported BTLE policy before startup.
        let mut config: serde_json::Value =
            serde_json::from_str(&compose_config_with_state("/var/lib/aster")).unwrap();
        config["btle"] = valid_btle_policy();

        let encoded = config.to_string();
        let validated = super::validate_compose_btle_config_bytes(encoded.as_bytes())
            .expect("BTLE Compose validator accepts the rostered policy");

        assert!(validated.runtime().btle_policy().is_some());
    }

    #[test]
    fn compose_btle_validator_requires_an_enabled_policy() {
        for btle in [None, Some(serde_json::json!({"enabled": false}))] {
            let mut config: serde_json::Value =
                serde_json::from_str(&compose_config_with_state("/var/lib/aster")).unwrap();
            if let Some(btle) = btle {
                config["btle"] = btle;
            }

            let encoded = config.to_string();
            let error = rejected(
                super::validate_compose_btle_config_bytes(encoded.as_bytes()),
                "BTLE Compose requires one enabled policy",
            );

            assert_eq!(error.reason(), ConfigReason::InvalidBtlePolicy);
        }
    }

    #[test]
    fn compose_btle_validator_rejects_a_relay() {
        let mut config: serde_json::Value =
            serde_json::from_str(&compose_config_with_state("/var/lib/aster")).unwrap();
        config["btle"] = valid_btle_policy();
        config["mesh"]["relay"] = serde_json::json!({
            "url": "https://relay.example.test",
            "trust": "webpki",
            "route_policy": "direct_preferred",
        });

        let encoded = config.to_string();
        let error = rejected(
            super::validate_compose_btle_config_bytes(encoded.as_bytes()),
            "BTLE Compose must reject a relay",
        );

        assert_eq!(error.reason(), ConfigReason::InvalidRelay);
    }

    #[test]
    fn v1_operation_storage_accepts_explicit_profile_and_boundary_limits() {
        // Break caught: ignoring or silently replacing the operator's ledger quota.
        for (records, bytes, reserve) in [(1_000_000, 201_326_592, 10_000), (3, 324, 2)] {
            let config = validate_json(config_with_operations(serde_json::json!({
                "max_records": records,
                "max_logical_bytes": bytes,
                "emergency_reserve": reserve,
            })))
            .expect("explicit valid operation limits");
            let limits = config.forwarding().operation_limits();
            assert_eq!(limits.max_records(), records);
            assert_eq!(limits.max_logical_bytes(), bytes);
            assert_eq!(limits.emergency_reserve(), reserve);
        }
    }

    #[test]
    fn v1_operation_storage_requires_exact_object_and_fields() {
        // Break caught: serde defaults or permissive parsing silently change capacity.
        let mut config: serde_json::Value =
            serde_json::from_str(&config_with_storage(4_161, 17_891_328)).unwrap();
        config["storage"]
            .as_object_mut()
            .unwrap()
            .remove("operations");
        assert_reason(config.to_string(), ConfigReason::MissingField);
        for field in ["max_records", "max_logical_bytes", "emergency_reserve"] {
            let mut operations = valid_operations();
            operations.as_object_mut().unwrap().remove(field);
            assert_reason(
                config_with_operations(operations),
                ConfigReason::MissingField,
            );
        }
        for field in ["unknown", "max_aliases_per_event"] {
            let mut operations = valid_operations();
            operations[field] = 64.into();
            assert_reason(
                config_with_operations(operations),
                ConfigReason::UnknownField,
            );
        }
        assert_reason(
            config_with_operations(serde_json::Value::Null),
            ConfigReason::Syntax,
        );
        let duplicate = config_with_operations(valid_operations()).replace(
            "\"max_records\":1000000",
            "\"max_records\":1000000,\"max_records\":1000000",
        );
        assert_reason(duplicate, ConfigReason::DuplicateField);
    }

    #[test]
    fn v1_operation_storage_rejects_invalid_reserves_without_echoing_input() {
        // Break caught: admitting zero/overflowing quotas or consuming emergency bytes.
        for (records, bytes, reserve) in [
            (0, 324, 1),
            (3, 0, 1),
            (3, 324, 0),
            (3, 486, 3),
            (3, 648, 4),
            (3, 323, 2),
            (u64::MAX, u64::MAX, u64::MAX / 162 + 1),
        ] {
            let error = rejected(
                validate_json(config_with_operations(serde_json::json!({
                    "max_records": records,
                    "max_logical_bytes": bytes,
                    "emergency_reserve": reserve,
                }))),
                "invalid operation limits",
            );
            assert_eq!(
                error.to_string(),
                "configuration storage.operations requires nonzero limits, emergency_reserve < max_records, and max_logical_bytes >= emergency_reserve * 162 without overflow"
            );
        }
    }

    #[test]
    fn v1_requires_exact_emission_policy() {
        let normal =
            validate_json(config_with_storage(4_161, 17_891_328)).expect("normal emission policy");
        assert_eq!(normal.emission_policy(), EventEmissionPolicy::Normal);
        assert_eq!(
            normal.forwarding().emission_policy(),
            EventEmissionPolicy::Normal
        );

        let receive_only = validate_json(replace_value(
            config_with_storage(4_161, 17_891_328),
            "\"emission_policy\":\"normal\"",
            "\"emission_policy\":\"receive_only\"",
        ))
        .expect("receive-only emission policy");
        assert_eq!(
            receive_only.emission_policy(),
            EventEmissionPolicy::ReceiveOnly
        );
        assert_eq!(
            receive_only.forwarding().emission_policy(),
            EventEmissionPolicy::ReceiveOnly
        );

        assert_reason(
            replace_value(
                config_with_storage(4_161, 17_891_328),
                "\"emission_policy\":\"normal\"",
                "\"emission_policy\":\"transmit_nothing\"",
            ),
            ConfigReason::InvalidEmissionPolicy,
        );
    }

    #[test]
    fn customer_limits_default_to_compiled_ceilings_and_may_only_tighten() {
        let config = validate_json(json_with_limits(
            config_with_storage(4_161, 17_891_328),
            r#"{"max_connections":32,"max_unauthenticated_connections":4,"max_header_bytes":8192,"first_authentication_timeout_ms":2500,"max_in_flight_requests":32,"shutdown_grace_ms":10000}"#,
        ))
        .expect("tightened customer limits");
        let limits = config.limits();
        assert_eq!(limits.max_connections(), 32);
        assert_eq!(limits.max_unauthenticated_connections(), 4);
        assert_eq!(limits.max_header_bytes(), 8192);
        assert_eq!(
            limits.first_authentication_timeout(),
            Duration::from_millis(2500)
        );
        assert_eq!(limits.max_in_flight_requests(), 32);
        assert_eq!(limits.shutdown_grace(), Duration::from_secs(10));

        assert_reason(
            json_with_limits(
                config_with_storage(4_161, 17_891_328),
                r#"{"max_connections":65}"#,
            ),
            ConfigReason::LimitOutOfRange,
        );
    }

    #[test]
    fn configuration_requires_absolute_paths_distinct_loopback_listeners_and_bounded_sync() {
        let cases = [
            (
                "relative state path",
                replace_value(
                    config_with_storage(4_161, 17_891_328),
                    "\"directory\":\"/var/lib/aster-agent\"",
                    "\"directory\":\"state\"",
                ),
                ConfigReason::AbsolutePathRequired,
            ),
            (
                "non-loopback application listener",
                replace_value(
                    config_with_storage(4_161, 17_891_328),
                    "127.0.0.1:8181",
                    "192.0.2.10:8181",
                ),
                ConfigReason::LoopbackListenerRequired,
            ),
            (
                "same application and health listener",
                replace_value(
                    config_with_storage(4_161, 17_891_328),
                    "127.0.0.1:8182",
                    "127.0.0.1:8181",
                ),
                ConfigReason::DistinctListenersRequired,
            ),
            (
                "zero synchronization interval",
                replace_value(
                    config_with_storage(4_161, 17_891_328),
                    "\"sync_interval_ms\":500",
                    "\"sync_interval_ms\":0",
                ),
                ConfigReason::SyncIntervalOutOfRange,
            ),
            (
                "oversized synchronization interval",
                replace_value(
                    config_with_storage(4_161, 17_891_328),
                    "\"sync_interval_ms\":500",
                    "\"sync_interval_ms\":60001",
                ),
                ConfigReason::SyncIntervalOutOfRange,
            ),
        ];
        for (name, json, expected) in cases {
            let error = rejected(validate_json(json), name);
            assert_eq!(error.reason(), expected, "{name}");
        }
    }

    #[test]
    fn configuration_rejects_invalid_load_ids_and_invalid_or_repeated_peers() {
        assert_reason(
            replace_value(
                config_with_storage(4_161, 17_891_328),
                "1111111111111111111111111111111111111111111111111111111111111111",
                "not-a-load-id",
            ),
            ConfigReason::InvalidMissionLoadId,
        );

        let carrier = aster_iroh::SecretKey::from_bytes(&[7; 32]).public();
        let first = format!("{carrier}@127.0.0.1:9001={}", "22".repeat(32));
        let repeated_carrier = format!("{carrier}@127.0.0.1:9002={}", "33".repeat(32));
        let json = replace_value(
            config_with_storage(4_161, 17_891_328),
            "\"peers\":[]",
            &format!("\"peers\":[\"{first}\",\"{repeated_carrier}\"]"),
        );
        assert_reason(json, ConfigReason::DuplicatePeerCarrier);
    }

    #[test]
    fn peer_socket_addresses_need_not_be_unique_when_identities_are_unique() {
        let first_carrier = aster_iroh::SecretKey::from_bytes(&[8; 32]).public();
        let second_carrier = aster_iroh::SecretKey::from_bytes(&[9; 32]).public();
        let first = format!("{first_carrier}@127.0.0.1:9001={}", "44".repeat(32));
        let second = format!("{second_carrier}@127.0.0.1:9001={}", "55".repeat(32));
        let json = replace_value(
            config_with_storage(4_161, 17_891_328),
            "\"peers\":[]",
            &format!("\"peers\":[\"{first}\",\"{second}\"]"),
        );
        assert!(validate_json(json).is_ok());
    }

    #[test]
    fn oversized_der_root_is_rejected_before_it_is_loaded() {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aster-agent-oversized-der-root-{}-{sequence}",
            std::process::id()
        ));
        fs::write(&path, vec![0; aster_iroh::MAX_RELAY_CA_ROOT_BYTES + 1])
            .expect("write oversized DER fixture");
        let error = rejected(
            super::read_bounded_der_root(&path),
            "oversized root must be rejected before loading",
        );
        assert_eq!(error.reason(), ConfigReason::InvalidRelay);
        fs::remove_file(path).expect("remove oversized DER fixture");
    }

    #[test]
    fn unreadable_configuration_path_has_a_sanitized_file_access_reason() {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aster-agent-absent-config-{}-{sequence}.json",
            std::process::id()
        ));
        let error = rejected(
            load_and_validate_config(&path),
            "absent configuration must be rejected",
        );
        assert_eq!(error.reason(), ConfigReason::FileAccess);
        assert!(!error.to_string().contains("aster-agent-absent-config"));
    }

    #[test]
    fn invalid_configuration_does_not_create_state_or_bind_configured_ports() {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let state = std::env::temp_dir().join(format!(
            "aster-agent-config-state-canary-{}-{sequence}",
            std::process::id()
        ));
        let application = std::net::TcpListener::bind("127.0.0.1:0").ok();
        let health = std::net::TcpListener::bind("127.0.0.1:0").ok();
        let mut json = config_with_storage(4_161, 17_891_328);
        json = replace_value(
            json,
            "/var/lib/aster-agent",
            state.to_str().expect("UTF-8 temporary path"),
        );
        if let (Some(application), Some(health)) = (&application, &health) {
            json = replace_value(
                json,
                "127.0.0.1:8181",
                &application
                    .local_addr()
                    .expect("application address")
                    .to_string(),
            );
            json = replace_value(
                json,
                "127.0.0.1:8182",
                &health.local_addr().expect("health address").to_string(),
            );
        }
        assert_reason(
            json_with_field(json, "unknown", "true"),
            ConfigReason::UnknownField,
        );
        assert!(!state.exists(), "invalid validation created state");
        if let (Some(application), Some(health)) = (application, health) {
            let application_address = application.local_addr().expect("application address");
            let health_address = health.local_addr().expect("health address");
            drop(application);
            drop(health);
            let rebound_application = std::net::TcpListener::bind(application_address)
                .expect("invalid validation must not bind application port");
            let rebound_health = std::net::TcpListener::bind(health_address)
                .expect("invalid validation must not bind health port");
            drop(rebound_application);
            drop(rebound_health);
        }
    }

    fn assert_reason(json: String, expected: ConfigReason) {
        let error = rejected(validate_json(json), "configuration must be rejected");
        assert_eq!(error.reason(), expected);
    }

    fn validate_storage(items: u64, bytes: u64) -> Result<(), super::ConfigError> {
        validate_json(config_with_storage(items, bytes)).map(|_| ())
    }

    fn validate_json(
        json: String,
    ) -> Result<super::ValidatedSystemdAgentConfig, super::ConfigError> {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aster-agent-config-test-{}-{sequence}.json",
            std::process::id()
        ));
        fs::write(&path, json).expect("write configuration fixture");
        let result = load_and_validate_config(&path);
        fs::remove_file(&path).expect("remove configuration fixture");
        result
    }

    fn validate_compose_json(
        json: String,
    ) -> Result<super::ValidatedComposeAgentConfig, super::ConfigError> {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aster-compose-config-test-{}-{sequence}.json",
            std::process::id()
        ));
        fs::write(&path, json).expect("write Compose configuration fixture");
        let result = super::load_and_validate_compose_config(&path);
        fs::remove_file(&path).expect("remove Compose configuration fixture");
        result
    }

    fn compose_config_with_state(state: &str) -> String {
        format!(
            r#"{{"schema_version":2,"state":{{"directory":"{state}"}},"application":{{"listen":"127.0.0.1:8181"}},"health":{{"listen":"127.0.0.1:8182"}},"mesh":{{"bind":"127.0.0.1:8183","sync_interval_ms":500,"emission_policy":"normal","peers":[]}},"credentials":{{"client_token_file":"/run/secrets/aster-client-token","mission_activation_file":"/run/secrets/aster-mission-activation"}},"storage":{{"max_items":10000,"max_payload_bytes":67108864,"operations":{{"max_records":1000000,"max_logical_bytes":201326592,"emergency_reserve":10000}}}}}}"#
        )
    }

    fn config_with_storage(max_items: u64, max_payload_bytes: u64) -> String {
        format!(
            r#"{{"schema_version":1,"state":{{"directory":"/var/lib/aster-agent"}},"application":{{"listen":"127.0.0.1:8181"}},"health":{{"listen":"127.0.0.1:8182"}},"mesh":{{"bind":"127.0.0.1:8183","sync_interval_ms":500,"emission_policy":"normal","peers":[]}},"credentials":{{"client_token_file":"/run/aster-agent/client-token","mission_secret_ref_file":"/run/aster-agent/mission-ref","mission_load_id":"1111111111111111111111111111111111111111111111111111111111111111"}},"storage":{{"max_items":{max_items},"max_payload_bytes":{max_payload_bytes},"operations":{{"max_records":1000000,"max_logical_bytes":201326592,"emergency_reserve":10000}}}}}}"#
        )
    }

    fn config_with_btle(policy: serde_json::Value) -> String {
        let mut config: serde_json::Value =
            serde_json::from_str(&config_with_storage(4_161, 17_891_328)).unwrap();
        config["btle"] = policy;
        config.to_string()
    }

    fn config_with_btle_and_iroh_peer(peer_mission_byte: &str) -> String {
        let carrier = aster_iroh::SecretKey::from_bytes(&[10; 32]).public();
        let peer = format!("{carrier}@127.0.0.1:9001={}", peer_mission_byte.repeat(32));
        let mut config: serde_json::Value =
            serde_json::from_str(&config_with_btle(valid_btle_policy())).unwrap();
        config["mesh"]["peers"] = serde_json::json!([peer]);
        config.to_string()
    }

    fn config_with_iroh_peers(count: usize, btle: Option<serde_json::Value>) -> String {
        let peers = (0..count)
            .map(|index| {
                let mut secret = [0x5a; 32];
                secret[..8].copy_from_slice(
                    &u64::try_from(index)
                        .expect("configured peer fixture index fits u64")
                        .to_le_bytes(),
                );
                let carrier = aster_iroh::SecretKey::from_bytes(&secret).public();
                format!("{carrier}@127.0.0.1:9001={index:064x}")
            })
            .collect::<Vec<_>>();
        let mut config: serde_json::Value =
            serde_json::from_str(&config_with_storage(4_161, 17_891_328)).unwrap();
        config["mesh"]["peers"] = serde_json::json!(peers);
        if let Some(policy) = btle {
            config["btle"] = policy;
        }
        config.to_string()
    }

    fn valid_btle_policy() -> serde_json::Value {
        serde_json::json!({
            "enabled": true,
            "peer": "aa".repeat(32),
            "deployment_scope_id": "42".repeat(32),
            "policy": "rostered",
            "emission_policy": "normal",
            "priority": 100,
            "credential": "aster-btle-roster"
        })
    }

    fn config_with_blob_depot(depot: Option<serde_json::Value>) -> String {
        let mut config: serde_json::Value =
            serde_json::from_str(&config_with_storage(4_161, 17_891_328)).unwrap();
        if let Some(depot) = depot {
            config["storage"]["blob_depot"] = depot;
        }
        config.to_string()
    }

    fn valid_blob_depot() -> serde_json::Value {
        serde_json::json!({
            "max_bytes": 33_554_432,
            "max_chunks": 4_096,
            "max_variants": 64,
        })
    }

    fn valid_operations() -> serde_json::Value {
        serde_json::json!({"max_records": 1_000_000, "max_logical_bytes": 201_326_592, "emergency_reserve": 10_000})
    }

    fn config_with_operations(operations: serde_json::Value) -> String {
        let mut config: serde_json::Value =
            serde_json::from_str(&config_with_storage(4_161, 17_891_328)).unwrap();
        config["storage"]["operations"] = operations;
        config.to_string()
    }

    fn json_with(field: &str, value: &str) -> String {
        json_with_field(config_with_storage(4_161, 17_891_328), field, value)
    }

    fn json_with_limits(json: String, limits: &str) -> String {
        let mut json = json;
        json.insert_str(json.len() - 1, &format!(",\"limits\":{limits}"));
        json
    }

    fn json_with_duplicate(field: &str, value: &str) -> String {
        let mut json = config_with_storage(4_161, 17_891_328);
        json.insert_str(1, &format!(r#""{field}":{value},"#));
        json
    }

    fn json_with_field(mut json: String, field: &str, value: &str) -> String {
        json.insert_str(1, &format!(r#""{field}":{value},"#));
        json
    }

    fn replace_value(json: String, old: &str, replacement: &str) -> String {
        assert!(json.contains(old), "fixture does not contain {old}");
        json.replacen(old, replacement, 1)
    }

    fn rejected<T>(result: Result<T, super::ConfigError>, message: &str) -> super::ConfigError {
        match result {
            Ok(_) => panic!("{message}"),
            Err(error) => error,
        }
    }
}

#[cfg(test)]
#[path = "tests/config_paths.rs"]
mod path_tests;
