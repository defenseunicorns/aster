//! Client support for crash-safe numbered-only Event publication.
//!
//! Unary `PublishNumberedEvent` and native HTTP/2 `PublishNumberedEvents`
//! use a stable client identity, fenced session, and operation sequence.
//! The journal stores complete intents before sending and results before
//! exposing them; recovery and exact replay resolve uncertain outcomes.
//! It is protocol state rather than a cache: initialize it explicitly once,
//! open it exclusively, and recover before assigning new work. Opening never
//! creates or repairs a missing or corrupt journal. Ordinary `PublishEvent`
//! and `PublishEvents` RPCs and their SDK helpers are removed.

use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};

use connectrpc::client::{ClientTransport, UnaryResponse};
use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
    backends::FileBackend,
};
use serde::{Deserialize, Serialize};

use crate::proto::aster::application::v1alpha1 as api;

const JOURNAL_META: TableDefinition<&str, &[u8]> =
    TableDefinition::new("aster.event-publication-journal.meta.v1");
const JOURNAL_ENTRIES: TableDefinition<u64, &[u8]> =
    TableDefinition::new("aster.event-publication-journal.entries.v1");
const STATE_KEY: &str = "state";
const JOURNAL_VERSION: u32 = 1;
const RECONSTRUCTED_JOURNAL_VERSION: u32 = 2;
const CLAIM_NONCE_BYTES: usize = 32;
/// Maximum retained intents, including committed results awaiting acknowledgement.
pub const MAX_PUBLICATION_JOURNAL_ENTRIES: usize = 8;
/// Logical serialized journal budget, including metadata and recovery/result reserves.
/// This does not bound redb's physical pages, allocator overhead, or file size.
pub const MAX_PUBLICATION_JOURNAL_BYTES: usize = 1 << 20;
/// Maximum Event payload retained by the Rust and Go publication journals.
pub const MAX_PUBLICATION_JOURNAL_PAYLOAD_BYTES: usize = 65_536;
// Each row reserves this much serialized result space before any publication RPC.
// Current fixed-size receipts and both retirement reasons fit within this bound.
const JOURNAL_RESULT_RESERVE_BYTES: usize = 1_024;
const PIPELINED_PUBLICATION_WINDOW: usize = 8;
const PIPELINED_PUBLICATION_SESSION: Duration = Duration::from_secs(8);

/// An error that prevents the SDK from safely changing publication state.
#[derive(Debug)]
pub enum NumberedEventSdkError {
    Journal(String),
    Protocol(String),
    Transport(connectrpc::ConnectError),
}

impl fmt::Display for NumberedEventSdkError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Journal(message) => write!(formatter, "publication journal: {message}"),
            Self::Protocol(message) => write!(formatter, "publication protocol: {message}"),
            Self::Transport(error) => write!(formatter, "publication transport: {error}"),
        }
    }
}

impl std::error::Error for NumberedEventSdkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Journal(_) | Self::Protocol(_) => None,
        }
    }
}

impl From<connectrpc::ConnectError> for NumberedEventSdkError {
    fn from(value: connectrpc::ConnectError) -> Self {
        Self::Transport(value)
    }
}

/// A publication failure that says whether durable sequence assignment happened.
#[derive(Debug)]
pub enum PublicationError {
    /// The journal could not assign a sequence; there is no operation to resume.
    BeforeAssignment(NumberedEventSdkError),
    /// The intent is journaled at sequence; recover or resume that operation.
    Assigned {
        sequence: u64,
        source: NumberedEventSdkError,
    },
}

impl PublicationError {
    /// Returns the durable sequence when an intent was assigned.
    pub fn assigned_sequence(&self) -> Option<u64> {
        match self {
            Self::BeforeAssignment(_) => None,
            Self::Assigned { sequence, .. } => Some(*sequence),
        }
    }

    /// Returns the underlying journal, protocol, or transport error.
    pub fn sdk_error(&self) -> &NumberedEventSdkError {
        match self {
            Self::BeforeAssignment(error) | Self::Assigned { source: error, .. } => error,
        }
    }
}

impl fmt::Display for PublicationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BeforeAssignment(error) => {
                write!(formatter, "publication was not assigned: {error}")
            }
            Self::Assigned { sequence, source } => {
                write!(
                    formatter,
                    "publication sequence {sequence} was assigned: {source}"
                )
            }
        }
    }
}

impl std::error::Error for PublicationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.sdk_error())
    }
}
type Result<T> = std::result::Result<T, NumberedEventSdkError>;

struct NumberedPipelinedPublicationState {
    pending: VecDeque<api::PublishNumberedEventRequest>,
    sent: usize,
    responses: Vec<api::PublishNumberedEventsResponse>,
}

impl NumberedPipelinedPublicationState {
    fn new(requests: Vec<api::PublishNumberedEventRequest>) -> Self {
        Self {
            pending: requests.into(),
            sent: 0,
            responses: Vec::new(),
        }
    }

    fn fill_window(&mut self, window: usize) -> Vec<api::PublishNumberedEventRequest> {
        let count = window
            .saturating_sub(self.sent)
            .min(self.pending.len().saturating_sub(self.sent));
        let requests = self
            .pending
            .iter()
            .skip(self.sent)
            .take(count)
            .cloned()
            .collect();
        self.sent += count;
        requests
    }

    fn accept_response(
        &mut self,
        response: api::PublishNumberedEventsResponse,
    ) -> std::result::Result<(), connectrpc::ConnectError> {
        if response.outcome.is_none() {
            return Err(connectrpc::ConnectError::internal(
                "publication stream response omitted its durable outcome",
            ));
        }
        if self.sent == 0 || self.pending.pop_front().is_none() {
            return Err(connectrpc::ConnectError::internal(
                "publication stream returned an unpaired response",
            ));
        }
        self.sent -= 1;
        self.responses.push(response);
        Ok(())
    }

    fn reconnect(&mut self) {
        self.sent = 0;
    }

    fn is_complete(&self) -> bool {
        self.pending.is_empty()
    }

    fn into_responses(self) -> Vec<api::PublishNumberedEventsResponse> {
        self.responses
    }
}

/// Observations of the actual transport loop for integration tests only.
#[cfg(feature = "sdk-test-support")]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PublicationPipelineTestStats {
    pub stream_sessions: usize,
    pub send_batches: usize,
    pub requests_sent: usize,
    pub max_in_flight: usize,
}

struct NumberedPipelinedEventPublisher<'a, T> {
    client: &'a api::AsterApplicationServiceClient<T>,
    max_disconnect_retries: usize,
    window: usize,
    #[cfg(feature = "sdk-test-support")]
    test_stats: Option<std::sync::Arc<std::sync::Mutex<PublicationPipelineTestStats>>>,
}

impl<'a, T> NumberedPipelinedEventPublisher<'a, T>
where
    T: ClientTransport,
    T::ResponseBody: Unpin,
    <T::ResponseBody as connectrpc::http_body::Body>::Error:
        Into<Box<dyn std::error::Error + Send + Sync>>,
{
    /// Creates a publisher. `max_disconnect_retries` bounds consecutive
    /// transport failures and consecutive sessions that expire without one
    /// durable response. A bounded session that made progress may rotate
    /// without consuming this budget.
    pub fn new(
        client: &'a api::AsterApplicationServiceClient<T>,
        max_disconnect_retries: usize,
    ) -> Self {
        Self {
            client,
            max_disconnect_retries,
            window: PIPELINED_PUBLICATION_WINDOW,
            #[cfg(feature = "sdk-test-support")]
            test_stats: None,
        }
    }

    /// Publishes a finite ordered set over one or more bounded native streams.
    async fn publish_all<F>(
        &self,
        requests: Vec<api::PublishNumberedEventRequest>,
        mut persist: F,
    ) -> Result<Vec<api::PublishNumberedEventsResponse>>
    where
        F: FnMut(
            &api::PublishNumberedEventRequest,
            &api::PublishNumberedEventsResponse,
        ) -> Result<()>,
    {
        let mut state = NumberedPipelinedPublicationState::new(requests);
        let mut consecutive_disconnects = 0_usize;
        while !state.is_complete() {
            state.reconnect();
            let mut stream = self.client.publish_numbered_events().await?;
            #[cfg(feature = "sdk-test-support")]
            if let Some(stats) = &self.test_stats {
                stats.lock().expect("pipeline test stats").stream_sessions += 1;
            }
            let deadline = tokio::time::Instant::now() + PIPELINED_PUBLICATION_SESSION;
            let mut rotate = false;
            let mut session_made_progress = false;

            while !state.is_complete() && !rotate {
                let batch = state.fill_window(self.window);
                #[cfg(feature = "sdk-test-support")]
                if !batch.is_empty()
                    && let Some(stats) = &self.test_stats
                {
                    let mut stats = stats.lock().expect("pipeline test stats");
                    stats.send_batches += 1;
                    stats.max_in_flight = stats.max_in_flight.max(state.sent);
                }
                for request in batch {
                    let send = stream.send(api::PublishNumberedEventsRequest {
                        publication: request.into(),
                        ..Default::default()
                    });
                    match tokio::time::timeout_at(deadline, send).await {
                        Ok(Ok(())) =>
                        {
                            #[cfg(feature = "sdk-test-support")]
                            if let Some(stats) = &self.test_stats {
                                stats.lock().expect("pipeline test stats").requests_sent += 1;
                            }
                        }
                        Err(_) => {
                            record_no_progress_rotation(
                                session_made_progress,
                                &mut consecutive_disconnects,
                                self.max_disconnect_retries,
                            )?;
                            rotate = true;
                            break;
                        }
                        Ok(Err(error)) => {
                            if consecutive_disconnects >= self.max_disconnect_retries {
                                return Err(error.into());
                            }
                            consecutive_disconnects += 1;
                            rotate = true;
                            break;
                        }
                    }
                }
                if rotate {
                    continue;
                }

                match tokio::time::timeout_at(
                    deadline,
                    stream.message::<api::PublishNumberedEventsResponse>(),
                )
                .await
                {
                    Err(_) => {
                        record_no_progress_rotation(
                            session_made_progress,
                            &mut consecutive_disconnects,
                            self.max_disconnect_retries,
                        )?;
                        rotate = true;
                    }
                    Ok(Ok(Some(response))) => {
                        let response = response.to_owned_message();
                        let request = state.pending.front().ok_or_else(|| {
                            NumberedEventSdkError::Protocol(
                                "unpaired publication response".to_owned(),
                            )
                        })?;
                        persist(request, &response)?;
                        state.accept_response(response)?;
                        session_made_progress = true;
                        consecutive_disconnects = 0;
                    }
                    Ok(Ok(None)) => {
                        let error = connectrpc::ConnectError::unavailable(
                            "publication stream ended before every durable response",
                        );
                        if consecutive_disconnects >= self.max_disconnect_retries {
                            return Err(error.into());
                        }
                        consecutive_disconnects += 1;
                        rotate = true;
                    }
                    Ok(Err(error)) => {
                        if consecutive_disconnects >= self.max_disconnect_retries {
                            return Err(error.into());
                        }
                        consecutive_disconnects += 1;
                        rotate = true;
                    }
                }
            }
            stream.close_send();
        }
        Ok(state.into_responses())
    }
}

fn record_no_progress_rotation(
    session_made_progress: bool,
    consecutive_failures: &mut usize,
    max_retries: usize,
) -> std::result::Result<(), connectrpc::ConnectError> {
    if session_made_progress {
        return Ok(());
    }
    let error = connectrpc::ConnectError::deadline_exceeded(
        "publication stream made no progress before its bounded session deadline",
    );
    if *consecutive_failures >= max_retries {
        return Err(error);
    }
    *consecutive_failures += 1;
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct JournalState {
    #[serde(default)]
    reconstructing: bool,
    version: u32,
    client_id: Vec<u8>,
    session: u64,
    allocated_through: u64,
    snapshot_revision: u64,
    recovery_complete: bool,
    pending_claim: Option<PendingClaim>,
    next_sequence: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingClaim {
    expected_session: u64,
    nonce: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct JournalEntry {
    #[serde(default)]
    result_only: bool,
    intent: api::PublishNumberedEventRequest,
    result: Option<api::CommittedPublicationResult>,
    abandoned: bool,
}
/// State discovered while reconciling a durable publication journal.
#[derive(Clone, Debug, PartialEq)]
pub enum RecoveredState {
    /// The intent is journaled above the server frontier; publish or abandon it.
    Pending,
    /// The server retains a committed result; apply it idempotently, then acknowledge.
    Committed(api::CommittedPublicationResult),
    /// The server has permanently consumed the sequence; no action is required.
    Retired,
}

/// One locally journaled operation found during recovery.
#[derive(Clone, Debug, PartialEq)]
pub struct RecoveredOperation {
    /// The positive operation sequence assigned by the journal.
    pub sequence: u64,
    /// The one action state proved by the recovered server snapshot.
    pub state: RecoveredState,
}

/// Ordered recovery result returned only after durable reconciliation and completion.
#[derive(Clone, Debug, PartialEq)]
pub struct RecoveryReport {
    /// The fenced publication session completed by this recovery.
    pub session: u64,
    /// The server's durable allocated sequence frontier.
    pub allocated_through: u64,
    /// Locally journaled operations in ascending sequence order.
    pub operations: Vec<RecoveredOperation>,
}

/// Exclusive, transactional publication state for one stable client ID.
pub struct PublicationJournal {
    database: Database,
    path: PathBuf,
}

impl PublicationJournal {
    /// Creates a new journal. Existing paths are refused instead of reused.
    /// Success requires both the initial transaction and parent directory to be
    /// synchronized. If directory synchronization fails, the journal is retained;
    /// initialization must not be retried by deleting or replacing that state.
    pub fn initialize(path: impl AsRef<Path>, client_id: &[u8]) -> Result<()> {
        Self::initialize_with_parent_sync(path.as_ref(), client_id, sync_journal_parent)
    }

    fn initialize_with_parent_sync(
        path: &Path,
        client_id: &[u8],
        sync_parent: impl FnOnce(&aster_node::journal_directory::JournalDirectory) -> Result<()>,
    ) -> Result<()> {
        Self::initialize_state_with_parent_sync(path, client_id, None, sync_parent)
    }

    fn initialize_state_with_parent_sync(
        path: &Path,
        client_id: &[u8],
        reconstruction_session: Option<u64>,
        sync_parent: impl FnOnce(&aster_node::journal_directory::JournalDirectory) -> Result<()>,
    ) -> Result<()> {
        validate_client_id(client_id)?;
        let directory = aster_node::journal_directory::JournalDirectory::open(path, false)
            .map_err(|error| journal_error(path, "open parent directory", error))?;
        let file = directory
            .file(path, true)
            .map_err(|error| journal_error(path, "create journal", error))?;
        let database = redb::Builder::new()
            .create_with_backend(FileBackend::new(file))
            .map_err(|error| journal_error(path, "initialize", error))?;
        let state = JournalState {
            reconstructing: reconstruction_session.is_some(),
            version: if reconstruction_session.is_some() {
                RECONSTRUCTED_JOURNAL_VERSION
            } else {
                JOURNAL_VERSION
            },
            client_id: client_id.to_vec(),
            session: reconstruction_session.unwrap_or(0),
            allocated_through: 0,
            snapshot_revision: 0,
            recovery_complete: false,
            pending_claim: None,
            next_sequence: Some(1),
        };
        let mut write = database
            .begin_write()
            .map_err(|error| journal_error(path, "begin initialization", error))?;
        write
            .set_durability(Durability::Immediate)
            .map_err(|error| journal_error(path, "set durability", error))?;
        {
            let mut meta = write
                .open_table(JOURNAL_META)
                .map_err(|error| journal_error(path, "create metadata", error))?;
            let encoded = encode_json(&state)?;
            meta.insert(STATE_KEY, encoded.as_slice())
                .map_err(|error| journal_error(path, "write metadata", error))?;
            write
                .open_table(JOURNAL_ENTRIES)
                .map_err(|error| journal_error(path, "create entries", error))?;
        }
        write
            .commit()
            .map_err(|error| journal_error(path, "commit initialization", error))?;
        sync_parent(&directory)
    }

    /// Opens an existing journal and acquires redb's exclusive writer lock.
    pub fn open(path: impl AsRef<Path>, client_id: &[u8]) -> Result<Self> {
        validate_client_id(client_id)?;
        let path = path.as_ref().to_path_buf();
        let file = open_journal_file(&path, false)?;
        // FileBackend keeps the already validated descriptor and redb's writer
        // exclusion. Empty existing files are refused by open_journal_file, so
        // this cannot silently initialize a missing or empty journal.
        let database = redb::Builder::new()
            .create_with_backend(FileBackend::new(file))
            .map_err(|error| journal_error(&path, "open exclusively", error))?;
        let journal = Self { database, path };
        let state = journal.read_state()?;
        if !matches!(
            state.version,
            JOURNAL_VERSION | RECONSTRUCTED_JOURNAL_VERSION
        ) {
            return Err(NumberedEventSdkError::Journal(format!(
                "unsupported journal version {}",
                state.version
            )));
        }
        if state.client_id != client_id {
            return Err(NumberedEventSdkError::Journal(
                "configured client_id does not match the durable journal".to_owned(),
            ));
        }
        journal.audit_entries(&state)?;
        journal.update_state(|state| {
            state.recovery_complete = false;
            Ok(())
        })?;
        Ok(journal)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_state(&self) -> Result<JournalState> {
        let read = self
            .database
            .begin_read()
            .map_err(|error| journal_error(&self.path, "read metadata", error))?;
        let table = read
            .open_table(JOURNAL_META)
            .map_err(|error| journal_error(&self.path, "open metadata", error))?;
        let value = table
            .get(STATE_KEY)
            .map_err(|error| journal_error(&self.path, "get metadata", error))?
            .ok_or_else(|| NumberedEventSdkError::Journal("metadata is missing".to_owned()))?;
        decode_json(value.value(), "metadata")
    }

    fn update_state(&self, update: impl FnOnce(&mut JournalState) -> Result<()>) -> Result<()> {
        self.write(|state, _entries| update(state))
    }

    fn write(
        &self,
        update: impl FnOnce(&mut JournalState, &mut redb::Table<'_, u64, &[u8]>) -> Result<()>,
    ) -> Result<()> {
        let mut write = self
            .database
            .begin_write()
            .map_err(|error| journal_error(&self.path, "begin transaction", error))?;
        write
            .set_durability(Durability::Immediate)
            .map_err(|error| journal_error(&self.path, "set durability", error))?;
        {
            let mut meta = write
                .open_table(JOURNAL_META)
                .map_err(|error| journal_error(&self.path, "open metadata", error))?;
            let value = meta
                .get(STATE_KEY)
                .map_err(|error| journal_error(&self.path, "get metadata", error))?
                .ok_or_else(|| NumberedEventSdkError::Journal("metadata is missing".to_owned()))?;
            let mut state: JournalState = decode_json(value.value(), "metadata")?;
            drop(value);
            let mut entries = write
                .open_table(JOURNAL_ENTRIES)
                .map_err(|error| journal_error(&self.path, "open entries", error))?;
            update(&mut state, &mut entries)?;
            let encoded = encode_json(&state)?;
            check_journal_limits(&state, encoded.len(), &entries, &self.path)?;
            meta.insert(STATE_KEY, encoded.as_slice())
                .map_err(|error| journal_error(&self.path, "write metadata", error))?;
        }
        write
            .commit()
            .map_err(|error| journal_error(&self.path, "commit transaction", error))
    }

    fn audit_entries(&self, state: &JournalState) -> Result<()> {
        if state.reconstructing && state.version != RECONSTRUCTED_JOURNAL_VERSION {
            return Err(NumberedEventSdkError::Journal(
                "reconstruction requires journal version 2".to_owned(),
            ));
        }
        if state
            .next_sequence
            .is_some_and(|next| next == 0 || next <= state.allocated_through)
        {
            return Err(NumberedEventSdkError::Journal(
                "sequence frontier is invalid".to_owned(),
            ));
        }
        if let Some(claim) = &state.pending_claim
            && (claim.nonce.len() != CLAIM_NONCE_BYTES || claim.expected_session != state.session)
        {
            return Err(NumberedEventSdkError::Journal(
                "pending session claim is invalid".to_owned(),
            ));
        }
        let read = self
            .database
            .begin_read()
            .map_err(|error| journal_error(&self.path, "audit", error))?;
        let table = read
            .open_table(JOURNAL_ENTRIES)
            .map_err(|error| journal_error(&self.path, "open entries", error))?;
        let meta = read
            .open_table(JOURNAL_META)
            .map_err(|error| journal_error(&self.path, "open metadata", error))?;
        let encoded_state = meta
            .get(STATE_KEY)
            .map_err(|error| journal_error(&self.path, "get metadata", error))?
            .ok_or_else(|| NumberedEventSdkError::Journal("metadata is missing".to_owned()))?;
        check_journal_limits(state, encoded_state.value().len(), &table, &self.path)?;
        let iter = table
            .iter()
            .map_err(|error| journal_error(&self.path, "iterate entries", error))?;
        for row in iter {
            let (key, value) =
                row.map_err(|error| journal_error(&self.path, "read entry", error))?;
            let sequence = key.value();
            let entry: JournalEntry = decode_json(value.value(), "entry")?;
            if sequence == 0
                || state.next_sequence.is_some_and(|next| sequence >= next)
                || entry.intent.operation_sequence != sequence
                || entry.intent.client_id != state.client_id
                || entry
                    .result
                    .as_ref()
                    .is_some_and(|result| result.operation_sequence != sequence)
                || (entry.result_only
                    && (state.version != RECONSTRUCTED_JOURNAL_VERSION
                        || entry.result.is_none()
                        || entry.abandoned))
                || (entry.abandoned && entry.result.is_some())
            {
                return Err(NumberedEventSdkError::Journal(format!(
                    "entry {sequence} is inconsistent"
                )));
            }
        }
        Ok(())
    }

    fn entry(&self, sequence: u64) -> Result<Option<JournalEntry>> {
        let read = self
            .database
            .begin_read()
            .map_err(|error| journal_error(&self.path, "read entry", error))?;
        let table = read
            .open_table(JOURNAL_ENTRIES)
            .map_err(|error| journal_error(&self.path, "open entries", error))?;
        table
            .get(sequence)
            .map_err(|error| journal_error(&self.path, "get entry", error))?
            .map(|value| decode_json(value.value(), "entry"))
            .transpose()
    }
}

fn sync_journal_parent(directory: &aster_node::journal_directory::JournalDirectory) -> Result<()> {
    directory
        .sync()
        .map_err(|error| NumberedEventSdkError::Journal(format!("sync parent directory: {error}")))
}

fn open_journal_file(path: &Path, create: bool) -> Result<std::fs::File> {
    aster_node::journal_directory::JournalDirectory::open(path, false)
        .and_then(|directory| directory.file(path, create))
        .map_err(|error| journal_error(path, "open journal", error))
}

/// A generated Connect client paired with its durable numbered-operation journal.
pub struct NumberedEventSdk<T> {
    client: api::AsterApplicationServiceClient<T>,
    journal: PublicationJournal,
}

impl<T> NumberedEventSdk<T>
where
    T: ClientTransport,
    <T::ResponseBody as connectrpc::http_body::Body>::Error:
        Into<Box<dyn std::error::Error + Send + Sync>>,
{
    /// Opens durable state without contacting the agent. Call [`Self::recover`]
    /// before allocating, publishing, abandoning, or acknowledging work.
    pub fn open(
        client: api::AsterApplicationServiceClient<T>,
        journal_path: impl AsRef<Path>,
        client_id: &[u8],
    ) -> Result<Self> {
        Ok(Self {
            client,
            journal: PublicationJournal::open(journal_path, client_id)?,
        })
    }

    /// Context for this journal's current recovered incarnation. Never silently takes over.
    pub fn client_context(&self) -> Result<api::EventClientContext> {
        let state = self.journal.read_state()?;
        require_recovered(&state)?;
        Ok(api::EventClientContext {
            client_id: state.client_id,
            session: state.session,
            ..Default::default()
        })
    }

    /// Read-only observation remains available even before local recovery completes.
    pub async fn client_status(&self) -> Result<api::GetEventClientStatusResponse> {
        let state = self.journal.read_state()?;
        Ok(self
            .client
            .get_event_client_status(api::GetEventClientStatusRequest {
                client_id: state.client_id,
                observed_session: (state.session != 0).then_some(state.session),
                ..Default::default()
            })
            .await?
            .into_owned())
    }

    pub async fn create_subscription(
        &self,
        mut request: api::CreateEventSubscriptionRequest,
    ) -> Result<api::CreateEventSubscriptionResponse> {
        request.client = self.client_context()?.into();
        Ok(self
            .client
            .create_event_subscription(request)
            .await?
            .into_owned())
    }

    pub async fn poll_events(
        &self,
        mut request: api::PollEventsRequest,
    ) -> Result<api::PollEventsResponse> {
        request.client = self.client_context()?.into();
        Ok(self.client.poll_events(request).await?.into_owned())
    }

    /// Opens a stream under the already recovered session; never takes over automatically.
    pub async fn stream_events(
        &self,
        mut request: api::StreamEventsRequest,
    ) -> Result<
        connectrpc::client::ServerStream<T::ResponseBody, api::StreamEventsResponseView<'static>>,
    > {
        request.client = self.client_context()?.into();
        Ok(self.client.stream_events(request).await?)
    }

    pub async fn acknowledge_delivery(
        &self,
        mut request: api::AcknowledgeEventRequest,
    ) -> Result<api::AcknowledgeEventResponse> {
        request.client = self.client_context()?.into();
        Ok(self.client.acknowledge_event(request).await?.into_owned())
    }

    pub async fn delete_subscription(
        &self,
        mut request: api::DeleteEventSubscriptionRequest,
    ) -> Result<api::DeleteEventSubscriptionResponse> {
        request.client = self.client_context()?.into();
        Ok(self
            .client
            .delete_event_subscription(request)
            .await?
            .into_owned())
    }

    /// Explicit best-effort reconstruction into a NEW path after journal loss.
    /// Only the server frontier and retained committed receipts survive. Unsent
    /// intents, acknowledged receipts and application effects cannot be recovered.
    /// This never overwrites a journal or republishes inferred work. If an RPC
    /// fails after creation, open this new journal and resume ordinary recovery.
    pub async fn reconstruct(
        client: api::AsterApplicationServiceClient<T>,
        path: impl AsRef<Path>,
        client_id: &[u8],
    ) -> Result<(Self, RecoveryReport)> {
        validate_client_id(client_id)?;
        let status = client
            .get_event_client_status(api::GetEventClientStatusRequest {
                client_id: client_id.to_vec(),
                observed_session: None,
                ..Default::default()
            })
            .await?
            .into_owned();
        let active = status.disposition == api::EventClientDisposition::Current
            || status.disposition == api::EventClientDisposition::Fenced
            || status.disposition == api::EventClientDisposition::RecoveryRequired;
        if status.current_session.is_none_or(|session| session == 0) || !active {
            return Err(NumberedEventSdkError::Protocol(
                "client cannot be reconstructed".to_owned(),
            ));
        }
        PublicationJournal::initialize_state_with_parent_sync(
            path.as_ref(),
            client_id,
            status.current_session,
            sync_journal_parent,
        )?;
        let sdk = Self::open(client, path, client_id)?;
        let report = sdk.recover().await?;
        Ok((sdk, report))
    }

    pub fn journal_path(&self) -> &Path {
        self.journal.path()
    }

    pub fn session(&self) -> Result<u64> {
        Ok(self.journal.read_state()?.session)
    }

    /// Claims or idempotently resumes this process session and persists the
    /// complete recovery snapshot before returning.
    pub async fn begin_recovery(&self) -> Result<()> {
        self.begin_recovery_report().await.map(|_| ())
    }

    async fn begin_recovery_report(&self) -> Result<RecoveryReport> {
        let mut state = self.journal.read_state()?;
        let claim = if let Some(claim) = state.pending_claim.clone() {
            claim
        } else {
            let mut nonce = vec![0; CLAIM_NONCE_BYTES];
            getrandom::fill(&mut nonce).map_err(|error| {
                NumberedEventSdkError::Journal(format!("generate claim nonce: {error}"))
            })?;
            let claim = PendingClaim {
                expected_session: state.session,
                nonce,
            };
            self.journal.update_state(|state| {
                state.pending_claim = Some(claim.clone());
                state.recovery_complete = false;
                Ok(())
            })?;
            claim
        };
        let response = self
            .client
            .begin_event_publication_session(api::BeginEventPublicationSessionRequest {
                client_id: state.client_id.clone(),
                expected_session: claim.expected_session,
                claim_nonce: claim.nonce.clone(),
                ..Default::default()
            })
            .await?
            .into_owned();
        if response.outstanding.len() > MAX_PUBLICATION_JOURNAL_ENTRIES {
            return Err(journal_capacity_error());
        }
        if claim.expected_session.checked_add(1) != Some(response.session)
            || response.allocated_through < state.allocated_through
            || response.snapshot_revision == 0
            || response.snapshot_revision < state.snapshot_revision
            || (response.snapshot_revision == state.snapshot_revision
                && response.allocated_through != state.allocated_through)
        {
            return Err(NumberedEventSdkError::Protocol(
                "recovery snapshot has an invalid session, frontier, or revision".to_owned(),
            ));
        }
        // Validate the complete snapshot against durable rows before opening a
        // write transaction. A rejected response changes only the prior claim.
        let mut outstanding = BTreeMap::new();
        for result in &response.outstanding {
            let sequence = result.operation_sequence;
            if sequence == 0
                || sequence > response.allocated_through
                || outstanding.insert(sequence, result).is_some()
            {
                return Err(NumberedEventSdkError::Protocol(format!(
                    "recovery snapshot has an invalid or duplicate sequence {sequence}"
                )));
            }
            validate_committed_result(result)?;
            let entry = match self.journal.entry(sequence)? {
                Some(entry) => entry,
                None if state.reconstructing => continue,
                None => {
                    return Err(NumberedEventSdkError::Protocol(format!(
                        "agent returned unknown journal sequence {sequence}"
                    )));
                }
            };
            if entry.abandoned {
                return Err(NumberedEventSdkError::Protocol(format!(
                    "agent resurrected abandoned sequence {sequence}"
                )));
            }
            if let Some(previous) = &entry.result {
                validate_committed_result(previous)?;
                let same = previous == result;
                let retirement = previous.content == api::CommittedContentStatus::Available
                    && result.content == api::CommittedContentStatus::Retired
                    && previous.receipt == result.receipt;
                if !same && !retirement {
                    return Err(NumberedEventSdkError::Protocol(format!(
                        "agent replaced committed result for sequence {sequence}"
                    )));
                }
            }
        }
        if response.snapshot_revision == state.snapshot_revision {
            // An unchanged server revision proves an unchanged server image.
            // Old abandoned rows are local cleanup residue, not server results.
            let read = self.journal.database.begin_read().map_err(|error| {
                journal_error(self.journal.path(), "read equal-revision entries", error)
            })?;
            let entries = read.open_table(JOURNAL_ENTRIES).map_err(|error| {
                journal_error(self.journal.path(), "open equal-revision entries", error)
            })?;
            let iter = entries.iter().map_err(|error| {
                journal_error(self.journal.path(), "scan equal-revision entries", error)
            })?;
            for row in iter {
                let (key, value) = row.map_err(|error| {
                    journal_error(self.journal.path(), "read equal-revision entry", error)
                })?;
                let sequence = key.value();
                if sequence > state.allocated_through {
                    break;
                }
                let entry: JournalEntry = decode_json(value.value(), "entry")?;
                if entry.abandoned && !outstanding.contains_key(&sequence) {
                    continue;
                }
                if !entry.result.as_ref().is_some_and(|saved| {
                    outstanding
                        .get(&sequence)
                        .is_some_and(|current| *current == saved)
                }) {
                    return Err(NumberedEventSdkError::Protocol(format!(
                        "equal-revision recovery changed sequence {sequence}"
                    )));
                }
            }
        }
        let mut operations = Vec::new();
        self.journal.write(|journal_state, entries| {
            if journal_state.pending_claim.as_ref().is_none_or(|pending| {
                pending.expected_session != claim.expected_session || pending.nonce != claim.nonce
            }) {
                return Err(NumberedEventSdkError::Journal(
                    "session claim changed while an RPC was in flight".to_owned(),
                ));
            }
            for result in &response.outstanding {
                let sequence = result.operation_sequence;
                let value = entries.get(sequence).map_err(|error| {
                    journal_error(self.journal.path(), "get recovered entry", error)
                })?;
                let mut entry: JournalEntry = match value.as_ref() {
                    Some(value) => decode_json(value.value(), "entry")?,
                    None if journal_state.reconstructing => JournalEntry {
                        result_only: true,
                        intent: api::PublishNumberedEventRequest {
                            client_id: journal_state.client_id.clone(),
                            operation_sequence: sequence,
                            ..Default::default()
                        },
                        result: None,
                        abandoned: false,
                    },
                    None => {
                        return Err(NumberedEventSdkError::Protocol(format!(
                            "agent returned unknown journal sequence {sequence}"
                        )));
                    }
                };
                drop(value);
                entry.result = Some(result.clone());
                entry.abandoned = false;
                let encoded = encode_json(&entry)?;
                entries
                    .insert(sequence, encoded.as_slice())
                    .map_err(|error| {
                        journal_error(self.journal.path(), "store recovered result", error)
                    })?;
            }
            let mut retired = Vec::new();
            let iter = entries.iter().map_err(|error| {
                journal_error(self.journal.path(), "scan recovered entries", error)
            })?;
            for row in iter {
                let (key, _value) = row.map_err(|error| {
                    journal_error(self.journal.path(), "read recovered entry", error)
                })?;
                let sequence = key.value();
                let state = if let Some(result) = outstanding.get(&sequence) {
                    RecoveredState::Committed((*result).clone())
                } else if sequence <= response.allocated_through {
                    retired.push(sequence);
                    RecoveredState::Retired
                } else {
                    RecoveredState::Pending
                };
                operations.push(RecoveredOperation { sequence, state });
            }
            for sequence in retired {
                entries.remove(sequence).map_err(|error| {
                    journal_error(self.journal.path(), "remove consumed entry", error)
                })?;
            }
            journal_state.reconstructing = false;
            journal_state.session = response.session;
            journal_state.allocated_through = response.allocated_through;
            journal_state.snapshot_revision = response.snapshot_revision;
            journal_state.pending_claim = None;
            journal_state.recovery_complete = false;
            journal_state.next_sequence = match (
                journal_state.next_sequence,
                response.allocated_through.checked_add(1),
            ) {
                (Some(local), Some(agent)) => Some(local.max(agent)),
                (None, _) | (_, None) => None,
            };
            Ok(())
        })?;
        state = self.journal.read_state()?;
        if state.session != response.session {
            return Err(NumberedEventSdkError::Journal(
                "recovered session was not persisted".to_owned(),
            ));
        }
        Ok(RecoveryReport {
            session: response.session,
            allocated_through: response.allocated_through,
            operations,
        })
    }

    /// Completes the saved snapshot. Repeating this after a lost response is
    /// safe because the same session and snapshot revision remain journaled.
    pub async fn complete_recovery(&self) -> Result<()> {
        let state = self.journal.read_state()?;
        if state.session == 0 || state.pending_claim.is_some() {
            return Err(NumberedEventSdkError::Protocol(
                "begin_recovery has not durably completed".to_owned(),
            ));
        }
        self.client
            .complete_event_publication_recovery(api::CompleteEventPublicationRecoveryRequest {
                client_id: state.client_id.clone(),
                session: state.session,
                snapshot_revision: state.snapshot_revision,
                ..Default::default()
            })
            .await?;
        self.journal.update_state(|current| {
            if current.session != state.session
                || current.snapshot_revision != state.snapshot_revision
            {
                return Err(NumberedEventSdkError::Journal(
                    "recovery state changed while completion was in flight".to_owned(),
                ));
            }
            current.recovery_complete = true;
            Ok(())
        })
    }

    /// Reconciles the journal and returns ordered work only after completion
    /// succeeds and is durably marked complete.
    pub async fn recover(&self) -> Result<RecoveryReport> {
        let report = self.begin_recovery_report().await?;
        self.complete_recovery().await?;
        Ok(report)
    }

    /// Durably assigns the next positive sequence before any request can be sent.
    pub fn journal_publication(&self, mut intent: api::PublishNumberedEventRequest) -> Result<u64> {
        let mut assigned = 0;
        self.journal.write(|state, entries| {
            require_recovered(state)?;
            validate_journal_intent(&intent)?;
            if entries
                .len()
                .map_err(|error| journal_error(self.journal.path(), "count entries", error))?
                >= MAX_PUBLICATION_JOURNAL_ENTRIES as u64
            {
                return Err(journal_capacity_error());
            }
            assigned = state.next_sequence.ok_or_else(|| {
                NumberedEventSdkError::Protocol("operation sequence exhausted".to_owned())
            })?;
            intent.client_id.clone_from(&state.client_id);
            intent.session = state.session;
            intent.operation_sequence = assigned;
            let entry = JournalEntry {
                result_only: false,
                intent,
                result: None,
                abandoned: false,
            };
            let encoded = encode_json(&entry)?;
            entries
                .insert(assigned, encoded.as_slice())
                .map_err(|error| {
                    journal_error(self.journal.path(), "journal publication", error)
                })?;
            state.next_sequence = assigned.checked_add(1);
            Ok(())
        })?;
        Ok(assigned)
    }

    /// Returns the original durable intent for application recovery. This is
    /// a local read, not an admission or acknowledgement. Consumed operations
    /// have no retained journal row and return `None`.
    pub fn journaled_intent(
        &self,
        sequence: u64,
    ) -> Result<Option<api::PublishNumberedEventRequest>> {
        Ok(self
            .journal
            .entry(sequence)?
            .and_then(|entry| (!entry.result_only).then_some(entry.intent)))
    }

    /// Pipelines a contiguous range of journaled operations. Every successful
    /// receipt is durably saved before releasing another slot. A rejected
    /// operation stops the pipeline and remains journaled for explicit repair
    /// or abandonment; uncertain transport outcomes are replayed unchanged.
    pub async fn publish_journaled_pipeline(
        &self,
        sequences: &[u64],
        max_disconnect_retries: usize,
    ) -> Result<Vec<api::CommittedPublicationResult>>
    where
        T::ResponseBody: Unpin,
    {
        self.publish_journaled_pipeline_inner(
            sequences,
            max_disconnect_retries,
            PIPELINED_PUBLICATION_WINDOW,
            #[cfg(feature = "sdk-test-support")]
            None,
        )
        .await
    }

    /// Integration-test seam: lower the network window without changing the
    /// production ceiling or the journal capacity. Not a customer SDK API.
    #[cfg(feature = "sdk-test-support")]
    #[doc(hidden)]
    pub async fn publish_journaled_pipeline_with_window_for_test(
        &self,
        sequences: &[u64],
        max_disconnect_retries: usize,
        window: usize,
    ) -> Result<(
        Vec<api::CommittedPublicationResult>,
        PublicationPipelineTestStats,
    )>
    where
        T::ResponseBody: Unpin,
    {
        let stats = std::sync::Arc::new(std::sync::Mutex::new(
            PublicationPipelineTestStats::default(),
        ));
        let results = self
            .publish_journaled_pipeline_inner(
                sequences,
                max_disconnect_retries,
                window,
                Some(stats.clone()),
            )
            .await?;
        let stats = *stats.lock().expect("pipeline test stats");
        Ok((results, stats))
    }

    async fn publish_journaled_pipeline_inner(
        &self,
        sequences: &[u64],
        max_disconnect_retries: usize,
        window: usize,
        #[cfg(feature = "sdk-test-support")] test_stats: Option<
            std::sync::Arc<std::sync::Mutex<PublicationPipelineTestStats>>,
        >,
    ) -> Result<Vec<api::CommittedPublicationResult>>
    where
        T::ResponseBody: Unpin,
    {
        if !(1..=PIPELINED_PUBLICATION_WINDOW).contains(&window) {
            return Err(NumberedEventSdkError::Protocol(
                "publication window must be between one and eight".to_owned(),
            ));
        }
        let state = self.journal.read_state()?;
        require_recovered(&state)?;
        if sequences.len() > MAX_PUBLICATION_JOURNAL_ENTRIES {
            return Err(journal_capacity_error());
        }
        let mut requests = Vec::with_capacity(sequences.len());
        let mut expected = state.allocated_through.checked_add(1);
        for &sequence in sequences {
            if Some(sequence) != expected {
                return Err(NumberedEventSdkError::Protocol(
                    "pipeline must start at the next admission and contain contiguous sequences"
                        .to_owned(),
                ));
            }
            let mut entry = self.journal.entry(sequence)?.ok_or_else(|| {
                NumberedEventSdkError::Journal(format!("sequence {sequence} is not journaled"))
            })?;
            if entry.result_only || entry.abandoned || entry.result.is_some() {
                return Err(NumberedEventSdkError::Protocol(format!(
                    "sequence {sequence} is already resolved"
                )));
            }
            entry.intent.client_id.clone_from(&state.client_id);
            entry.intent.session = state.session;
            requests.push(entry.intent);
            expected = sequence.checked_add(1);
        }
        let mut publisher =
            NumberedPipelinedEventPublisher::new(&self.client, max_disconnect_retries);
        publisher.window = window;
        #[cfg(feature = "sdk-test-support")]
        {
            publisher.test_stats = test_stats;
        }
        let responses = publisher
            .publish_all(requests, |request, response| {
                let published = match &response.outcome {
                    Some(api::publish_numbered_events_response::Outcome::Published(published)) => {
                        published
                    }
                    Some(api::publish_numbered_events_response::Outcome::Failure(failure)) => {
                        return Err(NumberedEventSdkError::Protocol(format!(
                            "sequence {} was rejected: {:?}; intent remains journaled",
                            request.operation_sequence, failure.reason
                        )));
                    }
                    None => {
                        return Err(NumberedEventSdkError::Protocol(
                            "publication stream omitted its outcome".to_owned(),
                        ));
                    }
                };
                let result = published.result.as_option().ok_or_else(|| {
                    NumberedEventSdkError::Protocol(
                        "publication response omitted its committed result".to_owned(),
                    )
                })?;
                validate_committed_result(result)?;
                if result.operation_sequence != request.operation_sequence {
                    return Err(NumberedEventSdkError::Protocol(
                        "publication response returned a different sequence".to_owned(),
                    ));
                }
                self.save_publication_result(state.session, result)
            })
            .await?;
        Ok(responses
            .into_iter()
            .map(|response| match response.outcome {
                Some(api::publish_numbered_events_response::Outcome::Published(published)) => {
                    published
                        .result
                        .into_option()
                        .expect("validated and journaled result")
                }
                _ => unreachable!("failed outcomes stop the pipeline"),
            })
            .collect())
    }

    fn save_publication_result(
        &self,
        session: u64,
        result: &api::CommittedPublicationResult,
    ) -> Result<()> {
        let sequence = result.operation_sequence;
        self.journal.write(|current, entries| {
            require_recovered(current)?;
            if current.session != session
                || current.allocated_through.checked_add(1) != Some(sequence)
            {
                return Err(NumberedEventSdkError::Journal(
                    "publication frontier changed while an RPC was in flight".to_owned(),
                ));
            }
            let value = entries
                .get(sequence)
                .map_err(|error| journal_error(self.journal.path(), "get publication", error))?
                .ok_or_else(|| {
                    NumberedEventSdkError::Journal("publication disappeared".to_owned())
                })?;
            let mut saved: JournalEntry = decode_json(value.value(), "entry")?;
            drop(value);
            if saved.abandoned || saved.result.is_some() {
                return Err(NumberedEventSdkError::Journal(
                    "publication changed while an RPC was in flight".to_owned(),
                ));
            }
            saved.result = Some(result.clone());
            let encoded = encode_json(&saved)?;
            entries
                .insert(sequence, encoded.as_slice())
                .map_err(|error| {
                    journal_error(self.journal.path(), "store publication result", error)
                })?;
            current.allocated_through = sequence;
            Ok(())
        })
    }

    /// Sends only a previously journaled intent and persists its result before
    /// exposing it to the caller.
    pub async fn publish_journaled(
        &self,
        sequence: u64,
    ) -> Result<api::CommittedPublicationResult> {
        let outcome = self.publish_journaled_outcome(sequence).await?;
        Ok(outcome
            .result
            .into_option()
            .expect("validated and saved result"))
    }

    /// Returns the agent's transient insertion observation along with the
    /// durable result. A result already recovered from the journal reports
    /// `inserted = false`; insertion is not an additional durable receipt field.
    pub async fn publish_journaled_outcome(
        &self,
        sequence: u64,
    ) -> Result<api::PublishNumberedEventResponse> {
        let state = self.journal.read_state()?;
        require_recovered(&state)?;
        let mut entry = self.journal.entry(sequence)?.ok_or_else(|| {
            NumberedEventSdkError::Journal(format!("sequence {sequence} is not journaled"))
        })?;
        if entry.abandoned {
            return Err(NumberedEventSdkError::Protocol(format!(
                "sequence {sequence} is permanently retired"
            )));
        }
        if let Some(result) = entry.result {
            return Ok(api::PublishNumberedEventResponse {
                result: result.into(),
                inserted: false,
                ..Default::default()
            });
        }
        if sequence != state.allocated_through + 1 {
            return Err(NumberedEventSdkError::Protocol(format!(
                "sequence {sequence} is not the next first admission"
            )));
        }
        entry.intent.client_id.clone_from(&state.client_id);
        entry.intent.session = state.session;
        let response = self
            .client
            .publish_numbered_event(entry.intent.clone())
            .await?
            .into_owned();
        let result = response.result.as_option().cloned().ok_or_else(|| {
            NumberedEventSdkError::Protocol(
                "publication response omitted its committed result".to_owned(),
            )
        })?;
        if result.operation_sequence != sequence {
            return Err(NumberedEventSdkError::Protocol(
                "publication response returned a different sequence".to_owned(),
            ));
        }
        validate_committed_result(&result)?;
        self.save_publication_result(state.session, &result)?;
        Ok(response)
    }

    pub async fn publish(
        &self,
        intent: api::PublishNumberedEventRequest,
    ) -> std::result::Result<(u64, api::CommittedPublicationResult), PublicationError> {
        let sequence = self
            .journal_publication(intent)
            .map_err(PublicationError::BeforeAssignment)?;
        let result = self
            .publish_journaled(sequence)
            .await
            .map_err(|source| PublicationError::Assigned { sequence, source })?;
        Ok((sequence, result))
    }

    /// Permanently consumes the next journaled but unadmitted sequence.
    pub async fn abandon(&self, sequence: u64) -> Result<()> {
        let state = self.journal.read_state()?;
        require_recovered(&state)?;
        let entry = match self.journal.entry(sequence)? {
            Some(entry) => entry,
            None if sequence > 0 && sequence <= state.allocated_through => return Ok(()),
            None => {
                return Err(NumberedEventSdkError::Journal(format!(
                    "sequence {sequence} is not journaled"
                )));
            }
        };
        if entry.abandoned {
            if sequence > state.allocated_through {
                return Err(NumberedEventSdkError::Protocol(
                    "abandoned sequence is above the durable frontier".to_owned(),
                ));
            }
            return self.journal.write(|_, entries| {
                entries.remove(sequence).map_err(|error| {
                    journal_error(self.journal.path(), "remove old abandoned entry", error)
                })?;
                Ok(())
            });
        }
        if entry.result.is_some() || sequence != state.allocated_through + 1 {
            return Err(NumberedEventSdkError::Protocol(
                "only the next unadmitted sequence may be abandoned".to_owned(),
            ));
        }
        self.client
            .abandon_event_publication(api::AbandonEventPublicationRequest {
                client_id: state.client_id.clone(),
                session: state.session,
                operation_sequence: sequence,
                ..Default::default()
            })
            .await?;
        self.journal.write(|current, entries| {
            require_recovered(current)?;
            if current.session != state.session || current.allocated_through + 1 != sequence {
                return Err(NumberedEventSdkError::Journal(
                    "abandonment frontier changed while an RPC was in flight".to_owned(),
                ));
            }
            if entries
                .remove(sequence)
                .map_err(|error| {
                    journal_error(self.journal.path(), "remove abandoned entry", error)
                })?
                .is_none()
            {
                return Err(NumberedEventSdkError::Journal(
                    "publication disappeared".to_owned(),
                ));
            }
            current.allocated_through = sequence;
            Ok(())
        })
    }

    /// Acknowledges a committed result, then removes its journal row.
    pub async fn acknowledge(&self, sequence: u64) -> Result<()> {
        let state = self.journal.read_state()?;
        require_recovered(&state)?;
        let entry = match self.journal.entry(sequence)? {
            Some(entry) => entry,
            None if sequence > 0 && sequence <= state.allocated_through => return Ok(()),
            None => {
                return Err(NumberedEventSdkError::Journal(format!(
                    "sequence {sequence} is not journaled"
                )));
            }
        };
        if entry.result.is_none() || entry.abandoned {
            return Err(NumberedEventSdkError::Protocol(
                "only a durably saved committed result may be acknowledged".to_owned(),
            ));
        }
        self.client
            .acknowledge_event_publication_result(api::AcknowledgeEventPublicationResultRequest {
                client_id: state.client_id.clone(),
                session: state.session,
                operation_sequence: sequence,
                ..Default::default()
            })
            .await?;
        self.journal.write(|current, entries| {
            require_recovered(current)?;
            if current.session != state.session {
                return Err(NumberedEventSdkError::Journal(
                    "session changed while acknowledgement was in flight".to_owned(),
                ));
            }
            entries.remove(sequence).map_err(|error| {
                journal_error(self.journal.path(), "remove acknowledged result", error)
            })?;
            Ok(())
        })
    }
}

fn validate_committed_result(result: &api::CommittedPublicationResult) -> Result<()> {
    let sequence = result.operation_sequence;
    let receipt = result.receipt.as_option().ok_or_else(|| {
        NumberedEventSdkError::Protocol(format!("sequence {sequence} omitted its receipt"))
    })?;
    if sequence == 0
        || receipt.transfer_id.len() != 32
        || receipt.event_id.len() != 32
        || receipt.acceptance_marker == 0
    {
        return Err(NumberedEventSdkError::Protocol(format!(
            "sequence {sequence} has an invalid receipt"
        )));
    }
    let content_valid = match result.content.as_known() {
        Some(api::CommittedContentStatus::Available) => result.retirement_reason.is_none(),
        Some(api::CommittedContentStatus::Retired) => matches!(
            result
                .retirement_reason
                .as_ref()
                .and_then(|reason| reason.as_known()),
            Some(api::RetirementReason::Expired | api::RetirementReason::QuotaPressure)
        ),
        _ => false,
    };
    if !content_valid {
        return Err(NumberedEventSdkError::Protocol(format!(
            "sequence {sequence} has an invalid content status or retirement reason"
        )));
    }
    Ok(())
}

fn require_recovered(state: &JournalState) -> Result<()> {
    if state.recovery_complete {
        Ok(())
    } else {
        Err(NumberedEventSdkError::Protocol(
            "publication recovery is not complete".to_owned(),
        ))
    }
}

fn validate_client_id(client_id: &[u8]) -> Result<()> {
    if client_id.is_empty() || client_id.len() > 64 {
        return Err(NumberedEventSdkError::Journal(
            "client_id must contain 1 to 64 bytes".to_owned(),
        ));
    }
    Ok(())
}

fn journal_capacity_error() -> NumberedEventSdkError {
    NumberedEventSdkError::Journal(
        "journal capacity exceeded: at most eight retained entries and 1 MiB including recovery and result reserves".to_owned(),
    )
}

fn validate_journal_intent(intent: &api::PublishNumberedEventRequest) -> Result<()> {
    if intent.payload.len() > MAX_PUBLICATION_JOURNAL_PAYLOAD_BYTES {
        return Err(NumberedEventSdkError::Journal(
            "publication payload exceeds the journal's 65536-byte limit".to_owned(),
        ));
    }
    // Bound individual caller-owned fields before serialization (including any
    // temporary base64 allocation). Complete serialized accounting follows in
    // the same transaction; protocol admission still belongs to the agent.
    if intent.topic.len() > MAX_PUBLICATION_JOURNAL_BYTES
        || intent.scope.len() > MAX_PUBLICATION_JOURNAL_BYTES
        || intent.logical_key.len() > MAX_PUBLICATION_JOURNAL_BYTES
        || intent
            .predecessor_id
            .as_ref()
            .is_some_and(|id| id.len() > MAX_PUBLICATION_JOURNAL_BYTES)
    {
        return Err(journal_capacity_error());
    }
    Ok(())
}

fn reserved_metadata_bytes(state: &JournalState) -> Result<usize> {
    let mut reserved = state.clone();
    reserved.session = u64::MAX;
    reserved.allocated_through = u64::MAX;
    reserved.snapshot_revision = u64::MAX;
    reserved.next_sequence = Some(u64::MAX);
    reserved.recovery_complete = false;
    reserved.pending_claim = Some(PendingClaim {
        expected_session: u64::MAX,
        nonce: vec![u8::MAX; CLAIM_NONCE_BYTES],
    });
    Ok(encode_json(&reserved)?.len())
}

fn check_journal_limits(
    state: &JournalState,
    metadata_bytes: usize,
    entries: &impl ReadableTable<u64, &'static [u8]>,
    path: &Path,
) -> Result<()> {
    // Check the stored count before iterating or decoding an existing journal.
    if entries
        .len()
        .map_err(|error| journal_error(path, "count entries", error))?
        > MAX_PUBLICATION_JOURNAL_ENTRIES as u64
    {
        return Err(journal_capacity_error());
    }
    let mut charged = metadata_bytes.max(reserved_metadata_bytes(state)?) + STATE_KEY.len();
    if charged > MAX_PUBLICATION_JOURNAL_BYTES {
        return Err(journal_capacity_error());
    }
    for row in entries
        .iter()
        .map_err(|error| journal_error(path, "measure entries", error))?
    {
        let (_, value) = row.map_err(|error| journal_error(path, "measure entry", error))?;
        let encoded = value.value();
        let entry: JournalEntry = decode_json(encoded, "entry")?;
        validate_journal_intent(&entry.intent)?;
        let result_bytes = match &entry.result {
            Some(result) => encode_json(result)?.len(),
            None => 4, // The serialized `null` replaced by a returned result.
        };
        let reserve = JOURNAL_RESULT_RESERVE_BYTES
            .checked_sub(result_bytes)
            .ok_or_else(journal_capacity_error)?;
        charged = charged
            .checked_add(size_of::<u64>())
            .and_then(|bytes| bytes.checked_add(encoded.len()))
            .and_then(|bytes| bytes.checked_add(reserve))
            .ok_or_else(journal_capacity_error)?;
        if charged > MAX_PUBLICATION_JOURNAL_BYTES {
            return Err(journal_capacity_error());
        }
    }
    Ok(())
}

#[derive(Default)]
struct BoundedJournalEncoding(Vec<u8>);

impl std::io::Write for BoundedJournalEncoding {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > MAX_PUBLICATION_JOURNAL_BYTES - self.0.len() {
            return Err(std::io::Error::other("journal encoding exceeds 1 MiB"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn encode_json(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut encoded = BoundedJournalEncoding::default();
    serde_json::to_writer(&mut encoded, value)
        .map_err(|error| NumberedEventSdkError::Journal(format!("encode state: {error}")))?;
    Ok(encoded.0)
}

fn decode_json<T: for<'de> Deserialize<'de>>(bytes: &[u8], name: &str) -> Result<T> {
    if bytes.len() > MAX_PUBLICATION_JOURNAL_BYTES {
        return Err(journal_capacity_error());
    }
    serde_json::from_slice(bytes).map_err(|error| {
        NumberedEventSdkError::Journal(format!("decode {name}; journal is corrupt: {error}"))
    })
}

fn journal_error(path: &Path, operation: &str, error: impl fmt::Display) -> NumberedEventSdkError {
    NumberedEventSdkError::Journal(format!("{operation} {}: {error}", path.display()))
}

// Keep the concrete response type visible in rustdoc for SDK callers using
// generated transports, and make accidental response-shape drift a compile error.
#[allow(dead_code)]
fn _response_shape<T>(response: UnaryResponse<T>) -> UnaryResponse<T> {
    response
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
    };

    use bytes::Bytes;
    #[cfg(feature = "server")]
    use connectrpc::client::ServiceTransport;
    use connectrpc::client::{ClientBody, ClientConfig};
    use futures::{StreamExt as _, future::BoxFuture};
    use http::{Request, Response};
    use http_body_util::Full;

    use super::*;

    #[derive(Clone)]
    struct ScriptedTransport(Arc<Mutex<VecDeque<Step>>>);

    struct Step {
        procedure: &'static str,
        body: Option<Vec<u8>>,
    }

    impl ClientTransport for ScriptedTransport {
        type ResponseBody = Full<Bytes>;
        type Error = std::io::Error;

        fn send(
            &self,
            request: Request<ClientBody>,
        ) -> BoxFuture<'static, std::result::Result<Response<Self::ResponseBody>, Self::Error>>
        {
            let step = self
                .0
                .lock()
                .expect("script lock")
                .pop_front()
                .expect("script step");
            assert!(
                request.uri().path().ends_with(step.procedure),
                "wrong RPC: {}",
                request.uri()
            );
            Box::pin(async move {
                let body = step
                    .body
                    .ok_or_else(|| std::io::Error::other("scripted lost response"))?;
                Ok(Response::builder()
                    .status(200)
                    .header("content-type", "application/proto")
                    .body(Full::new(Bytes::from(body)))
                    .expect("scripted response"))
            })
        }
    }

    fn step<M: buffa::Message>(procedure: &'static str, response: M) -> Step {
        Step {
            procedure,
            body: Some(response.encode_to_vec()),
        }
    }

    fn lost(procedure: &'static str) -> Step {
        Step {
            procedure,
            body: None,
        }
    }

    fn scripted(
        steps: Vec<Step>,
    ) -> (
        ScriptedTransport,
        api::AsterApplicationServiceClient<ScriptedTransport>,
    ) {
        let transport = ScriptedTransport(Arc::new(Mutex::new(steps.into())));
        let client = api::AsterApplicationServiceClient::new(
            transport.clone(),
            ClientConfig::new("http://localhost".parse().expect("URI")),
        );
        (transport, client)
    }

    fn begin(
        session: u64,
        frontier: u64,
        outstanding: Vec<api::CommittedPublicationResult>,
    ) -> Step {
        begin_revision(session, frontier, 1, outstanding)
    }

    fn begin_revision(
        session: u64,
        frontier: u64,
        revision: u64,
        outstanding: Vec<api::CommittedPublicationResult>,
    ) -> Step {
        step(
            "/BeginEventPublicationSession",
            api::BeginEventPublicationSessionResponse {
                session,
                allocated_through: frontier,
                snapshot_revision: revision,
                outstanding,
                ..Default::default()
            },
        )
    }

    fn complete() -> Step {
        step(
            "/CompleteEventPublicationRecovery",
            api::CompleteEventPublicationRecoveryResponse::default(),
        )
    }

    fn result(sequence: u64) -> api::CommittedPublicationResult {
        api::CommittedPublicationResult {
            operation_sequence: sequence,
            receipt: api::CommittedEventReceipt {
                transfer_id: vec![1; 32],
                event_id: vec![2; 32],
                acceptance_marker: 7,
                ..Default::default()
            }
            .into(),
            content: api::CommittedContentStatus::Available.into(),
            ..Default::default()
        }
    }

    fn intent() -> api::PublishNumberedEventRequest {
        api::PublishNumberedEventRequest {
            payload: b"secret payload".to_vec(),
            ..Default::default()
        }
    }

    fn bounded_sdk(name: &str, steps: Vec<Step>) -> (PathBuf, NumberedEventSdk<ScriptedTransport>) {
        let path = journal_path(name);
        PublicationJournal::initialize(&path, b"client").unwrap();
        let (_, client) = scripted(steps);
        let sdk = NumberedEventSdk::open(client, &path, b"client").unwrap();
        sdk.journal
            .update_state(|state| {
                state.session = 1;
                state.snapshot_revision = 1;
                state.recovery_complete = true;
                Ok(())
            })
            .unwrap();
        (path, sdk)
    }

    fn journal_image(journal: &PublicationJournal) -> (Vec<u8>, Vec<(u64, Vec<u8>)>) {
        let read = journal.database.begin_read().unwrap();
        let meta = read.open_table(JOURNAL_META).unwrap();
        let state = meta.get(STATE_KEY).unwrap().unwrap().value().to_vec();
        let entries = read.open_table(JOURNAL_ENTRIES).unwrap();
        let rows = entries
            .iter()
            .unwrap()
            .map(|row| {
                let (key, value) = row.unwrap();
                (key.value(), value.value().to_vec())
            })
            .collect();
        (state, rows)
    }

    #[tokio::test]
    async fn journal_entry_limit_preserves_sequences_and_acknowledgement_frees_capacity() {
        let (path, sdk) = bounded_sdk(
            "entry-budget",
            vec![
                step(
                    "/PublishNumberedEvent",
                    api::PublishNumberedEventResponse {
                        result: result(1).into(),
                        ..Default::default()
                    },
                ),
                step(
                    "/AcknowledgeEventPublicationResult",
                    api::AcknowledgeEventPublicationResultResponse::default(),
                ),
            ],
        );
        for sequence in 1..=8 {
            assert_eq!(sdk.journal_publication(intent()).unwrap(), sequence);
        }
        let before = journal_image(&sdk.journal);
        let error = sdk.journal_publication(intent()).unwrap_err();
        assert!(error.to_string().contains("journal capacity exceeded"));
        assert_eq!(journal_image(&sdk.journal), before);
        sdk.publish_journaled(1).await.unwrap();
        assert!(
            sdk.journal_publication(intent()).is_err(),
            "saved results still retain a slot"
        );
        sdk.acknowledge(1).await.unwrap();
        assert_eq!(sdk.journal_publication(intent()).unwrap(), 9);
        drop(sdk);
        let (_, client) = scripted(vec![begin_revision(2, 1, 2, vec![]), complete()]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").unwrap();
        let report = sdk.recover().await.unwrap();
        assert_eq!(report.operations.len(), 8);
        assert_eq!(report.operations.first().unwrap().sequence, 2);
        assert_eq!(report.operations.last().unwrap().sequence, 9);
        let before = journal_image(&sdk.journal);
        assert!(sdk.journal_publication(intent()).is_err());
        assert_eq!(journal_image(&sdk.journal), before);
        drop(sdk);
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(feature = "sdk-test-support")]
    #[tokio::test]
    async fn test_pipeline_window_cannot_exceed_production_ceiling_or_be_zero() {
        let (path, sdk) = bounded_sdk("test-window-validation", vec![]);
        let before = journal_image(&sdk.journal);
        for window in [0, PIPELINED_PUBLICATION_WINDOW + 1] {
            assert!(
                sdk.publish_journaled_pipeline_with_window_for_test(&[], 0, window)
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("publication window must be between one and eight")
            );
            assert_eq!(journal_image(&sdk.journal), before);
        }
        drop(sdk);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn concurrent_publications_cannot_claim_the_same_last_journal_slot() {
        let (path, sdk) = bounded_sdk("concurrent-entry-budget", vec![]);
        for _ in 0..7 {
            sdk.journal_publication(intent()).unwrap();
        }
        let outcomes = std::thread::scope(|scope| {
            let first = scope.spawn(|| sdk.journal_publication(intent()));
            let second = scope.spawn(|| sdk.journal_publication(intent()));
            [first.join().unwrap(), second.join().unwrap()]
        });
        assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
        assert_eq!(outcomes.into_iter().find_map(Result::ok), Some(8));
        assert_eq!(sdk.journal.read_state().unwrap().next_sequence, Some(9));
        assert_eq!(journal_image(&sdk.journal).1.len(), 8);
        drop(sdk);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn journal_byte_budget_reserves_results_and_recovery_and_reuses_acknowledged_space() {
        let mut available = result(1);
        available.receipt.as_option_mut().unwrap().acceptance_marker = u64::MAX;
        let mut retired = available.clone();
        retired.content = api::CommittedContentStatus::Retired.into();
        retired.retirement_reason = Some(api::RetirementReason::QuotaPressure.into());
        let (path, sdk) = bounded_sdk("byte-budget", vec![]);
        // Size a boundary fixture with a valid-size payload and large metadata.
        // Agent admission of that metadata is separate from local journal capacity.
        let state = sdk.journal.read_state().unwrap();
        let mut publication = intent();
        publication.client_id = b"client".to_vec();
        publication.session = 1;
        publication.operation_sequence = 1;
        publication.topic = "x".to_owned();
        let row = JournalEntry {
            result_only: false,
            intent: publication.clone(),
            result: None,
            abandoned: false,
        };
        let charged = reserved_metadata_bytes(&state).unwrap()
            + STATE_KEY.len()
            + size_of::<u64>()
            + serde_json::to_vec(&row).unwrap().len()
            + JOURNAL_RESULT_RESERVE_BYTES
            - 4;
        publication
            .topic
            .push_str(&"x".repeat(MAX_PUBLICATION_JOURNAL_BYTES - charged));
        let mut over = publication.clone();
        over.topic.push('x');
        let before = journal_image(&sdk.journal);
        assert!(
            sdk.journal_publication(over).is_err(),
            "cap plus one includes reserves"
        );
        assert_eq!(journal_image(&sdk.journal), before);
        assert_eq!(
            sdk.journal_publication(publication).unwrap(),
            1,
            "exact cap is accepted"
        );
        let before = journal_image(&sdk.journal);
        assert!(sdk.journal_publication(intent()).is_err());
        assert_eq!(journal_image(&sdk.journal), before);
        sdk.save_publication_result(1, &available).unwrap();
        drop(sdk);
        let (_, client) = scripted(vec![
            begin_revision(2, 1, u64::MAX, vec![retired.clone()]),
            complete(),
            step(
                "/AcknowledgeEventPublicationResult",
                api::AcknowledgeEventPublicationResultResponse::default(),
            ),
        ]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").unwrap();
        let report = sdk.recover().await.unwrap();
        assert_eq!(
            report.operations[0].state,
            RecoveredState::Committed(retired)
        );
        let before = journal_image(&sdk.journal);
        assert!(sdk.journal_publication(intent()).is_err());
        assert_eq!(journal_image(&sdk.journal), before);
        sdk.acknowledge(1).await.unwrap();
        assert_eq!(sdk.journal_publication(intent()).unwrap(), 2);
        drop(sdk);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn invalid_payload_and_oversized_encoding_are_rejected_before_assignment() {
        let (path, sdk) = bounded_sdk("payload-budget", vec![]);
        let before = journal_image(&sdk.journal);
        let mut publication = intent();
        publication.payload = vec![0xff; MAX_PUBLICATION_JOURNAL_PAYLOAD_BYTES + 1];
        let error = sdk.publish(publication).await.unwrap_err();
        assert!(matches!(error, PublicationError::BeforeAssignment(_)));
        assert_eq!(journal_image(&sdk.journal), before);
        let mut publication = intent();
        publication.payload = vec![0xff; MAX_PUBLICATION_JOURNAL_PAYLOAD_BYTES];
        assert_eq!(sdk.journal_publication(publication).unwrap(), 1);
        let before = journal_image(&sdk.journal);
        let mut publication = intent();
        publication.topic = "x".repeat(MAX_PUBLICATION_JOURNAL_BYTES);
        assert!(sdk.journal_publication(publication).is_err());
        assert_eq!(journal_image(&sdk.journal), before);
        drop(sdk);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn opening_existing_journal_rejects_entry_byte_and_payload_limits_without_changing_saved_state()
    {
        for name in [
            "entry-count",
            "aggregate-bytes",
            "row-bytes",
            "metadata-bytes",
            "payload-bytes",
        ] {
            let (path, sdk) = bounded_sdk(name, vec![]);
            let mut state = sdk.journal.read_state().unwrap();
            let count = match name {
                "entry-count" => 9,
                "aggregate-bytes" => 8,
                _ => 1,
            };
            state.next_sequence = Some(count + 1);
            let mut metadata = serde_json::to_vec(&state).unwrap();
            if name == "metadata-bytes" {
                metadata.resize(MAX_PUBLICATION_JOURNAL_BYTES + 1, b' ');
            }
            // Write legacy/untrusted fixtures below the guarded production seam.
            let write = sdk.journal.database.begin_write().unwrap();
            {
                write
                    .open_table(JOURNAL_META)
                    .unwrap()
                    .insert(STATE_KEY, metadata.as_slice())
                    .unwrap();
                let mut entries = write.open_table(JOURNAL_ENTRIES).unwrap();
                for sequence in 1..=count {
                    let mut publication = intent();
                    publication.client_id = b"client".to_vec();
                    publication.session = 1;
                    publication.operation_sequence = sequence;
                    match name {
                        "aggregate-bytes" => {
                            publication.topic = "x".repeat(MAX_PUBLICATION_JOURNAL_BYTES / 7)
                        }
                        "row-bytes" => {
                            publication.topic = "x".repeat(MAX_PUBLICATION_JOURNAL_BYTES)
                        }
                        "payload-bytes" => {
                            publication.payload = vec![0; MAX_PUBLICATION_JOURNAL_PAYLOAD_BYTES + 1]
                        }
                        _ => {}
                    }
                    let mut encoded = serde_json::to_vec(&JournalEntry {
                        result_only: false,
                        intent: publication,
                        result: None,
                        abandoned: false,
                    })
                    .unwrap();
                    if name == "entry-count" {
                        encoded = b"not json".to_vec();
                    }
                    entries.insert(sequence, encoded.as_slice()).unwrap();
                }
            }
            write.commit().unwrap();
            let before = journal_image(&sdk.journal);
            drop(sdk);
            let error = PublicationJournal::open(&path, b"client")
                .err()
                .expect(name);
            if name == "entry-count" {
                assert!(
                    error.to_string().contains("capacity exceeded"),
                    "count is checked before decoding"
                );
            }
            let database = redb::Builder::new().open_read_only(&path).unwrap();
            let read = database.begin_read().unwrap();
            let meta = read.open_table(JOURNAL_META).unwrap();
            let state = meta.get(STATE_KEY).unwrap().unwrap().value().to_vec();
            let entries = read.open_table(JOURNAL_ENTRIES).unwrap();
            let rows: Vec<_> = entries
                .iter()
                .unwrap()
                .map(|row| {
                    let (key, value) = row.unwrap();
                    (key.value(), value.value().to_vec())
                })
                .collect();
            assert!(
                (state, rows) == before,
                "{name}: rejected open changed durable state"
            );
            drop(read);
            drop(database);
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn result_reserve_covers_maximum_receipts_and_every_content_state() {
        for reason in [
            None,
            Some(api::RetirementReason::Expired),
            Some(api::RetirementReason::QuotaPressure),
        ] {
            let mut result = result(u64::MAX);
            let receipt = result.receipt.as_option_mut().unwrap();
            receipt.transfer_id.fill(0xff);
            receipt.event_id.fill(0xff);
            receipt.acceptance_marker = u64::MAX;
            if let Some(reason) = reason {
                result.content = api::CommittedContentStatus::Retired.into();
                result.retirement_reason = Some(reason.into());
            }
            validate_committed_result(&result).unwrap();
            assert!(serde_json::to_vec(&result).unwrap().len() <= JOURNAL_RESULT_RESERVE_BYTES);
        }
    }

    fn raw_journal_snapshot(journal: &PublicationJournal, sequence: u64) -> (Vec<u8>, Vec<u8>) {
        let read = journal.database.begin_read().expect("read journal");
        let meta = read.open_table(JOURNAL_META).expect("metadata table");
        let state = meta
            .get(STATE_KEY)
            .expect("state read")
            .expect("state")
            .value()
            .to_vec();
        let entries = read.open_table(JOURNAL_ENTRIES).expect("entries table");
        let row = entries
            .get(sequence)
            .expect("row read")
            .expect("row")
            .value()
            .to_vec();
        (state, row)
    }

    fn publication_outcome() -> api::PublishNumberedEventsResponse {
        api::PublishNumberedEventsResponse {
            outcome: Some(api::publish_numbered_events_response::Outcome::Published(
                Box::default(),
            )),
            ..Default::default()
        }
    }

    #[test]
    fn numbered_transport_session_replays_every_sent_unanswered_logical_key() {
        let request = |key: &[u8]| api::PublishNumberedEventRequest {
            logical_key: key.to_vec(),
            topic: "chat.events".to_owned(),
            scope: "mission/team/alpha".to_owned(),
            priority: api::Priority::Routine.into(),
            ..Default::default()
        };
        let mut session = NumberedPipelinedPublicationState::new(vec![
            request(b"first"),
            request(b"second"),
            request(b"third"),
        ]);

        assert_eq!(
            session
                .fill_window(2)
                .iter()
                .map(|request| request.logical_key.as_slice())
                .collect::<Vec<_>>(),
            vec![b"first".as_slice(), b"second".as_slice()]
        );
        session
            .accept_response(publication_outcome())
            .expect("first ordered response");
        assert_eq!(
            session
                .fill_window(2)
                .iter()
                .map(|request| request.logical_key.as_slice())
                .collect::<Vec<_>>(),
            vec![b"third".as_slice()]
        );

        session.reconnect();
        assert_eq!(
            session
                .fill_window(2)
                .iter()
                .map(|request| request.logical_key.as_slice())
                .collect::<Vec<_>>(),
            vec![b"second".as_slice(), b"third".as_slice()]
        );
    }

    #[test]
    fn numbered_transport_stalled_reader_never_advances_beyond_window() {
        let requests = (0_u8..20)
            .map(|key| api::PublishNumberedEventRequest {
                logical_key: vec![key],
                ..Default::default()
            })
            .collect();
        let mut session = NumberedPipelinedPublicationState::new(requests);

        assert_eq!(session.fill_window(PIPELINED_PUBLICATION_WINDOW).len(), 8);
        assert!(session.fill_window(PIPELINED_PUBLICATION_WINDOW).is_empty());
        session
            .accept_response(publication_outcome())
            .expect("one ordered response");
        assert_eq!(session.fill_window(PIPELINED_PUBLICATION_WINDOW).len(), 1);
        assert!(session.fill_window(PIPELINED_PUBLICATION_WINDOW).is_empty());
    }

    #[test]
    fn numbered_transport_missing_outcome_does_not_advance_durable_frontier() {
        let mut session =
            NumberedPipelinedPublicationState::new(vec![api::PublishNumberedEventRequest {
                logical_key: b"unchanged".to_vec(),
                ..Default::default()
            }]);
        assert_eq!(session.fill_window(1).len(), 1);

        session
            .accept_response(api::PublishNumberedEventsResponse::default())
            .expect_err("missing durable outcome must be rejected");
        session.reconnect();
        assert_eq!(session.fill_window(1)[0].logical_key, b"unchanged".to_vec());
    }

    #[cfg(all(feature = "server", feature = "sdk-test-support"))]
    #[tokio::test(start_paused = true)]
    async fn numbered_transport_refills_window_on_the_same_stream() {
        let handler = connectrpc::bidi_streaming_handler_fn(
            |_ctx, requests: connectrpc::ServiceStream<api::PublishNumberedEventsRequest>| async {
                connectrpc::Response::stream_ok(
                    requests.map(|request| request.map(|_| publication_outcome())),
                )
            },
        );
        let router = connectrpc::Router::new().route_bidi_stream(
            api::ASTER_APPLICATION_SERVICE_SERVICE_NAME,
            "PublishNumberedEvents",
            handler,
        );
        let client = api::AsterApplicationServiceClient::new(
            ServiceTransport::new(crate::event_service::configured_service(router)),
            ClientConfig::new("http://localhost".parse().expect("URI")),
        );
        let stats = Arc::new(Mutex::new(PublicationPipelineTestStats::default()));
        let mut publisher = NumberedPipelinedEventPublisher::new(&client, 0);
        publisher.window = 4;
        publisher.test_stats = Some(Arc::clone(&stats));
        let requests = (0_u8..8)
            .map(|key| api::PublishNumberedEventRequest {
                logical_key: vec![key],
                ..Default::default()
            })
            .collect();

        let responses = publisher
            .publish_all(requests, |_, _| Ok(()))
            .await
            .expect("refill the four-request window");
        assert_eq!(responses.len(), 8);
        let stats = stats.lock().expect("pipeline test stats");
        assert_eq!(stats.stream_sessions, 1, "refill must use the same stream");
        assert_eq!(stats.requests_sent, 8, "all eight requests use that stream");
        assert_eq!(stats.max_in_flight, 4, "the actual network window is four");
        assert!(
            stats.send_batches > 1,
            "the stream must refill after results"
        );
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn numbered_transport_transport_replays_only_sent_unanswered_keys_after_disconnect() {
        let sessions = Arc::new(Mutex::new(Vec::<Vec<Vec<u8>>>::new()));
        let captured = sessions.clone();
        let handler = connectrpc::bidi_streaming_handler_fn(
            move |_ctx, requests: connectrpc::ServiceStream<api::PublishNumberedEventsRequest>| {
                let captured = captured.clone();
                async move {
                    let session = {
                        let mut sessions = captured.lock().expect("session capture");
                        sessions.push(Vec::new());
                        sessions.len() - 1
                    };
                    let responses = requests.enumerate().map(move |(index, request)| {
                        let request = request?;
                        let publication = request.publication.into_option().ok_or_else(|| {
                            connectrpc::ConnectError::invalid_argument("missing publication")
                        })?;
                        captured.lock().expect("session capture")[session]
                            .push(publication.logical_key);
                        if (session == 0 && index == 0) || (session == 1 && index == 1) {
                            Err(connectrpc::ConnectError::unavailable(
                                "deterministic mid-stream disconnect",
                            ))
                        } else {
                            Ok(publication_outcome())
                        }
                    });
                    connectrpc::Response::stream_ok(responses)
                }
            },
        );
        let router = connectrpc::Router::new().route_bidi_stream(
            api::ASTER_APPLICATION_SERVICE_SERVICE_NAME,
            "PublishNumberedEvents",
            handler,
        );
        let client = api::AsterApplicationServiceClient::new(
            ServiceTransport::new(crate::event_service::configured_service(router)),
            ClientConfig::new("http://localhost".parse().expect("URI")),
        );
        let publisher = NumberedPipelinedEventPublisher::new(&client, 1);
        let requests = [
            b"first".as_slice(),
            b"second".as_slice(),
            b"third".as_slice(),
        ]
        .into_iter()
        .map(|key| api::PublishNumberedEventRequest {
            logical_key: key.to_vec(),
            ..Default::default()
        })
        .collect();

        let responses = publisher
            .publish_all(requests, |_, _| Ok(()))
            .await
            .expect("recover disconnected stream");
        assert_eq!(responses.len(), 3);
        assert_eq!(
            *sessions.lock().expect("session capture"),
            vec![
                vec![b"first".to_vec()],
                vec![b"first".to_vec(), b"second".to_vec()],
                vec![b"second".to_vec(), b"third".to_vec()],
            ]
        );
    }

    #[cfg(feature = "server")]
    #[tokio::test(start_paused = true)]
    async fn numbered_transport_transport_rotates_before_server_deadline_and_replays_unanswered() {
        let sessions = Arc::new(Mutex::new(Vec::<Vec<Vec<u8>>>::new()));
        let captured = sessions.clone();
        let handler = connectrpc::bidi_streaming_handler_fn(
            move |_ctx, requests: connectrpc::ServiceStream<api::PublishNumberedEventsRequest>| {
                let captured = captured.clone();
                async move {
                    let session = {
                        let mut sessions = captured.lock().expect("session capture");
                        sessions.push(Vec::new());
                        sessions.len() - 1
                    };
                    let responses = futures::stream::unfold(
                        (requests, captured, session),
                        |(mut requests, captured, session)| async move {
                            let request = requests.next().await?;
                            let request = match request {
                                Ok(request) => request,
                                Err(error) => {
                                    return Some((Err(error), (requests, captured, session)));
                                }
                            };
                            let publication = match request.publication.into_option() {
                                Some(publication) => publication,
                                None => {
                                    return Some((
                                        Err(connectrpc::ConnectError::invalid_argument(
                                            "missing publication",
                                        )),
                                        (requests, captured, session),
                                    ));
                                }
                            };
                            let session_requests = {
                                let mut sessions = captured.lock().expect("session capture");
                                sessions[session].push(publication.logical_key);
                                sessions[session].len()
                            };
                            if session == 0 && session_requests > 1 {
                                futures::future::pending::<()>().await;
                                unreachable!("pending session is rotated by the SDK")
                            }
                            Some((Ok(publication_outcome()), (requests, captured, session)))
                        },
                    );
                    connectrpc::Response::stream_ok(responses)
                }
            },
        );
        let router = connectrpc::Router::new().route_bidi_stream(
            api::ASTER_APPLICATION_SERVICE_SERVICE_NAME,
            "PublishNumberedEvents",
            handler,
        );
        let client = api::AsterApplicationServiceClient::new(
            ServiceTransport::new(crate::event_service::configured_service(router)),
            ClientConfig::new("http://localhost".parse().expect("URI")),
        );
        let publisher = NumberedPipelinedEventPublisher::new(&client, 0);
        let requests = [b"first".as_slice(), b"second".as_slice()]
            .into_iter()
            .map(|key| api::PublishNumberedEventRequest {
                logical_key: key.to_vec(),
                ..Default::default()
            })
            .collect();

        let responses = publisher
            .publish_all(requests, |_, _| Ok(()))
            .await
            .expect("rotate healthy bounded session");
        assert_eq!(responses.len(), 2);
        assert_eq!(
            *sessions.lock().expect("session capture"),
            vec![
                vec![b"first".to_vec(), b"second".to_vec()],
                vec![b"second".to_vec()],
            ]
        );
    }

    #[cfg(feature = "server")]
    #[tokio::test(start_paused = true)]
    async fn numbered_transport_transport_bounds_consecutive_no_progress_rotations() {
        let sessions = Arc::new(Mutex::new(0_usize));
        let captured = sessions.clone();
        let handler = connectrpc::bidi_streaming_handler_fn(
            move |_ctx, requests: connectrpc::ServiceStream<api::PublishNumberedEventsRequest>| {
                let captured = captured.clone();
                async move {
                    *captured.lock().expect("session capture") += 1;
                    let responses = requests.take(1).then(|_request| async {
                        futures::future::pending::<
                            std::result::Result<
                                api::PublishNumberedEventsResponse,
                                connectrpc::ConnectError,
                            >,
                        >()
                        .await
                    });
                    connectrpc::Response::stream_ok(responses)
                }
            },
        );
        let router = connectrpc::Router::new().route_bidi_stream(
            api::ASTER_APPLICATION_SERVICE_SERVICE_NAME,
            "PublishNumberedEvents",
            handler,
        );
        let client = api::AsterApplicationServiceClient::new(
            ServiceTransport::new(crate::event_service::configured_service(router)),
            ClientConfig::new("http://localhost".parse().expect("URI")),
        );
        let publisher = NumberedPipelinedEventPublisher::new(&client, 0);
        let request = api::PublishNumberedEventRequest {
            logical_key: b"stalled".to_vec(),
            ..Default::default()
        };

        let error = tokio::time::timeout(
            PIPELINED_PUBLICATION_SESSION + Duration::from_secs(1),
            publisher.publish_all(vec![request], |_, _| Ok(())),
        )
        .await
        .expect("publisher must stop after the bounded no-progress session")
        .expect_err("a session without any response must fail");

        assert!(
            matches!(error, NumberedEventSdkError::Transport(ref error) if error.code == connectrpc::ErrorCode::DeadlineExceeded)
        );
        assert_eq!(*sessions.lock().expect("session capture"), 1);
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn numbered_transport_transport_stops_at_explicit_disconnect_retry_budget() {
        let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let captured = received.clone();
        let handler = connectrpc::bidi_streaming_handler_fn(
            move |_ctx, requests: connectrpc::ServiceStream<api::PublishNumberedEventsRequest>| {
                let captured = captured.clone();
                async move {
                    let responses = requests.take(1).map(move |request| {
                        let request = request?;
                        let publication = request.publication.into_option().ok_or_else(|| {
                            connectrpc::ConnectError::invalid_argument("missing publication")
                        })?;
                        captured
                            .lock()
                            .expect("request capture")
                            .push(publication.logical_key);
                        Err::<api::PublishNumberedEventsResponse, _>(
                            connectrpc::ConnectError::unavailable(
                                "deterministic unavailable stream",
                            ),
                        )
                    });
                    connectrpc::Response::stream_ok(responses)
                }
            },
        );
        let router = connectrpc::Router::new().route_bidi_stream(
            api::ASTER_APPLICATION_SERVICE_SERVICE_NAME,
            "PublishNumberedEvents",
            handler,
        );
        let client = api::AsterApplicationServiceClient::new(
            ServiceTransport::new(crate::event_service::configured_service(router)),
            ClientConfig::new("http://localhost".parse().expect("URI")),
        );
        let publisher = NumberedPipelinedEventPublisher::new(&client, 1);

        let error = publisher
            .publish_all(
                vec![api::PublishNumberedEventRequest {
                    logical_key: b"retry-budget".to_vec(),
                    ..Default::default()
                }],
                |_, _| Ok(()),
            )
            .await
            .expect_err("one retry must be exhausted by two disconnects");
        assert!(
            matches!(error, NumberedEventSdkError::Transport(ref error) if error.code == connectrpc::ErrorCode::Unavailable)
        );
        assert_eq!(
            *received.lock().expect("request capture"),
            vec![b"retry-budget".to_vec(), b"retry-budget".to_vec()]
        );
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn numbered_pipeline_persists_each_response_and_replays_unanswered_sequences() {
        let path = journal_path("numbered-pipeline-replay");
        PublicationJournal::initialize(&path, b"client").expect("initialize");
        let sessions = Arc::new(Mutex::new(
            Vec::<Vec<api::PublishNumberedEventRequest>>::new(),
        ));
        let captured = sessions.clone();
        let handler = connectrpc::bidi_streaming_handler_fn(
            move |_ctx, requests: connectrpc::ServiceStream<api::PublishNumberedEventsRequest>| {
                let captured = captured.clone();
                async move {
                    let session = {
                        let mut sessions = captured.lock().unwrap();
                        sessions.push(Vec::new());
                        sessions.len() - 1
                    };
                    let responses = requests.enumerate().map(move |(index, request)| {
                        let publication = request?.publication.into_option().unwrap();
                        captured.lock().unwrap()[session].push(publication.clone());
                        if session == 0 && index == 1 {
                            return Err(connectrpc::ConnectError::unavailable(
                                "receipt lost after commit",
                            ));
                        }
                        Ok(api::PublishNumberedEventsResponse {
                            outcome: Some(
                                api::publish_numbered_events_response::Outcome::Published(
                                    Box::new(api::PublishNumberedEventResponse {
                                        result: result(publication.operation_sequence).into(),
                                        inserted: session == 0
                                            || publication.operation_sequence != 2,
                                        ..Default::default()
                                    }),
                                ),
                            ),
                            ..Default::default()
                        })
                    });
                    connectrpc::Response::stream_ok(responses)
                }
            },
        );
        let router = connectrpc::Router::new().route_bidi_stream(
            api::ASTER_APPLICATION_SERVICE_SERVICE_NAME,
            "PublishNumberedEvents",
            handler,
        );
        let client = api::AsterApplicationServiceClient::new(
            ServiceTransport::new(crate::event_service::configured_service(router)),
            ClientConfig::new("http://localhost".parse().unwrap()),
        );
        let sdk = NumberedEventSdk::open(client, &path, b"client").unwrap();
        sdk.journal
            .write(|state, _| {
                state.session = 1;
                state.recovery_complete = true;
                Ok(())
            })
            .unwrap();
        let sequences: Vec<_> = (0..3)
            .map(|_| sdk.journal_publication(intent()).unwrap())
            .collect();
        assert_eq!(
            sdk.publish_journaled_pipeline(&sequences, 1).await.unwrap(),
            vec![result(1), result(2), result(3)]
        );
        assert_eq!(sdk.journal.read_state().unwrap().allocated_through, 3);
        for sequence in sequences {
            assert_eq!(
                sdk.journal.entry(sequence).unwrap().unwrap().result,
                Some(result(sequence))
            );
        }
        let sent = sessions.lock().unwrap();
        assert_eq!(
            sent.iter()
                .map(|requests| requests
                    .iter()
                    .map(|request| request.operation_sequence)
                    .collect::<Vec<_>>())
                .collect::<Vec<_>>(),
            vec![vec![1, 2], vec![2, 3]]
        );
        assert_eq!(
            sent[0][1], sent[1][0],
            "retry keeps session, sequence and complete intent"
        );
        drop(sent);
        drop(sdk);
        let journal = PublicationJournal::open(&path, b"client").unwrap();
        assert_eq!(journal.entry(3).unwrap().unwrap().result, Some(result(3)));
        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn numbered_pipeline_rejection_preserves_the_failed_and_later_intents() {
        let path = journal_path("numbered-pipeline-rejection");
        PublicationJournal::initialize(&path, b"client").unwrap();
        let handler = connectrpc::bidi_streaming_handler_fn(
            |_ctx, requests: connectrpc::ServiceStream<api::PublishNumberedEventsRequest>| async {
                let responses = requests.map(|request| {
                    let publication = request?.publication.into_option().unwrap();
                    let outcome = if publication.operation_sequence == 1 {
                        api::publish_numbered_events_response::Outcome::Published(Box::new(
                            api::PublishNumberedEventResponse {
                                result: result(1).into(),
                                ..Default::default()
                            },
                        ))
                    } else {
                        api::publish_numbered_events_response::Outcome::Failure(Box::new(
                            api::PublicErrorDetail {
                                reason: api::PublicErrorReason::MalformedInput.into(),
                                ..Default::default()
                            },
                        ))
                    };
                    Ok(api::PublishNumberedEventsResponse {
                        outcome: Some(outcome),
                        ..Default::default()
                    })
                });
                connectrpc::Response::stream_ok(responses)
            },
        );
        let router = connectrpc::Router::new().route_bidi_stream(
            api::ASTER_APPLICATION_SERVICE_SERVICE_NAME,
            "PublishNumberedEvents",
            handler,
        );
        let client = api::AsterApplicationServiceClient::new(
            ServiceTransport::new(crate::event_service::configured_service(router)),
            ClientConfig::new("http://localhost".parse().unwrap()),
        );
        let sdk = NumberedEventSdk::open(client, &path, b"client").unwrap();
        sdk.journal
            .write(|state, _| {
                state.session = 1;
                state.recovery_complete = true;
                Ok(())
            })
            .unwrap();
        let sequences: Vec<_> = (0..3)
            .map(|_| sdk.journal_publication(intent()).unwrap())
            .collect();
        assert!(matches!(
            sdk.publish_journaled_pipeline(&sequences, 1).await,
            Err(NumberedEventSdkError::Protocol(_))
        ));
        assert_eq!(sdk.journal.read_state().unwrap().allocated_through, 1);
        assert_eq!(
            sdk.journal.entry(1).unwrap().unwrap().result,
            Some(result(1))
        );
        for sequence in [2, 3] {
            let entry = sdk.journal.entry(sequence).unwrap().unwrap();
            assert!(entry.result.is_none());
            assert!(!entry.abandoned);
        }
        drop(sdk);
        let (_, client) = scripted(vec![begin(2, 1, vec![result(1)]), complete()]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").unwrap();
        let report = sdk.recover().await.unwrap();
        assert!(matches!(
            report.operations[0].state,
            RecoveredState::Committed(_)
        ));
        assert_eq!(report.operations[1].state, RecoveredState::Pending);
        assert_eq!(report.operations[2].state, RecoveredState::Pending);
        drop(sdk);
        std::fs::remove_file(path).unwrap();
    }

    fn seed_equal_revision_journal(
        path: &Path,
        saved: Option<api::CommittedPublicationResult>,
        abandoned: bool,
    ) {
        PublicationJournal::initialize(path, b"client").expect("initialize");
        let journal = PublicationJournal::open(path, b"client").expect("open");
        journal
            .write(|state, entries| {
                state.session = 1;
                state.allocated_through = 1;
                state.snapshot_revision = 3;
                state.next_sequence = Some(2);
                let mut publication = intent();
                publication.client_id = b"client".to_vec();
                publication.operation_sequence = 1;
                publication.session = 1;
                let encoded = encode_json(&JournalEntry {
                    result_only: false,
                    intent: publication,
                    result: saved,
                    abandoned,
                })?;
                entries
                    .insert(1, encoded.as_slice())
                    .map_err(|error| journal_error(journal.path(), "seed row", error))?;
                Ok(())
            })
            .expect("seed journal");
    }

    #[tokio::test]
    async fn publish_error_exposes_assigned_sequence_after_rpc_loss() {
        let path = journal_path("publish-loss");
        let _ = std::fs::remove_file(&path);
        PublicationJournal::initialize(&path, b"client").expect("initialize");
        let (_transport, client) = scripted(vec![
            begin(1, 0, vec![]),
            complete(),
            lost("/PublishNumberedEvent"),
        ]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").expect("open");
        sdk.recover().await.expect("recover");
        let error = sdk.publish(intent()).await.expect_err("lost response");
        assert_eq!(error.assigned_sequence(), Some(1));
        drop(sdk);
        std::fs::remove_file(path).expect("remove journal");
    }
    #[tokio::test]
    async fn restart_report_lists_pending_committed_and_consumed_in_sequence_order() {
        let path = journal_path("mixed-recovery");
        let _ = std::fs::remove_file(&path);
        PublicationJournal::initialize(&path, b"client").expect("initialize");
        let (_transport, client) = scripted(vec![
            begin(1, 0, vec![]),
            complete(),
            step(
                "/PublishNumberedEvent",
                api::PublishNumberedEventResponse {
                    result: result(1).into(),
                    ..Default::default()
                },
            ),
            lost("/AbandonEventPublication"),
        ]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").expect("open");
        sdk.recover().await.expect("recover");
        let first = sdk.journal_publication(intent()).expect("first intent");
        assert_eq!(first, 1);
        sdk.publish_journaled(first).await.expect("commit first");
        let consumed = sdk.journal_publication(intent()).expect("second intent");
        assert_eq!(consumed, 2);
        sdk.abandon(consumed)
            .await
            .expect_err("lost abandonment response");
        let pending = sdk.journal_publication(intent()).expect("third intent");
        assert_eq!(pending, 3);
        drop(sdk);

        let (_transport, client) =
            scripted(vec![begin_revision(2, 2, 3, vec![result(1)]), complete()]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").expect("restart");
        let report = sdk.recover().await.expect("restart recovery");
        assert_eq!(report.session, 2);
        assert_eq!(report.allocated_through, 2);
        assert_eq!(report.operations.len(), 3);
        assert_eq!(report.operations[0].sequence, 1);
        assert!(
            matches!(&report.operations[0].state, RecoveredState::Committed(recovered) if recovered == &result(1))
        );
        assert_eq!(report.operations[1].sequence, 2);
        assert!(matches!(
            report.operations[1].state,
            RecoveredState::Retired
        ));
        assert_eq!(report.operations[2].sequence, 3);
        assert!(matches!(
            report.operations[2].state,
            RecoveredState::Pending
        ));
        assert!(sdk.journal.entry(2).expect("row lookup").is_none());
        assert!(sdk.journal.entry(1).expect("row lookup").is_some());
        assert!(sdk.journal.entry(3).expect("row lookup").is_some());
        drop(sdk);
        std::fs::remove_file(path).expect("remove journal");
    }
    #[tokio::test]
    async fn recovery_rejects_changed_receipt_without_touching_journal() {
        let path = journal_path("receipt-replacement");
        let _ = std::fs::remove_file(&path);
        PublicationJournal::initialize(&path, b"client").expect("initialize");
        let journal = PublicationJournal::open(&path, b"client").expect("open");
        journal
            .write(|state, entries| {
                state.session = 1;
                state.allocated_through = 1;
                state.snapshot_revision = 1;
                state.next_sequence = Some(2);
                let mut publication = intent();
                publication.client_id = b"client".to_vec();
                publication.operation_sequence = 1;
                publication.session = 1;
                let encoded = encode_json(&JournalEntry {
                    result_only: false,
                    intent: publication,
                    result: Some(result(1)),
                    abandoned: false,
                })?;
                entries
                    .insert(1, encoded.as_slice())
                    .map_err(|error| journal_error(journal.path(), "seed result", error))?;
                Ok(())
            })
            .expect("seed journal");
        drop(journal);
        let mut changed = result(1);
        let mut receipt = changed.receipt.as_option().cloned().expect("receipt");
        receipt.transfer_id = vec![9; 32];
        changed.receipt = receipt.into();
        let (_transport, client) = scripted(vec![begin(2, 1, vec![changed])]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").expect("restart");
        sdk.journal
            .update_state(|state| {
                state.pending_claim = Some(PendingClaim {
                    expected_session: 1,
                    nonce: vec![8; CLAIM_NONCE_BYTES],
                });
                Ok(())
            })
            .expect("seed claim");
        let before_state =
            encode_json(&sdk.journal.read_state().expect("state")).expect("encode state");
        let before_entry =
            encode_json(&sdk.journal.entry(1).expect("entry").expect("row")).expect("encode row");
        assert!(matches!(
            sdk.begin_recovery().await,
            Err(NumberedEventSdkError::Protocol(_))
        ));
        assert_eq!(
            encode_json(&sdk.journal.read_state().expect("state")).expect("encode state"),
            before_state
        );
        assert_eq!(
            encode_json(&sdk.journal.entry(1).expect("entry").expect("row")).expect("encode row"),
            before_entry
        );
        drop(sdk);
        std::fs::remove_file(path).expect("remove journal");
    }
    #[tokio::test]
    async fn malformed_snapshots_leave_claim_and_rows_unchanged() {
        fn base() -> api::BeginEventPublicationSessionResponse {
            api::BeginEventPublicationSessionResponse {
                session: 2,
                allocated_through: 1,
                snapshot_revision: 1,
                outstanding: vec![result(1)],
                ..Default::default()
            }
        }
        fn bad(
            change: impl FnOnce(&mut api::BeginEventPublicationSessionResponse),
        ) -> api::BeginEventPublicationSessionResponse {
            let mut snapshot = base();
            change(&mut snapshot);
            snapshot
        }
        fn receipt_bad(
            change: impl FnOnce(&mut api::CommittedEventReceipt),
        ) -> api::BeginEventPublicationSessionResponse {
            bad(|snapshot| {
                let mut receipt = snapshot.outstanding[0]
                    .receipt
                    .as_option()
                    .cloned()
                    .expect("receipt");
                change(&mut receipt);
                snapshot.outstanding[0].receipt = receipt.into();
            })
        }
        let retired = {
            let mut value = result(1);
            value.content = api::CommittedContentStatus::Retired.into();
            value.retirement_reason = Some(api::RetirementReason::Expired.into());
            value
        };
        let mut cases = vec![
            ("zero-session", bad(|s| s.session = 0), result(1), false),
            (
                "regressed-frontier",
                bad(|s| s.allocated_through = 0),
                result(1),
                false,
            ),
            (
                "zero-revision",
                bad(|s| s.snapshot_revision = 0),
                result(1),
                false,
            ),
            (
                "zero-sequence",
                bad(|s| s.outstanding[0].operation_sequence = 0),
                result(1),
                false,
            ),
            (
                "duplicate-sequence",
                bad(|s| s.outstanding.push(result(1))),
                result(1),
                false,
            ),
            (
                "above-frontier",
                bad(|s| s.outstanding[0].operation_sequence = 2),
                result(1),
                false,
            ),
            (
                "unknown-sequence",
                bad(|s| {
                    s.allocated_through = 3;
                    s.outstanding[0].operation_sequence = 3;
                }),
                result(1),
                false,
            ),
            (
                "missing-receipt",
                bad(|s| s.outstanding[0].receipt = Default::default()),
                result(1),
                false,
            ),
            (
                "short-transfer-id",
                receipt_bad(|r| r.transfer_id.pop().map(drop).unwrap_or(())),
                result(1),
                false,
            ),
            (
                "short-event-id",
                receipt_bad(|r| r.event_id.pop().map(drop).unwrap_or(())),
                result(1),
                false,
            ),
            (
                "zero-marker",
                receipt_bad(|r| r.acceptance_marker = 0),
                result(1),
                false,
            ),
            (
                "unspecified-content",
                bad(|s| s.outstanding[0].content = api::CommittedContentStatus::Unspecified.into()),
                result(1),
                false,
            ),
            (
                "unknown-content",
                bad(|s| s.outstanding[0].content = 99.into()),
                result(1),
                false,
            ),
            (
                "available-with-reason",
                bad(|s| {
                    s.outstanding[0].retirement_reason = Some(api::RetirementReason::Expired.into())
                }),
                result(1),
                false,
            ),
            (
                "retired-without-reason",
                bad(|s| s.outstanding[0].content = api::CommittedContentStatus::Retired.into()),
                result(1),
                false,
            ),
            (
                "retired-unspecified-reason",
                bad(|s| {
                    s.outstanding[0].content = api::CommittedContentStatus::Retired.into();
                    s.outstanding[0].retirement_reason =
                        Some(api::RetirementReason::Unspecified.into());
                }),
                result(1),
                false,
            ),
            (
                "retired-unknown-reason",
                bad(|s| {
                    s.outstanding[0].content = api::CommittedContentStatus::Retired.into();
                    s.outstanding[0].retirement_reason = Some(99.into());
                }),
                result(1),
                false,
            ),
            (
                "changed-transfer-id",
                receipt_bad(|r| r.transfer_id = vec![9; 32]),
                result(1),
                false,
            ),
            (
                "changed-event-id",
                receipt_bad(|r| r.event_id = vec![9; 32]),
                result(1),
                false,
            ),
            (
                "changed-marker",
                receipt_bad(|r| r.acceptance_marker = 9),
                result(1),
                false,
            ),
            ("retired-to-available", base(), retired.clone(), false),
            (
                "changed-retired-reason",
                bad(|s| {
                    s.outstanding[0].content = api::CommittedContentStatus::Retired.into();
                    s.outstanding[0].retirement_reason =
                        Some(api::RetirementReason::QuotaPressure.into());
                }),
                retired,
                false,
            ),
        ];
        cases.push((
            "abandoned-resurrection",
            bad(|s| {
                s.allocated_through = 2;
                s.outstanding.push(result(2));
            }),
            result(1),
            true,
        ));

        for (name, snapshot, stored, abandoned) in cases {
            let path = journal_path(name);
            let _ = std::fs::remove_file(&path);
            PublicationJournal::initialize(&path, b"client").expect("initialize");
            let journal = PublicationJournal::open(&path, b"client").expect("open");
            journal
                .write(|state, entries| {
                    state.session = 1;
                    state.allocated_through = 1;
                    state.snapshot_revision = 1;
                    state.next_sequence = Some(3);
                    for (sequence, saved_result, is_abandoned) in
                        [(1, Some(stored.clone()), false), (2, None, abandoned)]
                    {
                        let mut publication = intent();
                        publication.client_id = b"client".to_vec();
                        publication.operation_sequence = sequence;
                        publication.session = 1;
                        let encoded = encode_json(&JournalEntry {
                            result_only: false,
                            intent: publication,
                            result: saved_result,
                            abandoned: is_abandoned,
                        })?;
                        entries
                            .insert(sequence, encoded.as_slice())
                            .map_err(|error| journal_error(journal.path(), "seed entry", error))?;
                    }
                    Ok(())
                })
                .expect("seed journal");
            drop(journal);
            let (_transport, client) =
                scripted(vec![step("/BeginEventPublicationSession", snapshot)]);
            let sdk = NumberedEventSdk::open(client, &path, b"client").expect("restart");
            sdk.journal
                .update_state(|state| {
                    state.pending_claim = Some(PendingClaim {
                        expected_session: 1,
                        nonce: vec![8; CLAIM_NONCE_BYTES],
                    });
                    Ok(())
                })
                .expect("seed claim");
            let before_state =
                encode_json(&sdk.journal.read_state().expect("state")).expect("encode state");
            let before_first = encode_json(&sdk.journal.entry(1).expect("entry").expect("row"))
                .expect("encode row");
            let before_second = encode_json(&sdk.journal.entry(2).expect("entry").expect("row"))
                .expect("encode row");
            assert!(
                matches!(
                    sdk.begin_recovery().await,
                    Err(NumberedEventSdkError::Protocol(_))
                ),
                "{name}"
            );
            assert_eq!(
                encode_json(&sdk.journal.read_state().expect("state")).expect("encode state"),
                before_state,
                "{name}: state"
            );
            assert_eq!(
                encode_json(&sdk.journal.entry(1).expect("entry").expect("row"))
                    .expect("encode row"),
                before_first,
                "{name}: first row"
            );
            assert_eq!(
                encode_json(&sdk.journal.entry(2).expect("entry").expect("row"))
                    .expect("encode row"),
                before_second,
                "{name}: second row"
            );
            drop(sdk);
            std::fs::remove_file(path).expect("remove journal");
        }
    }

    #[tokio::test]
    async fn successful_abandon_deletes_payload_and_repeat_is_bounded() {
        let path = journal_path("abandon-cleanup");
        let _ = std::fs::remove_file(&path);
        PublicationJournal::initialize(&path, b"client").expect("initialize");
        let (_transport, client) = scripted(vec![
            begin(1, 0, vec![]),
            complete(),
            step(
                "/AbandonEventPublication",
                api::AbandonEventPublicationResponse::default(),
            ),
        ]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").expect("open");
        sdk.recover().await.expect("recover");
        let sequence = sdk.journal_publication(intent()).expect("journal");
        sdk.abandon(sequence).await.expect("abandon");
        assert!(sdk.journal.entry(sequence).expect("row lookup").is_none());
        sdk.abandon(sequence).await.expect("repeat abandon");
        assert!(
            sdk.abandon(sequence + 1).await.is_err(),
            "absent above frontier"
        );
        drop(sdk);
        std::fs::remove_file(path).expect("remove journal");
    }

    #[tokio::test]
    async fn lost_acknowledgement_response_is_cleaned_by_recovery() {
        let path = journal_path("ack-loss");
        let _ = std::fs::remove_file(&path);
        PublicationJournal::initialize(&path, b"client").expect("initialize");
        let (_transport, client) = scripted(vec![
            begin(1, 0, vec![]),
            complete(),
            step(
                "/PublishNumberedEvent",
                api::PublishNumberedEventResponse {
                    result: result(1).into(),
                    ..Default::default()
                },
            ),
            lost("/AcknowledgeEventPublicationResult"),
        ]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").expect("open");
        sdk.recover().await.expect("recover");
        let (sequence, _) = sdk.publish(intent()).await.expect("publish");
        sdk.acknowledge(sequence)
            .await
            .expect_err("lost acknowledgement response");
        assert!(sdk.journal.entry(sequence).expect("row lookup").is_some());
        drop(sdk);
        let (_transport, client) = scripted(vec![begin_revision(2, 1, 3, vec![]), complete()]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").expect("restart");
        let report = sdk.recover().await.expect("recover consumed result");
        assert!(matches!(
            report.operations[0].state,
            RecoveredState::Retired
        ));
        assert!(sdk.journal.entry(sequence).expect("row lookup").is_none());
        sdk.acknowledge(sequence)
            .await
            .expect("repeat acknowledgement");
        drop(sdk);
        std::fs::remove_file(path).expect("remove journal");
    }
    #[tokio::test]
    async fn publish_before_assignment_has_no_sequence() {
        let path = journal_path("preassignment");
        let _ = std::fs::remove_file(&path);
        PublicationJournal::initialize(&path, b"client").expect("initialize");
        let (_transport, client) = scripted(vec![]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").expect("open");
        let error = sdk.publish(intent()).await.expect_err("recovery required");
        assert!(matches!(error, PublicationError::BeforeAssignment(_)));
        assert_eq!(error.assigned_sequence(), None);
        assert!(sdk.journal.entry(1).expect("row lookup").is_none());
        drop(sdk);
        std::fs::remove_file(path).expect("remove journal");
    }

    #[tokio::test]
    async fn identical_replay_and_monotonic_content_retirement_succeed() {
        let path = journal_path("content-transition");
        let _ = std::fs::remove_file(&path);
        PublicationJournal::initialize(&path, b"client").expect("initialize");
        let (_transport, client) = scripted(vec![
            begin(1, 0, vec![]),
            complete(),
            step(
                "/PublishNumberedEvent",
                api::PublishNumberedEventResponse {
                    result: result(1).into(),
                    ..Default::default()
                },
            ),
        ]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").expect("open");
        sdk.recover().await.expect("recover");
        sdk.publish(intent()).await.expect("publish");
        drop(sdk);

        let (_transport, client) =
            scripted(vec![begin_revision(2, 1, 2, vec![result(1)]), complete()]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").expect("restart");
        let report = sdk.recover().await.expect("identical replay");
        assert!(
            matches!(&report.operations[0].state, RecoveredState::Committed(replayed) if replayed == &result(1))
        );
        drop(sdk);

        let mut retired = result(1);
        retired.content = api::CommittedContentStatus::Retired.into();
        retired.retirement_reason = Some(api::RetirementReason::Expired.into());
        let (_transport, client) = scripted(vec![
            begin_revision(3, 1, 3, vec![retired.clone()]),
            complete(),
        ]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").expect("restart");
        let report = sdk.recover().await.expect("monotonic retirement");
        assert!(
            matches!(&report.operations[0].state, RecoveredState::Committed(replayed) if replayed == &retired)
        );
        assert_eq!(
            sdk.journal
                .entry(1)
                .expect("row lookup")
                .expect("row")
                .result,
            Some(retired)
        );
        drop(sdk);
        std::fs::remove_file(path).expect("remove journal");
    }

    #[tokio::test]
    async fn completion_failure_withholds_report_and_recovery_gate() {
        let path = journal_path("completion-loss");
        let _ = std::fs::remove_file(&path);
        PublicationJournal::initialize(&path, b"client").expect("initialize");
        let (_transport, client) = scripted(vec![
            begin(1, 0, vec![]),
            lost("/CompleteEventPublicationRecovery"),
        ]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").expect("open");
        assert!(sdk.recover().await.is_err());
        assert!(!sdk.journal.read_state().expect("state").recovery_complete);
        assert!(sdk.journal_publication(intent()).is_err());
        drop(sdk);
        std::fs::remove_file(path).expect("remove journal");
    }

    #[tokio::test]
    async fn regressed_revision_or_wrong_claim_session_preserves_durable_rows() {
        fn saved_bytes(journal: &PublicationJournal) -> (Vec<u8>, Vec<u8>) {
            let read = journal.database.begin_read().expect("read journal");
            let meta = read.open_table(JOURNAL_META).expect("metadata table");
            let state = meta
                .get(STATE_KEY)
                .expect("state read")
                .expect("state")
                .value()
                .to_vec();
            let entries = read.open_table(JOURNAL_ENTRIES).expect("entries table");
            let row = entries
                .get(1)
                .expect("entry read")
                .expect("entry")
                .value()
                .to_vec();
            (state, row)
        }

        for (name, response_session, response_revision) in [
            ("regressed-positive-revision", 2, 2),
            ("nonadvancing-session", 1, 3),
            ("leaped-session", 3, 3),
        ] {
            let path = journal_path(name);
            let _ = std::fs::remove_file(&path);
            PublicationJournal::initialize(&path, b"client").expect("initialize");
            let journal = PublicationJournal::open(&path, b"client").expect("open");
            journal
                .write(|state, entries| {
                    state.session = 1;
                    state.allocated_through = 1;
                    state.snapshot_revision = 3;
                    state.next_sequence = Some(2);
                    let mut publication = intent();
                    publication.client_id = b"client".to_vec();
                    publication.operation_sequence = 1;
                    publication.session = 1;
                    let encoded = encode_json(&JournalEntry {
                        result_only: false,
                        intent: publication,
                        result: Some(result(1)),
                        abandoned: false,
                    })?;
                    entries
                        .insert(1, encoded.as_slice())
                        .map_err(|error| journal_error(journal.path(), "seed result", error))?;
                    Ok(())
                })
                .expect("seed journal");
            drop(journal);

            let response = api::BeginEventPublicationSessionResponse {
                session: response_session,
                allocated_through: 1,
                snapshot_revision: response_revision,
                outstanding: vec![],
                ..Default::default()
            };
            let (_transport, client) =
                scripted(vec![step("/BeginEventPublicationSession", response)]);
            let sdk = NumberedEventSdk::open(client, &path, b"client").expect("restart");
            sdk.journal
                .update_state(|state| {
                    state.pending_claim = Some(PendingClaim {
                        expected_session: 1,
                        nonce: vec![8; CLAIM_NONCE_BYTES],
                    });
                    Ok(())
                })
                .expect("seed durable claim");
            let before = saved_bytes(&sdk.journal);
            assert!(
                matches!(
                    sdk.begin_recovery().await,
                    Err(NumberedEventSdkError::Protocol(_))
                ),
                "{name}"
            );
            assert_eq!(
                saved_bytes(&sdk.journal),
                before,
                "{name}: durable state or row changed"
            );
            drop(sdk);
            std::fs::remove_file(path).expect("remove journal");
        }
    }

    #[tokio::test]
    async fn equal_revision_cannot_change_the_durable_server_image() {
        let available = result(1);
        let mut retired = available.clone();
        retired.content = api::CommittedContentStatus::Retired.into();
        retired.retirement_reason = Some(api::RetirementReason::Expired.into());
        for (name, frontier, outstanding, saved) in [
            (
                "equal-frontier-advance",
                2,
                vec![available.clone()],
                Some(available.clone()),
            ),
            ("equal-result-omission", 1, vec![], Some(available.clone())),
            (
                "equal-content-retirement",
                1,
                vec![retired],
                Some(available.clone()),
            ),
            ("equal-result-addition", 1, vec![available.clone()], None),
        ] {
            let path = journal_path(name);
            let _ = std::fs::remove_file(&path);
            seed_equal_revision_journal(&path, saved, false);
            let (_transport, client) = scripted(vec![begin_revision(2, frontier, 3, outstanding)]);
            let sdk = NumberedEventSdk::open(client, &path, b"client").expect("restart");
            sdk.journal
                .update_state(|state| {
                    state.pending_claim = Some(PendingClaim {
                        expected_session: 1,
                        nonce: vec![8; CLAIM_NONCE_BYTES],
                    });
                    Ok(())
                })
                .expect("seed durable claim");
            let before = raw_journal_snapshot(&sdk.journal, 1);
            assert!(
                matches!(
                    sdk.begin_recovery().await,
                    Err(NumberedEventSdkError::Protocol(_))
                ),
                "{name}"
            );
            assert_eq!(
                raw_journal_snapshot(&sdk.journal, 1),
                before,
                "{name}: journal bytes changed"
            );
            drop(sdk);
            std::fs::remove_file(path).expect("remove journal");
        }
    }

    #[tokio::test]
    async fn equal_revision_replays_identical_result_and_cleans_legacy_abandoned_row() {
        let path = journal_path("equal-identical");
        let _ = std::fs::remove_file(&path);
        seed_equal_revision_journal(&path, Some(result(1)), false);
        let (_transport, client) =
            scripted(vec![begin_revision(2, 1, 3, vec![result(1)]), complete()]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").expect("restart");
        let report = sdk.recover().await.expect("unchanged snapshot");
        assert!(
            matches!(&report.operations[0].state, RecoveredState::Committed(replayed) if replayed == &result(1))
        );
        assert!(sdk.journal.entry(1).expect("row lookup").is_some());
        drop(sdk);
        std::fs::remove_file(path).expect("remove journal");

        let path = journal_path("equal-legacy-abandoned");
        let _ = std::fs::remove_file(&path);
        seed_equal_revision_journal(&path, None, true);
        let (_transport, client) = scripted(vec![begin_revision(2, 1, 3, vec![]), complete()]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").expect("restart");
        let report = sdk.recover().await.expect("unchanged server image");
        assert!(matches!(
            report.operations[0].state,
            RecoveredState::Retired
        ));
        assert!(sdk.journal.entry(1).expect("row lookup").is_none());
        drop(sdk);
        std::fs::remove_file(path).expect("remove journal");
    }

    fn client_status_step() -> Step {
        step(
            "/GetEventClientStatus",
            api::GetEventClientStatusResponse {
                current_session: Some(4),
                disposition: api::EventClientDisposition::Current.into(),
                ..Default::default()
            },
        )
    }
    #[tokio::test]
    async fn explicit_reconstruction_preserves_receipts_and_never_invents_lost_intents() {
        let path = journal_path("loss-reconstruction");
        let (_, client) = scripted(vec![
            client_status_step(),
            begin(5, 100, vec![result(3), result(99)]),
            complete(),
        ]);
        let (sdk, report) = NumberedEventSdk::reconstruct(client, &path, b"client")
            .await
            .unwrap();
        assert_eq!(
            sdk.journal.read_state().unwrap().version,
            RECONSTRUCTED_JOURNAL_VERSION
        );
        assert_eq!(report.allocated_through, 100);
        assert_eq!(report.operations.len(), 2);
        assert!(
            report
                .operations
                .iter()
                .all(|o| matches!(o.state, RecoveredState::Committed(_)))
        );
        assert!(sdk.journaled_intent(3).unwrap().is_none());
        assert!(sdk.journaled_intent(99).unwrap().is_none());
        assert_eq!(sdk.journal_publication(intent()).unwrap(), 101);
        let before = std::fs::read(&path).unwrap();
        let (_, client) = scripted(vec![client_status_step()]);
        assert!(
            NumberedEventSdk::reconstruct(client, &path, b"client")
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        drop(sdk);
        let (_, client) = scripted(vec![begin(6, 100, vec![result(3), result(99)]), complete()]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").unwrap();
        let report = sdk.recover().await.unwrap();
        assert_eq!(report.operations[2].state, RecoveredState::Pending);
        assert!(sdk.journaled_intent(3).unwrap().is_none());
        drop(sdk);
        std::fs::remove_file(path).unwrap();
    }
    #[tokio::test]
    async fn reconstruction_respects_the_journal_entry_limit_without_partial_receipts() {
        for count in [
            MAX_PUBLICATION_JOURNAL_ENTRIES,
            MAX_PUBLICATION_JOURNAL_ENTRIES + 1,
        ] {
            let path = journal_path("loss-entry-budget");
            let outstanding = (1..=count as u64).map(result).collect::<Vec<_>>();
            let (transport, client) = scripted(vec![
                client_status_step(),
                begin(5, 100, outstanding.clone()),
                complete(),
            ]);
            let reconstructed = NumberedEventSdk::reconstruct(client, &path, b"client").await;
            if count == MAX_PUBLICATION_JOURNAL_ENTRIES {
                let (sdk, report) = reconstructed.unwrap();
                assert_eq!(report.operations.len(), count);
                assert_eq!(journal_image(&sdk.journal).1.len(), count);
                for sequence in 1..=count as u64 {
                    assert!(sdk.journaled_intent(sequence).unwrap().is_none());
                    assert!(sdk.journal.entry(sequence).unwrap().unwrap().result_only);
                }
                assert!(transport.0.lock().unwrap().is_empty());
                drop(sdk);
            } else {
                let error = reconstructed.err().expect("over-limit snapshot is refused");
                assert!(error.to_string().contains("capacity exceeded"));
                assert_eq!(
                    transport.0.lock().unwrap().len(),
                    1,
                    "recovery was not completed"
                );
                let (retry_transport, client) =
                    scripted(vec![begin(5, 100, outstanding), complete()]);
                let sdk = NumberedEventSdk::open(client, &path, b"client").unwrap();
                let state = sdk.journal.read_state().unwrap();
                assert!(state.reconstructing);
                assert!(state.pending_claim.is_some());
                assert!(!state.recovery_complete);
                assert!(journal_image(&sdk.journal).1.is_empty());
                let before = journal_image(&sdk.journal);
                assert!(
                    sdk.recover()
                        .await
                        .unwrap_err()
                        .to_string()
                        .contains("capacity exceeded")
                );
                assert_eq!(journal_image(&sdk.journal), before);
                assert_eq!(retry_transport.0.lock().unwrap().len(), 1);
                drop(sdk);
            }
            std::fs::remove_file(path).unwrap();
        }
    }

    #[tokio::test]
    async fn reconstruction_lost_claim_reply_resumes_from_the_new_journal() {
        let path = journal_path("loss-claim-reply");
        let (_, client) = scripted(vec![
            client_status_step(),
            lost("/BeginEventPublicationSession"),
        ]);
        assert!(
            NumberedEventSdk::reconstruct(client, &path, b"client")
                .await
                .is_err()
        );
        let (_, client) = scripted(vec![
            begin(5, 100, vec![result(3)]),
            lost("/CompleteEventPublicationRecovery"),
        ]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").unwrap();
        assert!(sdk.recover().await.is_err());
        assert!(sdk.journal.entry(3).unwrap().unwrap().result_only);
        assert!(sdk.journal_publication(intent()).is_err());
        drop(sdk);
        let (_, client) = scripted(vec![begin(6, 100, vec![result(3)]), complete()]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").unwrap();
        sdk.recover().await.unwrap();
        assert_eq!(sdk.journal_publication(intent()).unwrap(), 101);
        drop(sdk);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn retired_or_unregistered_identity_does_not_create_a_loss_journal() {
        for (session, disposition) in [
            (Some(4), api::EventClientDisposition::Retired),
            (None, api::EventClientDisposition::Unregistered),
            (Some(0), api::EventClientDisposition::RecoveryRequired),
            (None, api::EventClientDisposition::RecoveryRequired),
            (Some(4), api::EventClientDisposition::Unspecified),
        ] {
            let path = journal_path("loss-refused");
            let (_, client) = scripted(vec![step(
                "/GetEventClientStatus",
                api::GetEventClientStatusResponse {
                    current_session: session,
                    disposition: disposition.into(),
                    ..Default::default()
                },
            )]);
            assert!(
                NumberedEventSdk::reconstruct(client, &path, b"client")
                    .await
                    .is_err()
            );
            assert!(!path.exists());
        }
    }

    fn journal_path(name: &str) -> PathBuf {
        // Resolve the test environment only, not intentional journal symlinks.
        std::env::temp_dir()
            .canonicalize()
            .expect("canonical temporary directory")
            .join(format!(
                "aster-numbered-journal-{name}-{}-{:?}.redb",
                std::process::id(),
                std::thread::current().id()
            ))
    }

    #[test]
    fn journal_parent_sync_survives_directory_rename() {
        let root = journal_path("retained-parent");
        std::fs::create_dir(&root).unwrap();
        let parent = root.join("parent");
        let moved = root.join("moved");
        std::fs::create_dir(&parent).unwrap();
        let path = parent.join("journal.redb");
        PublicationJournal::initialize_with_parent_sync(&path, b"client", |directory| {
            std::fs::rename(&parent, &moved).unwrap();
            sync_journal_parent(directory)
        })
        .unwrap();
        let journal = PublicationJournal::open(moved.join("journal.redb"), b"client").unwrap();
        assert_eq!(journal.read_state().unwrap().next_sequence, Some(1));
        drop(journal);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn journal_updates_and_writer_lock_survive_parent_replacement() {
        let root = journal_path("retained-updates");
        std::fs::create_dir(&root).unwrap();
        let parent = root.join("parent");
        let moved = root.join("moved");
        std::fs::create_dir(&parent).unwrap();
        let path = parent.join("journal.redb");
        PublicationJournal::initialize(&path, b"client").unwrap();
        let journal = PublicationJournal::open(&path, b"client").unwrap();
        std::fs::rename(&parent, &moved).unwrap();
        std::fs::create_dir(&parent).unwrap();
        PublicationJournal::initialize(&path, b"replacement").unwrap();
        let replacement = std::fs::read(&path).unwrap();
        journal
            .update_state(|state| {
                state.session = 17;
                Ok(())
            })
            .unwrap();
        let retained = moved.join("journal.redb");
        assert!(PublicationJournal::open(&retained, b"client").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), replacement);
        drop(journal);
        assert!(PublicationJournal::open(&retained, b"replacement").is_err());
        let reopened = PublicationJournal::open(&retained, b"client").unwrap();
        assert_eq!(reopened.read_state().unwrap().session, 17);
        drop(reopened);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn journal_initialization_syncs_parent_after_writing_state() {
        let path = journal_path("parent-sync");
        let _ = std::fs::remove_file(&path);
        let mut synced = false;
        PublicationJournal::initialize_with_parent_sync(&path, b"client", |created| {
            // The callback receives the retained directory, not a pathname.
            // Inspect a separate copy while initialization still holds its
            // writer lock: the initial transaction must already be committed.
            let snapshot = journal_path("parent-sync-snapshot");
            std::fs::copy(&path, &snapshot).unwrap();
            let journal = PublicationJournal::open(&snapshot, b"client").unwrap();
            assert_eq!(journal.read_state().unwrap().next_sequence, Some(1));
            drop(journal);
            std::fs::remove_file(snapshot).unwrap();
            sync_journal_parent(created)?;
            synced = true;
            Ok(())
        })
        .unwrap();
        assert!(synced);
        let journal = PublicationJournal::open(&path, b"client").unwrap();
        assert_eq!(journal.read_state().unwrap().next_sequence, Some(1));
        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn reconstruction_initialization_failure_before_first_claim_is_recoverable() {
        let path = journal_path("reconstruction-before-claim");
        // Fail after the initial durable commit, before any claim or reopen.
        let error = PublicationJournal::initialize_state_with_parent_sync(
            &path,
            b"client",
            Some(4),
            |directory| {
                sync_journal_parent(directory)?;
                Err(NumberedEventSdkError::Journal(
                    "injected interruption".into(),
                ))
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("injected interruption"));
        assert!(PublicationJournal::initialize(&path, b"client").is_err());
        let journal = PublicationJournal::open(&path, b"client").unwrap();
        let state = journal.read_state().unwrap();
        assert_eq!(state.version, RECONSTRUCTED_JOURNAL_VERSION);
        assert_eq!(state.session, 4);
        assert!(state.reconstructing);
        assert!(state.pending_claim.is_none());
        drop(journal);
        let (_, client) = scripted(vec![begin(5, 100, vec![result(3)]), complete()]);
        let sdk = NumberedEventSdk::open(client, &path, b"client").unwrap();
        let report = sdk.recover().await.unwrap();
        assert_eq!(report.allocated_through, 100);
        assert_eq!(report.operations.len(), 1);
        assert!(sdk.journal.entry(3).unwrap().unwrap().result_only);
        assert!(!sdk.journal.read_state().unwrap().reconstructing);
        drop(sdk);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn journal_initialization_propagates_parent_sync_failure_and_retains_state() {
        let path = journal_path("parent-sync-failure");
        let _ = std::fs::remove_file(&path);
        let error = PublicationJournal::initialize_with_parent_sync(&path, b"client", |_| {
            Err(NumberedEventSdkError::Journal(
                "sync parent directory: injected I/O failure".into(),
            ))
        })
        .unwrap_err();
        assert!(error.to_string().contains("sync parent directory"));
        assert!(PublicationJournal::initialize(&path, b"client").is_err());
        let journal = PublicationJournal::open(&path, b"client").unwrap();
        assert_eq!(journal.read_state().unwrap().next_sequence, Some(1));
        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn journal_initialization_syncs_current_directory_for_bare_filename() {
        let path = PathBuf::from(journal_path("relative-parent").file_name().unwrap());
        let _ = std::fs::remove_file(&path);
        PublicationJournal::initialize(&path, b"client").unwrap();
        let journal = PublicationJournal::open(&path, b"client").unwrap();
        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn missing_wrong_identity_and_second_writer_fail_closed() {
        let path = journal_path("exclusive");
        let _ = std::fs::remove_file(&path);
        assert!(PublicationJournal::open(&path, b"client-a").is_err());
        PublicationJournal::initialize(&path, b"client-a").expect("initialize");
        assert!(PublicationJournal::open(&path, b"client-b").is_err());
        let first = PublicationJournal::open(&path, b"client-a").expect("first writer");
        assert!(PublicationJournal::open(&path, b"client-a").is_err());
        drop(first);
        std::fs::remove_file(path).expect("remove journal");
    }

    #[test]
    fn malformed_journal_does_not_get_recreated() {
        let path = journal_path("corrupt");
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, b"not a redb database").expect("write corrupt journal");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(PublicationJournal::open(&path, b"client-a").is_err());
        assert_eq!(
            std::fs::read(&path).expect("read corrupt journal"),
            b"not a redb database"
        );
        std::fs::remove_file(path).expect("remove journal");
    }
    #[test]
    #[cfg(unix)]
    fn journal_creation_is_private_and_reopenable_regardless_of_umask() {
        use std::os::unix::fs::PermissionsExt as _;
        const CHILD: &str = "ASTER_TEST_JOURNAL_UMASK_CHILD";
        let Some(mask) = std::env::var_os(CHILD) else {
            for mask in [0o000, 0o777] {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "sdk::tests::journal_creation_is_private_and_reopenable_regardless_of_umask",
                        "--test-threads=1",
                    ])
                    .env(CHILD, mask.to_string())
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "umask {mask:03o}: {}\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            return;
        };
        // Only this regression runs in each child; do not change the parallel
        // parent harness's process-wide umask.
        let mask = mask.to_str().unwrap().parse().unwrap();
        rustix::process::umask(rustix::fs::Mode::from_bits_truncate(mask));
        let path = journal_path("private-mode");
        PublicationJournal::initialize(&path, b"client").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(PublicationJournal::open(&path, b"client").unwrap());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn insecure_and_symlink_journals_are_rejected_without_modification() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let path = journal_path("insecure-mode");
        PublicationJournal::initialize(&path, b"client").unwrap();
        let before = std::fs::read(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(PublicationJournal::open(&path, b"client").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = path.with_extension("symlink");
        symlink(&path, &link).unwrap();
        assert!(PublicationJournal::open(&link, b"client").is_err());
        assert!(PublicationJournal::initialize(&link, b"client").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        std::fs::remove_file(link).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn empty_existing_journal_is_not_initialized_on_open() {
        let path = journal_path("empty-existing");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        drop(file);
        assert!(PublicationJournal::open(&path, b"client").is_err());
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        std::fs::remove_file(path).unwrap();
    }
}
