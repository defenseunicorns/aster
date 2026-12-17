use std::{collections::BTreeMap, future::Future, sync::Arc, time::Duration};

use aster_node::application::{
    BlobNetworkProgressInspection, BlobPublicationInspectionRequest, BlobPublicationPhase,
    BlobStreamPublicationId, BlobTransferAttemptEndReason, CommittedEventContent, EventClientId,
    EventId, EventOperationSequence, EventPublicationSession, EventPublishOptions, EventQuery,
    NumberedEventPublishRequest, Priority, Scope, SelectedBlobHandle, SelectedEventHandle, Topic,
};
use aster_redb_store::MAX_EVENT_PAGE;
use tokio::{
    sync::{Mutex, Semaphore, TryAcquireError, oneshot, watch},
    task::JoinHandle,
    time::{Instant, MissedTickBehavior},
};

use crate::config::BlobProgressConfig;

const PROTOCOL_VERSION: u8 = 1;
const REQUEST_TYPE: u8 = 1;
const REPORT_TYPE: u8 = 2;
const REQUEST_HEADER_LEN: usize = 40;
const MIN_REQUEST_LEN: usize = 41;
const MAX_REQUEST_LEN: usize = 168;
const REPORT_LEN: usize = 5;
const PROGRESS_CLIENT_ID: &[u8] = b"aster.blob-progress.v1";

pub(crate) const DEFAULT_INTERVAL_MS: u32 = 1_000;
pub(crate) const MIN_INTERVAL_MS: u32 = 100;
pub(crate) const MAX_INTERVAL_MS: u32 = 60_000;
pub(crate) const MIN_LEASE_MS: u64 = 100;
pub(crate) const DEFAULT_MAXIMUM_LEASE_MS: u64 = 86_400_000;
pub(crate) const MAX_LEASE_MS: u64 = 86_400_000;
pub(crate) const DEFAULT_MAXIMUM_ACTIVE_REQUESTS: usize = 128;
pub(crate) const MAXIMUM_ACTIVE_REQUESTS: usize = DEFAULT_MAXIMUM_ACTIVE_REQUESTS;
pub(crate) const PROGRESS_TOPIC: &str = "aster.blob-progress.v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ProgressMessage {
    Request(ProgressRequest),
    Report(ProgressReport),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ProgressRequest {
    pub(crate) interval_ms: u32,
    pub(crate) publication_id: BlobStreamPublicationId,
    pub(crate) topic: Topic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProgressReport {
    pub(crate) percent: u8,
    pub(crate) state: ProgressState,
    pub(crate) reason: Option<ProgressReason>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProgressState {
    Active,
    Complete,
    AttemptEnded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProgressReason {
    Framing,
    Authentication,
    Transport,
    Protocol,
    Verification,
    Durability,
    Lifecycle,
    Settlement,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProgressCodecError;

pub(crate) fn request_logical_key(publication_id: BlobStreamPublicationId) -> Vec<u8> {
    publication_id.as_bytes().to_vec()
}

pub(crate) fn report_logical_key(request_id: EventId) -> Vec<u8> {
    request_id.as_bytes().to_vec()
}

pub(crate) fn encode_progress_request(
    interval_ms: u32,
    publication_id: BlobStreamPublicationId,
    topic: &Topic,
) -> Result<Vec<u8>, ProgressCodecError> {
    validate_interval(interval_ms)?;
    let topic_bytes = topic.as_str().as_bytes();
    let topic_len = u16::try_from(topic_bytes.len()).map_err(|_| ProgressCodecError)?;
    let mut payload = Vec::with_capacity(REQUEST_HEADER_LEN + topic_bytes.len());
    payload.extend_from_slice(&[PROTOCOL_VERSION, REQUEST_TYPE]);
    payload.extend_from_slice(&interval_ms.to_be_bytes());
    payload.extend_from_slice(publication_id.as_bytes());
    payload.extend_from_slice(&topic_len.to_be_bytes());
    payload.extend_from_slice(topic_bytes);
    Ok(payload)
}

pub(crate) fn encode_progress_report(
    report: ProgressReport,
) -> Result<[u8; REPORT_LEN], ProgressCodecError> {
    validate_report(report)?;
    Ok([
        PROTOCOL_VERSION,
        REPORT_TYPE,
        report.percent,
        report.state.code(),
        report.reason.map_or(0, ProgressReason::code),
    ])
}

pub(crate) fn decode_progress_message(
    payload: &[u8],
) -> Result<ProgressMessage, ProgressCodecError> {
    if payload.first() != Some(&PROTOCOL_VERSION) {
        return Err(ProgressCodecError);
    }
    match payload.get(1).copied() {
        Some(REQUEST_TYPE) if (MIN_REQUEST_LEN..=MAX_REQUEST_LEN).contains(&payload.len()) => {
            let interval_ms =
                u32::from_be_bytes(payload[2..6].try_into().map_err(|_| ProgressCodecError)?);
            validate_interval(interval_ms)?;
            let publication_id = BlobStreamPublicationId::from_bytes(
                payload[6..38].try_into().map_err(|_| ProgressCodecError)?,
            )
            .map_err(|_| ProgressCodecError)?;
            let topic_len = usize::from(u16::from_be_bytes(
                payload[38..40].try_into().map_err(|_| ProgressCodecError)?,
            ));
            if payload.len() != REQUEST_HEADER_LEN + topic_len {
                return Err(ProgressCodecError);
            }
            let topic = std::str::from_utf8(&payload[REQUEST_HEADER_LEN..])
                .map_err(|_| ProgressCodecError)
                .and_then(|topic| Topic::new(topic).map_err(|_| ProgressCodecError))?;
            Ok(ProgressMessage::Request(ProgressRequest {
                interval_ms,
                publication_id,
                topic,
            }))
        }
        Some(REPORT_TYPE) if payload.len() == REPORT_LEN => {
            let report = ProgressReport {
                percent: payload[2],
                state: ProgressState::from_code(payload[3])?,
                reason: ProgressReason::from_code(payload[4])?,
            };
            validate_report(report)?;
            Ok(ProgressMessage::Report(report))
        }
        _ => Err(ProgressCodecError),
    }
}

fn validate_interval(interval_ms: u32) -> Result<(), ProgressCodecError> {
    (MIN_INTERVAL_MS..=MAX_INTERVAL_MS)
        .contains(&interval_ms)
        .then_some(())
        .ok_or(ProgressCodecError)
}

fn validate_report(report: ProgressReport) -> Result<(), ProgressCodecError> {
    let valid = match report.state {
        ProgressState::Active => report.percent < 100 && report.reason.is_none(),
        ProgressState::Complete => report.percent == 100 && report.reason.is_none(),
        ProgressState::AttemptEnded => report.percent < 100 && report.reason.is_some(),
    };
    valid.then_some(()).ok_or(ProgressCodecError)
}

impl ProgressState {
    const fn code(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Complete => 2,
            Self::AttemptEnded => 3,
        }
    }

    fn from_code(value: u8) -> Result<Self, ProgressCodecError> {
        match value {
            1 => Ok(Self::Active),
            2 => Ok(Self::Complete),
            3 => Ok(Self::AttemptEnded),
            _ => Err(ProgressCodecError),
        }
    }
}

impl ProgressReason {
    const fn code(self) -> u8 {
        match self {
            Self::Framing => 1,
            Self::Authentication => 2,
            Self::Transport => 3,
            Self::Protocol => 4,
            Self::Verification => 5,
            Self::Durability => 6,
            Self::Lifecycle => 7,
            Self::Settlement => 8,
        }
    }

    fn from_code(value: u8) -> Result<Option<Self>, ProgressCodecError> {
        match value {
            0 => Ok(None),
            1 => Ok(Some(Self::Framing)),
            2 => Ok(Some(Self::Authentication)),
            3 => Ok(Some(Self::Transport)),
            4 => Ok(Some(Self::Protocol)),
            5 => Ok(Some(Self::Verification)),
            6 => Ok(Some(Self::Durability)),
            7 => Ok(Some(Self::Lifecycle)),
            8 => Ok(Some(Self::Settlement)),
            _ => Err(ProgressCodecError),
        }
    }
}

fn report_for_inspection(inspection: BlobNetworkProgressInspection) -> ProgressReport {
    if inspection.publication.phase == BlobPublicationPhase::Available {
        return ProgressReport {
            percent: 100,
            state: ProgressState::Complete,
            reason: None,
        };
    }
    let total = inspection.publication.plaintext_total_bytes;
    let durable = inspection.publication.durable_plaintext_bytes.min(total);
    let percent = if total == 0 {
        0
    } else {
        ((u128::from(durable) * 100) / u128::from(total)).min(99) as u8
    };
    let reason = inspection.attempt_ended_reason.map(progress_reason);
    ProgressReport {
        percent,
        state: if reason.is_some() {
            ProgressState::AttemptEnded
        } else {
            ProgressState::Active
        },
        reason,
    }
}

const fn progress_reason(reason: BlobTransferAttemptEndReason) -> ProgressReason {
    match reason {
        BlobTransferAttemptEndReason::Framing => ProgressReason::Framing,
        BlobTransferAttemptEndReason::Authentication => ProgressReason::Authentication,
        BlobTransferAttemptEndReason::Transport => ProgressReason::Transport,
        BlobTransferAttemptEndReason::Protocol => ProgressReason::Protocol,
        BlobTransferAttemptEndReason::Verification => ProgressReason::Verification,
        BlobTransferAttemptEndReason::Durability => ProgressReason::Durability,
        BlobTransferAttemptEndReason::Lifecycle => ProgressReason::Lifecycle,
        BlobTransferAttemptEndReason::Settlement => ProgressReason::Settlement,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ReporterView {
    pub(crate) identity: [u8; 32],
    pub(crate) percent: u8,
    pub(crate) state: ProgressState,
    pub(crate) reason: Option<ProgressReason>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReporterEntry {
    identity: [u8; 32],
    sequence: u64,
    report: ProgressReport,
    deadline: Instant,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ReporterCollection {
    capacity: usize,
    entries: Vec<ReporterEntry>,
    saturated_until: Option<Instant>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ReporterSummary {
    pub(crate) reporters: Vec<ReporterView>,
    pub(crate) saturated: bool,
    pub(crate) has_more: bool,
}

impl ReporterCollection {
    pub(crate) const fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Vec::new(),
            saturated_until: None,
        }
    }

    pub(crate) fn apply(
        &mut self,
        identity: [u8; 32],
        sequence: u64,
        report: ProgressReport,
        deadline: Instant,
    ) -> bool {
        if sequence == 0 || validate_report(report).is_err() {
            return false;
        }
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.identity == identity)
        {
            if sequence <= entry.sequence
                || entry.report.state == ProgressState::Complete
                || report.percent < entry.report.percent
                || report == entry.report
            {
                return false;
            }
            entry.sequence = sequence;
            entry.report = report;
            entry.deadline = deadline;
            return true;
        }
        if self.entries.len() >= self.capacity {
            self.saturated_until = Some(
                self.saturated_until
                    .map_or(deadline, |current| current.max(deadline)),
            );
            return false;
        }
        self.entries.push(ReporterEntry {
            identity,
            sequence,
            report,
            deadline,
        });
        true
    }

    #[cfg(test)]
    pub(crate) fn view(&mut self, now: Instant) -> Vec<ReporterView> {
        self.summary(now).reporters
    }

    #[cfg(test)]
    pub(crate) fn is_saturated(&mut self, now: Instant) -> bool {
        self.remove_expired(now);
        self.saturated_until.is_some()
    }

    fn summary(&mut self, now: Instant) -> ReporterSummary {
        self.remove_expired(now);
        let reporters = self
            .entries
            .iter()
            .map(|entry| ReporterView {
                identity: entry.identity,
                percent: entry.report.percent,
                state: entry.report.state,
                reason: entry.report.reason,
            })
            .collect();
        ReporterSummary {
            reporters,
            saturated: self.saturated_until.is_some(),
            has_more: false,
        }
    }

    fn remove_expired(&mut self, now: Instant) {
        self.entries.retain(|entry| entry.deadline > now);
        if self.saturated_until.is_some_and(|deadline| deadline <= now) {
            self.saturated_until = None;
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PublicationSelector {
    publication_id: BlobStreamPublicationId,
    topic: Topic,
    scope: Scope,
}

impl PublicationSelector {
    fn request(&self) -> BlobPublicationInspectionRequest {
        BlobPublicationInspectionRequest {
            publication_id: self.publication_id,
            topic: self.topic.clone(),
            scope: self.scope.clone(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct BlobProgressHandle {
    core: Arc<ProgressCore>,
}

pub(crate) struct RunningBlobProgress {
    handle: BlobProgressHandle,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BlobProgressUnavailable;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProgressRequestError {
    WrongSourceAgent,
    Busy,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProgressRequestAcceptance {
    pub(crate) effective_ttl_ms: u64,
}

struct ProgressCore {
    events: SelectedEventHandle,
    blobs: SelectedBlobHandle,
    topic: Topic,
    config: BlobProgressConfig,
    writer: Mutex<Option<EventWriter>>,
    request_permit: Arc<Semaphore>,
    request_tasks: Mutex<Vec<JoinHandle<()>>>,
    state: Mutex<RuntimeState>,
}

#[derive(Default)]
struct RuntimeState {
    event_cursor: Option<u64>,
    events_pending: bool,
    receiver_requests: Vec<ReceiverRequest>,
    source_folds: Vec<SourceFold>,
    next_receiver: usize,
}

struct ReceiverRequest {
    source: [u8; 32],
    source_confirmed: bool,
    selector: PublicationSelector,
    request_id: EventId,
    sequence: u64,
    deadline: Instant,
    interval: Duration,
    next_due: Instant,
    last_report: Option<ProgressReport>,
}

struct SourceFold {
    selector: PublicationSelector,
    request_id: EventId,
    request_ttl_ms: u64,
    deadline: Instant,
    reporters: ReporterCollection,
}

#[derive(Clone, Copy)]
struct PublishedEvent {
    id: EventId,
    acceptance_marker: u64,
    ttl_ms: u64,
}

struct EventWriter {
    client: EventClientId,
    session: EventPublicationSession,
    next_sequence: u64,
}

impl EventWriter {
    async fn open(events: &SelectedEventHandle) -> Result<Self, BlobProgressUnavailable> {
        let client =
            EventClientId::new(PROGRESS_CLIENT_ID.to_vec()).map_err(|_| BlobProgressUnavailable)?;
        let status = events
            .client_status(client.clone(), None)
            .await
            .map_err(|_| BlobProgressUnavailable)?;
        let expected_session = status
            .current_session
            .map_or(0, EventPublicationSession::get);
        let mut claim_nonce = [0; 32];
        getrandom::fill(&mut claim_nonce).map_err(|_| BlobProgressUnavailable)?;
        let recovery = events
            .begin_publication_session(client.clone(), expected_session, claim_nonce.to_vec())
            .await
            .map_err(|_| BlobProgressUnavailable)?;
        events
            .complete_publication_recovery(
                client.clone(),
                recovery.session,
                recovery.snapshot_revision,
            )
            .await
            .map_err(|_| BlobProgressUnavailable)?;
        for result in recovery.outstanding {
            events
                .acknowledge_publication_result(client.clone(), recovery.session, result.sequence)
                .await
                .map_err(|_| BlobProgressUnavailable)?;
        }
        Ok(Self {
            client,
            session: recovery.session,
            next_sequence: recovery
                .allocated_through
                .checked_add(1)
                .ok_or(BlobProgressUnavailable)?,
        })
    }

    async fn publish(
        &mut self,
        events: &SelectedEventHandle,
        topic: Topic,
        scope: Scope,
        logical_key: Vec<u8>,
        payload: Vec<u8>,
        ttl_ms: u64,
    ) -> Result<PublishedEvent, BlobProgressUnavailable> {
        let sequence =
            EventOperationSequence::new(self.next_sequence).map_err(|_| BlobProgressUnavailable)?;
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(BlobProgressUnavailable)?;
        let outcome = events
            .publish_numbered(
                NumberedEventPublishRequest {
                    client_id: self.client.clone(),
                    session: self.session,
                    sequence,
                    predecessor: None,
                    topic,
                    scope,
                    priority: Priority::Routine,
                    logical_key,
                    payload,
                    tombstone: false,
                },
                EventPublishOptions::finite_ttl_ms(ttl_ms).map_err(|_| BlobProgressUnavailable)?,
            )
            .await
            .map_err(|_| BlobProgressUnavailable)?;
        if !matches!(outcome.result.content, CommittedEventContent::Available) {
            return Err(BlobProgressUnavailable);
        }
        events
            .acknowledge_publication_result(self.client.clone(), self.session, sequence)
            .await
            .map_err(|_| BlobProgressUnavailable)?;
        Ok(PublishedEvent {
            id: EventId::from_bytes(*outcome.result.receipt.semantic_id.as_bytes()),
            acceptance_marker: outcome.result.receipt.acceptance_marker,
            ttl_ms,
        })
    }
}

impl BlobProgressHandle {
    pub(crate) fn identity(&self) -> [u8; 32] {
        self.core.events.identity()
    }

    pub(crate) async fn request(
        &self,
        publication_id: BlobStreamPublicationId,
        topic: Topic,
        scope: Scope,
        interval_ms: u32,
        ttl_ms: Option<u64>,
    ) -> Result<ProgressRequestAcceptance, ProgressRequestError> {
        let handle = self.clone();
        finish_progress_request(
            &self.core.request_permit,
            &self.core.request_tasks,
            async move {
                handle
                    .request_inner(publication_id, topic, scope, interval_ms, ttl_ms)
                    .await
            },
        )
        .await
    }

    async fn request_inner(
        &self,
        publication_id: BlobStreamPublicationId,
        topic: Topic,
        scope: Scope,
        interval_ms: u32,
        ttl_ms: Option<u64>,
    ) -> Result<ProgressRequestAcceptance, ProgressRequestError> {
        let interval_ms = if interval_ms == 0 {
            self.core.config.default_request_interval_ms()
        } else {
            interval_ms
        };
        validate_interval(interval_ms).map_err(|_| ProgressRequestError::Unavailable)?;
        let selector = PublicationSelector {
            publication_id,
            topic,
            scope,
        };
        let inspection = self
            .core
            .blobs
            .inspect_network_progress(selector.request(), self.identity())
            .await
            .map_err(|_| ProgressRequestError::Unavailable)?
            .ok_or(ProgressRequestError::WrongSourceAgent)?;
        if matches!(
            inspection.publication.phase,
            BlobPublicationPhase::Missing | BlobPublicationPhase::ExpiredOrRetired
        ) {
            return Err(ProgressRequestError::Unavailable);
        }
        let effective_ttl_ms = effective_request_life(
            ttl_ms,
            inspection.remaining_life_ms,
            self.core.config.maximum_lease_ms(),
        )
        .ok_or(ProgressRequestError::Unavailable)?;
        let deadline = Instant::now() + Duration::from_millis(effective_ttl_ms);
        let payload = encode_progress_request(interval_ms, publication_id, &selector.topic)
            .map_err(|_| ProgressRequestError::Unavailable)?;
        let published = publish_source_fold(
            &self.core.state,
            self.core.config.maximum_active_requests(),
            selector.clone(),
            deadline,
            || {
                self.core.publish_until(
                    selector.scope.clone(),
                    request_logical_key(publication_id),
                    payload,
                    deadline,
                )
            },
        )
        .await
        .map_err(|_| ProgressRequestError::Unavailable)?;
        Ok(ProgressRequestAcceptance {
            effective_ttl_ms: published.ttl_ms,
        })
    }

    pub(crate) async fn summary(
        &self,
        publication_id: BlobStreamPublicationId,
        topic: Topic,
        scope: Scope,
    ) -> ReporterSummary {
        let selector = PublicationSelector {
            publication_id,
            topic,
            scope,
        };
        let now = Instant::now();
        let mut state = self.core.state.lock().await;
        state.source_summary(&selector, now)
    }
}

async fn finish_progress_request<T, F>(
    request_permit: &Arc<Semaphore>,
    request_tasks: &Mutex<Vec<JoinHandle<()>>>,
    work: F,
) -> Result<T, ProgressRequestError>
where
    T: Send + 'static,
    F: Future<Output = Result<T, ProgressRequestError>> + Send + 'static,
{
    let permit = Arc::clone(request_permit)
        .try_acquire_owned()
        .map_err(|error| match error {
            TryAcquireError::NoPermits => ProgressRequestError::Busy,
            TryAcquireError::Closed => ProgressRequestError::Unavailable,
        })?;
    let (result_send, result_receive) = oneshot::channel();
    let mut tasks = request_tasks.lock().await;
    if request_permit.is_closed() {
        return Err(ProgressRequestError::Unavailable);
    }
    tasks.retain(|task| !task.is_finished());
    tasks.push(tokio::spawn(async move {
        let _permit = permit;
        let _ = result_send.send(work.await);
    }));
    drop(tasks);
    result_receive
        .await
        .unwrap_or(Err(ProgressRequestError::Unavailable))
}

async fn publish_source_fold<F, Fut>(
    state: &Mutex<RuntimeState>,
    capacity: usize,
    selector: PublicationSelector,
    deadline: Instant,
    publish: F,
) -> Result<PublishedEvent, BlobProgressUnavailable>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<PublishedEvent, BlobProgressUnavailable>>,
{
    {
        let mut state = state.lock().await;
        state.remove_expired(Instant::now());
        let existing = state
            .source_folds
            .iter()
            .any(|fold| fold.selector == selector);
        if !existing && state.source_folds.len() >= capacity {
            return Err(BlobProgressUnavailable);
        }
    }
    let published = publish().await?;
    let fold = SourceFold {
        selector,
        request_id: published.id,
        request_ttl_ms: published.ttl_ms,
        deadline,
        reporters: ReporterCollection::new(MAX_EVENT_PAGE),
    };
    let mut state = state.lock().await;
    state.remove_expired(Instant::now());
    state.event_cursor = Some(
        state
            .event_cursor
            .map_or(published.acceptance_marker, |cursor| {
                cursor.min(published.acceptance_marker)
            }),
    );
    let existing = state
        .source_folds
        .iter()
        .position(|current| current.selector == fold.selector);
    if let Some(index) = existing {
        state.source_folds[index] = fold;
    } else {
        state.source_folds.push(fold);
    }
    Ok(published)
}

impl RunningBlobProgress {
    pub(crate) fn handle(&self) -> BlobProgressHandle {
        self.handle.clone()
    }

    pub(crate) async fn shutdown(self) {
        self.handle.core.request_permit.close();
        let _ = self.stop.send(true);
        let _ = self.task.await;
        let tasks = std::mem::take(&mut *self.handle.core.request_tasks.lock().await);
        for task in tasks {
            let _ = task.await;
        }
    }
}

pub(crate) fn spawn_progress(
    events: SelectedEventHandle,
    blobs: SelectedBlobHandle,
    config: BlobProgressConfig,
) -> RunningBlobProgress {
    let core = Arc::new(ProgressCore {
        topic: Topic::new(PROGRESS_TOPIC).expect("static progress topic"),
        events,
        blobs,
        config,
        writer: Mutex::new(None),
        request_permit: Arc::new(Semaphore::new(1)),
        request_tasks: Mutex::new(Vec::new()),
        state: Mutex::new(RuntimeState::default()),
    });
    let handle = BlobProgressHandle {
        core: Arc::clone(&core),
    };
    let (stop, mut stopped) = watch::channel(false);
    let task = tokio::spawn(async move {
        let mut ticks = tokio::time::interval(Duration::from_millis(u64::from(
            core.config.minimum_report_interval_ms(),
        )));
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticks.tick() => core.receiver_tick().await,
                changed = stopped.changed() => {
                    if changed.is_err() || *stopped.borrow() {
                        break;
                    }
                }
            }
        }
    });
    RunningBlobProgress { handle, stop, task }
}

impl ProgressCore {
    async fn publish_until(
        &self,
        scope: Scope,
        logical_key: Vec<u8>,
        payload: Vec<u8>,
        deadline: Instant,
    ) -> Result<PublishedEvent, BlobProgressUnavailable> {
        let mut writer = self.writer.lock().await;
        if writer.is_none() {
            *writer = Some(EventWriter::open(&self.events).await?);
        }
        let ttl_ms = remaining_ms(deadline, Instant::now())
            .filter(|ttl_ms| *ttl_ms >= MIN_LEASE_MS)
            .ok_or(BlobProgressUnavailable)?;
        let result = writer
            .as_mut()
            .expect("writer opened")
            .publish(
                &self.events,
                self.topic.clone(),
                scope,
                logical_key,
                payload,
                ttl_ms,
            )
            .await;
        if result.is_err() {
            *writer = None;
        }
        result
    }

    async fn receiver_tick(&self) {
        if !self.event_cursor_ready().await {
            return;
        }
        self.read_event_page().await;
        self.report_one_due_request().await;
    }

    async fn event_cursor_ready(&self) -> bool {
        if self.state.lock().await.event_cursor.is_some() {
            return true;
        }
        let Ok(page) = self
            .events
            .query(EventQuery {
                topic: Some(self.topic.clone()),
                before_acceptance_marker: Some(0),
                limit: 1,
                ..EventQuery::default()
            })
            .await
        else {
            return false;
        };
        let mut state = self.state.lock().await;
        state
            .event_cursor
            .get_or_insert(page.acceptance_frontier.saturating_sub(1));
        false
    }

    async fn read_event_page(&self) {
        let cursor = match self.state.lock().await.event_cursor {
            Some(cursor) => cursor,
            None => return,
        };
        let Ok(page) = self
            .events
            .query(EventQuery {
                topic: Some(self.topic.clone()),
                after_acceptance_marker: cursor,
                limit: MAX_EVENT_PAGE,
                ..EventQuery::default()
            })
            .await
        else {
            return;
        };
        {
            let mut state = self.state.lock().await;
            state.event_cursor = Some(cursor.max(page.scanned_through));
            state.events_pending = page.has_more;
        }
        for event in page.items {
            if event.publisher == self.events.identity()
                || event.priority != Priority::Routine
                || event.tombstone
                || event.topic != self.topic
                || !valid_event_life(&event, self.config.maximum_lease_ms())
            {
                continue;
            }
            match decode_progress_message(&event.payload) {
                Ok(ProgressMessage::Request(request)) => {
                    if event.logical_key != request_logical_key(request.publication_id) {
                        continue;
                    }
                    let Some(remaining_life_ms) = event.remaining_life_ms else {
                        continue;
                    };
                    let selector = PublicationSelector {
                        publication_id: request.publication_id,
                        topic: request.topic,
                        scope: event.scope,
                    };
                    // The request can arrive before the Blob. Keep it until its deadline.
                    let interval = Duration::from_millis(u64::from(
                        request
                            .interval_ms
                            .max(self.config.minimum_report_interval_ms()),
                    ));
                    let now = Instant::now();
                    let active = ReceiverRequest {
                        source: event.publisher,
                        source_confirmed: false,
                        selector,
                        request_id: event.id,
                        sequence: event.event_sequence,
                        deadline: now + Duration::from_millis(remaining_life_ms),
                        interval,
                        next_due: now,
                        last_report: None,
                    };
                    self.state.lock().await.accept_receiver_request(
                        active,
                        self.config.maximum_active_requests(),
                        now,
                    );
                }
                Ok(ProgressMessage::Report(report)) => {
                    let (Some(ttl_ms), Some(remaining_life_ms)) =
                        (event.ttl_ms, event.remaining_life_ms)
                    else {
                        continue;
                    };
                    let now = Instant::now();
                    let mut state = self.state.lock().await;
                    state.remove_expired(now);
                    let Some(fold) = state.source_folds.iter_mut().find(|fold| {
                        fold.request_id.as_bytes() == event.logical_key.as_slice()
                            && fold.selector.scope == event.scope
                    }) else {
                        continue;
                    };
                    if ttl_ms > fold.request_ttl_ms {
                        continue;
                    }
                    let deadline =
                        (now + Duration::from_millis(remaining_life_ms)).min(fold.deadline);
                    fold.reporters
                        .apply(event.publisher, event.event_sequence, report, deadline);
                }
                Err(_) => {}
            }
        }
    }

    async fn report_one_due_request(&self) {
        let now = Instant::now();
        let candidate = {
            let mut state = self.state.lock().await;
            state.remove_expired(now);
            let count = state.receiver_requests.len();
            if count == 0 {
                return;
            }
            let start = state.next_receiver % count;
            let due = (0..count)
                .map(|offset| (start + offset) % count)
                .find(|index| state.receiver_requests[*index].next_due <= now);
            let Some(index) = due else {
                return;
            };
            state.next_receiver = (index + 1) % count;
            let active = &mut state.receiver_requests[index];
            active.next_due = now + active.interval;
            (
                active.source,
                active.selector.clone(),
                active.request_id,
                active.deadline,
                active.last_report,
            )
        };
        let (source, selector, request_id, deadline, last_report) = candidate;
        let Ok(Some(inspection)) = self
            .blobs
            .inspect_network_progress(selector.request(), source)
            .await
        else {
            return;
        };
        {
            let mut state = self.state.lock().await;
            let Some(active) = state
                .receiver_requests
                .iter_mut()
                .find(|active| active.request_id == request_id)
            else {
                return;
            };
            active.source_confirmed = true;
        }
        let report = report_for_inspection(inspection);
        if last_report == Some(report) {
            return;
        }
        let mut report_deadline = deadline;
        if let Some(blob_life) = inspection.remaining_life_ms {
            report_deadline =
                report_deadline.min(Instant::now() + Duration::from_millis(blob_life));
        }
        report_deadline = report_deadline
            .min(Instant::now() + Duration::from_millis(self.config.maximum_lease_ms()));
        let Ok(payload) = encode_progress_report(report) else {
            return;
        };
        if self
            .publish_until(
                selector.scope.clone(),
                report_logical_key(request_id),
                payload.to_vec(),
                report_deadline,
            )
            .await
            .is_err()
        {
            return;
        }
        let mut state = self.state.lock().await;
        let Some(index) = state
            .receiver_requests
            .iter()
            .position(|active| active.request_id == request_id)
        else {
            return;
        };
        if report.state == ProgressState::Complete {
            state.receiver_requests.remove(index);
            state.next_receiver = state
                .next_receiver
                .min(state.receiver_requests.len().saturating_sub(1));
        } else {
            state.receiver_requests[index].last_report = Some(report);
        }
    }
}

impl RuntimeState {
    fn source_summary(&mut self, selector: &PublicationSelector, now: Instant) -> ReporterSummary {
        self.remove_expired(now);
        let Some(fold) = self
            .source_folds
            .iter_mut()
            .find(|fold| &fold.selector == selector)
        else {
            return ReporterSummary {
                reporters: Vec::new(),
                saturated: false,
                has_more: self.events_pending,
            };
        };
        let mut summary = fold.reporters.summary(now);
        summary.has_more = self.events_pending;
        summary
    }

    fn accept_receiver_request(
        &mut self,
        mut request: ReceiverRequest,
        capacity: usize,
        now: Instant,
    ) {
        self.remove_expired(now);
        if let Some(index) = self.receiver_requests.iter().position(|current| {
            current.source == request.source && current.selector == request.selector
        }) {
            if request.sequence > self.receiver_requests[index].sequence {
                request.source_confirmed = self.receiver_requests[index].source_confirmed;
                self.receiver_requests[index] = request;
            }
        } else if self.receiver_requests.len() < capacity {
            self.receiver_requests.push(request);
        } else {
            let mut counts = BTreeMap::new();
            for current in &self.receiver_requests {
                *counts.entry(current.source).or_insert(0usize) += 1;
            }
            let incoming_count = counts.get(&request.source).copied().unwrap_or(0);
            let replacement_source = self
                .receiver_requests
                .iter()
                .filter(|current| !current.source_confirmed)
                .filter_map(|current| {
                    counts
                        .get(&current.source)
                        .filter(|count| **count > incoming_count)
                        .map(|count| (current.source, *count))
                })
                .max_by_key(|(source, count)| (*count, *source))
                .map(|(source, _)| source)
                .or_else(|| {
                    counts
                        .into_iter()
                        .filter(|(_, count)| *count > incoming_count)
                        .max_by_key(|(source, count)| (*count, *source))
                        .map(|(source, _)| source)
                });
            let Some(replacement_source) = replacement_source else {
                return;
            };
            let index = self
                .receiver_requests
                .iter()
                .position(|current| {
                    current.source == replacement_source && !current.source_confirmed
                })
                .or_else(|| {
                    self.receiver_requests
                        .iter()
                        .position(|current| current.source == replacement_source)
                })
                .expect("replacement source has a request");
            self.receiver_requests[index] = request;
        }
    }

    fn remove_expired(&mut self, now: Instant) {
        self.receiver_requests
            .retain(|request| request.deadline > now);
        self.source_folds.retain(|fold| fold.deadline > now);
        self.next_receiver = self
            .next_receiver
            .min(self.receiver_requests.len().saturating_sub(1));
    }
}

fn effective_request_life(
    requested: Option<u64>,
    blob_remaining: Option<u64>,
    maximum: u64,
) -> Option<u64> {
    let life = match (requested, blob_remaining) {
        (Some(requested), Some(blob)) => requested.min(blob).min(maximum),
        (Some(requested), None) => requested.min(maximum),
        (None, Some(blob)) => blob.min(maximum),
        (None, None) => return None,
    };
    (life >= MIN_LEASE_MS).then_some(life)
}

fn valid_event_life(event: &aster_node::application::EventItem, maximum: u64) -> bool {
    match (event.ttl_ms, event.remaining_life_ms) {
        (Some(ttl), Some(remaining)) => {
            (MIN_LEASE_MS..=maximum).contains(&ttl) && remaining > 0 && remaining <= ttl
        }
        _ => false,
    }
}

fn remaining_ms(deadline: Instant, now: Instant) -> Option<u64> {
    let remaining = deadline.checked_duration_since(now)?;
    u64::try_from(remaining.as_millis())
        .ok()
        .filter(|remaining| *remaining > 0)
}

#[cfg(test)]
#[path = "blob_progress_tests.rs"]
mod tests;
