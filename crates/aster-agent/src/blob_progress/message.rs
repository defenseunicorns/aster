use aster_node::application::{
    BlobNetworkProgressInspection, BlobPublicationPhase, BlobStreamPublicationId,
    BlobTransferAttemptEndReason, EventId, Topic,
};

const PROTOCOL_VERSION: u8 = 1;
const REQUEST_TYPE: u8 = 1;
const REPORT_TYPE: u8 = 2;
const REQUEST_HEADER_LEN: usize = 40;
const MIN_REQUEST_LEN: usize = 41;
const MAX_REQUEST_LEN: usize = 168;
const REPORT_LEN: usize = 5;
pub(super) const MAX_PROGRESS_MESSAGE_BYTES: u64 = MAX_REQUEST_LEN as u64;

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

pub(super) fn validate_interval(interval_ms: u32) -> Result<(), ProgressCodecError> {
    (MIN_INTERVAL_MS..=MAX_INTERVAL_MS)
        .contains(&interval_ms)
        .then_some(())
        .ok_or(ProgressCodecError)
}

pub(super) fn validate_report(report: ProgressReport) -> Result<(), ProgressCodecError> {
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

pub(super) fn report_for_inspection(inspection: BlobNetworkProgressInspection) -> ProgressReport {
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
