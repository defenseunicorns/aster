//! One-owner framed BTLE carrier mux and Profile-5 stream adapter.

use crate::stream_transport::{
    AdapterFuture, AttemptOpenRequest, CandidateHealth, OperationLiveness, StreamAttempt,
    StreamReceiveAttempt, StreamTransportAdapter, StreamTransportCapabilities,
    StreamTransportError, StreamTransportId,
};
use aster_ble_l2cap::{BTLE_BLOB_FRAGMENT_BYTES_MAX, BTLE_BLOB_FRAGMENT_BYTES_MIN};
use aster_contact::{
    CarrierPeerEvidence, ContactError, ContactErrorKind, ContactFuture, ContactPreflight,
    ContactRequestHandler, FramedContact, FramedRecordHeader, OrderedContact,
};
use std::collections::VecDeque;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot, watch};
use tokio::time::{Instant, timeout, timeout_at};

const TAG_REQUEST: u8 = 1;
const TAG_RESPONSE_MORE: u8 = 2;
const TAG_RESPONSE_COMPLETE: u8 = 3;
const TAG_FINISH: u8 = 4;
const TAG_FINISH_ACK: u8 = 5;
const TAG_REJECT_BOUNDS: u8 = 6;
const TAG_REJECT_PROTOCOL: u8 = 7;
const TAG_MUX_BEGIN: u8 = 8;
const TAG_MUX_BEGIN_ACK: u8 = 9;
const TAG_STREAM_FRAGMENT: u8 = 10;
const TAG_STREAM_FRAGMENT_ACK: u8 = 11;
const TAG_STREAM_FIN: u8 = 12;
const TAG_EVENT_WAKE: u8 = 13;

const MUX_VERSION: u8 = 1;
const STREAM_FRAGMENT_FIXED_BYTES: u32 = 17;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LocalRole {
    Initiator,
    Responder,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StreamHalf {
    Data,
    Control,
}

fn protocol_error(detail: &'static str) -> ContactError {
    ContactError::new(ContactErrorKind::Protocol, detail)
}

fn remote_bounds(detail: &'static str) -> ContactError {
    ContactError::new(ContactErrorKind::RemoteBounds, detail)
}

fn validate_header(
    header: FramedRecordHeader,
    selected_fragment_bytes: u32,
    maximum_frame_bytes: u32,
) -> Result<(), ContactError> {
    if header.declared_length > maximum_frame_bytes {
        return Err(remote_bounds(
            "BTLE mux record exceeds the physical frame bound",
        ));
    }
    let valid = match header.tag {
        TAG_REQUEST | TAG_RESPONSE_MORE | TAG_RESPONSE_COMPLETE => header.declared_length >= 1,
        TAG_FINISH | TAG_FINISH_ACK | TAG_REJECT_BOUNDS | TAG_REJECT_PROTOCOL => {
            header.declared_length == 1
        }
        TAG_MUX_BEGIN | TAG_MUX_BEGIN_ACK => header.declared_length == 5,
        TAG_STREAM_FRAGMENT => (STREAM_FRAGMENT_FIXED_BYTES + 1
            ..=STREAM_FRAGMENT_FIXED_BYTES + selected_fragment_bytes)
            .contains(&header.declared_length),
        TAG_STREAM_FRAGMENT_ACK => header.declared_length == 13,
        TAG_STREAM_FIN => header.declared_length == 1,
        TAG_EVENT_WAKE => header.declared_length == 0,
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(remote_bounds(
            "BTLE mux record has an invalid declared length",
        ))
    }
}

fn parse_ordered_lane(body: &[u8]) -> Result<(u8, &[u8]), ContactError> {
    let (&lane, payload) = body
        .split_first()
        .ok_or_else(|| protocol_error("BTLE ordered record has no logical lane"))?;
    if lane > 1 {
        return Err(protocol_error(
            "BTLE ordered record has an invalid logical lane",
        ));
    }
    Ok((lane, payload))
}

fn parse_stream_half(value: u8) -> Result<StreamHalf, ContactError> {
    match value {
        1 => Ok(StreamHalf::Data),
        2 => Ok(StreamHalf::Control),
        _ => Err(protocol_error("BTLE stream record has an invalid half")),
    }
}

fn valid_fragment_offer(offer: u32) -> bool {
    (BTLE_BLOB_FRAGMENT_BYTES_MIN..=BTLE_BLOB_FRAGMENT_BYTES_MAX).contains(&offer)
}

fn validate_active_phase(role: LocalRole, tag: u8) -> Result<(), ContactError> {
    let valid = match tag {
        TAG_MUX_BEGIN | TAG_MUX_BEGIN_ACK => false,
        TAG_EVENT_WAKE => role == LocalRole::Initiator,
        _ => true,
    };
    valid
        .then_some(())
        .ok_or_else(|| protocol_error("BTLE mux record is invalid for the current phase"))
}

fn select_fragment(
    version: u8,
    local_offer: u32,
    peer_offer: u32,
    maximum_frame_bytes: u32,
) -> Result<u32, ContactError> {
    if version != MUX_VERSION {
        return Err(protocol_error("BTLE mux version is unsupported"));
    }
    if !valid_fragment_offer(local_offer) || !valid_fragment_offer(peer_offer) {
        return Err(remote_bounds(
            "BTLE mux fragment offer is outside its bound",
        ));
    }
    let selected = local_offer.min(peer_offer);
    if selected
        .checked_add(STREAM_FRAGMENT_FIXED_BYTES)
        .is_none_or(|required| required > maximum_frame_bytes)
    {
        return Err(remote_bounds(
            "BTLE mux fragment does not fit the physical frame",
        ));
    }
    Ok(selected)
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_record(input: &[u8]) {
    let Some((&tag, rest)) = input.split_first() else {
        return;
    };
    let Ok(length_bytes) = rest.get(..4).unwrap_or_default().try_into() else {
        return;
    };
    let declared_length = u32::from_be_bytes(length_bytes);
    let header = FramedRecordHeader {
        tag,
        declared_length,
    };
    if validate_header(header, 4096, 4113).is_err() {
        return;
    }
    let Ok(length) = usize::try_from(declared_length) else {
        return;
    };
    let Some(body) = rest.get(4..).and_then(|body| body.get(..length)) else {
        return;
    };
    match tag {
        TAG_REQUEST
        | TAG_RESPONSE_MORE
        | TAG_RESPONSE_COMPLETE
        | TAG_FINISH
        | TAG_FINISH_ACK
        | TAG_REJECT_BOUNDS
        | TAG_REJECT_PROTOCOL => {
            let _ = parse_ordered_lane(body);
        }
        TAG_MUX_BEGIN | TAG_MUX_BEGIN_ACK if body.len() == 5 => {
            let peer_offer = u32::from_be_bytes(body[1..5].try_into().unwrap_or_default());
            let _ = select_fragment(body[0], 4096, peer_offer, 4113);
        }
        TAG_STREAM_FRAGMENT if body.len() >= 18 => {
            let Ok(half) = parse_stream_half(body[0]) else {
                return;
            };
            let sequence = u64::from_be_bytes(body[1..9].try_into().unwrap_or_default());
            let frame_length = u32::from_be_bytes(body[9..13].try_into().unwrap_or_default());
            let offset = u32::from_be_bytes(body[13..17].try_into().unwrap_or_default());
            let mut receive = ReceiveHalf::new(u64::from(u32::MAX) + 4);
            let _ = (
                half,
                receive.accept(
                    Fragment {
                        sequence,
                        frame_length,
                        offset,
                        bytes: body[17..].to_vec(),
                    },
                    4096,
                ),
            );
        }
        TAG_STREAM_FRAGMENT_ACK if body.len() == 13 => {
            let _ = parse_stream_half(body[0]);
            let _ = u64::from_be_bytes(body[1..9].try_into().unwrap_or_default());
            let _ = u32::from_be_bytes(body[9..13].try_into().unwrap_or_default());
        }
        TAG_STREAM_FIN if body.len() == 1 => {
            let _ = parse_stream_half(body[0]);
        }
        TAG_EVENT_WAKE => {}
        _ => {}
    }
}

#[derive(Debug)]
struct Fragment {
    sequence: u64,
    frame_length: u32,
    offset: u32,
    bytes: Vec<u8>,
}

#[derive(Debug)]
struct FrameAssembly {
    sequence: u64,
    frame_length: u32,
    bytes: Vec<u8>,
}

#[derive(Debug)]
struct ReceiveHalf {
    next_sequence: u64,
    remaining_budget: u64,
    assembly: Option<FrameAssembly>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FragmentAck {
    half: StreamHalf,
    sequence: u64,
    next_offset: u32,
}

#[derive(Clone, Copy, Debug)]
struct OutboundCredit {
    expected: FragmentAck,
    first_deadline: Option<Instant>,
    deadline: Option<Instant>,
    attempt_deadline: Instant,
    precredit_event: bool,
    extended: bool,
}

#[derive(Clone, Copy, Debug)]
struct InboundCredit {
    acknowledgement: FragmentAck,
    write_eligible: bool,
}

#[derive(Debug, Default)]
struct CreditState {
    outbound: Option<OutboundCredit>,
    inbound: Option<InboundCredit>,
}

impl CreditState {
    fn reserve_outbound(
        &mut self,
        expected: FragmentAck,
        attempt_deadline: Instant,
    ) -> Result<(), ContactError> {
        if self.outbound.is_some() {
            return Err(protocol_error("BTLE mux already waits for fragment credit"));
        }
        self.outbound = Some(OutboundCredit {
            expected,
            first_deadline: None,
            deadline: None,
            attempt_deadline,
            precredit_event: false,
            extended: false,
        });
        Ok(())
    }

    fn arm_outbound(
        &mut self,
        now: Instant,
        record_timeout: Duration,
    ) -> Result<bool, ContactError> {
        let Some(credit) = self.outbound.as_mut() else {
            return Ok(false);
        };
        if credit.first_deadline.is_some() {
            return Err(protocol_error(
                "BTLE fragment acknowledgement deadline is already armed",
            ));
        }
        let first_deadline = (now + record_timeout).min(credit.attempt_deadline);
        credit.first_deadline = Some(first_deadline);
        credit.deadline = Some(if credit.precredit_event {
            credit.extended = true;
            (first_deadline + record_timeout).min(credit.attempt_deadline)
        } else {
            first_deadline
        });
        Ok(true)
    }

    fn accept_outbound_ack(&mut self, acknowledgement: FragmentAck) -> Result<(), ContactError> {
        let credit = self
            .outbound
            .ok_or_else(|| protocol_error("BTLE fragment acknowledgement is stale"))?;
        if acknowledgement != credit.expected {
            return Err(protocol_error(
                "BTLE fragment acknowledgement does not match",
            ));
        }
        self.outbound = None;
        Ok(())
    }

    fn note_precredit_event(&mut self, record_timeout: Duration) -> bool {
        let Some(credit) = self.outbound.as_mut() else {
            return false;
        };
        if credit.extended || credit.precredit_event {
            return false;
        }
        let Some(first_deadline) = credit.first_deadline else {
            credit.precredit_event = true;
            return true;
        };
        credit.deadline = Some((first_deadline + record_timeout).min(credit.attempt_deadline));
        credit.extended = true;
        true
    }

    fn outbound_deadline(&self) -> Option<Instant> {
        self.outbound.and_then(|credit| credit.deadline)
    }

    fn accept_inbound_fragment(
        &mut self,
        acknowledgement: FragmentAck,
        final_fragment: bool,
    ) -> Result<(), ContactError> {
        if self.inbound.is_some() {
            return Err(protocol_error(
                "BTLE fragment arrived while acknowledgement is pending",
            ));
        }
        self.inbound = Some(InboundCredit {
            acknowledgement,
            write_eligible: !final_fragment,
        });
        Ok(())
    }

    fn consumer_took_final_frame(
        &mut self,
        acknowledgement: FragmentAck,
    ) -> Result<(), ContactError> {
        let credit = self
            .inbound
            .as_mut()
            .ok_or_else(|| protocol_error("BTLE fragment credit obligation is absent"))?;
        if credit.acknowledgement != acknowledgement {
            return Err(protocol_error(
                "BTLE fragment credit obligation does not match",
            ));
        }
        credit.write_eligible = true;
        Ok(())
    }

    #[cfg(test)]
    fn take_eligible_inbound_ack(&mut self) -> Option<FragmentAck> {
        self.inbound
            .is_some_and(|credit| credit.write_eligible)
            .then(|| self.inbound.take().map(|credit| credit.acknowledgement))
            .flatten()
    }

    fn clear_inbound_ack(&mut self, acknowledgement: FragmentAck) -> Result<(), ContactError> {
        let credit = self
            .inbound
            .ok_or_else(|| protocol_error("BTLE fragment credit obligation is absent"))?;
        if !credit.write_eligible || credit.acknowledgement != acknowledgement {
            return Err(protocol_error("BTLE fragment credit clear does not match"));
        }
        self.inbound = None;
        Ok(())
    }

    fn is_clear(&self) -> bool {
        self.outbound.is_none() && self.inbound.is_none()
    }

    fn outbound_is_clear(&self) -> bool {
        self.outbound.is_none()
    }

    fn inbound_is_clear(&self) -> bool {
        self.inbound.is_none()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SchedulingClass {
    Required,
    FragmentAck,
    ActiveEvent,
    EventStartOrWake,
    Blob,
}

#[derive(Debug)]
struct WriterScheduler<T> {
    required: VecDeque<T>,
    precredit_event: Option<T>,
    acknowledgement: Option<T>,
    active_event: VecDeque<T>,
    event_start_or_wake: Option<T>,
    blob: VecDeque<T>,
    blob_yield_due: bool,
}

impl<T> Default for WriterScheduler<T> {
    fn default() -> Self {
        Self {
            required: VecDeque::new(),
            precredit_event: None,
            acknowledgement: None,
            active_event: VecDeque::new(),
            event_start_or_wake: None,
            blob: VecDeque::new(),
            blob_yield_due: false,
        }
    }
}

impl<T> WriterScheduler<T> {
    fn is_empty(&self) -> bool {
        self.required.is_empty()
            && self.precredit_event.is_none()
            && self.acknowledgement.is_none()
            && self.active_event.is_empty()
            && self.event_start_or_wake.is_none()
            && self.blob.is_empty()
    }

    fn push(&mut self, class: SchedulingClass, record: T) -> Result<(), ContactError> {
        match class {
            SchedulingClass::Required => self.required.push_back(record),
            SchedulingClass::FragmentAck => {
                if self.acknowledgement.replace(record).is_some() {
                    return Err(protocol_error(
                        "BTLE fragment acknowledgement slot is occupied",
                    ));
                }
            }
            SchedulingClass::ActiveEvent => self.active_event.push_back(record),
            SchedulingClass::EventStartOrWake => {
                if self.event_start_or_wake.replace(record).is_some() {
                    return Err(protocol_error("BTLE Event start slot is occupied"));
                }
            }
            SchedulingClass::Blob => self.blob.push_back(record),
        }
        Ok(())
    }

    fn pop(&mut self) -> Option<T> {
        if let Some(record) = self.required.pop_front() {
            return Some(record);
        }
        if let Some(record) = self.precredit_event.take() {
            return Some(record);
        }
        if let Some(record) = self.acknowledgement.take() {
            return Some(record);
        }
        if let Some(record) = self.active_event.pop_front() {
            return Some(record);
        }
        if self.blob_yield_due
            && let Some(record) = self.blob.pop_front()
        {
            self.blob_yield_due = false;
            return Some(record);
        }
        if let Some(record) = self.event_start_or_wake.take() {
            return Some(record);
        }
        self.blob.pop_front()
    }

    fn latch_precredit_event(&mut self) {
        if self.acknowledgement.is_none() || self.precredit_event.is_some() {
            return;
        }
        self.precredit_event = self
            .active_event
            .pop_front()
            .or_else(|| self.event_start_or_wake.take());
    }
}

#[derive(Debug, Default)]
struct AttemptGate {
    active: bool,
    local_send_eof: bool,
    remote_send_eof: bool,
    facade_complete: bool,
}

impl AttemptGate {
    fn begin(&mut self) -> Result<(), ContactError> {
        if self.active {
            return Err(protocol_error(
                "BTLE Profile-5 attempt overlaps an active attempt",
            ));
        }
        self.active = true;
        self.local_send_eof = false;
        self.remote_send_eof = false;
        self.facade_complete = false;
        Ok(())
    }

    fn finish_if_clean(
        &mut self,
        credit_clear: bool,
        buffers_clear: bool,
    ) -> Result<bool, ContactError> {
        if !(self.local_send_eof && self.remote_send_eof && self.facade_complete) {
            return Ok(false);
        }
        if !credit_clear || !buffers_clear {
            return Err(protocol_error(
                "BTLE attempt reached EOF with retained mux state",
            ));
        }
        self.active = false;
        Ok(true)
    }
}

impl ReceiveHalf {
    fn new(maximum_bytes: u64) -> Self {
        Self {
            next_sequence: 0,
            remaining_budget: maximum_bytes,
            assembly: None,
        }
    }

    #[cfg(test)]
    fn remaining_budget(&self) -> u64 {
        self.remaining_budget
    }

    fn reset_budget(&mut self, maximum_bytes: u64) -> Result<(), ContactError> {
        if self.assembly.is_some() {
            return Err(protocol_error("BTLE receive half retained a partial frame"));
        }
        self.remaining_budget = maximum_bytes;
        Ok(())
    }

    fn accept(
        &mut self,
        fragment: Fragment,
        selected_fragment_bytes: u32,
    ) -> Result<Option<Vec<u8>>, ContactError> {
        let fragment_length = u32::try_from(fragment.bytes.len())
            .map_err(|_| remote_bounds("BTLE stream fragment length overflows"))?;
        if fragment.bytes.is_empty() || fragment_length > selected_fragment_bytes {
            return Err(remote_bounds(
                "BTLE stream fragment length is out of bounds",
            ));
        }
        let frame_length = usize::try_from(fragment.frame_length)
            .map_err(|_| remote_bounds("BTLE logical frame length overflows"))?;
        if frame_length > crate::stream_transfer::MAX_COMPOSITE_STREAM_DATA_BYTES {
            return Err(remote_bounds("BTLE logical frame length is out of bounds"));
        }
        let end = fragment
            .offset
            .checked_add(fragment_length)
            .ok_or_else(|| remote_bounds("BTLE stream fragment offset overflows"))?;
        if end > fragment.frame_length || fragment.frame_length == 0 {
            return Err(remote_bounds(
                "BTLE stream fragment exceeds its logical frame",
            ));
        }
        if end < fragment.frame_length && fragment_length != selected_fragment_bytes {
            return Err(protocol_error("BTLE nonfinal stream fragment is short"));
        }

        if self.assembly.is_none() {
            if fragment.sequence != self.next_sequence || fragment.offset != 0 {
                return Err(protocol_error(
                    "BTLE stream fragment does not start the next frame",
                ));
            }
            let reservation = 4_u64 + u64::from(fragment.frame_length);
            if reservation > self.remaining_budget {
                return Err(remote_bounds(
                    "BTLE logical frame exceeds the attempt byte budget",
                ));
            }
            self.remaining_budget -= reservation;
            self.assembly = Some(FrameAssembly {
                sequence: fragment.sequence,
                frame_length: fragment.frame_length,
                bytes: Vec::with_capacity(frame_length),
            });
        }

        let assembly = self
            .assembly
            .as_mut()
            .ok_or_else(|| protocol_error("BTLE stream frame assembly is absent"))?;
        if fragment.sequence != assembly.sequence
            || fragment.frame_length != assembly.frame_length
            || usize::try_from(fragment.offset).ok() != Some(assembly.bytes.len())
        {
            return Err(protocol_error(
                "BTLE stream fragment differs from its frame state",
            ));
        }
        assembly.bytes.extend_from_slice(&fragment.bytes);
        if end != fragment.frame_length {
            return Ok(None);
        }
        let complete = self
            .assembly
            .take()
            .ok_or_else(|| protocol_error("BTLE stream frame assembly is absent"))?
            .bytes;
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or_else(|| protocol_error("BTLE stream frame sequence is exhausted"))?;
        Ok(Some(complete))
    }
}

#[derive(Debug, Default)]
struct SendHalf {
    next_sequence: u64,
    remaining_budget: u64,
    active_frame: bool,
}

impl SendHalf {
    fn reset_budget(&mut self, maximum_bytes: u64) -> Result<(), ContactError> {
        if self.active_frame {
            return Err(protocol_error("BTLE send half retained an active frame"));
        }
        self.remaining_budget = maximum_bytes;
        Ok(())
    }

    fn begin_frame(&mut self, frame_length: u32) -> Result<u64, ContactError> {
        if self.active_frame || frame_length == 0 {
            return Err(protocol_error("BTLE send frame state is invalid"));
        }
        let reservation = 4_u64 + u64::from(frame_length);
        if reservation > self.remaining_budget {
            return Err(ContactError::new(
                ContactErrorKind::Bounds,
                "BTLE logical frame exceeds the local attempt budget",
            ));
        }
        self.remaining_budget -= reservation;
        self.active_frame = true;
        Ok(self.next_sequence)
    }

    fn finish_frame(&mut self) -> Result<(), ContactError> {
        if !self.active_frame {
            return Err(protocol_error("BTLE send frame is not active"));
        }
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or_else(|| protocol_error("BTLE stream frame sequence is exhausted"))?;
        self.active_frame = false;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AttemptRole {
    Sender,
    Receiver,
}

enum InboundItem {
    Frame {
        bytes: Vec<u8>,
        acknowledgement: FragmentAck,
    },
    Eof,
}

#[derive(Debug)]
struct OrderedInbound {
    tag: u8,
    payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OrderedPhase {
    Disabled,
    Idle,
    AwaitingRequest { maximum: usize },
    AwaitingResponse { maximum: usize },
    AwaitingFinish,
    AwaitingFinishAck,
    Processing,
    ProcessingAndQueuedRequest,
    ProcessingAndQueuedFinish,
    Finished,
}

impl OrderedPhase {
    fn permits_header(self, tag: u8, declared_length: u32) -> bool {
        let Some(payload_length) = declared_length.checked_sub(1) else {
            return false;
        };
        match self {
            Self::AwaitingRequest { maximum } => {
                tag == TAG_REQUEST
                    && usize::try_from(payload_length)
                        .ok()
                        .is_some_and(|n| n <= maximum)
            }
            Self::AwaitingResponse { maximum } => match tag {
                TAG_RESPONSE_MORE | TAG_RESPONSE_COMPLETE => usize::try_from(payload_length)
                    .ok()
                    .is_some_and(|n| n <= maximum),
                TAG_REJECT_BOUNDS | TAG_REJECT_PROTOCOL => payload_length == 0,
                _ => false,
            },
            Self::AwaitingFinish => tag == TAG_FINISH && payload_length == 0,
            Self::AwaitingFinishAck => tag == TAG_FINISH_ACK && payload_length == 0,
            Self::Disabled
            | Self::Idle
            | Self::Processing
            | Self::ProcessingAndQueuedRequest
            | Self::ProcessingAndQueuedFinish
            | Self::Finished => false,
        }
    }
}

struct PreflightHandshake {
    ready: oneshot::Sender<()>,
    decision: oneshot::Receiver<Result<(), ContactError>>,
}

enum WriteEffect {
    None,
    ClearInboundAck(FragmentAck),
}

struct PhysicalWrite {
    class: SchedulingClass,
    tag: u8,
    body: Vec<u8>,
    effect: WriteEffect,
    preflight: Option<PreflightHandshake>,
    completion: oneshot::Sender<Result<(), ContactError>>,
}

struct RuntimeState {
    credit: CreditState,
    gate: AttemptGate,
    role: Option<AttemptRole>,
    attempt_deadline: Option<Instant>,
    attempt_generation: u64,
    receiver_prearmed: bool,
    prearmed_data_fragment: Option<Fragment>,
    data_receive: ReceiveHalf,
    control_receive: ReceiveHalf,
    data_send: SendHalf,
    control_send: SendHalf,
    outbound_ack_waiter: Option<oneshot::Sender<Result<(), ContactError>>>,
    ordered_phase: [OrderedPhase; 2],
    event_started: bool,
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self {
            credit: CreditState::default(),
            gate: AttemptGate::default(),
            role: None,
            attempt_deadline: None,
            attempt_generation: 0,
            receiver_prearmed: false,
            prearmed_data_fragment: None,
            data_receive: ReceiveHalf::new(0),
            control_receive: ReceiveHalf::new(0),
            data_send: SendHalf::default(),
            control_send: SendHalf::default(),
            outbound_ack_waiter: None,
            ordered_phase: [OrderedPhase::Idle, OrderedPhase::Disabled],
            event_started: false,
        }
    }
}

struct SharedMux {
    contact: Arc<dyn FramedContact>,
    peer_evidence: CarrierPeerEvidence,
    local_role: LocalRole,
    selected_fragment_bytes: u32,
    maximum_frame_bytes: u32,
    writer: mpsc::Sender<PhysicalWrite>,
    state: Mutex<RuntimeState>,
    data_inbound: AsyncMutex<mpsc::Receiver<InboundItem>>,
    control_inbound: AsyncMutex<mpsc::Receiver<InboundItem>>,
    data_inbound_tx: mpsc::Sender<InboundItem>,
    control_inbound_tx: mpsc::Sender<InboundItem>,
    ordered_inbound: [AsyncMutex<mpsc::Receiver<OrderedInbound>>; 2],
    ordered_inbound_tx: [mpsc::Sender<OrderedInbound>; 2],
    closed: watch::Sender<bool>,
    credit_changed: tokio::sync::Notify,
    event_wake_pending: AtomicBool,
    event_wake: tokio::sync::Notify,
    event_request_pending: AtomicBool,
    event_request: tokio::sync::Notify,
    outbound_wake_pending: AtomicBool,
    event_turn_completed: AtomicBool,
}

impl SharedMux {
    fn close(&self) {
        self.contact.close();
        self.closed.send_replace(true);
        let error = ContactError::new(ContactErrorKind::Unavailable, "BTLE mux is closed");
        if let Ok(mut state) = self.state.lock()
            && let Some(waiter) = state.outbound_ack_waiter.take()
        {
            let _ = waiter.send(Err(error));
        }
        self.credit_changed.notify_one();
    }

    fn ensure_open(&self) -> Result<(), ContactError> {
        if *self.closed.borrow() {
            Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "BTLE mux is closed",
            ))
        } else {
            Ok(())
        }
    }

    async fn write(
        &self,
        class: SchedulingClass,
        tag: u8,
        body: Vec<u8>,
        effect: WriteEffect,
    ) -> Result<(), ContactError> {
        self.write_inner(class, tag, body, effect, None).await
    }

    async fn write_checked<'a>(
        &'a self,
        class: SchedulingClass,
        tag: u8,
        body: Vec<u8>,
        effect: WriteEffect,
        before_write: ContactPreflight<'a>,
    ) -> Result<(), ContactError> {
        self.write_inner(class, tag, body, effect, Some(before_write))
            .await
    }

    async fn write_inner<'a>(
        &'a self,
        class: SchedulingClass,
        tag: u8,
        body: Vec<u8>,
        effect: WriteEffect,
        before_write: Option<ContactPreflight<'a>>,
    ) -> Result<(), ContactError> {
        self.ensure_open()?;
        let (preflight, caller_preflight) = if let Some(before_write) = before_write {
            let (ready, ready_waiter) = oneshot::channel();
            let (decision, decision_waiter) = oneshot::channel();
            (
                Some(PreflightHandshake {
                    ready,
                    decision: decision_waiter,
                }),
                Some((ready_waiter, decision, before_write)),
            )
        } else {
            (None, None)
        };
        let (completion, result) = oneshot::channel();
        let request = PhysicalWrite {
            class,
            tag,
            body,
            effect,
            preflight,
            completion,
        };
        let mut closed = self.closed.subscribe();
        if *closed.borrow() {
            return Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "BTLE mux closed before write enqueue",
            ));
        }
        tokio::select! {
            biased;
            _ = closed.changed() => return Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "BTLE mux closed before write enqueue",
            )),
            sent = self.writer.send(request) => sent.map_err(|_| ContactError::new(
                ContactErrorKind::Unavailable,
                "BTLE mux writer is unavailable",
            ))?,
        }
        if let Some((ready, decision, before_write)) = caller_preflight {
            if *closed.borrow() {
                return Err(ContactError::new(
                    ContactErrorKind::Unavailable,
                    "BTLE mux closed before checked write",
                ));
            }
            tokio::select! {
                biased;
                _ = closed.changed() => return Err(ContactError::new(
                    ContactErrorKind::Unavailable,
                    "BTLE mux closed before checked write",
                )),
                ready = ready => ready.map_err(|_| ContactError::new(
                    ContactErrorKind::Unavailable,
                    "BTLE mux writer dropped checked-write readiness",
                ))?,
            }
            let authorization = before_write();
            decision.send(authorization).map_err(|_| {
                ContactError::new(
                    ContactErrorKind::Unavailable,
                    "BTLE mux writer dropped checked-write authorization",
                )
            })?;
        }
        if *closed.borrow() {
            return Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "BTLE mux closed during write",
            ));
        }
        tokio::select! {
            biased;
            _ = closed.changed() => Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "BTLE mux closed during write",
            )),
            result = result => result.map_err(|_| ContactError::new(
                ContactErrorKind::Unavailable,
                "BTLE mux writer dropped a completion",
            ))?,
        }
    }

    fn begin_ordered_wait(&self, lane: u8, phase: OrderedPhase) -> Result<(), ContactError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
        let slot = state
            .ordered_phase
            .get_mut(usize::from(lane))
            .ok_or_else(|| protocol_error("BTLE ordered lane is invalid"))?;
        if *slot == OrderedPhase::ProcessingAndQueuedFinish && phase == OrderedPhase::AwaitingFinish
        {
            *slot = OrderedPhase::Processing;
            return Ok(());
        }
        if *slot != OrderedPhase::Idle {
            return Err(protocol_error("BTLE ordered lane is not idle"));
        }
        *slot = phase;
        Ok(())
    }

    fn begin_ordered_request_receive(
        &self,
        lane: u8,
        maximum: usize,
    ) -> Result<bool, ContactError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
        let slot = state
            .ordered_phase
            .get_mut(usize::from(lane))
            .ok_or_else(|| protocol_error("BTLE ordered lane is invalid"))?;
        match *slot {
            OrderedPhase::Idle => {
                *slot = OrderedPhase::AwaitingRequest { maximum };
                Ok(false)
            }
            OrderedPhase::Processing => Ok(true),
            _ => Err(protocol_error("BTLE ordered lane cannot receive a request")),
        }
    }

    fn complete_ordered_write(&self, lane: u8) -> Result<(), ContactError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
        let slot = state
            .ordered_phase
            .get_mut(usize::from(lane))
            .ok_or_else(|| protocol_error("BTLE ordered lane is invalid"))?;
        match *slot {
            OrderedPhase::Processing => *slot = OrderedPhase::Idle,
            OrderedPhase::ProcessingAndQueuedRequest => *slot = OrderedPhase::Processing,
            OrderedPhase::ProcessingAndQueuedFinish => {}
            _ => return Err(protocol_error("BTLE ordered lane is not processing")),
        }
        Ok(())
    }

    fn scheduling_class(&self, lane: u8) -> Result<SchedulingClass, ContactError> {
        if lane == 0 {
            return Ok(SchedulingClass::Required);
        }
        if lane != 1 {
            return Err(protocol_error("BTLE ordered lane is invalid"));
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
        if state.ordered_phase[1] == OrderedPhase::Disabled {
            return Err(protocol_error("BTLE Event lane is not active"));
        }
        if state.event_started {
            Ok(SchedulingClass::ActiveEvent)
        } else {
            state.event_started = true;
            let credit_changed = state
                .credit
                .note_precredit_event(self.contact.operation_timeout());
            drop(state);
            if credit_changed {
                self.credit_changed.notify_one();
            }
            Ok(SchedulingClass::EventStartOrWake)
        }
    }

    async fn write_ordered(&self, lane: u8, tag: u8, payload: &[u8]) -> Result<(), ContactError> {
        let mut body = Vec::with_capacity(payload.len() + 1);
        body.push(lane);
        body.extend_from_slice(payload);
        let class = self.scheduling_class(lane)?;
        self.write(class, tag, body, WriteEffect::None).await
    }

    async fn write_ordered_checked<'a>(
        &'a self,
        lane: u8,
        tag: u8,
        payload: &[u8],
        before_write: ContactPreflight<'a>,
    ) -> Result<(), ContactError> {
        let mut body = Vec::with_capacity(payload.len() + 1);
        body.push(lane);
        body.extend_from_slice(payload);
        let class = self.scheduling_class(lane)?;
        self.write_checked(class, tag, body, WriteEffect::None, before_write)
            .await
    }

    async fn receive_ordered(&self, lane: u8) -> Result<OrderedInbound, ContactError> {
        let receiver = self
            .ordered_inbound
            .get(usize::from(lane))
            .ok_or_else(|| protocol_error("BTLE ordered lane is invalid"))?;
        let mut receiver = receiver.lock().await;
        let mut closed = self.closed.subscribe();
        if *closed.borrow() {
            return Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "BTLE mux closed during ordered receive",
            ));
        }
        tokio::select! {
            biased;
            _ = closed.changed() => Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "BTLE mux closed during ordered receive",
            )),
            item = receiver.recv() => item.ok_or_else(|| ContactError::new(
                ContactErrorKind::Unavailable,
                "BTLE ordered receive queue is closed",
            )),
        }
    }

    fn open_event_lane(&self) -> Result<(), ContactError> {
        self.ensure_open()?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
        match state.ordered_phase[1] {
            OrderedPhase::Disabled => state.ordered_phase[1] = OrderedPhase::Idle,
            OrderedPhase::Processing if self.local_role == LocalRole::Responder => {}
            _ => {
                return Err(protocol_error("BTLE Event lane already has an active turn"));
            }
        }
        if self.local_role == LocalRole::Initiator {
            state.event_started = false;
        }
        Ok(())
    }

    fn finish_ordered_lane(&self, lane: u8) -> Result<(), ContactError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
        let phase = if lane == 0 {
            OrderedPhase::Finished
        } else if lane == 1 {
            state.event_started = false;
            OrderedPhase::Disabled
        } else {
            return Err(protocol_error("BTLE ordered lane is invalid"));
        };
        if state.ordered_phase[usize::from(lane)] != OrderedPhase::Processing {
            return Err(protocol_error("BTLE ordered finish phase is invalid"));
        }
        state.ordered_phase[usize::from(lane)] = phase;
        drop(state);
        if lane == 1 {
            self.event_turn_completed.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn validate_ordered_header(&self, header: FramedRecordHeader) -> Result<(), ContactError> {
        let state = self
            .state
            .lock()
            .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
        let queued_outer_request = header.tag == TAG_REQUEST
            && matches!(
                state.ordered_phase[0],
                OrderedPhase::Idle | OrderedPhase::Processing
            )
            && header.declared_length >= 1
            && header.declared_length <= self.maximum_frame_bytes;
        let queued_outer_finish = header.tag == TAG_FINISH
            && (state.ordered_phase[0] == OrderedPhase::Processing
                || (state.ordered_phase[0] == OrderedPhase::Idle
                    && state.ordered_phase[1] == OrderedPhase::Processing))
            && header.declared_length == 1;
        let starts_event_turn = header.tag == TAG_REQUEST
            && self.local_role == LocalRole::Responder
            && state.ordered_phase[1] == OrderedPhase::Disabled
            && header.declared_length >= 1
            && header.declared_length <= self.maximum_frame_bytes;
        let queued_event_request = header.tag == TAG_REQUEST
            && state.ordered_phase[1] == OrderedPhase::Processing
            && header.declared_length >= 1
            && header.declared_length <= self.maximum_frame_bytes;
        if queued_outer_request
            || queued_outer_finish
            || starts_event_turn
            || queued_event_request
            || state
                .ordered_phase
                .iter()
                .copied()
                .any(|phase| phase.permits_header(header.tag, header.declared_length))
        {
            Ok(())
        } else {
            Err(protocol_error(
                "BTLE ordered record is not valid for an active lane operation",
            ))
        }
    }

    fn prearm_receiver(&self) -> Result<(), ContactError> {
        self.ensure_open()?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
        if state.gate.active
            || state.role.is_some()
            || state.receiver_prearmed
            || state.prearmed_data_fragment.is_some()
        {
            return Err(protocol_error(
                "BTLE Profile-5 receiver prearm overlaps an active attempt",
            ));
        }
        state.receiver_prearmed = true;
        Ok(())
    }

    fn begin_attempt(
        self: &Arc<Self>,
        role: AttemptRole,
        request: AttemptOpenRequest,
    ) -> Result<Option<FragmentAck>, ContactError> {
        self.ensure_open()?;
        let (generation, prearmed_ack, complete) = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
            if role == AttemptRole::Sender
                && (state.receiver_prearmed || state.prearmed_data_fragment.is_some())
            {
                return Err(protocol_error(
                    "BTLE sender attempt overlaps a prearmed receiver",
                ));
            }
            state.gate.begin()?;
            state.data_receive.reset_budget(request.max_data_bytes)?;
            state
                .control_receive
                .reset_budget(request.max_control_bytes)?;
            state.data_send.reset_budget(request.max_data_bytes)?;
            state.control_send.reset_budget(request.max_control_bytes)?;
            state.role = Some(role);
            state.attempt_deadline = Some(request.deadline);
            state.attempt_generation = state
                .attempt_generation
                .checked_add(1)
                .ok_or_else(|| protocol_error("BTLE attempt generation is exhausted"))?;
            let generation = state.attempt_generation;
            let mut prearmed_ack = None;
            let mut complete = None;
            if role == AttemptRole::Receiver {
                state.receiver_prearmed = false;
                if let Some(fragment) = state.prearmed_data_fragment.take() {
                    let acknowledgement = FragmentAck {
                        half: StreamHalf::Data,
                        sequence: fragment.sequence,
                        next_offset: fragment
                            .offset
                            .checked_add(
                                u32::try_from(fragment.bytes.len())
                                    .map_err(|_| remote_bounds("BTLE fragment length overflows"))?,
                            )
                            .ok_or_else(|| remote_bounds("BTLE fragment offset overflows"))?,
                    };
                    let frame = state
                        .data_receive
                        .accept(fragment, self.selected_fragment_bytes)?;
                    let final_fragment = frame.is_some();
                    state
                        .credit
                        .accept_inbound_fragment(acknowledgement, final_fragment)?;
                    if let Some(bytes) = frame {
                        complete = Some((bytes, acknowledgement));
                    } else {
                        prearmed_ack = Some(acknowledgement);
                    }
                }
            }
            (generation, prearmed_ack, complete)
        };
        if let Some((bytes, acknowledgement)) = complete {
            self.data_inbound_tx
                .try_send(InboundItem::Frame {
                    bytes,
                    acknowledgement,
                })
                .map_err(|_| protocol_error("BTLE complete frame buffer is occupied"))?;
        }
        let shared = Arc::clone(self);
        let mut closed = self.closed.subscribe();
        tokio::spawn(async move {
            if *closed.borrow() {
                return;
            }
            tokio::select! {
                biased;
                _ = closed.changed() => return,
                _ = tokio::time::sleep_until(request.deadline) => {}
            }
            let expires =
                shared.state.lock().ok().is_some_and(|state| {
                    state.gate.active && state.attempt_generation == generation
                });
            if expires {
                shared.close();
            }
        });
        Ok(prearmed_ack)
    }

    fn attempt_deadline(&self) -> Result<Instant, ContactError> {
        self.state
            .lock()
            .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?
            .attempt_deadline
            .ok_or_else(|| protocol_error("BTLE Profile-5 attempt is not active"))
    }

    async fn send_parts(
        self: &Arc<Self>,
        half: StreamHalf,
        prefix: &[u8],
        body: &[u8],
    ) -> Result<(), ContactError> {
        let length = prefix
            .len()
            .checked_add(body.len())
            .and_then(|length| u32::try_from(length).ok())
            .ok_or_else(|| {
                ContactError::new(ContactErrorKind::Bounds, "BTLE frame length overflows")
            })?;
        if length == 0 || length as usize > crate::stream_transfer::MAX_COMPOSITE_STREAM_DATA_BYTES
        {
            return Err(ContactError::new(
                ContactErrorKind::Bounds,
                "BTLE logical frame length is out of bounds",
            ));
        }
        let sequence = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
            let role = state
                .role
                .ok_or_else(|| protocol_error("BTLE Profile-5 attempt is not active"))?;
            let valid = matches!(
                (role, half),
                (AttemptRole::Sender, StreamHalf::Data)
                    | (AttemptRole::Receiver, StreamHalf::Control)
            );
            if !valid {
                return Err(protocol_error("BTLE attempt sent on the wrong stream half"));
            }
            if state.gate.local_send_eof {
                return Err(protocol_error("BTLE stream send follows FIN"));
            }
            match half {
                StreamHalf::Data => state.data_send.begin_frame(length)?,
                StreamHalf::Control => state.control_send.begin_frame(length)?,
            }
        };
        let result = self
            .send_frame_fragments(half, sequence, length, prefix, body)
            .await;
        if result.is_err() {
            self.close();
            return result;
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
        match half {
            StreamHalf::Data => state.data_send.finish_frame(),
            StreamHalf::Control => state.control_send.finish_frame(),
        }
    }

    async fn send_frame_fragments(
        &self,
        half: StreamHalf,
        sequence: u64,
        frame_length: u32,
        prefix: &[u8],
        body: &[u8],
    ) -> Result<(), ContactError> {
        let mut offset = 0_usize;
        let total = frame_length as usize;
        while offset < total {
            let fragment_len = (total - offset).min(self.selected_fragment_bytes as usize);
            let mut fragment = Vec::with_capacity(fragment_len);
            let prefix_start = offset.min(prefix.len());
            if prefix_start < prefix.len() {
                let take = fragment_len.min(prefix.len() - prefix_start);
                fragment.extend_from_slice(&prefix[prefix_start..prefix_start + take]);
            }
            if fragment.len() < fragment_len {
                let body_offset = offset.saturating_sub(prefix.len());
                let take = fragment_len - fragment.len();
                fragment.extend_from_slice(&body[body_offset..body_offset + take]);
            }
            let next_offset = u32::try_from(offset + fragment_len)
                .map_err(|_| protocol_error("BTLE fragment offset overflows"))?;
            self.send_one_fragment(
                half,
                sequence,
                frame_length,
                u32::try_from(offset)
                    .map_err(|_| protocol_error("BTLE fragment offset overflows"))?,
                next_offset,
                fragment,
            )
            .await?;
            offset += fragment_len;
        }
        Ok(())
    }

    async fn send_one_fragment(
        &self,
        half: StreamHalf,
        sequence: u64,
        frame_length: u32,
        offset: u32,
        next_offset: u32,
        fragment: Vec<u8>,
    ) -> Result<(), ContactError> {
        let expected = FragmentAck {
            half,
            sequence,
            next_offset,
        };
        let (waiter, mut acknowledgement) = oneshot::channel();
        let deadline = self.attempt_deadline()?;
        {
            let mut state = self
                .state
                .lock()
                .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
            state.credit.reserve_outbound(expected, deadline)?;
            if state.outbound_ack_waiter.replace(waiter).is_some() {
                return Err(protocol_error("BTLE fragment credit waiter is occupied"));
            }
        }
        let mut encoded = Vec::with_capacity(STREAM_FRAGMENT_FIXED_BYTES as usize + fragment.len());
        encoded.push(half_byte(half));
        encoded.extend_from_slice(&sequence.to_be_bytes());
        encoded.extend_from_slice(&frame_length.to_be_bytes());
        encoded.extend_from_slice(&offset.to_be_bytes());
        encoded.extend_from_slice(&fragment);
        self.write(
            SchedulingClass::Blob,
            TAG_STREAM_FRAGMENT,
            encoded,
            WriteEffect::None,
        )
        .await?;
        let armed = self
            .state
            .lock()
            .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?
            .credit
            .arm_outbound(Instant::now(), self.contact.operation_timeout())?;
        let mut closed = self.closed.subscribe();
        if !armed {
            match acknowledgement.try_recv() {
                Ok(result) => return result,
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    return Err(ContactError::new(
                        ContactErrorKind::Unavailable,
                        "BTLE fragment credit waiter was dropped",
                    ));
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
            }
            if *closed.borrow() {
                return Err(ContactError::new(
                    ContactErrorKind::Unavailable,
                    "BTLE mux closed while completing fragment credit",
                ));
            }
            return tokio::select! {
                biased;
                result = &mut acknowledgement => result.map_err(|_| ContactError::new(
                    ContactErrorKind::Unavailable,
                    "BTLE fragment credit waiter was dropped",
                ))?,
                _ = closed.changed() => Err(ContactError::new(
                    ContactErrorKind::Unavailable,
                    "BTLE mux closed while completing fragment credit",
                )),
            };
        }
        loop {
            match acknowledgement.try_recv() {
                Ok(result) => return result,
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    return Err(ContactError::new(
                        ContactErrorKind::Unavailable,
                        "BTLE fragment credit waiter was dropped",
                    ));
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
            }
            let credit_changed = self.credit_changed.notified();
            tokio::pin!(credit_changed);
            credit_changed.as_mut().enable();
            if *closed.borrow() {
                return Err(ContactError::new(
                    ContactErrorKind::Unavailable,
                    "BTLE mux closed while waiting for fragment credit",
                ));
            }
            let credit_deadline = self
                .state
                .lock()
                .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?
                .credit
                .outbound_deadline()
                .ok_or_else(|| protocol_error("BTLE fragment credit deadline is absent"))?;
            tokio::select! {
                biased;
                result = &mut acknowledgement => {
                    return result.map_err(|_| ContactError::new(
                        ContactErrorKind::Unavailable,
                        "BTLE fragment credit waiter was dropped",
                    ))?;
                }
                _ = closed.changed() => return Err(ContactError::new(
                    ContactErrorKind::Unavailable,
                    "BTLE mux closed while waiting for fragment credit",
                )),
                _ = &mut credit_changed => {},
                _ = tokio::time::sleep_until(credit_deadline) => {
                    let current_deadline = self
                        .state
                        .lock()
                        .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?
                        .credit
                        .outbound_deadline()
                        .ok_or_else(|| protocol_error(
                            "BTLE fragment credit deadline is absent",
                        ))?;
                    if current_deadline > Instant::now() {
                        continue;
                    }
                    return Err(ContactError::new(
                        ContactErrorKind::Timeout,
                        "BTLE fragment acknowledgement timed out",
                    ));
                }
            }
        }
    }

    async fn receive_frame(
        self: &Arc<Self>,
        half: StreamHalf,
    ) -> Result<Option<Vec<u8>>, ContactError> {
        let deadline = self.attempt_deadline()?;
        let receiver = match half {
            StreamHalf::Data => &self.data_inbound,
            StreamHalf::Control => &self.control_inbound,
        };
        let mut closed = self.closed.subscribe();
        if *closed.borrow() {
            return Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "BTLE mux closed during receive",
            ));
        }
        let mut item = tokio::select! {
            biased;
            _ = closed.changed() => return Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "BTLE mux closed during receive",
            )),
            item = timeout_at(deadline, receiver.lock()) => item.map_err(|_| ContactError::new(
                ContactErrorKind::Timeout,
                "BTLE attempt deadline expired",
            ))?,
        };
        let item = tokio::select! {
            biased;
            _ = closed.changed() => return Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "BTLE mux closed during receive",
            )),
            item = timeout_at(deadline, item.recv()) => item.map_err(|_| {
                ContactError::new(ContactErrorKind::Timeout, "BTLE attempt deadline expired")
            })?.ok_or_else(|| {
                ContactError::new(
                    ContactErrorKind::Unavailable,
                    "BTLE receive queue is closed",
                )
            })?,
        };
        match item {
            InboundItem::Eof => Ok(None),
            InboundItem::Frame {
                bytes,
                acknowledgement,
            } => {
                {
                    let mut state = self
                        .state
                        .lock()
                        .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
                    state.credit.consumer_took_final_frame(acknowledgement)?;
                }
                self.send_fragment_ack(acknowledgement).await?;
                Ok(Some(bytes))
            }
        }
    }

    async fn send_fragment_ack(&self, acknowledgement: FragmentAck) -> Result<(), ContactError> {
        let mut body = Vec::with_capacity(13);
        body.push(half_byte(acknowledgement.half));
        body.extend_from_slice(&acknowledgement.sequence.to_be_bytes());
        body.extend_from_slice(&acknowledgement.next_offset.to_be_bytes());
        self.write(
            SchedulingClass::FragmentAck,
            TAG_STREAM_FRAGMENT_ACK,
            body,
            WriteEffect::ClearInboundAck(acknowledgement),
        )
        .await
    }

    async fn send_fin(&self, half: StreamHalf) -> Result<(), ContactError> {
        {
            let mut state = self
                .state
                .lock()
                .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
            let send_active = match half {
                StreamHalf::Data => state.data_send.active_frame,
                StreamHalf::Control => state.control_send.active_frame,
            };
            if send_active || !state.credit.outbound_is_clear() {
                return Err(protocol_error("BTLE stream FIN precedes fragment credit"));
            }
            if state.gate.local_send_eof {
                return Err(protocol_error("BTLE stream FIN is duplicated"));
            }
            state.gate.local_send_eof = true;
        }
        self.write(
            SchedulingClass::Blob,
            TAG_STREAM_FIN,
            vec![half_byte(half)],
            WriteEffect::None,
        )
        .await
    }

    fn complete_facade(&self) -> Result<(), ContactError> {
        let result = (|| -> Result<(), ContactError> {
            let mut state = self
                .state
                .lock()
                .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
            state.gate.facade_complete = true;
            let buffers_clear = state.data_receive.assembly.is_none()
                && state.control_receive.assembly.is_none()
                && !state.data_send.active_frame
                && !state.control_send.active_frame;
            let credit_clear = state.credit.is_clear();
            if state.gate.finish_if_clean(credit_clear, buffers_clear)? {
                state.role = None;
                state.attempt_deadline = None;
            }
            Ok(())
        })();
        if result.is_err() {
            self.close();
        }
        result
    }
}

fn half_byte(half: StreamHalf) -> u8 {
    match half {
        StreamHalf::Data => 1,
        StreamHalf::Control => 2,
    }
}

fn stream_error(error: ContactError) -> StreamTransportError {
    match error.kind() {
        ContactErrorKind::Timeout => StreamTransportError::Timeout,
        ContactErrorKind::Bounds | ContactErrorKind::RemoteBounds => StreamTransportError::Bounds,
        ContactErrorKind::Unsupported | ContactErrorKind::Unauthorized => {
            StreamTransportError::Ineligible
        }
        _ => StreamTransportError::Closed,
    }
}

async fn writer_loop(shared: Arc<SharedMux>, mut incoming: mpsc::Receiver<PhysicalWrite>) {
    let mut scheduler = WriterScheduler::default();
    let mut closed = shared.closed.subscribe();
    loop {
        if *closed.borrow() {
            return;
        }
        if scheduler.is_empty() {
            let request = tokio::select! {
                biased;
                _ = closed.changed() => return,
                request = incoming.recv() => request,
            };
            let Some(request) = request else {
                shared.close();
                return;
            };
            let class = request.class;
            if scheduler.push(class, request).is_err() {
                shared.close();
                return;
            }
        }
        while let Ok(request) = incoming.try_recv() {
            let class = request.class;
            if scheduler.push(class, request).is_err() {
                shared.close();
                return;
            }
        }
        if shared.event_turn_completed.swap(false, Ordering::AcqRel) {
            scheduler.blob_yield_due = true;
        }
        scheduler.latch_precredit_event();
        let Some(request) = scheduler.pop() else {
            continue;
        };
        let authorization = if let Some(preflight) = request.preflight {
            if preflight.ready.send(()).is_err() {
                Err(ContactError::new(
                    ContactErrorKind::Unavailable,
                    "BTLE checked-write caller was dropped",
                ))
            } else {
                preflight.decision.await.unwrap_or_else(|_| {
                    Err(ContactError::new(
                        ContactErrorKind::Unavailable,
                        "BTLE checked-write authorization was dropped",
                    ))
                })
            }
        } else {
            Ok(())
        };
        let result = match authorization {
            Ok(()) => {
                shared
                    .contact
                    .write_record(request.tag, &request.body)
                    .await
            }
            Err(error) => Err(error),
        };
        let result = match (result, request.effect) {
            (Ok(()), WriteEffect::None) => Ok(()),
            (Ok(()), WriteEffect::ClearInboundAck(acknowledgement)) => shared
                .state
                .lock()
                .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))
                .and_then(|mut state| state.credit.clear_inbound_ack(acknowledgement)),
            (Err(error), _) => Err(error),
        };
        let failed = result.is_err();
        let _ = request.completion.send(result);
        if failed {
            shared.close();
            return;
        }
    }
}

async fn reader_loop(shared: Arc<SharedMux>) {
    loop {
        let result = async {
            let header = shared.contact.read_header().await?;
            validate_header(
                header,
                shared.selected_fragment_bytes,
                shared.maximum_frame_bytes,
            )?;
            validate_active_phase(shared.local_role, header.tag)?;
            if matches!(
                header.tag,
                TAG_REQUEST
                    | TAG_RESPONSE_MORE
                    | TAG_RESPONSE_COMPLETE
                    | TAG_FINISH
                    | TAG_FINISH_ACK
                    | TAG_REJECT_BOUNDS
                    | TAG_REJECT_PROTOCOL
            ) {
                shared.validate_ordered_header(header)?;
            }
            let body = shared
                .contact
                .read_body_exact(header.declared_length)
                .await?;
            handle_inbound(&shared, header.tag, body).await
        }
        .await;
        if result.is_err() {
            shared.close();
            return;
        }
    }
}

async fn handle_inbound(
    shared: &Arc<SharedMux>,
    tag: u8,
    mut body: Vec<u8>,
) -> Result<(), ContactError> {
    match tag {
        TAG_STREAM_FRAGMENT => {
            if body.len() < STREAM_FRAGMENT_FIXED_BYTES as usize + 1 {
                return Err(remote_bounds("BTLE stream fragment is short"));
            }
            let half = parse_stream_half(body[0])?;
            let sequence = u64::from_be_bytes(
                body[1..9]
                    .try_into()
                    .map_err(|_| protocol_error("BTLE fragment sequence is invalid"))?,
            );
            let frame_length = u32::from_be_bytes(
                body[9..13]
                    .try_into()
                    .map_err(|_| protocol_error("BTLE fragment length is invalid"))?,
            );
            let offset = u32::from_be_bytes(
                body[13..17]
                    .try_into()
                    .map_err(|_| protocol_error("BTLE fragment offset is invalid"))?,
            );
            let bytes = body.split_off(17);
            let next_offset = offset
                .checked_add(
                    u32::try_from(bytes.len())
                        .map_err(|_| remote_bounds("BTLE fragment length overflows"))?,
                )
                .ok_or_else(|| remote_bounds("BTLE fragment offset overflows"))?;
            let acknowledgement = FragmentAck {
                half,
                sequence,
                next_offset,
            };
            let fragment = Fragment {
                sequence,
                frame_length,
                offset,
                bytes,
            };
            let (complete, final_fragment) = {
                let mut state = shared
                    .state
                    .lock()
                    .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
                let Some(role) = state.role else {
                    if half != StreamHalf::Data
                        || !state.receiver_prearmed
                        || state.prearmed_data_fragment.is_some()
                    {
                        return Err(protocol_error("BTLE fragment arrived outside an attempt"));
                    }
                    if fragment.sequence != state.data_receive.next_sequence || fragment.offset != 0
                    {
                        return Err(protocol_error(
                            "prearmed BTLE fragment does not start the next DATA frame",
                        ));
                    }
                    state.prearmed_data_fragment = Some(fragment);
                    return Ok(());
                };
                if !matches!(
                    (role, half),
                    (AttemptRole::Receiver, StreamHalf::Data)
                        | (AttemptRole::Sender, StreamHalf::Control)
                ) {
                    return Err(protocol_error(
                        "BTLE fragment arrived on the wrong stream half",
                    ));
                }
                if state.gate.remote_send_eof {
                    return Err(protocol_error("BTLE fragment arrived after FIN"));
                }
                if state.credit.inbound.is_some() {
                    return Err(protocol_error("BTLE fragment arrived before prior credit"));
                }
                let complete = match half {
                    StreamHalf::Data => state
                        .data_receive
                        .accept(fragment, shared.selected_fragment_bytes)?,
                    StreamHalf::Control => state
                        .control_receive
                        .accept(fragment, shared.selected_fragment_bytes)?,
                };
                let final_fragment = complete.is_some();
                state
                    .credit
                    .accept_inbound_fragment(acknowledgement, final_fragment)?;
                (complete, final_fragment)
            };
            if let Some(bytes) = complete {
                let sender = match half {
                    StreamHalf::Data => &shared.data_inbound_tx,
                    StreamHalf::Control => &shared.control_inbound_tx,
                };
                sender
                    .try_send(InboundItem::Frame {
                        bytes,
                        acknowledgement,
                    })
                    .map_err(|_| protocol_error("BTLE complete frame buffer is occupied"))?;
            } else if !final_fragment {
                shared.send_fragment_ack(acknowledgement).await?;
            }
            Ok(())
        }
        TAG_STREAM_FRAGMENT_ACK => {
            let half = parse_stream_half(body[0])?;
            let acknowledgement = FragmentAck {
                half,
                sequence: u64::from_be_bytes(
                    body[1..9]
                        .try_into()
                        .map_err(|_| protocol_error("BTLE acknowledgement sequence is invalid"))?,
                ),
                next_offset: u32::from_be_bytes(
                    body[9..13]
                        .try_into()
                        .map_err(|_| protocol_error("BTLE acknowledgement offset is invalid"))?,
                ),
            };
            let waiter = {
                let mut state = shared
                    .state
                    .lock()
                    .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
                state.credit.accept_outbound_ack(acknowledgement)?;
                state
                    .outbound_ack_waiter
                    .take()
                    .ok_or_else(|| protocol_error("BTLE acknowledgement waiter is absent"))?
            };
            let _ = waiter.send(Ok(()));
            shared.credit_changed.notify_one();
            Ok(())
        }
        TAG_STREAM_FIN => {
            let half = parse_stream_half(body[0])?;
            let sender = {
                let mut state = shared
                    .state
                    .lock()
                    .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
                let role = state
                    .role
                    .ok_or_else(|| protocol_error("BTLE FIN arrived outside an attempt"))?;
                if !matches!(
                    (role, half),
                    (AttemptRole::Receiver, StreamHalf::Data)
                        | (AttemptRole::Sender, StreamHalf::Control)
                ) || state.gate.remote_send_eof
                    || !state.credit.inbound_is_clear()
                {
                    return Err(protocol_error("BTLE stream FIN is not eligible"));
                }
                let partial = match half {
                    StreamHalf::Data => state.data_receive.assembly.is_some(),
                    StreamHalf::Control => state.control_receive.assembly.is_some(),
                };
                if partial {
                    return Err(protocol_error("BTLE stream FIN interrupts a frame"));
                }
                state.gate.remote_send_eof = true;
                match half {
                    StreamHalf::Data => shared.data_inbound_tx.clone(),
                    StreamHalf::Control => shared.control_inbound_tx.clone(),
                }
            };
            sender
                .try_send(InboundItem::Eof)
                .map_err(|_| protocol_error("BTLE EOF queue is occupied"))
        }
        TAG_REQUEST
        | TAG_RESPONSE_MORE
        | TAG_RESPONSE_COMPLETE
        | TAG_FINISH
        | TAG_FINISH_ACK
        | TAG_REJECT_BOUNDS
        | TAG_REJECT_PROTOCOL => handle_ordered_inbound(shared, tag, body),
        TAG_EVENT_WAKE => {
            if !body.is_empty() {
                return Err(remote_bounds("BTLE Event wake body is not empty"));
            }
            {
                let mut state = shared
                    .state
                    .lock()
                    .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
                state
                    .credit
                    .note_precredit_event(shared.contact.operation_timeout());
            }
            shared.event_wake_pending.store(true, Ordering::Release);
            shared.event_wake.notify_one();
            shared.credit_changed.notify_one();
            Ok(())
        }
        _ => Err(protocol_error("BTLE mux received an invalid active tag")),
    }
}

fn handle_ordered_inbound(
    shared: &Arc<SharedMux>,
    tag: u8,
    body: Vec<u8>,
) -> Result<(), ContactError> {
    let (lane, payload) = parse_ordered_lane(&body)?;
    let lane_index = usize::from(lane);
    let starts_event_turn = {
        let mut state = shared
            .state
            .lock()
            .map_err(|_| protocol_error("BTLE mux state lock is poisoned"))?;
        let phase = state.ordered_phase[lane_index];
        let queued_outer_request = lane == 0
            && matches!(phase, OrderedPhase::Idle | OrderedPhase::Processing)
            && tag == TAG_REQUEST
            && body.len() <= shared.maximum_frame_bytes as usize;
        let queued_outer_finish = lane == 0
            && (phase == OrderedPhase::Processing
                || (phase == OrderedPhase::Idle
                    && state.ordered_phase[1] == OrderedPhase::Processing))
            && tag == TAG_FINISH
            && payload.is_empty();
        let starts_event_turn = lane == 1
            && shared.local_role == LocalRole::Responder
            && phase == OrderedPhase::Disabled
            && tag == TAG_REQUEST
            && body.len() <= shared.maximum_frame_bytes as usize;
        let queued_event_request = lane == 1
            && phase == OrderedPhase::Processing
            && tag == TAG_REQUEST
            && body.len() <= shared.maximum_frame_bytes as usize;
        if !queued_outer_request
            && !queued_outer_finish
            && !starts_event_turn
            && !queued_event_request
            && !phase.permits_header(
                tag,
                u32::try_from(body.len())
                    .map_err(|_| remote_bounds("BTLE ordered body length overflows"))?,
            )
        {
            return Err(protocol_error(
                "BTLE ordered record differs from its lane operation",
            ));
        }
        state.ordered_phase[lane_index] = if queued_outer_finish {
            OrderedPhase::ProcessingAndQueuedFinish
        } else if (queued_outer_request || queued_event_request)
            && phase == OrderedPhase::Processing
        {
            OrderedPhase::ProcessingAndQueuedRequest
        } else {
            OrderedPhase::Processing
        };
        if lane == 1 {
            state.event_started = true;
            state
                .credit
                .note_precredit_event(shared.contact.operation_timeout());
        }
        starts_event_turn
    };
    if lane == 1 {
        shared.credit_changed.notify_one();
    }
    shared.ordered_inbound_tx[lane_index]
        .try_send(OrderedInbound {
            tag,
            payload: payload.to_vec(),
        })
        .map_err(|_| protocol_error("BTLE ordered receive queue is occupied"))?;
    if starts_event_turn {
        shared.event_request_pending.store(true, Ordering::Release);
        shared.event_request.notify_one();
    }
    Ok(())
}

struct OrderedOperationGuard<'a> {
    active: &'a AtomicBool,
    shared: &'a SharedMux,
    completed: bool,
}

struct CloseOnDrop {
    shared: Arc<SharedMux>,
    armed: bool,
}

impl CloseOnDrop {
    fn new(shared: &Arc<SharedMux>) -> Self {
        Self {
            shared: Arc::clone(shared),
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.shared.close();
        }
    }
}

impl OrderedOperationGuard<'_> {
    fn complete(&mut self) {
        self.completed = true;
    }
}

impl Drop for OrderedOperationGuard<'_> {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
        if !self.completed {
            self.shared.close();
        }
    }
}

struct BtleOrderedLane {
    shared: Arc<SharedMux>,
    lane: u8,
    operation_active: AtomicBool,
}

impl BtleOrderedLane {
    fn new(shared: Arc<SharedMux>, lane: u8) -> Self {
        Self {
            shared,
            lane,
            operation_active: AtomicBool::new(false),
        }
    }

    fn require_role(&self, required: LocalRole) -> Result<(), ContactError> {
        if self.shared.local_role == required {
            Ok(())
        } else {
            Err(protocol_error(
                "BTLE ordered operation uses the wrong local role",
            ))
        }
    }

    fn maximum_payload(&self) -> usize {
        self.shared.maximum_frame_bytes.saturating_sub(1) as usize
    }

    async fn run_operation<T>(
        &self,
        operation: impl std::future::Future<Output = Result<T, ContactError>>,
    ) -> Result<T, ContactError> {
        if self
            .operation_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(ContactError::new(
                ContactErrorKind::Invariant,
                "BTLE ordered lane already has an active operation",
            ));
        }
        let mut guard = OrderedOperationGuard {
            active: &self.operation_active,
            shared: &self.shared,
            completed: false,
        };
        self.shared.ensure_open()?;
        let result = timeout(self.shared.contact.operation_timeout(), operation)
            .await
            .unwrap_or_else(|_| {
                Err(ContactError::new(
                    ContactErrorKind::Timeout,
                    "BTLE ordered lane operation timed out",
                ))
            });
        if result.is_ok() {
            guard.complete();
        }
        result
    }

    async fn request_checked(
        &self,
        request: &[u8],
        total_limit: usize,
        before_write: ContactPreflight<'_>,
    ) -> Result<Vec<u8>, ContactError> {
        let maximum = self.maximum_payload();
        if request.len() > maximum || request.len() > total_limit {
            return Err(ContactError::new(
                ContactErrorKind::Bounds,
                "BTLE ordered request exceeds its exchange bound",
            ));
        }
        let response_maximum = maximum.min(total_limit.saturating_sub(request.len()));
        self.run_operation(async {
            self.shared.begin_ordered_wait(
                self.lane,
                OrderedPhase::AwaitingResponse {
                    maximum: response_maximum,
                },
            )?;
            self.shared
                .write_ordered_checked(self.lane, TAG_REQUEST, request, before_write)
                .await?;
            let inbound = self.shared.receive_ordered(self.lane).await?;
            match inbound.tag {
                TAG_RESPONSE_MORE | TAG_RESPONSE_COMPLETE => {
                    self.shared.complete_ordered_write(self.lane)?;
                    Ok(inbound.payload)
                }
                TAG_REJECT_BOUNDS => Err(ContactError::new(
                    ContactErrorKind::RemoteBounds,
                    "BTLE peer rejected ordered exchange bounds",
                )),
                TAG_REJECT_PROTOCOL => Err(ContactError::new(
                    ContactErrorKind::Protocol,
                    "BTLE peer rejected ordered exchange",
                )),
                _ => Err(protocol_error(
                    "BTLE ordered response has an invalid marker",
                )),
            }
        })
        .await
    }

    async fn respond(
        &self,
        total_limit: usize,
        handler: ContactRequestHandler<'_>,
    ) -> Result<bool, ContactError> {
        let maximum = self.maximum_payload();
        self.run_operation(async {
            let maximum = maximum.min(total_limit);
            let queued = self
                .shared
                .begin_ordered_request_receive(self.lane, maximum)?;
            let inbound = self.shared.receive_ordered(self.lane).await?;
            if inbound.tag != TAG_REQUEST {
                return Err(protocol_error("BTLE ordered request has an invalid marker"));
            }
            if queued && inbound.payload.len() > maximum {
                self.shared
                    .write_ordered(self.lane, TAG_REJECT_BOUNDS, &[])
                    .await?;
                return Err(ContactError::new(
                    ContactErrorKind::Bounds,
                    "queued BTLE ordered request exceeds its exchange bound",
                ));
            }
            let (response, complete) = match handler(&inbound.payload) {
                Ok(response) => response,
                Err(error) => {
                    let _ = self
                        .shared
                        .write_ordered(self.lane, TAG_REJECT_PROTOCOL, &[])
                        .await;
                    return Err(error);
                }
            };
            let response_maximum = maximum.min(total_limit.saturating_sub(inbound.payload.len()));
            if response.len() > response_maximum {
                self.shared
                    .write_ordered(self.lane, TAG_REJECT_BOUNDS, &[])
                    .await?;
                return Err(ContactError::new(
                    ContactErrorKind::Bounds,
                    "BTLE ordered response exceeds its exchange bound",
                ));
            }
            self.shared
                .write_ordered(
                    self.lane,
                    if complete {
                        TAG_RESPONSE_COMPLETE
                    } else {
                        TAG_RESPONSE_MORE
                    },
                    &response,
                )
                .await?;
            self.shared.complete_ordered_write(self.lane)?;
            Ok(complete)
        })
        .await
    }

    async fn finish_initiator(&self) -> Result<(), ContactError> {
        self.require_role(LocalRole::Initiator)?;
        self.run_operation(async {
            self.shared
                .begin_ordered_wait(self.lane, OrderedPhase::AwaitingFinishAck)?;
            self.shared
                .write_ordered(self.lane, TAG_FINISH, &[])
                .await?;
            let inbound = self.shared.receive_ordered(self.lane).await?;
            if inbound.tag != TAG_FINISH_ACK || !inbound.payload.is_empty() {
                return Err(protocol_error(
                    "BTLE ordered finish acknowledgement is invalid",
                ));
            }
            self.shared.finish_ordered_lane(self.lane)
        })
        .await?;
        if self.lane == 0 {
            self.shared.close();
        }
        Ok(())
    }

    async fn finish_responder(&self) -> Result<(), ContactError> {
        self.require_role(LocalRole::Responder)?;
        self.run_operation(async {
            self.shared
                .begin_ordered_wait(self.lane, OrderedPhase::AwaitingFinish)?;
            let inbound = self.shared.receive_ordered(self.lane).await?;
            if inbound.tag != TAG_FINISH || !inbound.payload.is_empty() {
                return Err(protocol_error("BTLE ordered finish request is invalid"));
            }
            self.shared
                .write_ordered(self.lane, TAG_FINISH_ACK, &[])
                .await?;
            self.shared.finish_ordered_lane(self.lane)
        })
        .await?;
        if self.lane == 1 {
            return Ok(());
        }
        let mut close_on_drop = CloseOnDrop::new(&self.shared);
        let mut closed = self.shared.closed.subscribe();
        if *closed.borrow() {
            close_on_drop.disarm();
            return Ok(());
        }
        let result = match timeout(self.shared.contact.operation_timeout(), closed.changed()).await
        {
            Ok(Ok(())) if *closed.borrow() => Ok(()),
            _ => {
                self.shared.close();
                Err(ContactError::new(
                    ContactErrorKind::Timeout,
                    "BTLE responder did not observe final peer close",
                ))
            }
        };
        if result.is_ok() {
            close_on_drop.disarm();
        }
        result
    }
}

impl OrderedContact for BtleOrderedLane {
    fn peer_evidence(&self) -> CarrierPeerEvidence {
        self.shared.peer_evidence.clone()
    }

    fn max_frame_bytes(&self) -> usize {
        self.maximum_payload()
    }

    fn request_with_total_limit<'a>(
        &'a self,
        request: &'a [u8],
        total_limit: usize,
    ) -> ContactFuture<'a, Vec<u8>> {
        self.request_with_total_limit_checked(request, total_limit, Box::new(|| Ok(())))
    }

    fn request_with_total_limit_checked<'a>(
        &'a self,
        request: &'a [u8],
        total_limit: usize,
        before_write: ContactPreflight<'a>,
    ) -> ContactFuture<'a, Vec<u8>> {
        Box::pin(async move {
            self.request_checked(request, total_limit, before_write)
                .await
        })
    }

    fn respond_once_with_total_limit<'a>(
        &'a self,
        total_limit: usize,
        handler: ContactRequestHandler<'a>,
    ) -> ContactFuture<'a, bool> {
        Box::pin(async move { self.respond(total_limit, handler).await })
    }

    fn finish_as_initiator(&self) -> ContactFuture<'_, ()> {
        Box::pin(async move { self.finish_initiator().await })
    }

    fn finish_as_responder(&self) -> ContactFuture<'_, ()> {
        Box::pin(async move { self.finish_responder().await })
    }

    fn close(&self) {
        self.shared.close();
    }
}

impl Drop for BtleOrderedLane {
    fn drop(&mut self) {
        if self.lane != 1 {
            return;
        }
        let turn_is_active = self
            .shared
            .state
            .lock()
            .ok()
            .is_none_or(|state| state.ordered_phase[1] != OrderedPhase::Disabled);
        if turn_is_active {
            self.shared.close();
        }
    }
}

/// One active framed BTLE mux with an internal Profile-5 transport adapter.
pub(crate) struct BtleMux {
    shared: Arc<SharedMux>,
    outer: Arc<BtleOrderedLane>,
}

impl Drop for BtleMux {
    fn drop(&mut self) {
        self.shared.close();
    }
}

impl BtleMux {
    pub(crate) async fn activate(
        contact: Arc<dyn FramedContact>,
        role: LocalRole,
        local_offer: u32,
        peer_evidence: CarrierPeerEvidence,
    ) -> Result<Self, ContactError> {
        let maximum_frame_bytes = u32::try_from(contact.max_frame_bytes()).map_err(|_| {
            ContactError::new(
                ContactErrorKind::Bounds,
                "BTLE physical frame bound overflows",
            )
        })?;
        let selected_fragment_bytes =
            negotiate_mux(&contact, role, local_offer, maximum_frame_bytes).await?;
        let (writer, writer_rx) = mpsc::channel(16);
        let (data_inbound_tx, data_inbound) = mpsc::channel(1);
        let (control_inbound_tx, control_inbound) = mpsc::channel(1);
        let (outer_inbound_tx, outer_inbound) = mpsc::channel(2);
        let (event_inbound_tx, event_inbound) = mpsc::channel(2);
        let (closed, _) = watch::channel(false);
        let shared = Arc::new(SharedMux {
            contact,
            peer_evidence,
            local_role: role,
            selected_fragment_bytes,
            maximum_frame_bytes,
            writer,
            state: Mutex::new(RuntimeState::default()),
            data_inbound: AsyncMutex::new(data_inbound),
            control_inbound: AsyncMutex::new(control_inbound),
            data_inbound_tx,
            control_inbound_tx,
            ordered_inbound: [
                AsyncMutex::new(outer_inbound),
                AsyncMutex::new(event_inbound),
            ],
            ordered_inbound_tx: [outer_inbound_tx, event_inbound_tx],
            closed,
            credit_changed: tokio::sync::Notify::new(),
            event_wake_pending: AtomicBool::new(false),
            event_wake: tokio::sync::Notify::new(),
            event_request_pending: AtomicBool::new(false),
            event_request: tokio::sync::Notify::new(),
            outbound_wake_pending: AtomicBool::new(false),
            event_turn_completed: AtomicBool::new(false),
        });
        let outer = Arc::new(BtleOrderedLane::new(Arc::clone(&shared), 0));
        tokio::spawn(writer_loop(Arc::clone(&shared), writer_rx));
        tokio::spawn(reader_loop(Arc::clone(&shared)));
        Ok(Self { shared, outer })
    }

    pub(crate) fn outer_contact(&self) -> Arc<dyn OrderedContact> {
        Arc::clone(&self.outer) as Arc<dyn OrderedContact>
    }

    pub(crate) fn open_event_contact(&self) -> Result<Arc<dyn OrderedContact>, ContactError> {
        self.shared.open_event_lane()?;
        self.shared
            .event_request_pending
            .store(false, Ordering::Release);
        self.shared
            .outbound_wake_pending
            .store(false, Ordering::Release);
        Ok(Arc::new(BtleOrderedLane::new(Arc::clone(&self.shared), 1)))
    }

    pub(crate) async fn send_event_wake(&self) -> Result<(), ContactError> {
        if self.shared.local_role != LocalRole::Responder {
            return Err(protocol_error("BTLE Event wake uses the wrong local role"));
        }
        if self
            .shared
            .outbound_wake_pending
            .swap(true, Ordering::AcqRel)
        {
            return Ok(());
        }
        let mut close_on_drop = CloseOnDrop::new(&self.shared);
        let result = self
            .shared
            .write(
                SchedulingClass::EventStartOrWake,
                TAG_EVENT_WAKE,
                Vec::new(),
                WriteEffect::None,
            )
            .await;
        if result.is_err() {
            self.shared
                .outbound_wake_pending
                .store(false, Ordering::Release);
        } else {
            close_on_drop.disarm();
        }
        result
    }

    pub(crate) async fn wait_event_wake(&self) -> Result<(), ContactError> {
        if self.shared.local_role != LocalRole::Initiator {
            return Err(protocol_error("BTLE Event wake uses the wrong local role"));
        }
        loop {
            let event_wake = self.shared.event_wake.notified();
            tokio::pin!(event_wake);
            event_wake.as_mut().enable();
            if self.shared.event_wake_pending.swap(false, Ordering::AcqRel) {
                return Ok(());
            }
            let mut closed = self.shared.closed.subscribe();
            if *closed.borrow() {
                return Err(ContactError::new(
                    ContactErrorKind::Unavailable,
                    "BTLE mux closed while waiting for Event wake",
                ));
            }
            tokio::select! {
                biased;
                _ = closed.changed() => return Err(ContactError::new(
                    ContactErrorKind::Unavailable,
                    "BTLE mux closed while waiting for Event wake",
                )),
                _ = &mut event_wake => {},
            }
        }
    }

    pub(crate) async fn wait_event_request(&self) -> Result<(), ContactError> {
        if self.shared.local_role != LocalRole::Responder {
            return Err(protocol_error(
                "BTLE Event request wait uses the wrong local role",
            ));
        }
        loop {
            let event_request = self.shared.event_request.notified();
            tokio::pin!(event_request);
            event_request.as_mut().enable();
            if self
                .shared
                .event_request_pending
                .swap(false, Ordering::AcqRel)
            {
                return Ok(());
            }
            let mut closed = self.shared.closed.subscribe();
            if *closed.borrow() {
                return Err(ContactError::new(
                    ContactErrorKind::Unavailable,
                    "BTLE mux closed while waiting for Event request",
                ));
            }
            tokio::select! {
                biased;
                _ = closed.changed() => return Err(ContactError::new(
                    ContactErrorKind::Unavailable,
                    "BTLE mux closed while waiting for Event request",
                )),
                _ = &mut event_request => {},
            }
        }
    }

    pub(crate) fn stream_adapter(&self) -> Arc<BleL2capStreamV1Adapter> {
        Arc::new(BleL2capStreamV1Adapter {
            shared: Arc::clone(&self.shared),
        })
    }

    #[cfg(test)]
    pub(crate) fn selected_fragment_bytes(&self) -> u32 {
        self.shared.selected_fragment_bytes
    }
}

async fn negotiate_mux(
    contact: &Arc<dyn FramedContact>,
    role: LocalRole,
    local_offer: u32,
    maximum_frame_bytes: u32,
) -> Result<u32, ContactError> {
    if !valid_fragment_offer(local_offer)
        || local_offer + STREAM_FRAGMENT_FIXED_BYTES > maximum_frame_bytes
    {
        return Err(ContactError::new(
            ContactErrorKind::Configuration,
            "BTLE local mux fragment offer is invalid",
        ));
    }
    let encode = |value: u32| {
        let mut body = Vec::with_capacity(5);
        body.push(MUX_VERSION);
        body.extend_from_slice(&value.to_be_bytes());
        body
    };
    match role {
        LocalRole::Initiator => {
            contact
                .write_record(TAG_MUX_BEGIN, &encode(local_offer))
                .await?;
            let header = contact.read_header().await?;
            if header.tag != TAG_MUX_BEGIN_ACK || header.declared_length != 5 {
                return Err(protocol_error("BTLE mux begin acknowledgement is invalid"));
            }
            let body = contact.read_body_exact(5).await?;
            let version = body[0];
            let selected = u32::from_be_bytes(
                body[1..5]
                    .try_into()
                    .map_err(|_| protocol_error("BTLE mux selection is invalid"))?,
            );
            if version != MUX_VERSION
                || !valid_fragment_offer(selected)
                || selected > local_offer
                || selected + STREAM_FRAGMENT_FIXED_BYTES > maximum_frame_bytes
            {
                return Err(protocol_error("BTLE mux selected fragment is invalid"));
            }
            Ok(selected)
        }
        LocalRole::Responder => {
            let header = contact.read_header().await?;
            if header.tag != TAG_MUX_BEGIN || header.declared_length != 5 {
                return Err(protocol_error("BTLE mux begin is invalid"));
            }
            let body = contact.read_body_exact(5).await?;
            let version = body[0];
            let peer_offer = u32::from_be_bytes(
                body[1..5]
                    .try_into()
                    .map_err(|_| protocol_error("BTLE mux offer is invalid"))?,
            );
            let selected = select_fragment(version, local_offer, peer_offer, maximum_frame_bytes)?;
            contact
                .write_record(TAG_MUX_BEGIN_ACK, &encode(selected))
                .await?;
            Ok(selected)
        }
    }
}

pub(crate) struct BleL2capStreamV1Adapter {
    shared: Arc<SharedMux>,
}

impl BleL2capStreamV1Adapter {
    pub(crate) fn prearm_receive_attempt(&self) -> Result<(), ContactError> {
        self.shared.prearm_receiver()
    }
}

impl StreamTransportAdapter for BleL2capStreamV1Adapter {
    fn id(&self) -> StreamTransportId {
        StreamTransportId::BTLE_L2CAP_V1
    }

    fn capabilities(&self) -> StreamTransportCapabilities {
        StreamTransportCapabilities {
            reliable_ordered: true,
            full_duplex: true,
        }
    }

    fn health(&self) -> CandidateHealth {
        if *self.shared.closed.borrow() {
            CandidateHealth::Unavailable
        } else {
            CandidateHealth::Healthy
        }
    }

    fn operation_liveness(&self) -> OperationLiveness {
        OperationLiveness::AdapterManaged
    }

    fn attempt_hard_timeout(
        &self,
        pack_bytes: u64,
        authenticated_source_bytes: usize,
    ) -> Result<Duration, StreamTransportError> {
        crate::stream_transfer::profile5_btle_attempt_hard_timeout(
            pack_bytes,
            authenticated_source_bytes,
            self.checkpoint_batch_bytes(),
        )
        .map_err(|_| StreamTransportError::Bounds)
    }

    fn checkpoint_batch_bytes(&self) -> u32 {
        crate::stream_transfer::PROFILE5_PACK_TRANSPORT_FRAME_BYTES as u32
    }

    fn open_attempt<'a>(
        &'a self,
        request: AttemptOpenRequest,
    ) -> AdapterFuture<'a, Arc<dyn StreamAttempt>> {
        Box::pin(async move {
            let prearmed_ack = self
                .shared
                .begin_attempt(AttemptRole::Sender, request)
                .map_err(stream_error)?;
            debug_assert!(prearmed_ack.is_none());
            Ok(Arc::new(BtleSenderAttempt::new(Arc::clone(&self.shared)))
                as Arc<dyn StreamAttempt>)
        })
    }

    fn accept_attempt<'a>(
        &'a self,
        request: AttemptOpenRequest,
    ) -> AdapterFuture<'a, Arc<dyn StreamReceiveAttempt>> {
        Box::pin(async move {
            let prearmed_ack = self
                .shared
                .begin_attempt(AttemptRole::Receiver, request)
                .map_err(stream_error)?;
            let mut close_on_drop = CloseOnDrop::new(&self.shared);
            if let Some(acknowledgement) = prearmed_ack {
                self.shared
                    .send_fragment_ack(acknowledgement)
                    .await
                    .map_err(stream_error)?;
            }
            let attempt = Arc::new(BtleReceiverAttempt::new(Arc::clone(&self.shared)))
                as Arc<dyn StreamReceiveAttempt>;
            close_on_drop.disarm();
            Ok(attempt)
        })
    }
}

struct BtleSenderAttempt {
    shared: Arc<SharedMux>,
    data_finished: AtomicBool,
    control_eof: AtomicBool,
}

impl BtleSenderAttempt {
    fn new(shared: Arc<SharedMux>) -> Self {
        Self {
            shared,
            data_finished: AtomicBool::new(false),
            control_eof: AtomicBool::new(false),
        }
    }

    fn complete_if_ready(&self) -> Result<(), ContactError> {
        if self.data_finished.load(Ordering::Acquire) && self.control_eof.load(Ordering::Acquire) {
            self.shared.complete_facade()?;
        }
        Ok(())
    }
}

impl StreamAttempt for BtleSenderAttempt {
    fn send_data<'a>(&'a self, frame: &'a [u8]) -> AdapterFuture<'a, ()> {
        Box::pin(async move {
            self.shared
                .send_parts(StreamHalf::Data, frame, &[])
                .await
                .map_err(stream_error)
        })
    }

    fn send_data_parts<'a>(&'a self, prefix: &'a [u8], body: &'a [u8]) -> AdapterFuture<'a, ()> {
        Box::pin(async move {
            self.shared
                .send_parts(StreamHalf::Data, prefix, body)
                .await
                .map_err(stream_error)
        })
    }

    fn receive_control(&self) -> AdapterFuture<'_, Option<Vec<u8>>> {
        Box::pin(async move {
            let frame = self
                .shared
                .receive_frame(StreamHalf::Control)
                .await
                .map_err(stream_error)?;
            if frame.is_none() {
                self.control_eof.store(true, Ordering::Release);
                self.complete_if_ready().map_err(stream_error)?;
            }
            Ok(frame)
        })
    }

    fn finish_data(&self) -> AdapterFuture<'_, ()> {
        Box::pin(async move {
            self.shared
                .send_fin(StreamHalf::Data)
                .await
                .map_err(stream_error)?;
            self.data_finished.store(true, Ordering::Release);
            self.complete_if_ready().map_err(stream_error)
        })
    }

    fn cancel_data(&self) {
        self.shared.close();
    }
}

impl Drop for BtleSenderAttempt {
    fn drop(&mut self) {
        if !(self.data_finished.load(Ordering::Acquire) && self.control_eof.load(Ordering::Acquire))
        {
            self.shared.close();
        }
    }
}

struct BtleReceiverAttempt {
    shared: Arc<SharedMux>,
    data_eof: AtomicBool,
    control_finished: AtomicBool,
}

impl BtleReceiverAttempt {
    fn new(shared: Arc<SharedMux>) -> Self {
        Self {
            shared,
            data_eof: AtomicBool::new(false),
            control_finished: AtomicBool::new(false),
        }
    }

    fn complete_if_ready(&self) -> Result<(), ContactError> {
        if self.data_eof.load(Ordering::Acquire) && self.control_finished.load(Ordering::Acquire) {
            self.shared.complete_facade()?;
        }
        Ok(())
    }
}

impl StreamReceiveAttempt for BtleReceiverAttempt {
    fn receive_data(&self) -> AdapterFuture<'_, Option<Vec<u8>>> {
        Box::pin(async move {
            let frame = self
                .shared
                .receive_frame(StreamHalf::Data)
                .await
                .map_err(stream_error)?;
            if frame.is_none() {
                self.data_eof.store(true, Ordering::Release);
                self.complete_if_ready().map_err(stream_error)?;
            }
            Ok(frame)
        })
    }

    fn send_control<'a>(&'a self, frame: &'a [u8]) -> AdapterFuture<'a, ()> {
        Box::pin(async move {
            self.shared
                .send_parts(StreamHalf::Control, frame, &[])
                .await
                .map_err(stream_error)
        })
    }

    fn finish_control(&self) -> AdapterFuture<'_, ()> {
        Box::pin(async move {
            self.shared
                .send_fin(StreamHalf::Control)
                .await
                .map_err(stream_error)?;
            self.control_finished.store(true, Ordering::Release);
            self.complete_if_ready().map_err(stream_error)
        })
    }
}

impl Drop for BtleReceiverAttempt {
    fn drop(&mut self) {
        if !(self.data_eof.load(Ordering::Acquire) && self.control_finished.load(Ordering::Acquire))
        {
            self.shared.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aster_ble_l2cap::BleL2capContact;
    use aster_contact::{OrderedContact, TransientLocator};
    use tokio::io::duplex;

    #[test]
    fn parser_rejects_declared_lengths_before_body_allocation() {
        let fragment = 4096;
        for (tag, accepted) in [
            (TAG_MUX_BEGIN, vec![5]),
            (TAG_MUX_BEGIN_ACK, vec![5]),
            (TAG_STREAM_FRAGMENT, vec![18, 17 + fragment]),
            (TAG_STREAM_FRAGMENT_ACK, vec![13]),
            (TAG_STREAM_FIN, vec![1]),
            (TAG_EVENT_WAKE, vec![0]),
            (TAG_FINISH, vec![1]),
            (TAG_FINISH_ACK, vec![1]),
            (TAG_REJECT_BOUNDS, vec![1]),
            (TAG_REJECT_PROTOCOL, vec![1]),
        ] {
            for length in 0..=(17 + fragment + 1) {
                let result = validate_header(
                    FramedRecordHeader {
                        tag,
                        declared_length: length,
                    },
                    fragment,
                    17 + fragment,
                );
                let expected = if tag == TAG_STREAM_FRAGMENT {
                    (18..=17 + fragment).contains(&length)
                } else {
                    accepted.contains(&length)
                };
                assert_eq!(result.is_ok(), expected, "tag {tag}, len {length}");
            }
        }
        for tag in [TAG_REQUEST, TAG_RESPONSE_MORE, TAG_RESPONSE_COMPLETE] {
            assert!(
                validate_header(
                    FramedRecordHeader {
                        tag,
                        declared_length: 0
                    },
                    fragment,
                    17 + fragment,
                )
                .is_err()
            );
            assert!(
                validate_header(
                    FramedRecordHeader {
                        tag,
                        declared_length: 1
                    },
                    fragment,
                    17 + fragment,
                )
                .is_ok()
            );
        }
        assert!(
            validate_header(
                FramedRecordHeader {
                    tag: 14,
                    declared_length: 0
                },
                fragment,
                17 + fragment,
            )
            .is_err()
        );
    }

    #[test]
    fn parser_rejects_invalid_lane_half_and_active_phase_records() {
        assert!(parse_ordered_lane(&[0]).is_ok());
        assert!(parse_ordered_lane(&[1]).is_ok());
        assert!(parse_ordered_lane(&[2]).is_err());
        assert!(parse_stream_half(1).is_ok());
        assert!(parse_stream_half(2).is_ok());
        assert!(parse_stream_half(0).is_err());
        assert!(parse_stream_half(3).is_err());

        assert!(validate_active_phase(LocalRole::Initiator, TAG_EVENT_WAKE).is_ok());
        assert!(validate_active_phase(LocalRole::Responder, TAG_EVENT_WAKE).is_err());
        assert!(validate_active_phase(LocalRole::Initiator, TAG_MUX_BEGIN).is_err());
        assert!(validate_active_phase(LocalRole::Responder, TAG_MUX_BEGIN_ACK).is_err());
    }

    #[test]
    fn negotiation_selects_lower_valid_offer_that_fits_physical_frame() {
        for (local, peer, selected) in [
            (4096, 4096, 4096),
            (16 * 1024, 4096, 4096),
            (4096, 16 * 1024, 4096),
            (64 * 1024, 16 * 1024, 16 * 1024),
            (64 * 1024, 64 * 1024, 64 * 1024),
        ] {
            assert_eq!(
                select_fragment(MUX_VERSION, local, peer, 64 * 1024 + 17).unwrap(),
                selected
            );
        }
        assert!(select_fragment(2, 4096, 4096, 4113).is_err());
        assert!(select_fragment(MUX_VERSION, 4095, 4096, 4113).is_err());
        assert!(select_fragment(MUX_VERSION, 4096, 65_537, 70_000).is_err());
        assert!(select_fragment(MUX_VERSION, 4096, 4096, 4112).is_err());
    }

    #[test]
    fn reassembly_enforces_sequence_offsets_lengths_and_budget_before_allocation() {
        let mut half = ReceiveHalf::new(4 + 8192);
        assert!(
            half.accept(fragment(0, 8192, 0, 4096), 4096)
                .unwrap()
                .is_none()
        );
        assert_eq!(half.remaining_budget(), 0);
        assert_eq!(
            half.accept(fragment(0, 8192, 4096, 4096), 4096)
                .unwrap()
                .as_deref(),
            Some(vec![0x41; 8192].as_slice())
        );
        assert!(half.accept(fragment(1, 1, 0, 1), 4096).is_err());

        for bad in [
            fragment(1, 10, 1, 9),
            fragment(1, 10, 0, 4),
            fragment(1, 10, 0, 11),
        ] {
            let mut half = ReceiveHalf::new(100);
            assert!(half.accept(bad, 8).is_err());
        }

        let mut length_change = ReceiveHalf::new(100);
        assert!(
            length_change
                .accept(fragment(0, 10, 0, 8), 8)
                .unwrap()
                .is_none()
        );
        assert!(length_change.accept(fragment(0, 11, 8, 3), 8).is_err());

        let mut repeat = ReceiveHalf::new(100);
        assert!(repeat.accept(fragment(0, 10, 0, 8), 8).unwrap().is_none());
        assert!(repeat.accept(fragment(0, 10, 0, 8), 8).is_err());

        let mut overflow = ReceiveHalf::new(u64::MAX);
        assert!(
            overflow
                .accept(
                    Fragment {
                        sequence: 0,
                        frame_length: u32::MAX,
                        offset: u32::MAX,
                        bytes: vec![1],
                    },
                    4096,
                )
                .is_err()
        );

        let mut exhausted = ReceiveHalf::new(5);
        exhausted.next_sequence = u64::MAX;
        assert!(exhausted.accept(fragment(u64::MAX, 1, 0, 1), 4096).is_err());
        let mut send_exhausted = SendHalf {
            next_sequence: u64::MAX,
            remaining_budget: 5,
            active_frame: false,
        };
        send_exhausted.begin_frame(1).unwrap();
        assert!(send_exhausted.finish_frame().is_err());
    }

    #[test]
    fn receive_half_rejects_a_frame_above_the_profile5_record_bound() {
        let frame_length =
            u32::try_from(crate::stream_transfer::MAX_COMPOSITE_STREAM_DATA_BYTES + 1).unwrap();
        let mut half = ReceiveHalf::new(u64::MAX);

        let result = half.accept(
            Fragment {
                sequence: 0,
                frame_length,
                offset: 0,
                bytes: vec![0x41; 4096],
            },
            4096,
        );

        assert!(result.is_err());
    }

    #[test]
    fn peer_credit_is_exact_global_and_final_credit_waits_for_consumer() {
        let now = Instant::now();
        let attempt_deadline = now + Duration::from_secs(20);
        let key = FragmentAck {
            half: StreamHalf::Data,
            sequence: 7,
            next_offset: 4096,
        };
        let mut credit = CreditState::default();
        credit.reserve_outbound(key, attempt_deadline).unwrap();
        credit.arm_outbound(now, Duration::from_secs(5)).unwrap();
        assert!(credit.reserve_outbound(key, attempt_deadline).is_err());
        assert!(
            credit
                .accept_outbound_ack(FragmentAck {
                    next_offset: 1,
                    ..key
                })
                .is_err()
        );
        credit.accept_outbound_ack(key).unwrap();
        assert!(credit.accept_outbound_ack(key).is_err());

        credit.accept_inbound_fragment(key, true).unwrap();
        assert!(credit.take_eligible_inbound_ack().is_none());
        assert!(credit.accept_inbound_fragment(key, false).is_err());
        credit.consumer_took_final_frame(key).unwrap();
        assert_eq!(credit.take_eligible_inbound_ack(), Some(key));
        assert!(credit.is_clear());
    }

    #[test]
    fn opposite_direction_credit_does_not_block_fin() {
        let now = Instant::now();
        let key = FragmentAck {
            half: StreamHalf::Control,
            sequence: 0,
            next_offset: 1024,
        };
        let mut credit = CreditState::default();
        credit
            .reserve_outbound(key, now + Duration::from_secs(2))
            .unwrap();
        credit.arm_outbound(now, Duration::from_secs(1)).unwrap();
        assert!(credit.inbound_is_clear());
        assert!(!credit.outbound_is_clear());
        credit.accept_outbound_ack(key).unwrap();
        credit.accept_inbound_fragment(key, false).unwrap();
        assert!(credit.outbound_is_clear());
        assert!(!credit.inbound_is_clear());
    }

    #[test]
    fn acknowledgement_deadline_extends_once_and_stays_under_attempt_deadline() {
        let now = Instant::now();
        let key = FragmentAck {
            half: StreamHalf::Control,
            sequence: 3,
            next_offset: 9,
        };
        let mut credit = CreditState::default();
        credit
            .reserve_outbound(key, now + Duration::from_secs(8))
            .unwrap();
        credit.arm_outbound(now, Duration::from_secs(5)).unwrap();
        assert_eq!(
            credit.outbound_deadline(),
            Some(now + Duration::from_secs(5))
        );
        credit.note_precredit_event(Duration::from_secs(5));
        assert_eq!(
            credit.outbound_deadline(),
            Some(now + Duration::from_secs(8))
        );
        credit.note_precredit_event(Duration::from_secs(5));
        assert_eq!(
            credit.outbound_deadline(),
            Some(now + Duration::from_secs(8))
        );
    }

    #[test]
    fn acknowledgement_deadline_starts_when_the_physical_write_completes() {
        let reserved_at = Instant::now();
        let write_completed_at = reserved_at + Duration::from_secs(7);
        let key = FragmentAck {
            half: StreamHalf::Data,
            sequence: 4,
            next_offset: 4096,
        };
        let mut credit = CreditState::default();
        credit
            .reserve_outbound(key, reserved_at + Duration::from_secs(30))
            .unwrap();
        credit.note_precredit_event(Duration::from_secs(5));

        credit
            .arm_outbound(write_completed_at, Duration::from_secs(5))
            .unwrap();

        assert_eq!(
            credit.outbound_deadline(),
            Some(write_completed_at + Duration::from_secs(10))
        );
    }

    #[tokio::test]
    async fn local_event_start_extends_the_outbound_acknowledgement_deadline() {
        let (initiator_mux, _responder_mux) = mux_pair(4096).await;
        let now = Instant::now();
        let key = FragmentAck {
            half: StreamHalf::Data,
            sequence: 6,
            next_offset: 4096,
        };
        {
            let mut state = initiator_mux.shared.state.lock().unwrap();
            state
                .credit
                .reserve_outbound(key, now + Duration::from_secs(10))
                .unwrap();
            state
                .credit
                .arm_outbound(now, Duration::from_secs(2))
                .unwrap();
        }
        initiator_mux.shared.open_event_lane().unwrap();

        assert_eq!(
            initiator_mux.shared.scheduling_class(1).unwrap(),
            SchedulingClass::EventStartOrWake
        );
        assert_eq!(
            initiator_mux
                .shared
                .state
                .lock()
                .unwrap()
                .credit
                .outbound_deadline(),
            Some(now + Duration::from_secs(4))
        );
    }

    #[test]
    fn fast_ack_before_deadline_arm_needs_no_deadline() {
        let now = Instant::now();
        let key = FragmentAck {
            half: StreamHalf::Data,
            sequence: 5,
            next_offset: 4096,
        };
        let mut credit = CreditState::default();
        credit
            .reserve_outbound(key, now + Duration::from_secs(30))
            .unwrap();
        credit.accept_outbound_ack(key).unwrap();

        assert!(
            !credit
                .arm_outbound(now + Duration::from_secs(7), Duration::from_secs(5))
                .unwrap()
        );
        assert_eq!(credit.outbound_deadline(), None);
    }

    #[test]
    fn writer_scheduler_uses_the_approved_priority_and_blob_yield() {
        let mut scheduler = WriterScheduler::default();
        scheduler.push(SchedulingClass::Blob, 7).unwrap();
        scheduler
            .push(SchedulingClass::EventStartOrWake, 6)
            .unwrap();
        scheduler.push(SchedulingClass::ActiveEvent, 2).unwrap();
        scheduler.push(SchedulingClass::ActiveEvent, 4).unwrap();
        scheduler.push(SchedulingClass::FragmentAck, 3).unwrap();
        scheduler.push(SchedulingClass::Required, 1).unwrap();
        scheduler.latch_precredit_event();
        assert_eq!(scheduler.pop(), Some(1));
        assert_eq!(scheduler.pop(), Some(2));
        assert_eq!(scheduler.pop(), Some(3));
        assert_eq!(scheduler.pop(), Some(4));

        scheduler.blob_yield_due = true;
        assert_eq!(scheduler.pop(), Some(7));
        assert_eq!(scheduler.pop(), Some(6));
        scheduler.push(SchedulingClass::Blob, 8).unwrap();
        assert_eq!(scheduler.pop(), Some(8));
        assert!(scheduler.pop().is_none());
    }

    #[test]
    fn attempt_gate_rejects_overlap_and_reopens_after_clean_finish() {
        let mut gate = AttemptGate::default();
        gate.begin().unwrap();
        assert!(gate.begin().is_err());
        gate.local_send_eof = true;
        gate.remote_send_eof = true;
        gate.facade_complete = true;
        assert!(gate.finish_if_clean(true, true).unwrap());
        gate.begin().unwrap();

        let mut send = SendHalf {
            next_sequence: 4,
            ..SendHalf::default()
        };
        let mut receive = ReceiveHalf::new(0);
        receive.next_sequence = 9;
        send.reset_budget(300).unwrap();
        receive.reset_budget(400).unwrap();
        assert_eq!((send.next_sequence, receive.next_sequence), (4, 9));
    }

    #[tokio::test]
    async fn btle_stream_adapter_fragments_full_duplex_and_reopens_sequential_attempt() {
        let (initiator_mux, responder_mux) = mux_pair(4096).await;
        assert_eq!(initiator_mux.selected_fragment_bytes(), 4096);
        assert_eq!(responder_mux.selected_fragment_bytes(), 4096);
        let initiator = initiator_mux.stream_adapter();
        let responder = responder_mux.stream_adapter();
        assert_eq!(initiator.id(), StreamTransportId::BTLE_L2CAP_V1);
        assert_eq!(
            initiator.operation_liveness(),
            OperationLiveness::AdapterManaged
        );
        assert_eq!(
            initiator.checkpoint_batch_bytes(),
            crate::stream_transfer::PROFILE5_PACK_TRANSPORT_FRAME_BYTES as u32
        );

        run_stream_attempt(initiator.as_ref(), responder.as_ref(), 0x31).await;
        run_stream_attempt(initiator.as_ref(), responder.as_ref(), 0x52).await;
    }

    #[tokio::test]
    async fn btle_stream_adapter_accepts_first_fragment_before_receiver_arms_attempt() {
        let (initiator_mux, responder_mux, writes) =
            mux_pair_with_write_gate(4096, LocalRole::Initiator).await;
        let initiator = initiator_mux.stream_adapter();
        let responder = responder_mux.stream_adapter();
        let request = AttemptOpenRequest {
            deadline: Instant::now() + Duration::from_secs(10),
            max_data_bytes: 32 * 1024,
            max_control_bytes: 16 * 1024,
        };
        responder.prearm_receive_attempt().unwrap();
        let sender = initiator.open_attempt(request).await.unwrap();
        writes.block_next.store(true, Ordering::Release);
        let send_attempt = Arc::clone(&sender);
        let send = tokio::spawn(async move { send_attempt.send_data(&[0x41; 1024]).await });
        writes.entered.acquire().await.unwrap().forget();
        let receiver = responder.accept_attempt(request).await.unwrap();
        writes.release.add_permits(1);
        assert_eq!(
            receiver.receive_data().await.unwrap(),
            Some(vec![0x41; 1024])
        );
        send.await.unwrap().unwrap();
        let (finished, eof) = tokio::join!(sender.finish_data(), receiver.receive_data());
        finished.unwrap();
        assert_eq!(eof.unwrap(), None);
        let (finished, eof) = tokio::join!(receiver.finish_control(), sender.receive_control());
        finished.unwrap();
        assert_eq!(eof.unwrap(), None);
    }

    #[tokio::test]
    async fn cancelling_prearmed_ack_closes_the_active_attempt() {
        let (initiator_mux, responder_mux, writes) =
            mux_pair_with_write_gate(4096, LocalRole::Responder).await;
        let responder_mux = Arc::new(responder_mux);
        let initiator = initiator_mux.stream_adapter();
        let responder = responder_mux.stream_adapter();
        let request = AttemptOpenRequest {
            deadline: Instant::now() + Duration::from_secs(10),
            max_data_bytes: 32 * 1024,
            max_control_bytes: 16 * 1024,
        };
        responder.prearm_receive_attempt().unwrap();
        let sender = initiator.open_attempt(request).await.unwrap();
        let send = tokio::spawn({
            let sender = Arc::clone(&sender);
            async move { sender.send_data(&[0x41; 8192]).await }
        });
        timeout(Duration::from_secs(1), async {
            loop {
                if responder_mux
                    .shared
                    .state
                    .lock()
                    .unwrap()
                    .prearmed_data_fragment
                    .is_some()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("first fragment must arrive before receiver activation");

        writes.block_next.store(true, Ordering::Release);
        let accept = tokio::spawn({
            let responder = Arc::clone(&responder);
            async move { responder.accept_attempt(request).await }
        });
        writes.entered.acquire().await.unwrap().forget();
        accept.abort();
        assert!(matches!(accept.await, Err(error) if error.is_cancelled()));
        writes.release.add_permits(1);

        assert_eq!(responder.health(), CandidateHealth::Unavailable);
        assert!(send.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn local_stream_send_is_rejected_after_fin() {
        let (initiator_mux, responder_mux) = mux_pair(4096).await;
        let initiator = initiator_mux.stream_adapter();
        let responder = responder_mux.stream_adapter();
        let request = AttemptOpenRequest {
            deadline: Instant::now() + Duration::from_secs(10),
            max_data_bytes: 1024,
            max_control_bytes: 1024,
        };
        let sender = initiator.open_attempt(request).await.unwrap();
        let receiver = responder.accept_attempt(request).await.unwrap();
        let (finished, eof) = tokio::join!(sender.finish_data(), receiver.receive_data());
        finished.unwrap();
        assert_eq!(eof.unwrap(), None);

        let error = timeout(Duration::from_millis(100), sender.send_data(b"later"))
            .await
            .expect("send after FIN must return without carrier I/O")
            .unwrap_err();
        assert_eq!(error, StreamTransportError::Closed);
    }

    #[tokio::test]
    async fn duplicate_remote_fin_is_rejected_after_eof_is_consumed() {
        let (initiator_mux, responder_mux) = mux_pair(4096).await;
        let initiator = initiator_mux.stream_adapter();
        let responder = responder_mux.stream_adapter();
        let request = AttemptOpenRequest {
            deadline: Instant::now() + Duration::from_secs(10),
            max_data_bytes: 1024,
            max_control_bytes: 1024,
        };
        let _sender = initiator.open_attempt(request).await.unwrap();
        let receiver = responder.accept_attempt(request).await.unwrap();

        handle_inbound(
            &responder_mux.shared,
            TAG_STREAM_FIN,
            vec![half_byte(StreamHalf::Data)],
        )
        .await
        .unwrap();
        assert_eq!(receiver.receive_data().await.unwrap(), None);
        let error = handle_inbound(
            &responder_mux.shared,
            TAG_STREAM_FIN,
            vec![half_byte(StreamHalf::Data)],
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), ContactErrorKind::Protocol);
    }

    #[tokio::test]
    async fn remote_fragment_is_rejected_after_fin() {
        let (initiator_mux, responder_mux) = mux_pair(4096).await;
        let initiator = initiator_mux.stream_adapter();
        let responder = responder_mux.stream_adapter();
        let request = AttemptOpenRequest {
            deadline: Instant::now() + Duration::from_secs(10),
            max_data_bytes: 1024,
            max_control_bytes: 1024,
        };
        let _sender = initiator.open_attempt(request).await.unwrap();
        let receiver = responder.accept_attempt(request).await.unwrap();

        handle_inbound(
            &responder_mux.shared,
            TAG_STREAM_FIN,
            vec![half_byte(StreamHalf::Data)],
        )
        .await
        .unwrap();
        assert_eq!(receiver.receive_data().await.unwrap(), None);
        let mut fragment = Vec::with_capacity(18);
        fragment.push(half_byte(StreamHalf::Data));
        fragment.extend_from_slice(&0_u64.to_be_bytes());
        fragment.extend_from_slice(&1_u32.to_be_bytes());
        fragment.extend_from_slice(&0_u32.to_be_bytes());
        fragment.push(0x41);
        let error = handle_inbound(&responder_mux.shared, TAG_STREAM_FRAGMENT, fragment)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ContactErrorKind::Protocol);
    }

    #[tokio::test]
    async fn facade_completion_error_closes_the_mux() {
        let (initiator_mux, _responder_mux) = mux_pair(4096).await;
        let request = AttemptOpenRequest {
            deadline: Instant::now() + Duration::from_secs(10),
            max_data_bytes: 1024,
            max_control_bytes: 1024,
        };
        initiator_mux
            .shared
            .begin_attempt(AttemptRole::Sender, request)
            .unwrap();
        let attempt = BtleSenderAttempt::new(Arc::clone(&initiator_mux.shared));
        {
            let mut state = initiator_mux.shared.state.lock().unwrap();
            state.gate.local_send_eof = true;
            state.gate.remote_send_eof = true;
            state.data_send.active_frame = true;
        }
        attempt.data_finished.store(true, Ordering::Release);
        attempt.control_eof.store(true, Ordering::Release);

        assert_eq!(
            attempt.complete_if_ready().unwrap_err().kind(),
            ContactErrorKind::Protocol
        );
        drop(attempt);
        assert!(*initiator_mux.shared.closed.borrow());
    }

    #[tokio::test]
    async fn ordered_facades_preserve_checked_exchange_and_reopen_event_turns() {
        let (initiator_mux, responder_mux) = mux_pair(4096).await;
        let initiator_outer = initiator_mux.outer_contact();
        let responder_outer = responder_mux.outer_contact();
        let checked = Arc::new(AtomicBool::new(false));
        let responder = tokio::spawn({
            let responder_outer = Arc::clone(&responder_outer);
            let checked = Arc::clone(&checked);
            async move {
                responder_outer
                    .respond_once_with_total_limit(
                        64,
                        Box::new(move |request| {
                            assert!(checked.load(Ordering::Acquire));
                            assert_eq!(request, b"outer-request");
                            Ok((b"outer-response".to_vec(), false))
                        }),
                    )
                    .await
                    .unwrap()
            }
        });
        let response = initiator_outer
            .request_with_total_limit_checked(
                b"outer-request",
                64,
                Box::new({
                    let checked = Arc::clone(&checked);
                    move || {
                        checked.store(true, Ordering::Release);
                        Ok(())
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(response, b"outer-response");
        assert!(!responder.await.unwrap());

        for value in [0x21, 0x42] {
            let initiator_event = initiator_mux.open_event_contact().unwrap();
            let responder_event = responder_mux.open_event_contact().unwrap();
            let request = [value];
            let response = tokio::join!(
                initiator_event.request_with_total_limit(&request, 8),
                responder_event.respond_once_with_total_limit(
                    8,
                    Box::new(move |request| Ok((vec![request[0] + 1], true))),
                )
            );
            assert_eq!(response.0.unwrap(), vec![value + 1]);
            assert!(response.1.unwrap());
            let finished = tokio::join!(
                initiator_event.finish_as_initiator(),
                responder_event.finish_as_responder()
            );
            finished.0.unwrap();
            finished.1.unwrap();
            assert_eq!(
                initiator_mux.stream_adapter().health(),
                CandidateHealth::Healthy
            );
        }
    }

    #[tokio::test]
    async fn completed_event_turn_yields_one_blob_fragment_before_the_next_turn() {
        let (initiator_mux, responder_mux, writes) =
            mux_pair_with_write_gate(4096, LocalRole::Initiator).await;
        let initiator_event = initiator_mux.open_event_contact().unwrap();
        let responder_event = responder_mux.open_event_contact().unwrap();
        let finished = tokio::join!(
            initiator_event.finish_as_initiator(),
            responder_event.finish_as_responder(),
        );
        finished.0.unwrap();
        finished.1.unwrap();
        drop((initiator_event, responder_event));

        let request = AttemptOpenRequest {
            deadline: Instant::now() + Duration::from_secs(10),
            max_data_bytes: 4096,
            max_control_bytes: 4096,
        };
        let sender = initiator_mux
            .stream_adapter()
            .open_attempt(request)
            .await
            .unwrap();
        let _receiver = responder_mux
            .stream_adapter()
            .accept_attempt(request)
            .await
            .unwrap();
        writes.records.lock().unwrap().clear();
        writes.block_next.store(true, Ordering::Release);

        let outer = initiator_mux.outer_contact();
        let outer_request =
            tokio::spawn(async move { outer.request_with_total_limit(b"required", 32).await });
        timeout(Duration::from_secs(1), writes.entered.acquire())
            .await
            .expect("required write must reach the physical boundary")
            .unwrap()
            .forget();

        let blob = tokio::spawn({
            let sender = Arc::clone(&sender);
            async move { sender.send_data(&[0x5a; 1024]).await }
        });
        let next_event = initiator_mux.open_event_contact().unwrap();
        let event = tokio::spawn({
            let next_event = Arc::clone(&next_event);
            async move { next_event.request_with_total_limit(b"next", 16).await }
        });
        timeout(Duration::from_secs(1), async {
            while initiator_mux.shared.writer.capacity() > 14 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("Blob and Event writes must queue behind the required write");
        writes.release.add_permits(1);

        timeout(Duration::from_secs(1), async {
            while writes.records.lock().unwrap().len() < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("queued writes must reach the physical boundary");
        let records = writes.records.lock().unwrap().clone();
        assert_eq!(records[0], (TAG_REQUEST, Some(0)));
        assert_eq!(records[1].0, TAG_STREAM_FRAGMENT);
        assert_eq!(records[2], (TAG_REQUEST, Some(1)));

        outer_request.abort();
        blob.abort();
        event.abort();
        drop((next_event, sender));
    }

    #[tokio::test]
    async fn event_turn_passes_while_final_fragment_credit_waits_for_consumer() {
        let (initiator_mux, responder_mux) = mux_pair(4096).await;
        let initiator_adapter = initiator_mux.stream_adapter();
        let responder_adapter = responder_mux.stream_adapter();
        let request = AttemptOpenRequest {
            deadline: Instant::now() + Duration::from_secs(10),
            max_data_bytes: 16 * 1024,
            max_control_bytes: 1024,
        };
        let sender = initiator_adapter.open_attempt(request).await.unwrap();
        let receiver = responder_adapter.accept_attempt(request).await.unwrap();
        let send = tokio::spawn({
            let sender = Arc::clone(&sender);
            async move {
                let frame = vec![0x71; 2048];
                sender.send_data(&frame).await
            }
        });
        timeout(Duration::from_secs(1), async {
            loop {
                let pending = responder_mux
                    .shared
                    .state
                    .lock()
                    .unwrap()
                    .credit
                    .inbound
                    .is_some();
                if pending {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!send.is_finished());

        let initiator_event = initiator_mux.open_event_contact().unwrap();
        let responder_event = responder_mux.open_event_contact().unwrap();
        let event_request = [0x33];
        let event = tokio::join!(
            initiator_event.request_with_total_limit(&event_request, 8),
            responder_event.respond_once_with_total_limit(
                8,
                Box::new(|request| Ok((vec![request[0] + 1], true))),
            )
        );
        assert_eq!(event.0.unwrap(), vec![0x34]);
        assert!(event.1.unwrap());
        let event_finish = tokio::join!(
            initiator_event.finish_as_initiator(),
            responder_event.finish_as_responder()
        );
        event_finish.0.unwrap();
        event_finish.1.unwrap();
        assert!(!send.is_finished());

        let expected = vec![0x71; 2048];
        assert_eq!(
            receiver.receive_data().await.unwrap().as_deref(),
            Some(expected.as_slice())
        );
        send.await.unwrap().unwrap();
        let (finished, eof) = tokio::join!(sender.finish_data(), receiver.receive_data());
        finished.unwrap();
        assert_eq!(eof.unwrap(), None);
        let (finished, eof) = tokio::join!(receiver.finish_control(), sender.receive_control());
        finished.unwrap();
        assert_eq!(eof.unwrap(), None);
    }

    #[tokio::test]
    async fn event_wake_coalesces_and_outer_finish_observes_peer_close() {
        let (initiator_mux, responder_mux) = mux_pair(4096).await;
        responder_mux.send_event_wake().await.unwrap();
        responder_mux.send_event_wake().await.unwrap();
        initiator_mux.wait_event_wake().await.unwrap();

        let initiator_event = initiator_mux.open_event_contact().unwrap();
        let responder_event = responder_mux.open_event_contact().unwrap();
        let event_finish = tokio::join!(
            initiator_event.finish_as_initiator(),
            responder_event.finish_as_responder()
        );
        event_finish.0.unwrap();
        event_finish.1.unwrap();

        let initiator_outer = initiator_mux.outer_contact();
        let responder_outer = responder_mux.outer_contact();
        let outer_finish = tokio::join!(
            initiator_outer.finish_as_initiator(),
            responder_outer.finish_as_responder()
        );
        outer_finish.0.unwrap();
        outer_finish.1.unwrap();
        assert_eq!(
            initiator_mux.stream_adapter().health(),
            CandidateHealth::Unavailable
        );
        assert_eq!(
            responder_mux.stream_adapter().health(),
            CandidateHealth::Unavailable
        );
    }

    #[tokio::test]
    async fn cancelling_blocked_event_wake_closes_the_mux() {
        let (_initiator_mux, responder_mux, writes) =
            mux_pair_with_write_gate(4096, LocalRole::Responder).await;
        let responder_mux = Arc::new(responder_mux);
        writes.block_next.store(true, Ordering::Release);
        let wake = tokio::spawn({
            let responder_mux = Arc::clone(&responder_mux);
            async move { responder_mux.send_event_wake().await }
        });

        writes.entered.acquire().await.unwrap().forget();
        wake.abort();
        assert!(wake.await.unwrap_err().is_cancelled());

        assert_eq!(
            responder_mux.stream_adapter().health(),
            CandidateHealth::Unavailable
        );
        writes.release.add_permits(1);
    }

    #[tokio::test]
    async fn responder_observes_pending_event_request_without_opening_a_turn() {
        let (initiator_mux, responder_mux) = mux_pair(4096).await;
        let initiator_event = initiator_mux.open_event_contact().unwrap();
        let request = tokio::spawn({
            let initiator_event = Arc::clone(&initiator_event);
            async move { initiator_event.request_with_total_limit(b"event", 16).await }
        });

        timeout(Duration::from_secs(1), responder_mux.wait_event_request())
            .await
            .expect("pending Event request signal")
            .unwrap();

        let responder_event = responder_mux.open_event_contact().unwrap();
        assert!(
            responder_event
                .respond_once_with_total_limit(
                    16,
                    Box::new(|request| Ok((request.to_vec(), true))),
                )
                .await
                .unwrap()
        );
        assert_eq!(request.await.unwrap().unwrap(), b"event");
        let finished = tokio::join!(
            initiator_event.finish_as_initiator(),
            responder_event.finish_as_responder(),
        );
        finished.0.unwrap();
        finished.1.unwrap();
    }

    #[tokio::test]
    async fn event_lane_allows_bidirectional_exchanges_in_one_turn() {
        let (initiator_mux, responder_mux) = mux_pair(4096).await;
        let initiator_event = initiator_mux.open_event_contact().unwrap();
        let responder_event = responder_mux.open_event_contact().unwrap();

        let first = tokio::join!(
            initiator_event.request_with_total_limit(b"first", 16),
            responder_event.respond_once_with_total_limit(
                16,
                Box::new(|request| Ok((request.to_vec(), false))),
            ),
        );
        assert_eq!(first.0.unwrap(), b"first");
        assert!(!first.1.unwrap());

        let reverse = tokio::join!(
            responder_event.request_with_total_limit(b"reverse", 16),
            initiator_event.respond_once_with_total_limit(
                16,
                Box::new(|request| Ok((request.to_vec(), true))),
            ),
        );
        assert_eq!(reverse.0.unwrap(), b"reverse");
        assert!(reverse.1.unwrap());

        let finished = tokio::join!(
            initiator_event.finish_as_initiator(),
            responder_event.finish_as_responder(),
        );
        finished.0.unwrap();
        finished.1.unwrap();
    }

    #[tokio::test]
    async fn event_lane_buffers_response_and_reverse_request_received_back_to_back() {
        let (initiator_mux, _responder_mux) = mux_pair(4096).await;
        let _event = initiator_mux.open_event_contact().unwrap();
        {
            let mut state = initiator_mux.shared.state.lock().unwrap();
            state.ordered_phase[1] = OrderedPhase::AwaitingResponse { maximum: 16 };
            state.event_started = true;
        }

        handle_ordered_inbound(
            &initiator_mux.shared,
            TAG_RESPONSE_COMPLETE,
            [vec![1], b"response".to_vec()].concat(),
        )
        .unwrap();
        handle_ordered_inbound(
            &initiator_mux.shared,
            TAG_REQUEST,
            [vec![1], b"reverse".to_vec()].concat(),
        )
        .unwrap();

        assert_eq!(
            initiator_mux
                .shared
                .receive_ordered(1)
                .await
                .unwrap()
                .payload,
            b"response"
        );
        initiator_mux.shared.complete_ordered_write(1).unwrap();
        assert!(
            initiator_mux
                .shared
                .begin_ordered_request_receive(1, 16)
                .unwrap()
        );
        assert_eq!(
            initiator_mux
                .shared
                .receive_ordered(1)
                .await
                .unwrap()
                .payload,
            b"reverse"
        );
    }

    #[tokio::test]
    async fn queued_request_above_exact_limit_is_rejected_before_handler() {
        let (initiator_mux, responder_mux, writes) =
            mux_pair_with_write_gate(4096, LocalRole::Initiator).await;
        writes.records.lock().unwrap().clear();
        let initiator_event = initiator_mux.open_event_contact().unwrap();
        let responder_event = responder_mux.open_event_contact().unwrap();
        let responder = tokio::spawn(async move {
            let first = responder_event
                .respond_once_with_total_limit(
                    64,
                    Box::new(|request| Ok((request.to_vec(), false))),
                )
                .await?;
            let reverse = responder_event
                .request_with_total_limit(&[0x41; 32], 64)
                .await;
            Ok::<_, ContactError>((first, reverse))
        });
        assert_eq!(
            initiator_event
                .request_with_total_limit(b"first", 64)
                .await
                .unwrap(),
            b"first"
        );
        timeout(Duration::from_secs(1), async {
            loop {
                if initiator_mux.shared.state.lock().unwrap().ordered_phase[1]
                    == OrderedPhase::Processing
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("reverse request queued");

        let handler_called = Arc::new(AtomicBool::new(false));
        let result = initiator_event
            .respond_once_with_total_limit(
                16,
                Box::new({
                    let handler_called = Arc::clone(&handler_called);
                    move |_| {
                        handler_called.store(true, Ordering::Release);
                        Ok((Vec::new(), true))
                    }
                }),
            )
            .await;

        assert!(result.is_err());
        assert!(!handler_called.load(Ordering::Acquire));
        assert!(
            writes
                .records
                .lock()
                .unwrap()
                .iter()
                .any(|record| record.0 == TAG_REJECT_BOUNDS)
        );
        let (first, reverse) = responder.await.unwrap().unwrap();
        assert!(!first);
        assert_eq!(reverse.unwrap_err().kind(), ContactErrorKind::RemoteBounds);
    }

    #[tokio::test]
    async fn outer_lane_allows_two_sequential_profile_directions() {
        let (initiator_mux, responder_mux) = mux_pair(4096).await;
        let initiator_outer = initiator_mux.outer_contact();
        let responder_outer = responder_mux.outer_contact();

        let second_request_started = Arc::new(tokio::sync::Notify::new());
        let responder_followup = tokio::spawn({
            let responder_outer = Arc::clone(&responder_outer);
            let second_request_started = Arc::clone(&second_request_started);
            async move {
                let first = responder_outer
                    .respond_once_with_total_limit(
                        32,
                        Box::new(|request| Ok(([request, b"-ack"].concat(), true))),
                    )
                    .await?;
                let second = responder_outer
                    .request_with_total_limit_checked(
                        b"plan-2",
                        32,
                        Box::new(move || {
                            second_request_started.notify_one();
                            Ok(())
                        }),
                    )
                    .await?;
                Ok::<_, ContactError>((first, second))
            }
        });
        assert_eq!(
            initiator_outer
                .request_with_total_limit(b"plan-1", 32)
                .await
                .unwrap(),
            b"plan-1-ack"
        );
        second_request_started.notified().await;
        assert!(
            initiator_outer
                .respond_once_with_total_limit(
                    32,
                    Box::new(|request| Ok(([request, b"-ack"].concat(), true))),
                )
                .await
                .unwrap()
        );
        let (first, second) = responder_followup.await.unwrap().unwrap();
        assert!(first);
        assert_eq!(second, b"plan-2-ack");

        let finish = tokio::join!(
            initiator_outer.finish_as_initiator(),
            responder_outer.finish_as_responder()
        );
        finish.0.unwrap();
        finish.1.unwrap();
    }

    #[tokio::test]
    async fn outer_lane_queues_finish_received_while_response_completes() {
        let (initiator_mux, responder_mux, writes) =
            mux_pair_with_write_gate(4096, LocalRole::Responder).await;
        let initiator_outer = initiator_mux.outer_contact();
        let responder_outer = responder_mux.outer_contact();
        writes.block_after_next.store(true, Ordering::Release);

        let response = tokio::spawn({
            let responder_outer = Arc::clone(&responder_outer);
            async move {
                responder_outer
                    .respond_once_with_total_limit(
                        32,
                        Box::new(|request| Ok((request.to_vec(), true))),
                    )
                    .await
            }
        });
        assert_eq!(
            initiator_outer
                .request_with_total_limit(b"request", 32)
                .await
                .unwrap(),
            b"request"
        );
        timeout(Duration::from_secs(1), writes.entered.acquire())
            .await
            .expect("response must reach the peer before local completion")
            .unwrap()
            .forget();

        let finish_initiator = tokio::spawn({
            let initiator_outer = Arc::clone(&initiator_outer);
            async move { initiator_outer.finish_as_initiator().await }
        });
        timeout(Duration::from_secs(1), async {
            while responder_mux.shared.state.lock().unwrap().ordered_phase[0]
                != OrderedPhase::ProcessingAndQueuedFinish
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("final FIN must queue while the response completes");

        writes.release.add_permits(1);
        assert!(response.await.unwrap().unwrap());
        let finish_responder =
            tokio::spawn(async move { responder_outer.finish_as_responder().await });
        finish_initiator.await.unwrap().unwrap();
        finish_responder.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn outer_lane_queues_finish_while_event_response_completes() {
        let (initiator_mux, responder_mux, writes) =
            mux_pair_with_write_gate(4096, LocalRole::Responder).await;
        let initiator_outer = initiator_mux.outer_contact();
        let responder_outer = responder_mux.outer_contact();
        let initiator_event = initiator_mux.open_event_contact().unwrap();
        let responder_event = responder_mux.open_event_contact().unwrap();
        writes.block_after_next.store(true, Ordering::Release);

        let response = tokio::spawn({
            let responder_event = Arc::clone(&responder_event);
            async move {
                responder_event
                    .respond_once_with_total_limit(
                        32,
                        Box::new(|request| Ok((request.to_vec(), true))),
                    )
                    .await
            }
        });
        assert_eq!(
            initiator_event
                .request_with_total_limit(b"event", 32)
                .await
                .unwrap(),
            b"event"
        );
        timeout(Duration::from_secs(1), writes.entered.acquire())
            .await
            .expect("Event response must reach the peer before local completion")
            .unwrap()
            .forget();

        let finish_outer_initiator = tokio::spawn({
            let initiator_outer = Arc::clone(&initiator_outer);
            async move { initiator_outer.finish_as_initiator().await }
        });
        timeout(Duration::from_secs(1), async {
            while responder_mux.shared.state.lock().unwrap().ordered_phase[0]
                != OrderedPhase::ProcessingAndQueuedFinish
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("outer FIN must queue while the Event response completes");

        writes.release.add_permits(1);
        assert!(response.await.unwrap().unwrap());
        let finish_event = tokio::join!(
            initiator_event.finish_as_initiator(),
            responder_event.finish_as_responder()
        );
        finish_event.0.unwrap();
        finish_event.1.unwrap();
        let finish_outer_responder =
            tokio::spawn(async move { responder_outer.finish_as_responder().await });
        finish_outer_initiator.await.unwrap().unwrap();
        finish_outer_responder.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn finished_outer_lane_releases_the_physical_contacts() {
        let (initiator_mux, responder_mux, initiator_dropped, responder_dropped) =
            mux_pair_with_drop_observers(4096).await;
        let initiator_outer = initiator_mux.outer_contact();
        let responder_outer = responder_mux.outer_contact();

        let finish = tokio::join!(
            initiator_outer.finish_as_initiator(),
            responder_outer.finish_as_responder()
        );
        finish.0.unwrap();
        finish.1.unwrap();
        drop(initiator_outer);
        drop(responder_outer);
        drop(initiator_mux);
        drop(responder_mux);

        timeout(Duration::from_secs(1), async {
            while !initiator_dropped.load(Ordering::Acquire)
                || !responder_dropped.load(Ordering::Acquire)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("finished BTLE muxes must release their physical contacts");
    }

    #[tokio::test]
    async fn cancelling_responder_final_close_wait_closes_the_mux() {
        let (initiator_mux, responder_mux) = mux_pair(4096).await;
        let responder_mux = Arc::new(responder_mux);
        let responder_outer = responder_mux.outer_contact();
        initiator_mux
            .shared
            .begin_ordered_wait(0, OrderedPhase::AwaitingFinishAck)
            .unwrap();
        let finish = tokio::spawn(async move { responder_outer.finish_as_responder().await });
        timeout(Duration::from_secs(1), async {
            loop {
                if responder_mux.shared.state.lock().unwrap().ordered_phase[0]
                    == OrderedPhase::AwaitingFinish
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("responder must wait for the final finish request");

        initiator_mux
            .shared
            .write_ordered(0, TAG_FINISH, &[])
            .await
            .unwrap();
        timeout(Duration::from_secs(1), async {
            loop {
                if responder_mux.shared.state.lock().unwrap().ordered_phase[0]
                    == OrderedPhase::Finished
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("responder must send the final acknowledgement");
        assert!(!finish.is_finished());

        finish.abort();
        assert!(matches!(finish.await, Err(error) if error.is_cancelled()));
        assert_eq!(
            responder_mux.stream_adapter().health(),
            CandidateHealth::Unavailable
        );
    }

    #[tokio::test]
    async fn dropping_unfinished_muxes_releases_the_physical_contacts() {
        let (initiator_mux, responder_mux, initiator_dropped, responder_dropped) =
            mux_pair_with_drop_observers(4096).await;

        drop(initiator_mux);
        drop(responder_mux);

        timeout(Duration::from_secs(1), async {
            while !initiator_dropped.load(Ordering::Acquire)
                || !responder_dropped.load(Ordering::Acquire)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dropped BTLE muxes must release their physical contacts");
    }

    #[tokio::test]
    async fn closed_attempt_timers_release_the_physical_contacts() {
        let (initiator_mux, responder_mux, initiator_dropped, responder_dropped) =
            mux_pair_with_drop_observers(4096).await;
        let request = AttemptOpenRequest {
            deadline: Instant::now() + Duration::from_secs(600),
            max_data_bytes: 32 * 1024,
            max_control_bytes: 16 * 1024,
        };
        let sender = initiator_mux
            .stream_adapter()
            .open_attempt(request)
            .await
            .unwrap();
        let receiver = responder_mux
            .stream_adapter()
            .accept_attempt(request)
            .await
            .unwrap();

        drop(sender);
        drop(receiver);
        drop(initiator_mux);
        drop(responder_mux);

        timeout(Duration::from_secs(1), async {
            while !initiator_dropped.load(Ordering::Acquire)
                || !responder_dropped.load(Ordering::Acquire)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("closed BTLE attempt timers must release their physical contacts");
    }

    #[tokio::test]
    async fn already_closed_mux_rejects_new_waits_without_blocking() {
        let (initiator_mux, responder_mux) = mux_pair(4096).await;
        initiator_mux.shared.close();
        responder_mux.shared.close();
        timeout(Duration::from_secs(1), async {
            while Arc::strong_count(&initiator_mux.shared) != 2
                || Arc::strong_count(&responder_mux.shared) != 2
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("closed BTLE workers must exit");

        let (ordered, wake, request) = timeout(Duration::from_secs(1), async {
            tokio::join!(
                initiator_mux.shared.receive_ordered(0),
                initiator_mux.wait_event_wake(),
                responder_mux.wait_event_request(),
            )
        })
        .await
        .expect("already-closed BTLE waits must return");

        assert_eq!(ordered.unwrap_err().kind(), ContactErrorKind::Unavailable);
        assert_eq!(wake.unwrap_err().kind(), ContactErrorKind::Unavailable);
        assert_eq!(request.unwrap_err().kind(), ContactErrorKind::Unavailable);
    }

    #[tokio::test]
    async fn dropping_an_unfinished_event_facade_closes_all_pending_calls() {
        let (initiator_mux, responder_mux) = mux_pair(4096).await;
        let initiator_event = initiator_mux.open_event_contact().unwrap();
        let responder_event = responder_mux.open_event_contact().unwrap();
        drop(initiator_event);
        timeout(Duration::from_secs(1), async {
            while responder_mux.stream_adapter().health() != CandidateHealth::Unavailable {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let error = responder_event
            .respond_once_with_total_limit(8, Box::new(|_| Ok((Vec::new(), true))))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ContactErrorKind::Unavailable);
    }

    #[tokio::test]
    async fn cancelling_ordered_operation_closes_retained_mux() {
        let (initiator_mux, responder_mux) = mux_pair(4096).await;
        let initiator_event = initiator_mux.open_event_contact().unwrap();
        let request_contact = Arc::clone(&initiator_event);
        let request = tokio::spawn(async move {
            request_contact
                .request_with_total_limit(b"cancelled Event", 64)
                .await
        });

        timeout(Duration::from_secs(1), responder_mux.wait_event_request())
            .await
            .expect("peer must observe the ordered request")
            .expect("ordered request signal");
        request.abort();
        assert!(
            request
                .await
                .expect_err("request task must be cancelled")
                .is_cancelled(),
            "request task ended for a reason other than cancellation"
        );

        let mut closed = initiator_mux.shared.closed.subscribe();
        timeout(Duration::from_secs(1), async {
            if !*closed.borrow() {
                closed
                    .changed()
                    .await
                    .expect("mux close signal must remain available");
            }
        })
        .await
        .expect("cancelling an ordered operation must close the retained mux");
        assert!(*closed.borrow());
        drop(initiator_event);
    }

    #[tokio::test]
    async fn cancellation_during_mux_begin_closes_the_pending_activation() {
        let (initiator, responder) = ordered_pair(4096);
        let initiator_evidence = initiator.peer_evidence();
        let initiator = initiator.activate_framed().unwrap();
        let responder = responder.activate_framed().unwrap();
        let activation = tokio::spawn(async move {
            BtleMux::activate(initiator, LocalRole::Initiator, 4096, initiator_evidence).await
        });

        let header = responder.read_header().await.unwrap();
        assert_eq!(header.tag, TAG_MUX_BEGIN);
        responder.close();
        drop(responder);

        let result = timeout(Duration::from_secs(1), activation)
            .await
            .expect("pending mux activation must return")
            .expect("mux activation task must join");
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn data_cancellation_closes_a_blocked_fragment_write_and_pending_read() {
        let (initiator_mux, responder_mux) = mux_pair(4096).await;
        let initiator = initiator_mux.stream_adapter();
        let responder = responder_mux.stream_adapter();
        let request = AttemptOpenRequest {
            deadline: Instant::now() + Duration::from_secs(10),
            max_data_bytes: 32 * 1024,
            max_control_bytes: 16 * 1024,
        };
        let sender = initiator.open_attempt(request).await.unwrap();
        let receiver = responder.accept_attempt(request).await.unwrap();
        let send = tokio::spawn({
            let sender = Arc::clone(&sender);
            async move { sender.send_data(&vec![0x7a; 8192]).await }
        });

        timeout(Duration::from_secs(1), async {
            loop {
                if initiator_mux
                    .shared
                    .state
                    .lock()
                    .unwrap()
                    .credit
                    .outbound
                    .is_some()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("fragment write must wait for peer receipt");
        assert!(!send.is_finished());

        let read = tokio::spawn({
            let receiver = Arc::clone(&receiver);
            async move { receiver.receive_data().await }
        });
        sender.cancel_data();

        assert!(send.await.unwrap().is_err());
        assert!(read.await.unwrap().is_err());
        assert_eq!(initiator.health(), CandidateHealth::Unavailable);
        assert_eq!(responder.health(), CandidateHealth::Unavailable);
    }

    #[tokio::test]
    async fn receiver_drop_before_finish_control_closes_the_sender_wait() {
        let (initiator_mux, responder_mux) = mux_pair(4096).await;
        let initiator = initiator_mux.stream_adapter();
        let responder = responder_mux.stream_adapter();
        let request = AttemptOpenRequest {
            deadline: Instant::now() + Duration::from_secs(10),
            max_data_bytes: 1024,
            max_control_bytes: 1024,
        };
        let sender = initiator.open_attempt(request).await.unwrap();
        let receiver = responder.accept_attempt(request).await.unwrap();
        let (finished, eof) = tokio::join!(sender.finish_data(), receiver.receive_data());
        finished.unwrap();
        assert_eq!(eof.unwrap(), None);

        let control = tokio::spawn({
            let sender = Arc::clone(&sender);
            async move { sender.receive_control().await }
        });
        drop(receiver);

        assert!(
            timeout(Duration::from_secs(1), control)
                .await
                .expect("sender control wait must return")
                .expect("sender control task must join")
                .is_err()
        );
        assert_eq!(initiator.health(), CandidateHealth::Unavailable);
        assert_eq!(responder.health(), CandidateHealth::Unavailable);
    }

    #[tokio::test]
    async fn immutable_attempt_deadline_closes_both_facades_with_valid_traffic() {
        let (initiator_mux, responder_mux) = mux_pair(4096).await;
        let initiator = initiator_mux.stream_adapter();
        let responder = responder_mux.stream_adapter();
        let request = AttemptOpenRequest {
            deadline: Instant::now() + Duration::from_millis(50),
            max_data_bytes: 32 * 1024,
            max_control_bytes: 16 * 1024,
        };
        let sender = initiator.open_attempt(request).await.unwrap();
        let receiver = responder.accept_attempt(request).await.unwrap();
        let send = tokio::spawn({
            let sender = Arc::clone(&sender);
            async move { sender.send_data(&vec![0x63; 8192]).await }
        });

        timeout(Duration::from_secs(1), async {
            loop {
                if initiator_mux
                    .shared
                    .state
                    .lock()
                    .unwrap()
                    .credit
                    .outbound
                    .is_some()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("valid fragmented traffic must start before the attempt deadline");

        assert!(
            timeout(Duration::from_secs(1), send)
                .await
                .expect("attempt deadline must stop the sender")
                .expect("sender task must join")
                .is_err()
        );
        assert!(receiver.receive_data().await.is_err());
        assert_eq!(initiator.health(), CandidateHealth::Unavailable);
        assert_eq!(responder.health(), CandidateHealth::Unavailable);
    }

    async fn run_stream_attempt(
        initiator: &dyn StreamTransportAdapter,
        responder: &dyn StreamTransportAdapter,
        fill: u8,
    ) {
        let request = AttemptOpenRequest {
            deadline: Instant::now() + Duration::from_secs(10),
            max_data_bytes: 32 * 1024,
            max_control_bytes: 16 * 1024,
        };
        let sender = initiator.open_attempt(request).await.unwrap();
        let receiver = responder.accept_attempt(request).await.unwrap();
        let prefix = vec![fill; 3000];
        let body = vec![fill.wrapping_add(1); 6000];
        let (sent, received) = tokio::join!(
            sender.send_data_parts(&prefix, &body),
            receiver.receive_data()
        );
        sent.unwrap();
        let received = received.unwrap().expect("fragmented DATA frame");
        assert_eq!(&received[..prefix.len()], prefix.as_slice());
        assert_eq!(&received[prefix.len()..], body.as_slice());

        let control = vec![fill.wrapping_add(2); 5000];
        let (sent, received) =
            tokio::join!(receiver.send_control(&control), sender.receive_control());
        sent.unwrap();
        assert_eq!(received.unwrap().as_deref(), Some(control.as_slice()));

        let (finished, eof) = tokio::join!(sender.finish_data(), receiver.receive_data());
        finished.unwrap();
        assert_eq!(eof.unwrap(), None);
        let (finished, eof) = tokio::join!(receiver.finish_control(), sender.receive_control());
        finished.unwrap();
        assert_eq!(eof.unwrap(), None);
        drop(sender);
        drop(receiver);
    }

    fn ordered_pair(fragment: u32) -> (Arc<BleL2capContact>, Arc<BleL2capContact>) {
        let (left_io, right_io) = duplex(256 * 1024);
        let maximum = fragment as usize + STREAM_FRAGMENT_FIXED_BYTES as usize;
        let left = Arc::new(
            BleL2capContact::new_with_fragment_offer(
                left_io,
                TransientLocator::new(b"left-test".to_vec()).unwrap(),
                maximum,
                Duration::from_secs(2),
                fragment,
            )
            .unwrap(),
        );
        let right = Arc::new(
            BleL2capContact::new_with_fragment_offer(
                right_io,
                TransientLocator::new(b"right-test".to_vec()).unwrap(),
                maximum,
                Duration::from_secs(2),
                fragment,
            )
            .unwrap(),
        );
        (left, right)
    }

    async fn mux_pair(fragment: u32) -> (BtleMux, BtleMux) {
        let (left, right) = ordered_pair(fragment);
        let left_evidence = left.peer_evidence();
        let right_evidence = right.peer_evidence();
        let left = left.activate_framed().unwrap();
        let right = right.activate_framed().unwrap();
        let (left, right) = tokio::join!(
            BtleMux::activate(left, LocalRole::Initiator, fragment, left_evidence),
            BtleMux::activate(right, LocalRole::Responder, fragment, right_evidence),
        );
        (left.unwrap(), right.unwrap())
    }

    async fn mux_pair_with_drop_observers(
        fragment: u32,
    ) -> (BtleMux, BtleMux, Arc<AtomicBool>, Arc<AtomicBool>) {
        let (left, right) = ordered_pair(fragment);
        let left_evidence = left.peer_evidence();
        let right_evidence = right.peer_evidence();
        let left_dropped = Arc::new(AtomicBool::new(false));
        let right_dropped = Arc::new(AtomicBool::new(false));
        let left = Arc::new(DropObservedFramedContact {
            inner: left.activate_framed().unwrap(),
            dropped: Arc::clone(&left_dropped),
        }) as Arc<dyn FramedContact>;
        let right = Arc::new(DropObservedFramedContact {
            inner: right.activate_framed().unwrap(),
            dropped: Arc::clone(&right_dropped),
        }) as Arc<dyn FramedContact>;
        let (left, right) = tokio::join!(
            BtleMux::activate(left, LocalRole::Initiator, fragment, left_evidence),
            BtleMux::activate(right, LocalRole::Responder, fragment, right_evidence),
        );
        (left.unwrap(), right.unwrap(), left_dropped, right_dropped)
    }

    async fn mux_pair_with_write_gate(
        fragment: u32,
        gated_role: LocalRole,
    ) -> (BtleMux, BtleMux, Arc<WriteGate>) {
        let (left, right) = ordered_pair(fragment);
        let left_evidence = left.peer_evidence();
        let right_evidence = right.peer_evidence();
        let writes = Arc::new(WriteGate::default());
        let left = left.activate_framed().unwrap();
        let right = right.activate_framed().unwrap();
        let (left, right): (Arc<dyn FramedContact>, Arc<dyn FramedContact>) = match gated_role {
            LocalRole::Initiator => (
                Arc::new(WriteGatedFramedContact {
                    inner: left,
                    writes: Arc::clone(&writes),
                }),
                right,
            ),
            LocalRole::Responder => (
                left,
                Arc::new(WriteGatedFramedContact {
                    inner: right,
                    writes: Arc::clone(&writes),
                }),
            ),
        };
        let (left, right) = tokio::join!(
            BtleMux::activate(left, LocalRole::Initiator, fragment, left_evidence),
            BtleMux::activate(right, LocalRole::Responder, fragment, right_evidence),
        );
        (left.unwrap(), right.unwrap(), writes)
    }

    struct WriteGate {
        records: Mutex<Vec<(u8, Option<u8>)>>,
        block_next: AtomicBool,
        block_after_next: AtomicBool,
        entered: tokio::sync::Semaphore,
        release: tokio::sync::Semaphore,
    }

    impl Default for WriteGate {
        fn default() -> Self {
            Self {
                records: Mutex::new(Vec::new()),
                block_next: AtomicBool::new(false),
                block_after_next: AtomicBool::new(false),
                entered: tokio::sync::Semaphore::new(0),
                release: tokio::sync::Semaphore::new(0),
            }
        }
    }

    struct WriteGatedFramedContact {
        inner: Arc<dyn FramedContact>,
        writes: Arc<WriteGate>,
    }

    impl FramedContact for WriteGatedFramedContact {
        fn read_header(&self) -> ContactFuture<'_, FramedRecordHeader> {
            self.inner.read_header()
        }

        fn read_body_exact(&self, declared_length: u32) -> ContactFuture<'_, Vec<u8>> {
            self.inner.read_body_exact(declared_length)
        }

        fn write_record<'a>(&'a self, tag: u8, body: &'a [u8]) -> ContactFuture<'a, ()> {
            Box::pin(async move {
                if self.writes.block_next.swap(false, Ordering::AcqRel) {
                    self.writes.entered.add_permits(1);
                    self.writes
                        .release
                        .acquire()
                        .await
                        .map_err(|_| protocol_error("BTLE test write gate closed"))?
                        .forget();
                }
                self.writes
                    .records
                    .lock()
                    .unwrap()
                    .push((tag, body.first().copied()));
                self.inner.write_record(tag, body).await?;
                if self.writes.block_after_next.swap(false, Ordering::AcqRel) {
                    self.writes.entered.add_permits(1);
                    self.writes
                        .release
                        .acquire()
                        .await
                        .map_err(|_| protocol_error("BTLE test post-write gate closed"))?
                        .forget();
                }
                Ok(())
            })
        }

        fn max_frame_bytes(&self) -> usize {
            self.inner.max_frame_bytes()
        }

        fn operation_timeout(&self) -> Duration {
            self.inner.operation_timeout()
        }

        fn close(&self) {
            self.inner.close();
        }
    }

    struct DropObservedFramedContact {
        inner: Arc<dyn FramedContact>,
        dropped: Arc<AtomicBool>,
    }

    impl FramedContact for DropObservedFramedContact {
        fn read_header(&self) -> ContactFuture<'_, FramedRecordHeader> {
            self.inner.read_header()
        }

        fn read_body_exact(&self, declared_length: u32) -> ContactFuture<'_, Vec<u8>> {
            self.inner.read_body_exact(declared_length)
        }

        fn write_record<'a>(&'a self, tag: u8, body: &'a [u8]) -> ContactFuture<'a, ()> {
            self.inner.write_record(tag, body)
        }

        fn max_frame_bytes(&self) -> usize {
            self.inner.max_frame_bytes()
        }

        fn operation_timeout(&self) -> Duration {
            self.inner.operation_timeout()
        }

        fn close(&self) {
            self.inner.close();
        }
    }

    impl Drop for DropObservedFramedContact {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }

    fn fragment(sequence: u64, frame_length: u32, offset: u32, length: usize) -> Fragment {
        Fragment {
            sequence,
            frame_length,
            offset,
            bytes: vec![0x41; length],
        }
    }
}
