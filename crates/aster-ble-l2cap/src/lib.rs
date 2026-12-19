//! Bounded adapter-neutral ordered contact over an LE L2CAP byte stream.

#![forbid(unsafe_code)]

use aster_contact::{
    CarrierPeerEvidence, ContactError, ContactErrorKind, ContactFuture, ContactPreflight,
    ContactRequestHandler, FramedContact, FramedContactCapabilities, FramedRecordHeader,
    OrderedContact, TransientLocator,
};
use std::{
    io,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf, split},
    sync::watch,
    time::{Instant, timeout, timeout_at},
};

const TAG_REQUEST: u8 = 1;
const TAG_RESPONSE_MORE: u8 = 2;
const TAG_RESPONSE_COMPLETE: u8 = 3;
const TAG_FINISH: u8 = 4;
const TAG_FINISH_ACK: u8 = 5;
const TAG_REJECT_BOUNDS: u8 = 6;
const TAG_REJECT_PROTOCOL: u8 = 7;
const HEADER_BYTES: usize = 5;
const STREAM_FRAGMENT_FIXED_BYTES: usize = 17;

/// Minimum supported Blob fragment offer for framed BTLE.
pub const BTLE_BLOB_FRAGMENT_BYTES_MIN: u32 = 4 * 1024;

/// Default Blob fragment offer for framed BTLE.
pub const BTLE_BLOB_FRAGMENT_BYTES_DEFAULT: u32 = 16 * 1024;

/// Maximum supported Blob fragment offer for framed BTLE.
pub const BTLE_BLOB_FRAGMENT_BYTES_MAX: u32 = 64 * 1024;

trait AsyncContactIo: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> AsyncContactIo for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

type BoxedContactIo = Box<dyn AsyncContactIo>;
type ContactReadHalf = ReadHalf<BoxedContactIo>;
type ContactWriteHalf = WriteHalf<BoxedContactIo>;

/// One bounded ordered contact carried by an LE L2CAP byte stream.
pub struct BleL2capContact {
    io: Mutex<Option<BoxedContactIo>>,
    locator: TransientLocator,
    maximum_frame_bytes: usize,
    operation_timeout: Duration,
    offered_fragment_bytes: Option<u32>,
    operation_active: AtomicBool,
    close_state: Arc<CloseState>,
}

impl std::fmt::Debug for BleL2capContact {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BleL2capContact")
            .field("maximum_frame_bytes", &self.maximum_frame_bytes)
            .field("operation_timeout", &self.operation_timeout)
            .field("framed_capable", &self.offered_fragment_bytes.is_some())
            .field("locator", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl BleL2capContact {
    /// Wraps one already-connected ordered platform stream.
    pub fn new<T>(
        io: T,
        locator: TransientLocator,
        maximum_frame_bytes: usize,
        operation_timeout: Duration,
    ) -> Result<Self, ContactError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let offered_fragment_bytes = BTLE_BLOB_FRAGMENT_BYTES_DEFAULT
            .checked_add(STREAM_FRAGMENT_FIXED_BYTES as u32)
            .and_then(|required| {
                (usize::try_from(required).ok()? <= maximum_frame_bytes)
                    .then_some(BTLE_BLOB_FRAGMENT_BYTES_DEFAULT)
            });
        Self::build(
            io,
            locator,
            maximum_frame_bytes,
            operation_timeout,
            offered_fragment_bytes,
        )
    }

    /// Wraps one stream with an explicit lower-level fragment offer.
    pub fn new_with_fragment_offer<T>(
        io: T,
        locator: TransientLocator,
        maximum_frame_bytes: usize,
        operation_timeout: Duration,
        offered_fragment_bytes: u32,
    ) -> Result<Self, ContactError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if !(BTLE_BLOB_FRAGMENT_BYTES_MIN..=BTLE_BLOB_FRAGMENT_BYTES_MAX)
            .contains(&offered_fragment_bytes)
        {
            return Err(ContactError::new(
                ContactErrorKind::Configuration,
                "LE L2CAP fragment offer is outside its bound",
            ));
        }
        let required = usize::try_from(offered_fragment_bytes)
            .ok()
            .and_then(|fragment| fragment.checked_add(STREAM_FRAGMENT_FIXED_BYTES))
            .ok_or_else(|| {
                ContactError::new(
                    ContactErrorKind::Configuration,
                    "LE L2CAP fragment offer length overflows",
                )
            })?;
        if required > maximum_frame_bytes {
            return Err(ContactError::new(
                ContactErrorKind::Configuration,
                "LE L2CAP fragment offer exceeds the contact frame bound",
            ));
        }
        Self::build(
            io,
            locator,
            maximum_frame_bytes,
            operation_timeout,
            Some(offered_fragment_bytes),
        )
    }

    fn build<T>(
        io: T,
        locator: TransientLocator,
        maximum_frame_bytes: usize,
        operation_timeout: Duration,
        offered_fragment_bytes: Option<u32>,
    ) -> Result<Self, ContactError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if maximum_frame_bytes == 0 || maximum_frame_bytes > u32::MAX as usize {
            return Err(ContactError::new(
                ContactErrorKind::Configuration,
                "LE L2CAP contact frame bound is invalid",
            ));
        }
        if operation_timeout.is_zero() {
            return Err(ContactError::new(
                ContactErrorKind::Configuration,
                "LE L2CAP contact timeout is zero",
            ));
        }
        Ok(Self {
            io: Mutex::new(Some(Box::new(io))),
            locator,
            maximum_frame_bytes,
            operation_timeout,
            offered_fragment_bytes,
            operation_active: AtomicBool::new(false),
            close_state: Arc::new(CloseState::new()),
        })
    }

    fn ensure_open(&self) -> Result<(), ContactError> {
        self.close_state.ensure_open()
    }

    fn take_io(&self) -> Result<BoxedContactIo, ContactError> {
        self.io
            .lock()
            .map_err(|_| {
                ContactError::new(
                    ContactErrorKind::Invariant,
                    "LE L2CAP contact stream lock is poisoned",
                )
            })?
            .take()
            .ok_or_else(|| {
                ContactError::new(
                    ContactErrorKind::Invariant,
                    "LE L2CAP contact stream is unavailable",
                )
            })
    }

    fn restore_io(&self, io: BoxedContactIo) {
        if self.close_state.is_closed() {
            return;
        }
        if let Ok(mut slot) = self.io.lock()
            && !self.close_state.is_closed()
        {
            *slot = Some(io);
        }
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
                "LE L2CAP contact already has an active operation",
            ));
        }
        let _active = ActiveOperation::new(&self.operation_active);
        self.ensure_open()?;
        let mut close = self.close_state.subscribe();
        let result = tokio::select! {
            biased;
            _ = close.changed() => Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "LE L2CAP contact closed during operation",
            )),
            result = timeout(self.operation_timeout, operation) => match result {
                Ok(result) => result,
                Err(_) => Err(ContactError::new(
                    ContactErrorKind::Timeout,
                    "LE L2CAP contact operation timed out",
                )),
            }
        };
        if result.is_err() {
            // A failed or cancelled byte-stream operation leaves turn position
            // uncertain, so this contact cannot be safely reused.
            self.close();
        }
        result
    }

    async fn write_record(
        io: &mut dyn AsyncContactIo,
        tag: u8,
        payload: &[u8],
        maximum: usize,
    ) -> Result<(), ContactError> {
        if payload.len() > maximum {
            return Err(ContactError::new(
                ContactErrorKind::Bounds,
                "LE L2CAP contact frame exceeds its bound",
            ));
        }
        let length = u32::try_from(payload.len()).map_err(|_| {
            ContactError::new(ContactErrorKind::Bounds, "LE L2CAP frame length overflow")
        })?;
        let mut header = [0u8; HEADER_BYTES];
        header[0] = tag;
        header[1..].copy_from_slice(&length.to_be_bytes());
        io.write_all(&header).await.map_err(io_error)?;
        io.write_all(payload).await.map_err(io_error)?;
        io.flush().await.map_err(io_error)
    }

    async fn read_record(
        io: &mut dyn AsyncContactIo,
        maximum: usize,
    ) -> Result<(u8, Vec<u8>), ContactError> {
        let mut header = [0u8; HEADER_BYTES];
        io.read_exact(&mut header).await.map_err(io_error)?;
        let (tag, length) = decode_record_header(header, maximum)?;
        let mut payload = vec![0u8; length];
        io.read_exact(&mut payload).await.map_err(io_error)?;
        Ok((tag, payload))
    }
}

struct CloseState {
    closed: AtomicBool,
    signal: watch::Sender<bool>,
    framed_io: Mutex<Option<Weak<FramedIo>>>,
}

impl CloseState {
    fn new() -> Self {
        let (signal, _) = watch::channel(false);
        Self {
            closed: AtomicBool::new(false),
            signal,
            framed_io: Mutex::new(None),
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn ensure_open(&self) -> Result<(), ContactError> {
        if self.is_closed() {
            Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "LE L2CAP contact is closed",
            ))
        } else {
            Ok(())
        }
    }

    fn subscribe(&self) -> watch::Receiver<bool> {
        self.signal.subscribe()
    }

    fn register_framed_io(&self, io: &Arc<FramedIo>) -> Result<(), ContactError> {
        self.ensure_open()?;
        let mut registered = self.framed_io.lock().map_err(|_| {
            ContactError::new(
                ContactErrorKind::Invariant,
                "LE L2CAP framed close lock is poisoned",
            )
        })?;
        if registered.is_some() {
            return Err(ContactError::new(
                ContactErrorKind::Invariant,
                "LE L2CAP framed I/O is already registered",
            ));
        }
        *registered = Some(Arc::downgrade(io));
        drop(registered);
        if self.is_closed() {
            io.drop_idle_halves();
            return Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "LE L2CAP contact closed during activation",
            ));
        }
        Ok(())
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.signal.send_replace(true);
        let framed = self
            .framed_io
            .lock()
            .ok()
            .and_then(|registered| registered.as_ref().and_then(Weak::upgrade));
        if let Some(framed) = framed {
            framed.drop_idle_halves();
        }
    }
}

struct PendingRead {
    declared_length: u32,
    deadline: Instant,
}

struct FramedIo {
    reader: Mutex<Option<ContactReadHalf>>,
    writer: Mutex<Option<ContactWriteHalf>>,
    pending_read: Mutex<Option<PendingRead>>,
    read_active: AtomicBool,
    write_active: AtomicBool,
}

impl FramedIo {
    fn new(io: BoxedContactIo) -> Self {
        let (reader, writer) = split(io);
        Self {
            reader: Mutex::new(Some(reader)),
            writer: Mutex::new(Some(writer)),
            pending_read: Mutex::new(None),
            read_active: AtomicBool::new(false),
            write_active: AtomicBool::new(false),
        }
    }

    fn take_reader(&self) -> Result<ContactReadHalf, ContactError> {
        self.reader
            .lock()
            .map_err(|_| {
                ContactError::new(
                    ContactErrorKind::Invariant,
                    "LE L2CAP framed reader lock is poisoned",
                )
            })?
            .take()
            .ok_or_else(|| {
                ContactError::new(
                    ContactErrorKind::Invariant,
                    "LE L2CAP framed reader is unavailable",
                )
            })
    }

    fn restore_reader(
        &self,
        reader: ContactReadHalf,
        close_state: &CloseState,
    ) -> Result<(), ContactError> {
        if close_state.is_closed() {
            return Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "LE L2CAP contact closed during framed read",
            ));
        }
        let mut slot = self.reader.lock().map_err(|_| {
            ContactError::new(
                ContactErrorKind::Invariant,
                "LE L2CAP framed reader lock is poisoned",
            )
        })?;
        if slot.is_some() {
            return Err(ContactError::new(
                ContactErrorKind::Invariant,
                "LE L2CAP framed reader was restored twice",
            ));
        }
        if close_state.is_closed() {
            return Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "LE L2CAP contact closed during framed read",
            ));
        }
        *slot = Some(reader);
        Ok(())
    }

    fn take_writer(&self) -> Result<ContactWriteHalf, ContactError> {
        self.writer
            .lock()
            .map_err(|_| {
                ContactError::new(
                    ContactErrorKind::Invariant,
                    "LE L2CAP framed writer lock is poisoned",
                )
            })?
            .take()
            .ok_or_else(|| {
                ContactError::new(
                    ContactErrorKind::Invariant,
                    "LE L2CAP framed writer is unavailable",
                )
            })
    }

    fn restore_writer(
        &self,
        writer: ContactWriteHalf,
        close_state: &CloseState,
    ) -> Result<(), ContactError> {
        if close_state.is_closed() {
            return Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "LE L2CAP contact closed during framed write",
            ));
        }
        let mut slot = self.writer.lock().map_err(|_| {
            ContactError::new(
                ContactErrorKind::Invariant,
                "LE L2CAP framed writer lock is poisoned",
            )
        })?;
        if slot.is_some() {
            return Err(ContactError::new(
                ContactErrorKind::Invariant,
                "LE L2CAP framed writer was restored twice",
            ));
        }
        if close_state.is_closed() {
            return Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "LE L2CAP contact closed during framed write",
            ));
        }
        *slot = Some(writer);
        Ok(())
    }

    fn drop_idle_halves(&self) {
        if let Ok(mut reader) = self.reader.lock() {
            reader.take();
        }
        if let Ok(mut writer) = self.writer.lock() {
            writer.take();
        }
        if let Ok(mut pending) = self.pending_read.lock() {
            pending.take();
        }
    }

    fn take_pending_read(&self, declared_length: u32) -> Result<PendingRead, ContactError> {
        let mut pending = self.pending_read.lock().map_err(|_| {
            ContactError::new(
                ContactErrorKind::Invariant,
                "LE L2CAP pending record lock is poisoned",
            )
        })?;
        let Some(expected) = pending.as_ref() else {
            return Err(ContactError::new(
                ContactErrorKind::Invariant,
                "LE L2CAP framed body has no header",
            ));
        };
        if expected.declared_length != declared_length {
            return Err(ContactError::new(
                ContactErrorKind::Invariant,
                "LE L2CAP framed body length differs from its header",
            ));
        }
        Ok(pending.take().expect("checked pending record"))
    }
}

struct BleL2capFramedContact {
    io: Arc<FramedIo>,
    close_state: Arc<CloseState>,
    maximum_frame_bytes: usize,
    operation_timeout: Duration,
}

impl BleL2capFramedContact {
    async fn run_until<T>(
        &self,
        deadline: Instant,
        operation: impl std::future::Future<Output = Result<T, ContactError>>,
    ) -> Result<T, ContactError> {
        let mut close = self.close_state.subscribe();
        self.close_state.ensure_open()?;
        tokio::select! {
            biased;
            _ = close.changed() => Err(ContactError::new(
                ContactErrorKind::Unavailable,
                "LE L2CAP contact closed during framed operation",
            )),
            result = timeout_at(deadline, operation) => match result {
                Ok(result) => result,
                Err(_) => Err(ContactError::new(
                    ContactErrorKind::Timeout,
                    "LE L2CAP framed record timed out",
                )),
            }
        }
    }

    fn fail<T>(&self, error: ContactError) -> Result<T, ContactError> {
        self.close();
        Err(error)
    }
}

impl FramedContact for BleL2capFramedContact {
    fn read_header(&self) -> ContactFuture<'_, FramedRecordHeader> {
        Box::pin(async move {
            if self
                .io
                .read_active
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(ContactError::new(
                    ContactErrorKind::Invariant,
                    "LE L2CAP framed read is already active",
                ));
            }
            let active = FramedOperation::new(&self.io.read_active, &self.close_state);
            self.close_state.ensure_open()?;
            if self
                .io
                .pending_read
                .lock()
                .map_err(|_| {
                    ContactError::new(
                        ContactErrorKind::Invariant,
                        "LE L2CAP pending record lock is poisoned",
                    )
                })?
                .is_some()
            {
                return self.fail(ContactError::new(
                    ContactErrorKind::Invariant,
                    "LE L2CAP framed body is still pending",
                ));
            }
            let mut reader = self.io.take_reader()?;
            let deadline = Instant::now() + self.operation_timeout;
            let mut bytes = [0u8; HEADER_BYTES];
            let result = self
                .run_until(deadline, async {
                    reader.read_exact(&mut bytes).await.map_err(io_error)?;
                    let (tag, length) = decode_record_header(bytes, self.maximum_frame_bytes)?;
                    Ok(FramedRecordHeader {
                        tag,
                        declared_length: u32::try_from(length).map_err(|_| {
                            ContactError::new(
                                ContactErrorKind::RemoteBounds,
                                "LE L2CAP framed length overflows",
                            )
                        })?,
                    })
                })
                .await;
            let header = match result {
                Ok(header) => header,
                Err(error) => return self.fail(error),
            };
            if let Err(error) = self.io.restore_reader(reader, &self.close_state) {
                return self.fail(error);
            }
            let pending_result = self.io.pending_read.lock().map_err(|_| {
                ContactError::new(
                    ContactErrorKind::Invariant,
                    "LE L2CAP pending record lock is poisoned",
                )
            });
            let mut pending = match pending_result {
                Ok(pending) => pending,
                Err(error) => return self.fail(error),
            };
            *pending = Some(PendingRead {
                declared_length: header.declared_length,
                deadline,
            });
            active.complete();
            Ok(header)
        })
    }

    fn read_body_exact(&self, declared_length: u32) -> ContactFuture<'_, Vec<u8>> {
        Box::pin(async move {
            if self
                .io
                .read_active
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(ContactError::new(
                    ContactErrorKind::Invariant,
                    "LE L2CAP framed read is already active",
                ));
            }
            let active = FramedOperation::new(&self.io.read_active, &self.close_state);
            self.close_state.ensure_open()?;
            let pending = match self.io.take_pending_read(declared_length) {
                Ok(pending) => pending,
                Err(error) => return self.fail(error),
            };
            let length = usize::try_from(declared_length).map_err(|_| {
                ContactError::new(
                    ContactErrorKind::Bounds,
                    "LE L2CAP framed body length overflows",
                )
            })?;
            if length > self.maximum_frame_bytes {
                return self.fail(ContactError::new(
                    ContactErrorKind::Bounds,
                    "LE L2CAP framed body exceeds its bound",
                ));
            }
            let mut reader = self.io.take_reader()?;
            let mut body = vec![0u8; length];
            let result = self
                .run_until(pending.deadline, async {
                    reader.read_exact(&mut body).await.map_err(io_error)?;
                    Ok(())
                })
                .await;
            if let Err(error) = result {
                return self.fail(error);
            }
            if let Err(error) = self.io.restore_reader(reader, &self.close_state) {
                return self.fail(error);
            }
            active.complete();
            Ok(body)
        })
    }

    fn write_record<'a>(&'a self, tag: u8, body: &'a [u8]) -> ContactFuture<'a, ()> {
        Box::pin(async move {
            if body.len() > self.maximum_frame_bytes {
                return Err(ContactError::new(
                    ContactErrorKind::Bounds,
                    "LE L2CAP framed body exceeds its bound",
                ));
            }
            let declared_length = u32::try_from(body.len()).map_err(|_| {
                ContactError::new(
                    ContactErrorKind::Bounds,
                    "LE L2CAP framed body length overflows",
                )
            })?;
            if self
                .io
                .write_active
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(ContactError::new(
                    ContactErrorKind::Invariant,
                    "LE L2CAP framed write is already active",
                ));
            }
            let active = FramedOperation::new(&self.io.write_active, &self.close_state);
            self.close_state.ensure_open()?;
            let mut writer = self.io.take_writer()?;
            let mut header = [0u8; HEADER_BYTES];
            header[0] = tag;
            header[1..].copy_from_slice(&declared_length.to_be_bytes());
            let deadline = Instant::now() + self.operation_timeout;
            let result = self
                .run_until(deadline, async {
                    writer.write_all(&header).await.map_err(io_error)?;
                    writer.write_all(body).await.map_err(io_error)?;
                    writer.flush().await.map_err(io_error)
                })
                .await;
            if let Err(error) = result {
                return self.fail(error);
            }
            if let Err(error) = self.io.restore_writer(writer, &self.close_state) {
                return self.fail(error);
            }
            active.complete();
            Ok(())
        })
    }

    fn max_frame_bytes(&self) -> usize {
        self.maximum_frame_bytes
    }

    fn operation_timeout(&self) -> Duration {
        self.operation_timeout
    }

    fn close(&self) {
        self.close_state.close();
    }
}

fn decode_record_header(
    header: [u8; HEADER_BYTES],
    maximum: usize,
) -> Result<(u8, usize), ContactError> {
    let length = u32::from_be_bytes(header[1..].try_into().expect("four-byte length"));
    let length = usize::try_from(length).map_err(|_| {
        ContactError::new(
            ContactErrorKind::RemoteBounds,
            "LE L2CAP frame length overflow",
        )
    })?;
    if length > maximum {
        return Err(ContactError::new(
            ContactErrorKind::RemoteBounds,
            "LE L2CAP peer frame exceeds its bound",
        ));
    }
    Ok((header[0], length))
}

/// Exercises the production carrier-local record header and body bounds.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_inspect_record(input: &[u8], maximum: usize) -> bool {
    let Some(header) = input.get(..HEADER_BYTES) else {
        return false;
    };
    let header = <[u8; HEADER_BYTES]>::try_from(header).expect("header has exact width");
    let Ok((_, length)) = decode_record_header(header, maximum) else {
        return false;
    };
    let Some(end) = HEADER_BYTES.checked_add(length) else {
        return false;
    };
    input.get(HEADER_BYTES..end).is_some()
}

struct ActiveOperation<'a> {
    active: &'a AtomicBool,
    clear_on_drop: bool,
}

impl<'a> ActiveOperation<'a> {
    fn new(active: &'a AtomicBool) -> Self {
        Self {
            active,
            clear_on_drop: true,
        }
    }

    fn retain(mut self) {
        self.clear_on_drop = false;
    }
}

impl Drop for ActiveOperation<'_> {
    fn drop(&mut self) {
        if self.clear_on_drop {
            self.active.store(false, Ordering::Release);
        }
    }
}

struct FramedOperation<'a> {
    active: &'a AtomicBool,
    close_state: &'a CloseState,
    completed: bool,
}

impl<'a> FramedOperation<'a> {
    fn new(active: &'a AtomicBool, close_state: &'a CloseState) -> Self {
        Self {
            active,
            close_state,
            completed: false,
        }
    }

    fn complete(mut self) {
        self.completed = true;
    }
}

impl Drop for FramedOperation<'_> {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
        if !self.completed {
            self.close_state.close();
        }
    }
}

fn io_error(error: io::Error) -> ContactError {
    let kind = match error.kind() {
        io::ErrorKind::TimedOut => ContactErrorKind::Timeout,
        io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::NotFound
        | io::ErrorKind::NotConnected
        | io::ErrorKind::NetworkDown => ContactErrorKind::Unavailable,
        _ => ContactErrorKind::Transport,
    };
    ContactError::new(kind, error.to_string())
}

impl OrderedContact for BleL2capContact {
    fn peer_evidence(&self) -> CarrierPeerEvidence {
        CarrierPeerEvidence::UnauthenticatedLocator {
            transient_locator: self.locator.clone(),
        }
    }

    fn max_frame_bytes(&self) -> usize {
        self.maximum_frame_bytes
    }

    fn framed_capabilities(&self) -> Option<FramedContactCapabilities> {
        self.offered_fragment_bytes
            .map(|offered_fragment_bytes| FramedContactCapabilities {
                offered_fragment_bytes,
            })
    }

    fn activate_framed(self: Arc<Self>) -> Result<Arc<dyn FramedContact>, ContactError> {
        if self.offered_fragment_bytes.is_none() {
            return Err(ContactError::new(
                ContactErrorKind::Unsupported,
                "LE L2CAP contact frame bound cannot carry framed mode",
            ));
        }
        self.ensure_open()?;
        if self
            .operation_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(ContactError::new(
                ContactErrorKind::Invariant,
                "LE L2CAP contact cannot activate during another operation",
            ));
        }
        let active = ActiveOperation::new(&self.operation_active);
        let io = self.take_io()?;
        let framed_io = Arc::new(FramedIo::new(io));
        if let Err(error) = self.close_state.register_framed_io(&framed_io) {
            self.close_state.close();
            return Err(error);
        }
        let framed: Arc<dyn FramedContact> = Arc::new(BleL2capFramedContact {
            io: framed_io,
            close_state: Arc::clone(&self.close_state),
            maximum_frame_bytes: self.maximum_frame_bytes,
            operation_timeout: self.operation_timeout,
        });
        active.retain();
        Ok(framed)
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
            if request.len() > self.maximum_frame_bytes || request.len() > total_limit {
                return Err(ContactError::new(
                    ContactErrorKind::Bounds,
                    "LE L2CAP request exceeds its exchange bound",
                ));
            }
            self.run_operation(async {
                let mut io = self.take_io()?;
                before_write()?;
                Self::write_record(&mut *io, TAG_REQUEST, request, self.maximum_frame_bytes)
                    .await?;
                let response_maximum = self
                    .maximum_frame_bytes
                    .min(total_limit.saturating_sub(request.len()));
                let (tag, response) = Self::read_record(&mut *io, response_maximum).await?;
                match tag {
                    TAG_RESPONSE_MORE | TAG_RESPONSE_COMPLETE => {
                        self.restore_io(io);
                        Ok(response)
                    }
                    TAG_REJECT_BOUNDS => Err(ContactError::new(
                        ContactErrorKind::RemoteBounds,
                        "LE L2CAP peer rejected exchange bounds",
                    )),
                    TAG_REJECT_PROTOCOL => Err(ContactError::new(
                        ContactErrorKind::Protocol,
                        "LE L2CAP peer rejected contact exchange",
                    )),
                    _ => Err(ContactError::new(
                        ContactErrorKind::Protocol,
                        "LE L2CAP response has an invalid turn marker",
                    )),
                }
            })
            .await
        })
    }

    fn respond_once_with_total_limit<'a>(
        &'a self,
        total_limit: usize,
        handler: ContactRequestHandler<'a>,
    ) -> ContactFuture<'a, bool> {
        Box::pin(async move {
            self.run_operation(async {
                let mut io = self.take_io()?;
                let request_maximum = self.maximum_frame_bytes.min(total_limit);
                let (tag, request) = Self::read_record(&mut *io, request_maximum).await?;
                if tag != TAG_REQUEST {
                    return Err(ContactError::new(
                        ContactErrorKind::Protocol,
                        "LE L2CAP request has an invalid turn marker",
                    ));
                }
                let (response, complete) = match handler(&request) {
                    Ok(response) => response,
                    Err(error) => {
                        let _ = Self::write_record(
                            &mut *io,
                            TAG_REJECT_PROTOCOL,
                            &[],
                            self.maximum_frame_bytes,
                        )
                        .await;
                        return Err(error);
                    }
                };
                let response_maximum = self
                    .maximum_frame_bytes
                    .min(total_limit.saturating_sub(request.len()));
                if response.len() > response_maximum {
                    Self::write_record(&mut *io, TAG_REJECT_BOUNDS, &[], self.maximum_frame_bytes)
                        .await?;
                    return Err(ContactError::new(
                        ContactErrorKind::Bounds,
                        "LE L2CAP response exceeds its exchange bound",
                    ));
                }
                let tag = if complete {
                    TAG_RESPONSE_COMPLETE
                } else {
                    TAG_RESPONSE_MORE
                };
                Self::write_record(&mut *io, tag, &response, response_maximum).await?;
                self.restore_io(io);
                Ok(complete)
            })
            .await
        })
    }

    fn finish_as_initiator(&self) -> ContactFuture<'_, ()> {
        Box::pin(async move {
            let result = self
                .run_operation(async {
                    let mut io = self.take_io()?;
                    Self::write_record(&mut *io, TAG_FINISH, &[], self.maximum_frame_bytes).await?;
                    let (tag, payload) = Self::read_record(&mut *io, 0).await?;
                    if tag != TAG_FINISH_ACK || !payload.is_empty() {
                        return Err(ContactError::new(
                            ContactErrorKind::Protocol,
                            "LE L2CAP finish acknowledgement is invalid",
                        ));
                    }
                    io.shutdown().await.map_err(io_error)
                })
                .await;
            if result.is_ok() {
                self.close();
            }
            result
        })
    }

    fn finish_as_responder(&self) -> ContactFuture<'_, ()> {
        Box::pin(async move {
            let result = self
                .run_operation(async {
                    let mut io = self.take_io()?;
                    let (tag, payload) = Self::read_record(&mut *io, 0).await?;
                    if tag != TAG_FINISH || !payload.is_empty() {
                        return Err(ContactError::new(
                            ContactErrorKind::Protocol,
                            "LE L2CAP finish request is invalid",
                        ));
                    }
                    Self::write_record(&mut *io, TAG_FINISH_ACK, &[], self.maximum_frame_bytes)
                        .await?;
                    io.shutdown().await.map_err(io_error)
                })
                .await;
            if result.is_ok() {
                self.close();
            }
            result
        })
    }

    fn close(&self) {
        self.close_state.close();
        if let Ok(mut io) = self.io.lock() {
            io.take();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aster_contact::{
        CarrierPeerEvidence, ChannelBindingCapability, ContactErrorKind, FramedContactCapabilities,
        OrderedContact, TransientLocator,
    };
    use std::{sync::Arc, time::Duration};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    fn contact(
        stream: DuplexStream,
        maximum: usize,
        operation_timeout: Duration,
    ) -> Arc<BleL2capContact> {
        Arc::new(
            BleL2capContact::new(
                stream,
                TransientLocator::new(b"peer".to_vec()).unwrap(),
                maximum,
                operation_timeout,
            )
            .unwrap(),
        )
    }

    async fn wait_until_operation_active(contact: &BleL2capContact) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while !contact
                .operation_active
                .load(std::sync::atomic::Ordering::Acquire)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("contact operation did not start");
    }

    async fn write_raw(stream: &mut DuplexStream, tag: u8, declared: u32, body: &[u8]) {
        stream.write_all(&[tag]).await.unwrap();
        stream.write_all(&declared.to_be_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
    }

    fn pair(maximum: usize) -> (Arc<BleL2capContact>, Arc<BleL2capContact>) {
        let (left, right) = duplex(37);
        let left = BleL2capContact::new(
            left,
            TransientLocator::new(b"left".to_vec()).unwrap(),
            maximum,
            Duration::from_secs(1),
        )
        .unwrap();
        let right = BleL2capContact::new(
            right,
            TransientLocator::new(b"right".to_vec()).unwrap(),
            maximum,
            Duration::from_secs(1),
        )
        .unwrap();
        (Arc::new(left), Arc::new(right))
    }

    #[tokio::test]
    async fn ordered_contact_spans_platform_writes_and_finishes() {
        let (initiator, responder) = pair(4096);
        let expected = vec![0x5a; 1024];
        let responder_task = tokio::spawn({
            let responder = Arc::clone(&responder);
            let expected = expected.clone();
            async move {
                let complete = responder
                    .respond_once_with_total_limit(
                        2048,
                        Box::new(move |request| {
                            assert_eq!(request, expected);
                            Ok((b"accepted".to_vec(), true))
                        }),
                    )
                    .await
                    .unwrap();
                assert!(complete);
                responder.finish_as_responder().await.unwrap();
            }
        });
        let response = initiator
            .request_with_total_limit(&expected, 2048)
            .await
            .unwrap();
        assert_eq!(response, b"accepted");
        initiator.finish_as_initiator().await.unwrap();
        responder_task.await.unwrap();
    }

    #[tokio::test]
    async fn aggregate_limit_fails_without_response_delivery() {
        let (initiator, responder) = pair(64);
        let task = tokio::spawn(async move {
            responder
                .respond_once_with_total_limit(7, Box::new(|_| Ok((b"five!".to_vec(), false))))
                .await
                .unwrap_err()
        });
        let error = initiator
            .request_with_total_limit(b"four", 7)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ContactErrorKind::RemoteBounds);
        assert_eq!(task.await.unwrap().kind(), ContactErrorKind::Bounds);
    }

    #[tokio::test]
    async fn rejected_preflight_writes_no_carrier_bytes_and_closes_contact() {
        let (stream, mut peer) = duplex(32);
        let contact = contact(stream, 64, Duration::from_secs(1));
        let error = contact
            .request_with_total_limit_checked(
                b"must-not-escape",
                64,
                Box::new(|| {
                    Err(ContactError::new(
                        ContactErrorKind::Unauthorized,
                        "policy changed",
                    ))
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ContactErrorKind::Unauthorized);

        let mut byte = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_millis(100), peer.read(&mut byte))
                .await
                .expect("preflight rejection must close without retaining the stream")
                .unwrap(),
            0,
            "preflight rejection must happen before the first carrier write",
        );
        assert_eq!(
            contact
                .request_with_total_limit(b"later", 64)
                .await
                .unwrap_err()
                .kind(),
            ContactErrorKind::Unavailable
        );
    }

    #[tokio::test]
    async fn truncated_header_and_body_fail_as_transport_errors() {
        for bytes in [vec![TAG_REQUEST, 0, 0], vec![TAG_REQUEST, 0, 0, 0, 4, 1, 2]] {
            let (stream, mut peer) = duplex(32);
            let contact = contact(stream, 64, Duration::from_secs(1));
            peer.write_all(&bytes).await.unwrap();
            peer.shutdown().await.unwrap();
            let error = contact
                .respond_once_with_total_limit(64, Box::new(|_| Ok((Vec::new(), true))))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), ContactErrorKind::Transport);
        }
    }

    #[tokio::test]
    async fn oversized_peer_frame_is_rejected_from_its_header() {
        let (stream, mut peer) = duplex(32);
        let contact = contact(stream, 8, Duration::from_secs(1));
        write_raw(&mut peer, TAG_REQUEST, 9, &[]).await;
        let error = contact
            .respond_once_with_total_limit(8, Box::new(|_| panic!("handler must not run")))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ContactErrorKind::RemoteBounds);
        assert_eq!(
            contact
                .respond_once_with_total_limit(8, Box::new(|_| Ok((Vec::new(), true))))
                .await
                .unwrap_err()
                .kind(),
            ContactErrorKind::Unavailable
        );
    }

    #[tokio::test]
    async fn wrong_turn_marker_is_rejected() {
        let (stream, mut peer) = duplex(32);
        let contact = contact(stream, 64, Duration::from_secs(1));
        let peer_task = tokio::spawn(async move {
            let mut header = [0u8; HEADER_BYTES];
            peer.read_exact(&mut header).await.unwrap();
            let length = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
            let mut body = vec![0; length];
            peer.read_exact(&mut body).await.unwrap();
            write_raw(&mut peer, TAG_FINISH, 0, &[]).await;
        });
        let error = contact
            .request_with_total_limit(b"request", 64)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ContactErrorKind::Protocol);
        peer_task.await.unwrap();
    }

    #[tokio::test]
    async fn stalled_operation_times_out() {
        let (stream, _peer) = duplex(32);
        let contact = contact(stream, 64, Duration::from_millis(10));
        let error = contact
            .respond_once_with_total_limit(64, Box::new(|_| Ok((Vec::new(), true))))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ContactErrorKind::Timeout);
    }

    #[tokio::test]
    async fn peer_close_fails_the_operation() {
        let (stream, peer) = duplex(32);
        let contact = contact(stream, 64, Duration::from_secs(1));
        drop(peer);
        let error = contact
            .request_with_total_limit(b"request", 64)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ContactErrorKind::Transport);
    }

    #[tokio::test]
    async fn local_close_cancels_the_active_operation_and_rejects_later_work() {
        let (stream, mut peer) = duplex(32);
        let contact = contact(stream, 64, Duration::from_secs(10));
        let operation = tokio::spawn({
            let contact = Arc::clone(&contact);
            async move {
                contact
                    .respond_once_with_total_limit(64, Box::new(|_| Ok((Vec::new(), true))))
                    .await
            }
        });
        wait_until_operation_active(&contact).await;
        contact.close();
        assert_eq!(
            operation.await.unwrap().unwrap_err().kind(),
            ContactErrorKind::Unavailable
        );
        let mut byte = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_millis(100), peer.read(&mut byte))
                .await
                .expect("active close must release the stream")
                .unwrap(),
            0
        );
        assert_eq!(
            contact
                .request_with_total_limit(b"later", 64)
                .await
                .unwrap_err()
                .kind(),
            ContactErrorKind::Unavailable
        );
    }

    #[tokio::test]
    async fn local_close_releases_the_stream_while_an_arc_is_retained() {
        let (stream, mut peer) = duplex(32);
        let contact = contact(stream, 64, Duration::from_secs(10));
        let retained = Arc::clone(&contact);

        contact.close();

        let mut byte = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_millis(100), peer.read(&mut byte))
                .await
                .expect("close must release the stream before the contact is dropped")
                .unwrap(),
            0
        );
        assert_eq!(
            retained
                .request_with_total_limit(b"later", 64)
                .await
                .unwrap_err()
                .kind(),
            ContactErrorKind::Unavailable
        );
    }

    #[tokio::test]
    async fn concurrent_operation_is_not_queued() {
        let (stream, _peer) = duplex(32);
        let contact = contact(stream, 64, Duration::from_secs(10));
        let first = tokio::spawn({
            let contact = Arc::clone(&contact);
            async move {
                contact
                    .respond_once_with_total_limit(64, Box::new(|_| Ok((Vec::new(), true))))
                    .await
            }
        });
        wait_until_operation_active(&contact).await;
        let error = contact
            .request_with_total_limit(b"overlap", 64)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ContactErrorKind::Invariant);
        contact.close();
        let _ = first.await.unwrap();
    }

    #[tokio::test]
    async fn handler_rejection_is_exact_locally_and_protocol_remote() {
        let (initiator, responder) = pair(64);
        let responder_task = tokio::spawn(async move {
            responder
                .respond_once_with_total_limit(
                    64,
                    Box::new(|_| {
                        Err(ContactError::new(
                            ContactErrorKind::Unauthorized,
                            "mission identity rejected",
                        ))
                    }),
                )
                .await
                .unwrap_err()
        });
        let remote = initiator
            .request_with_total_limit(b"request", 64)
            .await
            .unwrap_err();
        assert_eq!(remote.kind(), ContactErrorKind::Protocol);
        let local = responder_task.await.unwrap();
        assert_eq!(local.kind(), ContactErrorKind::Unauthorized);
        assert_eq!(local.detail(), "mission identity rejected");
    }

    #[test]
    fn locator_evidence_never_becomes_authenticated_carrier_evidence() {
        let (left, _) = duplex(8);
        let contact = BleL2capContact::new(
            left,
            TransientLocator::new(b"public:01:02:03:04:05:06/psm:128".to_vec()).unwrap(),
            1024,
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(matches!(
            contact.peer_evidence(),
            CarrierPeerEvidence::UnauthenticatedLocator { .. }
        ));
        assert_eq!(contact.peer_evidence().stable_carrier_id(), None);
        assert_eq!(
            contact.peer_evidence().channel_binding_capability(),
            ChannelBindingCapability::Unavailable
        );
    }

    #[test]
    fn zero_frame_bound_is_rejected() {
        let (left, _) = duplex(8);
        let error = BleL2capContact::new(
            left,
            TransientLocator::new(b"peer".to_vec()).unwrap(),
            0,
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert_eq!(error.kind(), ContactErrorKind::Configuration);
    }

    #[test]
    fn zero_timeout_is_rejected() {
        let (left, _) = duplex(8);
        let error = BleL2capContact::new(
            left,
            TransientLocator::new(b"peer".to_vec()).unwrap(),
            64,
            Duration::ZERO,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ContactErrorKind::Configuration);
    }

    #[test]
    fn controller_loss_io_kinds_are_unavailable() {
        for kind in [
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::NotConnected,
            io::ErrorKind::NetworkDown,
        ] {
            assert_eq!(
                io_error(io::Error::from(kind)).kind(),
                ContactErrorKind::Unavailable
            );
        }
    }

    #[test]
    fn fragment_offer_bounds_and_physical_fit_are_validated() {
        // Mutations caught: accepting an out-of-range offer or an offer that
        // cannot fit its fixed fields would advertise an unusable mux.
        for offered in [
            BTLE_BLOB_FRAGMENT_BYTES_MIN,
            BTLE_BLOB_FRAGMENT_BYTES_DEFAULT,
            BTLE_BLOB_FRAGMENT_BYTES_MAX,
        ] {
            let (stream, _) = duplex(8);
            let contact = BleL2capContact::new_with_fragment_offer(
                stream,
                TransientLocator::new(b"peer".to_vec()).unwrap(),
                usize::try_from(offered).unwrap() + 17,
                Duration::from_secs(1),
                offered,
            )
            .expect("valid fragment offer");
            assert_eq!(
                contact.framed_capabilities(),
                Some(FramedContactCapabilities {
                    offered_fragment_bytes: offered,
                })
            );
        }

        for offered in [
            BTLE_BLOB_FRAGMENT_BYTES_MIN - 1,
            BTLE_BLOB_FRAGMENT_BYTES_MAX + 1,
        ] {
            let (stream, _) = duplex(8);
            let error = BleL2capContact::new_with_fragment_offer(
                stream,
                TransientLocator::new(b"peer".to_vec()).unwrap(),
                usize::try_from(BTLE_BLOB_FRAGMENT_BYTES_MAX).unwrap() + 17,
                Duration::from_secs(1),
                offered,
            )
            .unwrap_err();
            assert_eq!(error.kind(), ContactErrorKind::Configuration);
        }

        let (stream, _) = duplex(8);
        let error = BleL2capContact::new_with_fragment_offer(
            stream,
            TransientLocator::new(b"peer".to_vec()).unwrap(),
            usize::try_from(BTLE_BLOB_FRAGMENT_BYTES_MIN).unwrap() + 16,
            Duration::from_secs(1),
            BTLE_BLOB_FRAGMENT_BYTES_MIN,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ContactErrorKind::Configuration);
    }

    #[test]
    fn current_constructor_keeps_small_contacts_event_only_and_defaults_large_contacts() {
        // Mutations caught: rejecting the current 1,024-byte contact breaks
        // Event-only BTLE; advertising it as framed cannot fit one fragment.
        let (small, _) = duplex(8);
        let small = BleL2capContact::new(
            small,
            TransientLocator::new(b"small".to_vec()).unwrap(),
            1024,
            Duration::from_secs(1),
        )
        .expect("small Event contact remains valid");
        assert_eq!(small.framed_capabilities(), None);

        let (large, _) = duplex(8);
        let large = BleL2capContact::new(
            large,
            TransientLocator::new(b"large".to_vec()).unwrap(),
            usize::try_from(BTLE_BLOB_FRAGMENT_BYTES_DEFAULT).unwrap() + 17,
            Duration::from_secs(1),
        )
        .expect("large contact");
        assert_eq!(
            large.framed_capabilities(),
            Some(FramedContactCapabilities {
                offered_fragment_bytes: BTLE_BLOB_FRAGMENT_BYTES_DEFAULT,
            })
        );
    }

    #[test]
    fn activation_is_single_use_and_retains_contact_settings() {
        // Mutation caught: a second activation could create two owners for
        // the same byte stream.
        let (stream, _peer) = duplex(32);
        let timeout = Duration::from_secs(7);
        let maximum = usize::try_from(BTLE_BLOB_FRAGMENT_BYTES_DEFAULT).unwrap() + 17;
        let contact = Arc::new(
            BleL2capContact::new(
                stream,
                TransientLocator::new(b"peer".to_vec()).unwrap(),
                maximum,
                timeout,
            )
            .unwrap(),
        );

        let framed = Arc::clone(&contact)
            .activate_framed()
            .expect("first activation");
        assert_eq!(framed.max_frame_bytes(), maximum);
        assert_eq!(framed.operation_timeout(), timeout);
        let Err(error) = Arc::clone(&contact).activate_framed() else {
            panic!("second activation must fail");
        };
        assert_eq!(error.kind(), ContactErrorKind::Invariant);
    }

    #[tokio::test(start_paused = true)]
    async fn staged_body_read_uses_the_header_deadline_and_checks_the_caller_length() {
        // Mutations caught: resetting the timeout for the body can retain a
        // stalled record forever; accepting a changed length can allocate or
        // read bytes that the caller did not validate.
        let maximum = usize::try_from(BTLE_BLOB_FRAGMENT_BYTES_DEFAULT).unwrap() + 17;

        let (stream, mut peer) = duplex(32);
        let contact = Arc::new(
            BleL2capContact::new(
                stream,
                TransientLocator::new(b"length-peer".to_vec()).unwrap(),
                maximum,
                Duration::from_secs(1),
            )
            .unwrap(),
        );
        let framed = contact.activate_framed().unwrap();
        write_raw(&mut peer, 10, 4, &[1, 2, 3, 4]).await;
        let header = framed.read_header().await.unwrap();
        assert_eq!(header.tag, 10);
        assert_eq!(header.declared_length, 4);
        let error = framed.read_body_exact(5).await.unwrap_err();
        assert_eq!(error.kind(), ContactErrorKind::Invariant);

        let (stream, mut peer) = duplex(32);
        let contact = Arc::new(
            BleL2capContact::new(
                stream,
                TransientLocator::new(b"deadline-peer".to_vec()).unwrap(),
                maximum,
                Duration::from_millis(100),
            )
            .unwrap(),
        );
        let framed = contact.activate_framed().unwrap();
        write_raw(&mut peer, 10, 4, &[]).await;
        let header = framed.read_header().await.unwrap();
        tokio::time::advance(Duration::from_millis(75)).await;
        let body = tokio::spawn({
            let framed = Arc::clone(&framed);
            async move { framed.read_body_exact(header.declared_length).await }
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(26)).await;
        let error = body.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), ContactErrorKind::Timeout);
    }

    #[tokio::test]
    async fn framed_contact_reads_and_writes_at_the_same_time() {
        // Mutation caught: one shared operation gate would make a blocked read
        // prevent the independent physical write half from making progress.
        let maximum = usize::try_from(BTLE_BLOB_FRAGMENT_BYTES_DEFAULT).unwrap() + 17;
        let (stream, mut peer) = duplex(64);
        let contact = Arc::new(
            BleL2capContact::new(
                stream,
                TransientLocator::new(b"peer".to_vec()).unwrap(),
                maximum,
                Duration::from_secs(1),
            )
            .unwrap(),
        );
        let framed = contact.activate_framed().unwrap();
        let read = tokio::spawn({
            let framed = Arc::clone(&framed);
            async move {
                let header = framed.read_header().await?;
                let body = framed.read_body_exact(header.declared_length).await?;
                Ok::<_, ContactError>((header, body))
            }
        });

        framed.write_record(8, b"outbound").await.unwrap();
        let mut header = [0u8; HEADER_BYTES];
        peer.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], 8);
        let length = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
        let mut body = vec![0; length];
        peer.read_exact(&mut body).await.unwrap();
        assert_eq!(body, b"outbound");

        write_raw(&mut peer, 9, 7, b"inbound").await;
        let (header, body) = read.await.unwrap().unwrap();
        assert_eq!(header.tag, 9);
        assert_eq!(body, b"inbound");
    }

    #[tokio::test]
    async fn cancelling_framed_read_closes_the_contact() {
        let maximum = usize::try_from(BTLE_BLOB_FRAGMENT_BYTES_DEFAULT).unwrap() + 17;
        let (stream, _peer) = duplex(64);
        let contact = Arc::new(
            BleL2capContact::new(
                stream,
                TransientLocator::new(b"peer".to_vec()).unwrap(),
                maximum,
                Duration::from_secs(10),
            )
            .unwrap(),
        );
        let framed = Arc::clone(&contact).activate_framed().unwrap();
        let read = tokio::spawn({
            let framed = Arc::clone(&framed);
            async move { framed.read_header().await }
        });
        tokio::task::yield_now().await;

        read.abort();
        assert!(read.await.unwrap_err().is_cancelled());

        assert!(contact.close_state.is_closed());
        assert_eq!(
            framed.write_record(10, b"later").await.unwrap_err().kind(),
            ContactErrorKind::Unavailable
        );
    }

    #[tokio::test]
    async fn cancelling_framed_write_closes_the_contact() {
        let maximum = usize::try_from(BTLE_BLOB_FRAGMENT_BYTES_DEFAULT).unwrap() + 17;
        let (stream, _peer) = duplex(1);
        let contact = Arc::new(
            BleL2capContact::new(
                stream,
                TransientLocator::new(b"peer".to_vec()).unwrap(),
                maximum,
                Duration::from_secs(10),
            )
            .unwrap(),
        );
        let framed = Arc::clone(&contact).activate_framed().unwrap();
        let write = tokio::spawn({
            let framed = Arc::clone(&framed);
            async move { framed.write_record(10, &vec![0; 4096]).await }
        });
        tokio::task::yield_now().await;

        write.abort();
        assert!(write.await.unwrap_err().is_cancelled());

        assert!(contact.close_state.is_closed());
        assert_eq!(
            framed.read_header().await.unwrap_err().kind(),
            ContactErrorKind::Unavailable
        );
    }

    #[tokio::test]
    async fn closing_either_owner_wakes_both_framed_halves() {
        // Mutation caught: close notification that reaches only one split half
        // leaves the other task and the carrier lease retained.
        for close_ordered_owner in [true, false] {
            let maximum = usize::try_from(BTLE_BLOB_FRAGMENT_BYTES_DEFAULT).unwrap() + 17;
            let (stream, _peer) = duplex(1);
            let contact = Arc::new(
                BleL2capContact::new(
                    stream,
                    TransientLocator::new(b"peer".to_vec()).unwrap(),
                    maximum,
                    Duration::from_secs(10),
                )
                .unwrap(),
            );
            let framed = Arc::clone(&contact).activate_framed().unwrap();
            let read = tokio::spawn({
                let framed = Arc::clone(&framed);
                async move { framed.read_header().await }
            });
            let write = tokio::spawn({
                let framed = Arc::clone(&framed);
                async move { framed.write_record(10, &vec![0; 4096]).await }
            });
            tokio::task::yield_now().await;

            if close_ordered_owner {
                contact.close();
            } else {
                framed.close();
            }

            let read_error = tokio::time::timeout(Duration::from_secs(1), read)
                .await
                .expect("read must return")
                .unwrap()
                .unwrap_err();
            let write_error = tokio::time::timeout(Duration::from_secs(1), write)
                .await
                .expect("write must return")
                .unwrap()
                .unwrap_err();
            assert_eq!(read_error.kind(), ContactErrorKind::Unavailable);
            assert_eq!(write_error.kind(), ContactErrorKind::Unavailable);
        }
    }
}
