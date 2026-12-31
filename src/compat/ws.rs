//! The server side of RFC 6455: the upgrade handshake and a byte stream over binary
//! messages.
//!
//! [`WsStream`] treats message payloads as one continuous stream. It never buffers a
//! whole message or frame, so memory per connection is constant. WebSocket has no
//! half-close, and the close handshake maps onto stream semantics like this:
//!
//! - A peer Close with code 1000, or with no code, is a clean end of stream.
//! - Any other Close code, or a TCP end of stream without a Close, is a read error, so a
//!   bridge can reset the far side instead of passing truncated data off as complete.
//! - `shutdown()` sends Close 1000.
//!
//! The stream reads from its transport in small pieces (never past the current frame), so
//! wrap a socket in a buffered reader.

use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::Sleep,
};

use crate::transport::AsyncStream;

const ACCEPT_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Largest frame accepted from the peer.
pub const MAX_FRAME_BYTES: u64 = 1 << 20;
/// Longest [`WsStream`] waits for the transport to take the closing bytes.
pub const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest payload of an outgoing frame.
const MAX_WRITE_BYTES: usize = 16 * 1024;
/// Frames without stream data handled by one `poll_read` before it yields.
const MAX_SKIPPED_FRAMES: u32 = 32;
const MAX_CONTROL_BYTES: usize = 125;
/// Two fixed bytes, an eight-byte extended length and the masking key.
const MAX_HEADER_BYTES: usize = 14;

const FIN: u8 = 0x80;
const RSV: u8 = 0x70;
const MASKED: u8 = 0x80;
const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xa;

const CLOSE_NORMAL: u16 = 1000;
const CLOSE_PROTOCOL_ERROR: u16 = 1002;
const CLOSE_UNSUPPORTED_DATA: u16 = 1003;
const CLOSE_INVALID_PAYLOAD: u16 = 1007;
const CLOSE_TOO_BIG: u16 = 1009;

/// A valid upgrade request, holding the response that accepts it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpgradeAccept {
    response: String,
}

impl UpgradeAccept {
    /// The complete `101 Switching Protocols` response.
    pub fn response(&self) -> &[u8] {
        self.response.as_bytes()
    }
}

/// Checks a complete request head, including its final empty line.
///
/// Returns `None` for anything but a well-formed upgrade of exactly `expected_path`. The
/// caller should answer every rejection identically, so the path cannot be probed.
pub fn parse_upgrade(head: &[u8], expected_path: &str) -> Option<UpgradeAccept> {
    let head = head.strip_suffix(b"\r\n\r\n")?;
    let mut lines = head.split(|byte| *byte == b'\n').peekable();
    let mut request_line = None;
    let mut host = false;
    let mut upgrade = false;
    let mut connection = false;
    let mut version = false;
    let mut key = None;

    while let Some(mut line) = lines.next() {
        if lines.peek().is_some() {
            line = line.strip_suffix(b"\r")?;
        }
        if line.iter().any(|byte| matches!(byte, b'\r' | 0)) {
            return None;
        }
        if request_line.is_none() {
            request_line = Some(line);
            continue;
        }
        let colon = line.iter().position(|byte| *byte == b':')?;
        let (name, value) = (&line[..colon], trim_whitespace(&line[colon + 1..]));
        // Also rejects folded lines and whitespace before the colon.
        if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) {
            return None;
        }
        let is = |expected: &str| name.eq_ignore_ascii_case(expected.as_bytes());
        if is("content-length") || is("transfer-encoding") || is("sec-websocket-protocol") {
            return None;
        } else if is("host") {
            if host || value.is_empty() || !value.iter().all(u8::is_ascii_graphic) {
                return None;
            }
            host = true;
        } else if is("upgrade") {
            if upgrade || !value.eq_ignore_ascii_case(b"websocket") {
                return None;
            }
            upgrade = true;
        } else if is("connection") {
            connection |= value
                .split(|byte| *byte == b',')
                .any(|token| trim_whitespace(token).eq_ignore_ascii_case(b"upgrade"));
        } else if is("sec-websocket-version") {
            if version || value != b"13" {
                return None;
            }
            version = true;
        } else if is("sec-websocket-key") && (key.replace(value).is_some() || !is_valid_key(value))
        {
            return None;
        }
    }

    let mut parts = request_line?.split(|byte| *byte == b' ');
    let request_matches = parts.next() == Some(b"GET")
        && parts
            .next()
            .is_some_and(|target| target == expected_path.as_bytes() && !target.contains(&b'?'))
        && parts.next() == Some(b"HTTP/1.1")
        && parts.next().is_none();
    if !(request_matches && host && upgrade && connection && version) {
        return None;
    }
    Some(UpgradeAccept {
        response: format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            accept_value(key?)
        ),
    })
}

fn trim_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = bytes {
        bytes = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = bytes {
        bytes = rest;
    }
    bytes
}

/// Whether `key` is the canonical base64 form of exactly 16 bytes.
fn is_valid_key(key: &[u8]) -> bool {
    key.len() == 24
        && key.ends_with(b"==")
        && key[..22]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
        // The last symbol carries two data bits; its other four bits must be zero.
        && matches!(key[21], b'A' | b'Q' | b'g' | b'w')
}

fn accept_value(key: &[u8]) -> String {
    let digest = ring::digest::digest(
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        &[key, ACCEPT_GUID].concat(),
    );
    base64(digest.as_ref())
}

fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let mut block = [0_u8; 4];
        block[1..=chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes(block);
        for index in 0..4 {
            let symbol = ALPHABET[(bits >> (18 - 6 * index) & 63) as usize];
            output.push(if index <= chunk.len() {
                char::from(symbol)
            } else {
                '='
            });
        }
    }
    output
}

#[derive(Clone, Copy)]
struct Mask {
    key: [u8; 4],
    offset: usize,
}

impl Mask {
    fn apply(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            *byte ^= self.key[self.offset];
            self.offset = (self.offset + 1) % 4;
        }
    }
}

#[derive(Clone, Copy)]
struct ControlPayload {
    bytes: [u8; MAX_CONTROL_BYTES],
    length: usize,
}

/// Where the reader is within the incoming frame.
enum ReadState {
    Header {
        bytes: [u8; MAX_HEADER_BYTES],
        filled: usize,
    },
    Data {
        remaining: usize,
        mask: Mask,
    },
    Control {
        opcode: u8,
        mask: Mask,
        payload: ControlPayload,
        filled: usize,
    },
}

impl ReadState {
    const fn header() -> Self {
        Self::Header {
            bytes: [0; MAX_HEADER_BYTES],
            filled: 0,
        }
    }
}

/// Why the incoming direction failed, and the Close code to answer with, if any.
struct Failure {
    close: Option<u16>,
    kind: io::ErrorKind,
    reason: &'static str,
}

impl Failure {
    fn violation(code: u16, reason: &'static str) -> Self {
        Self {
            close: Some(code),
            kind: io::ErrorKind::InvalidData,
            reason,
        }
    }

    fn protocol(reason: &'static str) -> Self {
        Self::violation(CLOSE_PROTOCOL_ERROR, reason)
    }

    fn truncated() -> Self {
        Self {
            close: None,
            kind: io::ErrorKind::UnexpectedEof,
            reason: "connection ended without a WebSocket Close",
        }
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self {
            close: None,
            kind: error.kind(),
            reason: "WebSocket transport read failed",
        }
    }
}

/// A server-side WebSocket presented as a byte stream.
pub struct WsStream<S> {
    inner: S,

    state: ReadState,
    /// A data message is open and awaits continuation frames.
    fragmented: bool,
    peer_closed: bool,
    read_failure: Option<(io::ErrorKind, &'static str)>,

    /// The encoded frame being sent, and how much of it the transport has taken.
    outgoing: Vec<u8>,
    sent: usize,
    prefix: &'static [u8],
    /// Only the latest unanswered Ping is remembered.
    pong: Option<ControlPayload>,
    close: Option<u16>,
    /// No further data frames may be queued.
    write_closed: bool,
    /// The write side has a frame in flight or is waiting on the transport. The reader
    /// must then leave the transport's write half alone: polling it would replace the
    /// writer's waker, and the writer may live in another task.
    writer_active: bool,
    control_unflushed: bool,
    write_failure: Option<io::ErrorKind>,
    close_deadline: Option<Pin<Box<Sleep>>>,
}

impl<S> WsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Wraps a transport on which the upgrade response has already been sent.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            state: ReadState::header(),
            fragmented: false,
            peer_closed: false,
            read_failure: None,
            outgoing: Vec::new(),
            sent: 0,
            prefix: &[],
            pong: None,
            close: None,
            write_closed: false,
            writer_active: false,
            control_unflushed: false,
            write_failure: None,
            close_deadline: None,
        }
    }

    /// Sends `prefix` at the start of the first outgoing binary frame, together with the
    /// first payload, or alone if the stream is shut down before any payload.
    pub fn set_write_prefix(&mut self, prefix: &'static [u8]) {
        self.prefix = prefix;
    }

    /// Whether the peer closed cleanly. Writes then fail with
    /// [`io::ErrorKind::BrokenPipe`], which is not a truncation: a bridge that fails this
    /// way need not reset either side.
    pub fn peer_closed(&self) -> bool {
        self.peer_closed
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    fn queue_close(&mut self, code: Option<u16>) {
        if !self.write_closed {
            self.write_closed = true;
            self.close = code;
            self.prefix = &[];
        }
    }

    /// Encodes one unmasked, unfragmented frame. The previous one must be fully sent.
    fn encode(&mut self, opcode: u8, head: &[u8], body: &[u8]) {
        debug_assert!(self.outgoing.is_empty());
        let length = head.len() + body.len();
        self.outgoing.push(FIN | opcode);
        if length < 126 {
            self.outgoing.push(length as u8);
        } else if let Ok(length) = u16::try_from(length) {
            self.outgoing.push(126);
            self.outgoing.extend_from_slice(&length.to_be_bytes());
        } else {
            self.outgoing.push(127);
            self.outgoing
                .extend_from_slice(&(length as u64).to_be_bytes());
        }
        self.outgoing.extend_from_slice(head);
        self.outgoing.extend_from_slice(body);
    }

    /// Pushes the frame in flight and any queued control frames into the transport.
    fn poll_send(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(kind) = self.write_failure {
            return Poll::Ready(Err(kind.into()));
        }
        loop {
            while self.sent < self.outgoing.len() {
                let result = ready!(
                    Pin::new(&mut self.inner).poll_write(context, &self.outgoing[self.sent..])
                );
                match result {
                    Ok(0) => {
                        self.write_failure = Some(io::ErrorKind::WriteZero);
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    Ok(count) => self.sent += count,
                    Err(error) => {
                        self.write_failure = Some(error.kind());
                        return Poll::Ready(Err(error));
                    }
                }
            }
            self.outgoing.clear();
            self.sent = 0;
            if let Some(pong) = self.pong.take() {
                self.encode(OP_PONG, &pong.bytes[..pong.length], &[]);
            } else if let Some(code) = self.close.take() {
                self.encode(OP_CLOSE, &code.to_be_bytes(), &[]);
            } else {
                return Poll::Ready(Ok(()));
            }
            self.control_unflushed = true;
        }
    }

    /// Lets the reader send control frames while nobody else is using the write half.
    fn send_control_if_idle(&mut self, context: &mut Context<'_>) {
        let nothing_owed = self.outgoing.is_empty()
            && self.pong.is_none()
            && self.close.is_none()
            && !self.control_unflushed;
        if self.writer_active || self.write_failure.is_some() || nothing_owed {
            return;
        }
        // A failure here is recorded and reported to the writer.
        if let Poll::Ready(Ok(())) = self.poll_send(context)
            && let Poll::Ready(result) = Pin::new(&mut self.inner).poll_flush(context)
        {
            self.control_unflushed = false;
            if let Err(error) = result {
                self.write_failure = Some(error.kind());
            }
        }
    }

    /// Validates the two fixed header bytes as soon as they arrive.
    fn check_frame_start(&self, first: u8, second: u8) -> Result<(), Failure> {
        let opcode = first & 0x0f;
        if first & RSV != 0 {
            return Err(Failure::protocol("reserved WebSocket bits are set"));
        }
        if second & MASKED == 0 {
            return Err(Failure::protocol("client frame is not masked"));
        }
        match opcode {
            OP_CONTINUATION if !self.fragmented => {
                Err(Failure::protocol("continuation without an open message"))
            }
            OP_TEXT | OP_BINARY if self.fragmented => {
                Err(Failure::protocol("new message inside a fragmented message"))
            }
            OP_TEXT => Err(Failure::violation(
                CLOSE_UNSUPPORTED_DATA,
                "text messages are not supported",
            )),
            OP_CONTINUATION | OP_BINARY => Ok(()),
            OP_CLOSE | OP_PING | OP_PONG => {
                if first & FIN == 0 {
                    Err(Failure::protocol("fragmented control frame"))
                } else if usize::from(second & !MASKED) > MAX_CONTROL_BYTES {
                    Err(Failure::protocol("oversized control frame"))
                } else {
                    Ok(())
                }
            }
            _ => Err(Failure::protocol("unknown WebSocket opcode")),
        }
    }

    /// Moves from a complete header to its payload. Returns whether the frame is already
    /// finished because it is an empty data frame.
    fn begin_frame(&mut self, header: &[u8]) -> Result<bool, Failure> {
        let opcode = header[0] & 0x0f;
        let length = match header[1] & !MASKED {
            126 => {
                let length = u64::from(u16::from_be_bytes([header[2], header[3]]));
                if length < 126 {
                    return Err(Failure::protocol("non-minimal frame length"));
                }
                length
            }
            127 => {
                let mut bytes = [0_u8; 8];
                bytes.copy_from_slice(&header[2..10]);
                let length = u64::from_be_bytes(bytes);
                if length >> 63 != 0 || length <= u64::from(u16::MAX) {
                    return Err(Failure::protocol("invalid extended frame length"));
                }
                length
            }
            short => u64::from(short),
        };
        if length > MAX_FRAME_BYTES {
            return Err(Failure::violation(CLOSE_TOO_BIG, "frame is too large"));
        }
        let length = length as usize;
        let mut key = [0_u8; 4];
        key.copy_from_slice(&header[header.len() - 4..]);
        let mask = Mask { key, offset: 0 };

        if opcode >= OP_CLOSE {
            self.state = ReadState::Control {
                opcode,
                mask,
                payload: ControlPayload {
                    bytes: [0; MAX_CONTROL_BYTES],
                    length,
                },
                filled: 0,
            };
            return Ok(false);
        }
        self.fragmented = header[0] & FIN == 0;
        if length == 0 {
            self.state = ReadState::header();
            return Ok(true);
        }
        self.state = ReadState::Data {
            remaining: length,
            mask,
        };
        Ok(false)
    }

    /// Acts on a complete control frame. Returns whether the peer closed cleanly.
    fn handle_control(&mut self, opcode: u8, payload: ControlPayload) -> Result<bool, Failure> {
        match opcode {
            OP_PING => {
                if !self.write_closed {
                    self.pong = Some(payload);
                }
                Ok(false)
            }
            OP_CLOSE => {
                let code = &payload.bytes[..payload.length];
                if code.len() == 1 {
                    return Err(Failure {
                        close: Some(CLOSE_PROTOCOL_ERROR),
                        kind: io::ErrorKind::ConnectionReset,
                        reason: "WebSocket close frame has a 1-byte payload",
                    });
                }
                if code.len() > 2 && std::str::from_utf8(&code[2..]).is_err() {
                    return Err(Failure {
                        close: Some(CLOSE_INVALID_PAYLOAD),
                        kind: io::ErrorKind::InvalidData,
                        reason: "WebSocket close reason is not valid UTF-8",
                    });
                }
                if code.is_empty() || code.starts_with(&CLOSE_NORMAL.to_be_bytes()) {
                    self.peer_closed = true;
                    self.queue_close(Some(CLOSE_NORMAL));
                    return Ok(true);
                }
                Err(Failure {
                    close: None,
                    kind: io::ErrorKind::ConnectionReset,
                    reason: "peer closed the WebSocket abnormally",
                })
            }
            _ => Ok(false),
        }
    }

    /// Reads frames until some stream data, a clean close, or nothing more is available.
    fn poll_receive(
        &mut self,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<Result<(), Failure>> {
        let mut skipped = 0;
        loop {
            if skipped == MAX_SKIPPED_FRAMES {
                context.waker().wake_by_ref();
                return Poll::Pending;
            }
            match &mut self.state {
                ReadState::Header { bytes, filled } => {
                    let needed = header_length(&bytes[..*filled]);
                    if *filled < needed {
                        let count = ready!(poll_read_some(
                            &mut self.inner,
                            context,
                            &mut bytes[*filled..needed]
                        ))?;
                        *filled += count;
                        if *filled == 2 {
                            let (first, second) = (bytes[0], bytes[1]);
                            self.check_frame_start(first, second)?;
                        }
                        continue;
                    }
                    let header = *bytes;
                    if self.begin_frame(&header[..needed])? {
                        skipped += 1;
                    }
                }
                ReadState::Data { remaining, mask } => {
                    let limit = buffer.remaining().min(*remaining);
                    let space = buffer.initialize_unfilled_to(limit);
                    let count = ready!(poll_read_some(&mut self.inner, context, space))?;
                    mask.apply(&mut space[..count]);
                    buffer.advance(count);
                    *remaining -= count;
                    if *remaining == 0 {
                        self.state = ReadState::header();
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadState::Control {
                    opcode,
                    mask,
                    payload,
                    filled,
                } => {
                    if *filled < payload.length {
                        *filled += ready!(poll_read_some(
                            &mut self.inner,
                            context,
                            &mut payload.bytes[*filled..payload.length]
                        ))?;
                        continue;
                    }
                    mask.apply(&mut payload.bytes[..payload.length]);
                    let (opcode, payload) = (*opcode, *payload);
                    self.state = ReadState::header();
                    skipped += 1;
                    let closed = self.handle_control(opcode, payload)?;
                    self.send_control_if_idle(context);
                    if closed {
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }

    fn poll_close_handshake(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            ready!(self.poll_send(context))?;
            if !self.prefix.is_empty() {
                let prefix = std::mem::take(&mut self.prefix);
                self.encode(OP_BINARY, prefix, &[]);
                ready!(self.poll_send(context))?;
            }
            self.queue_close(Some(CLOSE_NORMAL));
        }
        ready!(self.poll_send(context))?;
        ready!(Pin::new(&mut self.inner).poll_flush(context))?;
        self.control_unflushed = false;
        // The transport is shut down only once the peer is done. Before that, a proxy in
        // front could drop the connection on our end of stream and lose the peer's Close.
        if self.peer_closed || self.read_failure.is_some() {
            ready!(Pin::new(&mut self.inner).poll_shutdown(context))?;
        }
        Poll::Ready(Ok(()))
    }
}

/// The header size implied by the bytes seen so far. Client frames are always masked.
fn header_length(seen: &[u8]) -> usize {
    let Some(second) = seen.get(1) else {
        return 2;
    };
    match second & !MASKED {
        126 => 8,
        127 => MAX_HEADER_BYTES,
        _ => 6,
    }
}

/// Reads at least one byte into a non-empty slice, treating end of stream as truncation.
fn poll_read_some<S>(
    inner: &mut S,
    context: &mut Context<'_>,
    space: &mut [u8],
) -> Poll<Result<usize, Failure>>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = ReadBuf::new(space);
    ready!(Pin::new(inner).poll_read(context, &mut buffer))?;
    match buffer.filled().len() {
        0 => Poll::Ready(Err(Failure::truncated())),
        count => Poll::Ready(Ok(count)),
    }
}

impl<S> AsyncRead for WsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.send_control_if_idle(context);
        if let Some((kind, reason)) = this.read_failure {
            return Poll::Ready(Err(io::Error::new(kind, reason)));
        }
        if this.peer_closed || buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match ready!(this.poll_receive(context, buffer)) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(failure) => {
                this.read_failure = Some((failure.kind, failure.reason));
                this.queue_close(failure.close);
                this.send_control_if_idle(context);
                Poll::Ready(Err(io::Error::new(failure.kind, failure.reason)))
            }
        }
    }
}

impl<S> AsyncWrite for WsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WebSocket is closing",
            )));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Finish the previous frame first, so at most one is ever buffered.
        match this.poll_send(context) {
            Poll::Ready(result) => result?,
            Poll::Pending => {
                this.writer_active = true;
                return Poll::Pending;
            }
        }
        let prefix = std::mem::take(&mut this.prefix);
        let count = data.len().min(MAX_WRITE_BYTES.saturating_sub(prefix.len()));
        this.encode(OP_BINARY, prefix, &data[..count]);
        // The data is accepted now; whatever does not fit goes out on the next flush.
        match this.poll_send(context) {
            Poll::Ready(result) => {
                this.writer_active = false;
                result?;
            }
            Poll::Pending => this.writer_active = true,
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = match this.poll_send(context) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(context),
            other => other,
        };
        this.writer_active = result.is_pending();
        if matches!(result, Poll::Ready(Ok(()))) {
            this.control_unflushed = false;
        }
        result
    }

    /// Flushes pending data, sends Close 1000 unless a Close is already queued, and
    /// fails with [`io::ErrorKind::TimedOut`] after [`CLOSE_TIMEOUT`].
    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = this.poll_close_handshake(context);
        this.writer_active = result.is_pending();
        if result.is_ready() {
            this.close_deadline = None;
            return result;
        }
        let deadline = this
            .close_deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(CLOSE_TIMEOUT)));
        ready!(deadline.as_mut().poll(context));
        this.close_deadline = None;
        this.write_failure = Some(io::ErrorKind::TimedOut);
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "WebSocket close timed out",
        )))
    }
}

impl<S: AsyncStream> AsyncStream for WsStream<S> {
    fn abort_on_close(&mut self) {
        self.inner.abort_on_close();
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Wake, Waker},
    };

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, BufReader, duplex},
        time::{Instant, timeout},
    };

    use super::*;
    use crate::http_head::read_header;

    const KEY: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];
    const CLOSE_1000: &[u8] = &[0x88, 0x02, 0x03, 0xe8];

    /// A masked client frame, built independently of the code under test.
    fn frame(first: u8, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![first];
        match payload.len() {
            length @ 0..=125 => bytes.push(0x80 | length as u8),
            length @ 126..=65_535 => {
                bytes.push(0x80 | 126);
                bytes.extend_from_slice(&(length as u16).to_be_bytes());
            }
            length => {
                bytes.push(0x80 | 127);
                bytes.extend_from_slice(&(length as u64).to_be_bytes());
            }
        }
        bytes.extend_from_slice(&KEY);
        bytes.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ KEY[index % 4]),
        );
        bytes
    }

    fn binary(payload: &[u8]) -> Vec<u8> {
        frame(0x82, payload)
    }

    fn close(code: u16) -> Vec<u8> {
        frame(0x88, &code.to_be_bytes())
    }

    fn pattern(length: usize) -> Vec<u8> {
        (0..length).map(|index| (index % 251) as u8).collect()
    }

    struct Outcome {
        data: Vec<u8>,
        error: Option<io::ErrorKind>,
        sent: Vec<u8>,
        peer_closed: bool,
    }

    /// Feeds `input` through a one-byte pipe and reads until end of stream or error.
    async fn receive(input: Vec<u8>, end_input: bool) -> Outcome {
        receive_with_capacity(input, end_input, 1).await
    }

    async fn receive_with_capacity(input: Vec<u8>, end_input: bool, capacity: usize) -> Outcome {
        let exchange = async {
            let (client, server) = duplex(capacity);
            let (mut client_read, mut client_write) = tokio::io::split(client);
            let writer = tokio::spawn(async move {
                // Fails once a rejecting server goes away.
                let _ = client_write.write_all(&input).await;
                if end_input {
                    let _ = client_write.shutdown().await;
                }
                client_write
            });
            let reader = tokio::spawn(async move {
                let mut sent = Vec::new();
                client_read.read_to_end(&mut sent).await.unwrap();
                sent
            });
            let mut ws = WsStream::new(server);
            let mut data = Vec::new();
            let error = ws.read_to_end(&mut data).await.err().map(|e| e.kind());
            ws.flush().await.unwrap();
            let peer_closed = ws.peer_closed();
            drop(ws);
            drop(writer.await.unwrap());
            Outcome {
                data,
                error,
                sent: reader.await.unwrap(),
                peer_closed,
            }
        };
        timeout(Duration::from_secs(60), exchange)
            .await
            .expect("exchange hung")
    }

    async fn assert_violation(input: Vec<u8>, code: u16) {
        let shown = input[..input.len().min(16)].to_vec();
        let outcome = receive(input, false).await;
        assert_eq!(
            outcome.error,
            Some(io::ErrorKind::InvalidData),
            "{shown:02x?}"
        );
        let [high, low] = code.to_be_bytes();
        assert_eq!(outcome.sent, [0x88, 0x02, high, low], "{shown:02x?}");
        assert!(!outcome.peer_closed);
    }

    fn request(headers: &str) -> Vec<u8> {
        format!("GET /secret HTTP/1.1\r\n{headers}\r\n").into_bytes()
    }

    const HOST: &str = "Host: relay.example.com\r\n";
    const UPGRADE: &str = "Upgrade: websocket\r\n";
    const CONNECTION: &str = "Connection: Upgrade\r\n";
    const VERSION: &str = "Sec-WebSocket-Version: 13\r\n";
    const WS_KEY: &str = "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    const RESPONSE: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

    fn valid_request() -> Vec<u8> {
        request(&[HOST, UPGRADE, CONNECTION, VERSION, WS_KEY].concat())
    }

    #[test]
    fn accepts_the_rfc_6455_handshake() {
        let accept = parse_upgrade(&valid_request(), "/secret").unwrap();
        assert_eq!(accept.response(), RESPONSE);
    }

    #[tokio::test]
    async fn accepts_a_handshake_read_one_byte_at_a_time() {
        let (mut client, server) = duplex(1);
        let writer = tokio::spawn(async move {
            client.write_all(&valid_request()).await.unwrap();
            client
        });
        let head = read_header(&mut BufReader::new(server)).await.unwrap();
        writer.await.unwrap();
        assert_eq!(
            parse_upgrade(&head, "/secret").unwrap().response(),
            RESPONSE
        );
    }

    #[test]
    fn header_names_and_tokens_ignore_case() {
        // The spelling Go's HTTP library, and therefore Caddy, forwards.
        let head = request(
            "hOsT: relay.example.com\r\nuPgRaDe: WebSocket\r\nCONNECTION: keep-alive , upgrade\r\n\
             Sec-Websocket-Version:13\r\nSec-Websocket-Key: \t dGhlIHNhbXBsZSBub25jZQ== \r\n",
        );
        assert_eq!(
            parse_upgrade(&head, "/secret").unwrap().response(),
            RESPONSE
        );
        let split = request(
            &[
                HOST,
                UPGRADE,
                "Connection: keep-alive\r\n",
                CONNECTION,
                VERSION,
                WS_KEY,
            ]
            .concat(),
        );
        assert!(parse_upgrade(&split, "/secret").is_some());
    }

    // U8
    #[test]
    fn accepts_a_host_header_with_an_explicit_port() {
        let head = request(
            &[
                "Host: relay.example.com:443\r\n",
                UPGRADE,
                CONNECTION,
                VERSION,
                WS_KEY,
            ]
            .concat(),
        );
        let accept = parse_upgrade(&head, "/secret").expect("an ordinary upgrade");
        assert_eq!(accept.response(), RESPONSE);
    }

    #[test]
    fn rejects_every_other_request() {
        let all = [HOST, UPGRADE, CONNECTION, VERSION, WS_KEY];
        let reject = |head: Vec<u8>| {
            assert!(
                parse_upgrade(&head, "/secret").is_none(),
                "{}",
                String::from_utf8_lossy(&head)
            );
        };
        // Each required header missing, then duplicated where only one is allowed.
        for index in 0..all.len() {
            let mut headers = all.to_vec();
            headers.remove(index);
            reject(request(&headers.concat()));
            if all[index] != CONNECTION {
                reject(request(&[all.concat(), all[index].to_owned()].concat()));
            }
        }
        // Empty or whitespace-containing Host headers are rejected.
        reject(request(
            &["Host: \r\n", UPGRADE, CONNECTION, VERSION, WS_KEY].concat(),
        ));
        reject(request(
            &["Host: a b\r\n", UPGRADE, CONNECTION, VERSION, WS_KEY].concat(),
        ));
        for extra in [
            "Content-Length: 0\r\n",
            "content-length: 5\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Sec-WebSocket-Protocol: dGVzdA\r\n",
            "sec-websocket-protocol:\r\n",
            " folded: x\r\n",
            "Name : x\r\n",
            ": x\r\n",
            "no-colon\r\n",
            "X: a\nY: b\r\n",
            "X: a\rb\r\n",
        ] {
            reject(request(&[&all.concat(), extra].concat()));
        }
        for (from, to) in [
            ("websocket", "h2c"),
            ("websocket", "websocket, h2c"),
            ("Connection: Upgrade", "Connection: keep-alive"),
            ("Connection: Upgrade", "Connection: upgraded"),
            ("Version: 13", "Version: 8"),
            ("GET ", "POST "),
            ("GET ", "HEAD "),
            ("GET ", "get "),
            ("HTTP/1.1", "HTTP/1.0"),
            ("HTTP/1.1", "HTTP/1.1 x"),
            ("GET /secret", "GET  /secret"),
            ("/secret", "/secre"),
            ("/secret", "/secrets"),
            ("/secret", "/Secret"),
            ("/secret", "/secret/"),
            ("/secret", "/secret?ed=2048"),
            ("/secret", "http://relay.example.com/secret"),
            // Not base64, wrong decoded length, missing padding, non-zero spare bits.
            ("dGhlIHNhbXBsZSBub25jZQ==", "dGhlIHNhbXBsZSBub25j!Q=="),
            ("dGhlIHNhbXBsZSBub25jZQ==", "dGhlIHNhbXBsZSBub25jZQE="),
            ("dGhlIHNhbXBsZSBub25jZQ==", "dGhlIHNhbXBsZSBub25j"),
            ("dGhlIHNhbXBsZSBub25jZQ==", "dGhlIHNhbXBsZSBub25jZWVl"),
            ("dGhlIHNhbXBsZSBub25jZQ==", "dGhlIHNhbXBsZSBub25jZQ"),
            ("dGhlIHNhbXBsZSBub25jZQ==", "dGhlIHNhbXBsZSBub25jZR=="),
            ("dGhlIHNhbXBsZSBub25jZQ==", "dGhlIHNhbXBsZSBub25jZQ== x"),
        ] {
            let head = String::from_utf8(valid_request()).unwrap();
            assert!(head.contains(from), "{from}");
            reject(head.replacen(from, to, 1).into_bytes());
        }
        let valid = valid_request();
        for length in 0..valid.len() {
            reject(valid[..length].to_vec());
        }
        reject([&valid[..], b"x"].concat());
    }

    #[test]
    fn base64_matches_rfc_4648() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), expected);
        }
    }

    #[tokio::test]
    async fn unmasks_the_rfc_6455_vector() {
        let vector = |opcode| {
            vec![
                opcode, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
            ]
        };
        let outcome = receive([vector(0x82), close(1000)].concat(), false).await;
        assert_eq!(outcome.data, b"Hello");
        assert_eq!(outcome.error, None);
        // The RFC's own vector is a text frame, which this stream does not carry.
        assert_violation(vector(0x81), 1003).await;
        let mut payload = [0x7f, 0x9f, 0x4d, 0x51, 0x58];
        Mask {
            key: KEY,
            offset: 0,
        }
        .apply(&mut payload);
        assert_eq!(&payload, b"Hello");
    }

    #[tokio::test]
    async fn accepts_every_length_encoding() {
        // Keep one-byte delivery across every length-encoding class (7-bit, 16-bit, 64-bit)
        // and use prime multi-byte pipes for the largest payloads so unaligned mask offsets
        // are exercised without pumping 1 MiB one byte at a time on slow CI runners.
        for (length, capacity) in [
            (1, 1),
            (125, 1),
            (126, 1),
            (65_535, 4093),
            (65_536, 1),
            (MAX_FRAME_BYTES as usize, 16_381),
        ] {
            let payload = pattern(length);
            let outcome =
                receive_with_capacity([binary(&payload), close(1000)].concat(), false, capacity)
                    .await;
            assert_eq!(outcome.error, None, "{length}");
            assert!(outcome.data == payload, "{length}");
        }
    }

    fn raw_header(second: u8, extended: &[u8]) -> Vec<u8> {
        [&[0x82, second][..], extended, &KEY].concat()
    }

    #[tokio::test]
    async fn rejects_non_minimal_and_oversized_lengths() {
        assert_violation(raw_header(0xfe, &125_u16.to_be_bytes()), 1002).await;
        assert_violation(raw_header(0xfe, &0_u16.to_be_bytes()), 1002).await;
        assert_violation(raw_header(0xff, &65_535_u64.to_be_bytes()), 1002).await;
        assert_violation(raw_header(0xff, &(1_u64 << 63).to_be_bytes()), 1002).await;
        assert_violation(raw_header(0xff, &u64::MAX.to_be_bytes()), 1002).await;
        assert_violation(raw_header(0xff, &(MAX_FRAME_BYTES + 1).to_be_bytes()), 1009).await;
        assert_violation(raw_header(0xff, &(1_u64 << 62).to_be_bytes()), 1009).await;
    }

    #[tokio::test]
    async fn rejects_protocol_violations() {
        let mut unmasked = vec![0x82, 0x02, b'h', b'i'];
        assert_violation(unmasked.clone(), 1002).await;
        unmasked[0] = 0x89;
        assert_violation(unmasked, 1002).await;
        for rsv in [0x40, 0x20, 0x10] {
            assert_violation(frame(0x82 | rsv, b"x"), 1002).await;
        }
        for opcode in [0x3, 0x4, 0x5, 0x6, 0x7, 0xb, 0xc, 0xd, 0xe, 0xf] {
            assert_violation(frame(0x80 | opcode, b""), 1002).await;
        }
        assert_violation(frame(0x81, b"text"), 1003).await;
        assert_violation(frame(0x01, b"text"), 1003).await;
        for opcode in [0x8, 0x9, 0xa] {
            assert_violation(frame(opcode, b""), 1002).await;
            assert_violation(frame(0x80 | opcode, &[0; 126]), 1002).await;
        }
        assert_violation(frame(0x80, b"x"), 1002).await;
        assert_violation(frame(0x00, b"x"), 1002).await;
        for opcode in [0x82, 0x02, 0x81] {
            let input = [frame(0x02, b"a"), frame(opcode, b"b")].concat();
            assert_violation(input, 1002).await;
        }
        // A finished message cannot be continued.
        let input = [frame(0x02, b"a"), frame(0x80, b"b"), frame(0x80, b"c")].concat();
        assert_violation(input, 1002).await;
    }

    #[tokio::test]
    async fn a_violation_is_sticky_and_stops_writes() {
        let (mut client, server) = duplex(1024);
        client.write_all(&frame(0x81, b"x")).await.unwrap();
        let mut ws = WsStream::new(server);
        for _ in 0..2 {
            let error = ws.read(&mut [0; 8]).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
        let error = ws.write(b"late").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        // The idle write side sent the Close without anyone flushing.
        drop(ws);
        let mut sent = Vec::new();
        client.read_to_end(&mut sent).await.unwrap();
        assert_eq!(sent, [0x88, 0x02, 0x03, 0xeb]);
    }

    #[tokio::test]
    async fn streams_fragments_around_an_interleaved_ping() {
        let input = [
            frame(0x02, b"frag"),
            frame(0x89, b"ping!"),
            frame(0x00, b""),
            frame(0x00, b"men"),
            frame(0x8a, b"unsolicited"),
            frame(0x80, b"ted"),
            binary(b" next"),
            binary(b""),
            close(1000),
        ]
        .concat();
        let outcome = receive(input, false).await;
        assert_eq!(outcome.data, b"fragmented next");
        assert_eq!(outcome.error, None);
        assert_eq!(outcome.sent, [b"\x8a\x05ping!", CLOSE_1000].concat());
    }

    #[tokio::test]
    async fn fragments_are_delivered_before_the_message_ends() {
        let (mut client, server) = duplex(1024);
        let mut ws = WsStream::new(server);
        client.write_all(&frame(0x02, b"early")).await.unwrap();
        let mut data = [0; 5];
        ws.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"early");
        // And before the frame itself is complete.
        let rest = frame(0x80, b"partial");
        client.write_all(&rest[..rest.len() - 4]).await.unwrap();
        let mut data = [0; 3];
        ws.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"par");
    }

    #[tokio::test]
    async fn clean_closes_are_end_of_stream() {
        for closing in [
            close(1000),
            frame(0x88, b""),
            frame(0x88, b"\x03\xe8goodbye"),
        ] {
            let outcome = receive([binary(b"data"), closing].concat(), false).await;
            assert_eq!(outcome.data, b"data");
            assert_eq!(outcome.error, None);
            assert!(outcome.peer_closed);
            assert_eq!(outcome.sent, CLOSE_1000);
        }
    }

    #[tokio::test]
    async fn abnormal_closes_are_errors() {
        for code in [999, 1001, 1002, 1005, 1006, 1008, 1011, 4000] {
            let outcome = receive([binary(b"data"), close(code)].concat(), false).await;
            assert_eq!(outcome.data, b"data");
            assert_eq!(
                outcome.error,
                Some(io::ErrorKind::ConnectionReset),
                "{code}"
            );
            assert!(!outcome.peer_closed);
            assert!(outcome.sent.is_empty(), "{code}");
        }
        let outcome = receive(frame(0x88, b"\x03"), false).await;
        assert_eq!(outcome.error, Some(io::ErrorKind::ConnectionReset));
        assert_eq!(outcome.sent, [0x88, 0x02, 0x03, 0xea]);
    }

    #[tokio::test]
    async fn end_of_stream_without_close_is_an_error_at_every_point() {
        let input = [binary(b"data"), frame(0x89, b"p"), close(1000)].concat();
        for length in 0..input.len() {
            let outcome = receive(input[..length].to_vec(), true).await;
            assert_eq!(
                outcome.error,
                Some(io::ErrorKind::UnexpectedEof),
                "cut to {length}"
            );
            assert!(!outcome.peer_closed);
        }
        assert_eq!(receive(input, true).await.error, None);
    }

    /// Collects everything a server writes for the given operations.
    async fn sent_by(
        capacity: usize,
        prefix: Option<&'static [u8]>,
        payloads: Vec<Vec<u8>>,
    ) -> Vec<u8> {
        let (mut client, server) = duplex(capacity);
        let reader = tokio::spawn(async move {
            let mut sent = Vec::new();
            client.read_to_end(&mut sent).await.unwrap();
            sent
        });
        let mut ws = WsStream::new(server);
        if let Some(prefix) = prefix {
            ws.set_write_prefix(prefix);
        }
        for payload in payloads {
            ws.write_all(&payload).await.unwrap();
            ws.flush().await.unwrap();
        }
        ws.shutdown().await.unwrap();
        ws.shutdown().await.unwrap();
        let error = ws.write(b"after close").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        drop(ws);
        reader.await.unwrap()
    }

    #[tokio::test]
    async fn the_prefix_joins_the_first_frame_only() {
        for capacity in [1, 4096] {
            let sent = sent_by(
                capacity,
                Some(&[0, 0]),
                vec![b"abc".to_vec(), b"de".to_vec()],
            )
            .await;
            assert_eq!(
                sent,
                [b"\x82\x05\x00\x00abc\x82\x02de", CLOSE_1000].concat()
            );
        }
    }

    #[tokio::test]
    async fn the_prefix_is_sent_alone_on_immediate_shutdown() {
        for capacity in [1, 4096] {
            let sent = sent_by(capacity, Some(&[0, 0]), Vec::new()).await;
            assert_eq!(sent, [b"\x82\x02\x00\x00", CLOSE_1000].concat());
        }
        assert_eq!(sent_by(1, None, Vec::new()).await, CLOSE_1000);
    }

    #[tokio::test]
    async fn outgoing_frames_use_minimal_lengths_and_bounded_chunks() {
        for (length, header) in [
            (125, &[0x82, 125][..]),
            (126, &[0x82, 126, 0, 126]),
            (MAX_WRITE_BYTES, &[0x82, 126, 0x40, 0x00]),
        ] {
            let sent = sent_by(1, None, vec![pattern(length)]).await;
            assert_eq!(sent, [header, &pattern(length), CLOSE_1000].concat());
        }
        let data = pattern(MAX_WRITE_BYTES + 10);
        let sent = sent_by(4096, Some(&[0, 0]), vec![data.clone()]).await;
        let split = MAX_WRITE_BYTES - 2;
        let expected = [
            &[0x82, 126, 0x40, 0x00, 0, 0][..],
            &data[..split],
            &[0x82, 12],
            &data[split..],
            CLOSE_1000,
        ]
        .concat();
        assert!(sent == expected);

        let mut ws = WsStream::new(duplex(1).0);
        for (length, header) in [
            (65_535, &[0x82, 126, 0xff, 0xff][..]),
            (65_536, &[0x82, 127, 0, 0, 0, 0, 0, 1, 0, 0]),
        ] {
            ws.outgoing.clear();
            ws.encode(OP_BINARY, &[], &vec![0; length]);
            assert_eq!(&ws.outgoing[..header.len()], header);
            assert_eq!(ws.outgoing.len(), header.len() + length);
        }
    }

    #[tokio::test]
    async fn shutdown_leaves_the_transport_open_for_the_peers_close() {
        let (mut client, server) = duplex(64);
        let mut ws = WsStream::new(server);
        ws.shutdown().await.unwrap();
        let mut sent = [0; 4];
        client.read_exact(&mut sent).await.unwrap();
        assert_eq!(sent, CLOSE_1000);
        assert!(
            timeout(Duration::from_millis(20), client.read(&mut sent))
                .await
                .is_err()
        );
        // Data still in flight from the peer is delivered, and its Pings go unanswered.
        let input = [binary(b"tail"), frame(0x89, b"p"), close(1000)].concat();
        client.write_all(&input).await.unwrap();
        let mut data = Vec::new();
        ws.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"tail");
        // Now that both sides have closed, shutting down ends the transport too.
        ws.shutdown().await.unwrap();
        assert_eq!(client.read(&mut sent).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_gives_up_on_a_stalled_peer() {
        let (_client, server) = duplex(1);
        let mut ws = WsStream::new(server);
        let started = Instant::now();
        let error = ws.shutdown().await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(started.elapsed().as_secs(), CLOSE_TIMEOUT.as_secs());
    }

    /// A transport with scripted input whose write half can be blocked.
    #[derive(Default)]
    struct Script {
        input: VecDeque<u8>,
        output: Vec<u8>,
        blocked: bool,
        write_polls: usize,
        write_waker: Option<Waker>,
        aborted: bool,
    }

    impl AsyncRead for Script {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.input.is_empty() {
                return Poll::Pending;
            }
            while buffer.remaining() > 0
                && let Some(byte) = self.input.pop_front()
            {
                buffer.put_slice(&[byte]);
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Script {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.write_polls += 1;
            if self.blocked {
                self.write_waker = Some(context.waker().clone());
                return Poll::Pending;
            }
            self.output.extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncStream for Script {
        fn abort_on_close(&mut self) {
            self.aborted = true;
        }
    }

    #[derive(Default)]
    struct Wakes(AtomicUsize);

    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn poll_read_once(
        ws: &mut WsStream<Script>,
        waker: &Waker,
        data: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut buffer = ReadBuf::new(data);
        Pin::new(ws)
            .poll_read(&mut Context::from_waker(waker), &mut buffer)
            .map_ok(|()| buffer.filled().len())
    }

    #[test]
    fn reading_never_steals_a_blocked_writers_waker() {
        let writer = Arc::new(Wakes::default());
        let writer_waker = Waker::from(writer.clone());
        let reader_waker = Waker::from(Arc::new(Wakes::default()));
        let mut writer_context = Context::from_waker(&writer_waker);
        let mut ws = WsStream::new(Script {
            blocked: true,
            ..Script::default()
        });

        // The writer has a frame in flight and then parks on the next one.
        let accepted = Pin::new(&mut ws).poll_write(&mut writer_context, b"down");
        assert!(matches!(accepted, Poll::Ready(Ok(4))));
        assert!(
            Pin::new(&mut ws)
                .poll_write(&mut writer_context, b"more")
                .is_pending()
        );
        let polls = ws.get_ref().write_polls;

        for payload in [b"p1", b"p2", b"p3"] {
            ws.get_mut().input.extend(frame(0x89, payload));
        }
        // Pings alone yield no bytes, so they cannot refresh an idle timer.
        assert!(poll_read_once(&mut ws, &reader_waker, &mut [0; 8]).is_pending());
        ws.get_mut().input.extend(binary(b"up"));
        let mut data = [0; 8];
        let read = poll_read_once(&mut ws, &reader_waker, &mut data);
        assert!(matches!(read, Poll::Ready(Ok(2))));

        assert_eq!(ws.get_ref().write_polls, polls);
        ws.get_ref().write_waker.as_ref().unwrap().wake_by_ref();
        assert_eq!(writer.0.load(Ordering::SeqCst), 1);

        // Once writable, the writer sends its frame and then only the latest Pong.
        ws.get_mut().blocked = false;
        assert!(matches!(
            Pin::new(&mut ws).poll_flush(&mut writer_context),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(ws.get_ref().output, b"\x82\x04down\x8a\x02p3");
    }

    #[test]
    fn an_idle_reader_finishes_its_own_pong() {
        let waker = Waker::from(Arc::new(Wakes::default()));
        let mut ws = WsStream::new(Script {
            blocked: true,
            ..Script::default()
        });
        ws.get_mut().input.extend(frame(0x89, b"a"));
        assert!(poll_read_once(&mut ws, &waker, &mut [0; 8]).is_pending());
        assert!(ws.get_ref().write_waker.is_some());
        ws.get_mut().blocked = false;
        assert!(poll_read_once(&mut ws, &waker, &mut [0; 8]).is_pending());
        assert_eq!(ws.get_ref().output, b"\x8a\x01a");
    }

    #[test]
    fn a_control_frame_flood_yields_to_the_executor() {
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(wakes.clone());
        for flood in [
            frame(0x89, b""),
            frame(0x8a, b""),
            [frame(0x02, b""), frame(0x80, b"")].concat(),
        ] {
            let count = if flood.len() > 6 { 50 } else { 100 };
            let mut ws = WsStream::new(Script::default());
            for _ in 0..count {
                ws.get_mut().input.extend(flood.iter());
            }
            ws.get_mut().input.extend(binary(b"ok"));
            let woken = wakes.0.load(Ordering::SeqCst);
            let mut data = [0; 8];
            for _ in 0..3 {
                assert!(poll_read_once(&mut ws, &waker, &mut data).is_pending());
            }
            assert_eq!(wakes.0.load(Ordering::SeqCst), woken + 3);
            let read = poll_read_once(&mut ws, &waker, &mut data);
            assert!(matches!(read, Poll::Ready(Ok(2))));
        }
    }

    #[test]
    fn abort_reaches_the_transport() {
        let mut ws = WsStream::new(Script::default());
        AsyncStream::abort_on_close(&mut ws);
        assert!(ws.into_inner().aborted);
    }

    #[tokio::test]
    async fn carries_a_bridged_transfer_in_both_directions() {
        let (client, server) = duplex(7);
        let (mut target, mut outbound) = duplex(5);
        let mut ws = WsStream::new(server);
        ws.set_write_prefix(&[0, 0]);
        let bridge = tokio::spawn(async move {
            crate::bridge::bridge_with_idle_timeout(&mut ws, &mut outbound, Duration::from_secs(5))
                .await
        });
        let upload = pattern(3000);
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let sender = {
            let upload = upload.clone();
            tokio::spawn(async move {
                for chunk in upload.chunks(100) {
                    let ping = frame(0x89, b"ping");
                    client_write.write_all(&binary(chunk)).await.unwrap();
                    client_write.write_all(&ping).await.unwrap();
                }
                client_write
            })
        };
        let receiver = tokio::spawn(async move {
            let mut received = Vec::new();
            // Server frames are unmasked and, here, short.
            loop {
                let first = client_read.read_u8().await.unwrap();
                let length = match client_read.read_u8().await.unwrap() {
                    126 => usize::from(client_read.read_u16().await.unwrap()),
                    short => usize::from(short),
                };
                let mut payload = vec![0; length];
                client_read.read_exact(&mut payload).await.unwrap();
                match first {
                    0x82 => received.extend(payload),
                    0x8a => assert_eq!(payload, b"ping"),
                    0x88 => return (received, client_read),
                    other => panic!("unexpected frame {other:#x}"),
                }
            }
        });

        let download = pattern(5000);
        let (mut target_read, mut target_write) = tokio::io::split(&mut target);
        let mut uploaded = vec![0; upload.len()];
        let (read, written) = tokio::join!(
            target_read.read_exact(&mut uploaded),
            target_write.write_all(&download),
        );
        read.unwrap();
        written.unwrap();
        assert!(uploaded == upload);
        target.shutdown().await.unwrap();

        let (received, _client_read) = receiver.await.unwrap();
        assert!(received == [&[0, 0][..], &download].concat());
        let mut client_write = sender.await.unwrap();
        client_write.write_all(&close(1000)).await.unwrap();
        let counts = timeout(Duration::from_secs(5), bridge)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(counts, (3000, 5000));
    }

    #[tokio::test]
    async fn close_1000_with_invalid_utf8_reason_is_rejected_with_1007() {
        let mut payload = CLOSE_NORMAL.to_be_bytes().to_vec();
        payload.extend_from_slice(&[0xff, 0xfe]);
        assert_violation(frame(0x88, &payload), CLOSE_INVALID_PAYLOAD).await;
    }
}
