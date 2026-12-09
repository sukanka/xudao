use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use rand::RngCore;
use sha1::{Digest as _, Sha1};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::timeout;

use crate::error::{ProxyError, Result};
use crate::http;

const WEBSOCKET_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEAD_BYTES: usize = 16 * 1024;
const MAX_PATH_BYTES: usize = 4096;
const MAX_HEADERS: usize = 32;
const MAX_HEADER_NAME_BYTES: usize = 128;
const MAX_HEADER_VALUE_BYTES: usize = 8192;
const MAX_FRAME_PAYLOAD: usize = 1024 * 1024;
const MAX_WRITE_PAYLOAD: usize = 16 * 1024;
const MAX_CONTROL_FRAMES: usize = 8;

const OPCODE_CONTINUATION: u8 = 0x0;
const OPCODE_TEXT: u8 = 0x1;
const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xa;

/// WebSocket transport options shared by all outbound protocols.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WsOptions {
    pub path: String,
    pub host: Option<String>,
    pub headers: BTreeMap<String, String>,
}

impl WsOptions {
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            host: None,
            headers: BTreeMap::new(),
        }
    }

    fn request_host(&self, default_host: &str) -> String {
        self.host
            .clone()
            .or_else(|| {
                self.headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("host"))
                    .map(|(_, value)| value.clone())
            })
            .unwrap_or_else(|| default_host_header(default_host))
    }

    fn custom_headers(&self) -> impl Iterator<Item = (&str, &str)> {
        self.headers
            .iter()
            .filter(|(name, _)| !name.eq_ignore_ascii_case("host"))
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }
}

/// Derive the TLS server name for a WebSocket connection.
///
/// `servername`/`sni` wins; otherwise the WebSocket `Host` header is used, with
/// any port removed. The caller falls back to the proxy server address last.
pub(crate) fn tls_server_name<'a>(
    sni: Option<&'a str>,
    ws: Option<&'a WsOptions>,
) -> Option<&'a str> {
    sni.or_else(|| {
        ws.and_then(|ws| {
            ws.host.as_deref().or_else(|| {
                ws.headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("host"))
                    .map(|(_, value)| value.as_str())
            })
        })
        .map(strip_port)
    })
}

fn strip_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some((inside, _)) = rest.split_once(']') {
            return inside;
        }
        return host;
    }
    if host.matches(':').count() == 1 {
        if let Some((name, port)) = host.rsplit_once(':') {
            if !name.is_empty() && port.parse::<u16>().is_ok() {
                return name;
            }
        }
    }
    host
}

fn default_host_header(server: &str) -> String {
    if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]")
    } else {
        server.to_string()
    }
}

pub(crate) async fn connect<S>(
    stream: S,
    options: &WsOptions,
    default_host: &str,
) -> Result<WebSocketStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = build_request(options, default_host)?;
    let expected_accept = expected_accept(&request.key);

    let handshake = async {
        let mut stream = stream;
        write_all(&mut stream, request.text.as_bytes()).await?;
        let head = http::read_head(&mut stream, MAX_HEAD_BYTES).await?;
        validate_response(&head, &expected_accept)?;
        Ok::<S, ProxyError>(stream)
    };

    match timeout(HANDSHAKE_TIMEOUT, handshake).await {
        Ok(Ok(stream)) => Ok(WebSocketStream::new(stream)),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(ProxyError::Connect(
            "WebSocket handshake timed out".to_string(),
        )),
    }
}

async fn write_all<S>(stream: &mut S, data: &[u8]) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt as _;
    stream.write_all(data).await?;
    Ok(())
}

struct HandshakeRequest {
    text: String,
    key: String,
}

fn build_request(options: &WsOptions, default_host: &str) -> Result<HandshakeRequest> {
    let path = normalize_path(&options.path)?;
    if options.headers.len() > MAX_HEADERS {
        return Err(ProxyError::Protocol(format!(
            "WebSocket has more than {MAX_HEADERS} headers"
        )));
    }

    let mut key_bytes = [0u8; 16];
    rand::rngs::OsRng
        .try_fill_bytes(&mut key_bytes)
        .map_err(|error| {
            ProxyError::Protocol(format!("failed to generate WebSocket key: {error}"))
        })?;
    let key = base64::engine::general_purpose::STANDARD.encode(key_bytes);
    let host = options.request_host(default_host);
    validate_header_value("Host", &host)?;

    let mut request = String::with_capacity(256);
    request.push_str("GET ");
    request.push_str(&path);
    request.push_str(" HTTP/1.1\r\nHost: ");
    request.push_str(&host);
    request.push_str("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ");
    request.push_str(&key);
    request.push_str("\r\nSec-WebSocket-Version: 13\r\n");

    for (name, value) in options.custom_headers() {
        validate_header_name(name)?;
        validate_header_value(name, value)?;
        if is_reserved_header(name) {
            return Err(ProxyError::Protocol(format!(
                "WebSocket header `{name}` is managed by the transport"
            )));
        }
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");

    Ok(HandshakeRequest { text: request, key })
}

fn normalize_path(path: &str) -> Result<String> {
    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    if path.len() > MAX_PATH_BYTES {
        return Err(ProxyError::Protocol(format!(
            "WebSocket path is longer than {MAX_PATH_BYTES} bytes"
        )));
    }
    if path
        .bytes()
        .any(|byte| byte <= b' ' || byte == 0x7f || byte == b'\r' || byte == b'\n')
    {
        return Err(ProxyError::Protocol(
            "WebSocket path contains whitespace or control characters".to_string(),
        ));
    }
    Ok(path)
}

fn validate_header_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_HEADER_NAME_BYTES {
        return Err(ProxyError::Protocol(
            "WebSocket header name is empty or too long".to_string(),
        ));
    }
    if !name.bytes().all(is_http_token_byte) {
        return Err(ProxyError::Protocol(format!(
            "WebSocket header name `{name}` is invalid"
        )));
    }
    Ok(())
}

fn validate_header_value(name: &str, value: &str) -> Result<()> {
    if value.len() > MAX_HEADER_VALUE_BYTES {
        return Err(ProxyError::Protocol(format!(
            "WebSocket header `{name}` is longer than {MAX_HEADER_VALUE_BYTES} bytes"
        )));
    }
    if value
        .bytes()
        .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
    {
        return Err(ProxyError::Protocol(format!(
            "WebSocket header `{name}` contains a control character"
        )));
    }
    Ok(())
}

fn is_reserved_header(name: &str) -> bool {
    [
        "host",
        "upgrade",
        "connection",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-accept",
        "sec-websocket-extensions",
        "sec-websocket-protocol",
    ]
    .iter()
    .any(|reserved| name.eq_ignore_ascii_case(reserved))
}

fn is_http_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn expected_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WEBSOCKET_GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

fn validate_response(head: &[u8], expected_accept: &str) -> Result<()> {
    let text = std::str::from_utf8(head).map_err(|error| {
        ProxyError::Protocol(format!(
            "WebSocket handshake response is not UTF-8: {error}"
        ))
    })?;
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .ok_or_else(|| ProxyError::Protocol("WebSocket response is empty".to_string()))?;
    let mut parts = status.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let code = parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| {
            ProxyError::Protocol("WebSocket response has a malformed status line".to_string())
        })?;
    if !version.starts_with("HTTP/1.") || code != 101 {
        return Err(ProxyError::Protocol(format!(
            "WebSocket upgrade returned `{status}`"
        )));
    }

    let mut upgraded = false;
    let mut connected = false;
    let mut accept = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').ok_or_else(|| {
            ProxyError::Protocol("WebSocket response has a malformed header".to_string())
        })?;
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("upgrade") {
            upgraded = value.eq_ignore_ascii_case("websocket");
        } else if name.eq_ignore_ascii_case("connection") {
            connected = value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
        } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
            accept = Some(value.to_string());
        } else if name.eq_ignore_ascii_case("sec-websocket-extensions") && !value.trim().is_empty()
        {
            return Err(ProxyError::Unsupported(
                "server selected an unsupported WebSocket extension".to_string(),
            ));
        }
    }

    if !upgraded || !connected {
        return Err(ProxyError::Protocol(
            "WebSocket upgrade response is missing required headers".to_string(),
        ));
    }
    match accept {
        Some(value) if value == expected_accept => Ok(()),
        Some(_) => Err(ProxyError::Protocol(
            "WebSocket Sec-WebSocket-Accept did not match".to_string(),
        )),
        None => Err(ProxyError::Protocol(
            "WebSocket response is missing Sec-WebSocket-Accept".to_string(),
        )),
    }
}

struct FrameHeader {
    fin: bool,
    opcode: u8,
    len: usize,
}

struct PendingWrite {
    bytes: Vec<u8>,
    offset: usize,
    ack: usize,
}

/// Minimal RFC 6455 client stream.
///
/// The transport handles binary/text data, continuation frames, ping/pong and
/// close. Control frames are queued with a fixed bound and frame payloads are
/// capped at 1 MiB. Output frames are masked as required for clients.
pub struct WebSocketStream<S> {
    inner: S,
    header_buf: Vec<u8>,
    frame: Option<FrameHeader>,
    read_buf: Vec<u8>,
    read_pos: usize,
    fragmented: bool,
    closed: bool,
    close_sent: bool,
    pending_user: Option<PendingWrite>,
    control_queue: VecDeque<Vec<u8>>,
    pending_control: Option<PendingWrite>,
}

impl<S> WebSocketStream<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            header_buf: Vec::with_capacity(14),
            frame: None,
            read_buf: Vec::new(),
            read_pos: 0,
            fragmented: false,
            closed: false,
            close_sent: false,
            pending_user: None,
            control_queue: VecDeque::new(),
            pending_control: None,
        }
    }

    fn queue_control(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        if self.control_queue.len() >= MAX_CONTROL_FRAMES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many queued WebSocket control frames",
            ));
        }
        self.control_queue
            .push_back(build_frame(opcode, payload, true)?);
        if opcode == OPCODE_CLOSE {
            self.close_sent = true;
        }
        Ok(())
    }
}

impl<S> AsyncRead for WebSocketStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        loop {
            // A pending frame may already have buffered a partial payload.
            if this.frame.is_none() && this.read_pos < this.read_buf.len() {
                let available = &this.read_buf[this.read_pos..];
                let take = available.len().min(buf.remaining());
                buf.put_slice(&available[..take]);
                this.read_pos += take;
                if this.read_pos == this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.closed {
                return Poll::Ready(Ok(()));
            }

            if this.pending_user.is_none() {
                match poll_flush_control(this, cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            match poll_next_frame(this, cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S> AsyncWrite for WebSocketStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if let Some(pending) = this.pending_user.as_mut() {
            match poll_pending_write(&mut this.inner, pending, cx) {
                Poll::Ready(Ok(())) => {
                    let ack = this
                        .pending_user
                        .as_ref()
                        .map(|write| write.ack)
                        .unwrap_or(0);
                    this.pending_user = None;
                    return Poll::Ready(Ok(ack));
                }
                Poll::Ready(Err(error)) => {
                    this.pending_user = None;
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        match poll_flush_control(this, cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }

        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let take = data.len().min(MAX_WRITE_PAYLOAD);
        let frame = match build_frame(OPCODE_BINARY, &data[..take], true) {
            Ok(frame) => frame,
            Err(error) => return Poll::Ready(Err(error)),
        };
        this.pending_user = Some(PendingWrite {
            bytes: frame,
            offset: 0,
            ack: take,
        });
        let Some(pending) = this.pending_user.as_mut() else {
            return Poll::Ready(Err(io::Error::other(
                "failed to retain the pending WebSocket frame",
            )));
        };
        match poll_pending_write(&mut this.inner, pending, cx) {
            Poll::Ready(Ok(())) => {
                this.pending_user = None;
                Poll::Ready(Ok(take))
            }
            Poll::Ready(Err(error)) => {
                this.pending_user = None;
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(pending) = this.pending_user.as_mut() {
            match poll_pending_write(&mut this.inner, pending, cx) {
                Poll::Ready(Ok(())) => this.pending_user = None,
                Poll::Ready(Err(error)) => {
                    this.pending_user = None;
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        match poll_flush_control(this, cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(pending) = this.pending_user.as_mut() {
            match poll_pending_write(&mut this.inner, pending, cx) {
                Poll::Ready(Ok(())) => this.pending_user = None,
                Poll::Ready(Err(error)) => {
                    this.pending_user = None;
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        match poll_flush_control(this, cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        if !this.close_sent {
            let mut status = Vec::with_capacity(2);
            status.extend_from_slice(&1000u16.to_be_bytes());
            if let Err(error) = this.queue_control(OPCODE_CLOSE, &status) {
                return Poll::Ready(Err(error));
            }
        }
        match poll_flush_control(this, cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

fn poll_pending_write<S>(
    inner: &mut S,
    pending: &mut PendingWrite,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>>
where
    S: AsyncWrite + Unpin,
{
    while pending.offset < pending.bytes.len() {
        match Pin::new(&mut *inner).poll_write(cx, &pending.bytes[pending.offset..]) {
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "WebSocket transport stopped accepting writes",
                )));
            }
            Poll::Ready(Ok(written)) => pending.offset += written,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
    }
    Poll::Ready(Ok(()))
}

fn poll_flush_control<S>(
    stream: &mut WebSocketStream<S>,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        if stream.pending_control.is_none() {
            let Some(frame) = stream.control_queue.pop_front() else {
                return Poll::Ready(Ok(()));
            };
            stream.pending_control = Some(PendingWrite {
                bytes: frame,
                offset: 0,
                ack: 0,
            });
        }
        let Some(pending) = stream.pending_control.as_mut() else {
            return Poll::Ready(Err(io::Error::other(
                "failed to retain the pending WebSocket control frame",
            )));
        };
        match poll_pending_write(&mut stream.inner, pending, cx) {
            Poll::Ready(Ok(())) => stream.pending_control = None,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
    }
}

fn poll_next_frame<S>(stream: &mut WebSocketStream<S>, cx: &mut Context<'_>) -> Poll<io::Result<()>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        if stream.frame.is_none() {
            match poll_fill_header(stream, cx, 2) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
            let ext = match stream.header_buf[1] & 0x7f {
                126 => 2,
                127 => 8,
                _ => 0,
            };
            if ext > 0 {
                match poll_fill_header(stream, cx, 2 + ext) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            let header = match parse_frame_header(&stream.header_buf) {
                Ok(header) => header,
                Err(error) => return Poll::Ready(Err(error)),
            };
            stream.header_buf.clear();
            if matches!(header.opcode, OPCODE_PING | OPCODE_PONG | OPCODE_CLOSE) {
                if !header.fin {
                    return Poll::Ready(Err(protocol_error("fragmented WebSocket control frame")));
                }
                if header.len > 125 {
                    return Poll::Ready(Err(protocol_error(
                        "WebSocket control frame payload is too large",
                    )));
                }
            }
            stream.read_buf.reserve(header.len);
            stream.frame = Some(header);
        }

        let needed = stream
            .frame
            .as_ref()
            .map(|frame| frame.len)
            .unwrap_or_default();
        if stream.read_buf.len() < needed {
            let start = stream.read_buf.len();
            stream.read_buf.resize(needed, 0);
            let mut read_buf = ReadBuf::new(&mut stream.read_buf[start..]);
            match Pin::new(&mut stream.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled().len();
                    stream.read_buf.truncate(start + filled);
                    if filled == 0 {
                        return Poll::Ready(Err(protocol_error(
                            "WebSocket frame ended before its declared length",
                        )));
                    }
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {
                    stream.read_buf.truncate(start);
                    return Poll::Pending;
                }
            }
            if stream.read_buf.len() < needed {
                continue;
            }
        }

        let Some(header) = stream.frame.take() else {
            return Poll::Ready(Err(protocol_error("WebSocket frame header disappeared")));
        };
        match header.opcode {
            OPCODE_CONTINUATION => {
                if !stream.fragmented {
                    return Poll::Ready(Err(protocol_error(
                        "WebSocket continuation without a fragmented message",
                    )));
                }
                stream.fragmented = !header.fin;
            }
            OPCODE_TEXT | OPCODE_BINARY => {
                if stream.fragmented {
                    return Poll::Ready(Err(protocol_error(
                        "WebSocket data frame started inside a fragmented message",
                    )));
                }
                stream.fragmented = !header.fin;
            }
            OPCODE_PING => {
                let payload = stream.read_buf.clone();
                if let Err(error) = stream.queue_control(OPCODE_PONG, &payload) {
                    return Poll::Ready(Err(error));
                }
                stream.read_buf.clear();
                // Return to the caller's read loop so queued control frames are
                // flushed before waiting for more incoming data.
                return Poll::Ready(Ok(()));
            }
            OPCODE_PONG => {
                stream.read_buf.clear();
                continue;
            }
            OPCODE_CLOSE => {
                if stream.read_buf.len() == 1 {
                    return Poll::Ready(Err(protocol_error(
                        "WebSocket close frame has a one-byte status",
                    )));
                }
                if !stream.close_sent {
                    let payload = stream.read_buf.clone();
                    if let Err(error) = stream.queue_control(OPCODE_CLOSE, &payload) {
                        return Poll::Ready(Err(error));
                    }
                }
                stream.closed = true;
                stream.read_buf.clear();
                match poll_flush_control(stream, cx) {
                    Poll::Ready(Ok(())) | Poll::Pending => return Poll::Ready(Ok(())),
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                }
            }
            _ => {
                return Poll::Ready(Err(protocol_error(format!(
                    "unsupported WebSocket opcode {:#x}",
                    header.opcode
                ))));
            }
        }

        if stream.read_buf.is_empty() {
            continue;
        }
        stream.read_pos = 0;
        return Poll::Ready(Ok(()));
    }
}

fn poll_fill_header<S>(
    stream: &mut WebSocketStream<S>,
    cx: &mut Context<'_>,
    needed: usize,
) -> Poll<io::Result<()>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    while stream.header_buf.len() < needed {
        let start = stream.header_buf.len();
        stream.header_buf.resize(needed, 0);
        let mut read_buf = ReadBuf::new(&mut stream.header_buf[start..]);
        match Pin::new(&mut stream.inner).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled().len();
                stream.header_buf.truncate(start + filled);
                if filled == 0 {
                    let message = if stream.header_buf.is_empty() {
                        "WebSocket connection closed"
                    } else {
                        "WebSocket connection closed inside a frame header"
                    };
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, message)));
                }
            }
            Poll::Ready(Err(error)) => {
                stream.header_buf.truncate(start);
                return Poll::Ready(Err(error));
            }
            Poll::Pending => {
                stream.header_buf.truncate(start);
                return Poll::Pending;
            }
        }
    }
    Poll::Ready(Ok(()))
}

fn parse_frame_header(header: &[u8]) -> io::Result<FrameHeader> {
    if header.len() < 2 {
        return Err(protocol_error("WebSocket frame header is too short"));
    }
    let first = header[0];
    let second = header[1];
    if first & 0x70 != 0 {
        return Err(protocol_error(
            "WebSocket frame uses reserved bits without an extension",
        ));
    }
    let fin = first & 0x80 != 0;
    let opcode = first & 0x0f;
    if second & 0x80 != 0 {
        return Err(protocol_error("server sent a masked WebSocket frame"));
    }
    let short_len = second & 0x7f;
    let (len, extra) = match short_len {
        126 => {
            if header.len() < 4 {
                return Err(protocol_error("WebSocket frame header is truncated"));
            }
            (u16::from_be_bytes([header[2], header[3]]) as usize, 2)
        }
        127 => {
            if header.len() < 10 {
                return Err(protocol_error("WebSocket frame header is truncated"));
            }
            let mut length = [0u8; 8];
            length.copy_from_slice(&header[2..10]);
            if length[0] & 0x80 != 0 {
                return Err(protocol_error(
                    "WebSocket frame length has the reserved high bit set",
                ));
            }
            let len = u64::from_be_bytes(length);
            let len = usize::try_from(len)
                .map_err(|_| protocol_error("WebSocket frame length is out of range"))?;
            (len, 8)
        }
        value => (value as usize, 0),
    };
    if header.len() < 2 + extra {
        return Err(protocol_error("WebSocket frame header is truncated"));
    }
    if len > MAX_FRAME_PAYLOAD {
        return Err(protocol_error(format!(
            "WebSocket frame length {len} exceeds the {MAX_FRAME_PAYLOAD}-byte limit"
        )));
    }
    Ok(FrameHeader { fin, opcode, len })
}

fn build_frame(opcode: u8, payload: &[u8], fin: bool) -> io::Result<Vec<u8>> {
    let mut mask = [0u8; 4];
    rand::rngs::OsRng
        .try_fill_bytes(&mut mask)
        .map_err(|error| io::Error::other(format!("failed to generate WebSocket mask: {error}")))?;

    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.push(if fin { 0x80 } else { 0 } | opcode);
    if payload.len() <= 125 {
        frame.push(0x80 | payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    let start = frame.len();
    frame.extend_from_slice(payload);
    for (index, byte) in frame[start..].iter_mut().enumerate() {
        *byte ^= mask[index % 4];
    }
    Ok(frame)
}

fn protocol_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    fn accept_for(key: &str) -> String {
        expected_accept(key)
    }

    async fn read_http_head(stream: &mut DuplexStream) -> String {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            stream.read_exact(&mut byte).await.expect("read head");
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                return String::from_utf8(head).expect("utf-8 head");
            }
        }
    }

    fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
        head.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then_some(value.trim())
        })
    }

    async fn read_masked_frame(stream: &mut DuplexStream) -> (u8, bool, Vec<u8>) {
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).await.expect("frame header");
        let fin = header[0] & 0x80 != 0;
        let opcode = header[0] & 0x0f;
        assert_ne!(header[1] & 0x80, 0, "client frames must be masked");
        let len = (header[1] & 0x7f) as usize;
        assert!(len <= 125, "test helper expects short frames");
        let mut mask = [0u8; 4];
        stream.read_exact(&mut mask).await.expect("frame mask");
        let mut payload = vec![0u8; len];
        stream
            .read_exact(&mut payload)
            .await
            .expect("frame payload");
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
        (opcode, fin, payload)
    }

    async fn write_server_frame(stream: &mut DuplexStream, opcode: u8, fin: bool, payload: &[u8]) {
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.push(if fin { 0x80 } else { 0 } | opcode);
        frame.push(payload.len() as u8);
        frame.extend_from_slice(payload);
        stream.write_all(&frame).await.expect("write frame");
    }

    #[tokio::test]
    async fn performs_handshake_and_handles_fragmented_ping_and_pong() {
        let options = WsOptions {
            path: "/chat?room=1".to_string(),
            host: Some("example.invalid".to_string()),
            headers: BTreeMap::from([("X-Test".to_string(), "fixture".to_string())]),
        };
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let head = read_http_head(&mut server).await;
            assert!(head.starts_with("GET /chat?room=1 HTTP/1.1\r\n"));
            assert_eq!(header_value(&head, "Host"), Some("example.invalid"));
            assert_eq!(header_value(&head, "X-Test"), Some("fixture"));
            let key = header_value(&head, "Sec-WebSocket-Key").expect("key");
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                accept_for(key)
            );
            server
                .write_all(response.as_bytes())
                .await
                .expect("response");

            write_server_frame(&mut server, OPCODE_BINARY, false, b"hel").await;
            write_server_frame(&mut server, OPCODE_CONTINUATION, true, b"lo").await;

            let (opcode, fin, payload) = read_masked_frame(&mut server).await;
            assert_eq!(
                (opcode, fin, payload.as_slice()),
                (OPCODE_BINARY, true, b"world".as_slice())
            );

            write_server_frame(&mut server, OPCODE_PING, true, b"probe").await;
            let (opcode, fin, payload) = read_masked_frame(&mut server).await;
            assert_eq!(
                (opcode, fin, payload.as_slice()),
                (OPCODE_PONG, true, b"probe".as_slice())
            );

            write_server_frame(&mut server, OPCODE_BINARY, true, b"done").await;
        });

        let mut client = connect(client, &options, "127.0.0.1")
            .await
            .expect("handshake");
        let mut payload = [0u8; 5];
        client.read_exact(&mut payload).await.expect("read data");
        assert_eq!(&payload, b"hello");

        client.write_all(b"world").await.expect("write data");
        let mut done = [0u8; 4];
        client.read_exact(&mut done).await.expect("read done");
        assert_eq!(&done, b"done");
        server_task.await.expect("server task");
    }

    #[tokio::test]
    async fn waits_for_the_rest_of_a_partially_received_frame() {
        let (client, mut server) = tokio::io::duplex(64);
        let mut client = WebSocketStream::new(client);
        server.write_all(b"\x82\x05he").await.unwrap();

        let mut bytes = [0; 5];
        let mut read = ReadBuf::new(&mut bytes);
        std::future::poll_fn(|cx| {
            assert!(Pin::new(&mut client).poll_read(cx, &mut read).is_pending());
            assert!(Pin::new(&mut client).poll_read(cx, &mut read).is_pending());
            assert!(read.filled().is_empty());
            Poll::Ready(())
        })
        .await;

        server.write_all(b"llo\x82\x03bye").await.unwrap();
        client.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"hello");
        client.read_exact(&mut bytes[..3]).await.unwrap();
        assert_eq!(&bytes[..3], b"bye");
    }

    #[test]
    fn rejects_bad_accept_and_extensions() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let accept = accept_for(key);
        let bad = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAA="
        );
        assert!(validate_response(bad.as_bytes(), &accept).is_err());

        let extension = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n"
        );
        assert!(validate_response(extension.as_bytes(), &accept).is_err());
    }

    #[test]
    fn sni_prefers_explicit_name_and_falls_back_to_host() {
        let options = WsOptions {
            path: "/ws".to_string(),
            host: Some("cdn.example.invalid:443".to_string()),
            headers: BTreeMap::new(),
        };
        assert_eq!(
            tls_server_name(Some("sni.example.invalid"), Some(&options)),
            Some("sni.example.invalid")
        );
        assert_eq!(
            tls_server_name(None, Some(&options)),
            Some("cdn.example.invalid")
        );
        assert_eq!(tls_server_name(None, None), None);
    }

    #[test]
    fn detects_frame_size_and_masking_violations() {
        let too_large = [0x82, 127, 0, 0, 0, 0, 0, 0x20, 0, 0];
        assert!(parse_frame_header(&too_large).is_err());

        let masked = [0x82, 0x81, 0, 0, 0, 0, b'x'];
        assert!(parse_frame_header(&masked).is_err());
    }
}
