//! Strict HTTP proxy authentication and request sanitization.
//!
//! Credentials must never reach an origin. A policy-restricted request is
//! reduced to one bounded, sanitized request so the relay cannot forward
//! `Proxy-Authorization`, connection-nominated headers, or a pipelined request.

use std::collections::BTreeSet;
use std::io;
use std::io::ErrorKind;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use crate::error::{ProxyError, Result};
use crate::http;
use xudao_common::inbound::InboundAuthenticator;

/// Largest authenticated absolute-form body buffered before the relay starts.
const MAX_AUTH_BODY: usize = 1024 * 1024;
/// RFC 1929 bounds each credential field to one length byte.
const MAX_CREDENTIAL: usize = 255;
/// Bound on the encoded `Proxy-Authorization` value before decoding.
const MAX_AUTHORIZATION: usize = 1024;
/// Bound on Connection header nominations per request head.
const MAX_CONNECTION_TOKENS: usize = 64;

struct Header<'a> {
    name: &'a str,
    value: &'a str,
}

struct Parsed<'a> {
    request_line: &'a str,
    headers: Vec<Header<'a>>,
}

/// Whether this head carries proxy credentials, including a skip-auth request.
pub(crate) fn carries_credentials(head: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(head) else {
        return true;
    };
    text.split("\r\n").skip(1).any(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("proxy-authorization"))
    })
}

fn protocol(message: &str) -> ProxyError {
    ProxyError::Protocol(message.to_string())
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?={}".contains(&byte)
}

fn parse_strict(head: &[u8]) -> Result<Parsed<'_>> {
    let text =
        std::str::from_utf8(head).map_err(|_| protocol("HTTP request head is not valid UTF-8"))?;
    let Some(text) = text.strip_suffix("\r\n\r\n") else {
        return Err(protocol("HTTP request head is incomplete"));
    };
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| protocol("empty HTTP request head"))?;
    if request_line.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(protocol("control character in HTTP request line"));
    }
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if parts.next().is_some()
        || method.is_empty()
        || target.is_empty()
        || !method.bytes().all(is_token_byte)
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
    {
        return Err(protocol("malformed HTTP request line"));
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            return Err(protocol("empty line inside HTTP request head"));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(protocol("obsolete HTTP header folding is not accepted"));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(protocol("malformed HTTP header"));
        };
        if name.is_empty() || !name.bytes().all(is_token_byte) {
            return Err(protocol("invalid HTTP header name"));
        }
        let value = value.trim_matches([' ', '\t']);
        if value
            .bytes()
            .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
        {
            return Err(protocol("invalid HTTP header value"));
        }
        headers.push(Header { name, value });
    }
    Ok(Parsed {
        request_line,
        headers,
    })
}

fn proxy_authorizations<'a>(parsed: &'a Parsed<'_>) -> Vec<&'a str> {
    parsed
        .headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("proxy-authorization"))
        .map(|header| header.value)
        .collect()
}

fn nominated_headers(parsed: &Parsed<'_>) -> Result<BTreeSet<String>> {
    let mut nominated = BTreeSet::new();
    for header in &parsed.headers {
        if !header.name.eq_ignore_ascii_case("connection") {
            continue;
        }
        for token in header.value.split(',') {
            let token = token.trim();
            if token.is_empty() || !token.bytes().all(is_token_byte) {
                return Err(protocol("invalid Connection header nomination"));
            }
            if nominated.len() >= MAX_CONNECTION_TOKENS {
                return Err(protocol("too many Connection header nominations"));
            }
            nominated.insert(token.to_ascii_lowercase());
        }
    }
    Ok(nominated)
}

enum BasicCheck {
    Verified(Option<Arc<str>>),
    Missing,
    Rejected,
}

/// Check one proxy credential header set. Ambiguous duplicates are a request
/// error; a missing header is a challenge, an unusable header is forbidden.
fn verify_basic(values: &[&str], verifier: &dyn InboundAuthenticator) -> Result<BasicCheck> {
    if values.len() > 1 {
        return Err(protocol(
            "multiple Proxy-Authorization headers are not accepted",
        ));
    }
    let Some(value) = values.first() else {
        return Ok(BasicCheck::Missing);
    };
    let Some((scheme, encoded)) = value.split_once(' ') else {
        return Ok(BasicCheck::Rejected);
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return Ok(BasicCheck::Rejected);
    }
    let encoded = encoded.trim();
    if encoded.len() > MAX_AUTHORIZATION {
        return Ok(BasicCheck::Rejected);
    }
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
        return Ok(BasicCheck::Rejected);
    };
    let Some(separator) = decoded.iter().position(|byte| *byte == b':') else {
        return Ok(BasicCheck::Rejected);
    };
    let (user, password) = decoded.split_at(separator);
    let password = &password[1..];
    if user.is_empty()
        || user.len() > MAX_CREDENTIAL
        || password.is_empty()
        || password.len() > MAX_CREDENTIAL
    {
        return Ok(BasicCheck::Rejected);
    }
    if verifier.verify(user, password) {
        Ok(BasicCheck::Verified(
            std::str::from_utf8(user)
                .ok()
                .filter(|user| !user.is_empty())
                .map(Arc::from),
        ))
    } else {
        Ok(BasicCheck::Rejected)
    }
}

async fn write_challenge(stream: &mut TcpStream) -> Result<()> {
    stream
        .write_all(
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\
              Proxy-Authenticate: Basic realm=\"xudao\"\r\n\
              Connection: close\r\nContent-Length: 0\r\n\r\n",
        )
        .await?;
    Ok(())
}

async fn write_forbidden(stream: &mut TcpStream) -> Result<()> {
    stream
        .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        .await?;
    Ok(())
}

async fn reject<T>(stream: &mut TcpStream, error: ProxyError) -> Result<T> {
    let _ = http::write_status(stream, "400 Bad Request").await;
    Err(error)
}

async fn credentials(
    stream: &mut TcpStream,
    values: &[&str],
    verifier: Option<&dyn InboundAuthenticator>,
) -> Result<Option<Arc<str>>> {
    let Some(verifier) = verifier else {
        return Ok(None);
    };
    match verify_basic(values, verifier)? {
        BasicCheck::Verified(user) => Ok(user),
        BasicCheck::Missing => {
            write_challenge(stream).await?;
            Err(ProxyError::Rejected)
        }
        BasicCheck::Rejected => {
            write_forbidden(stream).await?;
            Err(ProxyError::Rejected)
        }
    }
}

/// Verify credentials for a CONNECT request when authentication is required.
///
/// The CONNECT head is never forwarded, so there is nothing to sanitize.
pub(crate) async fn authorize_connect(
    stream: &mut TcpStream,
    head: &[u8],
    verifier: Option<&dyn InboundAuthenticator>,
) -> Result<Option<Arc<str>>> {
    let parsed = match parse_strict(head) {
        Ok(parsed) => parsed,
        Err(error) => {
            let _ = http::write_status(stream, "400 Bad Request").await;
            return Err(error);
        }
    };
    let values = proxy_authorizations(&parsed);
    match credentials(stream, &values, verifier).await {
        Ok(user) => Ok(user),
        // A challenge or refusal already wrote the response.
        Err(ProxyError::Rejected) => Err(ProxyError::Rejected),
        Err(error) => reject(stream, error).await,
    }
}

/// Sanitize and bound one policy-restricted absolute-form request.
///
/// Always strips proxy credentials and connection-nominated headers and forces
/// `Connection: close`. With no verifier (policy exemption) credentials are
/// still dropped, never forwarded.
///
/// `origin` replaces the request line and `Host` field with the origin-form
/// delivery form when the handler asked for it. `idn` keeps the historical
/// ASCII-authority substitution for handlers that still deliver absolute form.
pub(crate) async fn authorize_absolute(
    stream: &mut TcpStream,
    head: &[u8],
    verifier: Option<&dyn InboundAuthenticator>,
    origin: Option<(&str, &str)>,
    idn: Option<(&str, String)>,
) -> Result<(Vec<u8>, usize, Option<Arc<str>>)> {
    let parsed = match parse_strict(head) {
        Ok(parsed) => parsed,
        Err(error) => {
            let _ = http::write_status(stream, "400 Bad Request").await;
            return Err(error);
        }
    };
    let values = proxy_authorizations(&parsed);
    let in_user = match credentials(stream, &values, verifier).await {
        Ok(user) => user,
        Err(ProxyError::Rejected) => return Err(ProxyError::Rejected),
        Err(error) => return reject(stream, error).await,
    };

    // A restricted request never waits for a client that is waiting for an
    // interim response. Refuse before consuming the head or body.
    if parsed
        .headers
        .iter()
        .any(|header| header.name.eq_ignore_ascii_case("expect"))
    {
        stream
            .write_all(
                b"HTTP/1.1 417 Expectation Failed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await?;
        return Err(ProxyError::Rejected);
    }

    let nominated = match nominated_headers(&parsed) {
        Ok(nominated) => nominated,
        Err(error) => return reject(stream, error).await,
    };
    if nominated
        .iter()
        .any(|name| name == "content-length" || name == "host")
    {
        return reject(
            stream,
            protocol("connection-nominated framing headers are not accepted"),
        )
        .await;
    }

    let mut content_lengths = Vec::new();
    for header in &parsed.headers {
        if header.name.eq_ignore_ascii_case("transfer-encoding") {
            return reject(stream, protocol("Transfer-Encoding is not accepted")).await;
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            content_lengths.push(header.value);
        }
    }
    if content_lengths.len() > 1 {
        return reject(
            stream,
            protocol("multiple Content-Length headers are not accepted"),
        )
        .await;
    }
    let body_length = match content_lengths.first() {
        Some(value) => {
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return reject(stream, protocol("invalid Content-Length header")).await;
            }
            let Ok(length) = value.parse::<usize>() else {
                return reject(stream, protocol("invalid Content-Length header")).await;
            };
            if length > MAX_AUTH_BODY {
                return reject(stream, protocol("authenticated HTTP body is too large")).await;
            }
            length
        }
        None => 0,
    };

    // The body is streamed, so reserve for the sanitized head only.
    let mut sanitized = Vec::with_capacity(head.len() + 64);
    if let Some((request_line, host)) = origin {
        sanitized.extend_from_slice(request_line.as_bytes());
        sanitized.extend_from_slice(b"\r\nHost: ");
        sanitized.extend_from_slice(host.as_bytes());
    } else if let Some((original, ascii)) = &idn {
        let line = parsed.request_line.replacen(original, ascii, 1);
        sanitized.extend_from_slice(line.as_bytes());
        sanitized.extend_from_slice(b"\r\nHost: ");
        sanitized.extend_from_slice(ascii.as_bytes());
    } else {
        sanitized.extend_from_slice(parsed.request_line.as_bytes());
    }
    sanitized.extend_from_slice(b"\r\n");
    for header in &parsed.headers {
        let name = header.name.to_ascii_lowercase();
        if (origin.is_some() || idn.is_some()) && name == "host" {
            continue;
        }
        if matches!(
            name.as_str(),
            "connection"
                | "proxy-connection"
                | "proxy-authorization"
                | "content-length"
                | "keep-alive"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "proxy-authenticate"
        ) || nominated.contains(&name)
        {
            continue;
        }
        sanitized.extend_from_slice(header.name.as_bytes());
        sanitized.extend_from_slice(b": ");
        sanitized.extend_from_slice(header.value.as_bytes());
        sanitized.extend_from_slice(b"\r\n");
    }
    sanitized.extend_from_slice(b"Connection: close\r\n");
    if !content_lengths.is_empty() {
        sanitized.extend_from_slice(format!("Content-Length: {body_length}\r\n").as_bytes());
    }
    sanitized.extend_from_slice(b"\r\n");

    // Consume exactly the peeked head. The declared body is streamed by
    // `PrefixedStream`, so nothing beyond Content-Length is ever read.
    let mut consumed = vec![0u8; head.len()];
    stream.read_exact(&mut consumed).await?;
    Ok((sanitized, body_length, in_user))
}

/// A stream that replays a sanitized head, streams exactly the declared body,
/// then reports EOF.
///
/// Reads beyond `Content-Length` never reach the client socket, so a pipelined
/// second request cannot be forwarded or mistaken for body bytes. Writes still
/// reach the client socket for the origin response.
///
/// An absent body length keeps the remaining stream unbounded after the reused
/// head, which preserves chunked uploads and other framing the restricted path
/// rejects.
pub(crate) struct PrefixedStream {
    inner: TcpStream,
    prefix: Vec<u8>,
    offset: usize,
    body_remaining: Option<usize>,
    /// Turns true once a bounded request reported its synthetic end.
    completion: Option<Arc<AtomicBool>>,
    /// Whether the relay asked to observe a client reset before that end.
    watch_abort: bool,
    /// Whether the response side already shut down while the client waited.
    response_done: bool,
    /// Waker of a client read parked in the abort watch.
    watch_waker: Option<Waker>,
}

impl PrefixedStream {
    pub(crate) fn new(inner: TcpStream, prefix: Vec<u8>, body_remaining: Option<usize>) -> Self {
        // Only a bounded request has a synthetic end that must not be forwarded
        // as an upstream write shutdown.
        let completion = body_remaining.map(|_| Arc::new(AtomicBool::new(false)));
        Self {
            inner,
            prefix,
            offset: 0,
            body_remaining,
            completion,
            watch_abort: false,
            response_done: false,
            watch_waker: None,
        }
    }

    fn signal_completion(&self) {
        if let Some(completion) = &self.completion {
            completion.store(true, Ordering::Relaxed);
        }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let remaining = &this.prefix[this.offset..];
        if !remaining.is_empty() {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let length = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..length]);
            this.offset += length;
            return Poll::Ready(Ok(()));
        }
        let Some(body_remaining) = this.body_remaining else {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        };
        if body_remaining == 0 {
            if this.watch_abort {
                if this.response_done {
                    // The origin finished its response while the client was
                    // still waiting, so the request direction can end now and
                    // release the relay and its admission permit.
                    this.watch_abort = false;
                    this.watch_waker = None;
                    this.signal_completion();
                    return Poll::Ready(Ok(()));
                }
                // Non-consuming observation: a confirmed reset releases the
                // pending origin, while an orderly FIN, further client data or
                // a response that already ended keep the synthetic end so the
                // origin can still finish a delayed response.
                let mut probe_byte = [0u8; 1];
                let mut probe = ReadBuf::new(&mut probe_byte);
                match this.inner.poll_peek(cx, &mut probe) {
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(_)) => {
                        this.watch_abort = false;
                        this.watch_waker = None;
                    }
                    Poll::Pending => {
                        this.watch_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                }
            }
            this.signal_completion();
            return Poll::Ready(Ok(()));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let limit = body_remaining.min(buf.remaining());
        let read = {
            let unfilled = buf.initialize_unfilled_to(limit);
            let mut limited = ReadBuf::new(unfilled);
            match Pin::new(&mut this.inner).poll_read(cx, &mut limited) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(limited.filled().len())),
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => Poll::Pending,
            }
        };
        match read {
            Poll::Ready(Ok(0)) => {
                this.body_remaining = Some(0);
                Poll::Ready(Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "client closed before the declared HTTP body completed",
                )))
            }
            Poll::Ready(Ok(length)) => {
                this.body_remaining = Some(body_remaining - length);
                buf.advance(length);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.watch_abort && !this.response_done {
            // The response side shut down while the client was parked in the
            // abort watch. Wake it so the request direction ends and the relay
            // releases its permit instead of waiting for the client to write or
            // close.
            this.response_done = true;
            if let Some(waker) = this.watch_waker.take() {
                waker.wake();
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl crate::PeekableStream for PrefixedStream {
    fn bounded_completion(&self) -> Option<Arc<AtomicBool>> {
        self.completion.clone()
    }

    fn watch_client_abort(&mut self) {
        // Only a bounded request hides a later reset behind its synthetic end.
        self.watch_abort = self.completion.is_some();
    }

    fn poll_peek(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        let remaining = &this.prefix[this.offset..];
        if !remaining.is_empty() {
            let length = remaining.len().min(buf.len());
            buf[..length].copy_from_slice(&remaining[..length]);
            return Poll::Ready(Ok(length));
        }
        let Some(body_remaining) = this.body_remaining else {
            let mut buffered = ReadBuf::new(buf);
            return this.inner.poll_peek(cx, &mut buffered);
        };
        if body_remaining == 0 {
            this.signal_completion();
            return Poll::Ready(Ok(0));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let length = body_remaining.min(buf.len());
        let mut limited = ReadBuf::new(&mut buf[..length]);
        match this.inner.poll_peek(cx, &mut limited) {
            Poll::Ready(Ok(0)) => Poll::Ready(Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "client closed before the declared HTTP body completed",
            ))),
            Poll::Ready(Ok(filled)) => Poll::Ready(Ok(filled)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}
