use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use h2::client::ResponseFuture;
use h2::{RecvStream, SendStream};
use http::header::{ACCEPT_ENCODING, CONTENT_TYPE, HeaderMap, HeaderValue, TE, USER_AGENT};
use http::uri::Scheme;
use http::{Method, Request, Response, StatusCode, Uri, Version};
use rand::seq::SliceRandom;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Timeout, timeout};
use xudao_common::http_transport::{Http2Options, MAX_HEADER_LIST_BYTES, parse_authority};

use crate::BoxedStream;
use crate::error::{ProxyError, Result};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_WRITE_CHUNK: usize = 16 * 1024 - GRPC_MAX_OVERHEAD;
const MAX_GRPC_MESSAGE: usize = 1024 * 1024;
const GRPC_PREFIX_LEN: usize = 5;
// One protobuf tag byte and up to two varint bytes for a MAX_WRITE_CHUNK payload.
const GRPC_MAX_OVERHEAD: usize = GRPC_PREFIX_LEN + 3;

pub(crate) fn request(
    options: &Http2Options,
    server: &str,
    port: u16,
    sni: Option<&str>,
) -> Result<Request<()>> {
    let server = if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]")
    } else {
        server.to_string()
    };
    let (method, authority, path, headers) = match options {
        Http2Options::H2(options) => {
            let authority = options
                .hosts()
                .choose(&mut rand::thread_rng())
                .ok_or_else(|| ProxyError::Protocol("HTTP/2 requires at least one host".into()))?;
            let mut headers = HeaderMap::new();
            headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
            headers.insert(USER_AGENT, HeaderValue::from_static("Go-http-client/2.0"));
            (
                Method::PUT,
                authority.clone(),
                options.path().clone(),
                headers,
            )
        }
        Http2Options::Grpc(options) => {
            let authority = if let Some(name) = sni {
                // A configured IP literal needs brackets in an HTTP authority.
                match name.parse::<std::net::Ipv6Addr>() {
                    Ok(ip) => parse_authority(&format!("[{ip}]")),
                    Err(_) => parse_authority(name),
                }
            } else {
                parse_authority(&format!("{server}:{port}"))
            }
            .map_err(ProxyError::Protocol)?;
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
            headers.insert(TE, HeaderValue::from_static("trailers"));
            headers.insert(USER_AGENT, options.user_agent().clone());
            (Method::POST, authority, options.path().clone(), headers)
        }
    };
    let uri = Uri::builder()
        .scheme(Scheme::HTTPS)
        .authority(authority)
        .path_and_query(path)
        .build()
        .map_err(|_| ProxyError::Protocol("invalid HTTP/2 request URI".into()))?;
    let mut request = Request::new(());
    *request.method_mut() = method;
    *request.version_mut() = Version::HTTP_2;
    *request.uri_mut() = uri;
    *request.headers_mut() = headers;
    Ok(request)
}

pub(crate) async fn connect(
    stream: BoxedStream,
    request: Request<()>,
    grpc: bool,
) -> Result<BoxedStream> {
    let (mut client, connection) = timeout(HANDSHAKE_TIMEOUT, client_builder(1).handshake(stream))
        .await
        .map_err(|_| ProxyError::Timeout("HTTP/2 handshake timed out".into()))?
        .map_err(|error| ProxyError::Connect(format!("HTTP/2 handshake failed: {error}")))?;
    let (response, send) = client
        .send_request(request, false)
        .map_err(|error| ProxyError::Connect(format!("HTTP/2 request failed: {error}")))?;
    // Waiting for the response here would deadlock against peers that read the
    // proxy handshake before sending response headers.
    let response = ResponseState::Waiting(Box::pin(timeout(HANDSHAKE_TIMEOUT, response)));
    let (lifetime, dropped) = oneshot::channel::<()>();
    let driver = tokio::spawn(async move {
        tokio::pin!(connection);
        tokio::select! {
            _ = &mut connection => {}
            _ = dropped => { let _ = timeout(DRAIN_TIMEOUT, connection).await; }
        }
    });
    Ok(Box::new(Http2Stream {
        send,
        response,
        driver,
        _lifetime: lifetime,
        write_closed: false,
        data: Bytes::new(),
        message: Bytes::new(),
        grpc: grpc.then(GrpcDecoder::default),
    }))
}

pub(crate) fn client_builder(initial_max_send_streams: usize) -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .enable_push(false)
        .max_concurrent_streams(0)
        .initial_max_send_streams(initial_max_send_streams)
        .max_header_list_size(MAX_HEADER_LIST_BYTES)
        .max_send_buffer_size(16 * 1024);
    builder
}

enum ResponseState {
    Waiting(Pin<Box<Timeout<ResponseFuture>>>),
    Body(RecvStream),
    End,
}

struct Http2Stream {
    send: SendStream<Bytes>,
    response: ResponseState,
    driver: JoinHandle<()>,
    _lifetime: oneshot::Sender<()>,
    write_closed: bool,
    data: Bytes,
    message: Bytes,
    grpc: Option<GrpcDecoder>,
}

impl Http2Stream {
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if let ResponseState::Waiting(response) = &mut self.response {
            let response = ready!(response.as_mut().poll(cx))
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "HTTP/2 response headers timed out")
                })?
                .map_err(io::Error::other)?;
            self.response = validate_response(response, self.grpc.is_some())?;
        }
        let ResponseState::Body(body) = &mut self.response else {
            return Poll::Ready(Ok(()));
        };

        // Empty DATA and empty gRPC messages carry no stream bytes. Yield
        // periodically so a peer sending them cannot monopolize this task.
        for _ in 0..32 {
            if !self.message.is_empty() {
                copy_bytes(&mut self.message, buf);
                return Poll::Ready(Ok(()));
            }
            if !self.data.is_empty() {
                let previous_len = self.data.len();
                if let Some(decoder) = &mut self.grpc {
                    if let Some(message) = decoder.decode(&mut self.data)? {
                        decoder.received_message = true;
                        self.message = message;
                    }
                } else {
                    copy_bytes(&mut self.data, buf);
                }
                body.flow_control()
                    .release_capacity(previous_len - self.data.len())
                    .map_err(io::Error::other)?;
                if self.grpc.is_none() {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            if let Some(data) = ready!(body.poll_data(cx)) {
                self.data = data.map_err(io::Error::other)?;
                continue;
            }
            if let Some(decoder) = &self.grpc
                && !decoder.is_idle()
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated gRPC message",
                )));
            }
            let trailers = ready!(body.poll_trailers(cx)).map_err(io::Error::other)?;
            if let Some(decoder) = &self.grpc {
                if let Some(trailers) = trailers {
                    validate_grpc_status(&trailers)?;
                } else if !decoder.received_message {
                    // Mihomo Gun can end a framed response without trailers.
                    return Poll::Ready(Err(invalid_data("missing gRPC status")));
                }
            }
            self.response = ResponseState::End;
            return Poll::Ready(Ok(()));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl AsyncRead for Http2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let result = self.poll_recv(cx, buf);
        if matches!(result, Poll::Ready(Err(_))) {
            self.response = ResponseState::End;
            self.write_closed = true;
            self.send.send_reset(h2::Reason::CANCEL);
        }
        result
    }
}

impl AsyncWrite for Http2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let overhead = if self.grpc.is_some() {
            GRPC_MAX_OVERHEAD
        } else {
            0
        };
        let len = buf.len().min(MAX_WRITE_CHUNK);
        self.send.reserve_capacity(len + overhead);
        let capacity = match self.send.capacity() {
            0 => match ready!(self.send.poll_capacity(cx)) {
                Some(result) => result.map_err(io::Error::other)?,
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            },
            capacity => capacity,
        };
        // With very small windows h2 may have to split even a one-byte gRPC
        // message. Queue at most the framing overhead beyond granted capacity.
        let len = len.min(capacity.saturating_sub(overhead).max(1));
        let data = if self.grpc.is_some() {
            encode_grpc_message(&buf[..len])
        } else {
            Bytes::copy_from_slice(&buf[..len])
        };
        self.send.send_data(data, false).map_err(io::Error::other)?;
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // send_data enqueues flow-controlled DATA for the connection driver.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            self.send
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
            self.write_closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for Http2Stream {
    fn drop(&mut self) {
        // After shutdown, h2 may still be flushing DATA and END_STREAM.
        // Dropping the lifetime signal starts a bounded drain in the driver.
        if !self.write_closed {
            self.driver.abort();
        }
    }
}

pub(crate) fn copy_bytes(source: &mut Bytes, destination: &mut ReadBuf<'_>) {
    let len = source.len().min(destination.remaining());
    destination.put_slice(&source[..len]);
    source.advance(len);
}

fn validate_response(response: Response<RecvStream>, grpc: bool) -> io::Result<ResponseState> {
    let (parts, body) = response.into_parts();
    if grpc && parts.status != StatusCode::OK {
        return Err(invalid_data(format!(
            "unexpected HTTP/2 response status {}",
            parts.status.as_u16()
        )));
    }
    if grpc {
        let content_type = parts
            .headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok());
        if !content_type.is_some_and(|value| {
            matches!(
                value.split(';').next().map(str::trim),
                Some("application/grpc" | "application/grpc+proto")
            )
        }) {
            return Err(invalid_data("invalid gRPC response content-type"));
        }
        if parts
            .headers
            .get_all("grpc-encoding")
            .iter()
            .any(|value| value != "identity")
        {
            return Err(invalid_data("gRPC compression is unsupported"));
        }
        if parts.headers.contains_key("grpc-status") {
            validate_grpc_status(&parts.headers)?;
            if !body.is_end_stream() {
                return Err(invalid_data("gRPC status is only valid at end of stream"));
            }
            return Ok(ResponseState::End);
        }
    }
    Ok(ResponseState::Body(body))
}

fn validate_grpc_status(trailers: &HeaderMap) -> io::Result<()> {
    let mut values = trailers.get_all("grpc-status").iter();
    let status = values
        .next()
        .ok_or_else(|| invalid_data("missing gRPC status"))?;
    if values.next().is_some() {
        return Err(invalid_data("duplicate gRPC status"));
    }
    match status
        .to_str()
        .ok()
        .and_then(|value| value.parse::<u8>().ok())
    {
        Some(0) if status == "0" => Ok(()),
        Some(code @ 1..=16) => Err(invalid_data(format!("gRPC peer returned status {code}"))),
        _ => Err(invalid_data("invalid gRPC status")),
    }
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn encode_grpc_message(data: &[u8]) -> Bytes {
    let mut length = data.len();
    let mut protobuf_header = [0x0a, 0, 0];
    let mut prefix_len = 1;
    while length >= 128 {
        protobuf_header[prefix_len] = (length as u8) | 0x80;
        prefix_len += 1;
        length >>= 7;
    }
    protobuf_header[prefix_len] = length as u8;
    prefix_len += 1;
    let mut message = BytesMut::with_capacity(GRPC_PREFIX_LEN + prefix_len + data.len());
    message.put_u8(0);
    message.put_u32((prefix_len + data.len()) as u32);
    message.put_slice(&protobuf_header[..prefix_len]);
    message.put_slice(data);
    message.freeze()
}

#[derive(Default)]
struct GrpcDecoder {
    received_message: bool,
    prefix: [u8; GRPC_PREFIX_LEN],
    prefix_len: usize,
    remaining: usize,
    message: BytesMut,
}

impl GrpcDecoder {
    fn is_idle(&self) -> bool {
        self.prefix_len == 0 && self.remaining == 0
    }

    fn decode(&mut self, data: &mut Bytes) -> io::Result<Option<Bytes>> {
        if self.remaining == 0 {
            let count = data.len().min(GRPC_PREFIX_LEN - self.prefix_len);
            self.prefix[self.prefix_len..self.prefix_len + count].copy_from_slice(&data[..count]);
            self.prefix_len += count;
            data.advance(count);
            if self.prefix_len != GRPC_PREFIX_LEN {
                return Ok(None);
            }
            self.prefix_len = 0;
            let [flag, a, b, c, d] = self.prefix;
            if flag != 0 {
                return Err(invalid_data("compressed or invalid gRPC message flag"));
            }
            self.remaining = u32::from_be_bytes([a, b, c, d]) as usize;
            if self.remaining > MAX_GRPC_MESSAGE {
                return Err(invalid_data("gRPC message exceeds the 1 MiB limit"));
            }
        }
        if self.message.is_empty() && data.len() >= self.remaining {
            return decode_protobuf_bytes(data.split_to(std::mem::take(&mut self.remaining)))
                .map(Some);
        }
        let count = self.remaining.min(data.len());
        self.message.extend_from_slice(&data[..count]);
        data.advance(count);
        self.remaining -= count;
        if self.remaining == 0 {
            decode_protobuf_bytes(std::mem::take(&mut self.message).freeze()).map(Some)
        } else {
            Ok(None)
        }
    }
}

fn decode_protobuf_bytes(mut message: Bytes) -> io::Result<Bytes> {
    // Gun's Hunk message contains a single length-delimited field, bytes data = 1.
    // Protobuf may omit the field for an empty payload.
    if message.is_empty() {
        return Ok(message);
    }
    if message.get_u8() != 0x0a {
        return Err(invalid_data("invalid gRPC Gun message tag"));
    }
    let mut length = 0;
    for shift in (0..21).step_by(7) {
        if message.is_empty() {
            break;
        }
        let byte = message.get_u8();
        length |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 && message.len() == length {
            return Ok(message);
        }
        if byte & 0x80 == 0 {
            break;
        }
    }
    Err(invalid_data("invalid gRPC Gun message length"))
}

#[cfg(test)]
mod tests;
