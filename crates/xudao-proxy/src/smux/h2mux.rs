use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};

use bytes::{Buf, Bytes};
use h2::client::{ResponseFuture, SendRequest};
use h2::{Reason, RecvStream, SendStream};
use http::uri::Authority;
use http::{Method, Request, StatusCode, Version};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{oneshot, watch};
use tokio::time::{Sleep, sleep, timeout};

use crate::http2::{client_builder, copy_bytes};
use crate::transport::ProxyTransport;

use super::{IO_STALL_TIMEOUT, Lease, OPEN_TIMEOUT, SessionState, expire_idle, wire};

const PROTOCOL_ID: u8 = 2;
const STREAM_WINDOW: u32 = 65_535;
const WRITE_CHUNK: usize = 16 * 1024;
const MAX_ERROR_MESSAGE: usize = 4096;
const MAX_ERROR_DETAIL: usize = 160;

pub(super) struct Session {
    client: watch::Receiver<Option<SendRequest<Bytes>>>,
    lifetime: Arc<oneshot::Sender<()>>,
}

impl Session {
    pub(super) fn start(
        transport: ProxyTransport,
        state: Arc<SessionState>,
        max_streams: usize,
        padding: bool,
    ) -> Self {
        let (ready, client) = watch::channel(None);
        let (lifetime, dropped) = oneshot::channel();
        tokio::spawn(run(transport, state, max_streams, padding, ready, dropped));
        Self {
            client,
            lifetime: Arc::new(lifetime),
        }
    }

    pub(super) fn available(&self, active: usize, state: &SessionState) -> Option<usize> {
        let client = self.client.borrow();
        let Some(client) = client.as_ref() else {
            return Some(active);
        };
        let mut client = client.clone();
        if !check_connection(&mut client, state) {
            return None;
        }
        (active < client.current_max_send_streams()).then_some(active)
    }

    pub(super) fn reserve(&self, lease: Lease) -> Pending {
        Pending {
            client: self.client.clone(),
            lifetime: self.lifetime.clone(),
            lease,
        }
    }
}

fn check_connection(client: &mut SendRequest<Bytes>, state: &SessionState) -> bool {
    // A fresh sender exposes GOAWAY and other connection errors even while
    // the driver is still serving streams the peer accepted.
    if let Poll::Ready(Err(_)) = client.poll_ready(&mut Context::from_waker(Waker::noop())) {
        state.retire();
        return false;
    }
    true
}

pub(super) struct Pending {
    client: watch::Receiver<Option<SendRequest<Bytes>>>,
    lifetime: Arc<oneshot::Sender<()>>,
    lease: Lease,
}

impl Pending {
    pub(super) async fn open(mut self, target: &[u8]) -> io::Result<Stream> {
        let mut client = self
            .client
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|client| client.clone())
            .ok_or_else(|| {
                self.lease.0.close();
                io::Error::new(io::ErrorKind::ConnectionReset, "h2mux handshake failed")
            })?;
        poll_fn(|cx| client.poll_ready(cx)).await.map_err(|error| {
            self.lease.0.retire();
            h2_error(error)
        })?;
        let mut request = Request::new(());
        *request.method_mut() = Method::CONNECT;
        *request.version_mut() = Version::HTTP_2;
        *request.uri_mut() = Authority::from_static("localhost").into();
        let (response, send) = client.send_request(request, false).map_err(|error| {
            check_connection(&mut client, &self.lease.0);
            h2_error(error)
        })?;
        let mut stream = Stream {
            send: Some(send),
            response: Response::Waiting(response),
            status: Status::Code,
            deadline: None,
            data: Bytes::new(),
            lease: None,
        };
        // Some peers delay response headers and the sing-mux status until
        // application data arrives. Queue the target and let writes proceed.
        if let Err(error) = stream.write_all(target).await {
            check_connection(&mut client, &self.lease.0);
            return Err(error);
        }
        stream.lease = Some((self.lease, self.lifetime));
        stream.deadline = Some(Box::pin(sleep(OPEN_TIMEOUT)));
        Ok(stream)
    }
}

async fn run(
    transport: ProxyTransport,
    state: Arc<SessionState>,
    max_streams: usize,
    padding: bool,
    ready: watch::Sender<Option<SendRequest<Bytes>>>,
    mut dropped: oneshot::Receiver<()>,
) {
    let ProxyTransport { mut io, relay } = transport;
    let result = async {
        let handshake = async {
            io.write_all(&wire::session_header(PROTOCOL_ID, padding))
                .await?;
            io.flush().await?;
            client_builder(max_streams)
                // Leave receive capacity for other streams if a reader
                // stops consuming its entire stream window.
                .initial_window_size(STREAM_WINDOW)
                .initial_connection_window_size(STREAM_WINDOW * max_streams as u32)
                .handshake::<_, Bytes>(wire::Padded::new(io, padding))
                .await
                .map_err(h2_error)
        };
        let (client, connection) = tokio::select! {
            result = timeout(OPEN_TIMEOUT, handshake) => result
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "h2mux handshake timed out"))??,
            _ = &mut dropped => return Ok(()),
        };
        ready.send_replace(Some(client));
        drop(ready);
        tokio::pin!(connection);
        tokio::select! {
            result = &mut connection => result.map_err(h2_error),
            () = expire_idle(&state) => Ok(()),
            _ = dropped => {
                // Allow an already queued END_STREAM to reach the peer.
                let _ = timeout(IO_STALL_TIMEOUT, connection).await;
                Ok(())
            }
        }
    }
    .await;
    state.close();
    if let Some(relay) = relay {
        relay.abort();
        let _ = relay.await;
    }
    state.closed.send_replace(true);
    if let Err(error) = result {
        tracing::debug!(%error, "h2mux session closed");
    }
}

enum Response {
    Waiting(ResponseFuture),
    Body(RecvStream),
    End,
}

pub(super) struct Stream {
    send: Option<SendStream<Bytes>>,
    response: Response,
    status: Status,
    deadline: Option<Pin<Box<Sleep>>>,
    data: Bytes,
    // Hold the pool slot and its driver until both halves close or the stream resets.
    lease: Option<(Lease, Arc<oneshot::Sender<()>>)>,
}

impl Stream {
    fn poll_response(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Response::Waiting(response) = &mut self.response {
            let response = ready!(Pin::new(response).poll(cx)).map_err(h2_error)?;
            if response.status() != StatusCode::OK {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("h2mux HTTP status {}", response.status().as_u16()),
                )));
            }
            self.response = Response::Body(response.into_body());
        }
        let Response::Body(body) = &mut self.response else {
            return Poll::Ready(Ok(()));
        };
        let filled = output.filled().len();

        // Yield periodically if the peer keeps sending empty DATA frames.
        for _ in 0..32 {
            if !self.data.is_empty() {
                let before = self.data.len();
                let status = self.status.consume(&mut self.data);
                if matches!(self.status, Status::Success) {
                    self.deadline = None;
                    copy_bytes(&mut self.data, output);
                }
                body.flow_control()
                    .release_capacity(before - self.data.len())
                    .map_err(h2_error)?;
                status?;
                if output.filled().len() != filled {
                    return Poll::Ready(Ok(()));
                }
            }
            if let Some(data) = ready!(body.poll_data(cx)) {
                self.data = data.map_err(h2_error)?;
                continue;
            }
            if !matches!(self.status, Status::Success) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated sing-mux stream response",
                )));
            }
            self.response = Response::End;
            if self.send.is_none() {
                self.lease = None;
            }
            return Poll::Ready(Ok(()));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn cancel(&mut self) {
        if let Some(mut send) = self.send.take() {
            send.send_reset(Reason::CANCEL);
        }
        self.response = Response::End;
        self.deadline = None;
        self.data = Bytes::new();
        self.lease = None;
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // A response already buffered by the driver wins over a late first read.
        let mut result = self.poll_response(cx, output);
        if result.is_pending()
            && let Some(deadline) = &mut self.deadline
            && deadline.as_mut().poll(cx).is_ready()
        {
            result = Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "h2mux stream response timed out",
            )));
        }
        if matches!(result, Poll::Ready(Err(_))) {
            self.cancel();
        }
        result
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(send) = &mut self.send else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let len = data.len().min(WRITE_CHUNK);
        send.reserve_capacity(len);
        let capacity = match send.capacity() {
            0 => match ready!(send.poll_capacity(cx)) {
                Some(result) => result.map_err(h2_error)?,
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            },
            capacity => capacity,
        };
        let len = len.min(capacity);
        send.send_data(Bytes::copy_from_slice(&data[..len]), false)
            .map_err(h2_error)?;
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The connection driver sends DATA as the peer grants capacity.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(send) = &mut self.send {
            send.send_data(Bytes::new(), true).map_err(h2_error)?;
            self.send = None;
            if matches!(self.response, Response::End) {
                self.lease = None;
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        // An explicit reset discards queued DATA and END_STREAM. After shutdown
        // h2 drains those frames before implicitly cancelling the unread side.
        if let Some(send) = &mut self.send {
            send.send_reset(Reason::CANCEL);
        }
    }
}

enum Status {
    Code,
    ErrorLength { length: usize, shift: u32 },
    ErrorMessage { remaining: usize, detail: Vec<u8> },
    Success,
}

impl Status {
    fn consume(&mut self, data: &mut Bytes) -> io::Result<()> {
        while !data.is_empty() {
            match self {
                Self::Code => {
                    *self = match data.get_u8() {
                        0 => Self::Success,
                        1 => Self::ErrorLength {
                            length: 0,
                            shift: 0,
                        },
                        _ => return Err(invalid_status()),
                    };
                }
                Self::ErrorLength { length, shift } => {
                    // sing-mux prefixes the error text with a Go unsigned varint.
                    let byte = data.get_u8();
                    *length |= usize::from(byte & 0x7f) << *shift;
                    if *length > MAX_ERROR_MESSAGE || (*shift == 7 && byte & 0x80 != 0) {
                        return Err(invalid_status());
                    }
                    if byte & 0x80 == 0 {
                        *self = Self::ErrorMessage {
                            remaining: *length,
                            detail: Vec::with_capacity((*length).min(MAX_ERROR_DETAIL)),
                        };
                    } else {
                        *shift += 7;
                    }
                }
                Self::ErrorMessage { remaining, detail } => {
                    let count = data.len().min(*remaining);
                    let excerpt = count.min(MAX_ERROR_DETAIL - detail.len());
                    detail.extend_from_slice(&data[..excerpt]);
                    data.advance(count);
                    *remaining -= count;
                    if *remaining == 0 {
                        break;
                    }
                }
                Self::Success => break,
            }
        }
        if let Self::ErrorMessage {
            remaining: 0,
            detail,
        } = self
        {
            let mut message = String::from("sing-mux peer rejected the stream");
            if !detail.is_empty() {
                message.push_str(": ");
                message.extend(
                    String::from_utf8_lossy(detail)
                        .chars()
                        .map(|ch| if ch.is_control() { ' ' } else { ch }),
                );
            }
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, message));
        }
        Ok(())
    }
}

fn invalid_status() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid sing-mux stream response",
    )
}

fn h2_error(error: h2::Error) -> io::Error {
    if error.is_io() {
        return error
            .into_io()
            .unwrap_or_else(|| io::ErrorKind::ConnectionReset.into());
    }
    if error.is_go_away() {
        return io::Error::new(
            io::ErrorKind::ConnectionReset,
            "h2mux session received GOAWAY",
        );
    }
    io::Error::new(io::ErrorKind::ConnectionReset, error)
}
