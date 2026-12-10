use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use ::yamux::{Config, Connection, ConnectionError, DEFAULT_CREDIT, Mode};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Sleep, sleep, timeout};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use crate::BoxedStream;
use crate::transport::ProxyTransport;

use super::{
    IO_STALL_TIMEOUT, Lease, OPEN_TIMEOUT, Phase, SessionState, expire_idle, status::Status, wire,
};

const PROTOCOL_ID: u8 = 1;
type Open = oneshot::Sender<::yamux::Stream>;

pub(super) struct Session {
    opens: mpsc::Sender<Open>,
}

impl Session {
    pub(super) fn start(
        transport: ProxyTransport,
        state: Arc<SessionState>,
        max_streams: usize,
        padding: bool,
    ) -> Self {
        let (opens, requests) = mpsc::channel(max_streams);
        tokio::spawn(run(transport, state, max_streams, padding, requests));
        Self { opens }
    }

    pub(super) fn reserve(&self, lease: Lease) -> Pending {
        Pending {
            opens: self.opens.clone(),
            lease,
        }
    }
}

pub(super) struct Pending {
    opens: mpsc::Sender<Open>,
    lease: Lease,
}

impl Pending {
    pub(super) async fn open(self, target: &[u8]) -> io::Result<Stream> {
        let (reply, opened) = oneshot::channel();
        self.opens
            .send(reply)
            .await
            .map_err(|_| connection_closed())?;
        let mut io = opened.await.map_err(|_| connection_closed())?.compat();
        io.write_all(target).await?;
        // The peer can defer its status until the origin sends data.
        Ok(Stream {
            open: Some(OpenStream {
                io,
                lease: self.lease,
                _driver: self.opens,
            }),
            status: Status::Code,
            deadline: Some(Box::pin(sleep(OPEN_TIMEOUT))),
            read_eof: false,
            write_closed: false,
        })
    }
}

async fn run(
    transport: ProxyTransport,
    state: Arc<SessionState>,
    max_streams: usize,
    padding: bool,
    mut opens: mpsc::Receiver<Open>,
) {
    let ProxyTransport { mut io, relay } = transport;
    let result = async {
        let handshake = async {
            io.write_all(&wire::session_header(PROTOCOL_ID, padding)).await?;
            io.flush().await
        };
        tokio::select! {
            result = timeout(OPEN_TIMEOUT, handshake) => result
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "yamux handshake timed out"))??,
            () = expire_idle(&state) => return Ok(()),
        }
        let mut config = Config::default();
        config
            .set_max_num_streams(max_streams)
            .set_max_connection_receive_window(Some(max_streams * DEFAULT_CREDIT as usize));
        let write_blocked = AtomicBool::new(false);
        let mut connection = Connection::new(
            Transport {
                io: wire::Padded::new(io, padding),
                state: &state,
                write_blocked: &write_blocked,
            }
            .compat(),
            config,
            Mode::Client,
        );
        let result = tokio::select! {
            result = drive(&mut connection, &mut opens, &write_blocked) => result,
            () = expire_idle(&state) => Ok(()),
        };
        state.close();
        opens.close();
        if result.is_ok() {
            // Flush already queued frames and GOAWAY when the pool drops or expires.
            timeout(IO_STALL_TIMEOUT, poll_fn(|cx| connection.poll_close(cx)))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "yamux session close timed out"))?
                .map_err(connection_error)?;
        }
        result
    }
    .await;
    state.close();
    drop(opens);
    if let Some(relay) = relay {
        relay.abort();
        let _ = relay.await;
    }
    state.closed.send_replace(true);
    if let Err(error) = result {
        tracing::debug!(%error, "yamux session closed");
    }
}

async fn drive(
    connection: &mut Connection<Compat<Transport<'_>>>,
    opens: &mut mpsc::Receiver<Open>,
    write_blocked: &AtomicBool,
) -> io::Result<()> {
    let mut request = None::<Open>;
    poll_fn(|cx| {
        if request.is_none() {
            match opens.poll_recv(cx) {
                Poll::Ready(Some(reply)) => request = Some(reply),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => {}
            }
        }
        write_blocked.store(false, Ordering::Relaxed);
        match connection.poll_next_inbound(cx) {
            Poll::Ready(Some(Ok(_))) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected peer-initiated yamux stream",
                )));
            }
            Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(connection_error(error))),
            Poll::Ready(None) => return Poll::Ready(Err(connection_closed())),
            Poll::Pending => {}
        }
        let Some(reply) = &mut request else {
            return Poll::Pending;
        };
        if reply.poll_closed(cx).is_pending() {
            // A dropped stream releases its lease immediately, but Yamux may
            // still be draining that stream's commands. Poll the connection
            // before opening and wait if socket backpressure prevented reaping.
            if write_blocked.load(Ordering::Relaxed) {
                return Poll::Pending;
            }
            let stream = ready!(connection.poll_new_outbound(cx)).map_err(connection_error)?;
            if let Some(reply) = request.take() {
                let _ = reply.send(stream);
            }
        } else {
            request = None;
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}

fn connection_closed() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "yamux session closed")
}

fn connection_error(error: ConnectionError) -> io::Error {
    match error {
        ConnectionError::Io(error) => error,
        error => io::Error::new(io::ErrorKind::ConnectionReset, error),
    }
}

// Only the driver accesses this flag. The atomic keeps the transport Send
// while borrowing it across polls.
struct Transport<'a> {
    io: wire::Padded<BoxedStream>,
    state: &'a SessionState,
    write_blocked: &'a AtomicBool,
}

impl AsyncRead for Transport<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = output.filled().len();
        let can_read = output.remaining() > 0;
        let result = Pin::new(&mut self.io).poll_read(cx, output);
        if let Poll::Ready(result) = &result
            && (result.is_err() || (can_read && output.filled().len() == before))
        {
            // Mark a broken transport before Yamux wakes its logical readers.
            self.state.close();
        }
        result
    }
}

impl AsyncWrite for Transport<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.io).poll_write(cx, data);
        match &result {
            Poll::Pending => self.write_blocked.store(true, Ordering::Relaxed),
            Poll::Ready(Err(_)) => self.state.close(),
            Poll::Ready(Ok(_)) => {}
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.io).poll_flush(cx);
        match &result {
            Poll::Pending => self.write_blocked.store(true, Ordering::Relaxed),
            Poll::Ready(Err(_)) => self.state.close(),
            Poll::Ready(Ok(_)) => {}
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

struct OpenStream {
    // Drop the Yamux handle before releasing the pool's stream lease.
    io: Compat<::yamux::Stream>,
    lease: Lease,
    _driver: mpsc::Sender<Open>,
}

pub(super) struct Stream {
    open: Option<OpenStream>,
    status: Status,
    deadline: Option<Pin<Box<Sleep>>>,
    read_eof: bool,
    write_closed: bool,
}

impl Stream {
    fn poll_status(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(open) = &mut self.open else {
            return Poll::Ready(Ok(()));
        };
        for _ in 0..32 {
            let size = self.status.read_limit();
            if size == 0 {
                self.deadline = None;
                return Poll::Ready(Ok(()));
            }
            let mut scratch = [0; 256];
            let mut data = ReadBuf::new(&mut scratch[..size.min(256)]);
            ready!(Pin::new(&mut open.io).poll_read(cx, &mut data))?;
            if data.filled().is_empty() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated sing-mux stream response",
                )));
            }
            let mut data = data.filled();
            self.status.consume(&mut data)?;
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_payload(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.deadline.is_some() {
            ready!(self.poll_status(cx))?;
        }
        let Some(open) = &mut self.open else {
            return Poll::Ready(Ok(()));
        };
        let before = output.filled().len();
        ready!(Pin::new(&mut open.io).poll_read(cx, output))?;
        if before == output.filled().len() {
            if open.lease.0.activity().phase == Phase::Closing {
                return Poll::Ready(Err(connection_closed()));
            }
            if !self.write_closed && open.io.get_ref().is_closed() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "yamux stream reset",
                )));
            }
            self.read_eof = true;
            if self.write_closed {
                self.open = None;
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_eof || output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut result = self.poll_payload(cx, output);
        if result.is_pending()
            && let Some(deadline) = &mut self.deadline
            && deadline.as_mut().poll(cx).is_ready()
        {
            result = Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "yamux stream response timed out",
            )));
        }
        if matches!(result, Poll::Ready(Err(_))) {
            self.open = None;
            self.deadline = None;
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
        if self.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let Some(open) = &mut self.open else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        Pin::new(&mut open.io).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.open {
            Some(open) => Pin::new(&mut open.io).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed
            && let Some(open) = &mut self.open
        {
            ready!(Pin::new(&mut open.io).poll_shutdown(cx))?;
            self.write_closed = true;
            if self.read_eof {
                self.open = None;
            }
        }
        Poll::Ready(Ok(()))
    }
}
