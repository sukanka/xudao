mod h2mux;
mod status;
mod wire;
mod yamux;

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, split};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc, oneshot, watch};
use tokio::time::{Instant, interval, timeout};
use tokio_util::sync::PollSender;

use crate::address::encode_socks_addr;
use crate::transport::ProxyTransport;
use crate::{BoxedStream, Dialer, ProxyError, Result, Target};
use wire::{FIN, MAX_PAYLOAD, NOP, PSH, SYN, frame};

pub(crate) const DESTINATION: &str = "sp.mux.sing-box.arpa:444";
const OPEN_TIMEOUT: Duration = Duration::from_secs(30);
const IO_STALL_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const IDLE_CHECK: Duration = Duration::from_secs(5);
const PENDING_OPENS: usize = 128;
const INBOUND_QUEUE: usize = 2;

/// The wire protocol used within a sing-mux session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SmuxProtocol {
    Smux,
    H2mux,
    Yamux,
}

/// A bounded sing-mux client pool shared by clones of one outbound.
pub struct SmuxPool {
    protocol: SmuxProtocol,
    max_connections: usize,
    min_streams: usize,
    max_streams: usize,
    padding: bool,
    sessions: AsyncMutex<Vec<Session>>,
    pending: Semaphore,
}

impl SmuxPool {
    pub fn new(max_connections: u8, min_streams: u8, max_streams: u8, padding: bool) -> Self {
        Self::with_protocol(
            SmuxProtocol::Smux,
            max_connections,
            min_streams,
            max_streams,
            padding,
        )
    }

    pub fn with_protocol(
        protocol: SmuxProtocol,
        max_connections: u8,
        min_streams: u8,
        max_streams: u8,
        padding: bool,
    ) -> Self {
        let max_streams = max_streams.clamp(1, 64);
        Self {
            protocol,
            max_connections: usize::from(max_connections.clamp(1, 16)),
            min_streams: usize::from(min_streams.clamp(1, max_streams)),
            max_streams: usize::from(max_streams),
            padding,
            sessions: AsyncMutex::new(Vec::new()),
            pending: Semaphore::new(PENDING_OPENS),
        }
    }

    pub(crate) async fn connect<F, Fut>(
        &self,
        target: &Target,
        dialer: &Dialer,
        dial: F,
    ) -> Result<BoxedStream>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<ProxyTransport>>,
    {
        let mut request = vec![0, 0]; // sing-mux TCP flags
        encode_socks_addr(target, &mut request)?;
        let _pending = self
            .pending
            .try_acquire()
            .map_err(|_| ProxyError::Connect("smux pending stream limit reached".to_string()))?;
        timeout(OPEN_TIMEOUT, async {
            for attempt in 0..2 {
                let stream = self.reserve(dialer, &dial).await?;
                match stream.open(&request).await {
                    Ok(stream) => return Ok(stream),
                    Err(error) if attempt == 1 => return Err(error.into()),
                    Err(_) => {}
                }
            }
            Err(session_closed().into())
        })
        .await
        .map_err(|_| ProxyError::Timeout("smux stream open timed out".to_string()))?
    }

    async fn reserve<F, Fut>(&self, dialer: &Dialer, dial: &F) -> Result<PendingStream>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<ProxyTransport>>,
    {
        loop {
            // Serialize physical dials so in-flight handshakes count toward the cap.
            let mut sessions = self.sessions.lock().await;
            sessions.retain(|session| !*session.state.closed.borrow());
            let least_busy = sessions
                .iter()
                .filter(|session| session.dialer.shares_context(dialer))
                .filter_map(|session| session.available().map(|active| (session, active)))
                .filter(|(_, active)| *active < self.max_streams)
                .min_by_key(|(_, active)| *active);
            if let Some((session, active)) = least_busy
                && (active < self.min_streams || sessions.len() == self.max_connections)
            {
                if let Some(stream) = session.reserve()? {
                    return Ok(stream);
                }
                continue;
            }
            if sessions.len() == self.max_connections {
                if let Some(retiring) = sessions.iter().find(|slot| slot.state.awaiting_close()) {
                    // Keep the slot until the driver and its relay release the socket.
                    let mut closed = retiring.state.closed.subscribe();
                    drop(sessions);
                    let _ = closed.wait_for(|closed| *closed).await;
                    continue;
                }
                return Err(ProxyError::Connect("smux pool capacity reached".into()));
            }
            let transport = dial().await?;
            let (session, stream) = Session::start(
                transport,
                dialer.clone(),
                self.protocol,
                self.max_streams,
                self.padding,
            );
            sessions.push(session);
            return stream;
        }
    }
}

struct Session {
    dialer: Dialer,
    state: Arc<SessionState>,
    protocol: SessionProtocol,
}

enum SessionProtocol {
    Smux(SmuxSession),
    H2mux(h2mux::Session),
    Yamux(yamux::Session),
}

enum PendingStream {
    Smux(Stream),
    H2mux(h2mux::Pending),
    Yamux(yamux::Pending),
}

impl PendingStream {
    async fn open(self, request: &[u8]) -> io::Result<BoxedStream> {
        match self {
            Self::Smux(mut stream) => {
                if let Err(error) = stream.open(request).await {
                    stream.lease.0.close();
                    return Err(error);
                }
                Ok(Box::new(stream))
            }
            Self::H2mux(stream) => Ok(Box::new(stream.open(request).await?)),
            Self::Yamux(stream) => Ok(Box::new(stream.open(request).await?)),
        }
    }
}

impl Session {
    fn start(
        transport: ProxyTransport,
        dialer: Dialer,
        protocol: SmuxProtocol,
        max_streams: usize,
        padding: bool,
    ) -> (Self, Result<PendingStream>) {
        let state = Arc::new(SessionState {
            activity: Mutex::new(Activity {
                active: 1,
                last_empty: Instant::now(),
                phase: Phase::Open,
            }),
            closed: watch::channel(false).0,
        });
        let protocol = match protocol {
            SmuxProtocol::Smux => SessionProtocol::Smux(SmuxSession::start(
                transport,
                state.clone(),
                max_streams,
                padding,
            )),
            SmuxProtocol::H2mux => SessionProtocol::H2mux(h2mux::Session::start(
                transport,
                state.clone(),
                max_streams,
                padding,
            )),
            SmuxProtocol::Yamux => SessionProtocol::Yamux(yamux::Session::start(
                transport,
                state.clone(),
                max_streams,
                padding,
            )),
        };
        let lease = Lease(state.clone());
        let session = Self {
            dialer,
            state,
            protocol,
        };
        let stream = session.reserve_with_lease(lease);
        (session, stream)
    }

    fn available(&self) -> Option<usize> {
        let activity = self.state.activity();
        if activity.phase != Phase::Open {
            return None;
        }
        let active = activity.active;
        drop(activity);
        match &self.protocol {
            SessionProtocol::Smux(_) | SessionProtocol::Yamux(_) => Some(active),
            SessionProtocol::H2mux(session) => session.available(active, &self.state),
        }
    }

    fn reserve(&self) -> Result<Option<PendingStream>> {
        let Some(lease) = self.state.reserve() else {
            return Ok(None);
        };
        self.reserve_with_lease(lease).map(Some)
    }

    fn reserve_with_lease(&self, lease: Lease) -> Result<PendingStream> {
        match &self.protocol {
            SessionProtocol::Smux(session) => session.reserve(lease).map(PendingStream::Smux),
            SessionProtocol::H2mux(session) => Ok(PendingStream::H2mux(session.reserve(lease))),
            SessionProtocol::Yamux(session) => Ok(PendingStream::Yamux(session.reserve(lease))),
        }
    }
}

struct SessionState {
    activity: Mutex<Activity>,
    closed: watch::Sender<bool>,
}

struct Activity {
    active: usize,
    last_empty: Instant,
    phase: Phase,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Open,
    Draining,
    Closing,
}

impl SessionState {
    fn activity(&self) -> MutexGuard<'_, Activity> {
        self.activity
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn retire(&self) {
        let mut activity = self.activity();
        if activity.phase == Phase::Open {
            activity.phase = Phase::Draining;
        }
    }

    fn close(&self) {
        self.activity().phase = Phase::Closing;
    }

    fn awaiting_close(&self) -> bool {
        let activity = self.activity();
        activity.phase == Phase::Closing
            || (activity.phase == Phase::Draining && activity.active == 0)
    }

    fn reserve(self: &Arc<Self>) -> Option<Lease> {
        let mut activity = self.activity();
        if activity.phase != Phase::Open {
            return None;
        }
        activity.active += 1;
        Some(Lease(self.clone()))
    }
}

struct Lease(Arc<SessionState>);

impl Drop for Lease {
    fn drop(&mut self) {
        let mut activity = self.0.activity();
        activity.active -= 1;
        if activity.active == 0 {
            activity.last_empty = Instant::now();
        }
    }
}

struct SmuxSession {
    routes: Arc<Mutex<Routes>>,
    writes: mpsc::Sender<WriteRequest>,
}

struct Routes {
    streams: HashMap<u32, Option<mpsc::Sender<Inbound>>>,
    next_id: u32,
}

fn lock_routes(routes: &Mutex<Routes>) -> MutexGuard<'_, Routes> {
    routes.lock().unwrap_or_else(|poison| poison.into_inner())
}

impl SmuxSession {
    fn start(
        transport: ProxyTransport,
        state: Arc<SessionState>,
        max_streams: usize,
        padding: bool,
    ) -> Self {
        let routes = Arc::new(Mutex::new(Routes {
            streams: HashMap::new(),
            next_id: 3, // first client ID in Go smux
        }));
        // Each stream can have one write in flight and reserves room for its FIN.
        let (writes, incoming_writes) = mpsc::channel(2 * max_streams + 16);
        tokio::spawn(run_session(
            transport,
            state,
            routes.clone(),
            incoming_writes,
            padding,
        ));
        Self { routes, writes }
    }

    fn reserve(&self, lease: Lease) -> Result<Stream> {
        let mut routes = lock_routes(&self.routes);
        let id = routes.next_id;
        routes.next_id = id.checked_add(2).ok_or_else(|| {
            ProxyError::Connect("smux session exhausted its stream IDs".to_string())
        })?;
        let fin = match self.writes.clone().try_reserve_owned() {
            Ok(permit) => Some(permit),
            Err(mpsc::error::TrySendError::Closed(_)) => None,
            Err(mpsc::error::TrySendError::Full(_)) => {
                return Err(ProxyError::Connect(
                    "smux session write queue is full".to_string(),
                ));
            }
        };
        let (sender, incoming) = mpsc::channel(INBOUND_QUEUE);
        routes.streams.insert(id, Some(sender));
        Ok(Stream {
            lease,
            routes: self.routes.clone(),
            id,
            incoming,
            writes: PollSender::new(self.writes.clone()),
            fin,
            pending_write: None,
            opened: false,
            status_read: false,
            eof: false,
            remaining: Vec::new(),
            offset: 0,
        })
    }
}

struct WriteRequest {
    bytes: Vec<u8>,
    written: Option<oneshot::Sender<()>>,
}

enum Inbound {
    Data(Vec<u8>),
    Fin,
}

async fn run_session(
    transport: ProxyTransport,
    state: Arc<SessionState>,
    routes: Arc<Mutex<Routes>>,
    writes: mpsc::Receiver<WriteRequest>,
    padding: bool,
) {
    let ProxyTransport { io, relay } = transport;
    let result = {
        let (reader, writer) = split(io);
        tokio::select! {
            result = read_frames(wire::Reader::new(reader, padding), &routes) => result,
            result = write_frames(writer, writes, padding) => result,
            () = expire_idle(&state) => Ok(()),
        }
    };
    state.close();
    if let Some(relay) = relay {
        relay.abort();
        let _ = relay.await;
    }
    lock_routes(&routes).streams.clear();
    state.closed.send_replace(true);
    if let Err(error) = result {
        tracing::debug!(%error, "smux session closed");
    }
}

async fn expire_idle(state: &SessionState) {
    let mut ticks = interval(IDLE_CHECK);
    loop {
        ticks.tick().await;
        let mut activity = state.activity();
        if activity.active == 0
            && (activity.phase != Phase::Open || activity.last_empty.elapsed() >= IDLE_TIMEOUT)
        {
            activity.phase = Phase::Closing;
            return;
        }
    }
}

async fn write_frames<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut writes: mpsc::Receiver<WriteRequest>,
    padding: bool,
) -> io::Result<()> {
    bounded_io(async {
        writer.write_all(&wire::session_header(0, padding)).await?;
        writer.flush().await
    })
    .await?;
    let mut records = wire::records(padding);
    let mut scratch = Vec::new();
    while let Some(request) = writes.recv().await {
        bounded_io(wire::write_record(
            &mut writer,
            &mut scratch,
            &mut records,
            &request.bytes,
        ))
        .await?;
        if let Some(written) = request.written {
            let _ = written.send(());
        }
    }
    Ok(())
}

async fn read_frames<R: AsyncRead + Unpin>(
    mut reader: wire::Reader<R>,
    routes: &Mutex<Routes>,
) -> io::Result<()> {
    loop {
        let (command, id, length) = reader.header().await?;
        let sender = match command {
            NOP => continue,
            SYN => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected remote smux SYN",
                ));
            }
            FIN => lock_routes(routes)
                .streams
                .get_mut(&id)
                .and_then(Option::take),
            PSH if length == 0 => continue,
            PSH => lock_routes(routes).streams.get(&id).and_then(Clone::clone),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid smux command",
                ));
            }
        };
        let Some(sender) = sender else {
            reader.skip(length).await?;
            continue;
        };
        let incoming = if command == FIN {
            Inbound::Fin
        } else {
            let mut bytes = vec![0; length];
            reader.read_exact(&mut bytes).await?;
            Inbound::Data(bytes)
        };
        // V1 has no per-stream window updates. Apply backpressure to the
        // transport and terminate a session that cannot drain its queue.
        let _ = timeout(IO_STALL_TIMEOUT, sender.send(incoming))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "smux read queue stalled"))?;
    }
}

async fn bounded_io<T>(future: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    timeout(IO_STALL_TIMEOUT, future)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "smux transport write stalled"))?
}

fn session_closed() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "smux session closed")
}

struct Stream {
    lease: Lease,
    routes: Arc<Mutex<Routes>>,
    id: u32,
    incoming: mpsc::Receiver<Inbound>,
    writes: PollSender<WriteRequest>,
    fin: Option<mpsc::OwnedPermit<WriteRequest>>,
    pending_write: Option<oneshot::Receiver<()>>,
    opened: bool,
    status_read: bool,
    eof: bool,
    remaining: Vec<u8>,
    offset: usize,
}

impl Stream {
    async fn open(&mut self, request: &[u8]) -> io::Result<()> {
        let mut bytes = Vec::new();
        frame(&mut bytes, SYN, self.id, &[]);
        frame(&mut bytes, PSH, self.id, request);
        let (written, receipt) = oneshot::channel();
        self.writes
            .get_ref()
            .ok_or_else(session_closed)?
            .send(WriteRequest {
                bytes,
                written: Some(written),
            })
            .await
            .map_err(|_| session_closed())?;
        self.opened = true;
        receipt.await.map_err(|_| session_closed())
    }

    fn finish(&mut self, written: Option<oneshot::Sender<()>>) {
        if let Some(permit) = self.fin.take() {
            let mut bytes = Vec::new();
            frame(&mut bytes, FIN, self.id, &[]);
            permit.send(WriteRequest { bytes, written });
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.eof || output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.offset == self.remaining.len() {
            match ready!(self.incoming.poll_recv(cx)) {
                Some(Inbound::Data(bytes)) => {
                    self.offset = 0;
                    if !self.status_read {
                        match bytes[0] {
                            0 => self.offset = 1,
                            status => {
                                self.eof = true;
                                let error = if status == 1 {
                                    io::Error::new(
                                        io::ErrorKind::ConnectionRefused,
                                        "sing-mux peer rejected the stream",
                                    )
                                } else {
                                    io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "invalid sing-mux stream response",
                                    )
                                };
                                return Poll::Ready(Err(error));
                            }
                        }
                        self.status_read = true;
                    }
                    self.remaining = bytes;
                }
                Some(Inbound::Fin) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                None => return Poll::Ready(Err(session_closed())),
            }
        }
        let take = output.remaining().min(self.remaining.len() - self.offset);
        let end = self.offset + take;
        output.put_slice(&self.remaining[self.offset..end]);
        if end == self.remaining.len() {
            self.remaining = Vec::new();
            self.offset = 0;
        } else {
            self.offset = end;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.fin.is_none() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "smux stream write side is closed",
            )));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.as_mut().poll_flush(cx))?;
        ready!(self.writes.poll_reserve(cx)).map_err(|_| session_closed())?;
        let length = bytes.len().min(MAX_PAYLOAD);
        let mut payload = Vec::with_capacity(8 + length);
        frame(&mut payload, PSH, self.id, &bytes[..length]);
        let (written, receipt) = oneshot::channel();
        self.writes
            .send_item(WriteRequest {
                bytes: payload,
                written: Some(written),
            })
            .map_err(|_| session_closed())?;
        self.pending_write = Some(receipt);
        Poll::Ready(Ok(length))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(receipt) = &mut self.pending_write {
            let result = ready!(Pin::new(receipt).poll(cx));
            self.pending_write = None;
            result.map_err(|_| session_closed())?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if self.fin.is_some() {
            self.writes.abort_send();
            let (written, receipt) = oneshot::channel();
            self.finish(Some(written));
            self.pending_write = Some(receipt);
        }
        self.poll_flush(cx)
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if self.opened {
            self.finish(None);
        }
        lock_routes(&self.routes).streams.remove(&self.id);
    }
}

#[cfg(test)]
mod tests;
