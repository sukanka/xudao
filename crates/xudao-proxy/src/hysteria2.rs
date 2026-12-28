mod certificate;

use std::io;
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use rsteria2::{Config, DuplexStream, HysteriaClient};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::OnceCell;
use tokio::time::{Instant, sleep_until, timeout};

use crate::BoxedStream;
use crate::dialer::Dialer;
use crate::error::{ProxyError, Result};
use crate::target::Target;
use crate::udp::{UdpSender, UdpSession};

const TCP_OPEN_TIMEOUT: Duration = Duration::from_secs(30);
const UDP_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
// A suspicious flow re-reads the cached session at most once per second.
const SESSION_TICK: Duration = Duration::from_secs(1);

fn check_socket_policy(dialer: &Dialer) -> Result<()> {
    if dialer.permits(xudao_common::net::SocketPath::Hysteria2) {
        return Ok(());
    }
    Err(xudao_common::net::ProtectError.into())
}

#[derive(Clone)]
pub struct Hysteria2Outbound {
    shared: Arc<SharedClient>,
}

struct SharedClient {
    server: String,
    port: u16,
    config: Config,
    clients: Mutex<ClientCache>,
}

#[derive(Default)]
struct ClientCache {
    // Keep one authenticated connection idle. Opens, streams and UDP sessions
    // own their slots, so other dialer contexts can be tracked weakly.
    current: Option<Arc<ClientSlot>>,
    slots: Vec<Weak<ClientSlot>>,
}

struct ClientSlot {
    dialer: Dialer,
    result: OnceCell<std::result::Result<HysteriaClient, ConnectFailure>>,
    // One earlier fast-open submission on this connection, if any.
    last_submission: Mutex<Option<Submission>>,
}

impl ClientSlot {
    fn reusable(&self) -> bool {
        match self.result.get() {
            None => true,
            Some(Ok(client)) => client.connection().close_reason().is_none(),
            Some(Err(_)) => false,
        }
    }

    fn submission(&self) -> Option<Submission> {
        *self
            .last_submission
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
}

/// Pre-open counters for one application submission on the cached session.
///
/// The handle is opaque and only meaningful for the outbound that produced it.
/// It never owns, opens or replaces a session, and is dropped with its flow.
#[derive(Clone)]
pub struct Hysteria2Session {
    slot: Arc<ClientSlot>,
    udp_tx: u64,
    udp_rx: u64,
    stream: u64,
    ping: u64,
    immediate_ack: u64,
    mtu_probes: u64,
}

// Counters are framed work, not bytes that reached the peer. `udp_rx` counts
// datagrams before authentication, so any inbound progress vetoes a silence.
#[derive(Clone, Copy)]
struct Submission {
    started: Instant,
    udp_tx: u64,
    udp_rx: u64,
    stream: u64,
}

enum Observation {
    /// Inbound progress, another slot, a closed session or counters that moved
    /// backwards: the silence is no longer trustworthy.
    Progress,
    /// The same open slot with no inbound datagram since the snapshot.
    Silent { framed: bool },
}

#[derive(Default)]
pub struct Hysteria2Tls<'a> {
    pub sni: Option<&'a str>,
    pub skip_cert_verify: bool,
    pub fingerprint: Option<[u8; 32]>,
}

pub struct Hysteria2HopConfig {
    pub ports: String,
    pub interval_secs: RangeInclusive<u64>,
}

impl Hysteria2Outbound {
    pub fn new(
        server: &str,
        port: u16,
        password: &str,
        sni: Option<&str>,
        skip_cert_verify: bool,
        obfs_password: Option<&str>,
    ) -> Self {
        Self::new_with_hopping(
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            obfs_password,
            None,
        )
    }

    pub fn new_with_hopping(
        server: &str,
        port: u16,
        password: &str,
        sni: Option<&str>,
        skip_cert_verify: bool,
        obfs_password: Option<&str>,
        hopping: Option<Hysteria2HopConfig>,
    ) -> Self {
        Self::new_with_tls(
            server,
            port,
            password,
            Hysteria2Tls {
                sni,
                skip_cert_verify,
                fingerprint: None,
            },
            obfs_password,
            hopping,
        )
    }

    pub fn new_with_tls(
        server: &str,
        port: u16,
        password: &str,
        tls: Hysteria2Tls<'_>,
        obfs_password: Option<&str>,
        hopping: Option<Hysteria2HopConfig>,
    ) -> Self {
        let server = server.trim();
        let server = server
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(server);
        let mut config = Config {
            server_name: tls
                .sni
                .filter(|name| !name.is_empty())
                .unwrap_or(server)
                .to_string(),
            auth: password.to_string(),
            insecure: tls.skip_cert_verify,
            server_cert_verifier: certificate::verifier(tls.fingerprint, tls.skip_cert_verify),
            obfs_password: obfs_password.unwrap_or_default().to_string(),
            ..Default::default()
        };
        if let Some(hopping) = hopping {
            config.hop_ports = hopping.ports;
            config.hop_interval_min_secs = *hopping.interval_secs.start();
            config.hop_interval_max_secs = *hopping.interval_secs.end();
        }
        Self {
            shared: Arc::new(SharedClient {
                server: server.to_string(),
                port,
                config,
                clients: Mutex::default(),
            }),
        }
    }

    pub(crate) async fn connect(&self, target: &Target, dialer: &Dialer) -> Result<BoxedStream> {
        check_socket_policy(dialer)?;
        timeout(TCP_OPEN_TIMEOUT, async {
            let authority = target.authority();
            let mut slot = self.shared.slot(dialer);
            let client = self.shared.client(&slot).await?;
            let stream = match client.tcp_connect(&authority).await {
                Err(_) if client.connection().close_reason().is_some() => {
                    slot = self.shared.slot(dialer);
                    self.shared
                        .client(&slot)
                        .await?
                        .tcp_connect(&authority)
                        .await
                }
                result => result,
            }
            .map_err(connect_error)?;
            Ok(Box::new(TcpStream {
                stream,
                _slot: slot,
            }) as BoxedStream)
        })
        .await
        .map_err(|_| ProxyError::Timeout("hysteria2: TCP stream open timed out".to_string()))?
    }

    pub(crate) async fn connect_udp(
        &self,
        target: &Target,
        dialer: &Dialer,
    ) -> Result<Box<dyn UdpSession>> {
        check_socket_policy(dialer)?;
        timeout(UDP_OPEN_TIMEOUT, async {
            let mut slot = self.shared.slot(dialer);
            let mut client = self.shared.client(&slot).await?;
            // A waiter can wake after its connection closed. Retry once on a fresh slot.
            if client.connection().close_reason().is_some() {
                slot = self.shared.slot(dialer);
                client = self.shared.client(&slot).await?;
                if let Some(reason) = client.connection().close_reason() {
                    return Err(udp_error(reason.into()));
                }
            }
            if !client.udp_enabled() {
                return Err(ProxyError::Unsupported(
                    "hysteria2: UDP relay not enabled by server".into(),
                ));
            }
            // A cached connection can serve dialers with different counters.
            let session = match dialer.hysteria2_udp_stats() {
                Some(stats) => client.udp_with_stats(stats),
                None => client.udp(),
            }
            .map_err(udp_error)?;
            Ok(Box::new(DatagramSession {
                session,
                target: target.authority(),
                _slot: slot,
            }) as Box<dyn UdpSession>)
        })
        .await
        .map_err(|_| ProxyError::Timeout("hysteria2: UDP session timed out".to_string()))?
    }

    /// Sample the cached authenticated session before opening an application
    /// stream. Returns `None` for a cold handshake, an unusable slot or another
    /// dialer context, so the ordinary setup path stays untouched. Never creates
    /// a slot, opens a stream or sends application data.
    pub fn session(&self, dialer: &Dialer) -> Option<Hysteria2Session> {
        let slot = self.shared.cached(dialer)?;
        let stats = slot.result.get()?.as_ref().ok()?.connection().stats();
        Some(Hysteria2Session {
            slot,
            udp_tx: stats.udp_tx.datagrams,
            udp_rx: stats.udp_rx.datagrams,
            stream: stats.frame_tx.stream,
            ping: stats.frame_tx.ping,
            immediate_ack: stats.frame_tx.immediate_ack,
            mtu_probes: stats.path.sent_plpmtud_probes,
        })
    }

    /// Whether this submission follows a same-session submission that stayed
    /// without inbound progress for at least `minimum`.
    ///
    /// The earlier submission must already have queued both a STREAM frame and a
    /// datagram while receiving none. A cold, replaced or closed slot never
    /// qualifies, and counters that moved backwards are rejected.
    pub fn silent_since(
        &self,
        session: &Hysteria2Session,
        now: Instant,
        minimum: Duration,
    ) -> bool {
        if !self.shared.is_current(&session.slot) || !session.slot.reusable() {
            return false;
        }
        let Some(previous) = session.slot.submission() else {
            return false;
        };
        now.saturating_duration_since(previous.started) >= minimum
            && session.udp_rx == previous.udp_rx
            && session.udp_tx > previous.udp_tx
            && session.stream > previous.stream
    }

    /// Remember a successful fast-open submission for later flows on the same
    /// slot. A cold handshake, a failed open and an internal replacement are
    /// ignored. Only new inbound data starts a new sequence, so concurrent
    /// submissions keep the earliest silence origin.
    pub fn note_submission(&self, session: &Hysteria2Session) {
        if !self.shared.is_current(&session.slot) || !session.slot.reusable() {
            return;
        }
        let mut previous = session
            .slot
            .last_submission
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if previous.is_some_and(|previous| previous.udp_rx >= session.udp_rx) {
            return;
        }
        *previous = Some(Submission {
            started: Instant::now(),
            udp_tx: session.udp_tx,
            udp_rx: session.udp_rx,
            stream: session.stream,
        });
    }

    /// Hold a later flow off this session for the remaining stall window.
    ///
    /// Re-reads the same slot at most once per second and returns `None` as soon
    /// as it shows inbound progress, closes or is replaced before the window
    /// ends. Once the window has really ended, one fresh read decides the
    /// window; any uncertainty there denies it. The caller's pending setup is
    /// never polled here.
    pub async fn hold_silent(&self, session: &Hysteria2Session, until: Instant) -> Option<bool> {
        loop {
            let now = Instant::now();
            if now >= until {
                // Decide only on a read taken after the window has ended.
                return Some(self.settled(session));
            }
            sleep_until((now + SESSION_TICK).min(until)).await;
            if Instant::now() >= until {
                return Some(self.settled(session));
            }
            match self.observe(session) {
                Observation::Progress => return None,
                Observation::Silent { .. } => {}
            }
        }
    }

    /// Fresh end-of-window read; any uncertainty denies the whole window.
    fn settled(&self, session: &Hysteria2Session) -> bool {
        match self.observe(session) {
            Observation::Silent { framed } => framed,
            Observation::Progress => false,
        }
    }

    /// One bounded re-read of the same session. Any inbound datagram or
    /// untrustworthy counter releases the flow.
    fn observe(&self, session: &Hysteria2Session) -> Observation {
        let Some(slot) = self
            .shared
            .current()
            .filter(|slot| Arc::ptr_eq(slot, &session.slot))
        else {
            return Observation::Progress;
        };
        if !slot.reusable() {
            return Observation::Progress;
        }
        let Some(client) = slot.result.get().and_then(|result| result.as_ref().ok()) else {
            return Observation::Progress;
        };
        let stats = client.connection().stats();
        if stats.udp_rx.datagrams != session.udp_rx {
            return Observation::Progress;
        }
        // Counter movement backwards is not evidence of continuing framing.
        let (Some(udp_tx), Some(stream), Some(ping), Some(ack), Some(mtu)) = (
            stats.udp_tx.datagrams.checked_sub(session.udp_tx),
            stats.frame_tx.stream.checked_sub(session.stream),
            stats.frame_tx.ping.checked_sub(session.ping),
            stats
                .frame_tx
                .immediate_ack
                .checked_sub(session.immediate_ack),
            stats
                .path
                .sent_plpmtud_probes
                .checked_sub(session.mtu_probes),
        ) else {
            return Observation::Progress;
        };
        // Path MTU probes are PING packets, so ignore their share of PING and
        // IMMEDIATE_ACK frames and count only transport-initiated framing.
        Observation::Silent {
            framed: udp_tx > 0 && (stream > 0 || ping > mtu || ack > mtu),
        }
    }
}

impl SharedClient {
    fn cache(&self) -> MutexGuard<'_, ClientCache> {
        self.clients
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn slot(&self, dialer: &Dialer) -> Arc<ClientSlot> {
        let mut cache = self.cache();
        cache.current.take_if(|slot| !slot.reusable());
        if let Some(slot) = cache
            .current
            .as_ref()
            .filter(|slot| slot.dialer.shares_context(dialer))
        {
            return Arc::clone(slot);
        }
        let mut matching = None;
        cache.slots.retain(|entry| {
            let Some(slot) = entry.upgrade().filter(|slot| slot.reusable()) else {
                return false;
            };
            if slot.dialer.shares_context(dialer) {
                matching = Some(slot);
            }
            true
        });
        matching.unwrap_or_else(|| {
            let slot = Arc::new(ClientSlot {
                dialer: dialer.clone(),
                result: OnceCell::new(),
                last_submission: Mutex::new(None),
            });
            cache.slots.push(Arc::downgrade(&slot));
            slot
        })
    }

    fn current(&self) -> Option<Arc<ClientSlot>> {
        self.cache().current.as_ref().map(Arc::clone)
    }

    fn is_current(&self, slot: &Arc<ClientSlot>) -> bool {
        self.current()
            .is_some_and(|current| Arc::ptr_eq(&current, slot))
    }

    /// The cached slot usable by this dialer, whether or not it authenticated.
    fn cached(&self, dialer: &Dialer) -> Option<Arc<ClientSlot>> {
        let cache = self.cache();
        let slot = cache
            .current
            .as_ref()
            .filter(|slot| slot.dialer.shares_context(dialer) && slot.reusable())?;
        Some(Arc::clone(slot))
    }

    async fn client<'a>(&self, slot: &'a Arc<ClientSlot>) -> Result<&'a HysteriaClient> {
        // Publish errors to everyone already waiting on this attempt. A cancelled
        // initializer leaves the cell empty so one surviving caller can take over.
        slot.result
            .get_or_init(|| async {
                let peer = self.resolve_peer(&slot.dialer).await?;
                let socket = slot.dialer.bind_udp(peer).await?;
                let socket = socket.into_std().map_err(ProxyError::Io)?;
                let client = rsteria2::connect_with_socket(&self.config, peer, socket)
                    .await
                    .map_err(connect_error)?;
                self.cache().current = Some(Arc::clone(slot));
                Ok(client)
            })
            .await
            .as_ref()
            .map_err(ConnectFailure::to_proxy_error)
    }

    async fn resolve_peer(&self, dialer: &Dialer) -> Result<SocketAddr> {
        dialer
            .resolve_proxy_addresses(&self.server, self.port)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| {
                ProxyError::Connect(format!(
                    "hysteria2: no addresses returned for `{}`",
                    self.server
                ))
            })
    }
}

// Each waiter needs its own ProxyError. Preserve the variant and share any
// I/O cause that cannot be reconstructed from an OS error code.
enum ConnectFailure {
    Protect(xudao_common::net::ProtectError),
    Io(Arc<io::Error>),
    SocketMark(Arc<io::Error>),
    Dns(String, Arc<dyn std::error::Error + Send + Sync>, bool),
    Tls(String, Arc<io::Error>),
    Message(fn(String) -> ProxyError, String),
    Rejected,
    XudpPeerError,
}

impl From<ProxyError> for ConnectFailure {
    fn from(error: ProxyError) -> Self {
        match error {
            ProxyError::Protect(error) => Self::Protect(error),
            ProxyError::Io(error) => Self::Io(Arc::new(error)),
            ProxyError::SocketMark(error) => Self::SocketMark(error),
            ProxyError::Dns {
                context,
                source,
                temporary,
            } => Self::Dns(context, source, temporary),
            ProxyError::Tls(context, error) => Self::Tls(context, error),
            ProxyError::Protocol(message) => Self::Message(ProxyError::Protocol, message),
            ProxyError::Unsupported(message) => Self::Message(ProxyError::Unsupported, message),
            ProxyError::Connect(message) => Self::Message(ProxyError::Connect, message),
            ProxyError::Timeout(message) => Self::Message(ProxyError::Timeout, message),
            ProxyError::Rejected => Self::Rejected,
            ProxyError::XudpPeerError => Self::XudpPeerError,
        }
    }
}

impl ConnectFailure {
    fn to_proxy_error(&self) -> ProxyError {
        match self {
            Self::Protect(error) => ProxyError::Protect(*error),
            Self::Io(error) => ProxyError::Io(match error.raw_os_error() {
                Some(code) => io::Error::from_raw_os_error(code),
                None => io::Error::new(error.kind(), Arc::clone(error)),
            }),
            Self::SocketMark(error) => ProxyError::SocketMark(Arc::clone(error)),
            Self::Dns(context, source, temporary) => ProxyError::Dns {
                context: context.clone(),
                source: Arc::clone(source),
                temporary: *temporary,
            },
            Self::Tls(context, error) => ProxyError::Tls(context.clone(), Arc::clone(error)),
            Self::Message(kind, message) => kind(message.clone()),
            Self::Rejected => ProxyError::Rejected,
            Self::XudpPeerError => ProxyError::XudpPeerError,
        }
    }
}

fn connect_error(error: rsteria2::Error) -> ProxyError {
    match error {
        rsteria2::Error::Connection(quinn::ConnectionError::TimedOut) => {
            ProxyError::Timeout("hysteria2 QUIC connection".into())
        }
        rsteria2::Error::Connection(quinn::ConnectionError::Reset) => {
            io::Error::new(io::ErrorKind::ConnectionReset, error).into()
        }
        _ => ProxyError::Connect(format!("hysteria2: {error}")),
    }
}

// rsteria2 closes the QUIC connection when the client drops. Keep it alive
// while a stream or session still uses it after a cache replacement.
struct TcpStream {
    stream: DuplexStream,
    _slot: Arc<ClientSlot>,
}

impl AsyncRead for TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

// Only an authenticated UDP relay reaches here. A peer close during the
// handshake can instead be a certificate or authentication failure.
fn udp_error(error: rsteria2::Error) -> ProxyError {
    use quinn::{ConnectionError, TransportErrorCode as Code};
    use rsteria2::Error::Connection;

    // Omit peer-supplied close text and keep protocol and TLS alerts terminal.
    let lost = || {
        io::Error::new(
            io::ErrorKind::ConnectionReset,
            "hysteria2: QUIC connection lost",
        )
        .into()
    };
    let code = match error {
        Connection(ConnectionError::TimedOut | ConnectionError::Reset) => {
            return connect_error(error);
        }
        Connection(ConnectionError::ApplicationClosed(close)) => {
            match close.error_code.into_inner() {
                0 | 0x100 => Code::NO_ERROR, // Graceful application close or H3_NO_ERROR.
                _ => return lost(),
            }
        }
        Connection(ConnectionError::ConnectionClosed(close)) => close.error_code,
        Connection(ConnectionError::TransportError(error)) => error.code,
        Connection(ConnectionError::LocallyClosed) => Code::NO_ERROR,
        _ => return ProxyError::Protocol(format!("hysteria2: {error}")),
    };
    match code {
        Code::NO_ERROR => ProxyError::Io(io::ErrorKind::NotConnected.into()),
        Code::INTERNAL_ERROR | Code::CONNECTION_REFUSED | Code::NO_VIABLE_PATH => lost(),
        _ => ProxyError::Protocol(format!("hysteria2: QUIC transport error {code}")),
    }
}

struct DatagramSession {
    session: rsteria2::UdpSession,
    target: String,
    _slot: Arc<ClientSlot>,
}

struct DatagramSender {
    sender: rsteria2::UdpSender,
    target: String,
}

#[async_trait]
impl UdpSender for DatagramSender {
    async fn send(&mut self, payload: &[u8]) -> Result<()> {
        self.sender
            .send(payload, &self.target)
            .await
            .map_err(udp_error)
    }
}

#[async_trait]
impl UdpSession for DatagramSession {
    fn independent_sender(&self) -> Option<Box<dyn UdpSender>> {
        Some(Box::new(DatagramSender {
            sender: self.session.sender(),
            target: self.target.clone(),
        }))
    }

    async fn send(&mut self, payload: &[u8]) -> Result<()> {
        self.session
            .send(payload, &self.target)
            .await
            .map_err(udp_error)
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        match self.session.recv().await {
            Ok((payload, _source)) => Ok(payload),
            // The peer can negotiate a shorter idle timer. Expiry while waiting
            // for a datagram says nothing about the health of any one session.
            Err(rsteria2::Error::Connection(quinn::ConnectionError::TimedOut)) => {
                Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "hysteria2: idle QUIC connection expired",
                )
                .into())
            }
            Err(error) => Err(udp_error(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    mod pins;

    use std::net::{IpAddr, Ipv4Addr};
    use std::os::fd::BorrowedFd;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use quinn::crypto::rustls::{HandshakeData, QuicServerConfig};
    use tokio::io::AsyncWriteExt;
    use xudao_common::net::{OutboundSockets, ProtectorSlot};

    use super::*;
    use crate::{HostResolver, Hysteria2UdpSnapshot, Hysteria2UdpStats, Outbound};

    const SERVER: &str = "hy2.example.invalid";
    const SNI: &str = "tls.example.invalid";
    const AUTH: &str = "test-auth";

    type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
    type H3Connection = h3::server::Connection<h3_quinn::Connection, &'static [u8]>;

    #[derive(Default)]
    struct ProxyResolver {
        lookups: AtomicUsize,
        answers: Vec<Vec<IpAddr>>,
        blocked: bool,
    }

    impl ProxyResolver {
        fn new(answers: Vec<Vec<IpAddr>>) -> Arc<Self> {
            Arc::new(Self {
                answers,
                ..Self::default()
            })
        }
    }

    #[async_trait]
    impl HostResolver for ProxyResolver {
        fn supports_socket_protection(&self) -> bool {
            true
        }

        async fn resolve_proxy_server(&self, host: &str) -> Result<Vec<IpAddr>> {
            assert_eq!(host, SERVER);
            let index = self.lookups.fetch_add(1, Ordering::Relaxed);
            if self.blocked {
                return std::future::pending().await;
            }
            self.answers
                .get(index)
                .cloned()
                .ok_or_else(|| ProxyError::Connect("test proxy resolver failed".to_string()))
        }

        async fn resolve_direct(&self, _: &str) -> Result<Vec<IpAddr>> {
            panic!("Hysteria2 should use the proxy-server resolver")
        }
    }

    #[tokio::test]
    async fn resolved_endpoint_preserves_tls_and_hopping_options() -> TestResult {
        let resolver = ProxyResolver::new(vec![vec!["2001:db8::1".parse()?, "192.0.2.1".parse()?]]);
        let dialer = Dialer::new(None, Some(resolver.clone()));
        let outbound = Hysteria2Outbound::new_with_hopping(
            SERVER,
            443,
            AUTH,
            Some(SNI),
            true,
            Some("test-obfs"),
            Some(Hysteria2HopConfig {
                ports: "8443,9000-9002".into(),
                interval_secs: 5..=15,
            }),
        );
        let peer = outbound.shared.resolve_peer(&dialer).await?;
        assert_eq!(peer, "[2001:db8::1]:443".parse::<SocketAddr>()?);
        let config = &outbound.shared.config;
        assert_eq!(config.server_name, SNI);
        assert_eq!(config.auth, AUTH);
        assert!(config.insecure);
        assert_eq!(config.obfs_password, "test-obfs");
        assert_eq!(config.hop_ports, "8443,9000-9002");
        assert_eq!(config.hop_interval_min_secs, 5);
        assert_eq!(config.hop_interval_max_secs, 15);
        assert_eq!(resolver.lookups.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn literal_ips_bypass_dns_and_supply_the_default_tls_name() -> TestResult {
        let resolver = ProxyResolver::new(vec![]);
        let dialer = Dialer::new(None, Some(resolver.clone()));
        for (server, ip) in [("192.0.2.1", "192.0.2.1"), ("::1", "::1"), ("[::1]", "::1")] {
            let outbound = Hysteria2Outbound::new(server, 443, AUTH, Some(""), false, None);
            let peer = outbound.shared.resolve_peer(&dialer).await?;
            assert_eq!(peer, SocketAddr::new(ip.parse()?, 443));
            assert_eq!(outbound.shared.config.server_name, ip);
        }
        assert_eq!(resolver.lookups.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    async fn tcp_and_udp_surface_proxy_dns_failures() -> TestResult {
        let resolver = ProxyResolver::new(vec![vec![]]);
        let dialer = Dialer::new(None, Some(resolver.clone()));
        let outbound =
            Outbound::Hysteria2(Hysteria2Outbound::new(SERVER, 443, AUTH, None, true, None));
        let target = Target::parse_authority("target.example.invalid:53")?;
        assert!(matches!(
            outbound.connect(&target, &dialer).await,
            Err(ProxyError::Connect(message)) if message.contains("no addresses returned")
        ));
        assert!(matches!(
            outbound.connect_udp(&target, &dialer).await,
            Err(ProxyError::Connect(message)) if message == "test proxy resolver failed"
        ));
        assert_eq!(resolver.lookups.load(Ordering::Relaxed), 2);
        Ok(())
    }

    fn endpoint(address: SocketAddr) -> TestResult<quinn::Endpoint> {
        let cert = rcgen::generate_simple_self_signed(vec![SERVER.to_string()])?;
        endpoint_with_chain(address, vec![cert.cert.der().clone()], &cert.key_pair)
    }

    fn endpoint_with_chain(
        address: SocketAddr,
        chain: Vec<rustls::pki_types::CertificateDer<'static>>,
        key: &rcgen::KeyPair,
    ) -> TestResult<quinn::Endpoint> {
        Ok(quinn::Endpoint::server(
            server_config(chain, key)?,
            address,
        )?)
    }

    fn server_config(
        chain: Vec<rustls::pki_types::CertificateDer<'static>>,
        key: &rcgen::KeyPair,
    ) -> TestResult<quinn::ServerConfig> {
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain, key.serialize_der().try_into()?)?;
        tls.alpn_protocols = vec![b"h3".to_vec()];
        Ok(quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(tls)?,
        )))
    }

    async fn accept(endpoint: &quinn::Endpoint) -> TestResult<(quinn::Connection, H3Connection)> {
        authenticate(endpoint.accept().await.ok_or("endpoint closed")?, 233).await
    }

    async fn authenticate(
        incoming: quinn::Incoming,
        status: u16,
    ) -> TestResult<(quinn::Connection, H3Connection)> {
        authenticate_with_udp(incoming, status, true).await
    }

    async fn authenticate_with_udp(
        incoming: quinn::Incoming,
        status: u16,
        udp_enabled: bool,
    ) -> TestResult<(quinn::Connection, H3Connection)> {
        let connection = incoming.await?;
        let handshake = connection
            .handshake_data()
            .ok_or("missing handshake data")?
            .downcast::<HandshakeData>()
            .map_err(|_| "unexpected handshake data")?;
        assert_eq!(handshake.server_name.as_deref(), Some(SERVER));
        let mut h3 = h3::server::builder()
            .build(h3_quinn::Connection::new(connection.clone()))
            .await?;
        let (request, mut response) = h3
            .accept()
            .await?
            .ok_or("missing auth request")?
            .resolve_request()
            .await?;
        assert_eq!(request.headers()["hysteria-auth"], AUTH);
        response
            .send_response(
                http::Response::builder()
                    .status(status)
                    .header("Hysteria-UDP", if udp_enabled { "true" } else { "false" })
                    .body(())?,
            )
            .await?;
        response.finish().await?;
        // Dropping the server-side H3 driver closes the shared QUIC connection.
        Ok((connection, h3))
    }

    fn loopback_outbound() -> TestResult<(quinn::Endpoint, Outbound, Target)> {
        let endpoint = endpoint((Ipv4Addr::LOCALHOST, 0).into())?;
        let port = endpoint.local_addr()?.port();
        let outbound =
            Outbound::Hysteria2(Hysteria2Outbound::new(SERVER, port, AUTH, None, true, None));
        let target = Target::parse_authority("target.example.invalid:53")?;
        Ok((endpoint, outbound, target))
    }

    fn loopback_dialer(lookups: usize) -> (Dialer, Arc<ProxyResolver>) {
        let resolver = ProxyResolver::new(vec![vec![Ipv4Addr::LOCALHOST.into()]; lookups]);
        (Dialer::new(None, Some(resolver.clone())), resolver)
    }

    async fn start_handshake(
        endpoint: &quinn::Endpoint,
        open: Pin<&mut impl Future>,
    ) -> TestResult<quinn::Incoming> {
        tokio::select! {
            incoming = endpoint.accept() => incoming.ok_or_else(|| "endpoint closed".into()),
            _ = open => Err("open completed before the QUIC handshake".into()),
        }
    }

    async fn assert_pending(mut open: Pin<&mut impl Future>) {
        let poll = std::future::poll_fn(|cx| Poll::Ready(open.as_mut().poll(cx))).await;
        assert!(poll.is_pending());
    }

    #[tokio::test]
    async fn udp_stats_follow_each_dialer_on_a_shared_connection() -> TestResult {
        let (endpoint, outbound, target) = loopback_outbound()?;
        let (dialer, resolver) = loopback_dialer(1);
        let stats = Arc::new(Hysteria2UdpStats::default());
        let dialer = dialer.with_hysteria2_udp_stats(stats.clone());
        let other_stats = Arc::new(Hysteria2UdpStats::default());
        let other_dialer = dialer.clone().with_hysteria2_udp_stats(other_stats.clone());
        timeout(Duration::from_secs(5), async {
            let (peer, first) =
                tokio::join!(accept(&endpoint), outbound.connect_udp(&target, &dialer));
            let (peer, _h3) = peer?;
            let mut first = first?;
            let mut second = outbound.connect_udp(&target, &dialer.clone()).await?;
            let mut other = outbound.connect_udp(&target, &other_dialer).await?;
            assert_eq!(resolver.lookups.load(Ordering::Relaxed), 1);

            let payload = [0x41; 2048];
            for session in [&mut first, &mut second] {
                let mut sender = session.independent_sender().ok_or("missing UDP sender")?;
                sender.send(&payload).await?;
                let head = peer.read_datagram().await?;
                let tail = peer.read_datagram().await?;
                assert_eq!(&head[6..8], &[0, 2]);
                assert_eq!(&tail[6..8], &[1, 2]);
                assert_eq!(&head[..6], &tail[..6]);
                peer.send_datagram(tail)?;
                peer.send_datagram(head)?;
                assert_eq!(session.recv().await?, payload);
            }
            let shared = Hysteria2UdpSnapshot {
                fragmented_sends: 2,
                fragments_received: 4,
                reassembled: 2,
                ..Hysteria2UdpSnapshot::default()
            };
            assert_eq!(stats.snapshot(), shared);
            assert_eq!(other_stats.snapshot(), Hysteria2UdpSnapshot::default());

            // Echo only the tail, then a whole packet to flush the orphan.
            other.send(&payload).await?;
            let _head = peer.read_datagram().await?;
            peer.send_datagram(peer.read_datagram().await?)?;
            other.send(b"whole").await?;
            peer.send_datagram(peer.read_datagram().await?)?;
            assert_eq!(other.recv().await?, b"whole");
            assert_eq!(
                other_stats.snapshot(),
                Hysteria2UdpSnapshot {
                    fragmented_sends: 1,
                    fragments_received: 1,
                    reassembly_drops: 1,
                    ..Hysteria2UdpSnapshot::default()
                }
            );
            assert_eq!(stats.snapshot(), shared);
            Ok(())
        })
        .await?
    }

    #[tokio::test(flavor = "current_thread")]
    async fn udp_fragments_wait_without_evicting_an_accepted_datagram() -> TestResult {
        let (endpoint, Outbound::Hysteria2(outbound), target) = loopback_outbound()? else {
            unreachable!()
        };
        let (dialer, _) = loopback_dialer(1);
        timeout(Duration::from_secs(5), async {
            let (peer, session) =
                tokio::join!(accept(&endpoint), outbound.connect_udp(&target, &dialer));
            let (peer, _h3) = peer?;
            let mut session = session?;
            let slot = outbound.shared.slot(&dialer);
            let conn = outbound.shared.client(&slot).await?.connection();
            let limit = conn.max_datagram_size().ok_or("missing DATAGRAM support")?;
            let address = target.authority();
            assert!(address.len() < 64); // Single-byte address length.
            let header = 8 + 1 + address.len();
            let capacity = conn.datagram_send_buffer_space();
            let exact = vec![0x41; limit - header];
            session.send(&exact).await?;
            // Quinn charges metadata as well as the frame. On a single thread the
            // driver cannot drain the queue until we yield.
            let charge = capacity - conn.datagram_send_buffer_space();
            assert!(charge >= limit);
            let filler = bytes::Bytes::from(vec![0x42; limit]);
            for _ in 1..capacity / charge {
                conn.send_datagram(filler.clone())?;
            }
            let room = conn.datagram_send_buffer_space();
            assert!(room < charge);
            let mut split = vec![0x43; exact.len()];
            split.push(0x44);
            let mut send = session.send(&split);
            let poll = std::future::poll_fn(|cx| Poll::Ready(send.as_mut().poll(cx))).await;
            let first = peer.read_datagram().await?;
            assert_eq!(first.len(), limit);
            assert_eq!(&first[9..header], address.as_bytes());
            assert_eq!(&first[4..8], &[0, 0, 0, 1]);
            assert_eq!(&first[header..], exact);
            assert!(poll.is_pending(), "send with {room} bytes free: {poll:?}");
            send.await?;

            // Ignore padding frames. A blocked send must resume at the same fragment.
            let mut head = peer.read_datagram().await?;
            for _ in 1..capacity / charge {
                if head != filler {
                    break;
                }
                head = peer.read_datagram().await?;
            }
            let tail = peer.read_datagram().await?;

            assert_eq!((head.len(), tail.len()), (limit, header + 1));
            assert_eq!(&head[..4], &first[..4]);
            assert_ne!(&head[4..6], &[0, 0]);
            assert_eq!(&head[..6], &tail[..6]);
            assert_eq!(&head[6..8], &[0, 2]);
            assert_eq!(&tail[6..8], &[1, 2]);
            assert_eq!(&head[8..header], &first[8..header]);
            assert_eq!(&tail[8..header], &first[8..header]);
            assert_eq!(&head[header..], &split[..exact.len()]);
            assert_eq!(&tail[header..], &split[exact.len()..]);
            Ok(())
        })
        .await?
    }

    #[tokio::test(flavor = "current_thread")]
    async fn udp_relay_delivers_a_reply_while_a_fragment_waits_for_capacity() -> TestResult {
        use crate::udp;
        use tokio::sync::mpsc;

        let (endpoint, Outbound::Hysteria2(outbound), target) = loopback_outbound()? else {
            unreachable!()
        };
        let (dialer, _) = loopback_dialer(1);
        timeout(Duration::from_secs(5), async {
            let (peer, session) =
                tokio::join!(accept(&endpoint), outbound.connect_udp(&target, &dialer));
            let (peer, _h3) = peer?;
            let mut session = session?;
            let slot = outbound.shared.slot(&dialer);
            let client = outbound.shared.client(&slot).await?;
            let mut other = client.udp()?;
            session.send(b"echo").await?;
            let echo = peer.read_datagram().await?;
            other.send(b"barrier", &target.authority()).await?;
            let barrier = peer.read_datagram().await?;

            // Leave space for the head only. The relay cannot finish until it
            // sends the tail, even though this is the last queued upload.
            let conn = client.connection();
            let limit = conn.max_datagram_size().ok_or("missing DATAGRAM support")?;
            let filler = bytes::Bytes::from(vec![0; limit]);
            let capacity = conn.datagram_send_buffer_space();
            conn.send_datagram(filler.clone())?;
            let charge = capacity - conn.datagram_send_buffer_space();
            let padding = (capacity - limit) / charge;
            for _ in 1..padding {
                conn.send_datagram(filler.clone())?;
            }
            let (tx, rx) = mpsc::channel(1);
            tx.try_send(vec![0x41; 2 * (limit - 9 - target.authority().len())])?;
            drop(tx);
            let (replies, mut delivered) = mpsc::channel(1);
            let mut relay =
                std::pin::pin!(udp::run(session, rx, replies, udp::UDP_IDLE_TIMEOUT, None));
            assert_pending(relay.as_mut()).await;
            assert!(conn.datagram_send_buffer_space() < limit);

            let fragment = || async {
                loop {
                    let frame = peer.read_datagram().await?;
                    if frame != filler {
                        return Ok::<_, quinn::ConnectionError>(frame);
                    }
                }
            };
            let head = fragment().await?;
            assert_eq!(&head[..4], &echo[..4]);
            assert_eq!(&head[6..8], &[0, 2]);

            // Wait for the shared reader to dispatch the echo. Refill the queue
            // before polling the relay again so the tail is still blocked.
            peer.send_datagram(echo)?;
            peer.send_datagram(barrier)?;
            assert_eq!(other.recv().await?.0, b"barrier");
            for _ in 0..=padding {
                conn.send_datagram(filler.clone())?;
            }
            assert!(conn.datagram_send_buffer_space() < limit);
            assert_pending(relay.as_mut()).await;
            assert_eq!(delivered.try_recv(), Ok(b"echo".to_vec()));
            relay.await?;

            let tail = fragment().await?;
            assert_eq!(&head[..6], &tail[..6]);
            assert_eq!(&tail[6..8], &[1, 2]);
            Ok(())
        })
        .await?
    }

    #[tokio::test(flavor = "current_thread")]
    async fn udp_cancels_a_blocked_tail_and_reports_peer_close_to_the_next_send() -> TestResult {
        let (endpoint, Outbound::Hysteria2(outbound), target) = loopback_outbound()? else {
            unreachable!()
        };
        let (dialer, _) = loopback_dialer(1);
        let stats = Arc::new(Hysteria2UdpStats::default());
        let dialer = dialer.with_hysteria2_udp_stats(stats.clone());
        timeout(Duration::from_secs(5), async {
            let (peer, session) =
                tokio::join!(accept(&endpoint), outbound.connect_udp(&target, &dialer));
            let (peer, _h3) = peer?;
            let mut session = session?;
            let slot = outbound.shared.slot(&dialer);
            let conn = outbound.shared.client(&slot).await?.connection();
            let limit = conn.max_datagram_size().ok_or("missing DATAGRAM support")?;
            let filler = bytes::Bytes::from(vec![0; limit]);
            let capacity = conn.datagram_send_buffer_space();
            conn.send_datagram(filler.clone())?;
            let charge = capacity - conn.datagram_send_buffer_space();
            // Leave room for exactly one full-sized fragment.
            for _ in 1..capacity / limit {
                if conn.datagram_send_buffer_space() < limit + charge {
                    break;
                }
                conn.send_datagram(filler.clone())?;
            }
            let room = conn.datagram_send_buffer_space();
            assert!((limit..limit + charge).contains(&room));
            let payload = limit - 9 - target.authority().len();
            let split = vec![0x41; 2 * payload];
            let mut partial = session.send(&split);
            assert_pending(Pin::new(&mut partial)).await;
            assert_eq!(
                conn.datagram_send_buffer_space(),
                room.saturating_sub(charge)
            );
            drop(partial);
            assert_eq!(stats.snapshot(), Hysteria2UdpSnapshot::default());

            let mut whole = session.send(&split[..payload]);
            assert_pending(Pin::new(&mut whole)).await;
            peer.close(1u32.into(), b"shutdown");
            conn.closed().await;
            assert!(matches!(
                whole.await,
                Err(ProxyError::Io(e)) if e.kind() == io::ErrorKind::ConnectionReset
            ));
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn cached_client_drains_udp_replies_and_wakes_receivers_on_quic_close() -> TestResult {
        let (endpoint, Outbound::Hysteria2(outbound), target) = loopback_outbound()? else {
            unreachable!()
        };
        let (dialer, _) = loopback_dialer(1);
        timeout(Duration::from_secs(5), async {
            let (peer, session) =
                tokio::join!(accept(&endpoint), outbound.connect_udp(&target, &dialer));
            let (peer, _h3) = peer?;
            let mut session = session?;
            let slot = outbound.shared.slot(&dialer);
            let client = outbound.shared.client(&slot).await?;
            let mut queued = client.udp()?;

            // Wait for a second echo so the first has reached the receive loop before close.
            queued.send(b"queued", &target.authority()).await?;
            peer.send_datagram(peer.read_datagram().await?)?;
            session.send(b"ready").await?;
            peer.send_datagram(peer.read_datagram().await?)?;
            assert_eq!(session.recv().await?, b"ready");

            let mut pending = session.recv();
            assert_pending(Pin::new(&mut pending)).await;
            peer.close(1u32.into(), b"shutdown");
            client.connection().closed().await;
            assert!(matches!(
                pending.await,
                Err(ProxyError::Io(e)) if e.kind() == io::ErrorKind::ConnectionReset
            ));
            assert_eq!(queued.recv().await?.0, b"queued");
            assert!(matches!(
                queued.recv().await,
                Err(rsteria2::Error::Connection(
                    quinn::ConnectionError::ApplicationClosed(_)
                ))
            ));
            assert!(matches!(
                session.send(b"closed").await,
                Err(ProxyError::Io(e)) if e.kind() == io::ErrorKind::ConnectionReset
            ));
            assert!(matches!(
                client.udp(),
                Err(rsteria2::Error::Connection(
                    quinn::ConnectionError::ApplicationClosed(_)
                ))
            ));
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn shorter_peer_idle_timeout_is_neutral_for_shared_udp_receivers() -> TestResult {
        let cert = rcgen::generate_simple_self_signed(vec![SERVER.to_string()])?;
        let mut config = server_config(vec![cert.cert.der().clone()], &cert.key_pair)?;
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(Duration::from_millis(500).try_into()?));
        config.transport_config(Arc::new(transport));
        let endpoint = quinn::Endpoint::server(config, (Ipv4Addr::LOCALHOST, 0).into())?;
        let port = endpoint.local_addr()?.port();
        let outbound = Hysteria2Outbound::new(SERVER, port, AUTH, None, true, None);
        let target = Target::parse_authority("target.example.invalid:443")?;
        let (dialer, _) = loopback_dialer(1);
        timeout(Duration::from_secs(5), async {
            let (peer, session) =
                tokio::join!(accept(&endpoint), outbound.connect_udp(&target, &dialer));
            let (peer, _h3) = peer?;
            let mut one = session?;
            let mut two = outbound.connect_udp(&target, &dialer).await?;
            for session in [&mut one, &mut two] {
                session.send(b"one way").await?;
                assert!(peer.read_datagram().await?.ends_with(b"one way"));
            }
            let (a, b) = tokio::join!(one.recv(), two.recv());
            for result in [a, b] {
                let error = result.expect_err("idle QUIC connection expired");
                assert!(!error.is_transient_transport(), "{error:?}");
                assert!(
                    matches!(error, ProxyError::Io(e) if e.kind() == io::ErrorKind::NotConnected)
                );
            }
            assert!(matches!(
                one.send(b"new request").await,
                Err(ProxyError::Timeout(_))
            ));
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn graceful_quic_close_is_neutral_for_shared_udp_receivers() -> TestResult {
        let target = Target::parse_authority("target.example.invalid:443")?;
        for code in [0u32, 0x100] {
            let (endpoint, outbound, _) = loopback_outbound()?;
            let (dialer, _) = loopback_dialer(1);
            timeout(Duration::from_secs(5), async {
                let (peer, session) =
                    tokio::join!(accept(&endpoint), outbound.connect_udp(&target, &dialer));
                let (peer, _h3) = peer?;
                let mut one = session?;
                let mut two = outbound.connect_udp(&target, &dialer).await?;
                for session in [&mut one, &mut two] {
                    session.send(b"echo").await?;
                    peer.send_datagram(peer.read_datagram().await?)?;
                    assert_eq!(session.recv().await?, b"echo");
                }
                peer.close(code.into(), b"shutdown");
                let (a, b) = tokio::join!(one.recv(), two.recv());
                for result in [a, b] {
                    let error = result.expect_err("peer closed the shared connection");
                    assert!(!error.is_transient_transport(), "{code:#x} {error:?}");
                }
                Ok::<_, Box<dyn std::error::Error>>(())
            })
            .await??;
        }
        Ok(())
    }

    #[test]
    fn udp_transport_failures_exclude_local_shutdown_and_tls_alerts() {
        use quinn::{ConnectionError, TransportErrorCode};
        let failure = |reason: ConnectionError| udp_error(reason.into());
        assert!(matches!(
            failure(ConnectionError::TimedOut),
            ProxyError::Timeout(_)
        ));
        assert!(failure(ConnectionError::Reset).is_transient_transport());
        assert!(!failure(ConnectionError::LocallyClosed).is_transient_transport());
        let graceful = ConnectionError::ConnectionClosed(quinn::ConnectionClose {
            error_code: TransportErrorCode::NO_ERROR,
            frame_type: None,
            reason: Default::default(),
        });
        assert!(!failure(graceful).is_transient_transport());
        let alert = ConnectionError::TransportError(TransportErrorCode::crypto(42).into());
        assert!(!failure(alert).is_transient_transport());
    }

    #[tokio::test]
    async fn udp_send_rejects_a_header_larger_than_the_datagram_limit() -> TestResult {
        let (endpoint, outbound, _) = loopback_outbound()?;
        let (dialer, _) = loopback_dialer(1);
        let target = Target::parse_authority(&format!("{}:53", "a".repeat(2040)))?;
        timeout(Duration::from_secs(5), async {
            let (peer, session) =
                tokio::join!(accept(&endpoint), outbound.connect_udp(&target, &dialer));
            let _peer = peer?;
            assert!(matches!(
                session?.send(b"data").await,
                Err(ProxyError::Protocol(_))
            ));
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn negotiated_udp_refusal_keeps_the_connection_available_for_tcp() -> TestResult {
        let (endpoint, outbound, target) = loopback_outbound()?;
        let (dialer, resolver) = loopback_dialer(1);
        timeout(Duration::from_secs(5), async {
            let mut udp = Box::pin(outbound.connect_udp(&target, &dialer));
            let incoming = start_handshake(&endpoint, udp.as_mut()).await?;
            let (peer, result) = tokio::join!(authenticate_with_udp(incoming, 233, false), udp);
            let _peer = peer?;
            assert!(matches!(result, Err(ProxyError::Unsupported(_))));
            let _tcp = outbound.connect(&target, &dialer).await?;
            assert_eq!(resolver.lookups.load(Ordering::Relaxed), 1);
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn other_dialer_opens_during_handshake_and_keeps_its_streams() -> TestResult {
        let (endpoint, outbound, target) = loopback_outbound()?;
        let (slow, slow_dns) = loopback_dialer(1);
        let (fast, fast_dns) = loopback_dialer(1);
        timeout(Duration::from_secs(5), async {
            let mut tcp = Box::pin(outbound.connect(&target, &slow));
            let slow_handshake = start_handshake(&endpoint, tcp.as_mut()).await?;
            let (peer, session) =
                tokio::join!(accept(&endpoint), outbound.connect_udp(&target, &fast));
            let (fast_peer, _h3) = peer?;
            let mut fast_session = session?;

            // Revisit the first context after the second has authenticated.
            let opens = async { tokio::try_join!(tcp, outbound.connect_udp(&target, &slow)) };
            let (peer, opens) = tokio::join!(authenticate(slow_handshake, 233), opens);
            let _slow_peer = peer?;
            let _slow_sessions = opens?;
            fast_session.send(b"still connected").await?;
            assert!(
                fast_peer
                    .read_datagram()
                    .await?
                    .ends_with(b"still connected")
            );
            let mut fast_tcp = outbound.connect(&target, &fast).await?;
            drop(fast_session);
            fast_tcp.write_all(b"still streaming").await?;
            fast_tcp.shutdown().await?;
            let (_send, mut recv) = fast_peer.accept_bi().await?;
            assert!(recv.read_to_end(2048).await?.ends_with(b"still streaming"));
            assert_eq!(slow_dns.lookups.load(Ordering::Relaxed), 1);
            assert_eq!(fast_dns.lookups.load(Ordering::Relaxed), 1);
            Ok(())
        })
        .await?
    }

    #[tokio::test(start_paused = true)]
    async fn waiters_keep_their_open_deadlines_and_abandoned_dns_is_retried() -> TestResult {
        let resolver = Arc::new(ProxyResolver {
            blocked: true,
            ..Default::default()
        });
        let dialer = Dialer::new(None, Some(resolver.clone()));
        let outbound =
            Outbound::Hysteria2(Hysteria2Outbound::new(SERVER, 443, AUTH, None, true, None));
        let target = Target::parse_authority("target.example.invalid:53")?;

        // Leave each initializer suspended inside DNS while its waiter runs.
        let mut tcp = Box::pin(outbound.connect(&target, &dialer));
        assert_pending(tcp.as_mut()).await;
        let started = tokio::time::Instant::now();
        let udp = outbound.connect_udp(&target, &dialer).await;
        assert!(
            matches!(udp, Err(ProxyError::Timeout(message)) if message.contains("UDP session timed out"))
        );
        assert_eq!(started.elapsed().as_secs(), 10);
        assert_eq!(resolver.lookups.load(Ordering::Relaxed), 1);
        drop(tcp);

        let mut udp = Box::pin(outbound.connect_udp(&target, &dialer));
        assert_pending(udp.as_mut()).await;
        let started = tokio::time::Instant::now();
        let tcp = outbound.connect(&target, &dialer).await;
        assert!(
            matches!(tcp, Err(ProxyError::Timeout(message)) if message.contains("TCP stream open timed out"))
        );
        assert_eq!(started.elapsed().as_secs(), 30);
        assert_eq!(resolver.lookups.load(Ordering::Relaxed), 2);
        drop(udp);
        drop(dialer);
        assert_eq!(Arc::strong_count(&resolver), 1);
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_handshake_allows_one_waiter_to_take_over() -> TestResult {
        let (first, outbound, target) = loopback_outbound()?;
        let next_ip = Ipv4Addr::new(127, 0, 0, 2);
        let second = endpoint((next_ip, first.local_addr()?.port()).into())?;
        let resolver =
            ProxyResolver::new(vec![vec![Ipv4Addr::LOCALHOST.into()], vec![next_ip.into()]]);
        let dialer = Dialer::new(None, Some(resolver.clone()));
        timeout(Duration::from_secs(5), async {
            let mut leader = Box::pin(outbound.connect_udp(&target, &dialer));
            let cancelled = start_handshake(&first, leader.as_mut()).await?;
            let mut waiter = Box::pin(outbound.connect(&target, &dialer));
            assert_pending(waiter.as_mut()).await;
            let mut tcp = Box::pin(outbound.connect(&target, &dialer));
            assert_pending(tcp.as_mut()).await;
            let mut udp = Box::pin(outbound.connect_udp(&target, &dialer));
            assert_pending(udp.as_mut()).await;
            drop(waiter);
            assert_eq!(resolver.lookups.load(Ordering::Relaxed), 1);
            drop(leader);
            cancelled.refuse();

            let (peer, sessions) =
                tokio::join!(accept(&second), async { tokio::try_join!(tcp, udp) });
            let _peer = peer?;
            let _sessions = sessions?;
            assert_eq!(resolver.lookups.load(Ordering::Relaxed), 2);
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn failed_handshake_is_shared_and_late_waiters_leave_the_retry_intact() -> TestResult {
        let (endpoint, outbound, target) = loopback_outbound()?;
        let (dialer, resolver) = loopback_dialer(2);
        timeout(Duration::from_secs(5), async {
            let mut leader = Box::pin(outbound.connect(&target, &dialer));
            let first = start_handshake(&endpoint, leader.as_mut()).await?;
            let mut waiters = Vec::new();
            for _ in 0..8 {
                let mut open = Box::pin(outbound.connect_udp(&target, &dialer));
                assert_pending(open.as_mut()).await;
                waiters.push(open);
            }
            let (peer, denied) = tokio::join!(authenticate(first, 403), leader);
            let _denied_peer = peer?;
            let Err(ProxyError::Connect(denied)) = denied else {
                return Err("expected an authentication failure".into());
            };
            assert!(denied.contains("403"));
            assert_eq!(resolver.lookups.load(Ordering::Relaxed), 1);

            let (peer, retry) = tokio::join!(accept(&endpoint), outbound.connect(&target, &dialer));
            let _peer = peer?;
            let _retry = retry?;
            for waiter in waiters {
                assert!(
                    matches!(waiter.await, Err(ProxyError::Connect(message)) if message == denied)
                );
            }
            let _session = outbound.connect_udp(&target, &dialer).await?;
            assert_eq!(resolver.lookups.load(Ordering::Relaxed), 2);
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn shared_client_resolves_and_protects_again_after_quic_closes() -> TestResult {
        let first_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let second_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        let first = endpoint(SocketAddr::new(first_ip, 0))?;
        let port = first.local_addr()?.port();
        let second = endpoint(SocketAddr::new(second_ip, port))?;
        let resolver = ProxyResolver::new(vec![vec![first_ip], vec![second_ip]]);
        let protector = Arc::new(ProtectorSlot::default());
        let approvals = Arc::new(AtomicUsize::new(0));
        protector.install({
            let approvals = approvals.clone();
            move |_: BorrowedFd<'_>| {
                approvals.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        })?;
        let dialer = Dialer::new(None, Some(resolver.clone()))
            .with_socket_policy(OutboundSockets::protected(protector.clone()));
        let hysteria = Hysteria2Outbound::new(SERVER, port, AUTH, None, true, None);
        let outbound = Outbound::Hysteria2(hysteria.clone());
        let clone = outbound.clone();
        let target = Target::parse_authority("target.example.invalid:53")?;

        timeout(Duration::from_secs(5), async {
            let mut open = Box::pin(async {
                tokio::try_join!(
                    outbound.connect(&target, &dialer),
                    clone.connect_udp(&target, &dialer)
                )
            });
            let first_handshake = start_handshake(&first, open.as_mut()).await?;
            let mut late_udp = Box::pin(clone.connect_udp(&target, &dialer));
            assert_pending(late_udp.as_mut()).await;
            let (peer, sessions) = tokio::join!(authenticate(first_handshake, 233), open);
            let (peer, _h3) = peer?;
            let _sessions = sessions?;
            let slot = hysteria.shared.slot(&dialer);
            let client = hysteria.shared.client(&slot).await?;
            assert_eq!(resolver.lookups.load(Ordering::Relaxed), 1);

            peer.close(0u32.into(), b"reconnect");
            client.connection().closed().await;
            let (peer, session) =
                tokio::join!(accept(&second), clone.connect_udp(&target, &dialer));
            let (new_peer, _new_h3) = peer?;
            let _session = session?;
            // This waiter joined the first handshake and wakes after it closed.
            late_udp.await?.send(b"reconnected").await?;
            assert!(new_peer.read_datagram().await?.ends_with(b"reconnected"));
            let slot = hysteria.shared.slot(&dialer);
            let client = hysteria.shared.client(&slot).await?;
            assert_eq!(client.connection().remote_address().ip(), second_ip);
            assert_eq!(resolver.lookups.load(Ordering::Relaxed), 2);
            assert_eq!(approvals.load(Ordering::Relaxed), 2);
            protector.revoke();
            assert!(matches!(
                clone.connect_udp(&target, &dialer).await,
                Err(ProxyError::Protect(_))
            ));
            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .await??;
        Ok(())
    }
}
