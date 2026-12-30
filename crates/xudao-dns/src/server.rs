use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use arc_swap::ArcSwap;
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, sleep, timeout};

use crate::domain_map::DomainMap;
use crate::resolver::{Resolver, ResolverOptions};

pub use crate::error::DnsError;

#[cfg(target_os = "linux")]
mod capture;
#[cfg(test)]
mod protection_tests;
mod udp;

const EPHEMERAL_BIND_RETRIES: usize = 8;
const MAX_PER_TRANSPORT: usize = 256;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upstream {
    Udp(SocketAddr),
    Tcp(SocketAddr),
}

/// Legacy listener options. New code should build a [`Resolver`] and use
/// [`ListenerOptions`] instead.
#[derive(Debug, Clone)]
pub struct Options {
    pub listen: SocketAddr,
    pub upstreams: Vec<Upstream>,
    pub mark: Option<u32>,
}

/// The listener pins one owner per request. An embedded resolver can borrow
/// routing resources from that owner for the entire exchange, including retries.
pub struct ListenerOptions<R = Resolver> {
    pub listen: SocketAddr,
    pub resolver: Arc<R>,
    pub mark: Option<u32>,
}

impl<R> Clone for ListenerOptions<R> {
    fn clone(&self) -> Self {
        Self {
            listen: self.listen,
            resolver: Arc::clone(&self.resolver),
            mark: self.mark,
        }
    }
}

impl AsRef<Resolver> for Resolver {
    fn as_ref(&self) -> &Resolver {
        self
    }
}

pub struct DnsService<R = Resolver> {
    listen: SocketAddr,
    capture: SocketAddr,
    #[cfg(target_os = "linux")]
    ipv6_only: (bool, bool),
    resolver: Arc<ArcSwap<R>>,
    handles: Vec<JoinHandle<()>>,
}

impl<R> DnsService<R> {
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen
    }

    /// Effective address for local DNS capture. A dual-stack wildcard here
    /// can represent separate loopback sockets; it is not a bind address.
    pub fn capture_addr(&self) -> SocketAddr {
        self.capture
    }

    /// Effective TCP and UDP IPV6_V6ONLY modes for [`Self::capture_addr`].
    /// Both values are false for IPv4 or dual-stack coverage.
    #[cfg(target_os = "linux")]
    pub fn ipv6_only(&self) -> (bool, bool) {
        self.ipv6_only
    }

    /// Replace the resolver used by subsequent UDP and TCP requests.
    ///
    /// All listening sockets stay bound; requests already in flight keep the
    /// resolver they started with. Returns the previous resolver.
    pub fn replace_resolver(&self, resolver: Arc<R>) -> Arc<R> {
        self.resolver.swap(resolver)
    }
}

impl<R> Drop for DnsService<R> {
    fn drop(&mut self) {
        for handle in &self.handles {
            handle.abort();
        }
    }
}

/// Start a listener with a normal-mode resolver built from plain UDP/TCP
/// upstreams. This preserves the original `start(options, DomainMap)` API.
pub async fn start(options: Options, map: Arc<DomainMap>) -> Result<DnsService, DnsError> {
    if options.listen.port() == 0 {
        return Err(DnsError::ZeroPort);
    }
    if options.upstreams.is_empty() {
        return Err(DnsError::Unsupported(
            "at least one DNS upstream is required".to_string(),
        ));
    }

    let nameservers = options
        .upstreams
        .iter()
        .map(|upstream| match upstream {
            Upstream::Udp(address) => format!("udp://{address}"),
            Upstream::Tcp(address) => format!("tcp://{address}"),
        })
        .collect();
    let resolver = Resolver::new(ResolverOptions {
        nameservers,
        mark: options.mark,
        listen: Some(options.listen),
        domain_map: map,
        ..ResolverOptions::default()
    })?;

    start_with_resolver(ListenerOptions {
        listen: options.listen,
        resolver: Arc::new(resolver),
        mark: None,
    })
    .await
}

#[cfg(target_os = "linux")]
fn limit_from_nofile(soft: libc::rlim_t) -> usize {
    // Both pools can fill at once. Leave room for inbounds, outbound dials and probes.
    (soft / 16).clamp(1, MAX_PER_TRANSPORT as libc::rlim_t) as usize
}

pub async fn start_with_resolver<R: AsRef<Resolver> + Send + Sync + 'static>(
    options: ListenerOptions<R>,
) -> Result<DnsService<R>, DnsError> {
    #[cfg(target_os = "linux")]
    let per_transport = {
        use nix::sys::resource::{Resource, getrlimit};
        let (soft, _) = getrlimit(Resource::RLIMIT_NOFILE).map_err(io::Error::from)?;
        limit_from_nofile(soft)
    };
    #[cfg(not(target_os = "linux"))]
    let per_transport = MAX_PER_TRANSPORT;

    let listeners = Listeners::bind(options.listen, options.mark)?;
    #[cfg(target_os = "linux")]
    let listeners = if options.mark.is_some() {
        listeners.with_loopbacks(options.mark)?
    } else {
        listeners
    };
    Ok(listeners.start(options.resolver, per_transport))
}

struct Listeners {
    listen: SocketAddr,
    capture: SocketAddr,
    #[cfg(target_os = "linux")]
    ipv6_only: (bool, bool),
    udp: Vec<Arc<udp::Listener>>,
    tcp: Vec<TcpListener>,
}

impl Listeners {
    fn bind(listen: SocketAddr, mark: Option<u32>) -> io::Result<Self> {
        let (listen, udp, tcp) = bind_pair(
            listen,
            |address| bind_udp(address, mark),
            |address| bind_tcp(address, mark),
        )?;
        #[cfg(target_os = "linux")]
        let ipv6_only = if listen.is_ipv6() {
            (
                socket2::SockRef::from(&tcp).only_v6()?,
                socket2::SockRef::from(&udp).only_v6()?,
            )
        } else {
            (false, false)
        };
        Ok(Self {
            listen,
            capture: listen,
            #[cfg(target_os = "linux")]
            ipv6_only,
            udp: vec![Arc::new(udp::Listener::new(udp)?)],
            tcp: vec![TcpListener::from_std(tcp)?],
        })
    }

    fn start<R: AsRef<Resolver> + Send + Sync + 'static>(
        self,
        resolver: Arc<R>,
        per_transport: usize,
    ) -> DnsService<R> {
        let resolver = Arc::new(ArcSwap::from(resolver));
        let udp_handle = tokio::spawn(udp_loop(self.udp, Arc::clone(&resolver), per_transport));
        let tcp_handle = tokio::spawn(tcp_loop(self.tcp, Arc::clone(&resolver), per_transport));
        DnsService {
            listen: self.listen,
            capture: self.capture,
            #[cfg(target_os = "linux")]
            ipv6_only: self.ipv6_only,
            resolver,
            handles: vec![udp_handle, tcp_handle],
        }
    }
}

fn bind_pair(
    listen: SocketAddr,
    mut bind_udp: impl FnMut(SocketAddr) -> io::Result<std::net::UdpSocket>,
    mut bind_tcp: impl FnMut(SocketAddr) -> io::Result<std::net::TcpListener>,
) -> io::Result<(SocketAddr, std::net::UdpSocket, std::net::TcpListener)> {
    let mut retries_left = if listen.port() == 0 {
        EPHEMERAL_BIND_RETRIES
    } else {
        0
    };
    loop {
        let udp = bind_udp(listen)?;
        let address = udp.local_addr()?;
        // The kernel allocates ephemeral ports independently for UDP and TCP.
        // Drop this UDP socket before requesting a new ephemeral pair.
        match bind_tcp(address) {
            Ok(tcp) => return Ok((address, udp, tcp)),
            Err(error) if retries_left > 0 && error.kind() == io::ErrorKind::AddrInUse => {
                retries_left -= 1;
            }
            Err(error) => return Err(error),
        }
    }
}

fn bind_udp(address: SocketAddr, mark: Option<u32>) -> io::Result<std::net::UdpSocket> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    // Linux can otherwise deliver redirected queries to a competing UDP
    // socket if both sockets opt into SO_REUSEADDR.
    if !cfg!(target_os = "linux") || mark.is_none() {
        socket.set_reuse_address(true)?;
    }
    if let Some(mark) = mark {
        socket.set_mark(mark)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    Ok(socket.into())
}

fn bind_tcp(address: SocketAddr, mark: Option<u32>) -> io::Result<std::net::TcpListener> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    if let Some(mark) = mark {
        socket.set_mark(mark)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    Ok(socket.into())
}

#[derive(Default)]
struct ListenerBackoff {
    delay: Duration,
    next_warning: Option<Instant>,
}

impl ListenerBackoff {
    fn reset(&mut self) {
        // Intermittent successes must not defeat the warning rate limit.
        self.delay = Duration::ZERO;
    }

    fn record(&mut self, error: &io::Error, now: Instant) -> (Duration, bool) {
        self.delay = match error.raw_os_error() {
            #[cfg(unix)]
            Some(libc::EMFILE | libc::ENFILE) => {
                (self.delay * 2).clamp(Duration::from_millis(100), Duration::from_secs(1))
            }
            _ => Duration::from_millis(10),
        };
        let warn = self.next_warning.is_none_or(|next| now >= next);
        if warn {
            self.next_warning = Some(now + Duration::from_secs(5));
        }
        (self.delay, warn)
    }

    async fn wait(&mut self, error: io::Error, message: &'static str) {
        let (retry, warn) = self.record(&error, Instant::now());
        if warn {
            tracing::warn!(%error, ?retry, "{message}");
        }
        sleep(retry).await;
    }
}

// Poll at most three sockets in round-robin order. One loop per transport
// keeps the request buffer, admission limit and shutdown shared across binds.
async fn next_ready<L, T>(
    listeners: &mut [L],
    mut poll: impl FnMut(&L, &mut Context<'_>) -> Poll<T>,
) -> T {
    poll_fn(|cx| {
        for (index, listener) in listeners.iter().enumerate() {
            if let Poll::Ready(result) = poll(listener, cx) {
                listeners.rotate_left(index + 1);
                return Poll::Ready(result);
            }
        }
        Poll::Pending
    })
    .await
}

async fn udp_loop<R: AsRef<Resolver> + Send + Sync + 'static>(
    mut sockets: Vec<Arc<udp::Listener>>,
    resolver: Arc<ArcSwap<R>>,
    limit: usize,
) {
    let mut backoff = ListenerBackoff::default();
    let mut buffer = vec![0u8; 65_535];
    let mut requests = JoinSet::new();
    loop {
        let received = tokio::select! {
            biased;
            _ = requests.join_next(), if !requests.is_empty() => continue,
            received = next_ready(&mut sockets, |socket, cx| {
                socket.poll_recv(cx, &mut buffer).map_ok(|packet| (Arc::clone(socket), packet))
            }), if requests.len() < limit => received,
        };
        let (socket, (length, peer, source)) = match received {
            Ok(result) => result,
            Err(error) => {
                backoff.wait(error, "DNS UDP receive failed").await;
                continue;
            }
        };
        backoff.reset();
        if length == 0 {
            continue;
        }
        let request = buffer[..length].to_vec();
        // Load the resolver once per request so a concurrent reload either
        // applies to the whole request or not at all.
        let resolver = resolver.load_full();
        requests.spawn(async move {
            let response = match resolve_query(resolver, &request).await {
                Ok(response) => response,
                Err(error) => {
                    tracing::debug!(%peer, code = error.code(), "DNS UDP query failed");
                    return;
                }
            };
            let response = truncate_udp_response(&request, &response, max_udp_payload(&request));
            match timeout(CLIENT_IO_TIMEOUT, socket.reply(&response, peer, source)).await {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => tracing::debug!(%peer, %error, "DNS UDP send failed"),
                Err(_) => tracing::debug!(%peer, "DNS UDP send timed out"),
            }
        });
    }
}

async fn tcp_loop<R: AsRef<Resolver> + Send + Sync + 'static>(
    mut listeners: Vec<TcpListener>,
    resolver: Arc<ArcSwap<R>>,
    limit: usize,
) {
    let mut backoff = ListenerBackoff::default();
    let mut sessions = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            biased;
            _ = sessions.join_next(), if !sessions.is_empty() => continue,
            accepted = next_ready(&mut listeners, TcpListener::poll_accept) => accepted,
        };
        let (stream, peer) = match accepted {
            Ok(result) => result,
            Err(error) => {
                backoff.wait(error, "DNS TCP accept failed").await;
                continue;
            }
        };
        backoff.reset();
        // Do not queue a socket behind persistent sessions that may never close.
        if sessions.len() >= limit {
            continue;
        }
        let resolver = Arc::clone(&resolver);
        sessions.spawn(async move {
            if let Err(error) = handle_tcp(stream, &resolver).await {
                tracing::debug!(%peer, code = error.code(), "DNS TCP query failed");
            }
        });
    }
}

async fn handle_tcp<R: AsRef<Resolver>>(
    mut stream: TcpStream,
    resolver: &ArcSwap<R>,
) -> Result<(), DnsError> {
    let mut request = Vec::new();
    loop {
        let mut length = [0u8; 2];
        let read_length = async {
            if stream.read(&mut length[..1]).await? == 0 {
                return Ok::<_, io::Error>(None);
            }
            stream.read_exact(&mut length[1..]).await?;
            Ok(Some(usize::from(u16::from_be_bytes(length))))
        };
        let Some(length) = timeout(CLIENT_IO_TIMEOUT, read_length)
            .await
            .map_err(|_| DnsError::Resolve("timeout reading DNS TCP length".to_string()))??
        else {
            return Ok(());
        };
        if length == 0 {
            return Err(DnsError::Invalid("empty DNS TCP message".to_string()));
        }
        request.resize(length, 0);
        timeout(CLIENT_IO_TIMEOUT, stream.read_exact(&mut request))
            .await
            .map_err(|_| DnsError::Resolve("timeout reading DNS TCP request".to_string()))??;

        // A persistent connection can carry requests across resolver reloads.
        let response = resolve_query(resolver.load_full(), &request).await?;
        if response.len() > u16::MAX as usize {
            return Err(DnsError::Invalid(
                "DNS TCP response is larger than 65535 bytes".to_string(),
            ));
        }

        let write = async {
            stream
                .write_all(&(response.len() as u16).to_be_bytes())
                .await?;
            stream.write_all(&response).await?;
            Ok::<(), std::io::Error>(())
        };
        timeout(CLIENT_IO_TIMEOUT, write)
            .await
            .map_err(|_| DnsError::Resolve("timeout writing DNS TCP response".to_string()))??;
    }
}

async fn resolve_query(
    owner: Arc<impl AsRef<Resolver>>,
    request: &[u8],
) -> Result<Vec<u8>, DnsError> {
    let resolver = (*owner).as_ref();
    let (error, expired) = match timeout(REQUEST_TIMEOUT, resolver.query(request)).await {
        Ok(Ok(response)) => return Ok(response),
        Ok(Err(error)) => (error, false),
        Err(_) => (DnsError::Resolve("DNS query timed out".into()), true),
    };
    // A policy resolver fails closed with SERVFAIL. An ordinary listener
    // answers only when every allowed upstream is transiently exhausted or this
    // request hit its own deadline. Permanent configuration, policy, refusal,
    // socket-policy, local-egress, pending-route and input failures stay hard.
    // A matched mihomo policy also returns SERVFAIL on exhausted refusals.
    // The underlying refusal stays hard for internal callers.
    let policy = resolver.policy_enabled()
        || (matches!(error, DnsError::Refused(_)) && resolver.matches_terminal_policy(request));
    if (policy || expired || transient_upstream_failure(&error))
        && let Some(response) = servfail(request)
    {
        // A resolver error can contain the question or an upstream URL. Only
        // the stable code and a fixed reason belong in listener diagnostics.
        let reason = if expired {
            "timeout"
        } else {
            "upstream failure"
        };
        if policy {
            tracing::debug!(
                code = error.code(),
                reason,
                "DNS policy query returned SERVFAIL"
            );
        } else {
            tracing::debug!(code = error.code(), reason, "DNS query returned SERVFAIL");
        }
        return Ok(response);
    }
    Err(error)
}

/// Whether an ordinary listener may answer SERVFAIL for this resolver error.
///
/// Only a transient remote outcome qualifies. A pending startup route and a
/// locally marked Linux egress rejection are local decisions and stay hard,
/// even when a bootstrap or dialer wrapper hides them in the source chain.
fn transient_upstream_failure(error: &DnsError) -> bool {
    error.is_temporary() && !has_local_decision(error)
}

/// Whether a local decision appears in the bounded resolver error chain.
///
/// [`DnsError::Io`] and the proxy I/O variants keep the wrapped [`io::Error`]
/// as `source()`, so the walk finds a local egress marker through bootstrap and
/// dialer wrappers. `Bootstrap` boxes its source, so `source()` yields that
/// `Box`, whose own `source()` already skips the pending-route variant. A
/// chain deeper than any real wrapper is not trusted to be a transient remote
/// failure.
fn has_local_decision(error: &DnsError) -> bool {
    const MAX_SOURCE_DEPTH: usize = 8;
    let mut next = Some(error as &(dyn std::error::Error + 'static));
    for _ in 0..=MAX_SOURCE_DEPTH {
        let Some(current) = next else {
            return false;
        };
        // A proxy DNS error keeps its source behind `Arc<dyn Error>`, whose
        // own `source()` already skips the wrapped error, so unwrap it here.
        let current = match current.downcast_ref::<Arc<dyn std::error::Error + Send + Sync>>() {
            Some(wrapped) => &**wrapped as &(dyn std::error::Error + 'static),
            None => current,
        };
        let dns = current.downcast_ref::<DnsError>().or_else(|| {
            current
                .downcast_ref::<Box<DnsError>>()
                .map(|error| &**error)
        });
        if matches!(dns, Some(DnsError::StartupRoutePending(_))) {
            return true;
        }
        #[cfg(target_os = "linux")]
        if current
            .downcast_ref::<io::Error>()
            .is_some_and(xudao_common::net::is_local_egress_error)
        {
            return true;
        }
        next = current.source();
    }
    true
}

fn servfail(request: &[u8]) -> Option<Vec<u8>> {
    let query = Message::from_vec(request).ok()?;
    if query.metadata.message_type != MessageType::Query
        || query.metadata.op_code != OpCode::Query
        || query.metadata.response_code != ResponseCode::NoError
        || query.metadata.truncation
        || query.queries.len() != 1
    {
        return None;
    }

    // Never echo records or EDNS options. Even a compressed question must
    // not turn a resolution failure into a larger UDP response.
    let mut response = Message::response(query.metadata.id, OpCode::Query);
    response.metadata.response_code = ResponseCode::ServFail;
    response.metadata.recursion_available = true;
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.metadata.checking_disabled = query.metadata.checking_disabled;
    response.queries = query.queries;
    let bytes = response.to_vec().ok()?;
    (bytes.len() <= request.len()).then_some(bytes)
}

/// Effective UDP response budget from the request EDNS payload, defaulting to
/// 512 bytes and never below the RFC 1035 minimum.
pub fn max_udp_payload(request: &[u8]) -> usize {
    Message::from_vec(request)
        .ok()
        .and_then(|message| message.edns.map(|edns| usize::from(edns.max_payload())))
        .unwrap_or(512)
        .max(512)
}

/// Truncate a UDP response to `max_payload`, setting TC and dropping response
/// records. The question and OPT record are preserved when they fit.
pub fn truncate_udp_response(request: &[u8], response: &[u8], max_payload: usize) -> Vec<u8> {
    let max_payload = max_payload.max(512);
    if response.len() <= max_payload {
        return response.to_vec();
    }
    let Ok(message) = Message::from_vec(response) else {
        return header_only_truncated(request, max_payload);
    };
    let truncated = message.truncate();
    match truncated.to_vec() {
        Ok(bytes) if bytes.len() <= max_payload => bytes,
        _ => header_only_truncated(request, max_payload),
    }
}

fn header_only_truncated(request: &[u8], max_payload: usize) -> Vec<u8> {
    let mut response = match Message::from_vec(request) {
        Ok(message) => {
            let mut response = Message::response(message.metadata.id, message.metadata.op_code);
            response.metadata.truncation = true;
            response.metadata.recursion_desired = message.metadata.recursion_desired;
            response.metadata.recursion_available = true;
            response.queries = message.queries;
            if let Some(edns) = message.edns {
                response.set_edns(edns);
            }
            response
        }
        Err(_) => {
            let mut response = Message::response(0, OpCode::Query);
            response.metadata.truncation = true;
            response
        }
    };
    if let Some(edns) = response.edns.as_mut() {
        edns.set_max_payload(edns.max_payload().max(512));
    }
    match response.to_vec() {
        Ok(bytes) if bytes.len() <= max_payload => bytes,
        Ok(_) => {
            let mut header = Message::response(0, OpCode::Query);
            header.metadata.truncation = true;
            header.to_vec().unwrap_or_default()
        }
        Err(_) => {
            let mut header = Message::response(0, OpCode::Query);
            header.metadata.truncation = true;
            header.to_vec().unwrap_or_default()
        }
    }
}

pub fn parse_upstreams(values: &[String]) -> Result<Vec<Upstream>, DnsError> {
    if values.is_empty() {
        return Ok(vec![
            Upstream::Udp(SocketAddr::from(([1u8, 1, 1, 1], 53))),
            Upstream::Udp(SocketAddr::from(([8u8, 8, 8, 8], 53))),
        ]);
    }

    let mut upstreams = Vec::with_capacity(values.len());
    for value in values {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        let (tcp, value) = if let Some(rest) = value.strip_prefix("udp://") {
            (false, rest)
        } else if let Some(rest) = value.strip_prefix("tcp://") {
            (true, rest)
        } else if value.starts_with("tls://")
            || value.starts_with("https://")
            || value.starts_with("quic://")
        {
            return Err(DnsError::Unsupported(format!(
                "DNS upstream `{value}` is not implemented by the legacy listener; use a Resolver"
            )));
        } else {
            (false, value)
        };

        let address = if let Ok(address) = value.parse::<SocketAddr>() {
            address
        } else if let Ok(ip) = value.parse::<IpAddr>() {
            SocketAddr::new(ip, 53)
        } else {
            return Err(DnsError::Unsupported(format!(
                "DNS upstream `{value}` must be an IP address"
            )));
        };
        upstreams.push(if tcp {
            Upstream::Tcp(address)
        } else {
            Upstream::Udp(address)
        });
    }

    if upstreams.is_empty() {
        return Err(DnsError::Unsupported(
            "at least one DNS upstream is required".to_string(),
        ));
    }
    Ok(upstreams)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use tokio::net::UdpSocket;

    pub(super) fn request() -> Vec<u8> {
        let mut query = Message::new(1234, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(
            Name::from_ascii("example.com.").expect("name"),
            RecordType::A,
        ));
        query.to_vec().expect("query encode")
    }

    fn response_for(request: &[u8], address: [u8; 4], truncated: bool) -> Vec<u8> {
        let request = Message::from_vec(request).expect("request parse");
        let name = request.queries[0].name().clone();
        let mut response = Message::response(request.metadata.id, OpCode::Query);
        response.add_query(request.queries[0].clone());
        if !truncated {
            response.add_answer(Record::from_rdata(
                name,
                60,
                RData::A(A::new(address[0], address[1], address[2], address[3])),
            ));
        }
        let mut bytes = response.to_vec().expect("response encode");
        if truncated {
            bytes[2] |= 0x02;
        }
        bytes
    }

    async fn start_service(upstream: String) -> (DnsService, Arc<DomainMap>) {
        let options = ResolverOptions::new([upstream]);
        let map = Arc::clone(&options.domain_map);
        let resolver = Resolver::new(options).expect("resolver");
        let service = start_with_resolver(ListenerOptions {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            resolver: Arc::new(resolver),
            mark: None,
        })
        .await
        .expect("dns service");
        (service, map)
    }

    async fn query(service: &DnsService) -> Message {
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
        client
            .send_to(&request(), service.listen_addr())
            .await
            .expect("client send");
        let mut buffer = [0u8; 1500];
        let (length, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .expect("response timeout")
            .expect("client recv");
        Message::from_vec(&buffer[..length]).expect("response parse")
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn transport_limit_reserves_descriptors_and_caps_large_limits() {
        assert_eq!(limit_from_nofile(0), 1);
        assert_eq!(limit_from_nofile(31), 1);
        assert_eq!(limit_from_nofile(32), 2);
        assert_eq!(limit_from_nofile(512), 32);
        assert_eq!(limit_from_nofile(4095), 255);
        assert_eq!(limit_from_nofile(4096), 256);
        assert_eq!(limit_from_nofile(libc::RLIM_INFINITY), 256);
    }

    #[cfg(unix)]
    #[test]
    fn descriptor_backoff_resets_independently_of_warnings() {
        let now = Instant::now();
        for errno in [libc::EMFILE, libc::ENFILE] {
            let mut backoff = ListenerBackoff::default();
            let error = io::Error::from_raw_os_error(errno);
            for millis in [100, 200, 400, 800, 1000, 1000] {
                let (delay, warn) = backoff.record(&error, now);
                assert_eq!(delay, Duration::from_millis(millis));
                assert_eq!(warn, millis == 100);
            }
            backoff.reset();
            assert_eq!(
                backoff.record(&error, now),
                (Duration::from_millis(100), false)
            );
            let transient = io::Error::from(io::ErrorKind::ConnectionAborted);
            assert_eq!(
                backoff.record(&transient, now + Duration::from_secs(5)),
                (Duration::from_millis(10), true)
            );
        }
    }

    #[test]
    fn ephemeral_dns_bind_releases_udp_before_retrying_tcp_collision() -> io::Result<()> {
        let listen = SocketAddr::from(([127, 0, 0, 1], 0));
        let blocker = std::net::TcpListener::bind(listen)?;
        let occupied = blocker.local_addr()?;
        let (available, next_udp, next_tcp) = bind_pair(
            listen,
            |address| bind_udp(address, None),
            |address| bind_tcp(address, None),
        )?;
        let mut next_udp = Some(next_udp);
        let mut next_tcp = Some(next_tcp);
        let mut attempts = 0;
        let (address, udp, tcp) = bind_pair(
            listen,
            |requested| {
                assert_eq!(
                    requested, listen,
                    "retry must request a fresh ephemeral port"
                );
                attempts += 1;
                if attempts == 1 {
                    bind_udp(occupied, None)
                } else {
                    std::net::UdpSocket::bind(occupied).expect("rejected UDP socket was released");
                    Ok(next_udp.take().expect("at most one retry"))
                }
            },
            |candidate| {
                if candidate == occupied {
                    let error = bind_tcp(candidate, None).expect_err("first TCP port is occupied");
                    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
                    Err(error)
                } else {
                    assert_eq!(candidate, available);
                    Ok(next_tcp.take().expect("at most one retry"))
                }
            },
        )?;
        assert_eq!(attempts, 2);
        assert_eq!(address, available);
        assert_eq!(udp.local_addr()?, available);
        assert_eq!(tcp.local_addr()?, available);
        Ok(())
    }

    #[test]
    fn dns_bind_returns_udp_error_without_retry() {
        let listen = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut attempts = 0;
        let error = bind_pair(
            listen,
            |_| {
                attempts += 1;
                Err(io::Error::new(io::ErrorKind::AddrInUse, "UDP bind failure"))
            },
            |_| panic!("TCP bind must follow a successful UDP bind"),
        )
        .expect_err("UDP failed");
        assert_eq!(attempts, 1);
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(error.to_string(), "UDP bind failure");
    }

    #[test]
    fn dns_bind_returns_last_tcp_error_after_allowed_attempts() -> io::Result<()> {
        let ephemeral = SocketAddr::from(([127, 0, 0, 1], 0));
        let fixed = std::net::UdpSocket::bind(ephemeral)?;
        for (listen, kind, limit) in [
            (
                ephemeral,
                io::ErrorKind::AddrInUse,
                EPHEMERAL_BIND_RETRIES + 1,
            ),
            (ephemeral, io::ErrorKind::PermissionDenied, 1),
            (fixed.local_addr()?, io::ErrorKind::AddrInUse, 1),
        ] {
            let mut attempts = 0;
            let error = bind_pair(
                listen,
                |address| match address.port() {
                    0 => bind_udp(address, None),
                    _ => fixed.try_clone(),
                },
                |_| {
                    attempts += 1;
                    assert!(attempts <= limit, "unexpected extra bind attempt");
                    Err(io::Error::new(kind, format!("TCP bind attempt {attempts}")))
                },
            )
            .expect_err("TCP failed");
            assert_eq!(attempts, limit);
            assert_eq!(error.kind(), kind);
            assert_eq!(error.to_string(), format!("TCP bind attempt {limit}"));
        }
        Ok(())
    }

    #[test]
    fn parses_udp_tcp_and_ipv6_upstreams() {
        let upstreams = parse_upstreams(&[
            "1.1.1.1".to_string(),
            "udp://8.8.8.8:53".to_string(),
            "tcp://9.9.9.9".to_string(),
            "[2001:4860:4860::8888]:53".to_string(),
        ])
        .expect("upstreams");
        assert_eq!(upstreams.len(), 4);
        assert!(matches!(upstreams[0], Upstream::Udp(address) if address.port() == 53));
        assert!(matches!(upstreams[1], Upstream::Udp(address) if address.port() == 53));
        assert!(matches!(
            upstreams[2],
            Upstream::Tcp(address) if address.port() == 53 && address.is_ipv4()
        ));
        assert!(matches!(upstreams[3], Upstream::Udp(address) if address.is_ipv6()));
    }

    #[test]
    fn rejects_unimplemented_legacy_upstreams() {
        assert!(parse_upstreams(&["https://dns.google/dns-query".to_string()]).is_err());
        assert!(parse_upstreams(&["tls://1.1.1.1".to_string()]).is_err());
        assert!(parse_upstreams(&["quic://1.1.1.1".to_string()]).is_err());
    }

    #[tokio::test]
    async fn forwards_queries_and_records_answers() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("upstream bind");
        let upstream_addr = upstream.local_addr().expect("upstream addr");
        let upstream_task = tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            let (length, peer) = upstream
                .recv_from(&mut buffer)
                .await
                .expect("upstream recv");
            let response = response_for(&buffer[..length], [192, 0, 2, 7], false);
            upstream
                .send_to(&response, peer)
                .await
                .expect("upstream send");
        });

        let (service, map) = start_service(format!("udp://{upstream_addr}")).await;
        let response = query(&service).await;
        assert_eq!(response.answers.len(), 1);
        assert_eq!(
            map.lookup(&"192.0.2.7".parse().expect("ip")).as_deref(),
            Some("example.com")
        );

        drop(service);
        upstream_task.await.expect("upstream task");
    }

    #[tokio::test]
    async fn forwards_queries_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("tcp bind");
        let upstream_addr = listener.local_addr().expect("tcp addr");
        let upstream_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut length = [0u8; 2];
            stream
                .read_exact(&mut length)
                .await
                .expect("request length");
            let mut request = vec![0u8; u16::from_be_bytes(length) as usize];
            stream.read_exact(&mut request).await.expect("request");
            let response = response_for(&request, [192, 0, 2, 8], false);
            stream
                .write_all(&(response.len() as u16).to_be_bytes())
                .await
                .expect("response length");
            stream.write_all(&response).await.expect("response");
        });

        let (service, _) = start_service(format!("tcp://{upstream_addr}")).await;
        let response = query(&service).await;
        assert_eq!(response.answers.len(), 1);

        drop(service);
        upstream_task.await.expect("upstream task");
    }

    #[tokio::test]
    async fn retries_truncated_udp_over_tcp() {
        let (upstream_addr, udp, tcp) = bind_pair(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            |address| bind_udp(address, None),
            |address| bind_tcp(address, None),
        )
        .expect("upstream bind");
        let udp = UdpSocket::from_std(udp).expect("udp socket");
        let tcp = TcpListener::from_std(tcp).expect("tcp listener");

        let udp_task = tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            let (length, peer) = udp.recv_from(&mut buffer).await.expect("udp recv");
            let response = response_for(&buffer[..length], [192, 0, 2, 9], true);
            udp.send_to(&response, peer).await.expect("udp send");
        });
        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.expect("tcp accept");
            let mut length = [0u8; 2];
            stream
                .read_exact(&mut length)
                .await
                .expect("request length");
            let mut request = vec![0u8; u16::from_be_bytes(length) as usize];
            stream.read_exact(&mut request).await.expect("request");
            let response = response_for(&request, [192, 0, 2, 9], false);
            stream
                .write_all(&(response.len() as u16).to_be_bytes())
                .await
                .expect("response length");
            stream.write_all(&response).await.expect("response");
        });

        let (service, _) = start_service(format!("udp://{upstream_addr}")).await;
        let response = query(&service).await;
        assert_eq!(response.answers.len(), 1);

        drop(service);
        udp_task.await.expect("udp task");
        tcp_task.await.expect("tcp task");
    }

    #[test]
    fn truncates_large_udp_responses() {
        let request_bytes = request();
        let request_message = Message::from_vec(&request_bytes).expect("parse request");
        let name = request_message.queries[0].name().clone();
        let mut response = Message::response(request_message.metadata.id, OpCode::Query);
        response.add_query(request_message.queries[0].clone());
        for last in 1..=60u8 {
            response.add_answer(Record::from_rdata(
                name.clone(),
                60,
                RData::A(A::new(192, 0, 2, last)),
            ));
        }
        let response = response.to_vec().expect("response encode");
        assert!(response.len() > 512);

        let truncated = truncate_udp_response(&request_bytes, &response, 512);
        let message = Message::from_vec(&truncated).expect("parse truncated");
        assert!(message.metadata.truncation);
        assert!(message.answers.is_empty());
        assert!(truncated.len() <= 512);
    }
}
