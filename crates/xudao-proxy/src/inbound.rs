use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::{JoinError, JoinSet};
use tokio::time::{Duration, Instant, sleep, sleep_until};

use crate::BoxedPeekableStream;
use crate::admission::{AcceptBackoff, TcpAdmission};
use crate::error::{ProxyError, Result};
use crate::http;
use crate::socks5_udp::{Registration, Relay, RelayHandle};
use crate::target::{Target, TargetHost};
use crate::udp::{UDP_IDLE_TIMEOUT, UdpFlow};
use xudao_common::inbound::{InboundAccess, InboundAuthenticator};

mod secure_http;

#[cfg(test)]
mod tests;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protocols {
    pub socks: bool,
    pub http: bool,
}

/// Runtime options for a local inbound listener.
#[derive(Debug, Clone, Copy)]
pub struct InboundOptions {
    /// Idle timeout for a SOCKS5 UDP association. When it elapses, the control
    /// connection is closed and all destination flows are torn down.
    pub udp_idle: Duration,
}

impl Default for InboundOptions {
    fn default() -> Self {
        Self {
            udp_idle: UDP_IDLE_TIMEOUT,
        }
    }
}

/// The ingress observed for a flow, using mihomo dashboard labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InboundType {
    #[default]
    Unknown,
    Http,
    Https,
    Socks5,
    Redir,
    TProxy,
    Tun,
}

impl InboundType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
            Self::Socks5 => "Socks5",
            Self::Redir => "Redir",
            Self::TProxy => "TProxy",
            Self::Tun => "Tun",
        }
    }
}

/// Verified ingress facts for one flow.
///
/// The authenticated user is present only after the protocol handshake proved
/// it against the configured authenticator. Credentials and passwords never
/// enter this value, and `Debug` never prints the identity.
#[derive(Clone, Default)]
pub struct IngressMetadata {
    pub inbound_type: InboundType,
    pub in_user: Option<Arc<str>>,
    /// Differentiated services value observed on transparent packet ingress.
    pub dscp: Option<u8>,
    /// LAN source MAC observed on transparent packet ingress, when available.
    pub mac: Option<[u8; 6]>,
}

impl IngressMetadata {
    pub fn user(&self) -> Option<&str> {
        self.in_user.as_deref()
    }
}

impl From<InboundType> for IngressMetadata {
    fn from(inbound_type: InboundType) -> Self {
        Self {
            inbound_type,
            ..Self::default()
        }
    }
}

impl std::fmt::Debug for IngressMetadata {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IngressMetadata")
            .field("inbound_type", &self.inbound_type)
            .field("authenticated_user", &self.in_user.is_some())
            .field("dscp", &self.dscp)
            .field("mac_observed", &self.mac.is_some())
            .finish()
    }
}

/// Process and UID attribution for the client socket.
///
/// Attribution is best-effort. `uid` is the socket's creator UID when the
/// resolver produced this value; the process fields are present only when the
/// owning process could be read from `/proc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessMetadata {
    /// UID of the socket that owns the client tuple.
    pub uid: u32,
    /// Process ID that owns the socket, when known.
    pub pid: Option<u32>,
    /// Basename of the verified executable on Linux.
    pub name: Option<Arc<str>>,
    /// Raw `/proc/<pid>/exe` target, including a ` (deleted)` suffix.
    pub path: Option<Arc<str>>,
}

/// Metadata accompanying a connection accepted by an inbound.
#[derive(Debug, Clone)]
pub struct ConnectionMeta {
    /// Inbound name from the configuration.
    pub inbound: Arc<str>,
    /// Port the inbound is listening on.
    pub inbound_port: u16,
    /// Peer address of the client.
    pub source: SocketAddr,
    /// Remote endpoint of the client's socket, used only for attribution.
    ///
    /// This is not the proxy's dial target. It is unknown when the datapath
    /// cannot observe a client socket tuple, such as SOCKS UDP association.
    pub client_remote: Option<SocketAddr>,
    /// Process and UID attribution for the client socket, when available.
    pub process: Option<Arc<ProcessMetadata>>,
}

#[async_trait]
pub trait TrafficHandler: Send + Sync {
    /// Shared listener budget for the running Linux daemon. Other handlers
    /// retain their existing admission and handshake behavior by default.
    fn tcp_admission(&self) -> Option<Arc<TcpAdmission>> {
        None
    }

    /// Decide whether a newly accepted connection may proceed.
    ///
    /// The engine evaluates its current snapshot (LAN CIDRs, skip-auth
    /// prefixes) and returns the decision. The default keeps the zero-cost
    /// no-policy path for existing handlers.
    fn inbound_access(&self, _inbound: &str, _source: IpAddr) -> InboundAccess {
        InboundAccess::Allow
    }

    /// Whether forward proxy requests must be delivered to the origin in
    /// origin form with a canonical `Host` field.
    ///
    /// The default keeps the generic raw relay for handlers that own their own
    /// HTTP semantics. The production engine opts in so ordinary clients get a
    /// standards-compliant origin request and one destination per connection.
    fn http_origin_form(&self) -> bool {
        false
    }

    /// Handle one terminated TCP stream.
    ///
    /// The stream is boxed and peekable so datapaths that terminate TCP in
    /// userspace share one code path with kernel-socket inbounds.
    async fn handle_tcp(
        &self,
        target: Target,
        stream: BoxedPeekableStream,
        meta: ConnectionMeta,
    ) -> Result<()>;

    /// Handle a TCP stream whose ingress is known to the caller.
    /// The default delegates to [`Self::handle_tcp`].
    async fn handle_tcp_with_inbound_type(
        &self,
        target: Target,
        stream: BoxedPeekableStream,
        meta: ConnectionMeta,
        _inbound_type: InboundType,
    ) -> Result<()> {
        self.handle_tcp(target, stream, meta).await
    }

    /// Handle one terminated TCP stream with verified ingress facts.
    ///
    /// Implementations that do not consume identity keep the existing behavior
    /// through [`Self::handle_tcp_with_inbound_type`].
    async fn handle_tcp_with_ingress(
        &self,
        target: Target,
        stream: BoxedPeekableStream,
        meta: ConnectionMeta,
        ingress: IngressMetadata,
    ) -> Result<()> {
        self.handle_tcp_with_inbound_type(target, stream, meta, ingress.inbound_type)
            .await
    }

    /// Opt into shared byte accounting for Linux transparent UDP capture.
    /// Legacy handlers keep the plain channels used by [`Self::handle_udp`].
    #[cfg(target_os = "linux")]
    fn queued_udp(self: Arc<Self>) -> Option<Arc<dyn crate::udp::QueuedUdpHandler>> {
        None
    }

    /// Handle one UDP flow.
    ///
    /// Implementations that only support TCP keep this default, which reports a
    /// clear unsupported error instead of silently dropping or misrouting
    /// datagrams.
    async fn handle_udp(
        &self,
        _flow: UdpFlow,
        _packets: mpsc::Receiver<Vec<u8>>,
        _replies: mpsc::Sender<Vec<u8>>,
    ) -> Result<()> {
        Err(ProxyError::Unsupported(
            "UDP is not supported by this traffic handler".to_string(),
        ))
    }

    /// Handle a UDP flow whose ingress is known to the caller.
    /// The default delegates to [`Self::handle_udp`].
    async fn handle_udp_with_inbound_type(
        &self,
        flow: UdpFlow,
        packets: mpsc::Receiver<Vec<u8>>,
        replies: mpsc::Sender<Vec<u8>>,
        _inbound_type: InboundType,
    ) -> Result<()> {
        self.handle_udp(flow, packets, replies).await
    }

    /// Handle one UDP flow with verified ingress facts.
    ///
    /// Implementations that do not consume identity keep the existing behavior
    /// through [`Self::handle_udp_with_inbound_type`].
    async fn handle_udp_with_ingress(
        &self,
        flow: UdpFlow,
        packets: mpsc::Receiver<Vec<u8>>,
        replies: mpsc::Sender<Vec<u8>>,
        ingress: IngressMetadata,
    ) -> Result<()> {
        self.handle_udp_with_inbound_type(flow, packets, replies, ingress.inbound_type)
            .await
    }
}

/// Serve a local inbound.
///
/// `udp` must be bound to the same address as `listener` when `protocols.socks`
/// is enabled; the inbound ignores it otherwise. See [`serve_with_options`] to
/// override the SOCKS5 UDP association idle timeout.
pub async fn serve(
    listener: TcpListener,
    udp: Option<UdpSocket>,
    inbound: Arc<str>,
    protocols: Protocols,
    handler: Arc<dyn TrafficHandler>,
) -> Result<()> {
    serve_with_options(
        listener,
        udp,
        inbound,
        protocols,
        handler,
        InboundOptions::default(),
    )
    .await
}

/// Serve a TCP listener and, for SOCKS-enabled inbounds, its shared UDP relay.
///
/// `udp` must be bound to the same address as `listener`; the relay replies with
/// that address so clients know where to send datagrams. An inbound without
/// SOCKS ignores a supplied UDP socket and never accepts `UDP ASSOCIATE`.
pub async fn serve_with_options(
    listener: TcpListener,
    udp: Option<UdpSocket>,
    inbound: Arc<str>,
    protocols: Protocols,
    handler: Arc<dyn TrafficHandler>,
    options: InboundOptions,
) -> Result<()> {
    let (relay, relay_task) = match udp {
        Some(socket) if protocols.socks => {
            let (relay, handle) = Relay::new(socket)?;
            (Some(handle), Some(relay))
        }
        Some(_) => {
            tracing::warn!(
                inbound = %inbound,
                "UDP socket supplied for an inbound without SOCKS; ignoring it"
            );
            (None, None)
        }
        None => (None, None),
    };

    let accept = accept_loop(listener, inbound, protocols, handler, relay, options);
    match relay_task {
        Some(relay) => {
            tokio::select! {
                result = accept => result,
                result = relay.run() => result,
            }
        }
        None => accept.await,
    }
}

/// Whether a policy rejection, which is a routing decision rather than a
/// transport fault, should stay out of connection-error accounting and logs.
fn is_rejection(error: &ProxyError) -> bool {
    matches!(error, ProxyError::Rejected)
}

/// Whether a joined connection task counts as an inbound connection error.
///
/// A [`ProxyError::Rejected`] result is expected traffic. A task that panicked
/// or was cancelled is a real failure even though it carries no [`ProxyError`].
fn connection_failed(result: &std::result::Result<Result<()>, JoinError>) -> bool {
    match result {
        Ok(Ok(())) => false,
        Ok(Err(error)) => !is_rejection(error),
        Err(_) => true,
    }
}

async fn accept_loop(
    listener: TcpListener,
    inbound: Arc<str>,
    protocols: Protocols,
    handler: Arc<dyn TrafficHandler>,
    relay: Option<RelayHandle>,
    options: InboundOptions,
) -> Result<()> {
    let admission = handler.tcp_admission();
    let mut backoff = AcceptBackoff::default();
    let mut accept_errors = 0u64;
    let mut connection_errors = 0u64;
    // Reap completed tasks before accepting more. Dropping the listener cancels
    // its managed connections, including clients still waiting for a first byte.
    let mut connections = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            biased;
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if connection_failed(&result) {
                    connection_errors = connection_errors.saturating_add(1);
                    if connection_errors.is_power_of_two() {
                        tracing::debug!(%inbound, connection_errors, "inbound connections closed with errors");
                    }
                }
                continue;
            }
            accepted = listener.accept() => accepted,
        };
        let (stream, peer) = match accepted {
            Ok(socket) => socket,
            Err(error) => {
                accept_errors = accept_errors.saturating_add(1);
                if accept_errors.is_power_of_two() {
                    tracing::warn!(%inbound, %error, accept_errors, "inbound accept failed");
                }
                let delay = match &admission {
                    Some(admission) => {
                        admission.record_accept_error(&error);
                        backoff.delay(&error)
                    }
                    None => Duration::from_millis(100),
                };
                sleep(delay).await;
                continue;
            }
        };
        backoff.reset();
        let (permit, deadline) = match &admission {
            Some(admission) => {
                let Some(permit) = admission.try_acquire() else {
                    continue;
                };
                let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
                (Some(permit), Some((Arc::clone(admission), deadline)))
            }
            None => (None, None),
        };
        let handler = Arc::clone(&handler);
        let inbound = Arc::clone(&inbound);
        let relay = relay.clone();
        let connection = async move {
            let _permit = permit;
            let local = stream.local_addr().ok();
            let meta = ConnectionMeta {
                inbound,
                inbound_port: local.map(|addr| addr.port()).unwrap_or(0),
                source: peer,
                client_remote: local,
                process: None,
            };
            handle_connection(stream, meta, protocols, handler, relay, options, deadline).await
        };
        if admission.is_some() {
            connections.spawn(connection);
        } else {
            tokio::spawn(async move {
                if let Err(error) = connection.await
                    && !is_rejection(&error)
                {
                    tracing::debug!(%peer, %error, "connection closed with error");
                }
            });
        }
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    meta: ConnectionMeta,
    protocols: Protocols,
    handler: Arc<dyn TrafficHandler>,
    relay: Option<RelayHandle>,
    options: InboundOptions,
    deadline: Option<(Arc<TcpAdmission>, Instant)>,
) -> Result<()> {
    let (auth, exempt) =
        match handler.inbound_access(&meta.inbound, meta.source.ip().to_canonical()) {
            InboundAccess::Allow => (None, false),
            InboundAccess::Exempt => (None, true),
            // A denial is a routing decision, not a transport fault: close
            // before reading or parsing any client bytes.
            InboundAccess::Deny => return Ok(()),
            InboundAccess::Authenticate(auth) => (Some(auth), true),
        };
    let handshake = handshake(
        &mut stream,
        protocols,
        relay,
        meta.source.ip(),
        auth.as_deref(),
        exempt,
        handler.http_origin_form(),
    );
    match complete_handshake(handshake, deadline).await? {
        Request::Closed => Ok(()),
        Request::Connect(target, inbound_type, user) => {
            let ingress = IngressMetadata {
                inbound_type,
                in_user: user,
                ..IngressMetadata::default()
            };
            handler
                .handle_tcp_with_ingress(target, Box::new(stream), meta, ingress)
                .await
        }
        Request::ConnectPrefixed(target, inbound_type, user, prefix, body_length) => {
            let stream: BoxedPeekableStream = Box::new(secure_http::PrefixedStream::new(
                stream,
                prefix,
                body_length,
            ));
            let ingress = IngressMetadata {
                inbound_type,
                in_user: user,
                ..IngressMetadata::default()
            };
            handler
                .handle_tcp_with_ingress(target, stream, meta, ingress)
                .await
        }
        Request::UdpAssociate(registration, user) => {
            let ingress = IngressMetadata {
                inbound_type: InboundType::Socks5,
                in_user: user,
                ..IngressMetadata::default()
            };
            registration
                .serve(stream, meta, handler, options.udp_idle, ingress)
                .await
        }
    }
}

enum Request {
    Closed,
    Connect(Target, InboundType, Option<Arc<str>>),
    /// Plain HTTP with a rewritten request prefix. `Some` length bounds the
    /// replayed body to one request; `None` streams the rest unbounded.
    ConnectPrefixed(
        Target,
        InboundType,
        Option<Arc<str>>,
        Vec<u8>,
        Option<usize>,
    ),
    UdpAssociate(Registration, Option<Arc<str>>),
}

async fn complete_handshake(
    handshake: impl Future<Output = Result<Request>>,
    deadline: Option<(Arc<TcpAdmission>, Instant)>,
) -> Result<Request> {
    let Some((admission, deadline)) = deadline else {
        return handshake.await;
    };
    tokio::select! {
        // Count the shared deadline once, even if the HTTP timer or UDP ack is ready.
        biased;
        _ = sleep_until(deadline) => {
            admission.record_handshake_timeout();
            Ok(Request::Closed)
        }
        result = handshake => result,
    }
}

async fn handshake(
    stream: &mut TcpStream,
    protocols: Protocols,
    relay: Option<RelayHandle>,
    source: IpAddr,
    auth: Option<&dyn InboundAuthenticator>,
    exempt: bool,
    http_origin_form: bool,
) -> Result<Request> {
    let mut first = [0u8; 1];
    if stream.peek(&mut first).await? == 0 {
        return Ok(Request::Closed);
    }

    if first[0] != 0x05 {
        if !protocols.http {
            return Err(ProxyError::Unsupported(
                "HTTP is disabled on this inbound".to_string(),
            ));
        }
        let (target, inbound_type, prefix, user) =
            http_handshake(stream, auth, exempt, http_origin_form).await?;
        return Ok(match prefix {
            Some((prefix, body_length)) => {
                Request::ConnectPrefixed(target, inbound_type, user, prefix, body_length)
            }
            None => Request::Connect(target, inbound_type, user),
        });
    }

    if !protocols.socks {
        return Err(ProxyError::Unsupported(
            "SOCKS is disabled on this inbound".to_string(),
        ));
    }
    socks5_handshake(stream, relay, source, auth).await
}

async fn socks5_handshake(
    stream: &mut TcpStream,
    relay: Option<RelayHandle>,
    source: IpAddr,
    auth: Option<&dyn InboundAuthenticator>,
) -> Result<Request> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Err(ProxyError::Protocol(format!(
            "unexpected SOCKS version {}",
            header[0]
        )));
    }

    let method_count = header[1] as usize;
    if method_count == 0 {
        return Err(ProxyError::Protocol(
            "SOCKS client offered no authentication methods".to_string(),
        ));
    }
    let mut methods = vec![0u8; method_count];
    stream.read_exact(&mut methods).await?;
    // Only a verified username survives; the password bytes are dropped on
    // every path below, including failures.
    let mut in_user = None;
    match auth {
        // Username/password is mandatory when access control is
        // active: never select or accept the no-auth method as a downgrade.
        Some(authenticator) => {
            if !methods.contains(&0x02) {
                let _ = stream.write_all(&[0x05, 0xff]).await;
                return Err(ProxyError::Unsupported(
                    "SOCKS client did not offer username/password authentication".to_string(),
                ));
            }
            stream.write_all(&[0x05, 0x02]).await?;
            let mut version = [0u8; 1];
            stream.read_exact(&mut version).await?;
            if version[0] != 0x01 {
                return Err(ProxyError::Protocol(
                    "invalid SOCKS username/password version".to_string(),
                ));
            }
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            if length[0] == 0 {
                return Err(ProxyError::Protocol("empty SOCKS username".to_string()));
            }
            let mut user = vec![0u8; length[0] as usize];
            stream.read_exact(&mut user).await?;
            stream.read_exact(&mut length).await?;
            if length[0] == 0 {
                return Err(ProxyError::Protocol("empty SOCKS password".to_string()));
            }
            let mut password = vec![0u8; length[0] as usize];
            stream.read_exact(&mut password).await?;
            if authenticator.verify(&user, &password) {
                in_user = verified_user(&user);
                stream.write_all(&[0x01, 0x00]).await?;
            } else {
                let _ = stream.write_all(&[0x01, 0x01]).await;
                return Err(ProxyError::Rejected);
            }
        }
        None => {
            if !methods.contains(&0x00) {
                let _ = stream.write_all(&[0x05, 0xff]).await;
                return Err(ProxyError::Unsupported(
                    "SOCKS authentication is not implemented; no-auth required".to_string(),
                ));
            }
            stream.write_all(&[0x05, 0x00]).await?;
        }
    }

    let mut request = [0u8; 4];
    stream.read_exact(&mut request).await?;
    if request[0] != 0x05 {
        return Err(ProxyError::Protocol(
            "invalid SOCKS request version".to_string(),
        ));
    }
    if request[2] != 0x00 {
        return Err(ProxyError::Protocol(
            "invalid SOCKS reserved byte".to_string(),
        ));
    }

    let (host, port) = match read_socks_target(stream, request[3]).await {
        Ok(target) => target,
        Err(error) => {
            socks5_reply(stream, 0x08).await;
            return Err(error);
        }
    };

    match request[1] {
        0x01 => {
            let target = match Target::new(host, port) {
                Ok(target) => target,
                Err(error) => {
                    socks5_reply(stream, 0x08).await;
                    return Err(error);
                }
            };
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            Ok(Request::Connect(target, InboundType::Socks5, in_user))
        }
        0x03 => {
            let Some(relay) = relay else {
                socks5_reply(stream, 0x07).await;
                return Err(ProxyError::Unsupported(
                    "SOCKS5 UDP ASSOCIATE is not available on this inbound".to_string(),
                ));
            };
            let local = stream.local_addr().ok();
            let registration = relay
                .associate(stream, source, port, local, auth.is_some())
                .await?;
            Ok(Request::UdpAssociate(registration, in_user))
        }
        other => {
            socks5_reply(stream, 0x07).await;
            Err(ProxyError::Unsupported(format!(
                "unsupported SOCKS command {other}"
            )))
        }
    }
}

async fn read_socks_target(stream: &mut TcpStream, atyp: u8) -> Result<(TargetHost, u16)> {
    let host = match atyp {
        0x01 => {
            let mut address = [0u8; 4];
            stream.read_exact(&mut address).await?;
            TargetHost::Ip(Ipv4Addr::from(address).into())
        }
        0x03 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            let length = length[0] as usize;
            if length == 0 {
                return Err(ProxyError::Protocol("empty SOCKS domain name".to_string()));
            }
            let mut address = vec![0u8; length];
            stream.read_exact(&mut address).await?;
            let domain = String::from_utf8(address).map_err(|_| {
                ProxyError::Protocol("SOCKS domain name is not valid UTF-8".to_string())
            })?;
            TargetHost::Domain(domain)
        }
        0x04 => {
            let mut address = [0u8; 16];
            stream.read_exact(&mut address).await?;
            TargetHost::Ip(Ipv6Addr::from(address).into())
        }
        other => {
            return Err(ProxyError::Unsupported(format!(
                "unsupported SOCKS address type {other}"
            )));
        }
    };

    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok((host, u16::from_be_bytes(port)))
}

async fn socks5_reply(stream: &mut TcpStream, code: u8) {
    let _ = stream
        .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await;
}

/// Keep a verified username only when it is non-empty UTF-8. Passwords never
/// leave the handshake.
fn verified_user(user: &[u8]) -> Option<Arc<str>> {
    std::str::from_utf8(user)
        .ok()
        .filter(|user| !user.is_empty())
        .map(Arc::from)
}

async fn http_handshake(
    stream: &mut TcpStream,
    auth: Option<&dyn InboundAuthenticator>,
    exempt: bool,
    http_origin_form: bool,
) -> Result<(
    Target,
    InboundType,
    Option<(Vec<u8>, Option<usize>)>,
    Option<Arc<str>>,
)> {
    let mut head = match http::peek_head(stream, 16 * 1024, http::HEAD_TIMEOUT).await {
        Ok(head) => head,
        Err(error) => {
            let _ = http::write_status(stream, "400 Bad Request").await;
            return Err(error);
        }
    };
    let Some(request) = http::parse_request_head(&head) else {
        http::write_status(stream, "400 Bad Request").await?;
        return Err(ProxyError::Protocol(
            "malformed HTTP request line".to_string(),
        ));
    };

    if request.method.eq_ignore_ascii_case("CONNECT") {
        // CONNECT has no body. Parse the authority first, but consume exactly the
        // peeked head before matching the result: a head left unread would make
        // the kernel reset the connection instead of delivering the 400 and a
        // clean FIN. Reading exactly the head also keeps a coalesced first
        // tunnel payload queued for the relay.
        let parsed = Target::parse_authority(request.target);
        stream.read_exact(&mut head).await?;
        let in_user = if auth.is_some() {
            secure_http::authorize_connect(stream, &head, auth).await?
        } else {
            None
        };
        let target = match parsed {
            Ok(target) => target,
            Err(error) => {
                http::write_status(stream, "400 Bad Request").await?;
                return Err(error);
            }
        };
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        return Ok((target, InboundType::Https, None, in_user));
    }

    // Absolute-form requests with ASCII authorities pass through unchanged
    // without a policy or proxy credentials. A
    // skip-auth request that still carries credentials is sanitized so they can
    // never reach the origin.
    let sanitize = auth.is_some() || exempt || secure_http::carries_credentials(&head);
    let forward = match http::parse_forward_request(&head) {
        Ok(forward) => forward,
        Err(error) => {
            http::write_status(stream, "400 Bad Request").await?;
            return Err(error);
        }
    };
    let target = forward.target;
    let origin = http_origin_form.then_some((forward.request_line, forward.host));
    if !sanitize && let Some((request_line, host)) = origin.as_ref() {
        // The production handler delivers the origin-form request line with a
        // canonical Host. The head rewrite is bounded to one request: a
        // declared Content-Length bounds the replayed body so a pipelined
        // request can never reach this origin, and an ordinary request asks the
        // origin to close so the client reconnects for the next destination.
        // Chunked uploads keep streaming unbounded and a genuine upgrade keeps
        // streaming after its head.
        let (rewritten, upgrade) = http::rewrite_forward_head(&head, request_line, host)?;
        let body_length = if upgrade {
            // An upgraded connection keeps streaming after its head.
            None
        } else {
            http::declared_body_length(&head)
        };
        stream.read_exact(&mut head).await?;
        return Ok((
            target,
            InboundType::Http,
            Some((rewritten, body_length)),
            None,
        ));
    }
    // A Unicode authority needs the same ASCII spelling for the origin request
    // and for proxy routing when the generic absolute-form delivery is kept.
    let idn = if http_origin_form {
        None
    } else {
        request.target.split_once("://").and_then(|(_, rest)| {
            let authority = rest.split(['/', '?', '#']).next()?;
            if authority.is_ascii() {
                return None;
            }
            let ascii = if authority.contains(':') {
                target.authority()
            } else {
                match &target.host {
                    TargetHost::Domain(name) => name.clone(),
                    TargetHost::Ip(ip) => ip.to_string(),
                }
            };
            Some((authority, ascii))
        })
    };
    let origin_form = origin
        .as_ref()
        .map(|(request_line, host)| (request_line.as_str(), host.as_str()));
    if sanitize || idn.is_some() {
        let (sanitized, body_length, in_user) =
            secure_http::authorize_absolute(stream, &head, auth, origin_form, idn).await?;
        return Ok((
            target,
            InboundType::Http,
            Some((sanitized, Some(body_length))),
            in_user,
        ));
    }
    Ok((target, InboundType::Http, None, None))
}
