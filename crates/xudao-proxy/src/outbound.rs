use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use rustls::pki_types::ServerName;
use shadowsocks_crypto::CipherKind;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use xudao_common::vless::{ClientFingerprint, VlessTlsProfile, VlessUdpMode};

use crate::address::{decode_socks_addr, encode_socks_addr};
use crate::dialer::Dialer;
use crate::error::{ProxyError, Result};
use crate::http;
pub use crate::hysteria2::{Hysteria2HopConfig, Hysteria2Outbound};
use crate::smux::{self, SmuxPool};
#[cfg(feature = "ssh")]
use crate::ssh::SshOutbound;
use crate::target::{Target, TargetHost};
use crate::transport::{ProxyTransport, StreamTransport};
pub use crate::tuic::TuicOutbound;
use crate::udp::{MAX_UDP_DATAGRAM, UdpSession, recv_datagram};
use crate::{AsyncStream, BoxedStream, Http2Options, shadowsocks, trojan, vless, vmess};

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SOCKS5_UDP_ASSOCIATE: u8 = 0x03;

#[derive(Clone)]
pub enum Outbound {
    Direct,
    Reject,
    Socks5 {
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
    Http {
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
    Shadowsocks {
        server: String,
        port: u16,
        method: String,
        password: String,
    },
    Trojan {
        server: String,
        port: u16,
        password: String,
        sni: Option<String>,
        skip_cert_verify: bool,
        transport: StreamTransport,
        smux: Option<Arc<SmuxPool>>,
    },
    Vless {
        server: String,
        port: u16,
        uuid: String,
        tls: bool,
        sni: Option<String>,
        skip_cert_verify: bool,
        tls_profile: VlessTlsProfile,
        udp: VlessUdpMode,
        transport: StreamTransport,
        smux: Option<Arc<SmuxPool>>,
    },
    Vmess {
        server: String,
        port: u16,
        uuid: String,
        cipher: String,
        tls: bool,
        sni: Option<String>,
        skip_cert_verify: bool,
        transport: StreamTransport,
        smux: Option<Arc<SmuxPool>>,
    },
    Hysteria2(Hysteria2Outbound),
    Tuic(TuicOutbound),
    #[cfg(feature = "ssh")]
    Ssh(SshOutbound),
}

impl Outbound {
    pub async fn connect(&self, target: &Target, dialer: &Dialer) -> Result<BoxedStream> {
        self.validate_vless_transport()?;
        match self {
            Self::Direct => Ok(Box::new(direct_connect(target, dialer).await?)),
            Self::Reject => Err(ProxyError::Rejected),
            Self::Socks5 {
                server,
                port,
                username,
                password,
            } => {
                let stream = dialer.connect_proxy_server(server, *port).await?;
                let stream =
                    socks5_connect(stream, target, username.as_deref(), password.as_deref())
                        .await?;
                Ok(Box::new(stream))
            }
            Self::Http {
                server,
                port,
                username,
                password,
            } => {
                let stream = dialer.connect_proxy_server(server, *port).await?;
                let stream =
                    http_connect(stream, target, username.as_deref(), password.as_deref()).await?;
                Ok(Box::new(stream))
            }
            Self::Shadowsocks {
                server,
                port,
                method,
                password,
            } => shadowsocks::connect(server, *port, method, password, target, dialer).await,
            Self::Trojan {
                smux, transport, ..
            }
            | Self::Vless {
                smux, transport, ..
            }
            | Self::Vmess {
                smux, transport, ..
            } => {
                if let Some(pool) = smux {
                    if !matches!(
                        transport,
                        StreamTransport::Tcp | StreamTransport::WebSocket(_)
                    ) {
                        return Err(ProxyError::Unsupported(
                            "smux requires TCP or WebSocket transport".into(),
                        ));
                    }
                    let destination = Target::parse_authority(smux::DESTINATION)?;
                    pool.connect(target, dialer, || {
                        self.connect_stream(&destination, dialer, true)
                    })
                    .await
                } else {
                    Ok(self.connect_stream(target, dialer, false).await?.io)
                }
            }
            Self::Hysteria2(settings) => settings.connect(target, dialer).await,
            Self::Tuic(settings) => settings.connect(target, dialer).await,
            #[cfg(feature = "ssh")]
            Self::Ssh(settings) => settings.connect(target, dialer).await,
        }
    }

    async fn connect_stream(
        &self,
        target: &Target,
        dialer: &Dialer,
        keepalive: bool,
    ) -> Result<ProxyTransport> {
        match self {
            Self::Trojan {
                server,
                port,
                password,
                sni,
                skip_cert_verify,
                transport,
                ..
            } => {
                trojan::connect(
                    server,
                    *port,
                    password,
                    sni.as_deref(),
                    *skip_cert_verify,
                    transport,
                    target,
                    dialer,
                    keepalive,
                )
                .await
            }
            Self::Vless {
                server,
                port,
                uuid,
                tls,
                sni,
                skip_cert_verify,
                tls_profile,
                transport,
                ..
            } => {
                vless::connect(
                    server,
                    *port,
                    uuid,
                    *tls,
                    sni.as_deref(),
                    *skip_cert_verify,
                    tls_profile,
                    transport,
                    target,
                    dialer,
                    keepalive,
                )
                .await
            }
            Self::Vmess {
                server,
                port,
                uuid,
                cipher,
                tls,
                sni,
                skip_cert_verify,
                transport,
                ..
            } => {
                vmess::connect(
                    server,
                    *port,
                    uuid,
                    cipher,
                    *tls,
                    sni.as_deref(),
                    *skip_cert_verify,
                    transport,
                    target,
                    dialer,
                    keepalive,
                )
                .await
            }
            _ => Err(ProxyError::Unsupported(
                "outbound has no stream transport for smux".to_string(),
            )),
        }
    }

    /// Whether the configured protocol and transport support [`Self::connect_udp`].
    /// This checks local capabilities without dialing, authenticating, or probing the peer.
    pub fn supports_udp(&self) -> bool {
        match self {
            Self::Direct
            | Self::Socks5 { .. }
            | Self::Vmess { .. }
            | Self::Hysteria2(_)
            | Self::Tuic(_) => true,
            Self::Reject | Self::Http { .. } => false,
            #[cfg(feature = "ssh")]
            Self::Ssh(_) => false,
            Self::Shadowsocks { method, .. } => method
                .parse::<CipherKind>()
                .is_ok_and(|kind| kind.is_aead() || kind.is_aead_2022()),
            Self::Trojan { transport, .. } => matches!(
                transport,
                StreamTransport::Tcp
                    | StreamTransport::WebSocket(_)
                    | StreamTransport::Http2(Http2Options::Grpc(_))
            ),
            Self::Vless {
                udp, tls_profile, ..
            } => {
                let enabled = match udp {
                    VlessUdpMode::Disabled => false,
                    VlessUdpMode::Plain => {
                        !matches!(tls_profile, VlessTlsProfile::RealityVision { .. })
                    }
                    VlessUdpMode::Xudp => true,
                };
                enabled && self.validate_vless_transport().is_ok()
            }
        }
    }

    /// Open a UDP session for one flow target.
    ///
    /// Protocols without a UDP implementation return a clear unsupported error;
    /// they never fall back to DIRECT.
    pub async fn connect_udp(
        &self,
        target: &Target,
        dialer: &Dialer,
    ) -> Result<Box<dyn UdpSession>> {
        self.validate_vless_transport()?;
        match self {
            Self::Direct => Ok(Box::new(DirectUdpSession::new(
                direct_udp_connect(target, dialer).await?,
            ))),
            Self::Reject => Err(ProxyError::Rejected),
            Self::Socks5 {
                server,
                port,
                username,
                password,
            } => {
                let stream = dialer.connect_proxy_server(server, *port).await?;
                socks5_udp_associate(
                    stream,
                    target,
                    username.as_deref(),
                    password.as_deref(),
                    dialer,
                )
                .await
            }
            Self::Shadowsocks {
                server,
                port,
                method,
                password,
            } => shadowsocks::connect_udp(server, *port, method, password, target, dialer).await,
            Self::Trojan {
                server,
                port,
                password,
                sni,
                skip_cert_verify,
                transport,
                ..
            } => {
                trojan::connect_udp(
                    server,
                    *port,
                    password,
                    sni.as_deref(),
                    *skip_cert_verify,
                    transport,
                    target,
                    dialer,
                )
                .await
            }
            Self::Vless {
                server,
                port,
                uuid,
                tls,
                sni,
                skip_cert_verify,
                tls_profile,
                udp,
                transport,
                ..
            } => {
                vless::connect_udp(
                    server,
                    *port,
                    uuid,
                    *tls,
                    sni.as_deref(),
                    *skip_cert_verify,
                    tls_profile,
                    *udp,
                    transport,
                    target,
                    dialer,
                )
                .await
            }
            Self::Vmess {
                server,
                port,
                uuid,
                cipher,
                tls,
                sni,
                skip_cert_verify,
                transport,
                ..
            } => {
                vmess::connect_udp(
                    server,
                    *port,
                    uuid,
                    cipher,
                    *tls,
                    sni.as_deref(),
                    *skip_cert_verify,
                    transport,
                    target,
                    dialer,
                )
                .await
            }
            Self::Hysteria2(settings) => settings.connect_udp(target, dialer).await,
            Self::Tuic(settings) => settings.connect_udp(target, dialer).await,
            #[cfg(feature = "ssh")]
            Self::Ssh(_) => Err(ProxyError::Unsupported(
                "SSH outbound does not support UDP [ssh-udp]".into(),
            )),
            Self::Http { .. } => Err(ProxyError::Unsupported(
                "HTTP outbound does not support UDP; use DIRECT or SOCKS5".to_string(),
            )),
        }
    }

    fn validate_vless_transport(&self) -> Result<()> {
        let Self::Vless {
            server,
            tls,
            sni,
            skip_cert_verify,
            tls_profile,
            transport,
            smux,
            ..
        } = self
        else {
            return Ok(());
        };
        let server_name = sni.as_deref().unwrap_or(server);

        match tls_profile {
            VlessTlsProfile::Default => Ok(()),
            VlessTlsProfile::Browser(_)
                if *tls && matches!(transport, StreamTransport::Tcp | StreamTransport::WebSocket(_)) =>
            {
                Ok(())
            }
            VlessTlsProfile::Browser(_) => Err(ProxyError::Unsupported(
                "VLESS browser TLS profiles require TLS over TCP or WebSocket [vless-tls-profile]"
                    .into(),
            )),
            VlessTlsProfile::RealityVision { fingerprint, public_key, .. }
                if *tls
                    && *fingerprint != ClientFingerprint::Chrome
                    && *public_key != [0; 32]
                    && !server_name.contains('_')
                    && matches!(ServerName::try_from(server_name), Ok(ServerName::DnsName(_)))
                    && !skip_cert_verify
                    && matches!(transport, StreamTransport::Tcp)
                    && smux.is_none() =>
            {
                Ok(())
            }
            VlessTlsProfile::RealityVision { .. } => Err(ProxyError::Unsupported(
                "VLESS REALITY Vision requires a Safari or iOS profile, a valid DNS cover name, a public key, and verified TLS over TCP without smux [vless-vision-transport]".into(),
            )),
        }
    }
}

async fn direct_connect(target: &Target, dialer: &Dialer) -> Result<TcpStream> {
    match &target.host {
        TargetHost::Ip(ip) => {
            dialer
                .connect_addr(std::net::SocketAddr::new(*ip, target.port))
                .await
        }
        TargetHost::Domain(domain) => dialer.connect_direct(domain, target.port).await,
    }
}

struct DirectUdpSession {
    socket: UdpSocket,
}

impl DirectUdpSession {
    fn new(socket: UdpSocket) -> Self {
        Self { socket }
    }
}

#[async_trait]
impl UdpSession for DirectUdpSession {
    async fn send(&mut self, payload: &[u8]) -> Result<()> {
        self.socket.send(payload).await?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        recv_datagram(&self.socket, None, |datagram| Ok(datagram.to_vec())).await
    }
}

async fn direct_udp_connect(target: &Target, dialer: &Dialer) -> Result<UdpSocket> {
    match &target.host {
        TargetHost::Ip(ip) => {
            dialer
                .connect_udp_addr(SocketAddr::new(*ip, target.port))
                .await
        }
        TargetHost::Domain(domain) => dialer.connect_udp_direct(domain, target.port).await,
    }
}

struct Socks5UdpSession {
    socket: UdpSocket,
    relay: SocketAddr,
    target: Target,
    _control: TcpStream,
}

#[async_trait]
impl UdpSession for Socks5UdpSession {
    async fn send(&mut self, payload: &[u8]) -> Result<()> {
        let mut datagram = Vec::with_capacity(3 + 1 + 255 + 2 + payload.len());
        datagram.extend_from_slice(&[0x00, 0x00, 0x00]);
        encode_socks_addr(&self.target, &mut datagram)?;
        datagram.extend_from_slice(payload);
        if datagram.len() > MAX_UDP_DATAGRAM {
            return Err(ProxyError::Protocol(format!(
                "SOCKS5 UDP datagram is {} bytes, maximum is {MAX_UDP_DATAGRAM}",
                datagram.len()
            )));
        }
        self.socket.send_to(&datagram, self.relay).await?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            // An empty payload can be a valid reply, so track a match separately.
            let mut matched = false;
            let reply = recv_datagram(&self.socket, Some(self.relay), |datagram| {
                let Some(payload) = socks5_udp_reply(datagram, &self.target)? else {
                    return Ok(Vec::new());
                };
                matched = true;
                Ok(payload.to_vec())
            })
            .await?;
            if matched {
                return Ok(reply);
            }
        }
    }
}

fn socks5_udp_reply<'a>(datagram: &'a [u8], target: &Target) -> Result<Option<&'a [u8]>> {
    if datagram.len() < 4 {
        return Err(ProxyError::Protocol(
            "truncated SOCKS5 UDP reply".to_string(),
        ));
    }
    if datagram[0] != 0 || datagram[1] != 0 {
        return Err(ProxyError::Protocol(
            "invalid SOCKS5 UDP reserved bytes".to_string(),
        ));
    }
    if datagram[2] != 0 {
        return Err(ProxyError::Unsupported(
            "fragmented SOCKS5 UDP replies are not supported".to_string(),
        ));
    }
    let (source, consumed) = decode_socks_addr(&datagram[3..])?;
    if source.port != target.port {
        return Ok(None);
    }
    let matches = match (&target.host, &source.host) {
        (TargetHost::Ip(target), TargetHost::Ip(ip)) => target.to_canonical() == ip.to_canonical(),
        (TargetHost::Ip(_), TargetHost::Domain(_)) => false,
        // The relay resolves domain targets and may return the resulting IP.
        (TargetHost::Domain(_), TargetHost::Ip(_)) => true,
        (TargetHost::Domain(target), TargetHost::Domain(domain)) => target
            .strip_suffix('.')
            .unwrap_or(target)
            .eq_ignore_ascii_case(domain.strip_suffix('.').unwrap_or(domain)),
    };
    Ok(matches.then_some(&datagram[3 + consumed..]))
}

struct Socks5Bound {
    host: TargetHost,
    port: u16,
}

async fn socks5_connect(
    mut stream: TcpStream,
    target: &Target,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<TcpStream> {
    socks5_authenticate(&mut stream, username, password).await?;
    let _bound = socks5_request(&mut stream, 0x01, Some(target)).await?;
    Ok(stream)
}

async fn socks5_udp_associate(
    mut stream: TcpStream,
    target: &Target,
    username: Option<&str>,
    password: Option<&str>,
    dialer: &Dialer,
) -> Result<Box<dyn UdpSession>> {
    let bound = timeout(UDP_HANDSHAKE_TIMEOUT, async {
        socks5_authenticate(&mut stream, username, password).await?;
        socks5_request(&mut stream, SOCKS5_UDP_ASSOCIATE, None).await
    })
    .await
    .map_err(|_| ProxyError::Timeout("SOCKS5 UDP ASSOCIATE".to_string()))??;

    if bound.port == 0 {
        return Err(ProxyError::Protocol(
            "SOCKS5 UDP relay returned port zero".to_string(),
        ));
    }
    let peer = stream.peer_addr()?;
    let relay = match bound.host {
        TargetHost::Ip(ip) if ip.is_unspecified() => SocketAddr::new(peer.ip(), bound.port),
        TargetHost::Ip(ip) => SocketAddr::new(ip, bound.port),
        TargetHost::Domain(domain) => dialer
            .resolve_proxy_addresses(&domain, bound.port)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| {
                ProxyError::Protocol(format!(
                    "SOCKS5 UDP relay host `{domain}` resolved to no addresses"
                ))
            })?,
    };

    let socket = dialer.bind_udp(relay).await?;
    Ok(Box::new(Socks5UdpSession {
        socket,
        relay,
        target: target.clone(),
        _control: stream,
    }))
}

async fn socks5_authenticate(
    stream: &mut TcpStream,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<()> {
    let method = if username.is_some() { 0x02 } else { 0x00 };
    stream.write_all(&[0x05, 0x01, method]).await?;
    let mut selection = [0u8; 2];
    stream.read_exact(&mut selection).await?;
    if selection[0] != 0x05 || selection[1] != method {
        return Err(ProxyError::Protocol(format!(
            "SOCKS proxy selected authentication method {}",
            selection[1]
        )));
    }

    if method == 0x02 {
        let username = username.ok_or_else(|| {
            ProxyError::Protocol("SOCKS proxy requested username authentication".to_string())
        })?;
        if username.len() > 255 {
            return Err(ProxyError::Protocol(
                "SOCKS username is longer than 255 bytes".to_string(),
            ));
        }
        let password = password.unwrap_or("");
        if password.len() > 255 {
            return Err(ProxyError::Protocol(
                "SOCKS password is longer than 255 bytes".to_string(),
            ));
        }
        let mut auth = Vec::with_capacity(3 + username.len() + password.len());
        auth.push(0x01);
        auth.push(username.len() as u8);
        auth.extend_from_slice(username.as_bytes());
        auth.push(password.len() as u8);
        auth.extend_from_slice(password.as_bytes());
        stream.write_all(&auth).await?;
        let mut status = [0u8; 2];
        stream.read_exact(&mut status).await?;
        if status[1] != 0x00 {
            return Err(ProxyError::Protocol(format!(
                "SOCKS authentication failed with status {}",
                status[1]
            )));
        }
    }
    Ok(())
}

async fn socks5_request(
    stream: &mut TcpStream,
    command: u8,
    target: Option<&Target>,
) -> Result<Socks5Bound> {
    let mut request = Vec::with_capacity(10 + 255);
    request.extend_from_slice(&[0x05, command, 0x00]);
    match target {
        Some(target) => encode_socks_addr(target, &mut request)?,
        // UDP ASSOCIATE uses the unspecified address and port when the client
        // does not know which local address it will send from.
        None => request.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    }
    stream.write_all(&request).await?;

    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 0x05 {
        return Err(ProxyError::Protocol(format!(
            "unexpected SOCKS reply version {}",
            reply[0]
        )));
    }
    if command == SOCKS5_UDP_ASSOCIATE && reply[1] == 0x07 {
        return Err(ProxyError::Unsupported(
            "SOCKS request failed with reply 7 (UDP ASSOCIATE command not supported)".into(),
        ));
    }
    if reply[1] != 0x00 {
        return Err(ProxyError::Protocol(format!(
            "SOCKS request failed with reply {}",
            reply[1]
        )));
    }

    let host = match reply[3] {
        0x01 => {
            let mut address = [0u8; 4];
            stream.read_exact(&mut address).await?;
            TargetHost::Ip(std::net::Ipv4Addr::from(address).into())
        }
        0x03 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            if length[0] == 0 {
                return Err(ProxyError::Protocol(
                    "SOCKS reply has an empty domain".to_string(),
                ));
            }
            let mut address = vec![0u8; length[0] as usize];
            stream.read_exact(&mut address).await?;
            let domain = String::from_utf8(address).map_err(|_| {
                ProxyError::Protocol("SOCKS reply domain is not valid UTF-8".to_string())
            })?;
            TargetHost::Domain(domain)
        }
        0x04 => {
            let mut address = [0u8; 16];
            stream.read_exact(&mut address).await?;
            TargetHost::Ip(std::net::Ipv6Addr::from(address).into())
        }
        other => {
            return Err(ProxyError::Protocol(format!(
                "SOCKS reply has unsupported address type {other}"
            )));
        }
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(Socks5Bound {
        host,
        port: u16::from_be_bytes(port),
    })
}

async fn http_connect<S: AsyncStream>(
    mut stream: S,
    target: &Target,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<S> {
    let authority = target.authority();
    let mut request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(username) = username {
        let credentials = format!("{username}:{}", password.unwrap_or(""));
        let encoded = base64::engine::general_purpose::STANDARD.encode(credentials);
        request.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    request.push_str("\r\n");

    let head = timeout(HTTP_CONNECT_TIMEOUT, async {
        stream.write_all(request.as_bytes()).await?;
        http::read_head(&mut stream, 16 * 1024).await
    })
    .await
    .map_err(|_| ProxyError::Timeout("HTTP CONNECT handshake".into()))??;
    let status = http::status_code(&head).ok_or_else(|| {
        ProxyError::Protocol("HTTP proxy returned a malformed status line".to_string())
    })?;
    if status != 200 {
        return Err(ProxyError::Protocol(format!(
            "HTTP proxy returned status {status}"
        )));
    }

    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supports_udp_by_protocol() {
        let server = "proxy.example.invalid";
        let socks = Outbound::Socks5 {
            server: server.into(),
            port: 1080,
            username: None,
            password: None,
        };
        let http = Outbound::Http {
            server: server.into(),
            port: 8080,
            username: None,
            password: None,
        };
        assert!(Outbound::Direct.supports_udp());
        assert!(!Outbound::Reject.supports_udp());
        assert!(socks.supports_udp());
        assert!(!http.supports_udp());
        let hy2 = Hysteria2Outbound::new(server, 443, "test", None, false, None);
        let tuic = TuicOutbound::new(server, 443, [1; 16], "test", None);
        assert!(Outbound::Hysteria2(hy2).supports_udp());
        assert!(Outbound::Tuic(tuic).supports_udp());
    }

    #[test]
    fn supports_udp_checks_shadowsocks_method() {
        let ss = |method: &str| Outbound::Shadowsocks {
            server: "proxy.example.invalid".into(),
            port: 8388,
            method: method.into(),
            password: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
        };
        assert!(ss("aes-128-gcm").supports_udp());
        assert!(ss("2022-blake3-aes-128-gcm").supports_udp());
        assert!(!ss("none").supports_udp());
    }

    #[test]
    fn supports_udp_distinguishes_trojan_grpc_from_h2() {
        let trojan = |transport| Outbound::Trojan {
            server: "proxy.example.invalid".into(),
            port: 443,
            password: "test".into(),
            sni: None,
            skip_cert_verify: false,
            transport,
            smux: None,
        };
        let grpc = Http2Options::Grpc(crate::GrpcOptions::new(None, None).unwrap());
        let h2 = Http2Options::H2(crate::H2Options::new(vec![], None).unwrap());
        assert!(trojan(StreamTransport::Http2(grpc)).supports_udp());
        assert!(!trojan(StreamTransport::Http2(h2)).supports_udp());
    }

    #[test]
    fn supports_udp_respects_vless_mode_and_flow() {
        let vless = |udp, tls_profile| Outbound::Vless {
            server: "proxy.example.invalid".into(),
            port: 443,
            uuid: "11111111-1111-4111-8111-111111111111".into(),
            tls: true,
            sni: None,
            skip_cert_verify: false,
            tls_profile,
            udp,
            transport: StreamTransport::Tcp,
            smux: None,
        };
        let vision = VlessTlsProfile::RealityVision {
            fingerprint: ClientFingerprint::Safari,
            public_key: [1; 32],
            short_id: [0; 8],
        };
        assert!(!vless(VlessUdpMode::Disabled, VlessTlsProfile::Default).supports_udp());
        assert!(vless(VlessUdpMode::Plain, VlessTlsProfile::Default).supports_udp());
        assert!(vless(VlessUdpMode::Xudp, VlessTlsProfile::Default).supports_udp());
        assert!(!vless(VlessUdpMode::Plain, vision).supports_udp());
        assert!(vless(VlessUdpMode::Xudp, vision).supports_udp());
    }

    #[tokio::test(start_paused = true)]
    async fn http_connect_times_out_on_blocked_write_or_silent_proxy() -> Result<()> {
        let target = Target::parse_authority("127.0.0.1:443")?;
        // One byte stalls the write. The larger buffer accepts the entire request.
        for capacity in [1, 1024] {
            let (stream, _proxy) = tokio::io::duplex(capacity);
            let start = tokio::time::Instant::now();
            let connect = http_connect(stream, &target, Some("alice"), Some("secret"));
            let result = timeout(Duration::from_secs(11), connect)
                .await
                .expect("CONNECT must time out");
            assert!(
                matches!(result, Err(ProxyError::Timeout(context)) if context == "HTTP CONNECT handshake")
            );
            assert!(start.elapsed() >= Duration::from_secs(10));
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn http_connect_partial_response_shares_the_request_deadline() -> Result<()> {
        let target = Target::parse_authority("127.0.0.1:443")?;
        let (stream, mut proxy) = tokio::io::duplex(16);
        let respond = async {
            // Hold up the request write before sending an incomplete head in stages.
            tokio::time::sleep(Duration::from_secs(4)).await;
            http::read_head(&mut proxy, 1024).await?;
            proxy.write_all(b"HTTP/1.1 ").await?;
            tokio::time::sleep(Duration::from_secs(4)).await;
            proxy.write_all(b"200 OK\r\n").await?;
            Ok::<_, ProxyError>(())
        };
        let (result, progress) = timeout(Duration::from_secs(11), async {
            tokio::join!(http_connect(stream, &target, None, None), respond)
        })
        .await
        .expect("progress must not extend CONNECT");
        progress?;
        assert!(matches!(result, Err(ProxyError::Timeout(_))));
        Ok(())
    }

    #[tokio::test]
    async fn http_connect_preserves_tunnel_data_and_allows_idle_streams() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let outbound = Outbound::Http {
            server: "127.0.0.1".into(),
            port: listener.local_addr()?.port(),
            username: None,
            password: None,
        };
        let target = Target::parse_authority("127.0.0.1:443")?;
        let dialer = Dialer::default();
        let respond = async {
            let (mut proxy, _) = listener.accept().await?;
            let request = http::read_head(&mut proxy, 1024).await?;
            assert!(request.starts_with(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n"));
            proxy.write_all(b"HTTP/1.1 200 OK\r\n\r\ndata").await?;
            Ok::<_, ProxyError>(proxy)
        };
        let wait = Duration::from_secs(2);
        let (mut tunnel, mut proxy) = timeout(wait, async {
            tokio::try_join!(outbound.connect(&target, &dialer), respond)
        })
        .await
        .expect("CONNECT response")?;
        let mut bytes = [0; 4];
        timeout(wait, tunnel.read_exact(&mut bytes))
            .await
            .expect("first tunnel bytes")?;
        assert_eq!(&bytes, b"data");

        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(30)).await;
        tokio::time::resume();
        timeout(wait, async {
            tunnel.write_all(b"ping").await?;
            proxy.read_exact(&mut bytes).await?;
            assert_eq!(&bytes, b"ping");
            proxy.write_all(b"pong").await?;
            tunnel.read_exact(&mut bytes).await?;
            assert_eq!(&bytes, b"pong");
            Ok(())
        })
        .await
        .expect("idle tunnel")
    }

    #[tokio::test]
    async fn direct_udp_pending_receives_can_interleave_and_cancel() -> Result<()> {
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        let mut a = DirectUdpSession::new(UdpSocket::bind("127.0.0.1:0").await?);
        let mut b = DirectUdpSession::new(UdpSocket::bind("127.0.0.1:0").await?);
        a.socket.connect(peer.local_addr()?).await?;
        b.socket.connect(peer.local_addr()?).await?;
        let addr_a = a.socket.local_addr()?;
        let addr_b = b.socket.local_addr()?;
        let mut pending = a.recv();
        let mut cancelled = b.recv();
        std::future::poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            assert!(cancelled.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(cancelled);

        let wait = Duration::from_secs(2);
        let maximum = vec![0xa5; 65_535 - 20 - 8]; // IPv4 and UDP headers
        peer.send_to(&maximum, addr_b).await?;
        let reply = timeout(wait, b.recv()).await.expect("maximum reply")?;
        peer.send_to(&[], addr_a).await?;
        assert!(
            timeout(wait, pending)
                .await
                .expect("empty reply")?
                .is_empty()
        );
        peer.send_to(b"short", addr_a).await?;
        assert_eq!(
            timeout(wait, a.recv()).await.expect("short reply")?,
            b"short"
        );
        assert_eq!(reply, maximum);
        Ok(())
    }

    #[tokio::test]
    async fn only_socks5_udp_associate_reply_seven_is_unsupported() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let target = Target::parse_authority("192.0.2.1:443")?;
        for (command, reply, unsupported) in [
            (0x03, 0x07, true),
            (0x03, 0x02, false),
            (0x03, 0x08, false),
            (0x01, 0x07, false),
        ] {
            let mut stream = TcpStream::connect(listener.local_addr()?).await?;
            let (mut peer, _) = listener.accept().await?;
            peer.write_all(&[5, reply, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            let request = socks5_request(&mut stream, command, (command == 1).then_some(&target));
            let error = timeout(Duration::from_secs(2), request)
                .await
                .expect("SOCKS reply")
                .err()
                .expect("request refused");
            if unsupported {
                assert!(matches!(error, ProxyError::Unsupported(_)), "{error}");
            } else {
                assert!(matches!(error, ProxyError::Protocol(_)), "{error}");
            }
        }
        Ok(())
    }

    async fn socks5_udp_session(target: &str) -> Result<(Socks5UdpSession, UdpSocket)> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let control = TcpStream::connect(listener.local_addr()?).await?;
        let relay = UdpSocket::bind("127.0.0.1:0").await?;
        let session = Socks5UdpSession {
            socket: UdpSocket::bind("127.0.0.1:0").await?,
            relay: relay.local_addr()?,
            target: Target::parse_authority(target)?,
            _control: control,
        };
        Ok((session, relay))
    }

    #[tokio::test]
    async fn socks5_udp_skips_unrelated_replies_from_the_relay() -> Result<()> {
        for (target, unrelated, expected) in [
            ("192.0.2.1:443", "192.0.2.2:443", "[::ffff:192.0.2.1]:443"),
            ("[::ffff:192.0.2.1]:443", "192.0.2.1:53", "192.0.2.1:443"),
            ("[2001:db8::1]:443", "other.test:443", "[2001:db8::1]:443"),
            ("Example.test.:443", "other.test:443", "example.TEST:443"),
            ("example.test:443", "192.0.2.1:53", "192.0.2.1:443"),
        ] {
            let (mut session, relay) = socks5_udp_session(target).await?;
            for source in [unrelated, expected] {
                let mut reply = vec![0, 0, 0];
                encode_socks_addr(&Target::parse_authority(source)?, &mut reply)?;
                reply.extend_from_slice(source.as_bytes());
                relay.send_to(&reply, session.socket.local_addr()?).await?;
            }
            let reply = timeout(Duration::from_secs(2), session.recv())
                .await
                .expect("matching relay reply")?;
            assert_eq!(reply, expected.as_bytes(), "target {target}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn socks5_udp_filters_source_before_decoding() -> Result<()> {
        let (mut session, relay) = socks5_udp_session("127.0.0.1:53").await?;
        let other = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = session.socket.local_addr()?;
        let mut header = vec![0, 0, 0];
        encode_socks_addr(&session.target, &mut header)?;
        let mut spoof = header.clone();
        spoof.extend_from_slice(b"spoof");
        other.send_to(&[], addr).await?;
        other.send_to(&spoof, addr).await?;
        relay.send_to(&header, addr).await?;
        let wait = Duration::from_secs(2);
        assert!(
            timeout(wait, session.recv())
                .await
                .expect("relay reply")?
                .is_empty()
        );
        relay.send_to(&[], addr).await?;
        assert!(matches!(
            timeout(wait, session.recv()).await.expect("bad reply"),
            Err(ProxyError::Protocol(_))
        ));
        Ok(())
    }

    #[test]
    fn reality_transport_requires_a_dns_cover_name() {
        let cover = "cover.example.invalid";
        for (server, sni, valid) in [
            (cover, None, true),
            ("192.0.2.1", Some(cover), true),
            ("192.0.2.1", None, false),
            ("2001:db8::1", None, false),
            (cover, Some("192.0.2.1"), false),
            (cover, Some("invalid_name.example.invalid"), false),
            (cover, Some(""), false),
        ] {
            let outbound = Outbound::Vless {
                server: server.into(),
                port: 443,
                uuid: "11111111-1111-4111-8111-111111111111".into(),
                tls: true,
                sni: sni.map(str::to_owned),
                skip_cert_verify: false,
                udp: VlessUdpMode::Xudp,
                tls_profile: VlessTlsProfile::RealityVision {
                    fingerprint: ClientFingerprint::Safari,
                    public_key: [1; 32],
                    short_id: [0; 8],
                },
                transport: StreamTransport::Tcp,
                smux: None,
            };
            let result = outbound.validate_vless_transport();
            assert_eq!(result.is_ok(), valid, "{server} with SNI {sni:?}");
            assert_eq!(outbound.supports_udp(), valid, "{server} with SNI {sni:?}");
            if let Err(error) = result {
                assert!(error.to_string().contains("[vless-vision-transport]"));
            }
        }
    }
}
