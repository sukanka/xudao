use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine as _;
use rsteria2::ReconnectableClient;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

use crate::error::{ProxyError, Result};
use crate::http;
use crate::target::{Target, TargetHost};
use crate::ws::WsOptions as WebSocketOptions;
use crate::{BoxedStream, shadowsocks, trojan, vless, vmess};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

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
        ws: Option<WebSocketOptions>,
    },
    Vless {
        server: String,
        port: u16,
        uuid: String,
        tls: bool,
        sni: Option<String>,
        skip_cert_verify: bool,
        ws: Option<WebSocketOptions>,
    },
    Vmess {
        server: String,
        port: u16,
        uuid: String,
        cipher: String,
        tls: bool,
        sni: Option<String>,
        skip_cert_verify: bool,
        ws: Option<WebSocketOptions>,
    },
    Hysteria2(Hysteria2Outbound),
}

#[derive(Clone)]
pub struct Hysteria2Outbound {
    client: Arc<ReconnectableClient>,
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
        let server_addr = if server.starts_with('[') || !server.contains(':') {
            format!("{server}:{port}")
        } else {
            format!("[{server}]:{port}")
        };
        let config = rsteria2::Config {
            server_addr,
            server_name: sni.unwrap_or_default().to_string(),
            auth: password.to_string(),
            insecure: skip_cert_verify,
            obfs_password: obfs_password.unwrap_or_default().to_string(),
            ..Default::default()
        };
        Self {
            client: Arc::new(ReconnectableClient::new(config)),
        }
    }

    async fn connect(&self, target: &Target) -> Result<BoxedStream> {
        let stream = self
            .client
            .tcp_connect(&target.authority())
            .await
            .map_err(|error| ProxyError::Connect(format!("hysteria2: {error}")))?;
        Ok(Box::new(stream))
    }
}

impl Outbound {
    pub async fn connect(&self, target: &Target, mark: Option<u32>) -> Result<BoxedStream> {
        match self {
            Self::Direct => Ok(Box::new(direct_connect(target, mark).await?)),
            Self::Reject => Err(ProxyError::Rejected),
            Self::Socks5 {
                server,
                port,
                username,
                password,
            } => {
                let stream = connect_host(server, *port, mark).await?;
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
                let stream = connect_host(server, *port, mark).await?;
                let stream =
                    http_connect(stream, target, username.as_deref(), password.as_deref()).await?;
                Ok(Box::new(stream))
            }
            Self::Shadowsocks {
                server,
                port,
                method,
                password,
            } => shadowsocks::connect(server, *port, method, password, target, mark).await,
            Self::Trojan {
                server,
                port,
                password,
                sni,
                skip_cert_verify,
                ws,
            } => {
                trojan::connect(
                    server,
                    *port,
                    password,
                    sni.as_deref(),
                    *skip_cert_verify,
                    ws.as_ref(),
                    target,
                    mark,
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
                ws,
            } => {
                vless::connect(
                    server,
                    *port,
                    uuid,
                    *tls,
                    sni.as_deref(),
                    *skip_cert_verify,
                    ws.as_ref(),
                    target,
                    mark,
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
                ws,
            } => {
                vmess::connect(
                    server,
                    *port,
                    uuid,
                    cipher,
                    *tls,
                    sni.as_deref(),
                    *skip_cert_verify,
                    ws.as_ref(),
                    target,
                    mark,
                )
                .await
            }
            Self::Hysteria2(settings) => settings.connect(target).await,
        }
    }
}

async fn direct_connect(target: &Target, mark: Option<u32>) -> Result<TcpStream> {
    match &target.host {
        TargetHost::Ip(ip) => connect_addr(SocketAddr::new(*ip, target.port), mark).await,
        TargetHost::Domain(domain) => connect_host(domain, target.port, mark).await,
    }
}

pub(crate) async fn connect_host(host: &str, port: u16, mark: Option<u32>) -> Result<TcpStream> {
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|error| ProxyError::Connect(format!("{host}:{port}: {error}")))?;

    let mut last_error = None;
    for addr in addrs {
        match connect_addr(addr, mark).await {
            Ok(stream) => return Ok(stream),
            Err(ProxyError::Io(error)) => {
                last_error = Some(error.to_string());
            }
            Err(ProxyError::Connect(error)) => {
                last_error = Some(error);
            }
            Err(error) => return Err(error),
        }
    }

    Err(ProxyError::Connect(match last_error {
        Some(error) => format!("{host}:{port}: {error}"),
        None => format!("{host}:{port}: no addresses returned"),
    }))
}

pub(crate) async fn connect_addr(addr: SocketAddr, mark: Option<u32>) -> Result<TcpStream> {
    tracing::debug!(%addr, ?mark, "connecting outbound socket");
    let future = async {
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        socket.set_nonblocking(true)?;
        if let Some(mark) = mark {
            socket.set_mark(mark)?;
        }
        match socket.connect(&addr.into()) {
            Ok(()) => {}
            Err(error)
                if error.raw_os_error() == Some(libc::EINPROGRESS)
                    || error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(ProxyError::Io(error)),
        }
        let stream = TcpStream::from_std(socket.into())?;
        stream.writable().await?;
        if let Some(error) = stream.take_error()? {
            return Err(ProxyError::Io(error));
        }
        stream.set_nodelay(true)?;
        Ok(stream)
    };

    match timeout(CONNECT_TIMEOUT, future).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(ProxyError::Connect(format!("{addr}: connection timed out"))),
    }
}

async fn socks5_connect(
    mut stream: TcpStream,
    target: &Target,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<TcpStream> {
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

    let mut request = Vec::with_capacity(10 + 255);
    request.extend_from_slice(&[0x05, 0x01, 0x00]);
    match &target.host {
        TargetHost::Ip(std::net::IpAddr::V4(ip)) => {
            request.push(0x01);
            request.extend_from_slice(&ip.octets());
        }
        TargetHost::Ip(std::net::IpAddr::V6(ip)) => {
            request.push(0x04);
            request.extend_from_slice(&ip.octets());
        }
        TargetHost::Domain(domain) => {
            if domain.len() > 255 {
                return Err(ProxyError::Protocol(
                    "SOCKS target domain is longer than 255 bytes".to_string(),
                ));
            }
            request.push(0x03);
            request.push(domain.len() as u8);
            request.extend_from_slice(domain.as_bytes());
        }
    }
    request.extend_from_slice(&target.port.to_be_bytes());
    stream.write_all(&request).await?;

    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 0x05 || reply[1] != 0x00 {
        return Err(ProxyError::Protocol(format!(
            "SOCKS CONNECT failed with reply {}",
            reply[1]
        )));
    }
    match reply[3] {
        0x01 => {
            let mut address = [0u8; 4];
            stream.read_exact(&mut address).await?;
        }
        0x03 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            let mut address = vec![0u8; length[0] as usize];
            stream.read_exact(&mut address).await?;
        }
        0x04 => {
            let mut address = [0u8; 16];
            stream.read_exact(&mut address).await?;
        }
        other => {
            return Err(ProxyError::Protocol(format!(
                "SOCKS reply has unsupported address type {other}"
            )));
        }
    }
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;

    Ok(stream)
}

async fn http_connect(
    mut stream: TcpStream,
    target: &Target,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<TcpStream> {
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
    stream.write_all(request.as_bytes()).await?;

    let head = http::read_head(&mut stream, 16 * 1024).await?;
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
