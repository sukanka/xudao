use std::net::SocketAddr;

use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

use crate::error::{ProxyError, Result};
use crate::http;
use crate::target::{Target, TargetHost};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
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
}

impl Outbound {
    pub async fn connect(&self, target: &Target) -> Result<TcpStream> {
        match self {
            Self::Direct => direct_connect(target).await,
            Self::Reject => Err(ProxyError::Rejected),
            Self::Socks5 {
                server,
                port,
                username,
                password,
            } => {
                let stream = connect_host(server, *port).await?;
                socks5_connect(stream, target, username.as_deref(), password.as_deref()).await
            }
            Self::Http {
                server,
                port,
                username,
                password,
            } => {
                let stream = connect_host(server, *port).await?;
                http_connect(stream, target, username.as_deref(), password.as_deref()).await
            }
        }
    }
}

async fn direct_connect(target: &Target) -> Result<TcpStream> {
    match &target.host {
        TargetHost::Ip(ip) => connect_addr(SocketAddr::new(*ip, target.port)).await,
        TargetHost::Domain(domain) => connect_host(domain, target.port).await,
    }
}

async fn connect_host(host: &str, port: u16) -> Result<TcpStream> {
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|error| ProxyError::Connect(format!("{host}:{port}: {error}")))?;

    let mut last_error = None;
    for addr in addrs {
        match connect_addr(addr).await {
            Ok(stream) => return Ok(stream),
            Err(ProxyError::Io(error)) => last_error = Some(error),
            Err(ProxyError::Connect(error)) => {
                last_error = Some(std::io::Error::other(error));
            }
            Err(error) => return Err(error),
        }
    }

    Err(ProxyError::Connect(match last_error {
        Some(error) => format!("{host}:{port}: {error}"),
        None => format!("{host}:{port}: no addresses returned"),
    }))
}

async fn connect_addr(addr: SocketAddr) -> Result<TcpStream> {
    match timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            stream.set_nodelay(true)?;
            Ok(stream)
        }
        Ok(Err(error)) => Err(ProxyError::Io(error)),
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
