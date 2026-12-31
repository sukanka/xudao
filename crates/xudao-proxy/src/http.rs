use std::net::IpAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest};
use tokio::net::TcpStream;

use crate::error::{ProxyError, Result};
use crate::target::{Target, TargetHost, parse_port};

/// Overall budget for reading an HTTP request head from a client.
pub(crate) const HEAD_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct RequestHead<'a> {
    pub method: &'a str,
    pub target: &'a str,
}

/// Parse the request line of an HTTP/1.x request head.
pub(crate) fn parse_request_head(head: &[u8]) -> Option<RequestHead<'_>> {
    let text = std::str::from_utf8(head).ok()?;
    let line = text.split("\r\n").next()?;
    let mut parts = line.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some()
        || method.is_empty()
        || target.is_empty()
        || !version.starts_with("HTTP/1.")
    {
        return None;
    }
    Some(RequestHead { method, target })
}

/// Parse an absolute-form `http://` request target into a connection target.
pub(crate) fn parse_forward_target(uri: &str) -> Result<Target> {
    let Some((scheme, rest)) = uri.split_once("://") else {
        return Err(ProxyError::Protocol(
            "HTTP proxy requests must use CONNECT or an absolute http:// URI".to_string(),
        ));
    };
    if !scheme.eq_ignore_ascii_case("http") {
        return Err(ProxyError::Unsupported(format!(
            "absolute URI scheme `{scheme}` is not supported by the mixed inbound; use CONNECT for TLS"
        )));
    }

    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() || authority.contains('@') {
        return Err(ProxyError::Protocol(
            "invalid HTTP absolute-form authority".to_string(),
        ));
    }

    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, rest) = rest
            .split_once(']')
            .ok_or_else(|| ProxyError::Protocol(format!("invalid IPv6 authority: {authority}")))?;
        let port = match rest.strip_prefix(':') {
            Some(port) => parse_port(port)?,
            None if rest.is_empty() => 80,
            None => {
                return Err(ProxyError::Protocol(format!(
                    "invalid authority: {authority}"
                )));
            }
        };
        let ip = host.parse::<IpAddr>().map_err(|error| {
            ProxyError::Protocol(format!("invalid IPv6 address `{host}`: {error}"))
        })?;
        return Target::new(TargetHost::Ip(ip), port);
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => {
                if host.contains(':') {
                    return Err(ProxyError::Protocol(format!(
                        "IPv6 target must be bracketed: {authority}"
                    )));
                }
                (host, parse_port(port)?)
            }
            None => (authority, 80),
        }
    };
    let host = parse_host(host)?;
    Target::new(host, port)
}

fn parse_host(host: &str) -> Result<TargetHost> {
    if host.is_empty() {
        return Err(ProxyError::Protocol(
            "HTTP target host is empty or not ASCII".to_string(),
        ));
    }
    if !host.is_ascii() {
        // Target::new applies strict IDNA validation before routing.
        return Ok(TargetHost::Domain(host.to_owned()));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(TargetHost::Ip(ip));
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 {
        return Err(ProxyError::Protocol(
            "HTTP target host is not a valid domain".to_string(),
        ));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(ProxyError::Protocol(format!(
                "HTTP target host `{host}` is not a valid domain"
            )));
        }
    }
    Ok(TargetHost::Domain(host.to_ascii_lowercase()))
}

/// Read an HTTP head without consuming it from the stream.
///
/// The buffer starts small and only grows when a peek fills it without
/// exposing the terminating CRLFCRLF, so idle handshakes stay cheap. The
/// returned vector holds exactly the head and never takes bytes from the
/// socket.
pub(crate) async fn peek_head(
    stream: &TcpStream,
    limit: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    match tokio::time::timeout(timeout, peek_head_inner(stream, limit)).await {
        Ok(result) => result,
        Err(_) => Err(ProxyError::Protocol(
            "timed out waiting for the HTTP request head".to_string(),
        )),
    }
}

async fn peek_head_inner(stream: &TcpStream, limit: usize) -> Result<Vec<u8>> {
    const INITIAL: usize = 512;
    let closed =
        || ProxyError::Protocol("connection closed before the HTTP request head".to_string());
    let mut buffer = vec![0u8; INITIAL.min(limit)];
    // Bytes before this offset were already searched. The three-byte overlap
    // catches an end marker split across two peeks.
    let mut searched = 0usize;
    let mut after_shutdown = false;
    loop {
        let available = stream.peek(&mut buffer).await?;
        if available == 0 {
            return Err(closed());
        }
        let start = searched.min(available).saturating_sub(3);
        if let Some(position) = buffer[start..available]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            let end = start + position + 4;
            buffer.truncate(end);
            return Ok(buffer);
        }
        searched = available;
        if available >= limit {
            return Err(ProxyError::Protocol(format!(
                "HTTP header exceeds {limit} bytes"
            )));
        }
        if available == buffer.len() {
            // A full buffer may hide the rest of the head. Grow and peek again
            // without waiting, since the data may already be queued.
            let grown = buffer.len().saturating_mul(2).min(limit);
            buffer.resize(grown, 0);
            continue;
        }
        if after_shutdown {
            return Err(closed());
        }
        if stream.ready(Interest::READABLE).await?.is_read_closed() {
            // Data and FIN can arrive together, so re-peek once before failing.
            after_shutdown = true;
            continue;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

pub(crate) async fn read_head<S>(stream: &mut S, limit: usize) -> Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = Vec::with_capacity(512);
    let mut byte = [0u8; 1];

    loop {
        if buffer.len() >= limit {
            return Err(ProxyError::Protocol(format!(
                "HTTP header exceeds {limit} bytes"
            )));
        }
        stream.read_exact(&mut byte).await?;
        buffer.push(byte[0]);
        if buffer.ends_with(b"\r\n\r\n") {
            return Ok(buffer);
        }
    }
}

pub(crate) async fn write_status<S>(stream: &mut S, status: &str) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let response = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    stream.write_all(response.as_bytes()).await?;
    Ok(())
}

pub(crate) fn status_code(head: &[u8]) -> Option<u16> {
    let text = std::str::from_utf8(head).ok()?;
    let line = text.lines().next()?;
    let mut parts = line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_request_line() {
        let head = b"GET http://example.com/path HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let request = parse_request_head(head).expect("request head");
        assert_eq!(request.method, "GET");
        assert_eq!(request.target, "http://example.com/path");

        assert!(parse_request_head(b"GET / HTTP/2.0\r\n\r\n").is_none());
        assert!(parse_request_head(b"GET / HTTP/1.1 extra\r\n\r\n").is_none());
        assert!(parse_request_head(b"\r\n\r\n").is_none());
    }

    #[test]
    fn parses_absolute_http_targets() {
        let target = parse_forward_target("http://example.com/path").expect("target");
        assert_eq!(target.domain(), Some("example.com"));
        assert_eq!(target.port, 80);

        let target = parse_forward_target("HTTP://Example.COM:8080/path?x=1").expect("target");
        assert_eq!(target.domain(), Some("example.com"));
        assert_eq!(target.port, 8080);

        let target = parse_forward_target("http://[::1]:8080/").expect("ipv6 target");
        assert_eq!(target.ip(), Some("::1".parse().expect("ipv6")));
        assert_eq!(target.port, 8080);

        let target = parse_forward_target("http://[::1]/path").expect("ipv6 target");
        assert_eq!(target.port, 80);

        let target = parse_forward_target("http://127.0.0.1:81/").expect("ipv4 target");
        assert_eq!(target.ip(), Some("127.0.0.1".parse().expect("ipv4")));
        assert_eq!(target.port, 81);
    }

    #[test]
    fn rejects_unsupported_forward_targets() {
        assert!(parse_forward_target("https://example.com/").is_err());
        assert!(parse_forward_target("ftp://example.com/").is_err());
        assert!(parse_forward_target("/origin-form").is_err());
        assert!(parse_forward_target("http://user@example.com/").is_err());
        assert!(parse_forward_target("http://example.com:0/").is_err());
        assert!(parse_forward_target("http://bad..example/").is_err());
        assert!(parse_forward_target("http://[2001:db8::1/").is_err());
        assert!(parse_forward_target("http://:80/").is_err());
    }

    #[tokio::test]
    async fn peek_head_grows_across_the_initial_buffer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let writer = tokio::spawn(async move {
            let mut client = TcpStream::connect(address).await.unwrap();
            // Put CRLFCRLF across the 512-byte initial buffer.
            client.write_all(&[b'A'; 510]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            client.write_all(b"\r\n\r\n").await.unwrap();
            client
        });
        let (mut server, _) = listener.accept().await.unwrap();
        let head = peek_head(&server, 16 * 1024, Duration::from_secs(2))
            .await
            .expect("fragmented head");
        assert_eq!(head.len(), 514);
        assert!(head.ends_with(b"\r\n\r\n"));
        // The head remains in the socket for the caller to consume.
        let mut consumed = vec![0u8; head.len()];
        server.read_exact(&mut consumed).await.unwrap();
        assert_eq!(consumed, head);
        drop(writer.await.unwrap());
    }

    #[tokio::test]
    async fn peek_head_enforces_the_exact_limit() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let limit = 16 * 1024;

        let mut at_limit = vec![b'A'; limit - 4];
        at_limit.extend_from_slice(b"\r\n\r\n");
        let mut client = TcpStream::connect(address).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        client.write_all(&at_limit).await.unwrap();
        assert_eq!(
            peek_head(&server, limit, Duration::from_secs(2))
                .await
                .expect("head at limit"),
            at_limit
        );

        let mut over_limit = vec![b'A'; limit];
        over_limit.extend_from_slice(b"\r\n\r\n");
        let mut client = TcpStream::connect(address).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        client.write_all(&over_limit).await.unwrap();
        let error = peek_head(&server, limit, Duration::from_secs(2))
            .await
            .expect_err("head over limit");
        assert!(matches!(error, ProxyError::Protocol(message) if message.contains("exceeds")));
    }

    // Linux epoll reports EPOLLRDHUP with EPOLLIN, so the close is visible with buffered data.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn peek_head_rejects_a_partial_head_followed_by_fin_without_waiting_for_the_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(address).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        client
            .write_all(b"GET http://example.test/ HTTP/1.1\r\nHost: exa")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            peek_head(&server, 16 * 1024, Duration::from_secs(10)),
        )
        .await
        .expect("partial head plus FIN waited for the absolute timeout")
        .expect_err("truncated head");
        assert!(matches!(error, ProxyError::Protocol(message) if message.contains("closed")));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn peek_head_accepts_a_full_head_above_the_initial_buffer_after_fin() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(address).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let mut head = vec![b'A'; 596];
        head.extend_from_slice(b"\r\n\r\n");
        client.write_all(&head).await.unwrap();
        client.shutdown().await.unwrap();
        let peeked = tokio::time::timeout(
            Duration::from_secs(2),
            peek_head(&server, 16 * 1024, Duration::from_secs(2)),
        )
        .await
        .expect("head plus FIN")
        .expect("complete head delivered with FIN");
        assert_eq!(peeked, head);
        // The head stays in the socket for the caller to consume after the FIN.
        let mut consumed = vec![0u8; peeked.len()];
        server.read_exact(&mut consumed).await.unwrap();
        assert_eq!(consumed, head);
    }
}
