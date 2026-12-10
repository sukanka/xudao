use std::net::IpAddr;
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

use crate::BoxedStream;
use crate::dialer::Dialer;
use crate::error::{ProxyError, Result};
use crate::http;
use crate::outbound::Outbound;
use crate::target::{Target, TargetHost};
use crate::tls::wrap_tls;

pub const DEFAULT_HEALTH_URL: &str = "http://www.gstatic.com/generate_204";

/// Default connect/read timeout for one health check.
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound for a configured health-check timeout.
pub const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_HEAD_BYTES: usize = 16 * 1024;

/// Minimal HTTP URL used by health checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl HttpUrl {
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        let (tls, rest) = if let Some(rest) = input
            .strip_prefix("http://")
            .or_else(|| input.strip_prefix("HTTP://"))
        {
            (false, rest)
        } else if let Some(rest) = input
            .strip_prefix("https://")
            .or_else(|| input.strip_prefix("HTTPS://"))
        {
            (true, rest)
        } else {
            return Err(ProxyError::Protocol(format!(
                "health check URL `{input}` must use http:// or https://"
            )));
        };

        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if authority.is_empty() {
            return Err(ProxyError::Protocol(
                "health check URL is missing a host".to_string(),
            ));
        }
        if authority.contains('@') {
            return Err(ProxyError::Protocol(
                "health check URL must not contain user information".to_string(),
            ));
        }

        let (host, port) = split_authority(authority, tls)?;
        let remainder = &rest[authority_end..];
        let path = match remainder {
            "" => "/".to_string(),
            value if value.starts_with('#') => "/".to_string(),
            value if value.starts_with('?') => format!("/{value}"),
            value => value.split('#').next().unwrap_or("/").to_string(),
        };

        Ok(Self {
            tls,
            host,
            port,
            path,
        })
    }

    fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default_port = if self.tls { 443 } else { 80 };
        if self.port == default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

fn split_authority(authority: &str, tls: bool) -> Result<(String, u16)> {
    let default_port = if tls { 443 } else { 80 };
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, rest) = rest.split_once(']').ok_or_else(|| {
            ProxyError::Protocol("health check URL has an unterminated IPv6 literal".to_string())
        })?;
        if host.parse::<IpAddr>().is_err() {
            return Err(ProxyError::Protocol(format!(
                "health check URL has an invalid IPv6 literal `{host}`"
            )));
        }
        let port = match rest {
            "" => default_port,
            value => {
                let value = value.strip_prefix(':').ok_or_else(|| {
                    ProxyError::Protocol(
                        "health check URL has trailing data after the IPv6 literal".to_string(),
                    )
                })?;
                parse_port(value)?
            }
        };
        return Ok((host.to_string(), port));
    }

    if authority.contains(':') {
        let (host, port) = authority.rsplit_once(':').ok_or_else(|| {
            ProxyError::Protocol("health check URL has an invalid authority".to_string())
        })?;
        return Ok((validate_host(host)?, parse_port(port)?));
    }

    Ok((validate_host(authority)?, default_port))
}

fn validate_host(host: &str) -> Result<String> {
    if host.is_empty() {
        return Err(ProxyError::Protocol(
            "health check URL is missing a host".to_string(),
        ));
    }
    if host
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '/')
    {
        return Err(ProxyError::Protocol(format!(
            "health check URL has an invalid host `{host}`"
        )));
    }
    Ok(host.to_string())
}

fn parse_port(value: &str) -> Result<u16> {
    let port = value.parse::<u16>().map_err(|error| {
        ProxyError::Protocol(format!(
            "health check URL has an invalid port `{value}`: {error}"
        ))
    })?;
    if port == 0 {
        return Err(ProxyError::Protocol(
            "health check URL port must not be zero".to_string(),
        ));
    }
    Ok(port)
}

/// Result of one HTTP health check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeResponse {
    pub status: u16,
    pub delay: Duration,
}

/// Perform an HTTP probe through an outbound and return the observed latency.
///
/// Any 2xx response counts as healthy.
pub async fn http_delay(outbound: &Outbound, url: &str, dialer: &Dialer) -> Result<Duration> {
    Ok(
        http_probe(outbound, url, dialer, DEFAULT_PROBE_TIMEOUT, None, false)
            .await?
            .delay,
    )
}

/// Perform an HTTP probe through an outbound and return the status and latency.
///
/// When `expected_status` is set only that status is accepted. Otherwise any
/// 2xx response is accepted. Timeouts are normalized to a bounded range.
pub async fn http_probe(
    outbound: &Outbound,
    url: &str,
    dialer: &Dialer,
    request_timeout: Duration,
    expected_status: Option<u16>,
    unified_delay: bool,
) -> Result<ProbeResponse> {
    let response =
        http_probe_response(outbound, url, dialer, request_timeout, unified_delay).await?;
    let status = response.status;
    let healthy = match expected_status {
        Some(expected) => status == expected,
        None => (200..300).contains(&status),
    };
    if !healthy {
        let expected = expected_status
            .map(|value| format!("expected {value}"))
            .unwrap_or_else(|| "expected any 2xx".to_string());
        return Err(ProxyError::Protocol(format!(
            "health check returned status {status} ({expected})"
        )));
    }
    Ok(response)
}

/// Perform an HTTP probe and let the caller decide which statuses to accept.
///
/// With `unified_delay` enabled the first request warms the connection and the
/// reported latency covers a second request on that connection, matching
/// mihomo. The default keeps the latency of the first request, including
/// connection establishment.
pub async fn http_probe_response(
    outbound: &Outbound,
    url: &str,
    dialer: &Dialer,
    request_timeout: Duration,
    unified_delay: bool,
) -> Result<ProbeResponse> {
    let url = HttpUrl::parse(url)?;
    let host = match url.host.parse::<IpAddr>() {
        Ok(ip) => TargetHost::Ip(ip),
        Err(_) => TargetHost::Domain(url.host.clone()),
    };
    let target = Target::new(host, url.port)?;
    let limit = if request_timeout.is_zero() {
        DEFAULT_PROBE_TIMEOUT
    } else {
        request_timeout.min(MAX_PROBE_TIMEOUT)
    };
    let started = Instant::now();

    // HEAD has no response body, so a second request can reuse the same
    // connection without HTTP body framing. The default GET preserves the
    // existing single-request behavior.
    let method = if unified_delay { "HEAD" } else { "GET" };
    let connection = if unified_delay { "keep-alive" } else { "close" };
    let request = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: xudao-health-check\r\nConnection: {connection}\r\n\r\n",
        url.path,
        url.host_header()
    );
    let tls = url.tls;
    let sni = url.host.clone();

    let mut first_response = None;
    let probe = async {
        let stream = outbound.connect(&target, dialer).await?;
        let mut stream: BoxedStream = if tls {
            wrap_tls(&sni, stream, Some(&sni), false, false).await?
        } else {
            stream
        };
        let first = measure_request(&mut stream, request.as_bytes(), started).await?;
        if !unified_delay {
            return Ok(first);
        }
        first_response = Some(first);
        measure_request(&mut stream, request.as_bytes(), Instant::now()).await
    };

    let result = match timeout(limit, probe).await {
        Ok(result) => result,
        Err(_) => Err(ProxyError::Connect(format!(
            "health check timed out after {limit:?}"
        ))),
    };
    match (result, first_response) {
        (Err(error), Some(first)) => {
            tracing::debug!(%error, "unified delay second request failed");
            Ok(first)
        }
        (result, _) => result,
    }
}

async fn measure_request(
    stream: &mut BoxedStream,
    request: &[u8],
    started: Instant,
) -> Result<ProbeResponse> {
    stream.write_all(request).await?;
    let head = http::read_head(stream, MAX_HEAD_BYTES).await?;
    let status = http::status_code(&head).ok_or_else(|| {
        ProxyError::Protocol("health check returned a malformed response".to_string())
    })?;
    Ok(ProbeResponse {
        status,
        delay: started.elapsed(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[test]
    fn parses_health_urls() {
        let url = HttpUrl::parse("http://example.com").expect("url");
        assert_eq!(url.host, "example.com");
        assert_eq!(url.port, 80);
        assert_eq!(url.path, "/");
        assert!(!url.tls);

        let url = HttpUrl::parse("https://example.com:8443/status?x=1").expect("url");
        assert!(url.tls);
        assert_eq!(url.port, 8443);
        assert_eq!(url.path, "/status?x=1");

        let url = HttpUrl::parse("http://[2001:db8::1]:8080/generate_204").expect("url");
        assert_eq!(url.host, "2001:db8::1");
        assert_eq!(url.host_header(), "[2001:db8::1]:8080");
    }

    #[test]
    fn rejects_invalid_health_urls() {
        assert!(HttpUrl::parse("ftp://example.com").is_err());
        assert!(HttpUrl::parse("http://").is_err());
        assert!(HttpUrl::parse("http://user@example.com").is_err());
        assert!(HttpUrl::parse("http://example.com:0").is_err());
        assert!(HttpUrl::parse("http://[2001:db8::1").is_err());
    }

    #[tokio::test]
    async fn probes_a_local_http_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await.expect("read request");
            stream
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .expect("write response");
        });

        let url = format!("http://{address}/generate_204");
        let delay = http_delay(&Outbound::Direct, &url, &Dialer::default())
            .await
            .expect("health check");
        assert!(delay < Duration::from_secs(5));
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn reports_status_and_enforces_expected_status() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request).await.expect("read request");
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .expect("write response");
            }
        });

        let url = format!("http://{address}/status");
        let probe = http_probe(
            &Outbound::Direct,
            &url,
            &Dialer::default(),
            Duration::from_secs(5),
            Some(200),
            false,
        )
        .await
        .expect("expected status");
        assert_eq!(probe.status, 200);

        let error = http_probe(
            &Outbound::Direct,
            &url,
            &Dialer::default(),
            Duration::from_secs(5),
            Some(204),
            false,
        )
        .await
        .expect_err("status mismatch");
        assert!(error.to_string().contains("status 200"), "{error}");
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn unified_delay_keeps_the_first_measurement_if_the_second_response_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            http::read_head(&mut stream, MAX_HEAD_BYTES)
                .await
                .expect("first request");
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .expect("first response");
            http::read_head(&mut stream, MAX_HEAD_BYTES)
                .await
                .expect("second request");
            assert_eq!(stream.read(&mut [0]).await.expect("client closes"), 0);
        });
        let limit = Duration::from_secs(1);
        let result = http_probe(
            &Outbound::Direct,
            &format!("http://{address}/"),
            &Dialer::default(),
            limit,
            Some(204),
            true,
        )
        .await
        .expect("first response within the deadline");
        assert!(result.delay < limit);
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn unified_delay_measures_the_second_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            for (index, response) in [
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".as_slice(),
                b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .as_slice(),
            ]
            .into_iter()
            .enumerate()
            {
                let mut request = [0u8; 1024];
                let read = stream.read(&mut request).await.expect("read request");
                assert!(read > 0);
                if index == 0 {
                    assert!(
                        std::str::from_utf8(&request[..read])
                            .expect("utf8")
                            .starts_with("HEAD ")
                    );
                }
                stream.write_all(response).await.expect("write response");
            }
        });

        let url = format!("http://{address}/generate_204");
        let probe = http_probe(
            &Outbound::Direct,
            &url,
            &Dialer::default(),
            Duration::from_secs(5),
            None,
            true,
        )
        .await
        .expect("unified delay probe");
        assert_eq!(probe.status, 201);
        server.await.expect("server task");
    }
}
