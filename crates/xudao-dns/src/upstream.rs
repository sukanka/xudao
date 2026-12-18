use std::borrow::Cow;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustls::pki_types::ServerName;
use url::Url;

use crate::error::DnsError;

/// A parsed DNS upstream (`nameserver`) entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nameserver {
    pub kind: NameserverKind,
    /// Explicit selector from `url#proxy`; untagged endpoints may follow routing rules.
    pub proxy: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameserverKind {
    /// Use the system resolvers from `/etc/resolv.conf`.
    System,
    /// Plain DNS over UDP.
    Udp(SocketAddr),
    /// Plain DNS over UDP to a hostname carried by a proxy.
    UdpHost { host: String, port: u16 },
    /// Plain DNS over TCP.
    Tcp(SocketAddr),
    /// DNS over TLS (RFC 7858), default port 853.
    Tls { host: String, port: u16 },
    /// DNS over HTTPS (RFC 8484), default port 443.
    Https {
        host: String,
        port: u16,
        path: String,
    },
    /// DNS over QUIC (RFC 9250), default port 853.
    Quic { host: String, port: u16 },
}

impl NameserverKind {
    /// Endpoint for outbound selection, before any hostname bootstrap.
    pub(crate) fn endpoint(&self) -> Option<(Cow<'_, str>, u16, bool)> {
        let udp = matches!(
            self,
            Self::Udp(_) | Self::UdpHost { .. } | Self::Quic { .. }
        );
        match self {
            Self::System => None,
            Self::Udp(addr) | Self::Tcp(addr) => {
                Some((addr.ip().to_string().into(), addr.port(), udp))
            }
            Self::UdpHost { host, port }
            | Self::Tls { host, port }
            | Self::Https { host, port, .. }
            | Self::Quic { host, port } => Some((host.as_str().into(), *port, udp)),
        }
    }
}

impl Nameserver {
    pub fn parse(raw: &str) -> Result<Self, DnsError> {
        Self::parse_with_rules(raw, false)
    }

    pub(crate) fn parse_with_rules(raw: &str, respect_rules: bool) -> Result<Self, DnsError> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(DnsError::Config("DNS server must not be empty".to_string()));
        }

        // mihomo selects the proxy with the last `#`, so that URL fragments
        // remain part of the URL.
        let (value, proxy) = match raw.rsplit_once('#') {
            Some((value, proxy)) => {
                let proxy = proxy.trim();
                (value.trim(), (!proxy.is_empty()).then(|| proxy.to_string()))
            }
            None => (raw, None),
        };
        if value.is_empty() {
            return Err(DnsError::Config(format!(
                "DNS server `{raw}` has no value before its proxy selector"
            )));
        }

        let kind = if value.eq_ignore_ascii_case("system") {
            NameserverKind::System
        } else if let Some(rest) = value.strip_prefix("udp://") {
            match parse_ip_socket(rest, 53, value) {
                Ok(address) => NameserverKind::Udp(address),
                Err(DnsError::Unsupported(_))
                    if effective_proxy(proxy.as_deref()).is_some()
                        || (respect_rules && proxy.is_none()) =>
                {
                    let (host, port) = parse_host_port(rest, 53, value)?;
                    if rest.trim_start().starts_with('[')
                        || ServerName::try_from(host.as_str()).is_err()
                    {
                        return Err(DnsError::Config(format!(
                            "DNS server `{value}` has an invalid UDP host"
                        )));
                    }
                    NameserverKind::UdpHost { host, port }
                }
                Err(error) => return Err(error),
            }
        } else if let Some(rest) = value.strip_prefix("tcp://") {
            NameserverKind::Tcp(parse_ip_socket(rest, 53, value)?)
        } else if let Some(rest) = value.strip_prefix("tls://") {
            let (host, port) = parse_host_port(rest, 853, value)?;
            NameserverKind::Tls { host, port }
        } else if value.starts_with("https://") {
            parse_https(value)?
        } else if let Some((scheme, rest)) = value.split_once("://") {
            if !scheme.eq_ignore_ascii_case("quic") {
                return Err(DnsError::Unsupported(format!(
                    "unsupported DNS upstream scheme `{scheme}` in `{value}`"
                )));
            }
            parse_quic(rest, value)?
        } else if let Ok(address) = value.parse::<SocketAddr>() {
            validate_port(address.port(), value)?;
            NameserverKind::Udp(address)
        } else if let Ok(ip) = value.parse::<IpAddr>() {
            NameserverKind::Udp(SocketAddr::new(ip, 53))
        } else {
            return Err(DnsError::Config(format!(
                "DNS server `{value}` must be `system`, an IP address, or a udp://, tcp://, tls://, https://, or quic:// URL"
            )));
        };

        Ok(Self { kind, proxy })
    }

    pub fn is_proxied(&self) -> bool {
        self.proxy.is_some()
    }

    pub(crate) fn effective_proxy(&self) -> Option<&str> {
        effective_proxy(self.proxy.as_deref())
    }

    pub fn host(&self) -> Option<&str> {
        match &self.kind {
            NameserverKind::UdpHost { host, .. }
            | NameserverKind::Tls { host, .. }
            | NameserverKind::Https { host, .. }
            | NameserverKind::Quic { host, .. } => Some(host),
            NameserverKind::System | NameserverKind::Udp(_) | NameserverKind::Tcp(_) => None,
        }
    }
}

impl fmt::Display for Nameserver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            NameserverKind::System => write!(formatter, "system"),
            NameserverKind::Udp(address) => write!(formatter, "udp://{address}"),
            NameserverKind::UdpHost { host, port } => write!(formatter, "udp://{host}:{port}"),
            NameserverKind::Tcp(address) => write!(formatter, "tcp://{address}"),
            NameserverKind::Tls { host, port } => write!(formatter, "tls://{host}:{port}"),
            NameserverKind::Https { host, port, path } => {
                let path = path.split('?').next().unwrap_or("/");
                write!(formatter, "https://{host}:{port}{path}")
            }
            NameserverKind::Quic { host, port } => match host.parse::<IpAddr>() {
                Ok(ip) => write!(formatter, "quic://{}", SocketAddr::new(ip, *port)),
                Err(_) => write!(formatter, "quic://{host}:{port}"),
            },
        }?;
        if let Some(proxy) = &self.proxy {
            write!(formatter, "#{proxy}")?;
        }
        Ok(())
    }
}

fn effective_proxy(proxy: Option<&str>) -> Option<&str> {
    proxy.filter(|proxy| !proxy.eq_ignore_ascii_case("DIRECT"))
}

/// Parse an IP literal with an optional port for a plain DNS upstream.
fn parse_ip_socket(rest: &str, default_port: u16, original: &str) -> Result<SocketAddr, DnsError> {
    let rest = rest.trim();
    if rest.is_empty() {
        return Err(DnsError::Config(format!(
            "DNS server `{original}` is missing a host"
        )));
    }
    if let Ok(address) = rest.parse::<SocketAddr>() {
        validate_port(address.port(), original)?;
        return Ok(address);
    }
    let unbracketed = rest
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(rest);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    Err(DnsError::Unsupported(format!(
        "plain DNS server `{original}` must use an IP address"
    )))
}

fn parse_host_port(
    rest: &str,
    default_port: u16,
    original: &str,
) -> Result<(String, u16), DnsError> {
    let rest = rest.trim();
    if rest.is_empty() {
        return Err(DnsError::Config(format!(
            "DNS server `{original}` is missing a host"
        )));
    }
    if rest.contains('/') {
        return Err(DnsError::Config(format!(
            "DNS server `{original}` must not contain a path"
        )));
    }

    let (host, port) = if let Some(after_bracket) = rest.strip_prefix('[') {
        let Some(end) = after_bracket.find(']') else {
            return Err(DnsError::Config(format!(
                "DNS server `{original}` has an unterminated IPv6 address"
            )));
        };
        let host = &after_bracket[..end];
        let remainder = &after_bracket[end + 1..];
        let port = if remainder.is_empty() {
            default_port
        } else if let Some(port) = remainder.strip_prefix(':') {
            parse_port(port, original)?
        } else {
            return Err(DnsError::Config(format!(
                "DNS server `{original}` has trailing data after its IPv6 address"
            )));
        };
        (host.to_string(), port)
    } else if let Ok(ip) = rest.parse::<IpAddr>() {
        (ip.to_string(), default_port)
    } else {
        match rest.matches(':').count() {
            0 => (rest.to_string(), default_port),
            1 => {
                let (host, port) = rest.rsplit_once(':').unwrap_or((rest, ""));
                (host.to_string(), parse_port(port, original)?)
            }
            _ => {
                // A bare IPv6 address with an explicit port. Brackets are
                // required by the URL syntax, but accept the unambiguous
                // host:port form when the host is a valid IPv6 literal.
                let (host, port) = rest.rsplit_once(':').unwrap_or((rest, ""));
                if host.parse::<IpAddr>().is_err() {
                    return Err(DnsError::Config(format!(
                        "DNS server `{original}` is ambiguous; bracket the IPv6 address"
                    )));
                }
                (host.to_string(), parse_port(port, original)?)
            }
        }
    };

    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err(DnsError::Config(format!(
            "DNS server `{original}` is missing a host"
        )));
    }
    Ok((host, port))
}

fn parse_port(value: &str, original: &str) -> Result<u16, DnsError> {
    let port = value.parse::<u16>().map_err(|_| {
        DnsError::Config(format!(
            "DNS server `{original}` has an invalid port `{value}`"
        ))
    })?;
    validate_port(port, original)?;
    Ok(port)
}

fn validate_port(port: u16, original: &str) -> Result<(), DnsError> {
    if port == 0 {
        return Err(DnsError::Config(format!(
            "DNS server `{original}` uses port 0"
        )));
    }
    Ok(())
}

fn parse_quic(rest: &str, original: &str) -> Result<NameserverKind, DnsError> {
    const DEFAULT_PORT: u16 = 853;

    if rest.contains('@') {
        return Err(DnsError::Config(
            "quic:// DNS upstreams must not contain credentials".to_string(),
        ));
    }
    let (host, suffix) = if let Some(bracketed) = rest.strip_prefix('[') {
        let (host, remainder) = bracketed.split_once(']').ok_or_else(|| {
            DnsError::Config(format!(
                "DNS server `{original}` has an unterminated IPv6 address"
            ))
        })?;
        if host.parse::<Ipv6Addr>().is_err() {
            return Err(DnsError::Config(format!(
                "DNS server `{original}` has an invalid IPv6 address"
            )));
        }
        (host, remainder)
    } else if rest.parse::<Ipv6Addr>().is_ok() {
        (rest, "")
    } else {
        rest.split_at(rest.find(':').unwrap_or(rest.len()))
    };
    let port = if suffix.is_empty() {
        DEFAULT_PORT
    } else {
        let port = suffix
            .strip_prefix(':')
            .filter(|port| port.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or_else(|| {
                DnsError::Config(format!("DNS server `{original}` has an invalid DoQ port"))
            })?;
        parse_port(port, original)?
    };
    if ServerName::try_from(host).is_err() {
        return Err(DnsError::Config(format!(
            "DNS server `{original}` has an invalid DoQ host"
        )));
    }
    let host = match host.parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => host.trim_end_matches('.').to_ascii_lowercase(),
    };
    Ok(NameserverKind::Quic { host, port })
}

fn parse_https(value: &str) -> Result<NameserverKind, DnsError> {
    let url = Url::parse(value)
        .map_err(|error| DnsError::Config(format!("invalid DoH URL `{value}`: {error}")))?;
    if url.scheme() != "https" {
        return Err(DnsError::Config(format!(
            "DNS server `{value}` must use the https scheme"
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(DnsError::Config(format!(
            "DNS server `{value}` must not contain credentials"
        )));
    }
    let host = url
        .host_str()
        .ok_or_else(|| DnsError::Config(format!("DNS server `{value}` is missing a host")))?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return Err(DnsError::Config(format!(
            "DNS server `{value}` is missing a host"
        )));
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let path = if url.path().is_empty() {
        "/".to_string()
    } else {
        url.path().to_string()
    };
    let path = match url.query() {
        Some(query) => format!("{path}?{query}"),
        None => path,
    };
    Ok(NameserverKind::Https { host, port, path })
}

pub fn parse_nameserver(raw: &str) -> Result<Nameserver, DnsError> {
    Nameserver::parse(raw)
}

pub fn parse_nameservers(values: &[String]) -> Result<Vec<Nameserver>, DnsError> {
    values
        .iter()
        .map(|value| Nameserver::parse(value))
        .collect()
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// An immutable, identifiable upstream list. The id participates in the
/// response cache key so answers from different policies never mix.
#[derive(Debug)]
pub struct NameserverSet {
    id: u64,
    servers: Vec<Nameserver>,
}

impl NameserverSet {
    pub fn new(servers: Vec<Nameserver>) -> Arc<Self> {
        Arc::new(Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            servers,
        })
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn servers(&self) -> &[Nameserver] {
        &self.servers
    }

    pub fn is_empty(&self) -> bool {
        self.servers.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp(raw: &str) -> SocketAddr {
        match Nameserver::parse(raw).expect("parse").kind {
            NameserverKind::Udp(address) => address,
            other => panic!("expected UDP, got {other:?}"),
        }
    }

    #[test]
    fn parses_bare_and_udp_upstreams() {
        assert_eq!(udp("1.1.1.1").port(), 53);
        assert_eq!(udp("1.1.1.1:5353").port(), 5353);
        assert_eq!(udp("udp://8.8.8.8").port(), 53);
        assert_eq!(udp("udp://8.8.8.8:5300").port(), 5300);
        assert_eq!(udp("[2001:4860:4860::8888]:53").port(), 53);
        assert!(udp("udp://[2001:4860:4860::8888]").is_ipv6());
    }

    #[test]
    fn parses_tcp_defaults() {
        let parsed = Nameserver::parse("tcp://9.9.9.9").expect("parse");
        assert!(matches!(
            parsed.kind,
            NameserverKind::Tcp(address) if address.port() == 53
        ));
    }

    #[test]
    fn parses_dot_and_doh() {
        let dot = Nameserver::parse("tls://dns.example").expect("dot");
        assert!(matches!(
            dot.kind,
            NameserverKind::Tls { ref host, port } if host == "dns.example" && port == 853
        ));
        let dot = Nameserver::parse("tls://dns.example:8853").expect("dot port");
        assert!(matches!(dot.kind, NameserverKind::Tls { port: 8853, .. }));

        let doh = Nameserver::parse("https://1.1.1.1/dns-query").expect("doh");
        assert!(matches!(
            doh.kind,
            NameserverKind::Https {
                ref host,
                port: 443,
                ref path
            } if host == "1.1.1.1" && path == "/dns-query"
        ));
        let doh = Nameserver::parse("https://dns.google:8443/resolve?x=1").expect("doh url");
        assert!(matches!(
            doh.kind,
            NameserverKind::Https {
                port: 8443,
                ref path,
                ..
            } if path == "/resolve?x=1"
        ));
    }

    #[test]
    fn parses_doq_upstreams_and_displays_ipv6_with_brackets() {
        for (raw, host, port, display) in [
            (
                "QUIC://DNS.example.",
                "dns.example",
                853,
                "quic://dns.example:853",
            ),
            ("quic://192.0.2.1", "192.0.2.1", 853, "quic://192.0.2.1:853"),
            (
                "quic://192.0.2.1:8853",
                "192.0.2.1",
                8853,
                "quic://192.0.2.1:8853",
            ),
            (
                "quic://2001:db8::1",
                "2001:db8::1",
                853,
                "quic://[2001:db8::1]:853",
            ),
            (
                "quic://[2001:db8::1]",
                "2001:db8::1",
                853,
                "quic://[2001:db8::1]:853",
            ),
            (
                "quic://[2001:db8::1]:8853",
                "2001:db8::1",
                8853,
                "quic://[2001:db8::1]:8853",
            ),
        ] {
            let parsed = Nameserver::parse(raw).expect("DoQ upstream");
            assert_eq!(parsed.host(), Some(host));
            assert_eq!(
                parsed.kind,
                NameserverKind::Quic {
                    host: host.to_string(),
                    port
                }
            );
            assert_eq!(parsed.to_string(), display);
            assert!(!parsed.is_proxied());
        }
        let proxied = Nameserver::parse("quic://dns.example#proxy").expect("DoQ selector");
        assert!(proxied.is_proxied());
        assert_eq!(proxied.to_string(), "quic://dns.example:853#proxy");
    }

    #[test]
    fn rejects_malformed_doq_authorities() {
        for raw in [
            "quic://",
            "quic://:853",
            "quic://dns.example:",
            "quic://dns.example:0",
            "quic://dns.example:65536",
            "quic://dns.example:bad",
            "quic://dns.example:+853",
            "quic://dns.example/path",
            "quic://dns.example?key=value",
            "quic://name@dns.example",
            "quic://dns. example",
            "quic://dns.example..",
            "quic://[dns.example]",
            "quic://[::1",
            "quic://[::1]extra",
            "quic://[::1]:0",
            "quic://[::1]:853:2",
            "quic://[fe80::1%1]",
            "quic:/dns.example",
        ] {
            assert!(
                matches!(Nameserver::parse(raw), Err(DnsError::Config(_))),
                "{raw}"
            );
        }
    }

    #[test]
    fn splits_proxy_at_last_hash() {
        let parsed = Nameserver::parse("https://1.1.1.1/dns-query#auto").expect("parse");
        assert_eq!(parsed.proxy.as_deref(), Some("auto"));
        assert_eq!(
            parsed.kind,
            parse_https("https://1.1.1.1/dns-query").expect("kind")
        );
    }

    #[test]
    fn rejects_unsupported_and_invalid_upstreams() {
        assert!(matches!(
            Nameserver::parse("doq://1.1.1.1"),
            Err(DnsError::Unsupported(_))
        ));
        assert!(matches!(
            Nameserver::parse("dns.example"),
            Err(DnsError::Config(_))
        ));
        assert!(matches!(
            Nameserver::parse("udp://dns.example"),
            Err(DnsError::Unsupported(_))
        ));
        assert!(matches!(
            Nameserver::parse("https://"),
            Err(DnsError::Config(_))
        ));
        for raw in [
            "127.0.0.1:0",
            "[::1]:0",
            "127.0.0.1:0#proxy",
            "[::1]:0#DIRECT",
            "udp://127.0.0.1:0",
            "tcp://[::1]:0",
            "tls://dns.example:0",
        ] {
            let result = Nameserver::parse(raw);
            assert!(matches!(result, Err(DnsError::Config(_))), "{raw}");
        }
        assert!(matches!(
            Nameserver::parse("tls://dns.example/path"),
            Err(DnsError::Config(_))
        ));
    }
}
