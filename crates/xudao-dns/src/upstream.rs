use std::borrow::Cow;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use hickory_proto::op::ResponseCode;
use rustls::pki_types::ServerName;
use url::{Host, Url};

use crate::error::DnsError;

/// A parsed DNS upstream (`nameserver`) entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nameserver {
    pub kind: NameserverKind,
    /// Explicit selector from `url#proxy`; untagged endpoints may follow routing rules.
    pub proxy: Option<String>,
    /// `#RULES` written in configuration, which asks the routing rules to pick
    /// the outbound. It is a policy mode, never a resolved proxy identity.
    pub rules: bool,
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
        /// Explicit `#h3=true` hint: carry this DoH query over HTTP/3.
        h3: bool,
    },
    /// DNS over QUIC (RFC 9250), default port 853.
    Quic { host: String, port: u16 },
    /// Answer locally with a fixed response code, without any upstream traffic.
    Rcode(ResponseCode),
}

impl NameserverKind {
    /// Endpoint for outbound selection, before any hostname bootstrap.
    ///
    /// `prefer_h3` marks an ordinary DoH upstream as HTTP/3-first, so route
    /// selection must consider it a UDP flow just like an explicit hint.
    pub(crate) fn endpoint(&self, prefer_h3: bool) -> Option<(Cow<'_, str>, u16, bool)> {
        let udp = match self {
            Self::Udp(_) | Self::UdpHost { .. } | Self::Quic { .. } => true,
            Self::Https { h3, .. } => *h3 || prefer_h3,
            _ => false,
        };
        match self {
            // Local answers and system expansion need no outbound endpoint.
            Self::System | Self::Rcode(_) => None,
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
        // remain part of the URL. A fragment may carry `&`-separated
        // parameters too, and those are never proxy selectors.
        let (value, fragment) = match raw.rsplit_once('#') {
            Some((value, fragment)) => (value.trim(), Some(fragment)),
            None => (raw, None),
        };
        let scan = scan_fragment(fragment)?;
        let proxy = scan.proxy;
        let rules = scan.rules;
        if value.is_empty() {
            return Err(DnsError::Config(
                "DNS server has no value before its proxy selector".to_string(),
            ));
        }

        let kind = if value.eq_ignore_ascii_case("system") {
            NameserverKind::System
        } else if value.eq_ignore_ascii_case("system://") {
            // The reference accepts the URL-shaped alias for the same upstream.
            NameserverKind::System
        } else if value.eq_ignore_ascii_case("dhcp://system") {
            // The reference keeps this older DHCP spelling for the system resolver.
            NameserverKind::System
        } else if value
            .get(..7)
            .is_some_and(|head| head.eq_ignore_ascii_case("dhcp://"))
        {
            return Err(DnsError::Config(
                "DNS server dhcp:// address is unsupported; only dhcp://system is accepted"
                    .to_string(),
            ));
        } else if let Some(rest) = value.strip_prefix("rcode://") {
            parse_rcode(rest)?
        } else if let Some(rest) = value.strip_prefix("udp://") {
            match parse_ip_socket(rest, 53, value) {
                Ok(address) => NameserverKind::Udp(address),
                Err(DnsError::Unsupported(_))
                    if effective_proxy(proxy.as_deref()).is_some()
                        || (respect_rules && proxy.is_none())
                        || rules =>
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
            parse_https(value, scan.h3)?
        } else if let Some((scheme, rest)) = value.split_once("://") {
            if scheme.eq_ignore_ascii_case("h3") || scheme.eq_ignore_ascii_case("http3") {
                // An explicit HTTP/3 URL spelling forces HTTP/3 on its own.
                parse_doh3(value)?
            } else if scheme.eq_ignore_ascii_case("quic") {
                parse_quic(rest, value)?
            } else {
                return Err(DnsError::Unsupported(format!(
                    "unsupported DNS upstream scheme `{scheme}`"
                )));
            }
        } else if let Ok(address) = value.parse::<SocketAddr>() {
            validate_port(address.port(), value)?;
            NameserverKind::Udp(address)
        } else if let Ok(ip) = value.parse::<IpAddr>() {
            NameserverKind::Udp(SocketAddr::new(ip, 53))
        } else {
            return Err(DnsError::Config(format!(
                "DNS server `{value}` must be `system`, `system://`, `rcode://<code>`, an IP address, or a udp://, tcp://, tls://, https://, or quic:// URL"
            )));
        };

        Ok(Self { kind, proxy, rules })
    }

    pub fn is_proxied(&self) -> bool {
        self.proxy.is_some() || self.rules
    }

    /// Explicit `#RULES` asks the routing rules to choose the outbound.
    pub(crate) fn explicit_rules(&self) -> bool {
        self.rules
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
            NameserverKind::System
            | NameserverKind::Rcode(_)
            | NameserverKind::Udp(_)
            | NameserverKind::Tcp(_) => None,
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
            NameserverKind::Https {
                host,
                port,
                path,
                h3,
            } => {
                let path = path.split('?').next().unwrap_or("/");
                // A bare IPv6 literal needs brackets in a URL authority.
                let authority = if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]")
                } else {
                    host.clone()
                };
                if *h3 {
                    // The transport hint is part of the configured upstream.
                    write!(formatter, "https://{authority}:{port}{path}#h3=true")
                } else {
                    write!(formatter, "https://{authority}:{port}{path}")
                }
            }
            NameserverKind::Quic { host, port } => match host.parse::<IpAddr>() {
                Ok(ip) => write!(formatter, "quic://{}", SocketAddr::new(ip, *port)),
                Err(_) => write!(formatter, "quic://{host}:{port}"),
            },
            NameserverKind::Rcode(code) => write!(formatter, "rcode://{}", rcode_name(*code)),
        }?;
        let selector = if self.rules {
            Some(RULES_SELECTOR.to_string())
        } else {
            self.proxy.clone()
        };
        // An H3 hint already opened the fragment, so a selector joins it as a
        // parameter instead of starting a second one.
        let h3 = matches!(&self.kind, NameserverKind::Https { h3: true, .. });
        match (selector, h3) {
            (Some(selector), true) => write!(formatter, "&{selector}")?,
            (Some(selector), false) => write!(formatter, "#{selector}")?,
            (None, _) => {}
        }
        Ok(())
    }
}

/// Response-code names accepted after `rcode://`, in both directions.
const RCODE_NAMES: &[(&str, ResponseCode)] = &[
    ("success", ResponseCode::NoError),
    ("format_error", ResponseCode::FormErr),
    ("server_failure", ResponseCode::ServFail),
    ("name_error", ResponseCode::NXDomain),
    ("not_implemented", ResponseCode::NotImp),
    ("refused", ResponseCode::Refused),
    // Accepted spellings from earlier releases and common profile idioms.
    ("noerror", ResponseCode::NoError),
    ("nxdomain", ResponseCode::NXDomain),
    ("servfail", ResponseCode::ServFail),
    ("notimp", ResponseCode::NotImp),
    ("formerr", ResponseCode::FormErr),
];

fn parse_rcode(rest: &str) -> Result<NameserverKind, DnsError> {
    let name = rest.trim();
    RCODE_NAMES
        .iter()
        .find(|(alias, _)| alias.eq_ignore_ascii_case(name))
        .map(|(_, code)| NameserverKind::Rcode(*code))
        .ok_or_else(|| {
            DnsError::Config(
                "DNS server has an unsupported response code; expected success, format_error, server_failure, name_error, not_implemented, or refused"
                    .to_string(),
            )
        })
}

fn rcode_name(code: ResponseCode) -> &'static str {
    RCODE_NAMES
        .iter()
        .find(|(_, candidate)| *candidate == code)
        .map_or("unknown", |(name, _)| name)
}

/// One classified `#` fragment of a DNS server entry.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct FragmentScan {
    /// Explicit proxy selector.
    pub proxy: Option<String>,
    /// `#RULES` policy mode; it is not a proxy identity.
    pub rules: bool,
    /// Number of unsupported `name=value` parameters, capped and name-free.
    pub hints: usize,
    /// An `h3=true` or `http3=true` parameter asks for HTTP/3 DoH.
    pub h3: bool,
    /// A parameter other than an H3 hint is present, tracked independently so
    /// repeated H3 hints never produce the generic category.
    pub other: bool,
}

/// Most distinct unsupported fragment parameters tracked per entry.
const MAX_FRAGMENT_HINTS: usize = 4;
/// Explicit selector that asks the routing rules to choose the outbound.
pub(crate) const RULES_SELECTOR: &str = "RULES";

/// Fragment parameters that would weaken or disable transport authentication.
const SECURE_FRAGMENT_KEYS: &[&str] = &[
    "skip-cert-verify",
    "insecure",
    "allow-insecure",
    "no-verify",
];

/// Classify the `#` fragment of a DNS server entry.
///
/// The reference separates the proxy selector from `&`-joined parameters, as in
/// `https://host/dns-query#DNS&h3=true`. A parameter key is never a proxy
/// selector, and a security-weakening parameter is rejected instead of ignored.
pub(crate) fn scan_fragment(fragment: Option<&str>) -> Result<FragmentScan, DnsError> {
    let Some(fragment) = fragment else {
        return Ok(FragmentScan::default());
    };
    let mut scan = FragmentScan::default();
    for token in fragment.split('&') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let (name, value, is_parameter) = match token.split_once('=') {
            Some((name, value)) => (name.trim(), Some(value), true),
            None => (token, None, false),
        };
        if SECURE_FRAGMENT_KEYS
            .iter()
            .any(|key| name.eq_ignore_ascii_case(key))
        {
            return Err(DnsError::Config(format!(
                "DNS server fragment `{name}` disables TLS certificate verification, which is unsupported"
            )));
        }
        if is_parameter {
            // Bounded, name-free: a hostile or private key is never retained or
            // printed, and counting stays linear.
            scan.hints = scan.hints.saturating_add(1).min(MAX_FRAGMENT_HINTS);
            if name.eq_ignore_ascii_case("h3") || name.eq_ignore_ascii_case("http3") {
                match parse_flag(value.unwrap_or_default()) {
                    Some(true) => scan.h3 = true,
                    Some(false) => {}
                    // A malformed value never enables HTTP/3. Report it with the
                    // other unsupported parameters, without echoing the value.
                    None => scan.other = true,
                }
            } else {
                scan.other = true;
            }
            continue;
        }
        if scan.proxy.is_some() || scan.rules {
            return Err(DnsError::Config(
                "DNS server fragment has more than one proxy selector".to_string(),
            ));
        }
        if token.eq_ignore_ascii_case(RULES_SELECTOR) {
            scan.rules = true;
        } else {
            scan.proxy = Some(token.to_string());
        }
    }
    Ok(scan)
}

/// Parse the boolean spelling of an `h3`/`http3` fragment parameter.
fn parse_flag(value: &str) -> Option<bool> {
    let value = value.trim();
    if value.eq_ignore_ascii_case("true")
        || value == "1"
        || value.eq_ignore_ascii_case("yes")
        || value.eq_ignore_ascii_case("on")
    {
        Some(true)
    } else if value.eq_ignore_ascii_case("false")
        || value == "0"
        || value.eq_ignore_ascii_case("no")
        || value.eq_ignore_ascii_case("off")
    {
        Some(false)
    } else {
        None
    }
}

fn effective_proxy(proxy: Option<&str>) -> Option<&str> {
    // Only the `DIRECT` mode is not a proxy. A selected leaf may legitimately
    // be named `RULES`, so it must keep its identity.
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

fn parse_https(value: &str, h3: bool) -> Result<NameserverKind, DnsError> {
    let url =
        Url::parse(value).map_err(|error| DnsError::Config(format!("invalid DoH URL: {error}")))?;
    if url.scheme() != "https" {
        return Err(DnsError::Config(
            "DNS server must use the https scheme".to_string(),
        ));
    }
    doh_kind(&url, h3, "/")
}

/// Parse an explicit `h3://` or `http3://` DoH3 URL. The scheme always forces
/// HTTP/3, unlike the `#h3=true` hint on an `https://` URL.
fn parse_doh3(value: &str) -> Result<NameserverKind, DnsError> {
    let url = Url::parse(value)
        .map_err(|error| DnsError::Config(format!("invalid DoH3 URL: {error}")))?;
    if !url.scheme().eq_ignore_ascii_case("h3") && !url.scheme().eq_ignore_ascii_case("http3") {
        return Err(DnsError::Config(
            "DNS server must use the h3 or http3 scheme".to_string(),
        ));
    }
    doh_kind(&url, true, "/dns-query")
}

/// Shared DoH authority, path, and credential validation.
fn doh_kind(url: &Url, h3: bool, default_path: &str) -> Result<NameserverKind, DnsError> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(DnsError::Config(
            "DNS server must not contain credentials".to_string(),
        ));
    }
    // `host_str` keeps IPv6 brackets, but selection, bootstrap checks and TLS
    // verification all need the bare literal; `host_header` re-brackets only
    // the HTTP authority.
    let host = match url.host() {
        Some(Host::Domain(domain)) => domain.trim_end_matches('.').to_ascii_lowercase(),
        Some(Host::Ipv4(address)) => address.to_string(),
        Some(Host::Ipv6(address)) => address.to_string(),
        None => {
            return Err(DnsError::Config("DNS server is missing a host".to_string()));
        }
    };
    if host.is_empty() {
        return Err(DnsError::Config("DNS server is missing a host".to_string()));
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let path = if url.path().is_empty() {
        default_path.to_string()
    } else {
        url.path().to_string()
    };
    let path = match url.query() {
        Some(query) => format!("{path}?{query}"),
        None => path,
    };
    Ok(NameserverKind::Https {
        host,
        port,
        path,
        h3,
    })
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
                ref path,
                ..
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
            parse_https("https://1.1.1.1/dns-query", false).expect("kind")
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

#[cfg(test)]
mod rcode_tests {
    use super::*;

    #[test]
    fn parses_named_response_codes() {
        for (raw, expected) in [
            ("rcode://success", ResponseCode::NoError),
            ("rcode://format_error", ResponseCode::FormErr),
            ("rcode://server_failure", ResponseCode::ServFail),
            ("rcode://name_error", ResponseCode::NXDomain),
            ("rcode://not_implemented", ResponseCode::NotImp),
            ("rcode://noerror", ResponseCode::NoError),
            ("rcode://refused", ResponseCode::Refused),
            ("rcode://nxdomain", ResponseCode::NXDomain),
            ("rcode://name_error", ResponseCode::NXDomain),
            ("rcode://servfail", ResponseCode::ServFail),
            ("rcode://notimp", ResponseCode::NotImp),
            ("rcode://formerr", ResponseCode::FormErr),
        ] {
            let parsed = Nameserver::parse(raw).expect("parse");
            assert!(
                matches!(&parsed.kind, NameserverKind::Rcode(code) if *code == expected),
                "{raw}"
            );
        }
        assert!(Nameserver::parse("rcode://bogus").is_err());
        assert_eq!(
            Nameserver::parse("rcode://nxdomain")
                .expect("parse")
                .to_string(),
            "rcode://name_error"
        );
    }

    #[test]
    fn system_url_alias_matches_plain_system() {
        assert_eq!(
            Nameserver::parse("system://").expect("parse"),
            Nameserver::parse("system").expect("parse")
        );
    }
}

#[cfg(test)]
mod fragment_tests {
    use super::*;

    #[test]
    fn parameters_never_become_proxy_selectors() {
        let parsed = Nameserver::parse("https://dns.test/dns-query#DNS&h3=true").expect("parse");
        assert_eq!(parsed.proxy.as_deref(), Some("DNS"));
        assert_eq!(scan_fragment(Some("DNS&h3=true")).expect("scan").hints, 1);

        let hint_only = Nameserver::parse("https://dns.test/dns-query#h3=true").expect("parse");
        assert!(
            hint_only.proxy.is_none(),
            "a parameter must never become a proxy selector"
        );

        for raw in [
            "https://dns.test/dns-query#RULES",
            "https://dns.test/dns-query#RULES&h3=true",
        ] {
            let parsed = Nameserver::parse(raw).expect("parse");
            assert!(parsed.explicit_rules(), "{raw}");
            assert!(parsed.effective_proxy().is_none(), "{raw}");
        }
    }

    #[test]
    fn security_weakening_fragments_are_rejected() {
        for raw in [
            "tls://1.1.1.1#skip-cert-verify",
            "https://1.1.1.1/dns-query#insecure=true",
            "tls://1.1.1.1#DIRECT&no-verify",
        ] {
            assert!(Nameserver::parse(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn two_selectors_are_rejected() {
        for raw in [
            "https://1.1.1.1/dns-query#first&second",
            "https://1.1.1.1/dns-query#RULES&DNS",
            "https://1.1.1.1/dns-query#DNS&RULES",
        ] {
            assert!(Nameserver::parse(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn fragment_hint_count_is_bounded_and_name_free() {
        let scan = scan_fragment(Some("a=1&b=2&c=3&d=4&e=5&f=6")).expect("scan");
        assert_eq!(scan.hints, 4);
        assert!(scan.other);
        assert!(!scan.h3);
        assert!(scan.proxy.is_none());

        for (fragment, h3, other) in [
            ("h3=true&h3=true", true, false),
            ("h3=false&h3=true", true, false),
            ("x=1&y=2", false, true),
            ("h3=true&x=1", true, true),
        ] {
            let scan = scan_fragment(Some(fragment)).expect("scan");
            assert_eq!(scan.h3, h3, "{fragment}");
            assert_eq!(scan.other, other, "{fragment}");
            assert!(scan.proxy.is_none(), "{fragment}");
        }
    }

    #[test]
    fn malformed_fragments_do_not_echo_input() {
        let error = Nameserver::parse("#private-key=private-value")
            .unwrap_err()
            .to_string();
        assert!(!error.contains("private-key"));
        assert!(error.contains("no value"));
    }

    #[test]
    fn rcode_and_dhcp_diagnostics_do_not_echo_input() {
        let error = Nameserver::parse("rcode://private-internal-name")
            .unwrap_err()
            .to_string();
        assert!(!error.contains("private-internal-name"));
        assert_eq!(
            Nameserver::parse("dhcp://system").expect("parse"),
            Nameserver::parse("system").expect("parse")
        );
        assert!(Nameserver::parse("dhcp://eth0-private").is_err());
    }
}
