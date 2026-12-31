//! Protocol sniffing for HTTP/1.x, TLS, QUIC Initial packets and plaintext DNS.
//!
//! [`sniff_tcp`] and [`sniff_stream`] peek at TCP bytes. [`sniff_udp`] borrows
//! the first datagram. All three preserve the payload for the relay.

use std::future::poll_fn;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::ReadBuf;
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

use crate::PeekableStream;

mod dns;
mod quic;
pub use quic::parse_quic_initial;
pub(crate) use quic::{QuicInitialId, quic_initial_id};

/// Recognize a QUIC v1 or v2 client Initial header without decrypting the payload.
pub fn is_quic_initial(datagram: &[u8]) -> bool {
    quic_initial_id(datagram).is_some()
}

/// Wire version and both length-prefixed connection IDs, without any payload.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct QuicInitialConnection(QuicInitialId);

/// Identify retries without decrypting or retaining the datagram.
pub fn quic_initial_connection(datagram: &[u8]) -> Option<QuicInitialConnection> {
    quic_initial_id(datagram).map(QuicInitialConnection)
}

/// Maximum bytes inspected for a TLS ClientHello.
pub const MAX_TLS_SNIFF: usize = 16 * 1024;
/// Maximum bytes inspected for an HTTP request head.
pub const MAX_HTTP_SNIFF: usize = 8 * 1024;
/// Default overall budget for one sniff attempt.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(500);

const TLS_RECORD_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_EXTENSION_SERVER_NAME: u16 = 0x0000;
const TLS_EXTENSION_ALPN: u16 = 0x0010;
const TLS_NAME_TYPE_HOST_NAME: u8 = 0x00;

/// Transport protocol whose payload can reveal a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffProtocol {
    Http,
    Tls,
    Quic,
    Dns,
}

impl SniffProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tls => "tls",
            Self::Quic => "quic",
            Self::Dns => "dns",
        }
    }
}

/// Inclusive destination-port span.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn new(start: u16, end: u16) -> Option<Self> {
        (start != 0 && end != 0 && start <= end).then_some(Self { start, end })
    }

    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        match value.split_once('-') {
            Some((start, end)) => {
                let start = start.trim().parse::<u16>().ok()?;
                let end = end.trim().parse::<u16>().ok()?;
                Self::new(start, end)
            }
            None => {
                let port = value.parse::<u16>().ok()?;
                Self::new(port, port)
            }
        }
    }

    pub fn contains(self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffRule {
    pub protocol: SniffProtocol,
    pub ports: Vec<PortRange>,
}

impl SniffRule {
    fn matches_port(&self, port: u16) -> bool {
        self.ports.iter().any(|range| range.contains(port))
    }
}

/// Ports and skip patterns used when sniffing transport payloads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SniffConfig {
    rules: Vec<SniffRule>,
    skip_domains: Vec<String>,
}

impl SniffConfig {
    pub fn new(rules: Vec<SniffRule>, skip_domains: Vec<String>) -> Self {
        Self {
            rules,
            skip_domains: skip_domains
                .into_iter()
                .map(|pattern| {
                    xudao_common::domain::normalize_labels(pattern.trim().trim_end_matches('.'))
                })
                .filter(|pattern| !pattern.is_empty())
                .collect(),
        }
    }

    /// Protocols configured for `port`, in rule order.
    pub fn protocols_for_port(&self, port: u16) -> Vec<SniffProtocol> {
        self.rules
            .iter()
            .filter(|rule| rule.matches_port(port))
            .map(|rule| rule.protocol)
            .collect()
    }

    /// Whether `protocol` is configured for the destination port.
    pub fn matches(&self, protocol: SniffProtocol, port: u16) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.protocol == protocol && rule.matches_port(port))
    }

    /// Whether `domain` matches any configured `skip-domain` pattern.
    pub fn is_skipped(&self, domain: &str) -> bool {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        self.skip_domains
            .iter()
            .any(|pattern| skip_pattern_matches(pattern, &domain))
    }
}

/// A domain recovered from a configured protocol. A DNS question names the
/// subject of the query, so it cannot be used as a dial target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sniffed {
    pub domain: String,
    pub protocol: SniffProtocol,
    /// ALPN protocol identifiers from a TLS ClientHello, when present.
    pub alpn: Option<Vec<Vec<u8>>>,
}

/// Parse a TLS ClientHello and return its SNI domain.
///
/// Returns `None` for non-TLS records, truncated input, malformed lengths, a
/// missing/invalid SNI, or input larger than [`MAX_TLS_SNIFF`].
pub fn parse_tls_client_hello(data: &[u8]) -> Option<Sniffed> {
    let TlsRecords::Complete(records) = tls_records(data) else {
        return None;
    };
    let mut reader = Reader::new(records);
    reader.take(3)?;
    let size = usize::from(reader.u16()?);
    let first = reader.take(size)?;
    if reader.remaining() == 0 {
        return parse_client_hello_handshake(first, SniffProtocol::Tls);
    }
    // Only a complete multi-record hello needs a contiguous copy.
    let mut hello = Vec::with_capacity(records.len());
    hello.extend_from_slice(first);
    while reader.remaining() > 0 {
        reader.take(3)?;
        let size = usize::from(reader.u16()?);
        hello.extend_from_slice(reader.take(size)?);
    }
    parse_client_hello_handshake(&hello, SniffProtocol::Tls)
}

fn parse_client_hello_handshake(data: &[u8], protocol: SniffProtocol) -> Option<Sniffed> {
    let mut reader = Reader::new(data);
    if reader.u8()? != TLS_HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let handshake_len = reader.u24()? as usize;
    let handshake = reader.take(handshake_len)?;
    parse_client_hello(handshake, protocol)
}

/// Parse an HTTP/1.x request head and return its `Host` domain.
///
/// The head must end in `CRLFCRLF` within [`MAX_HTTP_SNIFF`] bytes. `CONNECT`
/// requests are ignored and return `None`.
pub fn parse_http_host(data: &[u8]) -> Option<String> {
    let end = find_head_end(data)?;
    let head = &data[..end];
    if head.len() > MAX_HTTP_SNIFF {
        return None;
    }
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split(' ');
    let method = parts.next()?;
    let _target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some()
        || method.is_empty()
        || method.len() > 32
        || !method.bytes().all(|byte| byte.is_ascii_uppercase())
        || !version.starts_with("HTTP/1.")
    {
        return None;
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        return None;
    }

    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("host") {
            return normalize_http_host(value);
        }
    }
    None
}

/// Peek at a TCP socket to recover a domain within the overall `timeout`.
pub async fn sniff_tcp(
    stream: &TcpStream,
    protocols: &[SniffProtocol],
    timeout: Duration,
) -> Option<Sniffed> {
    sniff_with(protocols, timeout, |cx, buf| {
        stream.poll_peek(cx, &mut ReadBuf::new(buf))
    })
    .await
}

/// Apply the same non-consuming sniff to a userspace or kernel TCP stream.
pub async fn sniff_stream(
    stream: &mut dyn PeekableStream,
    protocols: &[SniffProtocol],
    timeout: Duration,
) -> Option<Sniffed> {
    sniff_with(protocols, timeout, |cx, buf| {
        Pin::new(&mut *stream).poll_peek(cx, buf)
    })
    .await
}

async fn sniff_with(
    protocols: &[SniffProtocol],
    timeout: Duration,
    mut peek: impl FnMut(&mut Context<'_>, &mut [u8]) -> Poll<io::Result<usize>>,
) -> Option<Sniffed> {
    let limit = protocols
        .iter()
        .filter_map(|protocol| match protocol {
            SniffProtocol::Http => Some(MAX_HTTP_SNIFF),
            SniffProtocol::Tls => Some(MAX_TLS_SNIFF),
            SniffProtocol::Dns => Some(2 + dns::MAX_QUERY),
            SniffProtocol::Quic => None,
        })
        .max()?;
    let deadline = Instant::now() + timeout;
    let mut buffer = vec![0u8; limit];
    loop {
        let peeked = match timeout_at(deadline, poll_fn(|cx| peek(cx, &mut buffer))).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return None,
            Ok(Ok(peeked)) => peeked,
        };
        let data = &buffer[..peeked];
        for protocol in protocols {
            let found = match protocol {
                SniffProtocol::Tls => parse_tls_client_hello(data),
                SniffProtocol::Http => parse_http_host(data).map(|domain| Sniffed {
                    domain,
                    protocol: SniffProtocol::Http,
                    alpn: None,
                }),
                SniffProtocol::Dns => dns::parse_tcp(data),
                SniffProtocol::Quic => None,
            };
            if found.is_some() {
                return found;
            }
        }

        if !may_reveal_more(protocols, data) {
            return None;
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        tokio::time::sleep((deadline - now).min(Duration::from_millis(2))).await;
    }
}

/// Inspect the first client datagram of a flow, in configured protocol order.
pub fn sniff_udp(data: &[u8], protocols: &[SniffProtocol]) -> Option<Sniffed> {
    protocols.iter().find_map(|protocol| match protocol {
        SniffProtocol::Quic => parse_quic_initial(data),
        SniffProtocol::Dns => dns::parse_query(data),
        SniffProtocol::Http | SniffProtocol::Tls => None,
    })
}

fn may_reveal_more(protocols: &[SniffProtocol], data: &[u8]) -> bool {
    protocols.iter().any(|protocol| match protocol {
        SniffProtocol::Tls => matches!(tls_records(data), TlsRecords::Incomplete),
        SniffProtocol::Http => http_incomplete(data),
        SniffProtocol::Dns => dns::tcp_incomplete(data),
        SniffProtocol::Quic => false,
    })
}

enum TlsRecords<'a> {
    Incomplete,
    Invalid,
    Complete(&'a [u8]),
}

// A ClientHello can span records, including its four-byte handshake header.
fn tls_records(data: &[u8]) -> TlsRecords<'_> {
    if data.len() > MAX_TLS_SNIFF {
        return TlsRecords::Invalid;
    }
    let mut offset = 0;
    let mut payload = 0;
    let mut header = [0u8; 4];
    loop {
        let rest = &data[offset..];
        if rest
            .first()
            .is_some_and(|kind| *kind != TLS_RECORD_HANDSHAKE)
            || offset + 5 >= MAX_TLS_SNIFF
        {
            return TlsRecords::Invalid;
        }
        if rest.len() < 5 {
            return TlsRecords::Incomplete;
        }
        let size = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
        let end = offset + 5 + size;
        if rest[1] != 0x03 || rest[2] > 0x04 || size == 0 || end > MAX_TLS_SNIFF {
            return TlsRecords::Invalid;
        }
        let Some(record) = data.get(offset + 5..end) else {
            return TlsRecords::Incomplete;
        };
        if payload < header.len() {
            let count = (header.len() - payload).min(size);
            header[payload..payload + count].copy_from_slice(&record[..count]);
            if header[0] != TLS_HANDSHAKE_CLIENT_HELLO {
                return TlsRecords::Invalid;
            }
        }
        payload += size;
        if payload >= header.len() {
            let len = u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize + 4;
            if payload >= len {
                return TlsRecords::Complete(&data[..end]);
            }
            if end + 5 + (len - payload) > MAX_TLS_SNIFF {
                return TlsRecords::Invalid;
            }
        }
        offset = end;
    }
}

fn http_incomplete(data: &[u8]) -> bool {
    if data.len() >= MAX_HTTP_SNIFF || find_head_end(data).is_some() {
        return false;
    }
    let Some(first) = data.first() else {
        return true;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    data.iter()
        .all(|byte| matches!(*byte, b'\r' | b'\n' | b'\t') || (0x20..=0x7e).contains(byte))
}

fn find_head_end(data: &[u8]) -> Option<usize> {
    let limit = data.len().min(MAX_HTTP_SNIFF + 4);
    data[..limit]
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
}

fn parse_client_hello(body: &[u8], protocol: SniffProtocol) -> Option<Sniffed> {
    let mut reader = Reader::new(body);
    let quic = protocol == SniffProtocol::Quic;
    let legacy_version = reader.u16()?;
    if quic && legacy_version != 0x0303 {
        return None;
    }
    reader.take(32)?; // random

    let session_id_len = usize::from(reader.u8()?);
    reader.take(session_id_len)?;

    let cipher_suites_len = usize::from(reader.u16()?);
    if cipher_suites_len % 2 != 0 {
        return None;
    }
    reader.take(cipher_suites_len)?;

    let compression_len = usize::from(reader.u8()?);
    let compression = reader.take(compression_len)?;
    if quic && (session_id_len > 32 || cipher_suites_len == 0 || compression != [0]) {
        return None;
    }

    if reader.remaining() == 0 {
        return None;
    }
    let extensions_len = usize::from(reader.u16()?);
    let extensions = reader.take(extensions_len)?;
    if reader.remaining() != 0 {
        return None;
    }

    let mut extensions = Reader::new(extensions);
    let mut server_name = None;
    let mut alpn = None;
    while extensions.remaining() > 0 {
        let extension_type = extensions.u16()?;
        let extension_len = usize::from(extensions.u16()?);
        let extension = extensions.take(extension_len)?;
        match extension_type {
            TLS_EXTENSION_SERVER_NAME if server_name.is_none() => {
                server_name = parse_server_name(extension, quic);
                if quic && server_name.is_none() {
                    return None;
                }
            }
            TLS_EXTENSION_ALPN if alpn.is_none() => {
                alpn = parse_alpn(extension);
                if quic && alpn.is_none() {
                    return None;
                }
            }
            TLS_EXTENSION_SERVER_NAME | TLS_EXTENSION_ALPN if quic => return None,
            _ => {}
        }
    }

    Some(Sniffed {
        domain: server_name?,
        protocol,
        alpn,
    })
}

fn parse_server_name(data: &[u8], quic: bool) -> Option<String> {
    let mut reader = Reader::new(data);
    let list_len = usize::from(reader.u16()?);
    let list = reader.take(list_len)?;
    if reader.remaining() != 0 {
        return None;
    }
    let mut list = Reader::new(list);
    while list.remaining() > 0 {
        let name_type = list.u8()?;
        let name_len = usize::from(list.u16()?);
        let name = list.take(name_len)?;
        if quic && (name_type != TLS_NAME_TYPE_HOST_NAME || list.remaining() != 0) {
            return None;
        }
        if name_type == TLS_NAME_TYPE_HOST_NAME {
            return normalize_domain(name);
        }
    }
    None
}

fn parse_alpn(data: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut reader = Reader::new(data);
    let list_len = usize::from(reader.u16()?);
    let list = reader.take(list_len)?;
    if reader.remaining() != 0 {
        return None;
    }
    let mut list = Reader::new(list);
    let mut protocols = Vec::new();
    while list.remaining() > 0 {
        let length = usize::from(list.u8()?);
        if length == 0 {
            return None;
        }
        protocols.push(list.take(length)?.to_vec());
    }
    (!protocols.is_empty()).then_some(protocols)
}

fn normalize_http_host(value: &str) -> Option<String> {
    let value = value.trim_matches([' ', '\t']);
    if value.is_empty() {
        return None;
    }
    let host = if let Some(rest) = value.strip_prefix('[') {
        let (host, rest) = rest.split_once(']')?;
        if !rest.is_empty() {
            let port = rest.strip_prefix(':')?;
            parse_port(port)?;
        }
        host
    } else {
        match value.split_once(':') {
            Some((host, port)) => {
                if host.contains(':') {
                    return None;
                }
                parse_port(port)?;
                host
            }
            None => value,
        }
    };
    normalize_domain(host.as_bytes())
}

fn parse_port(value: &str) -> Option<u16> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port = value.parse::<u16>().ok()?;
    (port != 0).then_some(port)
}

/// Validate and canonicalize a DNS hostname.
fn normalize_domain(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || !raw.is_ascii() {
        return None;
    }
    let raw = raw.strip_suffix(b".").unwrap_or(raw);
    if raw.is_empty() || raw.len() > 253 {
        return None;
    }
    if std::str::from_utf8(raw).ok()?.parse::<IpAddr>().is_ok() {
        return None;
    }
    for label in raw.split(|byte| *byte == b'.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.first() == Some(&b'-') || label.last() == Some(&b'-') {
            return None;
        }
        if !label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_'))
        {
            return None;
        }
    }
    String::from_utf8(raw.to_ascii_lowercase()).ok()
}

fn skip_pattern_matches(pattern: &str, domain: &str) -> bool {
    // Keep generic partial-label globs for native configurations.
    if pattern.contains('?')
        || pattern
            .split('.')
            .any(|label| label != "*" && label.contains('*'))
    {
        return wildcard_matches(pattern.as_bytes(), domain.as_bytes());
    }
    xudao_common::domain::matches_pattern(pattern, domain)
}

fn wildcard_matches(pattern: &[u8], value: &[u8]) -> bool {
    let (mut pattern_index, mut value_index) = (0usize, 0usize);
    let mut star = None;
    let mut star_value = 0usize;

    while value_index < value.len() {
        match pattern.get(pattern_index) {
            Some(b'*') => {
                star = Some(pattern_index);
                star_value = value_index;
                pattern_index += 1;
            }
            Some(b'?') => {
                pattern_index += 1;
                value_index += 1;
            }
            Some(byte) if *byte == value[value_index] => {
                pattern_index += 1;
                value_index += 1;
            }
            _ => {
                let Some(star_index) = star else {
                    return false;
                };
                star_value += 1;
                value_index = star_value;
                pattern_index = star_index + 1;
            }
        }
    }
    while pattern.get(pattern_index) == Some(&b'*') {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

/// Bounds-checked big-endian reader for untrusted protocol payloads.
struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.position)
    }

    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let end = self.position.checked_add(length)?;
        let slice = self.data.get(self.position..end)?;
        self.position = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(*self.take(1)?.first()?)
    }

    fn u16(&mut self) -> Option<u16> {
        let bytes = self.take(2)?;
        Some(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u24(&mut self) -> Option<u32> {
        let bytes = self.take(3)?;
        Some(u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pub(super) fn client_hello(domain: Option<&str>, alpn: Option<&[&[u8]]>) -> Vec<u8> {
        let mut extensions = Vec::new();
        if let Some(domain) = domain {
            let name = domain.as_bytes();
            let mut server_name = Vec::new();
            server_name.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
            server_name.push(TLS_NAME_TYPE_HOST_NAME);
            server_name.extend_from_slice(&(name.len() as u16).to_be_bytes());
            server_name.extend_from_slice(name);
            extensions.extend_from_slice(&TLS_EXTENSION_SERVER_NAME.to_be_bytes());
            extensions.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&server_name);
        }
        if let Some(protocols) = alpn {
            let mut list = Vec::new();
            for protocol in protocols {
                list.push(protocol.len() as u8);
                list.extend_from_slice(protocol);
            }
            extensions.extend_from_slice(&TLS_EXTENSION_ALPN.to_be_bytes());
            extensions.extend_from_slice(&((list.len() + 2) as u16).to_be_bytes());
            extensions.extend_from_slice(&(list.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&list);
        }

        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]);
        hello.extend_from_slice(&[0x5a; 32]);
        hello.push(0); // session id
        hello.extend_from_slice(&2u16.to_be_bytes());
        hello.extend_from_slice(&[0x13, 0x01]); // cipher suite
        hello.push(1);
        hello.push(0); // null compression
        hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(TLS_HANDSHAKE_CLIENT_HELLO);
        handshake.extend_from_slice(&(hello.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&hello);

        let mut record = Vec::new();
        record.push(TLS_RECORD_HANDSHAKE);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn parses_tls_sni_and_alpn() {
        let record = client_hello(Some("Example.COM"), Some(&[b"h2", b"http/1.1"]));
        let sniffed = parse_tls_client_hello(&record).expect("client hello");
        assert_eq!(sniffed.domain, "example.com");
        assert_eq!(sniffed.protocol, SniffProtocol::Tls);
        assert_eq!(
            sniffed.alpn,
            Some(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        );
    }

    #[test]
    fn rejects_truncated_and_malformed_tls() {
        let record = client_hello(Some("example.com"), None);
        for length in 0..record.len() {
            assert!(
                parse_tls_client_hello(&record[..length]).is_none(),
                "accepted truncated ClientHello of {length} bytes"
            );
        }
        assert!(parse_tls_client_hello(&[]).is_none());

        let mut not_handshake = record.clone();
        not_handshake[0] = 0x17; // application data
        assert!(parse_tls_client_hello(&not_handshake).is_none());

        assert!(parse_tls_client_hello(&[0x16, 0x03]).is_none());
    }

    #[test]
    fn rejects_client_hello_without_sni() {
        let record = client_hello(None, None);
        assert!(parse_tls_client_hello(&record).is_none());
    }

    #[test]
    fn rejects_oversized_tls_payload() {
        let mut record = client_hello(Some("example.com"), None);
        record.resize(MAX_TLS_SNIFF + 1, 0);
        assert!(parse_tls_client_hello(&record).is_none());
    }

    #[test]
    fn rejects_invalid_sni_names() {
        for domain in ["", "-bad.example", "bad..example", "bad/name", "[::1]"] {
            let record = client_hello(Some(domain), None);
            assert!(
                parse_tls_client_hello(&record).is_none(),
                "accepted SNI `{domain}`"
            );
        }
    }

    #[test]
    fn parses_http_host_header() {
        let request = b"GET /path HTTP/1.1\r\nUser-Agent: test\r\nhOsT: Example.COM:8080\r\n\r\n";
        assert_eq!(parse_http_host(request).as_deref(), Some("example.com"));

        let request = b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n";
        assert_eq!(parse_http_host(request).as_deref(), Some("example.com"));

        let request = b"POST / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n";
        assert!(parse_http_host(request).is_none());
    }

    #[test]
    fn ignores_connect_and_missing_host() {
        let request = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(parse_http_host(request).is_none());

        let request = b"GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n";
        assert!(parse_http_host(request).is_none());
    }

    #[test]
    fn rejects_truncated_malformed_and_oversized_http() {
        let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        for length in 0..request.len() {
            assert!(
                parse_http_host(&request[..length]).is_none(),
                "accepted truncated HTTP head of {length} bytes"
            );
        }
        assert!(parse_http_host(b"GET / HTTP/1.1\r\nBroken\r\n\r\n").is_none());
        assert!(parse_http_host(b"GET / HTTP/2.0\r\nHost: example.com\r\n\r\n").is_none());

        let mut oversized = Vec::new();
        oversized.extend_from_slice(b"GET / HTTP/1.1\r\nHost: example.com\r\nX: ");
        oversized.resize(MAX_HTTP_SNIFF + 8, b'a');
        oversized.extend_from_slice(b"\r\n\r\n");
        assert!(parse_http_host(&oversized).is_none());
    }

    #[test]
    fn matches_port_ranges() {
        let range = PortRange::parse("8080-8880").expect("range");
        assert!(range.contains(8080));
        assert!(range.contains(8880));
        assert!(!range.contains(8881));
        assert!(PortRange::parse("0").is_none());
        assert!(PortRange::parse("9000-8000").is_none());
        assert!(PortRange::parse("not-a-port").is_none());
    }

    #[test]
    fn skip_domains_match_exact_suffix_and_wildcards() {
        let config = SniffConfig::new(
            Vec::new(),
            vec![
                "Exact.Example".to_string(),
                "+.push.apple.com".to_string(),
                "*.lan".to_string(),
                "ads.*.example".to_string(),
            ],
        );
        assert!(config.is_skipped("exact.example"));
        assert!(!config.is_skipped("sub.exact.example"));
        assert!(config.is_skipped("push.apple.com"));
        assert!(config.is_skipped("a.b.push.apple.com"));
        assert!(!config.is_skipped("notpush.apple.com"));
        assert!(config.is_skipped("router.lan"));
        assert!(!config.is_skipped("lan"));
        assert!(config.is_skipped("ads.foo.example"));
        assert!(!config.is_skipped("ads.foo.example.net"));
    }

    #[tokio::test]
    async fn sniff_peeks_without_consuming_the_stream() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("address");
        let client = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(address)
                .await
                .expect("connect");
            stream
                .write_all(&client_hello(Some("echo.example"), None))
                .await
                .expect("write");
            stream
        });

        let (mut server, _) = listener.accept().await.expect("accept");
        let protocols = [SniffProtocol::Tls];
        let timeout = Duration::from_secs(1);
        let sniffed = sniff_tcp(&server, &protocols, timeout)
            .await
            .expect("socket SNI");
        assert_eq!(sniffed.domain, "echo.example");
        assert_eq!(
            sniff_stream(&mut server, &protocols, timeout).await,
            Some(sniffed)
        );

        let mut replay = vec![0u8; client_hello(Some("echo.example"), None).len()];
        server
            .read_exact(&mut replay)
            .await
            .expect("peek must not consume");
        assert_eq!(&replay[..3], &[0x16, 0x03, 0x01]);
        client.await.expect("client");
    }

    #[tokio::test]
    async fn sniff_timeout_does_not_consume_partial_data() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("address");
        let client = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(address)
                .await
                .expect("connect");
            stream
                .write_all(&[0x16, 0x03, 0x01, 0x40, 0x00])
                .await
                .expect("partial write");
            stream
        });

        let (mut server, _) = listener.accept().await.expect("accept");
        assert!(
            sniff_tcp(&server, &[SniffProtocol::Tls], Duration::from_millis(50))
                .await
                .is_none()
        );

        let mut replay = [0u8; 5];
        server
            .read_exact(&mut replay)
            .await
            .expect("peek must not consume");
        assert_eq!(replay, [0x16, 0x03, 0x01, 0x40, 0x00]);
        client.await.expect("client");
    }
}
