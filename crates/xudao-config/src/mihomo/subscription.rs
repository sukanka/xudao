//! Bounded import of URI-list and Base64 proxy subscriptions.
//!
//! A proxy provider body is normally a mihomo YAML document with a `proxies`
//! list. Many subscriptions instead serve a newline-separated list of proxy
//! URIs, sometimes wrapped in one whole-body Base64 layer. This module detects
//! those shapes before the YAML frontend sees them and maps every supported URI
//! into the existing `MihomoProxy` model, so name decoration, filtering,
//! overrides, transport validation, reload atomicity and private-loader limits
//! keep working unchanged.
//!
//! Limits are explicit. The caller already bounds a provider body, and this
//! module additionally bounds the decoded size, a single line, the node count,
//! query parameters, generated names and duplicate-name work. Untrusted bodies
//! must not panic, and no error echoes a credential.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use base64::Engine as _;
use serde::Deserialize;
use serde::de::{self, MapAccess, Visitor};
use serde_json::Value as Json;
use serde_yaml_ng::{Mapping, Value};

use super::{MAX_PROVIDER_PROXIES, MihomoProviderDocument, MihomoProxy};
use crate::ConfigError;

/// A single subscription line is bounded separately from the whole body so one
/// malformed URI cannot make per-line parsing work unbounded.
const MAX_LINE_BYTES: usize = 32 * 1024;
/// Imported and generated names stay far below the provider name budget.
const MAX_NAME_BYTES: usize = 512;
/// Bound duplicate-name disambiguation so a body of equal names stays linear.
const MAX_NAME_ATTEMPTS: usize = 16;
/// Bound query parameters per URI.
const MAX_QUERY_PARAMS: usize = 64;
/// Bound the key of an unrecognized parameter that is still reported.
const MAX_QUERY_KEY_BYTES: usize = 64;
/// Report only the first few distinct skip reasons.
const MAX_REPORTED_REASONS: usize = 8;
/// A whole-body Base64 layer never decodes to more bytes than the body limit.
const MAX_DECODED_BYTES: usize = crate::MAX_PROVIDER_BYTES as usize;

/// A converted provider body.
pub(super) enum ProviderBody {
    /// A newline-separated URI list, plain or wrapped in one whole-body Base64
    /// layer. Every entry is a node the operator expects to use, so the caller
    /// must reject the provider when conversion leaves none of them usable.
    Subscription {
        proxies: Vec<MihomoProxy>,
        skipped: Vec<(String, usize)>,
        ignored: Vec<(String, usize)>,
    },
    /// One whole-body Base64 layer wrapping a YAML provider document. Ordinary
    /// node filtering applies, but the wrapper itself declares a subscription, so
    /// the caller still requires at least one usable node from it.
    WrappedDocument(Vec<MihomoProxy>),
}

/// Convert a provider body written as a URI list or as whole-body Base64.
///
/// `Ok(None)` means the body looks like neither shape and the ordinary YAML
/// frontend must parse it. `Err` means the body claims a subscription shape but
/// is unusable, so an initial load fails and a refresh keeps the previously
/// accepted provider instead of replacing it with nothing.
pub(super) fn convert_provider_body(
    name: &str,
    text: &str,
) -> Result<Option<ProviderBody>, ConfigError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.trim().is_empty() {
        return Err(ConfigError::Invalid(format!(
            "proxy provider `{name}` has an empty body [provider-body-empty]"
        )));
    }
    if first_content_line(text).is_some_and(looks_like_uri) {
        return parse_uri_body(name, text).map(Some);
    }
    let Some(compact) = compact_base64(text) else {
        return Ok(None);
    };
    let decoded = decode_base64(&compact)
        .filter(|bytes| bytes.len() <= MAX_DECODED_BYTES)
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .ok_or_else(|| invalid_body(name))?;
    if first_content_line(&decoded).is_some_and(looks_like_uri) {
        return parse_uri_body(name, &decoded).map(Some);
    }
    // One whole-body Base64 layer may also wrap a mihomo provider document.
    let document: MihomoProviderDocument =
        crate::yaml::load(&decoded).map_err(|_| invalid_body(name))?;
    Ok(Some(ProviderBody::WrappedDocument(document.proxies)))
}

fn invalid_body(name: &str) -> ConfigError {
    ConfigError::Invalid(format!(
        "proxy provider `{name}` body is neither a YAML provider document nor a supported \
         Base64 subscription [provider-subscription-invalid]"
    ))
}

fn first_content_line(text: &str) -> Option<&str> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
}

fn looks_like_uri(line: &str) -> bool {
    line.split_once("://")
        .is_some_and(|(scheme, _)| valid_scheme(scheme))
}

fn valid_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    scheme.len() <= 16
        && first.is_ascii_alphabetic()
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

/// Accept only bodies whose non-whitespace bytes are Base64 characters, so a
/// YAML document is never mistaken for an encoded subscription.
fn compact_base64(text: &str) -> Option<String> {
    let mut compact = String::new();
    for byte in text.bytes() {
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' => {}
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'=' | b'-' | b'_' => {
                compact.push(char::from(byte));
            }
            _ => return None,
        }
    }
    (compact.len() >= 16).then_some(compact)
}

/// Decode standard or URL-safe Base64, padded or unpadded, ignoring whitespace.
fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut normalized = String::with_capacity(input.len() + 3);
    for byte in input.bytes() {
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' => {}
            b'-' => normalized.push('+'),
            b'_' => normalized.push('/'),
            b'+' | b'/' | b'=' | b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => {
                normalized.push(char::from(byte));
            }
            _ => return None,
        }
    }
    while normalized.len() % 4 != 0 {
        normalized.push('=');
    }
    base64::engine::general_purpose::STANDARD
        .decode(normalized.as_bytes())
        .ok()
}

fn parse_uri_body(name: &str, text: &str) -> Result<ProviderBody, ConfigError> {
    let mut proxies = Vec::new();
    let mut skipped: BTreeMap<String, usize> = BTreeMap::new();
    let mut ignored: BTreeMap<String, usize> = BTreeMap::new();
    let mut names = NameBook::default();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if line.len() > MAX_LINE_BYTES {
            count_skip(&mut skipped, "line exceeds the length limit");
            continue;
        }
        let Some((scheme, rest)) = split_uri(line) else {
            count_skip(&mut skipped, "line is not a proxy URI");
            continue;
        };
        let mut node = match build_node(&scheme.to_ascii_lowercase(), rest) {
            Ok(node) => node,
            Err(reason) => {
                count_skip(&mut skipped, &reason);
                continue;
            }
        };
        if proxies.len() >= MAX_PROVIDER_PROXIES {
            return Err(ConfigError::Invalid(format!(
                "proxy provider `{name}` has more than {MAX_PROVIDER_PROXIES} subscription \
                 entries [provider-subscription-limit]"
            )));
        }
        let fallback = node.fallback_name();
        let Some(node_name) = names.unique(node.name.as_deref().unwrap_or(&fallback)) else {
            count_skip(&mut skipped, "unresolvable duplicate node name");
            continue;
        };
        for key in std::mem::take(&mut node.ignored) {
            count_skip(&mut ignored, &key);
        }
        let proxy: MihomoProxy =
            serde_yaml_ng::from_value(node.finish(&node_name)).map_err(|_| {
                ConfigError::Invalid(format!(
                    "proxy provider `{name}` subscription entry at line {} is invalid \
                 [provider-subscription-invalid]",
                    index + 1
                ))
            })?;
        proxies.push(proxy);
    }
    if proxies.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "proxy provider `{name}` subscription contains no supported proxy URI \
             [provider-subscription-empty]"
        )));
    }
    Ok(ProviderBody::Subscription {
        proxies,
        skipped: bounded_reasons(skipped),
        ignored: bounded_reasons(ignored),
    })
}

fn count_skip(skipped: &mut BTreeMap<String, usize>, reason: &str) {
    *skipped.entry(reason.to_owned()).or_default() += 1;
}

fn bounded_reasons(skipped: BTreeMap<String, usize>) -> Vec<(String, usize)> {
    let mut reasons: Vec<(String, usize)> = skipped.into_iter().collect();
    if reasons.len() > MAX_REPORTED_REASONS {
        let remaining: usize = reasons[MAX_REPORTED_REASONS..]
            .iter()
            .map(|(_, count)| count)
            .sum();
        reasons.truncate(MAX_REPORTED_REASONS);
        reasons.push(("other reasons".to_owned(), remaining));
    }
    reasons
}

fn split_uri(line: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = line.split_once("://")?;
    valid_scheme(scheme).then_some((scheme, rest))
}

fn split_fragment(rest: &str) -> Result<(&str, Option<String>), String> {
    let Some((body, raw)) = rest.split_once('#') else {
        return Ok((rest, None));
    };
    let decoded = percent_decode(raw).ok_or("invalid percent-encoding in the node name")?;
    let name = sanitize_name(decoded.trim());
    Ok((body, (!name.is_empty()).then_some(name)))
}

fn split_query(body: &str) -> (&str, Option<&str>) {
    match body.split_once('?') {
        Some((body, query)) => (body, Some(query)),
        None => (body, None),
    }
}

fn parse_query(raw: Option<&str>) -> Result<Query, String> {
    match raw {
        Some(raw) => Query::parse(raw),
        None => Ok(Query::default()),
    }
}

fn authority_head(body: &str) -> &str {
    match body.split_once('/') {
        Some((head, _)) => head,
        None => body,
    }
}

fn build_node(scheme: &str, rest: &str) -> Result<Node, String> {
    match scheme {
        "ss" | "shadowsocks" => node_ss(rest),
        "vmess" => node_vmess(rest),
        "vless" => node_vless(rest),
        "trojan" => node_trojan(rest),
        "hysteria2" | "hy2" => node_hysteria2(rest),
        "tuic" => node_tuic(rest),
        "http" | "https" => node_http(rest, scheme == "https"),
        "socks5" | "socks5h" | "socks" => node_socks(rest),
        other => Err(format!("unsupported scheme `{other}`")),
    }
}

/// A proxy node under construction. Fields not set here fall back to the typed
/// converter's own defaults, exactly like a YAML provider document.
struct Node {
    kind: &'static str,
    server: String,
    port: u16,
    name: Option<String>,
    fields: Mapping,
    /// Options the URI declared that have no engine equivalent and no security
    /// or egress effect. They are reported instead of being applied silently.
    ignored: Vec<String>,
}

impl Node {
    fn new(kind: &'static str, server: &str, port: u16) -> Self {
        Self {
            kind,
            server: server.to_owned(),
            port,
            name: None,
            fields: Mapping::new(),
            ignored: Vec::new(),
        }
    }

    fn set(&mut self, key: &str, value: Value) {
        self.fields.insert(Value::from(key), value);
    }

    fn text(&mut self, key: &str, value: &str) {
        self.set(key, Value::from(value));
    }

    fn flag(&mut self, key: &str, value: bool) {
        self.set(key, Value::Bool(value));
    }

    fn ignore_option(&mut self, name: &str) {
        if name.len() > MAX_QUERY_KEY_BYTES || !name.bytes().all(|byte| byte.is_ascii_graphic()) {
            return;
        }
        if !self.ignored.iter().any(|existing| existing == name) {
            self.ignored.push(name.to_owned());
        }
    }

    fn fallback_name(&self) -> String {
        format!("{}:{}", self.server, self.port)
    }

    fn finish(self, name: &str) -> Value {
        let mut fields = self.fields;
        fields.insert(Value::from("name"), Value::from(name));
        fields.insert(Value::from("type"), Value::from(self.kind));
        fields.insert(Value::from("server"), Value::from(self.server));
        fields.insert(Value::from("port"), Value::from(self.port));
        Value::Mapping(fields)
    }
}

/// Imported names must stay unique so one subscription cannot fail the whole
/// provider through duplicate names, and disambiguation work must stay linear.
#[derive(Default)]
struct NameBook {
    used: BTreeSet<String>,
    counters: BTreeMap<String, usize>,
}

impl NameBook {
    fn unique(&mut self, raw: &str) -> Option<String> {
        let base = sanitize_name(raw);
        if base.is_empty() {
            return None;
        }
        let key = base.to_ascii_lowercase();
        if self.used.insert(key.clone()) {
            return Some(base);
        }
        let start = self.counters.get(&key).copied().unwrap_or(2);
        for suffix in start..=start.saturating_add(MAX_NAME_ATTEMPTS) {
            let candidate = format!("{base} #{suffix}");
            if candidate.len() > MAX_NAME_BYTES {
                return None;
            }
            if self.used.insert(candidate.to_ascii_lowercase()) {
                self.counters.insert(key, suffix.saturating_add(1));
                return Some(candidate);
            }
        }
        None
    }
}

/// Keep control characters out of node names, which are logged and displayed,
/// and bound the name length.
fn sanitize_name(raw: &str) -> String {
    let mut name = String::new();
    for character in raw.chars() {
        let replacement = if character.is_control() {
            ' '
        } else {
            character
        };
        if name.len() + replacement.len_utf8() > MAX_NAME_BYTES {
            break;
        }
        name.push(replacement);
    }
    name.trim().to_owned()
}

/// Decoded query parameters, keyed by lowercase kebab-case name.
#[derive(Default)]
struct Query {
    values: BTreeMap<String, String>,
}

impl Query {
    fn parse(raw: &str) -> Result<Self, String> {
        let mut values = BTreeMap::new();
        for pair in raw.split('&').filter(|pair| !pair.is_empty()) {
            if values.len() >= MAX_QUERY_PARAMS {
                return Err("too many query parameters".to_owned());
            }
            let (key, value) = match pair.split_once('=') {
                Some((key, value)) => (key, value),
                None => (pair, ""),
            };
            let key = percent_decode(key).ok_or("invalid percent-encoding")?;
            let key = key.trim().replace('_', "-").to_ascii_lowercase();
            if key.is_empty() {
                continue;
            }
            let value = percent_decode(value).ok_or("invalid percent-encoding")?;
            if values.insert(key, value).is_some() {
                return Err("duplicate query parameter".to_owned());
            }
        }
        Ok(Self { values })
    }

    /// Remove the first matching alias. Several aliases are accepted for the
    /// same setting, but they must not disagree.
    fn take(&mut self, names: &[&str]) -> Result<Option<String>, String> {
        let mut found: Option<String> = None;
        for name in names {
            let Some(value) = self.values.remove(*name) else {
                continue;
            };
            match &found {
                Some(existing) if *existing != value => {
                    return Err("conflicting query parameters".to_owned());
                }
                Some(_) => {}
                None => found = Some(value),
            }
        }
        Ok(found)
    }

    fn flag(&mut self, names: &[&str]) -> Result<Option<bool>, String> {
        self.take(names)?
            .map(|value| parse_flag(&value))
            .transpose()
    }

    /// Carry remaining options into the typed schema without overwriting the
    /// URI authority, credentials or security settings already resolved.
    fn drain_into(mut self, node: &mut Node) -> Result<(), String> {
        if let Some(network) = self.take(&["type", "network"])? {
            node.text("network", &network);
        }
        if let Some(skip) = self.flag(&[
            "allowinsecure",
            "allow-insecure",
            "insecure",
            "skip-cert-verify",
        ])? {
            node.flag("skip-cert-verify", skip);
        }
        for (key, value) in self.values {
            if key.len() > MAX_QUERY_KEY_BYTES || !key.bytes().all(|byte| byte.is_ascii_graphic()) {
                return Err("invalid query parameter name".to_owned());
            }
            if matches!(key.as_str(), "server" | "port")
                || node.fields.contains_key(Value::from(key.as_str()))
            {
                return Err("query parameter conflicts with a resolved URI field".to_owned());
            }
            match key.as_str() {
                "mux" | "udp-over-tcp" => {
                    if parse_flag(&value)? {
                        node.flag(&key, true);
                    }
                }
                "udp"
                | "tls"
                | "tfo"
                | "mptcp"
                | "global-padding"
                | "authenticated-length"
                | "disable-mtu-discovery"
                | "packet-addr"
                | "xudp" => {
                    node.flag(&key, parse_flag(&value)?);
                }
                _ => node.text(&key, &value),
            }
        }
        Ok(())
    }

    /// Consume every remaining parameter. Schemes whose typed converter rejects
    /// unknown active options classify them here instead of forwarding them.
    fn remaining(self) -> impl Iterator<Item = (String, String)> {
        self.values.into_iter()
    }
}

/// An empty value is never treated as `true`: TLS verification stays on unless
/// the URI states that it should be disabled.
fn parse_flag(value: &str) -> Result<bool, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "0" | "false" | "no" | "off" | "none" => Ok(false),
        "1" | "true" | "yes" | "on" => Ok(true),
        _ => Err("option value is not a boolean".to_owned()),
    }
}

fn percent_decode(input: &str) -> Option<String> {
    if !input.contains('%') {
        return Some(input.to_owned());
    }
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'%' {
            let high = hex_digit(*bytes.get(index + 1)?)?;
            let low = hex_digit(*bytes.get(index + 2)?)?;
            decoded.push(high * 16 + low);
            index += 3;
        } else {
            decoded.push(byte);
            index += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

struct UriParts<'a> {
    userinfo: Option<&'a str>,
    host: &'a str,
    port: u16,
    query: Query,
    fragment: Option<String>,
}

fn parse_parts(rest: &str) -> Result<UriParts<'_>, String> {
    let (body, fragment) = split_fragment(rest)?;
    let (body, raw_query) = split_query(body);
    let query = parse_query(raw_query)?;
    let body = authority_head(body);
    let (userinfo, authority) = match body.rsplit_once('@') {
        Some((userinfo, authority)) => (Some(userinfo), authority),
        None => (None, body),
    };
    let (host, port) = split_host_port(authority)?;
    Ok(UriParts {
        userinfo,
        host,
        port,
        query,
        fragment,
    })
}

fn split_host_port(authority: &str) -> Result<(&str, u16), String> {
    let (host, port) = match authority.strip_prefix('[') {
        Some(bracketed) => {
            let (host, tail) = bracketed
                .split_once(']')
                .ok_or("malformed IPv6 server address")?;
            (host, tail.strip_prefix(':').ok_or("missing port")?)
        }
        None => authority.rsplit_once(':').ok_or("missing port")?,
    };
    let port: u16 = port.trim().parse().map_err(|_| "invalid port")?;
    if port == 0 {
        return Err("invalid port".to_owned());
    }
    validate_host(host)?;
    Ok((host, port))
}

fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > 255 {
        return Err("invalid server".to_owned());
    }
    if host.chars().any(|character| {
        character.is_control()
            || character.is_whitespace()
            || matches!(character, '/' | '?' | '#' | '@' | '[' | ']')
    }) {
        return Err("invalid server".to_owned());
    }
    Ok(())
}

fn first_entry(value: &str) -> &str {
    match value.split_once(',') {
        Some((first, _)) => first.trim(),
        None => value.trim(),
    }
}

/// Turn a camouflage host header into a TLS server name. Only the intended
/// verification name is derived; verification itself is never disabled.
fn host_to_sni(value: &str) -> Option<String> {
    let host = first_entry(value);
    if host.is_empty() {
        return None;
    }
    let host = match host.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((inner, _)) => inner,
            None => rest,
        },
        None => match host.rsplit_once(':') {
            Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                name
            }
            _ => host,
        },
    };
    (!host.is_empty()).then(|| host.to_owned())
}

fn node_ss(rest: &str) -> Result<Node, String> {
    let (body, fragment) = split_fragment(rest)?;
    let (body, raw_query) = split_query(body);
    let query = parse_query(raw_query)?;
    let (method, credential, host, port) = match body.rsplit_once('@') {
        Some((userinfo, hostport)) => {
            let (host, port) = split_host_port(authority_head(hostport))?;
            let (method, credential) = ss_credentials(userinfo)?;
            (method, credential, host.to_owned(), port)
        }
        None => {
            // Legacy SIP002 predecessor: the whole `method:credential@host:port`
            // payload is Base64, so it contains no `@` before decoding.
            let decoded = decode_base64(body).ok_or("shadowsocks payload is not Base64")?;
            let decoded =
                String::from_utf8(decoded).map_err(|_| "shadowsocks payload is not UTF-8")?;
            let (userinfo, hostport) = decoded
                .rsplit_once('@')
                .ok_or("malformed shadowsocks URI")?;
            let (host, port) = split_host_port(hostport)?;
            let (raw_method, credential) = userinfo
                .split_once(':')
                .ok_or("shadowsocks URI is missing the method")?;
            let method = percent_decode(raw_method).ok_or("invalid percent-encoding")?;
            let credential = percent_decode(credential).ok_or("invalid percent-encoding")?;
            (method, credential, host.to_owned(), port)
        }
    };
    if method.is_empty() || credential.is_empty() {
        return Err("shadowsocks URI is missing the method or credential".to_owned());
    }
    let mut node = Node::new("ss", &host, port);
    node.name = fragment;
    node.text("method", &method);
    node.text("password", &credential);
    let mut query = query;
    if let Some(plugin) = query
        .take(&["plugin"])?
        .filter(|plugin| !plugin.trim().is_empty())
    {
        node.text("plugin", plugin.trim());
    }
    if let Some(plugin_opts) = query
        .take(&["plugin-opts"])?
        .filter(|opts| !opts.trim().is_empty())
    {
        node.text("plugin-opts", plugin_opts.trim());
    }
    query.drain_into(&mut node)?;
    Ok(node)
}

fn ss_credentials(userinfo: &str) -> Result<(String, String), String> {
    let decoded = percent_decode(userinfo).ok_or("invalid percent-encoding")?;
    if let Some((method, credential)) = decoded.split_once(':') {
        return Ok((method.to_owned(), credential.to_owned()));
    }
    let payload = decode_base64(&decoded).ok_or("shadowsocks credentials are not Base64")?;
    let text = String::from_utf8(payload).map_err(|_| "shadowsocks credentials are not UTF-8")?;
    let (method, credential) = text
        .split_once(':')
        .ok_or("shadowsocks URI is missing the method")?;
    Ok((method.to_owned(), credential.to_owned()))
}

// URI and VMess exporters use camelCase, kebab-case and snake_case for the
// same options. Compare them consistently, including during duplicate checks.
fn folded_key(key: &str) -> String {
    key.trim().replace(['-', '_'], "").to_ascii_lowercase()
}

// These fields must be handled by the protocol or the typed proxy schema.
// An unconsumed spelling cannot be reduced to an ignored compatibility hint.
fn requires_enforcement(key: &str) -> bool {
    key.starts_with("cert")
        || key.starts_with("clientcert")
        || key.starts_with("pinned")
        || key.starts_with("tls")
        || key.starts_with("reality")
        || matches!(
            key,
            "security"
                | "encryption"
                | "sni"
                | "servername"
                | "disablesni"
                | "allowinsecure"
                | "insecure"
                | "skipcertverify"
                | "namecertverify"
                | "fingerprint"
                | "clientfingerprint"
                | "fp"
                | "pin"
                | "pinsha256"
                | "ca"
                | "castr"
                | "cacert"
                | "cafile"
                | "capath"
                | "clientkey"
                | "key"
                | "privatekey"
                | "publickey"
                | "pbk"
                | "sid"
                | "shortid"
                | "ech"
                | "echopts"
                | "dialerproxy"
                | "interfacename"
                | "routingmark"
                | "ipversion"
                | "server"
                | "address"
                | "port"
                | "ports"
                | "mport"
                | "hopinterval"
                | "porthopping"
                | "auth"
                | "authstr"
                | "user"
                | "username"
                | "password"
                | "token"
                | "id"
                | "uuid"
                | "alterid"
                | "aid"
                | "method"
                | "cipher"
                | "protocol"
                | "protocolparam"
                | "flow"
                | "network"
                | "net"
                | "transport"
                | "alpn"
                | "obfs"
                | "obfspassword"
                | "plugin"
                | "pluginopts"
                | "pluginoptions"
                | "mux"
                | "smux"
                | "packetencoding"
                | "udpovertcp"
                | "udpoverstream"
                | "udprelaymode"
                | "authenticatedlength"
                | "globalpadding"
                | "headers"
                | "ws"
                | "wsopts"
                | "wsoptions"
                | "wsheaders"
                | "wspath"
                | "http"
                | "httpopts"
                | "h2"
                | "h2opts"
                | "grpc"
                | "grpcopts"
        )
}

/// Check both URI leftovers and Base64-wrapped YAML after provider filtering.
/// Only the typed schema can activate a setting that disables verification.
pub(super) fn unsupported_constraint(proxy: &MihomoProxy) -> bool {
    if unsupported_typed_options(proxy) {
        return true;
    }
    if let (Some(sni), Some(servername)) = (&proxy.sni, &proxy.servername)
        && !sni.eq_ignore_ascii_case(servername)
    {
        return true;
    }
    if let Some(ws) = &proxy.ws_opts
        && let (Some(path), Some(legacy)) = (&ws.path, &proxy.ws_path)
        && path != legacy
    {
        return true;
    }
    if let Some(smux) = &proxy.smux {
        let Some(fields) = smux.as_mapping() else {
            return true;
        };
        // SmuxInput consumes `enabled` and `protocol` exactly. Do not let an
        // alternate spelling disable a requested mux or conceal a TLS option.
        for (key, value) in fields {
            let Some(key) = key.as_str() else { return true };
            let folded = folded_key(key);
            if !matches!(key, "enabled" | "protocol")
                && (matches!(folded.as_str(), "enable" | "enabled")
                    || requires_enforcement(&folded))
                && super::option_is_active(value)
            {
                return true;
            }
        }
    }
    if proxy
        .ws_opts
        .as_ref()
        .is_some_and(|o| unsupported_nested(&o.extra))
        || proxy
            .http_opts
            .as_ref()
            .is_some_and(|o| unsupported_nested(&o.extra))
        || proxy
            .h2_opts
            .as_ref()
            .is_some_and(|o| unsupported_nested(&o.extra))
        || proxy
            .grpc_opts
            .as_ref()
            .is_some_and(|o| unsupported_nested(&o.extra))
    {
        return true;
    }
    proxy.extra.iter().any(|(key, value)| {
        let key = folded_key(key);
        match key.as_str() {
            "headertype" | "encryption" => value.as_str().is_none_or(|option| {
                !option.trim().is_empty() && !option.trim().eq_ignore_ascii_case("none")
            }),
            "tls" | "allowinsecure" | "insecure" | "skipcertverify" => true,
            _ => requires_enforcement(&key) && super::option_is_active(value),
        }
    })
}

fn unsupported_nested<T>(fields: &BTreeMap<String, T>) -> bool {
    fields
        .keys()
        .any(|key| requires_enforcement(&folded_key(key)))
}

// Deserialization removes known fields from `extra` even when the selected
// adapter does not use them. Validate the effective node after overrides.
// The regular adapter still validates the settings it implements, including
// HTTP/SOCKS TLS, Shadowsocks plugins and VLESS REALITY.
fn unsupported_typed_options(proxy: &MihomoProxy) -> bool {
    let kind = proxy.kind.to_ascii_lowercase();
    let kind = kind.as_str();
    let basic = matches!(kind, "socks5" | "http");
    let ss = matches!(kind, "ss" | "shadowsocks");
    let stream = matches!(kind, "vless" | "vmess" | "trojan");
    let hy2 = kind == "hysteria2";
    if !basic && !ss && !stream && !hy2 && !matches!(kind, "direct" | "reject") {
        // TUIC and SSH have their own strict field decoders.
        return false;
    }
    let text = |value: &Option<String>| value.as_deref().is_some_and(|v| !v.trim().is_empty());
    let active = |value: &Option<Value>| value.as_ref().is_some_and(super::option_is_active);
    let mandatory_tls = hy2 || kind == "trojan";
    let tls = proxy.tls.unwrap_or(mandatory_tls);
    if (tls && !basic && !stream && !hy2)
        || (!tls && mandatory_tls)
        || (kind != "vless" && active(&proxy.reality_opts))
        || (!tls
            && (text(&proxy.sni)
                || text(&proxy.servername)
                || active(&proxy.fingerprint)
                || proxy.skip_cert_verify == Some(true)))
        || (kind != "vless"
            && [proxy.flow.as_deref(), proxy.client_fingerprint.as_deref()]
                .into_iter()
                .flatten()
                .any(|v| !v.trim().is_empty() && !v.trim().eq_ignore_ascii_case("none")))
    {
        return true;
    }

    if (!basic && text(&proxy.username))
        || (!basic && !ss && !mandatory_tls && text(&proxy.password))
        || text(&proxy.auth)
        || text(&proxy.auth_str)
        || text(&proxy.protocol)
        || text(&proxy.protocol_param)
        || proxy.alter_id.is_some_and(|id| id != 0)
        || (!ss && text(&proxy.method))
        || (!ss && kind != "vmess" && text(&proxy.cipher))
        || (ss
            && proxy
                .method
                .as_ref()
                .zip(proxy.cipher.as_ref())
                .is_some_and(|(a, b)| a != b))
    {
        return true;
    }
    if matches!(kind, "vmess" | "vless") {
        if proxy
            .uuid
            .as_deref()
            .is_none_or(|id| uuid::Uuid::parse_str(id).is_err())
        {
            return true;
        }
    } else if text(&proxy.uuid) {
        return true;
    }
    if kind == "vmess"
        && proxy
            .cipher
            .as_deref()
            .is_some_and(|cipher| !super::is_supported_vmess_cipher(cipher))
    {
        return true;
    }

    let network = proxy
        .network
        .as_deref()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let valid_network = match kind {
        "socks5" | "http" | "ss" | "shadowsocks" => matches!(network.as_str(), "" | "tcp"),
        "trojan" => matches!(network.as_str(), "" | "tcp" | "ws" | "grpc"),
        "vmess" => matches!(network.as_str(), "" | "tcp" | "ws" | "http" | "h2" | "grpc"),
        "hysteria2" => matches!(network.as_str(), "" | "quic" | "udp"),
        "direct" | "reject" => network.is_empty() && !text(&proxy.server) && proxy.port.is_none(),
        _ => true, // VLESS performs its own network and flow validation.
    };
    if !valid_network
        || (!stream
            && (proxy.http_opts.is_some()
                || proxy.h2_opts.is_some()
                || proxy.grpc_opts.is_some()
                || proxy.ws_opts.is_some()
                || text(&proxy.ws_path)
                || proxy.ws_headers.as_ref().is_some_and(|v| !v.is_empty())))
        || (text(&proxy.plugin) && !ss)
        || (active(&proxy.plugin_opts) && (!ss || !text(&proxy.plugin)))
        || (!hy2
            && (active(&proxy.ports)
                || active(&proxy.mport)
                || active(&proxy.hop_interval)
                || text(&proxy.obfs)
                || text(&proxy.obfs_password)))
        || (hy2 && text(&proxy.obfs) != text(&proxy.obfs_password))
        || (hy2
            && proxy
                .obfs
                .as_deref()
                .is_some_and(|mode| !mode.eq_ignore_ascii_case("salamander")))
        || (kind != "vless" && text(&proxy.packet_encoding))
        || proxy.global_padding == Some(true)
        || proxy.authenticated_length == Some(true)
        || proxy.disable_mtu_discovery == Some(true)
    {
        return true;
    }

    // These transports have a fixed ALPN. Other VLESS combinations go
    // through its own profile checks, including its explicit ALPN policy.
    if kind != "vless"
        && let Some(alpn) = proxy.alpn.as_ref().filter(|v| super::option_is_active(v))
    {
        let expected = if hy2 {
            "h3"
        } else if stream && tls && matches!(network.as_str(), "grpc" | "h2") {
            "h2"
        } else {
            return true;
        };
        return match alpn {
            Value::String(s) => s != expected,
            Value::Sequence(items) => {
                !matches!(items.as_slice(), [Value::String(s)] if s == expected)
            }
            _ => true,
        };
    }
    false
}

fn node_vmess(rest: &str) -> Result<Node, String> {
    let (body, _) = split_fragment(rest)?;
    let decoded = decode_base64(body.trim()).ok_or("vmess payload is not Base64")?;
    let text = String::from_utf8(decoded).map_err(|_| "vmess payload is not UTF-8")?;
    // Repeated keys cannot be resolved by guessing which occurrence wins.
    let VmessFields(fields) = match serde_json::from_str::<VmessFields>(&text) {
        Ok(fields) => fields,
        Err(_) => {
            // A payload that a plain JSON parse accepts but the duplicate-aware
            // parse does not states one setting twice.
            return Err(match serde_json::from_str::<Json>(&text) {
                Ok(Json::Object(_)) => "vmess payload repeats a field",
                _ => "vmess payload is not a JSON object",
            }
            .to_owned());
        }
    };

    let server = scalar_alias(&fields, &["add", "server", "address"])?
        .ok_or("vmess entry is missing the server")?;
    validate_host(&server)?;
    let port = scalar_field(&fields, "port")?
        .and_then(|port| port.trim().parse::<u16>().ok())
        .filter(|port| *port != 0)
        .ok_or("vmess entry has an invalid port")?;
    let uuid = scalar_alias(&fields, &["id", "uuid"])?.ok_or("vmess entry is missing the uuid")?;
    if uuid.is_empty() {
        return Err("vmess entry has an empty uuid".to_owned());
    }

    let mut node = Node::new("vmess", &server, port);
    node.name = scalar_field(&fields, "ps")?
        .map(|name| sanitize_name(name.trim()))
        .filter(|name| !name.is_empty());
    node.text("uuid", &uuid);
    if let Some(cipher) = scalar_alias(&fields, &["scy", "security", "cipher"])?
        && !cipher.trim().is_empty()
    {
        node.text("cipher", cipher.trim());
    }
    if let Some(aid) = scalar_alias(&fields, &["aid", "alterid"])?
        && !aid.trim().is_empty()
    {
        let alter_id = aid
            .trim()
            .parse::<u32>()
            .map_err(|_| "invalid VMess alterId")?;
        node.set("alterId", Value::from(alter_id));
    }

    // A non-null non-scalar TLS field is a declared setting, never an omission.
    let tls = match scalar_field(&fields, "tls")?.map(|value| value.trim().to_ascii_lowercase()) {
        None => false,
        Some(value) if value.is_empty() || matches!(value.as_str(), "none" | "false" | "0") => {
            false
        }
        Some(value) if matches!(value.as_str(), "tls" | "true" | "1") => true,
        Some(_) => return Err("vmess entry uses an unsupported TLS mode".to_owned()),
    };
    if tls {
        node.flag("tls", true);
    }
    if let Some(insecure) = scalar_alias(&fields, &["allowinsecure", "insecure", "skipcertverify"])?
    {
        node.flag("skip-cert-verify", parse_flag(&insecure)?);
    }
    // Only fp/client-fingerprint denotes a ClientHello profile. A separate
    // fingerprint is a peer pin, which VMess cannot enforce.
    if let Some(fingerprint) = scalar_alias(&fields, &["fp", "clientfingerprint"])?
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("none"))
    {
        if valid_sha256_pin(&fingerprint)
            || decode_base64(&fingerprint).is_some_and(|pin| pin.len() == 32)
        {
            return Err(
                "vmess entry requests a certificate pin the engine cannot enforce".to_owned(),
            );
        }
        node.text("client-fingerprint", &fingerprint);
    }
    if let Some(alpn) = text_field(&fields, "alpn")? {
        set_alpn(&mut node, &alpn)?;
    }

    let host = scalar_field(&fields, "host")?
        .map(|host| host.trim().to_owned())
        .filter(|host| !host.is_empty());
    let path = scalar_field(&fields, "path")?
        .map(|path| path.trim().to_owned())
        .filter(|path| !path.is_empty());
    let sni = scalar_alias(&fields, &["sni", "servername", "peer"])?
        .map(|sni| sni.trim().to_owned())
        .filter(|sni| !sni.is_empty());
    let sni = match sni {
        Some(sni) => Some(sni),
        None if !tls => None,
        None => host.as_deref().and_then(host_to_sni),
    };
    if let Some(sni) = sni {
        node.text("sni", &sni);
    }

    let network = scalar_alias(&fields, &["net", "network"])?
        .map(|net| net.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let header_type = scalar_alias(&fields, &["type", "headertype"])?;
    match network.as_str() {
        "" | "tcp" => {
            // A TCP header obfuscation mode changes the wire format. The engine
            // has no such mode, so the node is rejected instead of being
            // downgraded to plain VMess over TCP.
            if header_type.as_deref().is_some_and(|header| {
                let header = header.trim();
                !header.is_empty() && !header.eq_ignore_ascii_case("none")
            }) {
                return Err("vmess entry requires unsupported TCP header obfuscation".to_owned());
            }
            node.text("network", "tcp");
        }
        "ws" => apply_network(
            &mut node,
            Some("ws"),
            host.as_deref(),
            path.as_deref(),
            None,
        )?,
        "grpc" => apply_network(
            &mut node,
            Some("grpc"),
            host.as_deref(),
            path.as_deref(),
            None,
        )?,
        "h2" | "http2" => {
            apply_network(
                &mut node,
                Some("h2"),
                host.as_deref(),
                path.as_deref(),
                None,
            )?;
        }
        "http" => apply_network(
            &mut node,
            Some("http"),
            host.as_deref(),
            path.as_deref(),
            None,
        )?,
        // Unsupported transports keep their declared name so the typed
        // converter reports and skips the node rather than silently changing it.
        other => node.text("network", other),
    }

    for (key, value) in &fields {
        if !VMESS_CONSUMED_KEYS.contains(&key.as_str()) {
            if requires_enforcement(key) && json_active(value) {
                return Err(
                    "vmess entry requests an unsupported security or routing option".to_owned(),
                );
            }
            node.ignore_option(key);
        }
    }
    Ok(node)
}

/// VMess payload fields. A plain JSON value map would silently collapse repeated
/// keys, so the payload is parsed through a visitor that rejects them.
struct VmessFields(BTreeMap<String, Json>);

impl<'de> Deserialize<'de> for VmessFields {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct FieldsVisitor;

        impl<'de> Visitor<'de> for FieldsVisitor {
            type Value = VmessFields;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a VMess JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut fields = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, Json>()? {
                    if fields.insert(folded_key(&key), value).is_some() {
                        return Err(de::Error::custom("repeated VMess field"));
                    }
                }
                Ok(VmessFields(fields))
            }
        }

        deserializer.deserialize_map(FieldsVisitor)
    }
}

const VMESS_CONSUMED_KEYS: &[&str] = &[
    "v",
    "ps",
    "add",
    "server",
    "address",
    "port",
    "id",
    "uuid",
    "aid",
    "alterid",
    "scy",
    "security",
    "cipher",
    "net",
    "network",
    "type",
    "headertype",
    "host",
    "path",
    "tls",
    "sni",
    "servername",
    "peer",
    "alpn",
    "fp",
    "clientfingerprint",
    "allowinsecure",
    "insecure",
    "skipcertverify",
];

/// A scalar field. A present non-scalar value is a declared setting, so it is an
/// error instead of being silently treated as absent.
fn scalar_field(fields: &BTreeMap<String, Json>, key: &str) -> Result<Option<String>, String> {
    match fields.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(value) => json_scalar(value)
            .map(Some)
            .ok_or_else(|| "vmess entry uses a non-scalar field".to_owned()),
    }
}

/// Several spellings may carry one setting, but they must not disagree.
fn scalar_alias(fields: &BTreeMap<String, Json>, keys: &[&str]) -> Result<Option<String>, String> {
    let mut found: Option<String> = None;
    for key in keys {
        let Some(value) = scalar_field(fields, key)? else {
            continue;
        };
        match &found {
            Some(existing) if *existing != value => {
                return Err("vmess entry has conflicting fields".to_owned());
            }
            Some(_) => {}
            None => found = Some(value),
        }
    }
    Ok(found)
}

/// A comma-separated list field that also accepts a JSON array.
fn text_field(fields: &BTreeMap<String, Json>, key: &str) -> Result<Option<String>, String> {
    let Some(value) = fields.get(key) else {
        return Ok(None);
    };
    let values = match value {
        Json::Null => return Ok(None),
        Json::Array(items) => items
            .iter()
            .map(|item| {
                json_scalar(item).ok_or_else(|| "vmess entry uses a non-scalar field".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?,
        other => vec![
            json_scalar(other).ok_or_else(|| "vmess entry uses a non-scalar field".to_owned())?,
        ],
    };
    let values: Vec<&str> = values
        .iter()
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .collect();
    Ok((!values.is_empty()).then(|| values.join(",")))
}

fn json_active(value: &Json) -> bool {
    match value {
        Json::Null => false,
        Json::Bool(flag) => *flag,
        Json::Number(number) => number.as_f64().is_some_and(|value| value != 0.0),
        Json::String(text) => !text.trim().is_empty(),
        Json::Array(items) => !items.is_empty(),
        Json::Object(fields) => !fields.is_empty(),
    }
}

fn node_vless(rest: &str) -> Result<Node, String> {
    let parts = parse_parts(rest)?;
    let userinfo = parts.userinfo.ok_or("VLESS URI is missing the uuid")?;
    let uuid = percent_decode(userinfo).ok_or("invalid percent-encoding in the uuid")?;
    if uuid.is_empty() {
        return Err("VLESS URI is missing the uuid".to_owned());
    }
    let mut node = Node::new("vless", parts.host, parts.port);
    node.name = parts.fragment;
    node.text("uuid", &uuid);
    let mut query = parts.query;

    let public_key = query.take(&["pbk", "public-key"])?;
    let mut tls = false;
    let mut reality = public_key.is_some();
    let security = query.take(&["security"])?;
    if let Some(security) = security.as_deref() {
        match security.trim().to_ascii_lowercase().as_str() {
            "" | "none" => {}
            "tls" | "xtls" => tls = true,
            "reality" => {
                tls = true;
                reality = true;
            }
            _ => return Err("VLESS entry uses an unsupported security mode".to_owned()),
        }
    }
    if reality {
        tls = true;
    }
    // A raw `tls` parameter may add TLS only when the URI declared no security
    // mode at all; it can never contradict the selected mode.
    if let Some(explicit) = query.flag(&["tls"])? {
        match (explicit, tls) {
            (true, false) if security.is_none() => tls = true,
            (explicit, tls) if explicit == tls => {}
            _ => return Err("VLESS entry has conflicting TLS parameters".to_owned()),
        }
    }
    node.flag("tls", tls);
    if reality {
        let public_key = public_key
            .map(|key| key.trim().to_owned())
            .filter(|key| !key.is_empty())
            .ok_or("VLESS REALITY entry is missing the public key")?;
        let mut options = Mapping::new();
        options.insert(Value::from("public-key"), Value::from(public_key));
        if let Some(short_id) = query
            .take(&["sid", "short-id"])?
            .map(|id| id.trim().to_owned())
            .filter(|id| !id.is_empty())
        {
            options.insert(Value::from("short-id"), Value::from(short_id));
        }
        node.set("reality-opts", Value::Mapping(options));
        // spiderX only shapes the REALITY handshake. The engine has no such
        // setting; mihomo also ignores it, so report it instead of failing.
        if let Some(spider) = query
            .take(&["spx", "spider-x"])?
            .map(|spider| spider.trim().to_owned())
            .filter(|spider| !spider.is_empty())
        {
            node.text("spider-x", &spider);
        }
    }
    if let Some(flow) = query
        .take(&["flow"])?
        .map(|flow| flow.trim().to_owned())
        .filter(|flow| !flow.is_empty() && !flow.eq_ignore_ascii_case("none"))
    {
        node.text("flow", &flow);
    }
    if let Some(fingerprint) = query
        .take(&["fp", "client-fingerprint"])?
        .map(|fingerprint| fingerprint.trim().to_owned())
        .filter(|fingerprint| !fingerprint.is_empty())
    {
        node.text("client-fingerprint", &fingerprint);
    }
    let sni = query
        .take(&["sni", "peer", "servername", "server-name"])?
        .map(|sni| sni.trim().to_owned())
        .filter(|sni| !sni.is_empty());
    let host = query
        .take(&["host"])?
        .filter(|host| !host.trim().is_empty());
    let path = query
        .take(&["path"])?
        .filter(|path| !path.trim().is_empty());
    let service_name = query
        .take(&["servicename", "service-name"])?
        .filter(|name| !name.trim().is_empty());
    let sni = match (sni, tls) {
        (Some(sni), _) => Some(sni),
        (None, true) => host.as_deref().and_then(host_to_sni),
        (None, false) => None,
    };
    if let Some(sni) = sni {
        node.text("sni", &sni);
    }
    if let Some(encryption) = query
        .take(&["encryption"])?
        .map(|encryption| encryption.trim().to_owned())
        .filter(|encryption| !encryption.is_empty() && !encryption.eq_ignore_ascii_case("none"))
    {
        // The typed converter reports and skips non-`none` VLESS encryption.
        node.text("encryption", &encryption);
    }
    if let Some(encoding) = query
        .take(&["packetencoding", "packet-encoding"])?
        .map(|encoding| encoding.trim().to_owned())
        .filter(|encoding| !encoding.is_empty())
    {
        node.text("packet-encoding", &encoding);
    }
    if let Some(header) = query
        .take(&["headertype", "header-type"])?
        .map(|header| header.trim().to_owned())
        .filter(|header| !header.is_empty() && !header.eq_ignore_ascii_case("none"))
    {
        node.text("header-type", &header);
    }
    if let Some(alpn) = query
        .take(&["alpn"])?
        .filter(|alpn| !alpn.trim().is_empty())
    {
        set_alpn(&mut node, alpn.trim())?;
    }
    let network = query
        .take(&["type", "network"])?
        .map(|network| network.trim().to_ascii_lowercase())
        .filter(|network| !network.is_empty());
    apply_network(
        &mut node,
        network.as_deref(),
        host.as_deref(),
        path.as_deref(),
        service_name.as_deref(),
    )?;
    query.drain_into(&mut node)?;
    Ok(node)
}

fn node_trojan(rest: &str) -> Result<Node, String> {
    let parts = parse_parts(rest)?;
    let userinfo = parts
        .userinfo
        .ok_or("trojan URI is missing the credential")?;
    let credential =
        percent_decode(userinfo).ok_or("invalid percent-encoding in the credential")?;
    if credential.is_empty() {
        return Err("trojan URI is missing the credential".to_owned());
    }
    let mut node = Node::new("trojan", parts.host, parts.port);
    node.name = parts.fragment;
    node.text("password", &credential);
    let mut query = parts.query;

    let public_key = query.take(&["pbk", "public-key"])?;
    let mut reality = public_key.is_some();
    match query
        .take(&["security"])?
        .map(|security| security.trim().to_ascii_lowercase())
        .unwrap_or_default()
        .as_str()
    {
        "" | "tls" | "xtls" => {}
        "reality" => reality = true,
        _ => return Err("trojan entry uses an unsupported security mode".to_owned()),
    }
    // Trojan is always carried over TLS; a URI that asks for plaintext can only
    // be honoured by a different protocol, so it is rejected.
    if matches!(query.flag(&["tls"])?, Some(false)) {
        return Err("trojan entry disables its mandatory TLS transport".to_owned());
    }
    if reality {
        let public_key = public_key
            .map(|key| key.trim().to_owned())
            .filter(|key| !key.is_empty())
            .ok_or("trojan REALITY entry is missing the public key")?;
        let mut options = Mapping::new();
        options.insert(Value::from("public-key"), Value::from(public_key));
        if let Some(short_id) = query
            .take(&["sid", "short-id"])?
            .map(|id| id.trim().to_owned())
            .filter(|id| !id.is_empty())
        {
            options.insert(Value::from("short-id"), Value::from(short_id));
        }
        // The typed converter reports and skips `trojan` with REALITY options.
        node.set("reality-opts", Value::Mapping(options));
    }
    if let Some(sni) = query
        .take(&["sni", "peer", "servername", "server-name"])?
        .map(|sni| sni.trim().to_owned())
        .filter(|sni| !sni.is_empty())
    {
        node.text("sni", &sni);
    }
    if let Some(fingerprint) = query
        .take(&["fp", "client-fingerprint"])?
        .map(|fingerprint| fingerprint.trim().to_owned())
        .filter(|fingerprint| !fingerprint.is_empty())
    {
        node.text("client-fingerprint", &fingerprint);
    }
    if let Some(alpn) = query
        .take(&["alpn"])?
        .filter(|alpn| !alpn.trim().is_empty())
    {
        set_alpn(&mut node, alpn.trim())?;
    }
    let host = query
        .take(&["host"])?
        .filter(|host| !host.trim().is_empty());
    let path = query
        .take(&["path"])?
        .filter(|path| !path.trim().is_empty());
    let service_name = query
        .take(&["servicename", "service-name"])?
        .filter(|name| !name.trim().is_empty());
    let network = query
        .take(&["type", "network"])?
        .map(|network| network.trim().to_ascii_lowercase())
        .filter(|network| !network.is_empty());
    apply_network(
        &mut node,
        network.as_deref(),
        host.as_deref(),
        path.as_deref(),
        service_name.as_deref(),
    )?;
    query.drain_into(&mut node)?;
    Ok(node)
}

fn node_hysteria2(rest: &str) -> Result<Node, String> {
    let parts = parse_parts(rest)?;
    let userinfo = parts
        .userinfo
        .ok_or("hysteria2 URI is missing the auth credential")?;
    let credential =
        percent_decode(userinfo).ok_or("invalid percent-encoding in the credential")?;
    if credential.is_empty() {
        return Err("hysteria2 URI is missing the auth credential".to_owned());
    }
    let mut node = Node::new("hysteria2", parts.host, parts.port);
    node.name = parts.fragment;
    node.text("password", &credential);
    let mut query = parts.query;

    // Hysteria2 is QUIC over TLS only; a URI that selects another security mode
    // or disables TLS cannot be honoured by the engine.
    if let Some(security) = query
        .take(&["security"])?
        .map(|security| security.trim().to_ascii_lowercase())
        .filter(|security| !security.is_empty())
    {
        match security.as_str() {
            "tls" | "xtls" => {}
            _ => return Err("hysteria2 entry declares a non-TLS security mode".to_owned()),
        }
    }
    if matches!(query.flag(&["tls"])?, Some(false)) {
        return Err("hysteria2 entry disables its mandatory TLS transport".to_owned());
    }
    if let Some(sni) = query
        .take(&["sni", "peer", "servername", "server-name"])?
        .map(|sni| sni.trim().to_owned())
        .filter(|sni| !sni.is_empty())
    {
        node.text("sni", &sni);
    }
    let obfs = query
        .take(&["obfs"])?
        .map(|obfs| obfs.trim().to_owned())
        .filter(|obfs| is_active(obfs));
    let obfs_credential = query
        .take(&["obfs-password", "obfspassword"])?
        .filter(|password| !password.is_empty());
    match obfs {
        Some(obfs) => {
            // Obfuscation without its credential would silently send
            // unobfuscated QUIC frames, so the entry is rejected instead.
            match obfs_credential {
                Some(secret) => {
                    node.text("obfs", &obfs);
                    node.text("obfs-password", &secret);
                }
                None => return Err("hysteria2 entry requires an obfs credential".to_owned()),
            }
        }
        None => {
            if obfs_credential.is_some() {
                return Err("hysteria2 entry sets obfs-password without obfs".to_owned());
            }
        }
    }
    if let Some(pin) = query
        .take(&["pinsha256", "pin-sha256", "fingerprint"])?
        .map(|pin| pin.trim().to_owned())
        .filter(|pin| !pin.is_empty())
    {
        if !valid_sha256_pin(&pin) {
            return Err("hysteria2 entry has an invalid certificate pin".to_owned());
        }
        node.text("fingerprint", &pin);
    }
    if let Some(ports) = query
        .take(&["ports", "mport"])?
        .map(|ports| ports.trim().to_owned())
        .filter(|ports| !ports.is_empty())
    {
        node.text("ports", &ports);
    }
    if let Some(interval) = query
        .take(&["hop-interval"])?
        .map(|interval| interval.trim().to_owned())
        .filter(|interval| !interval.is_empty())
    {
        node.text("hop-interval", &interval);
    }
    // Bandwidth hints are accepted for compatibility and have no xudao effect.
    for name in ["up", "down"] {
        if query.take(&[name])?.is_some() {
            node.ignore_option(name);
        }
    }
    query.drain_into(&mut node)?;
    Ok(node)
}

fn valid_sha256_pin(text: &str) -> bool {
    let mut digits = 0;
    for byte in text.bytes() {
        if byte == b':' {
            continue;
        }
        if !byte.is_ascii_hexdigit() {
            return false;
        }
        digits += 1;
    }
    digits == 64
}

fn node_tuic(rest: &str) -> Result<Node, String> {
    let parts = parse_parts(rest)?;
    let userinfo = parts
        .userinfo
        .ok_or("TUIC URI is missing the uuid and credential")?;
    let Some((raw_uuid, raw_credential)) = userinfo.split_once(':') else {
        return Err("TUIC URI is missing the credential".to_owned());
    };
    let uuid = percent_decode(raw_uuid).ok_or("invalid percent-encoding in the uuid")?;
    let credential = percent_decode(raw_credential).ok_or("invalid percent-encoding")?;
    if uuid.is_empty() || credential.is_empty() {
        return Err("TUIC URI is missing the uuid or credential".to_owned());
    }
    let mut node = Node::new("tuic", parts.host, parts.port);
    node.name = parts.fragment;
    node.text("uuid", &uuid);
    node.text("password", &credential);
    node.flag("tls", true);
    node.flag("udp", true);
    let mut query = parts.query;

    // TUIC is QUIC over TLS only; a URI that selects another security mode or
    // disables TLS cannot be honoured by the engine.
    if let Some(security) = query
        .take(&["security"])?
        .map(|security| security.trim().to_ascii_lowercase())
        .filter(|security| !security.is_empty())
    {
        match security.as_str() {
            "tls" | "xtls" => {}
            _ => return Err("TUIC entry declares a non-TLS security mode".to_owned()),
        }
    }
    if matches!(query.flag(&["tls"])?, Some(false)) {
        return Err("TUIC entry disables its mandatory TLS transport".to_owned());
    }
    if let Some(sni) = query
        .take(&["sni", "peer", "servername", "server-name"])?
        .map(|sni| sni.trim().to_owned())
        .filter(|sni| !sni.is_empty())
    {
        node.text("sni", &sni);
    }
    if let Some(alpn) = query
        .take(&["alpn"])?
        .filter(|alpn| !alpn.trim().is_empty())
    {
        let mut values = Vec::new();
        for entry in alpn
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
        {
            if !entry.eq_ignore_ascii_case("h3") {
                return Err("TUIC entry requires an ALPN the engine cannot negotiate".to_owned());
            }
            values.push(Value::from("h3"));
        }
        if !values.is_empty() {
            node.set("alpn", Value::Sequence(values));
        }
    }
    if let Some(mode) = query
        .take(&["udp-relay-mode"])?
        .map(|mode| mode.trim().to_owned())
        .filter(|mode| !mode.is_empty())
    {
        if !mode.eq_ignore_ascii_case("native") {
            return Err("TUIC entry requires an unsupported UDP relay mode".to_owned());
        }
        node.text("udp-relay-mode", "native");
    }
    if let Some(udp) = query.flag(&["udp"])?
        && !udp
    {
        return Err("TUIC entry disables its mandatory UDP transport".to_owned());
    }
    // The TUIC converter rejects options it cannot enforce, so every declared
    // security setting is checked here and security-neutral extras are dropped.
    if let Some(value) = query.flag(&[
        "allowinsecure",
        "allow-insecure",
        "insecure",
        "skip-cert-verify",
    ])? && value
    {
        return Err("TUIC entry requests an unverifiable TLS peer".to_owned());
    }
    for names in [
        &[
            "disable-sni",
            "udp-over-stream",
            "reduce-rtt",
            "zero-rtt-handshake",
        ][..],
        &[
            "fast-open",
            "disable-mtu-discovery",
            "tfo",
            "mptcp",
            "udp-over-tcp",
        ][..],
        &[
            "token",
            "fingerprint",
            "client-fingerprint",
            "name-cert-verify",
        ][..],
        &[
            "ech",
            "ech-opts",
            "reality-opts",
            "smux",
            "plugin",
            "camouflage",
        ][..],
        &[
            "ca",
            "ca-str",
            "client-cert",
            "client-key",
            "certificate",
            "private-key",
        ][..],
        &[
            "pinned-peer-cert-sha256",
            "interface-name",
            "routing-mark",
            "ip-version",
            "dialer-proxy",
            "ip",
        ][..],
        &[
            "network",
            "transport",
            "ws",
            "ws-opts",
            "ws-path",
            "ws-headers",
        ][..],
        &[
            "http",
            "http-opts",
            "h2",
            "h2-opts",
            "http2",
            "grpc",
            "grpc-opts",
        ][..],
    ] {
        if let Some(value) = query.take(names)?
            && is_active(&value)
        {
            return Err("TUIC entry requests an option the engine cannot enforce".to_owned());
        }
    }
    // The TUIC converter rejects every option it cannot apply, so the remaining
    // names are classified here instead of being dropped: known tuning hints are
    // reported, and anything else is rejected because its effect is unknown.
    for (name, value) in query.remaining() {
        if name == "version" && value.trim() == "5" {
            continue;
        }
        if !TUIC_TUNING_OPTIONS.contains(&name.as_str()) {
            return Err("TUIC entry declares an option the engine cannot enforce".to_owned());
        }
        if is_active(&value) {
            node.ignore_option(&name);
        }
    }
    Ok(node)
}

/// TUIC query names that only tune pacing or session limits. The engine keeps
/// its own values, so these are reported instead of being applied.
const TUIC_TUNING_OPTIONS: &[&str] = &[
    "congestion-control",
    "congestion-controller",
    "congestion",
    "heartbeat-interval",
    "request-timeout",
    "max-open-streams",
    "max-udp-relay-packet-size",
    "initial-packet-size",
    "max-idle-time",
    "receive-window",
    "receive-window-conn",
    "recv-window",
    "recv-window-conn",
    "cwnd",
    "bbr-profile",
    "up",
    "down",
    "max-datagram-frame-size",
    "udp-fragment",
];

fn node_http(rest: &str, scheme_tls: bool) -> Result<Node, String> {
    let parts = parse_parts(rest)?;
    let mut node = Node::new("http", parts.host, parts.port);
    node.name = parts.fragment;
    let mut query = parts.query;
    let security = query
        .take(&["security"])?
        .map(|security| security.trim().to_ascii_lowercase());
    let security_tls = match security.as_deref() {
        None => None,
        Some("") | Some("tls" | "xtls") => Some(true),
        Some("none" | "plain" | "plaintext") => Some(false),
        Some(_) => return Err("HTTP entry uses an unsupported security mode".to_owned()),
    };
    let explicit = query.flag(&["tls"])?;
    let tls = match (security_tls, explicit) {
        (Some(requested), Some(flag)) if requested != flag => {
            return Err("HTTP entry has conflicting TLS parameters".to_owned());
        }
        (Some(requested), _) => requested,
        (None, explicit) => explicit.unwrap_or(scheme_tls),
    };
    if scheme_tls && !tls {
        // An https proxy URL is TLS by definition; serving it as plaintext would
        // relax the transport the URI selected.
        return Err("HTTP entry selects plaintext for a TLS-only scheme".to_owned());
    }
    if tls {
        node.flag("tls", true);
    }
    basic_credentials(&mut node, parts.userinfo)?;
    query.drain_into(&mut node)?;
    Ok(node)
}

fn node_socks(rest: &str) -> Result<Node, String> {
    let parts = parse_parts(rest)?;
    let mut node = Node::new("socks5", parts.host, parts.port);
    node.name = parts.fragment;
    let mut query = parts.query;
    let security = query
        .take(&["security"])?
        .map(|security| security.trim().to_ascii_lowercase());
    let security_tls = match security.as_deref() {
        None => None,
        Some("") | Some("tls" | "xtls") => Some(true),
        Some("none" | "plain" | "plaintext") => Some(false),
        Some(_) => return Err("SOCKS5 entry uses an unsupported security mode".to_owned()),
    };
    let tls = match (security_tls, query.flag(&["tls"])?) {
        (Some(requested), Some(flag)) if requested != flag => {
            return Err("SOCKS5 entry has conflicting TLS parameters".to_owned());
        }
        (Some(requested), _) => requested,
        (None, explicit) => explicit.unwrap_or(false),
    };
    if tls {
        node.flag("tls", true);
    }
    basic_credentials(&mut node, parts.userinfo)?;
    query.drain_into(&mut node)?;
    Ok(node)
}

fn basic_credentials(node: &mut Node, userinfo: Option<&str>) -> Result<(), String> {
    let Some(userinfo) = userinfo else {
        return Ok(());
    };
    let (raw_username, raw_password) = match userinfo.split_once(':') {
        Some((username, password)) => (username, Some(password)),
        None => (userinfo, None),
    };
    let username = percent_decode(raw_username).ok_or("invalid percent-encoding")?;
    if username.is_empty() {
        return Err("proxy URI has an empty username".to_owned());
    }
    node.text("username", &username);
    if let Some(raw_password) = raw_password {
        let password = percent_decode(raw_password).ok_or("invalid percent-encoding")?;
        node.text("password", &password);
    }
    Ok(())
}

fn set_alpn(node: &mut Node, raw: &str) -> Result<(), String> {
    let mut values = Vec::new();
    for entry in raw
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        if entry.len() > 64 {
            return Err("ALPN identifier exceeds the length limit".to_owned());
        }
        values.push(Value::from(entry));
    }
    if !values.is_empty() {
        node.set("alpn", Value::Sequence(values));
    }
    Ok(())
}

fn apply_network(
    node: &mut Node,
    network: Option<&str>,
    host: Option<&str>,
    path: Option<&str>,
    service_name: Option<&str>,
) -> Result<(), String> {
    let Some(network) = network else {
        return Ok(());
    };
    let host = host.map(str::trim).filter(|host| !host.is_empty());
    let path = path.map(str::trim).filter(|path| !path.is_empty());
    if let Some(host) = host
        && (host.len() > 255 || host.chars().any(char::is_control))
    {
        return Err("proxy entry has an invalid camouflage host".to_owned());
    }
    if let Some(path) = path
        && (path.len() > 4096 || path.chars().any(char::is_control))
    {
        return Err("proxy entry has an invalid transport path".to_owned());
    }
    let mut options = Mapping::new();
    match network {
        "tcp" | "raw" => {
            node.text("network", "tcp");
            return Ok(());
        }
        "ws" => {
            node.text("network", "ws");
            if let Some(path) = path {
                options.insert(Value::from("path"), Value::from(path));
            }
            if let Some(host) = host {
                let mut headers = Mapping::new();
                headers.insert(Value::from("Host"), Value::from(host));
                options.insert(Value::from("headers"), Value::Mapping(headers));
            }
            node.set("ws-opts", Value::Mapping(options));
        }
        "grpc" => {
            node.text("network", "grpc");
            if let Some(name) = service_name.or(path) {
                let name = name.trim();
                if name.len() > 4096 || name.chars().any(char::is_control) {
                    return Err("proxy entry has an invalid gRPC service name".to_owned());
                }
                options.insert(Value::from("grpc-service-name"), Value::from(name));
            }
            node.set("grpc-opts", Value::Mapping(options));
        }
        "http" => {
            node.text("network", "http");
            if let Some(path) = path {
                options.insert(Value::from("path"), Value::from(path));
            }
            if let Some(host) = host {
                let mut headers = Mapping::new();
                headers.insert(Value::from("Host"), Value::from(host));
                options.insert(Value::from("headers"), Value::Mapping(headers));
            }
            node.set("http-opts", Value::Mapping(options));
        }
        "h2" | "http2" => {
            node.text("network", "h2");
            if let Some(path) = path {
                options.insert(Value::from("path"), Value::from(path));
            }
            if let Some(host) = host {
                options.insert(Value::from("host"), Value::from(host));
            }
            node.set("h2-opts", Value::Mapping(options));
        }
        // Unsupported transports keep their declared name so the typed
        // converter reports and skips the node rather than silently changing it.
        other => node.text("network", other),
    }
    Ok(())
}

fn is_active(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && !matches!(
            value.to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off" | "none"
        )
}

fn json_scalar(value: &Json) -> Option<String> {
    match value {
        Json::String(text) => Some(text.clone()),
        Json::Number(number) => Some(number.to_string()),
        Json::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}
