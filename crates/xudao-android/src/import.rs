//! Offline planning for a user-confirmed Android profile import (ADR 0068).

use ipnet::IpNet;
use serde_json::{json, Value as Json};
use serde_yaml_ng::{Mapping, Value};
use xudao_config::{routed_provider_request, DIRECT, REJECT};

use crate::ForwarderError::{self, Config, Unsupported};

const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_DEPTH: usize = 32;
const MAX_RESOURCES: usize = 32;
const DEFAULT_AGENT: &str = "clashmeta";

pub(crate) fn plan(text: &str) -> Result<serde_json::Value, crate::ForwarderError> {
    guard_input(text)?;
    // Keep recursive deserialization and drop off the small Java caller stack.
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn_scoped(scope, || rewrite(text))
            .map_err(|_| ForwarderError::Internal)?
            .join()
            .map_err(|_| ForwarderError::Internal)?
    })
}

// Bound potential collections before constructing a Value. Even a few aliases
// can amplify a large scalar. Count indicators conservatively, including in
// comments and strings, without trying to interpret YAML quoting.
fn guard_input(text: &str) -> Result<(), ForwarderError> {
    if text.len() > MAX_BYTES || text.contains('\0') {
        return Err(Config);
    }
    for (i, _) in text.match_indices(['&', '*', '!']) {
        let before = &text[..i];
        if before.is_empty()
            || before.ends_with(char::is_whitespace)
            || before.ends_with(['\u{feff}', '[', '{', ',', ':'])
            || (before.ends_with('?') && !before.ends_with("(?"))
        {
            return Err(Unsupported);
        }
    }
    let mut flow = 0;
    let mut separators = 0;
    for line in text.split(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}', '\u{feff}']) {
        flow += line.matches(['[', '{']).count();
        separators += 1 + line.matches([',', ':']).count();
        let compact = line
            .split_whitespace()
            .filter(|s| matches!(*s, "-" | "?" | ":"));
        if flow > 512
            || separators > 256 * 1024
            || line.len() - line.trim_start().len() > 64
            || compact.count() > MAX_DEPTH
        {
            return Err(Config);
        }
    }
    Ok(())
}

fn validate(value: &Value, depth: usize) -> Result<(), ForwarderError> {
    if depth > MAX_DEPTH {
        return Err(Config);
    }
    match value {
        Value::Mapping(map) => {
            // serde_yaml_ng's Mapping deserializer rejects duplicate keys.
            for (key, value) in map {
                let key = key.as_str().ok_or(Unsupported)?;
                if key.is_empty()
                    || key != key.trim()
                    || key == "<<"
                    || key.chars().any(char::is_control)
                    || key.eq_ignore_ascii_case("routing-mark")
                    || key.eq_ignore_ascii_case("routing_mark")
                {
                    return Err(Unsupported);
                }
                validate(value, depth + 1)?;
            }
        }
        Value::Sequence(items) => {
            for item in items {
                validate(item, depth + 1)?;
            }
        }
        Value::Tagged(_) => return Err(Unsupported),
        _ => {}
    }
    Ok(())
}

fn rewrite(text: &str) -> Result<Json, ForwarderError> {
    let mut document: Value = serde_yaml_ng::from_str(text).map_err(|_| Config)?;
    validate(&document, 0)?;
    let root = document.as_mapping_mut().ok_or(Unsupported)?;
    let exclude = exclusions(root)?;
    let mut resources = Vec::new();
    for (key, kind) in [("proxy-providers", "proxy"), ("rule-providers", "rule")] {
        let Some(entries) = root.get_mut(key) else {
            continue;
        };
        let entries = entries.as_mapping_mut().ok_or(Config)?;
        for (i, entry) in entries.values_mut().enumerate() {
            let provider = entry.as_mapping_mut().ok_or(Config)?;
            let file = format!("{kind}-{i}.yaml");
            localize(provider, kind, &file, &mut resources)?;
        }
    }
    let geo = root.shift_remove("geox-url");
    if geo.is_some() || root.contains_key("geo-auto-update") {
        root.insert("geo-auto-update".into(), Value::Bool(false));
    }
    if let Some(geo) = geo {
        let sources = geo.as_mapping().ok_or(Config)?;
        for key in sources.keys() {
            match key.as_str() {
                Some("geoip" | "geosite" | "mmdb" | "asn") => {}
                _ => return Err(Unsupported),
            }
        }
        for (kind, file) in [("geoip", "GeoIP.dat"), ("geosite", "GeoSite.dat")] {
            if let Some(url) = sources.get(kind) {
                resource(&mut resources, kind, file, url, DEFAULT_AGENT, false)?;
            }
        }
    }
    if resources.is_empty() && exclude.is_empty() {
        return Err(Unsupported);
    }
    let yaml = serde_yaml_ng::to_string(&document).map_err(|_| Config)?;
    if yaml.len() > MAX_BYTES
        || serde_yaml_ng::from_str::<Value>(&yaml).map_err(|_| Config)? != document
    {
        return Err(Config);
    }
    Ok(json!({"code": 0, "yaml": yaml, "resources": resources, "exclude": exclude}))
}

fn localize(
    provider: &mut Mapping,
    kind: &str,
    file: &str,
    resources: &mut Vec<Json>,
) -> Result<(), ForwarderError> {
    let source = provider.get("type").and_then(Value::as_str).ok_or(Config)?;
    if !source.eq_ignore_ascii_case("http") {
        return Err(Unsupported);
    }
    for key in provider.keys() {
        match key.as_str().ok_or(Unsupported)? {
            "type" | "url" | "path" | "interval" | "header" | "proxy" => {}
            "filter" | "exclude-filter" | "health-check" | "override" if kind == "proxy" => {}
            "behavior" | "format" if kind == "rule" => {}
            _ => return Err(Unsupported),
        }
    }
    let via_proxy = match provider.get("proxy") {
        None => false,
        Some(value) => {
            let name = value.as_str().ok_or(Config)?;
            if name.trim().is_empty() || name.trim() != name || name.chars().any(char::is_control) {
                return Err(Config);
            }
            if name.eq_ignore_ascii_case(REJECT) || name.eq_ignore_ascii_case("REJECT-DROP") {
                return Err(Unsupported);
            }
            !name.eq_ignore_ascii_case(DIRECT)
        }
    };
    let agent = user_agent(provider.get("header"))?;
    let url = provider.get("url").ok_or(Config)?;
    resource(resources, kind, file, url, agent, via_proxy)?;
    for key in ["url", "header", "proxy", "interval"] {
        provider.shift_remove(key);
    }
    provider.insert("type".into(), "file".into());
    provider.insert("path".into(), file.into());
    Ok(())
}

fn user_agent(header: Option<&Value>) -> Result<&str, ForwarderError> {
    let Some(header) = header else {
        return Ok(DEFAULT_AGENT);
    };
    let fields = header.as_mapping().ok_or(Config)?;
    let Some((name, value)) = fields.iter().next() else {
        return Ok(DEFAULT_AGENT);
    };
    let name = name.as_str().ok_or(Unsupported)?;
    if fields.len() != 1 || !name.eq_ignore_ascii_case("User-Agent") {
        return Err(Unsupported);
    }
    let agent = match value {
        Value::Sequence(items) => match items.as_slice() {
            [item] => item,
            _ => return Err(Unsupported),
        },
        value => value,
    };
    let agent = agent.as_str().ok_or(Config)?;
    if agent.trim().is_empty()
        || agent.len() > 8192
        || !agent.bytes().all(|b| (32..=126).contains(&b))
    {
        return Err(Config);
    }
    Ok(agent)
}

fn resource(
    resources: &mut Vec<Json>,
    kind: &str,
    file: &str,
    url: &Value,
    agent: &str,
    via_proxy: bool,
) -> Result<(), ForwarderError> {
    let url = url.as_str().ok_or(Config)?;
    if resources.len() >= MAX_RESOURCES || url.len() > 8192 || url.trim() != url {
        return Err(Config);
    }
    let (origin, _) =
        routed_provider_request(kind, file, url, &Default::default()).map_err(|_| Config)?;
    if origin.scheme() != "https" {
        return Err(Unsupported);
    }
    resources.push(json!({
        "kind": kind, "file": file, "url": url, "userAgent": agent, "viaProxy": via_proxy
    }));
    Ok(())
}

fn reject_other_routes(map: &Mapping) -> Result<(), ForwarderError> {
    for (key, value) in map {
        let key = key.as_str().ok_or(Unsupported)?.to_ascii_lowercase();
        let key = key.replace('_', "-");
        let key = key
            .strip_prefix("inet4-")
            .or_else(|| key.strip_prefix("inet6-"))
            .unwrap_or(&key);
        let filter =
            key.starts_with("route-") || key.starts_with("include-") || key.starts_with("exclude-");
        if matches!(key, "mark" | "fwmark")
            || key.ends_with("-mark")
            || (filter && !value.as_sequence().is_some_and(Vec::is_empty))
        {
            return Err(Unsupported);
        }
    }
    Ok(())
}

fn exclusions(root: &mut Mapping) -> Result<Vec<String>, ForwarderError> {
    reject_other_routes(root)?;
    let Some(tun) = root.get_mut("tun") else {
        return Ok(Vec::new());
    };
    let tun = tun.as_mapping_mut().ok_or(Config)?;
    let entries = tun.shift_remove("route-exclude-address");
    reject_other_routes(tun)?;
    let Some(entries) = entries else {
        return Ok(Vec::new());
    };
    let entries = entries.as_sequence().ok_or(Config)?;
    if entries.len() > 64 {
        return Err(Config);
    }
    let mut nets: Vec<IpNet> = Vec::new();
    for item in entries {
        let cidr = item.as_str().ok_or(Config)?;
        let net: IpNet = cidr.parse().map_err(|_| Config)?;
        if net.trunc().to_string() != cidr
            || matches!(net, IpNet::V6(v6) if v6.addr().to_ipv4_mapped().is_some())
            || nets
                .iter()
                .any(|prior| prior.contains(&net) || net.contains(prior))
        {
            return Err(Config);
        }
        nets.push(net);
    }
    if IpNet::aggregate(&nets).iter().any(|n| n.prefix_len() == 0) {
        return Err(Unsupported);
    }
    Ok(nets.iter().map(ToString::to_string).collect())
}
