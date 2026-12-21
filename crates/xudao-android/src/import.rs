//! Offline planning for a user-confirmed Android profile import (ADR 0068).

use ipnet::IpNet;
use serde_json::{Value as Json, json};
use serde_yaml_ng::{Mapping, Value};
use xudao_config::{DIRECT, REJECT, routed_provider_request};
use xudao_netstack::MAX_TCP_FLOWS;

use crate::ForwarderError::{self, Config, Unsupported};

const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_DEPTH: usize = 32;
const MAX_RESOURCES: usize = 32;
const DEFAULT_AGENT: &str = "clashmeta";

pub(crate) fn plan(text: &str) -> Result<serde_json::Value, crate::ForwarderError> {
    if text.len() > MAX_BYTES || text.contains('\0') {
        return Err(Config);
    }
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

fn parse(text: &str) -> Result<Value, ForwarderError> {
    // serde_yaml_ng 0.10 limits recursion to 128 but buffers document events.
    // Give block and flow collections a shared budget before building the tree.
    let separators = text
        .matches([
            '\n', '\r', '\u{85}', '\u{2028}', '\u{2029}', '[', '{', ',', ':', '?',
        ])
        .count();
    let blocks = text.split_whitespace().filter(|s| *s == "-").count();
    if separators + blocks > 256 * 1024 {
        return Err(Config);
    }

    // The parser limits alias jumps to 100 times the event count, which still
    // permits many copies of a large scalar. Give definitions and references
    // disjoint prefixes in a probe so real aliases fail before expansion. Let
    // the YAML scanner distinguish them from comments and scalar content.
    if text.contains('&') && text.contains('*') {
        let probe = text.replace('&', "&a").replace('*', "*b");
        serde_yaml_ng::from_str::<Value>(&probe).map_err(|_| Unsupported)?;
    }
    serde_yaml_ng::from_str(text).map_err(|_| Config)
}

fn validate(value: &Value, depth: usize) -> Result<(), ForwarderError> {
    if depth > MAX_DEPTH {
        return Err(Config);
    }
    match value {
        Value::Mapping(map) => {
            // serde_yaml_ng's Mapping deserializer rejects duplicate keys.
            for (key, value) in map {
                let Value::String(key) = key else {
                    return Err(Unsupported);
                };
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
    let mut document = parse(text)?;
    validate(&document, 0)?;
    let root = document.as_mapping_mut().ok_or(Unsupported)?;
    reject_out_of_range_tcp_limit(root)?;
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
    localize_geo(root, &mut resources)?;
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

/// Reject a TCP flow cap the Android netstack cannot represent before the caller
/// downloads any linked provider. Absent and non-integer values stay untouched
/// so the shared loader keeps its existing typing and warning behavior.
fn reject_out_of_range_tcp_limit(root: &Mapping) -> Result<(), ForwarderError> {
    let limit = root.get("max-tcp-connections").and_then(Value::as_u64);
    if limit.is_some_and(|limit| !(1..=MAX_TCP_FLOWS as u64).contains(&limit)) {
        return Err(Config);
    }
    Ok(())
}

fn localize_geo(root: &mut Mapping, resources: &mut Vec<Json>) -> Result<(), ForwarderError> {
    // An explicit local override must never fall back to bundle discovery.
    let general = root.get("general").and_then(Value::as_mapping);
    for key in ["geoip-path", "geosite-path", "geoip_path", "geosite_path"] {
        if root.contains_key(key) || general.is_some_and(|map| map.contains_key(key)) {
            return Err(Unsupported);
        }
    }
    let geo = root.shift_remove("geox-url");
    if geo.is_some() || root.contains_key("geo-auto-update") {
        root.insert("geo-auto-update".into(), Value::Bool(false));
    }
    let Some(geo) = geo else {
        return Ok(());
    };
    let sources = geo.as_mapping().ok_or(Config)?;
    let dat = root.get("geodata-mode").and_then(Value::as_bool) == Some(true)
        && sources.contains_key("geoip");
    for (key, source) in sources {
        match key.as_str() {
            Some("geoip" | "geosite") => {}
            // Only discard inactive companion URLs. A DAT file cannot stand
            // in for a selected MMDB or answer an ASN lookup.
            Some("mmdb") if dat && source.is_string() => {}
            Some("asn") if dat && source.is_string() && !uses_asn(root) => {}
            _ => return Err(Unsupported),
        }
    }
    for (kind, file) in [("geoip", "GeoIP.dat"), ("geosite", "GeoSite.dat")] {
        if let Some(url) = sources.get(kind) {
            resource(resources, kind, file, url, DEFAULT_AGENT, false)?;
        }
    }
    Ok(())
}

fn uses_asn(root: &Mapping) -> bool {
    root.get("rules")
        .and_then(Value::as_sequence)
        .is_some_and(|rules| {
            rules.iter().filter_map(Value::as_str).any(|rule| {
                rule.split(['(', ',']).any(|field| {
                    let field = field.trim();
                    field.eq_ignore_ascii_case("IP-ASN") || field.eq_ignore_ascii_case("SRC-IP-ASN")
                })
            })
        })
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
            "filter" | "exclude-filter" | "exclude-type" | "health-check" | "override"
                if kind == "proxy" => {}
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
    if agent.is_empty()
        || agent.len() > 512
        || agent != agent.trim()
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

#[cfg(test)]
mod tests {
    use super::*;

    fn provider_profile(extra: &str) -> String {
        format!(
            "proxy-providers:\n  sub:\n    type: http\n    url: https://example.com/sub.yaml\n    path: ./sub.yaml\n{extra}"
        )
    }

    #[test]
    fn rejects_an_out_of_range_tcp_cap_before_planning_downloads() {
        assert!(matches!(
            plan(&provider_profile("max-tcp-connections: 1025\n")),
            Err(ForwarderError::Config)
        ));
    }

    #[test]
    fn keeps_absent_and_in_range_tcp_caps() {
        for extra in [
            "",
            "max-tcp-connections: 1\n",
            "max-tcp-connections: 1024\n",
        ] {
            let planned = plan(&provider_profile(extra)).expect("valid import plan");
            assert_eq!(planned["resources"].as_array().map(Vec::len), Some(1));
        }
    }
}
