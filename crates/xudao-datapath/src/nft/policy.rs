//! Bounded snapshots of the policy rules and defaults installed by the guard.

use std::fmt::Write;
use std::time::Instant;

use serde_json::{Deserializer, Value};

use super::{
    DataPathError, IPV6_ROUTE_METRIC, PolicyRoute, ROUTE_PROTOCOL, health, is_missing_object,
    mark_number,
};

pub(super) const MAX_BATCH_OUTPUT: usize = 256 * 1024;

pub(super) fn check(routes: &[PolicyRoute], deadline: Instant) -> Result<(), DataPathError> {
    for ipv6 in [false, true] {
        for entry in snapshot(routes, ipv6, deadline)? {
            let (_, table, priority) = entry.policy.selectors();
            let missing = if entry.rule == Presence::Missing {
                "policy rule"
            } else if entry.default == Presence::Missing {
                "default route"
            } else {
                continue;
            };
            let family = if ipv6 { "IPv6" } else { "IPv4" };
            let transport = if !entry.policy.udp {
                "TCP"
            } else if routes.iter().all(|route| route.udp) {
                "TCP/UDP TUN"
            } else {
                "UDP"
            };
            return Err(DataPathError::RouteCapture(format!(
                "{family} {transport} capture {missing} missing or changed (priority {priority}, table {table}, protocol {ROUTE_PROTOCOL})"
            )));
        }
    }
    Ok(())
}

pub(super) fn remove(routes: &[PolicyRoute]) {
    let deadline = health::deadline();
    for ipv6 in [false, true] {
        let entries = match snapshot(routes, ipv6, deadline) {
            Ok(entries) => entries,
            Err(error) => {
                tracing::warn!(code = "datapath.route.cleanup", %error, "could not verify policy routing ownership");
                continue;
            }
        };
        for entry in entries.into_iter().rev() {
            let policy = entry.policy;
            entry.rule.remove(|| policy.rule("del"));
            entry.default.remove(|| policy.route("del"));
        }
    }
}

struct Entry<'a> {
    policy: &'a PolicyRoute,
    rule: Presence,
    default: Presence,
}

#[derive(Debug, PartialEq, Eq)]
enum Presence {
    Missing,
    Owned,
    Ambiguous,
}

impl Presence {
    fn remove(self, delete: impl FnOnce() -> Result<(), DataPathError>) {
        match self {
            Self::Missing => return,
            Self::Ambiguous => {
                tracing::warn!(
                    code = "datapath.route.cleanup",
                    "skipping ambiguous policy routing deletion"
                );
                return;
            }
            Self::Owned => {}
        }
        if let Err(error) = delete() {
            let missing = matches!(&error, DataPathError::CommandFailed { stderr, .. }
                if is_missing_object(stderr) || stderr.contains("No such process") || stderr.contains("Cannot find device"));
            if !missing {
                tracing::warn!(code = "datapath.route.cleanup", %error, "could not remove owned policy routing state");
            }
        }
    }
}

// A delete can match the first entry with our key even if that entry also has
// a selector we never installed (e.g. iif). Presence alone cannot authorize it.
fn presence(
    mut candidates: impl Iterator<Item = Value>,
    exact: impl Fn(&Value) -> bool,
) -> Presence {
    match candidates.position(|row| exact(&row)) {
        None => Presence::Missing,
        Some(0) => Presence::Owned,
        Some(_) => Presence::Ambiguous,
    }
}

fn snapshot(
    routes: &[PolicyRoute],
    ipv6: bool,
    deadline: Instant,
) -> Result<Vec<Entry<'_>>, DataPathError> {
    let policies = routes.iter().filter(|route| route.ipv6 == ipv6);
    let mut batch = String::new();
    for policy in policies.clone() {
        let (_, table, priority) = policy.selectors();
        // Filtering by protocol can suppress the protocol field in iproute2.
        let _ = writeln!(
            batch,
            "rule show pref {priority}\nroute show table {table} exact default"
        );
    }
    if batch.is_empty() {
        return Ok(Vec::new());
    }
    let family = if ipv6 { "-6" } else { "-4" };
    let args = [family, "-N", "-j", "-d", "-batch", "-"];
    let bytes = health::listing("ip", &args, Some(&batch), MAX_BATCH_OUTPUT, deadline)
        .map_err(|error| DataPathError::RouteCapture(error.to_string()))?;
    decode(policies, &bytes).ok_or_else(|| {
        DataPathError::RouteCapture(format!("invalid ip {family} policy routing listing"))
    })
}

// ip emits one JSON array per command, including an empty array for a miss.
fn decode<'a>(
    policies: impl Iterator<Item = &'a PolicyRoute>,
    bytes: &[u8],
) -> Option<Vec<Entry<'a>>> {
    let mut arrays = Deserializer::from_slice(bytes).into_iter::<Vec<Value>>();
    let mut entries = Vec::new();
    for policy in policies {
        let rules = arrays.next()?.ok()?;
        let defaults = arrays.next()?.ok()?;
        entries.push(Entry {
            policy,
            rule: presence(
                rules.into_iter().filter(|row| policy.rule_key(row)),
                |row| policy.exact_rule(row),
            ),
            default: presence(
                defaults.into_iter().filter(|row| policy.route_key(row)),
                |row| policy.exact_default(row),
            ),
        });
    }
    arrays.next().is_none().then_some(entries)
}

pub(super) fn id(value: &Value, expected: &str) -> bool {
    value == expected || value.as_u64().is_some_and(|n| expected.parse() == Ok(n))
}

// The shared lookup and (in hybrid mode) the UDP rule would both conflict
// with a fresh reservation. Exempt at most one exact copy of each. The
// independent capture snapshot still requires every installed rule and route.
#[cfg(feature = "ebpf")]
pub(super) fn exclude_owned(
    routes: &[PolicyRoute],
    ipv6: bool,
    rules: &mut Vec<Value>,
    local_table: &mut Vec<Value>,
) {
    for policy in routes.iter().filter(|route| route.ipv6 == ipv6) {
        if let Some(index) = rules.iter().position(|row| policy.matches_rule(row)) {
            rules.remove(index);
        }
        if !policy.udp
            && let Some(index) = local_table
                .iter()
                .position(|row| policy.matches_default(row))
        {
            local_table.remove(index);
        }
    }
}

impl PolicyRoute {
    pub(super) fn matches_rule(&self, row: &Value) -> bool {
        self.rule_key(row) && self.exact_rule(row)
    }

    pub(super) fn matches_default(&self, row: &Value) -> bool {
        self.route_key(row) && self.exact_default(row)
    }

    fn rule_key(&self, row: &Value) -> bool {
        let (mark, table, priority) = self.selectors();
        id(&row["priority"], priority)
            && id(&row["table"], table)
            && id(&row["protocol"], ROUTE_PROTOCOL)
            && mark_number(&row["fwmark"]) == Some(mark)
            && mark_number(&row["fwmask"]) == Some(mark)
    }

    fn family(&self) -> &'static str {
        if self.ipv6 { "inet6" } else { "inet" }
    }

    fn exact_rule(&self, row: &Value) -> bool {
        row.as_object().is_some_and(|fields| {
            fields.iter().all(|(name, value)| match name.as_str() {
                "priority" | "table" | "protocol" | "fwmark" | "fwmask" => true,
                "family" => value == self.family(),
                "src" | "dst" => value == "all" || value == self.prefix(),
                "not" => value == false,
                "action" => value == "lookup" || value == "to_tbl" || id(value, "1"),
                _ => false,
            })
        })
    }

    fn route_key(&self, row: &Value) -> bool {
        let (_, table, _) = self.selectors();
        // The exact table query normally omits its table number from each row.
        row.get("table").is_none_or(|value| id(value, table))
            && id(&row["protocol"], ROUTE_PROTOCOL)
            && (row["dst"] == "default" || row["dst"] == self.prefix())
            && row["dev"] == self.device
            && (!self.ipv6 || row.get("metric").is_none_or(|v| id(v, IPV6_ROUTE_METRIC)))
    }

    fn exact_default(&self, row: &Value) -> bool {
        // Non-detailed output can omit unicast and global scope. IPv6 local
        // routes also have global scope, unlike IPv4 local routes on lo.
        let kind = row.get("type");
        let scope = row.get("scope");
        let right_type = if self.udp {
            kind.is_none_or(|v| v == "unicast" || id(v, "1"))
        } else {
            kind.is_some_and(|v| v == "local" || id(v, "2"))
        };
        let right_scope = if self.ipv6 {
            scope.is_none_or(|v| v == "global" || id(v, "0"))
        } else if self.udp {
            scope.is_some_and(|v| v == "link" || id(v, "253"))
        } else {
            scope.is_some_and(|v| v == "host" || id(v, "254"))
        };
        right_type
            && right_scope
            && row.as_object().is_some_and(|fields| {
                fields.iter().all(|(name, value)| match name.as_str() {
                    "dst" | "dev" | "table" | "protocol" | "type" | "scope" | "flags" => true,
                    "family" => value == self.family(),
                    "metric" => self.ipv6 || id(value, "0"),
                    "pref" => value == "medium",
                    _ => false,
                })
            })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn policy(ipv6: bool, udp: bool) -> PolicyRoute {
        PolicyRoute {
            ipv6,
            udp,
            device: if udp { "xu0" } else { "lo" }.into(),
        }
    }

    #[test]
    fn batches_pair_each_rule_with_its_own_table_default() {
        let v4 = [policy(false, false), policy(false, true)];
        let listing = br#"
            [{"priority":100,"src":"all","fwmark":"0x1","fwmask":"0x1","table":"2023","protocol":"242"}]
            [{"type":"2","dst":"default","dev":"lo","protocol":"242","scope":"254","flags":[]}]
            [{"priority":"110","src":"all","fwmark":2,"fwmask":2,"table":2024,"protocol":242}]
            [{"dst":"0.0.0.0/0","dev":"xu0","table":2024,"protocol":242,"scope":"link"}]
        "#;
        let entries = decode(v4.iter(), listing).expect("IPv4 batch");
        for entry in entries {
            assert_eq!(entry.rule, Presence::Owned);
            assert_eq!(entry.default, Presence::Owned);
        }
        let v6 = [policy(true, false), policy(true, true)];
        let listing = br#"
            []
            [{"type":"local","dst":"::/0","dev":"lo","protocol":242,"metric":1024,"pref":"medium"}]
            [{"priority":110,"src":"all","fwmark":"2","fwmask":"2","table":"2024","protocol":"242"}]
            [{"type":1,"dst":"default","dev":"xu0","protocol":242,"scope":0,"metric":1024}]
        "#;
        let entries = decode(v6.iter(), listing).expect("IPv6 batch");
        assert_eq!(entries[0].rule, Presence::Missing);
        assert_eq!(entries[0].default, Presence::Owned);
        assert_eq!(entries[1].rule, Presence::Owned);
        assert_eq!(entries[1].default, Presence::Owned);
        for bad in ["[]", "[] {}", "[] [] []", "[] [] trailing"] {
            assert!(decode(v6[..1].iter(), bad.as_bytes()).is_none(), "{bad}");
        }
    }

    #[test]
    fn restricted_and_foreign_rules_cannot_substitute_for_ours() {
        let tcp = policy(false, false);
        let own = json!({"priority":100,"src":"all","fwmark":"0x1","fwmask":"0x1","table":2023,"protocol":242});
        let status = |rows: Vec<Value>| {
            presence(rows.into_iter().filter(|r| tcp.rule_key(r)), |r| {
                tcp.exact_rule(r)
            })
        };
        for (field, value) in [
            ("priority", json!(110)),
            ("table", json!(2024)),
            ("protocol", json!(99)),
            ("fwmark", json!(3)),
            ("fwmask", json!(3)),
            ("fwmask", Value::Null),
            ("not", Value::Null),
            ("action", json!("blackhole")),
            ("family", json!("inet6")),
            ("src", json!("192.0.2.1")),
            ("dst", json!("::/0")),
            ("ipproto", json!(6)),
            ("suppress_prefixlen", json!(0)),
        ] {
            let mut row = own.clone();
            row[field] = value;
            assert_eq!(status(vec![row]), Presence::Missing, "{field}");
        }
        let mut foreign = own.clone();
        foreign["protocol"] = json!(99);
        assert_eq!(status(vec![foreign, own.clone()]), Presence::Owned);
        let mut narrow = own.clone();
        narrow["iif"] = json!("lo");
        let ambiguous = status(vec![narrow, own]);
        assert_eq!(ambiguous, Presence::Ambiguous);
        ambiguous.remove(|| panic!("cannot safely delete the second rule"));
    }

    #[cfg(feature = "ebpf")]
    #[test]
    fn only_one_exact_local_default_and_each_owned_rule_are_exempt() {
        let local =
            json!({"type":"2","dst":"default","dev":"lo","protocol":242,"scope":"254","flags":[]});
        let tcp =
            json!({"priority":100,"src":"all","fwmark":1,"fwmask":1,"table":2023,"protocol":242});
        let udp =
            json!({"priority":110,"src":"all","fwmark":2,"fwmask":2,"table":2024,"protocol":242});
        let mut restricted = tcp.clone();
        restricted["iif"] = json!("lan0");
        let mut rules = vec![restricted.clone(), tcp.clone(), udp, tcp.clone()];
        let mut routes = vec![local.clone(), local.clone()];
        exclude_owned(
            &[
                policy(false, false),
                policy(false, true),
                policy(true, false),
            ],
            false,
            &mut rules,
            &mut routes,
        );
        assert_eq!(rules, [restricted, tcp]);
        assert_eq!(routes, [local]);
    }

    #[test]
    fn defaults_require_exact_family_device_type_and_scope() {
        let tcp = policy(false, false);
        let local =
            json!({"dst":"default","dev":"lo","type":"local","scope":"host","protocol":242});
        let udp = policy(true, true);
        let tun =
            json!({"dst":"::/0","dev":"xu0","type":"unicast","scope":"global","protocol":"242"});
        for (policy, row) in [(tcp, local), (udp, tun)] {
            let matches = |r: &Value| policy.route_key(r) && policy.exact_default(r);
            assert!(matches(&row));
            for (key, value) in [
                ("protocol", json!(99)),
                ("table", json!(254)),
                ("dev", json!("other")),
                ("dst", json!("192.0.2.0/24")),
                ("gateway", json!("192.0.2.1")),
                ("dst", json!(if policy.ipv6 { "0.0.0.0/0" } else { "::/0" })),
                ("type", json!(if policy.udp { 2 } else { 1 })),
                ("scope", json!(253)),
                ("metric", json!(42)),
                ("nexthops", json!([])),
            ] {
                let mut changed = row.clone();
                changed[key] = value;
                assert!(!matches(&changed), "{changed}");
            }
        }
    }

    #[test]
    fn only_installed_families_consume_the_shared_deadline() {
        let v4 = [policy(false, false)];
        let expired = Instant::now();
        assert!(
            snapshot(&v4, true, expired)
                .expect("unused family")
                .is_empty()
        );
        assert!(matches!(
            check(&v4, expired),
            Err(DataPathError::RouteCapture(_))
        ));
    }
}
