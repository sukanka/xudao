use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

use hickory_proto::rr::Name;

use crate::error::DnsError;

const MAX_HOSTS_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_HOST_NAME_BYTES: usize = 253;
const MAX_ALIAS_HOPS: usize = 16;

/// Parsed `/etc/hosts`-style entries. A name may map to multiple addresses.
#[derive(Debug, Default, Clone)]
pub struct HostsTable {
    entries: HashMap<String, Vec<IpAddr>>,
}

impl HostsTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load_file(path: &Path) -> Result<Self, DnsError> {
        let metadata = std::fs::metadata(path).map_err(|error| {
            DnsError::Config(format!(
                "failed to stat hosts file `{}`: {error}",
                path.display()
            ))
        })?;
        if metadata.len() > MAX_HOSTS_FILE_BYTES {
            return Err(DnsError::Config(format!(
                "hosts file `{}` is larger than {} bytes",
                path.display(),
                MAX_HOSTS_FILE_BYTES
            )));
        }
        let text = std::fs::read_to_string(path).map_err(|error| {
            DnsError::Config(format!(
                "failed to read hosts file `{}`: {error}",
                path.display()
            ))
        })?;
        Ok(Self::parse(&text))
    }

    pub(crate) fn parse(text: &str) -> Self {
        let mut table = Self::new();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("");
            let mut fields = line.split_whitespace();
            let Some(address) = fields.next() else {
                continue;
            };
            let Ok(address) = address.parse::<IpAddr>() else {
                continue;
            };
            for name in fields {
                table.insert(name, address);
            }
        }
        table
    }

    pub fn insert(&mut self, name: &str, address: IpAddr) {
        let name = normalize(name);
        if name.is_empty() {
            return;
        }
        let addresses = self.entries.entry(name).or_default();
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }

    pub fn merge(&mut self, other: HostsTable) {
        for (name, addresses) in other.entries {
            for address in addresses {
                self.insert(&name, address);
            }
        }
    }

    /// Merge entries for names that are not already present. Existing answers
    /// take precedence.
    pub fn merge_missing(&mut self, other: HostsTable) {
        for (name, addresses) in other.entries {
            self.entries.entry(name).or_insert(addresses);
        }
    }

    pub fn lookup(&self, name: &str) -> Option<&[IpAddr]> {
        let mut buffer = [0; MAX_HOST_NAME_BYTES];
        let name = lookup_name(name, &mut buffer)?;
        self.entries.get(name).map(Vec::as_slice)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn normalize(name: &str) -> String {
    xudao_common::domain::normalize_labels(name.trim().trim_end_matches('.'))
}

fn lookup_name<'a>(name: &'a str, buffer: &'a mut [u8; MAX_HOST_NAME_BYTES]) -> Option<&'a str> {
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > buffer.len() {
        return None;
    }
    if !name.is_ascii() {
        let ascii = normalize(name);
        let bytes = buffer.get_mut(..ascii.len())?;
        bytes.copy_from_slice(ascii.as_bytes());
        return std::str::from_utf8(bytes).ok();
    }
    if !name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Some(name);
    }
    let bytes = &mut buffer[..name.len()];
    bytes.copy_from_slice(name.as_bytes());
    bytes.make_ascii_lowercase();
    std::str::from_utf8(bytes).ok()
}

pub(crate) struct ResolverHosts {
    configured: HostNode,
    files: HostsTable,
}

pub(crate) enum HostMatch<'a> {
    Addresses(&'a [IpAddr]),
    Alias(&'a str),
}

enum HostEntry {
    Addresses(Vec<IpAddr>),
    Alias(String),
}

#[derive(Default)]
struct HostNode {
    children: HashMap<String, HostNode>,
    exact: Option<HostEntry>,
    descendants: Option<HostEntry>,
    inclusive: Option<HostEntry>,
}

impl HostNode {
    fn insert(&mut self, pattern: &str, entry: HostEntry) -> Result<(), DnsError> {
        let (domain, inclusive, descendants) = if let Some(domain) = pattern.strip_prefix("+.") {
            (domain, true, false)
        } else if let Some(domain) = pattern.strip_prefix('.') {
            (domain, false, true)
        } else {
            (pattern, false, false)
        };
        if domain.len() > MAX_HOST_NAME_BYTES
            || !domain.split('.').all(|label| {
                label == "*"
                    || (!label.is_empty()
                        && label.len() <= 63
                        && !label.contains(['*', '+', '?', '[', ']', ':', ','])
                        && !label.chars().any(char::is_whitespace))
            })
        {
            return Err(DnsError::Config(format!("invalid hosts key `{pattern}`")));
        }
        let mut node = self;
        for label in domain.rsplit('.') {
            node = node.children.entry(label.to_owned()).or_default();
        }
        let slot = if inclusive {
            &mut node.inclusive
        } else if descendants {
            &mut node.descendants
        } else {
            &mut node.exact
        };
        match (slot, entry) {
            (Some(HostEntry::Addresses(existing)), HostEntry::Addresses(addresses)) => {
                for address in addresses {
                    if !existing.contains(&address) {
                        existing.push(address);
                    }
                }
            }
            (Some(HostEntry::Alias(existing)), HostEntry::Alias(target)) if *existing == target => {
            }
            (slot @ None, entry) => *slot = Some(entry),
            _ => {
                return Err(DnsError::Config(format!(
                    "conflicting hosts entries for `{pattern}`"
                )));
            }
        }
        Ok(())
    }

    fn find(&self, name: &str) -> Option<&HostEntry> {
        if name.is_empty() || name.len() > MAX_HOST_NAME_BYTES || name.split('.').any(str::is_empty)
        {
            return None;
        }
        self.search(name)
    }

    fn search(&self, name: &str) -> Option<&HostEntry> {
        if name.is_empty() {
            return self.exact.as_ref().or(self.inclusive.as_ref());
        }
        let (rest, label) = name.rsplit_once('.').unwrap_or(("", name));
        if let Some(entry) = self
            .children
            .get(label)
            .and_then(|child| child.search(rest))
        {
            return Some(entry);
        }
        if label != "*"
            && let Some(entry) = self.children.get("*").and_then(|child| child.search(rest))
        {
            return Some(entry);
        }
        self.descendants.as_ref().or(self.inclusive.as_ref())
    }

    fn follow_alias<'a>(&'a self, mut target: &'a str) -> Result<HostMatch<'a>, &'static str> {
        let mut seen = [""; MAX_ALIAS_HOPS];
        for hop in 0..MAX_ALIAS_HOPS {
            if seen[..hop].contains(&target) {
                return Err("cycle in hosts aliases");
            }
            seen[hop] = target;
            match self.find(target) {
                Some(HostEntry::Addresses(addresses)) => {
                    return Ok(HostMatch::Addresses(addresses));
                }
                Some(HostEntry::Alias(next)) => target = next,
                None => return Ok(HostMatch::Alias(target)),
            }
        }
        Err("hosts alias chain exceeds 16 hops")
    }
}

impl ResolverHosts {
    pub(crate) fn new(
        addresses: &[(String, Vec<IpAddr>)],
        aliases: &[(String, String)],
        files: HostsTable,
    ) -> Result<Self, DnsError> {
        let mut configured = HostNode::default();
        for (pattern, addresses) in addresses {
            if !addresses.is_empty() {
                let mut unique = Vec::new();
                for &address in addresses {
                    if !unique.contains(&address) {
                        unique.push(address);
                    }
                }
                configured.insert(&normalize(pattern), HostEntry::Addresses(unique))?;
            }
        }
        for (pattern, target) in aliases {
            let target = normalize(target);
            if !target.contains('.')
                || target.len() > MAX_HOST_NAME_BYTES
                || !target.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                })
                || Name::from_ascii(&target).is_err()
            {
                return Err(DnsError::Config(format!(
                    "invalid hosts alias target for `{pattern}`"
                )));
            }
            configured.insert(&normalize(pattern), HostEntry::Alias(target))?;
        }
        // Each alias points to a fixed name. Checking those names against the
        // complete trie also catches cycles reached through wildcard matches.
        for (pattern, target) in aliases {
            configured
                .follow_alias(&normalize(target))
                .map_err(|error| DnsError::Config(format!("hosts entry `{pattern}`: {error}")))?;
        }
        Ok(Self { configured, files })
    }

    pub(crate) fn lookup(&self, name: &str) -> Option<HostMatch<'_>> {
        let mut buffer = [0; MAX_HOST_NAME_BYTES];
        let name = lookup_name(name, &mut buffer)?;
        match self.configured.find(name) {
            Some(HostEntry::Addresses(addresses)) => Some(HostMatch::Addresses(addresses)),
            Some(HostEntry::Alias(target)) => self.configured.follow_alias(target).ok(),
            None => self
                .files
                .entries
                .get(name)
                .map(|addresses| HostMatch::Addresses(addresses)),
        }
    }

    pub(crate) fn configured_host(&self, name: &str) -> Option<HostMatch<'_>> {
        let mut buffer = [0; MAX_HOST_NAME_BYTES];
        match self.configured.find(lookup_name(name, &mut buffer)?)? {
            HostEntry::Addresses(addresses) => Some(HostMatch::Addresses(addresses)),
            HostEntry::Alias(target) => Some(HostMatch::Alias(target)),
        }
    }

    pub(crate) fn alias(&self, name: &str) -> Option<&str> {
        match self.configured_host(name)? {
            HostMatch::Alias(target) => Some(target),
            HostMatch::Addresses(_) => None,
        }
    }

    /// The first configured alias target and the final configured address.
    ///
    /// Explicit proxy destinations match rules by the first alias, while a
    /// chain that ends at a configured address entry supplies the numeric
    /// dial target. Only the configured trie participates: system hosts
    /// entries and the network never supply that address.
    pub(crate) fn explicit_alias<'a>(
        &'a self,
        name: &'a str,
    ) -> Option<(&'a str, Option<&'a [IpAddr]>)> {
        let mut buffer = [0; MAX_HOST_NAME_BYTES];
        let key = lookup_name(name, &mut buffer)?;
        match self.configured.find(key)? {
            HostEntry::Addresses(addresses) => Some((name, Some(addresses.as_slice()))),
            HostEntry::Alias(target) => match self.configured.follow_alias(target) {
                Ok(HostMatch::Addresses(addresses)) => Some((target, Some(addresses))),
                Ok(HostMatch::Alias(_)) | Err(_) => Some((target, None)),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_precedence_is_right_to_left_with_explicit_suffix_slots() {
        let entries = [
            ("+.test", 1),
            ("zone.test", 2),
            ("+.zone.test", 3),
            (".zone.test", 4),
            ("*.*.zone.test", 5),
            ("left.*.zone.test", 6),
            ("*.right.zone.test", 7),
            ("+.stun.*.*", 8),
        ]
        .map(|(key, last)| (key.to_owned(), vec![IpAddr::from([192, 0, 2, last])]));
        let table = ResolverHosts::new(&entries, &[], HostsTable::new()).expect("hosts");
        for (name, last) in [
            ("test.", 1),
            ("Zone.Test.", 2),
            ("x.zone.test", 4),
            ("x.y.zone.test", 5),
            ("left.y.zone.test", 6),
            ("left.right.zone.test", 7),
            ("stun.a.example", 8),
            ("x.y.stun.a.example", 8),
        ] {
            let Some(HostMatch::Addresses(addresses)) = table.lookup(name) else {
                panic!("missing {name}")
            };
            assert_eq!(addresses, [IpAddr::from([192, 0, 2, last])], "{name}");
        }
        assert!(table.lookup("not-test").is_none());
        assert!(table.lookup("x..zone.test").is_none());
    }

    #[test]
    fn parses_addresses_aliases_and_comments() {
        let table = HostsTable::parse(
            "# comment\n\
             127.0.0.1 localhost localhost.localdomain # inline\n\
             ::1 localhost\n\
             192.0.2.1 Example.COM example.com.\n\
             not-an-address ignored.example\n\
             192.0.2.1 example.com\n",
        );
        let localhost = table.lookup("LOCALHOST.").expect("localhost");
        assert!(localhost.contains(&"127.0.0.1".parse().expect("ip")));
        assert!(localhost.contains(&"::1".parse().expect("ip")));
        let example = table.lookup("example.com").expect("example");
        assert_eq!(example, &["192.0.2.1".parse::<IpAddr>().expect("ip")]);
        assert!(table.lookup("ignored.example").is_none());
    }

    #[test]
    fn merges_tables_without_duplicate_addresses() {
        let mut table = HostsTable::parse("192.0.2.1 example.com\n");
        let extra = HostsTable::parse("192.0.2.1 example.com\n192.0.2.2 example.com\n");
        table.merge(extra);
        assert_eq!(table.lookup("example.com").expect("entry").len(), 2);
    }

    #[test]
    fn merge_missing_preserves_existing_names() {
        let mut table = HostsTable::parse("192.0.2.1 example.com\n");
        let extra = HostsTable::parse("192.0.2.9 example.com\n192.0.2.2 other.example\n");
        table.merge_missing(extra);
        assert_eq!(
            table.lookup("example.com").expect("entry"),
            ["192.0.2.1".parse::<IpAddr>().expect("ip")]
        );
        assert_eq!(
            table.lookup("other.example").expect("entry"),
            ["192.0.2.2".parse::<IpAddr>().expect("ip")]
        );
    }
}
