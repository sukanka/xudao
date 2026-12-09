use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

use crate::error::DnsError;

const MAX_HOSTS_FILE_BYTES: u64 = 8 * 1024 * 1024;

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
        self.entries.get(&normalize(name)).map(Vec::as_slice)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn normalize(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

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
