use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::RwLock;
use std::time::{Duration, Instant};

struct Entry {
    domain: String,
    expires: Instant,
}

#[derive(Default)]
pub struct DomainMap {
    entries: RwLock<HashMap<IpAddr, Entry>>,
}

impl DomainMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, address: IpAddr, domain: impl Into<String>, ttl: u32) {
        if ttl == 0 {
            return;
        }
        let ttl = ttl.clamp(1, 3600);
        let entry = Entry {
            domain: domain.into(),
            expires: Instant::now() + Duration::from_secs(ttl as u64),
        };
        if let Ok(mut entries) = self.entries.write() {
            entries.insert(address, entry);
        }
    }

    pub fn lookup(&self, address: &IpAddr) -> Option<String> {
        let now = Instant::now();
        let Ok(entries) = self.entries.read() else {
            return None;
        };
        let entry = entries.get(address)?;
        if entry.expires <= now {
            return None;
        }
        Some(entry.domain.clone())
    }

    pub fn gc(&self) {
        let now = Instant::now();
        if let Ok(mut entries) = self.entries.write() {
            entries.retain(|_, entry| entry.expires > now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_and_expires_entries() {
        let map = DomainMap::new();
        let address = "192.0.2.1".parse().expect("ip");
        map.insert(address, "example.com", 60);
        assert_eq!(map.lookup(&address).as_deref(), Some("example.com"));
        map.insert(address, "other.example", 0);
        assert_eq!(map.lookup(&address).as_deref(), Some("example.com"));
        map.gc();
        assert_eq!(map.lookup(&address).as_deref(), Some("example.com"));
    }
}
