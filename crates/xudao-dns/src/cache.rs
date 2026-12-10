use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use hickory_proto::op::Message;

use crate::DnsError;

const MAX_CACHE_TTL_SECS: u32 = 86_400;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub set_id: u64,
}

struct Entry {
    response: Vec<u8>,
    expires: Instant,
}

#[derive(Default)]
struct CacheInner {
    entries: HashMap<CacheKey, Entry>,
    order: VecDeque<CacheKey>,
}

pub(crate) struct ResponseCache {
    capacity: usize,
    inner: Mutex<CacheInner>,
}

impl ResponseCache {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            inner: Mutex::new(CacheInner::default()),
        }
    }

    pub(crate) fn clear(&self) -> Result<(), DnsError> {
        // Retire the entries and their eviction order together. Free the wire
        // responses after releasing the mutex used by ongoing lookups.
        let retired = {
            let mut inner = self.inner.lock().map_err(|_| {
                DnsError::Resolve("DNS response cache lock is poisoned".to_string())
            })?;
            std::mem::take(&mut *inner)
        };
        drop(retired);
        Ok(())
    }

    pub(crate) fn get(&self, key: &CacheKey) -> Option<Vec<u8>> {
        let now = Instant::now();
        let mut inner = match self.inner.lock() {
            Ok(inner) => inner,
            Err(_) => return None,
        };
        let entry = inner.entries.get(key)?;
        if entry.expires <= now {
            inner.entries.remove(key);
            return None;
        }
        Some(entry.response.clone())
    }

    pub(crate) fn insert(&self, key: CacheKey, response: &[u8]) {
        self.insert_at(key, response, Instant::now());
    }

    fn insert_at(&self, key: CacheKey, response: &[u8], now: Instant) {
        let Some(ttl) = cache_ttl(response) else {
            return;
        };
        let expires = now + Duration::from_secs(u64::from(ttl));
        let mut inner = match self.inner.lock() {
            Ok(inner) => inner,
            Err(_) => return,
        };

        let existed = inner.entries.contains_key(&key);
        if !existed {
            while inner.entries.len() >= self.capacity {
                let Some(oldest) = inner.order.pop_front() else {
                    break;
                };
                inner.entries.remove(&oldest);
            }
            inner.order.push_back(key.clone());
        }
        inner.entries.insert(
            key,
            Entry {
                response: response.to_vec(),
                expires,
            },
        );
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner
            .lock()
            .map(|inner| inner.entries.len())
            .unwrap_or(0)
    }
}

fn cache_ttl(response: &[u8]) -> Option<u32> {
    let message = Message::from_vec(response).ok()?;
    let mut ttl: Option<u32> = None;
    for record in message.answers.iter().chain(message.authorities.iter()) {
        if record.ttl == 0 {
            return None;
        }
        ttl = Some(match ttl {
            Some(current) => current.min(record.ttl),
            None => record.ttl,
        });
    }
    ttl.map(|ttl| ttl.min(MAX_CACHE_TTL_SECS))
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    use super::*;

    fn key(set_id: u64) -> CacheKey {
        CacheKey {
            name: "example.com".to_string(),
            qtype: u16::from(RecordType::A),
            qclass: 1,
            set_id,
        }
    }

    fn response(ttl: u32) -> Vec<u8> {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(
            Name::from_ascii("example.com.").expect("name"),
            RecordType::A,
        ));
        message.add_answer(Record::from_rdata(
            Name::from_ascii("example.com.").expect("name"),
            ttl,
            RData::A(A::new(192, 0, 2, 1)),
        ));
        message.to_vec().expect("encode")
    }

    #[test]
    fn caches_until_ttl_expires() {
        let cache = ResponseCache::new(8);
        let now = Instant::now();
        cache.insert_at(key(1), &response(60), now - Duration::from_secs(59));
        assert!(cache.get(&key(1)).is_some());
        cache.insert_at(key(2), &response(60), now - Duration::from_secs(61));
        assert!(cache.get(&key(2)).is_none());
    }

    #[test]
    fn zero_ttl_is_not_cached() {
        let cache = ResponseCache::new(8);
        cache.insert_at(key(1), &response(0), Instant::now());
        assert_eq!(cache.len(), 0);
        assert!(cache.get(&key(1)).is_none());
    }

    #[test]
    fn different_upstream_lists_do_not_share_entries() {
        let cache = ResponseCache::new(8);
        cache.insert_at(key(1), &response(60), Instant::now());
        assert!(cache.get(&key(1)).is_some());
        assert!(cache.get(&key(2)).is_none());
    }

    #[test]
    fn capacity_is_enforced() {
        let cache = ResponseCache::new(2);
        for set_id in 1..=3 {
            cache.insert_at(key(set_id), &response(60), Instant::now());
        }
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&key(1)).is_none());
        assert!(cache.get(&key(2)).is_some());
        assert!(cache.get(&key(3)).is_some());
    }
}
