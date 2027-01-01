use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use hickory_proto::op::Message;

use crate::DnsError;

const MAX_CACHE_TTL_SECS: u32 = 86_400;

/// Eviction policy for the DNS answer cache.
///
/// `Lru` is the default and matches mihomo's default. `Arc` selects the
/// Adaptive Replacement Cache, which tracks both recency and frequency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CacheAlgorithm {
    #[default]
    Lru,
    Arc,
}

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
    seq: u64,
}

/// Recency order for one LRU or ARC list. Smaller sequence numbers are older.
#[derive(Default)]
struct RecencyList {
    keys: BTreeMap<u64, CacheKey>,
}

impl RecencyList {
    fn insert(&mut self, seq: u64, key: CacheKey) {
        self.keys.insert(seq, key);
    }

    /// Remove and return the key stored at `seq`, if still present.
    fn remove(&mut self, seq: u64) -> Option<CacheKey> {
        self.keys.remove(&seq)
    }

    /// Remove and return the oldest key.
    fn pop_lru(&mut self) -> Option<(u64, CacheKey)> {
        self.keys.pop_first()
    }
}

/// Standard least-recently-used cache with bounded capacity.
struct LruCache {
    capacity: usize,
    seq: u64,
    entries: HashMap<CacheKey, Entry>,
    order: RecencyList,
}

impl LruCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            seq: 0,
            entries: HashMap::new(),
            order: RecencyList::default(),
        }
    }

    fn next_seq(&mut self) -> u64 {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        seq
    }

    fn get(&mut self, key: &CacheKey, now: Instant) -> Option<(Vec<u8>, Instant)> {
        // Keep the stored keys instead of cloning the lookup key back into
        // both maps.
        let (key, mut entry) = self.entries.remove_entry(key)?;
        let order_key = self.order.remove(entry.seq);
        if entry.expires <= now {
            return None;
        }
        let order_key = order_key.unwrap_or_else(|| key.clone());
        entry.seq = self.next_seq();
        let response = (entry.response.clone(), entry.expires);
        self.order.insert(entry.seq, order_key);
        self.entries.insert(key, entry);
        Some(response)
    }

    fn insert(&mut self, key: CacheKey, response: &[u8], expires: Instant) {
        if let Some(existing) = self.entries.remove(&key) {
            self.order.remove(existing.seq);
        } else {
            while self.entries.len() >= self.capacity {
                let Some((_, oldest)) = self.order.pop_lru() else {
                    break;
                };
                self.entries.remove(&oldest);
            }
        }
        let seq = self.next_seq();
        self.order.insert(seq, key.clone());
        self.entries.insert(
            key,
            Entry {
                response: response.to_vec(),
                expires,
                seq,
            },
        );
    }
}

/// Adaptive Replacement Cache (ARC).
///
/// `t1` holds entries seen once, `t2` holds entries seen at least twice, and
/// `b1`/`b2` are bounded ghost lists of evicted keys. `target_t1` adapts
/// between recency (`b1` hits) and frequency (`b2` hits).
struct ArcCache {
    capacity: usize,
    target_t1: usize,
    seq: u64,
    t1: HashMap<CacheKey, Entry>,
    t1_order: RecencyList,
    t2: HashMap<CacheKey, Entry>,
    t2_order: RecencyList,
    b1: HashMap<CacheKey, u64>,
    b1_order: RecencyList,
    b2: HashMap<CacheKey, u64>,
    b2_order: RecencyList,
}

impl ArcCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            target_t1: 0,
            seq: 0,
            t1: HashMap::new(),
            t1_order: RecencyList::default(),
            t2: HashMap::new(),
            t2_order: RecencyList::default(),
            b1: HashMap::new(),
            b1_order: RecencyList::default(),
            b2: HashMap::new(),
            b2_order: RecencyList::default(),
        }
    }

    fn next_seq(&mut self) -> u64 {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        seq
    }

    fn get(&mut self, key: &CacheKey, now: Instant) -> Option<(Vec<u8>, Instant)> {
        let (key, order_key, mut entry) = self.take_cached(key)?;
        if entry.expires <= now {
            return None;
        }
        // Case I hit: both T1 and T2 entries move to the most-recent T2 slot.
        // Reuse both stored keys; a clone is only needed if the recency entry
        // is missing.
        let order_key = order_key.unwrap_or_else(|| key.clone());
        entry.seq = self.next_seq();
        let seq = entry.seq;
        let response = (entry.response.clone(), entry.expires);
        self.t2.insert(key, entry);
        self.t2_order.insert(seq, order_key);
        Some(response)
    }

    fn insert(&mut self, key: CacheKey, response: &[u8], expires: Instant, now: Instant) {
        // A concurrent insert can race with this one; refresh as a hit.
        if let Some((key, order_key, mut entry)) = self.take_cached(&key) {
            entry.response = response.to_vec();
            entry.expires = expires;
            entry.seq = self.next_seq();
            let seq = entry.seq;
            let order_key = order_key.unwrap_or_else(|| key.clone());
            self.t2.insert(key, entry);
            self.t2_order.insert(seq, order_key);
            return;
        }

        let capacity = self.capacity;
        let b1_len = self.b1.len();
        let b2_len = self.b2.len();

        // Case II: the key was evicted from T1 and is being requested again.
        if let Some(seq) = self.b1.remove(&key) {
            self.b1_order.remove(seq);
            let delta = (b2_len / b1_len.max(1)).max(1);
            self.target_t1 = self.target_t1.saturating_add(delta).min(capacity);
            self.replace(false, now);
            self.insert_t2(key, response, expires);
            self.enforce_bounds();
            return;
        }

        // Case III: the key was evicted from T2.
        if let Some(seq) = self.b2.remove(&key) {
            self.b2_order.remove(seq);
            let delta = (b1_len / b2_len.max(1)).max(1);
            self.target_t1 = self.target_t1.saturating_sub(delta);
            self.replace(true, now);
            self.insert_t2(key, response, expires);
            self.enforce_bounds();
            return;
        }

        // Case IV: a miss that is not present in either ghost list.
        let recent = self.t1.len() + self.b1.len();
        match recent.cmp(&capacity) {
            Ordering::Equal => {
                if self.t1.len() < capacity {
                    self.pop_b1_lru();
                    self.replace(false, now);
                } else {
                    self.pop_t1_lru();
                }
            }
            Ordering::Less => {
                let total = self.t1.len() + self.t2.len() + self.b1.len() + self.b2.len();
                if total >= capacity {
                    if total == capacity.saturating_mul(2) {
                        self.pop_b2_lru();
                    }
                    self.replace(false, now);
                }
            }
            Ordering::Greater => {
                // Defensive: the invariants keep T1 + B1 within capacity.
                if self.pop_t1_lru().is_none() {
                    self.pop_b1_lru();
                }
            }
        }
        self.insert_t1(key, response, expires);
        self.enforce_bounds();
    }

    /// Enforce the ARC size invariants after an insertion.
    ///
    /// The algorithm maintains these bounds on its own; this is a defensive
    /// guard so a bug can never grow memory without limit.
    fn enforce_bounds(&mut self) {
        while self.t1.len() + self.t2.len() > self.capacity {
            if self.pop_t1_lru().is_none() && self.pop_t2_lru().is_none() {
                break;
            }
        }
        while self.t1.len() + self.b1.len() > self.capacity {
            if self.pop_b1_lru().is_none() {
                break;
            }
        }
        while self.t2.len() + self.b2.len() > self.capacity {
            if self.pop_b2_lru().is_none() {
                break;
            }
        }
    }

    /// Remove a cached entry together with its recency key.
    ///
    /// The recency key is only missing if the defensive invariants are broken;
    /// callers fall back to cloning the map key.
    fn take_cached(&mut self, key: &CacheKey) -> Option<(CacheKey, Option<CacheKey>, Entry)> {
        if let Some((key, entry)) = self.t1.remove_entry(key) {
            let order_key = self.t1_order.remove(entry.seq);
            return Some((key, order_key, entry));
        }
        if let Some((key, entry)) = self.t2.remove_entry(key) {
            let order_key = self.t2_order.remove(entry.seq);
            return Some((key, order_key, entry));
        }
        None
    }

    fn insert_t1(&mut self, key: CacheKey, response: &[u8], expires: Instant) {
        let seq = self.next_seq();
        self.t1_order.insert(seq, key.clone());
        self.t1.insert(
            key,
            Entry {
                response: response.to_vec(),
                expires,
                seq,
            },
        );
    }

    fn insert_t2(&mut self, key: CacheKey, response: &[u8], expires: Instant) {
        let seq = self.next_seq();
        self.t2_order.insert(seq, key.clone());
        self.t2.insert(
            key,
            Entry {
                response: response.to_vec(),
                expires,
                seq,
            },
        );
    }

    fn replace(&mut self, key_in_b2: bool, now: Instant) {
        let t1_len = self.t1.len();
        let prefer_t1 =
            t1_len > 0 && (t1_len > self.target_t1 || (key_in_b2 && t1_len == self.target_t1));
        if prefer_t1 {
            if !self.move_t1_to_ghost(now) {
                self.move_t2_to_ghost(now);
            }
        } else if !self.move_t2_to_ghost(now) {
            self.move_t1_to_ghost(now);
        }
    }

    fn move_t1_to_ghost(&mut self, now: Instant) -> bool {
        let Some((_, key, entry)) = self.pop_t1_lru() else {
            return false;
        };
        // TTL expiry is distinct from ARC eviction: an expired entry never
        // enters the ghost list.
        if entry.expires > now {
            let seq = self.next_seq();
            self.b1.insert(key.clone(), seq);
            self.b1_order.insert(seq, key);
        }
        true
    }

    fn move_t2_to_ghost(&mut self, now: Instant) -> bool {
        let Some((_, key, entry)) = self.pop_t2_lru() else {
            return false;
        };
        if entry.expires > now {
            let seq = self.next_seq();
            self.b2.insert(key.clone(), seq);
            self.b2_order.insert(seq, key);
        }
        true
    }

    fn pop_t1_lru(&mut self) -> Option<(u64, CacheKey, Entry)> {
        let (seq, key) = self.t1_order.pop_lru()?;
        let entry = self.t1.remove(&key)?;
        Some((seq, key, entry))
    }

    fn pop_t2_lru(&mut self) -> Option<(u64, CacheKey, Entry)> {
        let (seq, key) = self.t2_order.pop_lru()?;
        let entry = self.t2.remove(&key)?;
        Some((seq, key, entry))
    }

    fn pop_b1_lru(&mut self) -> Option<CacheKey> {
        let (_, key) = self.b1_order.pop_lru()?;
        self.b1.remove(&key);
        Some(key)
    }

    fn pop_b2_lru(&mut self) -> Option<CacheKey> {
        let (_, key) = self.b2_order.pop_lru()?;
        self.b2.remove(&key);
        Some(key)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.t1.len() + self.t2.len()
    }
}

enum CacheInner {
    Lru(LruCache),
    Arc(Box<ArcCache>),
}

impl CacheInner {
    fn new(capacity: usize, algorithm: CacheAlgorithm) -> Self {
        match algorithm {
            CacheAlgorithm::Lru => Self::Lru(LruCache::new(capacity)),
            CacheAlgorithm::Arc => Self::Arc(Box::new(ArcCache::new(capacity))),
        }
    }

    fn get(&mut self, key: &CacheKey, now: Instant) -> Option<(Vec<u8>, Instant)> {
        match self {
            Self::Lru(cache) => cache.get(key, now),
            Self::Arc(cache) => cache.get(key, now),
        }
    }

    fn insert(&mut self, key: CacheKey, response: &[u8], expires: Instant, now: Instant) {
        match self {
            Self::Lru(cache) => cache.insert(key, response, expires),
            Self::Arc(cache) => cache.insert(key, response, expires, now),
        }
    }
}

pub(crate) struct ResponseCache {
    capacity: usize,
    algorithm: CacheAlgorithm,
    inner: Mutex<CacheInner>,
}

impl ResponseCache {
    pub(crate) fn new(capacity: usize, algorithm: CacheAlgorithm) -> Self {
        let capacity = capacity.max(1);
        Self {
            capacity,
            algorithm,
            inner: Mutex::new(CacheInner::new(capacity, algorithm)),
        }
    }

    pub(crate) fn clear(&self) -> Result<(), DnsError> {
        // Retire the entries and their eviction state together. Free the wire
        // responses after releasing the mutex used by ongoing lookups.
        let retired = {
            let mut inner = self.inner.lock().map_err(|_| {
                DnsError::Resolve("DNS response cache lock is poisoned".to_string())
            })?;
            std::mem::replace(&mut *inner, CacheInner::new(self.capacity, self.algorithm))
        };
        drop(retired);
        Ok(())
    }

    pub(crate) fn get(&self, key: &CacheKey) -> Option<(Vec<u8>, Instant)> {
        let now = Instant::now();
        let mut inner = match self.inner.lock() {
            Ok(inner) => inner,
            Err(_) => return None,
        };
        inner.get(key, now)
    }

    pub(crate) fn insert(&self, key: CacheKey, response: &[u8]) {
        self.insert_at(key, response, Instant::now());
    }

    pub(crate) fn insert_at(&self, key: CacheKey, response: &[u8], now: Instant) {
        let Some(ttl) = cache_ttl(response) else {
            return;
        };
        let expires = now + Duration::from_secs(u64::from(ttl));
        let mut inner = match self.inner.lock() {
            Ok(inner) => inner,
            Err(_) => return,
        };
        inner.insert(key, response, expires, now);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        match self.inner.lock() {
            Ok(inner) => match &*inner {
                CacheInner::Lru(cache) => cache.entries.len(),
                CacheInner::Arc(cache) => cache.len(),
            },
            Err(_) => 0,
        }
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

/// Pseudo-record types whose TTL field carries protocol values, not a lifetime.
const PSEUDO_RECORD_TYPES: [u16; 3] = [41, 249, 250];

/// Bound every cached record TTL by the remaining entry lifetime.
///
/// The cache stores the upstream wire verbatim, so replaying it on a hit would
/// advertise each record's original lifetime. Lower the answer, authority and
/// additional TTLs to at most `remaining` seconds without ever raising one,
/// keeping a zero TTL at zero. A record whose own lifetime is shorter than the
/// entry's keeps its independent deadline, derived from the lifetime the entry
/// was stored with and the deadline. Record lengths are unchanged, so every
/// name compression pointer, unknown record type and unrelated byte keeps its
/// cached offset. OPT, TKEY and TSIG fields stay untouched, and a wire that
/// does not walk cleanly is left exactly as cached.
pub(crate) fn bound_response_ttls(response: &mut [u8], remaining: u32) -> bool {
    // Recover the stored entry lifetime the same way the cache did: the
    // smallest answer/authority TTL, capped for the cache. Stored bytes keep
    // their original record TTLs, so this walk also validates the layout
    // before any TTL is written.
    let mut entry_ttl: Option<u32> = None;
    let mut zero_lifetime = false;
    if walk_records(response, |wire, ttl_offset, _, section| {
        if section > 1 {
            return;
        }
        let old = read_u32(wire, ttl_offset).unwrap_or(0);
        if old == 0 {
            zero_lifetime = true;
            return;
        }
        entry_ttl = Some(entry_ttl.map_or(old, |current| current.min(old)));
    })
    .is_none()
        || zero_lifetime
    {
        return false;
    }
    let Some(entry_ttl) = entry_ttl.map(|ttl| ttl.min(MAX_CACHE_TTL_SECS)) else {
        return false;
    };
    // The entry was stored entry_ttl seconds before its deadline, so whole
    // elapsed seconds round up here and can retire a shorter record early.
    let age = entry_ttl.saturating_sub(remaining);
    walk_records(response, |wire, ttl_offset, rtype, _| {
        if PSEUDO_RECORD_TYPES.contains(&rtype) {
            return;
        }
        let Some(slot) = wire.get_mut(ttl_offset..ttl_offset + 4) else {
            return;
        };
        let old = u32::from_be_bytes([slot[0], slot[1], slot[2], slot[3]]);
        let bounded = old.min(remaining).min(old.saturating_sub(age));
        if bounded != old {
            slot.copy_from_slice(&bounded.to_be_bytes());
        }
    });
    true
}

/// Visit `(wire, ttl_offset, record_type)` for every answer, authority and
/// additional record and its section (0 answer, 1 authority, 2 additional).
/// Returns `None` for a truncated or malformed wire.
fn walk_records(
    response: &mut [u8],
    mut visit: impl FnMut(&mut [u8], usize, u16, usize),
) -> Option<()> {
    let questions = read_u16(response, 4)?;
    let sections = [
        read_u16(response, 6)?,
        read_u16(response, 8)?,
        read_u16(response, 10)?,
    ];
    let mut offset = 12;
    for _ in 0..questions {
        offset = skip_name(response, offset)?;
        offset = offset.checked_add(4)?;
        if offset > response.len() {
            return None;
        }
    }
    for (section, count) in sections.into_iter().enumerate() {
        for _ in 0..count {
            offset = skip_name(response, offset)?;
            if offset + 10 > response.len() {
                return None;
            }
            let rtype = read_u16(response, offset)?;
            let rdlength = usize::from(read_u16(response, offset + 8)?);
            let ttl_offset = offset + 4;
            offset = offset.checked_add(10 + rdlength)?;
            if offset > response.len() {
                return None;
            }
            visit(&mut *response, ttl_offset, rtype, section);
        }
    }
    Some(())
}

fn read_u32(response: &[u8], offset: usize) -> Option<u32> {
    let quad = response.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([quad[0], quad[1], quad[2], quad[3]]))
}

fn read_u16(response: &[u8], offset: usize) -> Option<u16> {
    let pair = response.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([pair[0], pair[1]]))
}

fn skip_name(response: &[u8], mut offset: usize) -> Option<usize> {
    let mut labels = 0usize;
    loop {
        let length = *response.get(offset)?;
        match length & 0xc0 {
            0x00 => {
                if length == 0 {
                    return offset.checked_add(1);
                }
                labels += 1;
                if labels > 128 {
                    return None;
                }
                offset = offset.checked_add(1 + usize::from(length))?;
                if offset > response.len() {
                    return None;
                }
            }
            // Only a 0xc0 prefix is a compression pointer; its target is not
            // needed here. Other prefix bits mark malformed extended labels.
            0xc0 => return offset.checked_add(2).filter(|end| *end <= response.len()),
            _ => return None,
        }
    }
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

    fn cache(algorithm: CacheAlgorithm, capacity: usize) -> ResponseCache {
        ResponseCache::new(capacity, algorithm)
    }

    #[test]
    fn caches_until_ttl_expires() {
        for algorithm in [CacheAlgorithm::Lru, CacheAlgorithm::Arc] {
            let cache = cache(algorithm, 8);
            let now = Instant::now();
            cache.insert_at(key(1), &response(60), now - Duration::from_secs(59));
            let (_, expires) = cache.get(&key(1)).expect("live cached response");
            assert_eq!(expires, now + Duration::from_secs(1), "{algorithm:?}");
            cache.insert_at(key(2), &response(60), now - Duration::from_secs(61));
            assert!(cache.get(&key(2)).is_none(), "{algorithm:?}");
        }
    }

    #[test]
    fn zero_ttl_is_not_cached() {
        for algorithm in [CacheAlgorithm::Lru, CacheAlgorithm::Arc] {
            let cache = cache(algorithm, 8);
            cache.insert_at(key(1), &response(0), Instant::now());
            assert_eq!(cache.len(), 0, "{algorithm:?}");
            assert!(cache.get(&key(1)).is_none(), "{algorithm:?}");
        }
    }

    #[test]
    fn different_upstream_lists_do_not_share_entries() {
        for algorithm in [CacheAlgorithm::Lru, CacheAlgorithm::Arc] {
            let cache = cache(algorithm, 8);
            cache.insert_at(key(1), &response(60), Instant::now());
            assert!(cache.get(&key(1)).is_some(), "{algorithm:?}");
            assert!(cache.get(&key(2)).is_none(), "{algorithm:?}");
        }
    }

    #[test]
    fn capacity_is_enforced() {
        for algorithm in [CacheAlgorithm::Lru, CacheAlgorithm::Arc] {
            let cache = cache(algorithm, 2);
            for set_id in 1..=3 {
                cache.insert_at(key(set_id), &response(60), Instant::now());
            }
            assert_eq!(cache.len(), 2, "{algorithm:?}");
            assert!(cache.get(&key(1)).is_none(), "{algorithm:?}");
            assert!(cache.get(&key(2)).is_some(), "{algorithm:?}");
            assert!(cache.get(&key(3)).is_some(), "{algorithm:?}");
        }
    }

    #[test]
    fn lru_refreshes_recency_on_hit() {
        let cache = cache(CacheAlgorithm::Lru, 2);
        let now = Instant::now();
        cache.insert_at(key(1), &response(60), now);
        cache.insert_at(key(2), &response(60), now);
        assert!(cache.get(&key(1)).is_some());
        cache.insert_at(key(3), &response(60), now);
        assert!(cache.get(&key(2)).is_none());
        assert!(cache.get(&key(1)).is_some());
        assert!(cache.get(&key(3)).is_some());
    }

    #[test]
    fn arc_promotes_a_repeated_entry_to_the_frequent_list() {
        let now = Instant::now();
        let expires = now + Duration::from_secs(60);
        let mut cache = ArcCache::new(4);
        cache.insert(key(1), &response(60), expires, now);
        assert_eq!(cache.t1.len(), 1);
        assert!(cache.get(&key(1), now).is_some());
        assert!(cache.t1.is_empty());
        assert_eq!(cache.t2.len(), 1);
        assert!(cache.t2.contains_key(&key(1)));
    }

    #[test]
    fn arc_ghost_hits_adapt_the_target_and_promote_to_t2() {
        let now = Instant::now();
        let expires = now + Duration::from_secs(60);
        let mut cache = ArcCache::new(2);
        cache.insert(key(1), &response(60), expires, now);
        assert!(cache.get(&key(1), now).is_some());
        cache.insert(key(2), &response(60), expires, now);
        cache.insert(key(3), &response(60), expires, now);
        assert_eq!(cache.b1.len(), 1);
        assert_eq!(cache.target_t1, 0);

        // Re-requesting a key evicted from T1 adapts toward recency.
        cache.insert(key(2), &response(60), expires, now);
        assert_eq!(cache.target_t1, 1);
        assert!(cache.b1.is_empty());
        assert!(cache.t2.contains_key(&key(2)));

        // Re-requesting a key evicted from T2 adapts back toward frequency.
        cache.insert(key(1), &response(60), expires, now);
        assert_eq!(cache.target_t1, 0);
        assert!(cache.b2.is_empty());
        assert!(cache.t2.contains_key(&key(1)));
    }

    #[test]
    fn arc_bounds_hold_across_ghost_churn() {
        let now = Instant::now();
        let expires = now + Duration::from_secs(60);
        let mut cache = ArcCache::new(4);
        for round in 0..20u64 {
            for value in 0..12u64 {
                let id = if round % 2 == 0 { value } else { value % 6 };
                let key = key(id);
                if cache.get(&key, now).is_none() {
                    cache.insert(key, &response(60), expires, now);
                }
                assert!(cache.len() <= 4);
                assert!(cache.t1.len() + cache.b1.len() <= 4);
                assert!(cache.t2.len() + cache.b2.len() <= 4);
            }
        }
    }

    #[test]
    fn arc_expired_entries_are_dropped_without_ghosts() {
        let now = Instant::now();
        let past = now - Duration::from_secs(1);
        let mut cache = ArcCache::new(4);
        cache.insert(key(1), &response(60), past, now);
        assert!(cache.get(&key(1), now).is_none());
        assert!(cache.t1.is_empty() && cache.t2.is_empty());
        assert!(cache.b1.is_empty() && cache.b2.is_empty());
    }

    #[test]
    fn arc_expired_entries_are_not_promoted_to_ghosts() {
        let now = Instant::now();
        let past = now - Duration::from_secs(1);
        let mut cache = ArcCache::new(4);
        cache.insert(key(1), &response(60), past, now);
        cache.replace(false, now);
        assert!(cache.t1.is_empty());
        assert!(cache.b1.is_empty());
    }

    #[test]
    fn lru_hits_keep_recency_in_sync() {
        let now = Instant::now();
        let expires = now + Duration::from_secs(60);
        let mut cache = LruCache::new(2);
        cache.insert(key(1), &response(60), expires);
        cache.insert(key(2), &response(60), expires);
        assert!(cache.get(&key(1), now).is_some());
        assert!(cache.get(&key(1), now).is_some());
        assert_eq!(cache.order.keys.len(), cache.entries.len());
        assert_eq!(cache.entries.len(), 2);
        assert!(cache.order.keys.values().any(|cached| cached == &key(1)));
    }

    #[test]
    fn arc_hits_keep_recency_in_sync() {
        let now = Instant::now();
        let expires = now + Duration::from_secs(60);
        let mut cache = ArcCache::new(4);
        cache.insert(key(1), &response(60), expires, now);
        cache.insert(key(2), &response(60), expires, now);
        assert!(cache.get(&key(1), now).is_some());
        assert!(cache.get(&key(1), now).is_some());
        assert_eq!(cache.t1_order.keys.len(), cache.t1.len());
        assert_eq!(cache.t2_order.keys.len(), cache.t2.len());
        assert_eq!(cache.t1.len(), 1);
        assert!(cache.t1.contains_key(&key(2)));
        assert_eq!(cache.t2.len(), 1);
        assert!(cache.t2.contains_key(&key(1)));
        assert!(cache.t2_order.keys.values().any(|cached| cached == &key(1)));
    }

    #[test]
    fn expired_hits_drop_entries_and_recency() {
        let now = Instant::now();
        let past = now - Duration::from_secs(1);

        let mut lru = LruCache::new(4);
        lru.insert(key(1), &response(60), past);
        assert!(lru.get(&key(1), now).is_none());
        assert!(lru.entries.is_empty());
        assert!(lru.order.keys.is_empty());

        let mut arc = ArcCache::new(4);
        arc.insert(key(1), &response(60), past, now);
        assert!(arc.get(&key(1), now).is_none());
        assert!(arc.t1.is_empty() && arc.t2.is_empty());
        assert!(arc.t1_order.keys.is_empty() && arc.t2_order.keys.is_empty());
    }

    #[test]
    fn hits_without_recency_entries_do_not_panic() {
        let now = Instant::now();
        let expires = now + Duration::from_secs(60);

        let mut lru = LruCache::new(4);
        lru.insert(key(1), &response(60), expires);
        lru.order.keys.clear();
        assert!(lru.get(&key(1), now).is_some());
        assert_eq!(lru.order.keys.len(), lru.entries.len());
        assert!(lru.order.keys.values().any(|cached| cached == &key(1)));

        let mut arc = ArcCache::new(4);
        arc.insert(key(1), &response(60), expires, now);
        arc.t1_order.keys.clear();
        assert!(arc.get(&key(1), now).is_some());
        assert!(arc.t1_order.keys.is_empty());
        assert_eq!(arc.t2_order.keys.len(), arc.t2.len());
        assert!(arc.t2_order.keys.values().any(|cached| cached == &key(1)));
    }
}
