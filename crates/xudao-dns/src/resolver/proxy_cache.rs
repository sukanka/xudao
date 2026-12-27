use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RecordType};
use tokio::sync::watch;
use tokio::time::Instant as TokioInstant;

use super::answer_address;

/// Bound the dedicated proxy-server cache independently of the ordinary DNS
/// response cache. A full cache evicts its oldest entry; it never refuses a new
/// name because an earlier entry has a long remaining lifetime.
pub(super) const MAX_PROXY_CACHE_ENTRIES: usize = 256;
/// Caching a response with more addresses is pointless for a proxy endpoint and
/// must not truncate the actual answer returned to the caller.
pub(super) const MAX_PROXY_CACHE_ADDRESSES: usize = 16;
/// A short outage should keep a healthy named proxy usable, without extending
/// the authoritative TTL. An upstream TTL above this is capped, never raised.
pub(super) const MAX_PROXY_CACHE_TTL_SECS: u32 = 60;
/// The first registration owns one absolute window; later waiters never reset
/// it. It bounds a stalled first lookup without extending the caller's own
/// resolution budget.
pub(super) const MAX_SHARE_WAIT: Duration = Duration::from_millis(250);
/// Bound the number of waiters accumulated for one key. Further callers start
/// independently instead of building an unbounded queue.
pub(super) const MAX_SHARED_WAITERS: u32 = 32;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct ProxyCacheKey {
    name: Name,
    qtype: u16,
    set_id: u64,
}

impl ProxyCacheKey {
    pub(super) fn new(mut name: Name, qtype: RecordType, set_id: u64) -> Self {
        // Hickory's Name equality and hashing already handle ASCII case and
        // label boundaries. Keep the parsed labels instead of formatting them
        // through a display form that can fold escaped and unescaped dots.
        name.set_fqdn(true);
        Self {
            name,
            qtype: u16::from(qtype),
            set_id,
        }
    }
}

struct Entry {
    addresses: Vec<IpAddr>,
    expires: Instant,
    seq: u64,
}

#[derive(Default)]
struct State {
    entries: HashMap<ProxyCacheKey, Entry>,
    order: BTreeMap<u64, ProxyCacheKey>,
    next_seq: u64,
    inflight: HashMap<ProxyCacheKey, Arc<InFlight>>,
}

impl State {
    fn has_fresh(&mut self, key: &ProxyCacheKey, now: Instant) -> bool {
        let Some(entry) = self.entries.get(key) else {
            return false;
        };
        if entry.expires <= now {
            let seq = entry.seq;
            self.entries.remove(key);
            self.order.remove(&seq);
            return false;
        }
        true
    }

    fn get_fresh(&mut self, key: &ProxyCacheKey, now: Instant) -> Option<Vec<IpAddr>> {
        if !self.has_fresh(key, now) {
            return None;
        }
        self.entries.get(key).map(|entry| entry.addresses.clone())
    }

    fn store(
        &mut self,
        capacity: usize,
        key: ProxyCacheKey,
        addresses: &[IpAddr],
        expires: Instant,
    ) {
        if expires <= Instant::now() {
            return;
        }
        if let Some(old) = self.entries.remove(&key) {
            self.order.remove(&old.seq);
        }
        while self.entries.len() >= capacity {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.order.insert(seq, key.clone());
        self.entries.insert(
            key,
            Entry {
                addresses: addresses.to_vec(),
                expires,
                seq,
            },
        );
    }
}

struct InFlight {
    key: ProxyCacheKey,
    deadline: TokioInstant,
    notify: watch::Sender<bool>,
    waiters: AtomicU32,
}

pub(super) enum Begin<'a> {
    Hit(Vec<IpAddr>),
    Wait {
        receiver: watch::Receiver<bool>,
        deadline: TokioInstant,
    },
    Owner(Owner<'a>),
    Bypass,
}

/// RAII leader registration. Dropping without completing wakes all waiters;
/// completing writes the positive cache before waking them.
pub(super) struct Owner<'a> {
    cache: &'a ProxyCache,
    lease: Arc<InFlight>,
    done: bool,
}

impl Owner<'_> {
    pub(super) fn complete(mut self, addresses: &[IpAddr], expires: Instant) {
        let notify = {
            let mut state = self
                .cache
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let current = state
                .inflight
                .get(&self.lease.key)
                .is_some_and(|current| Arc::ptr_eq(current, &self.lease));
            // A flushed or superseded owner is no longer current and must
            // never publish its late answer or retire the replacement lease.
            if current {
                if !state.has_fresh(&self.lease.key, Instant::now()) {
                    state.store(
                        self.cache.capacity,
                        self.lease.key.clone(),
                        addresses,
                        expires,
                    );
                }
                state.inflight.remove(&self.lease.key);
            }
            self.lease.notify.clone()
        };
        self.done = true;
        // Wake this lease's waiters even if it was already removed by a
        // flush or superseded; pointer identity above protects newer state.
        let _ = notify.send(true);
    }
}

impl Drop for Owner<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.cache.finish(&self.lease);
        }
    }
}

/// Positive-only cache for the dedicated proxy-server resolution path.
///
/// It is deliberately not a second response cache: it stores validated address
/// lists for one `(question, qtype, nameserver set)` only, preserves answer
/// order, expires on the original TTL, and is cleared by the ordinary cache
/// flush. Construction from a new resolver starts empty.
pub(super) struct ProxyCache {
    capacity: usize,
    state: Mutex<State>,
}

impl ProxyCache {
    pub(super) fn new(cache_size: usize) -> Self {
        Self {
            capacity: cache_size.min(MAX_PROXY_CACHE_ENTRIES),
            state: Mutex::default(),
        }
    }

    pub(super) fn enabled(&self) -> bool {
        self.capacity > 0
    }

    /// Look up a fresh answer and, on a miss, atomically either join the first
    /// clear-lookup registration or become its owner. The watcher is created
    /// while the state lock is still held, so completion cannot race a waiter
    /// that has not subscribed yet. The lock is never held across an await.
    pub(super) fn begin(&self, key: ProxyCacheKey) -> Begin<'_> {
        if !self.enabled() {
            return Begin::Bypass;
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(addresses) = state.get_fresh(&key, Instant::now()) {
            return Begin::Hit(addresses);
        }
        if let Some(lease) = state.inflight.get(&key) {
            let deadline = lease.deadline;
            if TokioInstant::now() < deadline {
                if lease.waiters.load(Ordering::Relaxed) < MAX_SHARED_WAITERS {
                    lease.waiters.fetch_add(1, Ordering::Relaxed);
                    return Begin::Wait {
                        receiver: lease.notify.subscribe(),
                        deadline,
                    };
                }
                return Begin::Bypass;
            }
            // A live registration whose window or waiter budget is exhausted
            // must not reopen a second window. Only its own completion or
            // cancellation can free the key.
            return Begin::Bypass;
        }
        if state.inflight.len() >= self.capacity {
            return Begin::Bypass;
        }
        let (notify, _) = watch::channel(false);
        let lease = Arc::new(InFlight {
            key: key.clone(),
            deadline: TokioInstant::now() + MAX_SHARE_WAIT,
            notify,
            waiters: AtomicU32::new(0),
        });
        state.inflight.insert(key, Arc::clone(&lease));
        Begin::Owner(Owner {
            cache: self,
            lease,
            done: false,
        })
    }

    fn finish(&self, lease: &Arc<InFlight>) {
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state
                .inflight
                .get(&lease.key)
                .is_some_and(|current| Arc::ptr_eq(current, lease))
            {
                state.inflight.remove(&lease.key);
            }
        }
        // Send even if a newer lease replaced this one, so this lease's
        // waiters cannot be stranded; pointer identity above protects the
        // newer registration.
        let _ = lease.notify.send(true);
    }

    pub(super) fn get(&self, key: &ProxyCacheKey) -> Option<Vec<IpAddr>> {
        if !self.enabled() {
            return None;
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.get_fresh(key, Instant::now())
    }

    /// Publish an independent answer. A fresh entry for the same key always
    /// wins; the caller still returns its own upstream answer.
    pub(super) fn publish(&self, key: ProxyCacheKey, addresses: &[IpAddr], expires: Instant) {
        if !self.enabled() || addresses.is_empty() {
            return;
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.has_fresh(&key, Instant::now()) {
            return;
        }
        state.store(self.capacity, key, addresses, expires);
    }

    pub(super) fn clear(&self) {
        let leases = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.entries.clear();
            state.order.clear();
            state.next_seq = 0;
            std::mem::take(&mut state.inflight)
        };
        for lease in leases.into_values() {
            let _ = lease.notify.send(true);
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .len()
    }
}

/// Validate one complete ordinary positive answer for the proxy-server path
/// and return its cache lifetime in seconds.
///
/// The caller has already extracted `addresses` once. Equal answer and address
/// counts prove the extraction did not skip another record type. Every answer
/// must still belong to one IN-class owner matching the echoed single question.
/// CNAME, mixed, malformed, truncated, negative and zero-TTL answers are not
/// cacheable. The shortest answer TTL is capped at [`MAX_PROXY_CACHE_TTL_SECS`];
/// entries never refresh or go stale.
pub(super) fn cacheable_ttl(
    request: &Message,
    response: &Message,
    addresses: &[IpAddr],
) -> Option<u32> {
    if request.metadata.message_type != MessageType::Query
        || request.metadata.op_code != OpCode::Query
    {
        return None;
    }
    let [query] = request.queries.as_slice() else {
        return None;
    };
    if query.query_class != DNSClass::IN
        || !matches!(query.query_type, RecordType::A | RecordType::AAAA)
    {
        return None;
    }
    if response.metadata.id != request.metadata.id
        || response.metadata.message_type != MessageType::Response
        || response.metadata.op_code != OpCode::Query
        || response.metadata.truncation
        || response.metadata.response_code != ResponseCode::NoError
    {
        return None;
    }
    let [echo] = response.queries.as_slice() else {
        return None;
    };
    if echo.query_class != DNSClass::IN
        || echo.query_type != query.query_type
        || !echo.name().eq_ignore_root(query.name())
    {
        return None;
    }
    if response.answers.is_empty()
        || response.answers.len() > MAX_PROXY_CACHE_ADDRESSES
        || addresses.len() != response.answers.len()
    {
        return None;
    }
    let mut ttl = u32::MAX;
    for record in &response.answers {
        if record.dns_class != DNSClass::IN
            || !record.name.eq_ignore_root(query.name())
            || record.ttl == 0
            // RFC 2181 section 8 treats a TTL with the high bit set as zero.
            // Hickory exposes the raw u32, so reject it instead of caching it
            // as the 60-second cap.
            || record.ttl > i32::MAX as u32
            || answer_address(record, query.query_type).is_none()
        {
            return None;
        }
        ttl = ttl.min(record.ttl);
    }
    Some(ttl.min(MAX_PROXY_CACHE_TTL_SECS))
}

#[cfg(test)]
mod tests;
