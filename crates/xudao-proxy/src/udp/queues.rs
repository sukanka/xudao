use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

// Bound the number of queued allocations even for tiny or empty datagrams.
const MIN_CHARGE: usize = 64;

/// Byte budgets and drop counters shared by all flows of a running relay.
#[derive(Debug)]
pub struct UdpQueues {
    ingress: Arc<Budget>,
    replies: Arc<Budget>,
    flow_drops: AtomicU64,
    ingress_slot_drops: AtomicU64,
    writer_slot_drops: AtomicU64,
}

/// Live reservations and cumulative drops, sampled independently across flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpQueueSnapshot {
    pub ingress: UdpBudgetSnapshot,
    pub replies: UdpBudgetSnapshot,
    pub flow_drops: u64,
    pub ingress_slot_drops: u64,
    pub writer_slot_drops: u64,
}

/// Occupancy includes pending sends and transfers between queues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpBudgetSnapshot {
    pub limit_bytes: usize,
    pub charged_bytes: usize,
    pub peak_bytes: usize,
    pub byte_drops: u64,
}

impl Default for UdpQueues {
    fn default() -> Self {
        Self::new(32 * 1024 * 1024, 16 * 1024 * 1024)
    }
}

impl UdpQueues {
    pub fn new(ingress_limit: usize, reply_limit: usize) -> Self {
        Self {
            ingress: Arc::new(Budget::new(ingress_limit)),
            replies: Arc::new(Budget::new(reply_limit)),
            flow_drops: AtomicU64::new(0),
            ingress_slot_drops: AtomicU64::new(0),
            writer_slot_drops: AtomicU64::new(0),
        }
    }

    /// Reserve at least 64 bytes before copying into exact-sized storage.
    pub fn try_ingress(&self, payload: &[u8]) -> Option<Queued<Box<[u8]>>> {
        let charge = self.ingress.try_charge(payload.len())?;
        Some(Queued {
            payload: Box::from(payload),
            _charge: charge,
        })
    }

    /// Take ownership of the entire reply allocation, including spare capacity.
    pub fn try_reply(&self, payload: Vec<u8>) -> Option<Queued<Vec<u8>>> {
        let charge = self.replies.try_charge(payload.capacity())?;
        Some(Queued {
            payload,
            _charge: charge,
        })
    }

    pub fn record_flow_drop(&self) {
        self.flow_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_ingress_slot_drop(&self) {
        self.ingress_slot_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_writer_slot_drop(&self) {
        self.writer_slot_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> UdpQueueSnapshot {
        UdpQueueSnapshot {
            ingress: self.ingress.snapshot(),
            replies: self.replies.snapshot(),
            flow_drops: self.flow_drops.load(Ordering::Relaxed),
            ingress_slot_drops: self.ingress_slot_drops.load(Ordering::Relaxed),
            writer_slot_drops: self.writer_slot_drops.load(Ordering::Relaxed),
        }
    }
}

/// A datagram and its unique reservation. Move both together between queues.
#[derive(Debug)]
pub struct Queued<T> {
    payload: T,
    _charge: Charge,
}

impl<T> Queued<T> {
    /// Release the reservation on dequeue, before processing the payload.
    pub fn into_inner(self) -> T {
        self.payload
    }
}

#[derive(Debug)]
struct Charge {
    budget: Arc<Budget>,
    bytes: usize,
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.budget.charged.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

#[derive(Debug)]
struct Budget {
    limit: usize,
    charged: AtomicUsize,
    peak: AtomicUsize,
    byte_drops: AtomicU64,
}

impl Budget {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            charged: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            byte_drops: AtomicU64::new(0),
        }
    }

    fn try_charge(self: &Arc<Self>, size: usize) -> Option<Charge> {
        let bytes = size.max(MIN_CHARGE);
        // The channel publishes the payload. Only the byte total needs atomicity.
        let mut used = self.charged.load(Ordering::Relaxed);
        while let Some(next) = used.checked_add(bytes).filter(|&n| n <= self.limit) {
            match self.charged.compare_exchange_weak(
                used,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    if next > self.peak.load(Ordering::Relaxed) {
                        self.peak.fetch_max(next, Ordering::Relaxed);
                    }
                    return Some(Charge {
                        budget: Arc::clone(self),
                        bytes,
                    });
                }
                Err(current) => used = current,
            }
        }
        self.byte_drops.fetch_add(1, Ordering::Relaxed);
        None
    }

    fn snapshot(&self) -> UdpBudgetSnapshot {
        UdpBudgetSnapshot {
            limit_bytes: self.limit,
            charged_bytes: self.charged.load(Ordering::Relaxed),
            peak_bytes: self.peak.load(Ordering::Relaxed),
            byte_drops: self.byte_drops.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;

    use super::*;

    #[test]
    fn defaults_and_drop_reasons_are_independent() {
        let queues = UdpQueues::default();
        queues.record_flow_drop();
        queues.record_ingress_slot_drop();
        queues.record_ingress_slot_drop();
        for _ in 0..3 {
            queues.record_writer_slot_drop();
        }
        let snapshot = queues.snapshot();
        assert_eq!(snapshot.ingress.limit_bytes, 32 * 1024 * 1024);
        assert_eq!(snapshot.replies.limit_bytes, 16 * 1024 * 1024);
        assert_eq!(snapshot.ingress.byte_drops, 0);
        assert_eq!(snapshot.replies.byte_drops, 0);
        assert_eq!(snapshot.flow_drops, 1);
        assert_eq!(snapshot.ingress_slot_drops, 2);
        assert_eq!(snapshot.writer_slot_drops, 3);
    }

    #[test]
    fn exact_fit_and_one_byte_over_preserve_independent_reservations() {
        let queues = UdpQueues::new(129, 96);
        let empty = queues.try_ingress(&[]).expect("minimum charge");
        assert!(queues.try_ingress(&[0; 66]).is_none());
        let packet = queues.try_ingress(&[1; 65]).expect("exact fit");
        assert!(queues.try_ingress(&[]).is_none());

        assert!(queues.try_reply(Vec::with_capacity(97)).is_none());
        let mut reply = Vec::with_capacity(96);
        reply.push(42);
        let ptr = reply.as_ptr();
        let reply = queues.try_reply(reply).expect("independent reply budget");
        assert_eq!(queues.snapshot().replies.charged_bytes, 96);
        let payload = reply.into_inner();
        assert_eq!(payload.as_ptr(), ptr);
        assert_eq!(payload, [42]);
        assert_eq!(queues.snapshot().replies.charged_bytes, 0);
        let empty_reply = queues.try_reply(Vec::new()).expect("reused reply budget");
        assert_eq!(queues.snapshot().replies.charged_bytes, 64);

        assert_eq!(queues.snapshot().ingress.charged_bytes, 129);
        let payload = packet.into_inner();
        assert_eq!(&*payload, &[1; 65]);
        assert_eq!(queues.snapshot().ingress.charged_bytes, 64);
        let replacement = queues.try_ingress(&[2; 65]).expect("reused ingress budget");
        drop((empty, replacement, empty_reply));
        let snapshot = queues.snapshot();
        assert_eq!(snapshot.ingress.charged_bytes, 0);
        assert_eq!(snapshot.ingress.peak_bytes, 129);
        assert_eq!(snapshot.ingress.byte_drops, 2);
        assert_eq!(snapshot.replies.charged_bytes, 0);
        assert_eq!(snapshot.replies.peak_bytes, 96);
        assert_eq!(snapshot.replies.byte_drops, 1);
    }

    #[test]
    fn overflow_rejects_without_wrapping_or_losing_the_live_charge() {
        let budget = Arc::new(Budget::new(usize::MAX));
        let huge = budget.try_charge(usize::MAX - 63).expect("fits");
        assert!(budget.try_charge(0).is_none());
        assert_eq!(budget.snapshot().charged_bytes, usize::MAX - 63);
        assert_eq!(budget.snapshot().byte_drops, 1);
        drop(huge);
        assert_eq!(budget.snapshot().charged_bytes, 0);
    }

    #[test]
    fn concurrent_flows_share_one_ceiling() {
        let queues = UdpQueues::new(3 * 64, 0);
        let start = Barrier::new(8);
        let admitted = std::thread::scope(|scope| {
            let flows: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        queues.try_ingress(b"flow")
                    })
                })
                .collect();
            flows
                .into_iter()
                .filter_map(|flow| flow.join().expect("flow"))
                .collect::<Vec<_>>()
        });
        assert_eq!(admitted.len(), 3);
        let snapshot = queues.snapshot().ingress;
        assert_eq!(snapshot.charged_bytes, 3 * 64);
        assert_eq!(snapshot.peak_bytes, 3 * 64);
        assert_eq!(snapshot.byte_drops, 5);
        drop(admitted);
        assert_eq!(queues.snapshot().ingress.charged_bytes, 0);
    }
}
