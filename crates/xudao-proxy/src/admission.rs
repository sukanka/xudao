//! Shared TCP capacity and accept retry policy for daemon listeners.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// One running daemon shares this budget across TCP listeners and rule reloads.
#[derive(Debug)]
pub struct TcpAdmission {
    limit: usize,
    permits: Arc<Semaphore>,
    accepted: AtomicU64,
    rejected: AtomicU64,
    handshake_timeouts: AtomicU64,
    emfile: AtomicU64,
    enfile: AtomicU64,
}

/// Live capacity and cumulative counters sampled independently across listeners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpAdmissionSnapshot {
    pub limit: usize,
    pub active: usize,
    pub accepted: u64,
    pub rejected: u64,
    pub handshake_timeouts: u64,
    pub emfile: u64,
    pub enfile: u64,
}

impl TcpAdmission {
    /// Use the daemon's effective limit, capped at Tokio's semaphore capacity.
    pub fn new(limit: usize) -> Self {
        let limit = limit.min(Semaphore::MAX_PERMITS);
        Self {
            limit,
            permits: Arc::new(Semaphore::new(limit)),
            accepted: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            handshake_timeouts: AtomicU64::new(0),
            emfile: AtomicU64::new(0),
            enfile: AtomicU64::new(0),
        }
    }

    /// Try once before spawning. Keep the permit until the connection ends.
    pub fn try_acquire(self: &Arc<Self>) -> Option<OwnedSemaphorePermit> {
        let permit = Arc::clone(&self.permits).try_acquire_owned().ok();
        if permit.is_some() {
            self.accepted.fetch_add(1, Ordering::Relaxed);
        } else {
            self.rejected.fetch_add(1, Ordering::Relaxed);
        }
        permit
    }

    /// Track descriptor exhaustion separately from sockets rejected at capacity.
    pub fn record_accept_error(&self, error: &io::Error) {
        match error.raw_os_error() {
            Some(libc::EMFILE) => self.emfile.fetch_add(1, Ordering::Relaxed),
            Some(libc::ENFILE) => self.enfile.fetch_add(1, Ordering::Relaxed),
            _ => return,
        };
    }

    pub(crate) fn record_handshake_timeout(&self) {
        self.handshake_timeouts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> TcpAdmissionSnapshot {
        TcpAdmissionSnapshot {
            limit: self.limit,
            active: self.limit - self.permits.available_permits(),
            accepted: self.accepted.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            handshake_timeouts: self.handshake_timeouts.load(Ordering::Relaxed),
            emfile: self.emfile.load(Ordering::Relaxed),
            enfile: self.enfile.load(Ordering::Relaxed),
        }
    }
}

const RETRY_DELAY: Duration = Duration::from_millis(100);
const MAX_DELAY: Duration = Duration::from_secs(1);

/// Per-listener retry delay for consecutive descriptor exhaustion errors.
#[derive(Debug)]
pub struct AcceptBackoff {
    next: Duration,
}

impl Default for AcceptBackoff {
    fn default() -> Self {
        Self { next: RETRY_DELAY }
    }
}

impl AcceptBackoff {
    /// Return the delay for this failure. The listener owns the cancellable sleep.
    pub fn delay(&mut self, error: &io::Error) -> Duration {
        if !matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
            self.reset();
            return RETRY_DELAY;
        }
        let delay = self.next;
        self.next = (delay * 2).min(MAX_DELAY);
        delay
    }

    /// Reset after a successful accept, even if the socket is over capacity.
    pub fn reset(&mut self) {
        self.next = RETRY_DELAY;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_capacity_counts_only_successful_acquisitions_as_accepted() {
        let admission = Arc::new(TcpAdmission::new(2));
        let other = Arc::clone(&admission);
        let first = admission.try_acquire().expect("first socket");
        let second = other.try_acquire().expect("second socket");
        assert!(admission.try_acquire().is_none());
        assert!(other.try_acquire().is_none());
        assert_eq!(admission.snapshot().active, 2);
        drop(first);
        let third = other.try_acquire().expect("reused slot");
        drop((second, third));
        assert_eq!(
            admission.snapshot(),
            TcpAdmissionSnapshot {
                limit: 2,
                active: 0,
                accepted: 3,
                rejected: 2,
                handshake_timeouts: 0,
                emfile: 0,
                enfile: 0,
            }
        );
    }

    #[tokio::test]
    async fn cancelling_the_permit_owner_restores_capacity() {
        let admission = Arc::new(TcpAdmission::new(1));
        let permit = admission.try_acquire().expect("admitted socket");
        let task = tokio::spawn(async move {
            let _permit = permit;
            std::future::pending::<()>().await;
        });
        assert_eq!(admission.snapshot().active, 1);
        task.abort();
        assert!(task.await.expect_err("aborted").is_cancelled());
        assert_eq!(admission.snapshot().active, 0);
        assert!(admission.try_acquire().is_some());
    }

    #[test]
    fn descriptor_errors_have_separate_counts_and_bounded_backoff() {
        let admission = TcpAdmission::new(1);
        let mut backoff = AcceptBackoff::default();
        let process = io::Error::from_raw_os_error(libc::EMFILE);
        let system = io::Error::from_raw_os_error(libc::ENFILE);
        let ordinary = io::Error::from(io::ErrorKind::ConnectionAborted);
        for (error, millis) in [
            (&process, 100),
            (&system, 200),
            (&system, 400),
            (&process, 800),
            (&system, 1000),
            (&system, 1000),
            (&ordinary, 100),
            (&process, 100),
        ] {
            admission.record_accept_error(error);
            assert_eq!(backoff.delay(error), Duration::from_millis(millis));
        }
        backoff.reset();
        assert_eq!(backoff.delay(&system), Duration::from_millis(100));
        let snapshot = admission.snapshot();
        assert_eq!((snapshot.emfile, snapshot.enfile), (3, 4));
        assert_eq!((snapshot.accepted, snapshot.rejected), (0, 0));
    }
}
