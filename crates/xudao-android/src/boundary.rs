use std::os::fd::{OwnedFd, RawFd};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::DescriptorError;
use crate::descriptor::duplicate_cloexec;

pub(super) fn catch_status(fallback: i32, operation: impl FnOnce() -> i32) -> i32 {
    catch_unwind(AssertUnwindSafe(operation)).unwrap_or(fallback)
}

pub(super) struct DescriptorSlot(Mutex<Option<OwnedFd>>);

impl DescriptorSlot {
    pub(super) const fn new() -> Self {
        Self(Mutex::new(None))
    }

    fn lock(&self) -> MutexGuard<'_, Option<OwnedFd>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn acquire(&self, raw: RawFd) -> Result<(), DescriptorError> {
        let mut slot = self.lock();
        if slot.is_some() {
            return Err(DescriptorError::AlreadyAcquired);
        }
        *slot = Some(duplicate_cloexec(raw)?);
        Ok(())
    }

    pub(super) fn release(&self) {
        *self.lock() = None;
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;
    use std::sync::Barrier;
    use std::thread;

    use rustix::fs::fcntl_getfl;
    use rustix::io::{Errno, FdFlags, fcntl_getfd, fcntl_setfd, read, write};
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

    use super::*;

    fn packet_pair() -> (OwnedFd, OwnedFd) {
        socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )
        .unwrap()
    }

    #[test]
    fn invalid_integers_leave_slot_available_for_acquisition() {
        let slot = DescriptorSlot::new();
        for raw in [-1, i32::MAX] {
            let error = slot.acquire(raw).unwrap_err();
            assert_eq!(error.code(), 1);
            assert_eq!(error.to_string(), "Invalid file descriptor");
        }
        let (original, _peer) = packet_pair();
        slot.acquire(original.as_raw_fd()).unwrap();
    }

    #[test]
    fn release_is_idempotent_and_restart_preserves_callers_fd() {
        let slot = DescriptorSlot::new();
        let (original, peer) = packet_pair();
        fcntl_setfd(&original, FdFlags::empty()).unwrap();
        let status = fcntl_getfl(&original).unwrap();
        slot.release();
        slot.acquire(original.as_raw_fd()).unwrap();
        {
            let held = slot.lock();
            let duplicate = held.as_ref().unwrap();
            assert_ne!(duplicate.as_raw_fd(), original.as_raw_fd());
            assert!(fcntl_getfd(duplicate).unwrap().contains(FdFlags::CLOEXEC));
            assert_eq!(fcntl_getfl(duplicate).unwrap(), status);
        }
        assert!(fcntl_getfd(&original).unwrap().is_empty());
        assert_eq!(fcntl_getfl(&original).unwrap(), status);
        assert_eq!(slot.acquire(original.as_raw_fd()).unwrap_err().code(), 3);
        slot.release();
        slot.release();
        write(&original, b"ip").unwrap();
        let mut packet = [0; 2];
        assert_eq!(read(&peer, &mut packet).unwrap(), 2);
        assert_eq!(&packet, b"ip");
        slot.acquire(original.as_raw_fd()).unwrap();
        drop(original);
        assert_eq!(read(&peer, &mut packet), Err(Errno::AGAIN));
        slot.release();
        assert_eq!(read(&peer, &mut packet).unwrap(), 0);
    }

    #[test]
    fn racing_acquisitions_retain_only_the_winners_fd() {
        const CONTENDERS: usize = 8;
        let slot = &DescriptorSlot::new();
        let start = &Barrier::new(CONTENDERS);
        let results = thread::scope(|scope| {
            let mut workers = Vec::new();
            for _ in 0..CONTENDERS {
                let (original, peer) = packet_pair();
                workers.push(scope.spawn(move || {
                    start.wait();
                    (slot.acquire(original.as_raw_fd()), peer)
                }));
            }
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(
            results.iter().filter(|(result, _)| result.is_ok()).count(),
            1
        );
        for (result, peer) in &results {
            match result {
                Ok(()) => assert_eq!(read(peer, &mut [0; 1]), Err(Errno::AGAIN)),
                Err(error) => {
                    assert_eq!(error.code(), 3);
                    assert_eq!(read(peer, &mut [0; 1]).unwrap(), 0);
                }
            }
        }
        slot.release();
        for (_, peer) in results {
            assert_eq!(read(&peer, &mut [0; 1]).unwrap(), 0);
        }
    }

    #[test]
    fn panic_uses_the_callers_abi_failure_value() {
        for fallback in [-1, 9] {
            assert_eq!(catch_status(fallback, || panic!("test panic")), fallback);
        }
        assert_eq!(catch_status(-1, || 0x00010006), 0x00010006);
    }
}
