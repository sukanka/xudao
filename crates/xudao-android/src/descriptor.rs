use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::retry_on_intr;
use rustix::pipe::{PipeFlags, pipe_with};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DescriptorError {
    #[error("Invalid file descriptor")]
    InvalidFd,
    #[error("Descriptor already acquired")]
    AlreadyAcquired,
    #[error("Could not duplicate the packet descriptor")]
    Duplicate(#[source] io::Error),
    #[error("Could not create the stop pipe")]
    StopPipe(#[source] io::Error),
    #[error("Could not poll the packet descriptor")]
    Poll(#[source] io::Error),
    #[error("Packet descriptor reported an I/O error")]
    DeviceFault,
    #[error("Stop pipe reported an I/O error")]
    StopFault,
}

impl DescriptorError {
    /// Stable numeric code from ADR 0011, section 4.3.
    pub const fn code(&self) -> i32 {
        match self {
            Self::InvalidFd => 1,
            Self::AlreadyAcquired => 3,
            Self::Duplicate(_) | Self::Poll(_) | Self::DeviceFault => 5,
            Self::StopPipe(_) | Self::StopFault => 11,
        }
    }
}

pub(super) fn duplicate_cloexec(raw: RawFd) -> Result<OwnedFd, DescriptorError> {
    loop {
        // SAFETY: F_DUPFD_CLOEXEC takes an integer minimum fd as its variadic argument.
        // The kernel validates raw and creates the duplicate in a single operation.
        let duplicate = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 0) };
        if duplicate >= 0 {
            // SAFETY: successful fcntl returned a fresh descriptor owned by this call.
            return Ok(unsafe { OwnedFd::from_raw_fd(duplicate) });
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EBADF) => return Err(DescriptorError::InvalidFd),
            _ => return Err(DescriptorError::Duplicate(error)),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Readiness {
    /// A read may deliver a packet or EOF. Readiness is advisory.
    Readable,
    /// The peer hung up. Previously queued packets may still be available.
    Hangup,
    /// The stop handle was cancelled or dropped.
    Cancelled,
}

/// Sole writer of a stop-only self-pipe. Dropping it wakes current and future waits.
#[derive(Debug)]
pub struct StopHandle(OwnedFd);

impl StopHandle {
    pub fn cancel(self) {
        drop(self.0);
    }
}

/// Owns a close-on-exec duplicate and the read end of a stop pipe.
#[derive(Debug)]
pub struct FdTun {
    packet: OwnedFd,
    stop: OwnedFd,
}

impl FdTun {
    /// Borrows the caller's fd only for the atomic duplication. The caller and
    /// consumer must agree on a single reader and the shared file status flags.
    pub fn attach(packet: BorrowedFd<'_>) -> Result<(Self, StopHandle), DescriptorError> {
        Self::attach_raw(packet.as_raw_fd())
    }

    pub(crate) fn attach_raw(packet: RawFd) -> Result<(Self, StopHandle), DescriptorError> {
        let packet = duplicate_cloexec(packet)?;
        let (stop, writer) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK)
            .map_err(|err| DescriptorError::StopPipe(err.into()))?;
        Ok((Self { packet, stop }, StopHandle(writer)))
    }

    pub(crate) fn into_parts(self) -> (OwnedFd, OwnedFd) {
        (self.packet, self.stop)
    }

    /// Waits without reading or modifying the packet fd. Cancellation takes
    /// precedence if poll reports both stop and device events in the same call.
    pub fn wait_readable(&mut self) -> Result<Readiness, DescriptorError> {
        let Some(packet) = self.poll_packet(PollFlags::IN)? else {
            return Ok(Readiness::Cancelled);
        };
        if packet.intersects(PollFlags::ERR | PollFlags::NVAL) {
            Err(DescriptorError::DeviceFault)
        } else if packet.contains(PollFlags::HUP) {
            Ok(Readiness::Hangup)
        } else if packet.contains(PollFlags::IN) {
            Ok(Readiness::Readable)
        } else {
            Err(DescriptorError::DeviceFault)
        }
    }

    /// Polls the packet fd and returns `None` if stop takes precedence.
    pub(super) fn poll_packet(
        &self,
        interest: PollFlags,
    ) -> Result<Option<PollFlags>, DescriptorError> {
        let mut fds = [
            PollFd::new(&self.stop, PollFlags::IN),
            PollFd::new(&self.packet, interest),
        ];
        retry_on_intr(|| poll(&mut fds, None)).map_err(|err| DescriptorError::Poll(err.into()))?;
        let stop = fds[0].revents();
        if stop.contains(PollFlags::HUP) {
            return Ok(None);
        }
        if !stop.is_empty() {
            return Err(DescriptorError::StopFault);
        }
        Ok(Some(fds[1].revents()))
    }
}

impl AsFd for FdTun {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.packet.as_fd()
    }
}
