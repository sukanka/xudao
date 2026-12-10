use std::io;
use std::sync::Arc;

use rustix::event::PollFlags;
use rustix::fs::{OFlags, fcntl_getfl};
use rustix::io::{Errno, read, retry_on_intr, write};
use thiserror::Error;

use crate::{DescriptorError, FdTun};

/// Maximum configured MTU in bytes, including the IP header.
/// Allows a basic IPv6 header and the largest non-jumbo IPv6 payload.
pub const MAX_PACKET_MTU: usize = 40 + u16::MAX as usize;

#[derive(Debug, Error)]
pub enum PacketError {
    #[error("MTU {mtu} is outside the supported range 1..={MAX_PACKET_MTU}")]
    InvalidMtu { mtu: usize },
    #[error("Could not read packet descriptor status flags")]
    StatusFlags(#[source] io::Error),
    #[error("Packet I/O requires a nonblocking descriptor")]
    BlockingFd,
    #[error("Packet length {len} is outside the configured range 1..={mtu}")]
    InvalidLength { len: usize, mtu: usize },
    #[error(transparent)]
    Descriptor(#[from] DescriptorError),
    #[error("Could not read a packet")]
    Read(#[source] io::Error),
    #[error("Could not write a packet")]
    Write(#[source] io::Error),
    #[error("Packet descriptor hung up before writing")]
    WriteHangup,
    #[error("Short packet write: wrote {written} of {expected} bytes")]
    ShortWrite { written: usize, expected: usize },
}

impl PacketError {
    /// Stable numeric code from ADR 0011, section 4.3.
    pub const fn code(&self) -> i32 {
        match self {
            Self::InvalidMtu { .. } | Self::BlockingFd | Self::InvalidLength { .. } => 1,
            Self::Descriptor(error) => error.code(),
            Self::StatusFlags(_)
            | Self::Read(_)
            | Self::Write(_)
            | Self::WriteHangup
            | Self::ShortWrite { .. } => 5,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum PacketRead<'a> {
    /// One complete packet borrowed from the reader's reusable buffer.
    Packet(&'a [u8]),
    /// One packet exceeded the configured MTU and was discarded.
    Oversized,
    /// No more input is available after EOF or hangup.
    EndOfStream,
    /// The stop handle was cancelled or dropped.
    Cancelled,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PacketWrite {
    Written,
    Cancelled,
}

/// Sole packet reader, with reusable ingress storage.
#[derive(Debug)]
pub struct PacketReader {
    tun: Arc<FdTun>,
    scratch: Vec<u8>,
}

/// Sole packet writer. It can write while the reader waits for input.
#[derive(Debug)]
pub struct PacketWriter {
    tun: Arc<FdTun>,
    mtu: usize,
}

impl FdTun {
    /// Enables packet I/O on an already nonblocking TUN descriptor carrying raw IP.
    /// Keep `O_NONBLOCK` set on the original and all aliases for the lifetime of
    /// both halves, and reserve packet reads and writes for these halves.
    /// This consumes the attachment and closes its owned descriptors on error.
    pub fn into_packet_io(self, mtu: usize) -> Result<(PacketReader, PacketWriter), PacketError> {
        if !(1..=MAX_PACKET_MTU).contains(&mtu) {
            return Err(PacketError::InvalidMtu { mtu });
        }
        self.require_nonblocking()?;
        let tun = Arc::new(self);
        let reader = PacketReader {
            tun: Arc::clone(&tun),
            scratch: vec![0; mtu + 1],
        };
        let writer = PacketWriter { tun, mtu };
        Ok((reader, writer))
    }

    pub(crate) fn require_nonblocking(&self) -> Result<(), PacketError> {
        let flags = retry_on_intr(|| fcntl_getfl(self))
            .map_err(|err| PacketError::StatusFlags(err.into()))?;
        if !flags.contains(OFlags::NONBLOCK) {
            return Err(PacketError::BlockingFd);
        }
        Ok(())
    }
}

impl PacketReader {
    /// Waits for one packet or a stop event. An oversize read consumes the
    /// whole packet and never exposes the truncated bytes to the caller.
    pub fn read_packet(&mut self) -> Result<PacketRead<'_>, PacketError> {
        loop {
            let Some(events) = self.tun.poll_packet(PollFlags::IN)? else {
                return Ok(PacketRead::Cancelled);
            };
            if events.contains(PollFlags::NVAL)
                || !events.intersects(PollFlags::IN | PollFlags::HUP)
            {
                return Err(DescriptorError::DeviceFault.into());
            }
            match read(self.tun.as_ref(), self.scratch.as_mut_slice()) {
                Ok(0) => return Ok(PacketRead::EndOfStream),
                // Packet fds may silently truncate to the supplied length.
                Ok(len) if len == self.scratch.len() => return Ok(PacketRead::Oversized),
                Ok(len) => return Ok(PacketRead::Packet(&self.scratch[..len])),
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => {
                    if events.contains(PollFlags::ERR) {
                        return Err(DescriptorError::DeviceFault.into());
                    }
                    if events.contains(PollFlags::HUP) {
                        return Ok(PacketRead::EndOfStream);
                    }
                }
                Err(err) => return Err(PacketError::Read(err.into())),
            }
        }
    }
}

impl PacketWriter {
    /// Synchronously writes one whole packet when the fd is writable. The
    /// caller retains the buffer while waiting. A short write is an error.
    pub fn write_packet(&mut self, packet: &[u8]) -> Result<PacketWrite, PacketError> {
        if !(1..=self.mtu).contains(&packet.len()) {
            return Err(PacketError::InvalidLength {
                len: packet.len(),
                mtu: self.mtu,
            });
        }
        loop {
            let Some(events) = self.tun.poll_packet(PollFlags::OUT)? else {
                return Ok(PacketWrite::Cancelled);
            };
            if events.intersects(PollFlags::ERR | PollFlags::NVAL) {
                return Err(DescriptorError::DeviceFault.into());
            }
            if events.contains(PollFlags::HUP) {
                return Err(PacketError::WriteHangup);
            }
            if !events.contains(PollFlags::OUT) {
                return Err(DescriptorError::DeviceFault.into());
            }
            match write(self.tun.as_ref(), packet) {
                Ok(written) if written == packet.len() => return Ok(PacketWrite::Written),
                Ok(written) => {
                    return Err(PacketError::ShortWrite {
                        written,
                        expected: packet.len(),
                    });
                }
                Err(Errno::INTR | Errno::AGAIN) => continue,
                Err(err) => return Err(PacketError::Write(err.into())),
            }
        }
    }
}
