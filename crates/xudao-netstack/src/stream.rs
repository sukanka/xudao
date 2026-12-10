use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use atomic_waker::AtomicWaker;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

pub(crate) const BUFFER_BYTES: usize = 16 * 1024;

/// Each ring has exactly one producer and one consumer. The write cursor
/// publishes initialized bytes and the read cursor releases slots for reuse.
/// Only the consumer can peek, and it retains ownership of the peeked slots.
struct Ring {
    bytes: Box<[AtomicU8]>,
    read: AtomicUsize,
    written: AtomicUsize,
}

impl Ring {
    fn new(capacity: usize) -> Self {
        Self {
            bytes: (0..capacity).map(|_| AtomicU8::new(0)).collect(),
            read: AtomicUsize::new(0),
            written: AtomicUsize::new(0),
        }
    }

    fn push(&self, bytes: &[u8], limit: usize) -> usize {
        let written = self.written.load(Ordering::Relaxed);
        let read = self.read.load(Ordering::Acquire);
        let count = bytes
            .len()
            .min(limit.saturating_sub(written.wrapping_sub(read)));
        for (offset, byte) in bytes[..count].iter().enumerate() {
            self.bytes[written.wrapping_add(offset) % self.bytes.len()]
                .store(*byte, Ordering::Relaxed);
        }
        self.written
            .store(written.wrapping_add(count), Ordering::Release);
        count
    }

    fn copy(&self, out: &mut [u8], consume: bool) -> usize {
        let read = self.read.load(Ordering::Relaxed);
        let written = self.written.load(Ordering::Acquire);
        let count = out.len().min(written.wrapping_sub(read));
        for (offset, byte) in out[..count].iter_mut().enumerate() {
            *byte =
                self.bytes[read.wrapping_add(offset) % self.bytes.len()].load(Ordering::Relaxed);
        }
        if consume {
            self.read.store(read.wrapping_add(count), Ordering::Release);
        }
        count
    }

    fn is_empty(&self) -> bool {
        self.read.load(Ordering::Acquire) == self.written.load(Ordering::Acquire)
    }
}

pub(crate) struct Bridge {
    rx: Ring,
    tx: Ring,
    readable: AtomicWaker,
    writable: AtomicWaker,
    peer_fin: AtomicBool,
    app_fin: AtomicBool,
    reset: AtomicBool,
}

impl Bridge {
    pub(crate) fn new() -> Self {
        Self {
            // Keep a socket-buffer-sized reserve for the last receive drain
            // before smoltcp can discard the socket on TIME-WAIT expiry.
            rx: Ring::new(2 * BUFFER_BYTES),
            tx: Ring::new(BUFFER_BYTES),
            readable: AtomicWaker::new(),
            writable: AtomicWaker::new(),
            peer_fin: AtomicBool::new(false),
            app_fin: AtomicBool::new(false),
            reset: AtomicBool::new(false),
        }
    }

    pub(crate) fn receive(&self, bytes: &[u8], closing: bool) -> usize {
        let limit = if closing {
            self.rx.bytes.len()
        } else {
            BUFFER_BYTES
        };
        let count = self.rx.push(bytes, limit);
        if count != 0 {
            self.readable.wake();
        }
        count
    }

    pub(crate) fn transmit(&self, out: &mut [u8]) -> usize {
        let count = self.tx.copy(out, true);
        if count != 0 {
            self.writable.wake();
        }
        count
    }

    pub(crate) fn peer_finished(&self) {
        if !self.peer_fin.swap(true, Ordering::Release) {
            self.readable.wake();
        }
    }

    pub(crate) fn finish_writing(&self) {
        self.app_fin.store(true, Ordering::Release);
    }

    pub(crate) fn has_tx(&self) -> bool {
        !self.tx.is_empty()
    }

    pub(crate) fn ready_to_close(&self) -> bool {
        self.app_fin.load(Ordering::Acquire) && self.tx.is_empty()
    }

    pub(crate) fn reset(&self) {
        self.reset.store(true, Ordering::Release);
        self.readable.wake();
        self.writable.wake();
    }
}

/// The application side of one smoltcp connection. Writes are bounded and
/// flush waits until the TCP socket has taken the bytes for transmission.
pub struct TcpStream {
    bridge: Arc<Bridge>,
    wake_stack: Arc<Notify>,
}

impl TcpStream {
    pub(crate) fn new(bridge: Arc<Bridge>, wake_stack: Arc<Notify>) -> Self {
        Self { bridge, wake_stack }
    }

    /// Copy the currently buffered prefix without advancing the read cursor.
    pub fn poll_peek(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<io::Result<usize>> {
        self.poll_rx(cx, out, false)
    }

    fn poll_rx(
        &self,
        cx: &mut Context<'_>,
        out: &mut [u8],
        consume: bool,
    ) -> Poll<io::Result<usize>> {
        if out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.bridge.readable.register(cx.waker());
        self.check_reset()?;
        let fin = self.bridge.peer_fin.load(Ordering::Acquire);
        let count = self.bridge.rx.copy(out, consume);
        if count != 0 && consume {
            self.wake_stack.notify_one();
        }
        if count != 0 || fin {
            Poll::Ready(Ok(count))
        } else {
            Poll::Pending
        }
    }

    fn check_reset(&self) -> io::Result<()> {
        if self.bridge.reset.load(Ordering::Acquire) {
            Err(io::ErrorKind::ConnectionReset.into())
        } else {
            Ok(())
        }
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let count = std::task::ready!(self.poll_rx(cx, out.initialize_unfilled(), true))?;
        out.advance(count);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.bridge.writable.register(cx.waker());
        self.check_reset()?;
        if self.bridge.app_fin.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let count = self.bridge.tx.push(bytes, BUFFER_BYTES);
        if count == 0 {
            Poll::Pending
        } else {
            self.wake_stack.notify_one();
            Poll::Ready(Ok(count))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.bridge.writable.register(cx.waker());
        self.check_reset()?;
        if self.bridge.tx.is_empty() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.bridge.finish_writing();
        self.wake_stack.notify_one();
        self.poll_flush(cx)
    }
}
