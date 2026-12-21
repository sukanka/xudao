use std::future::Future;
use std::io::{self, IoSliceMut};
use std::mem::MaybeUninit;
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Instant;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncTimer, AsyncUdpSocket, Runtime as QuinnRuntime, TokioRuntime, UdpPoller};
use tokio::io::ReadBuf;

use super::MAX_QUIC_PAYLOAD;

#[derive(Debug)]
pub(super) struct ProtectedSocket {
    pub(super) io: tokio::net::UdpSocket,
}

impl AsyncUdpSocket for ProtectedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ProtectedPoller(self))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.contents.len() > usize::from(MAX_QUIC_PAYLOAD) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.io
            .try_send_to(transmit.contents, transmit.destination)
            .map(|_| ())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // Quinn supplies exactly the advertised limit. Read one extra byte so
        // recv_from cannot truncate an oversized packet into a valid one.
        let mut storage = [MaybeUninit::uninit(); MAX_QUIC_PAYLOAD as usize + 1];
        let mut buf = ReadBuf::uninit(&mut storage);
        let addr = ready!(self.io.poll_recv_from(cx, &mut buf))?;
        let packet = buf.filled();
        let len = if packet.len() <= usize::from(MAX_QUIC_PAYLOAD) && packet.len() <= bufs[0].len()
        {
            bufs[0][..packet.len()].copy_from_slice(packet);
            packet.len()
        } else {
            0
        };
        meta[0] = RecvMeta {
            addr,
            len,
            stride: len,
            ecn: None,
            dst_ip: None,
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
}

#[derive(Debug)]
struct ProtectedPoller(Arc<ProtectedSocket>);

impl UdpPoller for ProtectedPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A TUIC endpoint has one connection and one waiting writer.
        self.0.io.poll_send_ready(cx)
    }
}

#[derive(Debug)]
pub(super) struct Runtime;

impl QuinnRuntime for Runtime {
    fn new_timer(&self, deadline: Instant) -> Pin<Box<dyn AsyncTimer>> {
        TokioRuntime.new_timer(deadline)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        TokioRuntime.spawn(future);
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        Ok(Arc::new(LimitedSocket(
            TokioRuntime.wrap_udp_socket(socket)?,
        )))
    }

    fn now(&self) -> Instant {
        TokioRuntime.now()
    }
}

#[derive(Debug)]
struct LimitedSocket(Arc<dyn AsyncUdpSocket>);

impl AsyncUdpSocket for LimitedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.0.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.0.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let received = ready!(self.0.poll_recv(cx, bufs, meta))?;
        for packet in &mut meta[..received] {
            // Quinn uses the advertised maximum to size its receive batches.
            // With GRO, the buffer can still accommodate an oversized UDP packet.
            if packet.stride.min(packet.len) > usize::from(MAX_QUIC_PAYLOAD) {
                packet.len = 0;
            }
        }
        Poll::Ready(Ok(received))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.0.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.0.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }
}
