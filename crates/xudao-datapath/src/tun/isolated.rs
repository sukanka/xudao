//! Raw IP transport shared by the Linux TUN and isolated namespaces.

use std::fs::File;
use std::future::pending;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Instant;

use rustix::io::{ioctl_fionbio, read, retry_on_intr, write};
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf, unix::AsyncFd};
use tokio::task::JoinSet;
use xudao_netstack::{
    FlowId, NetStack, PacketDisposition, SmoltcpNetStack, TcpFlow, TcpLimits, TcpStream,
};
use xudao_proxy::{
    ConnectionMeta, Dialer, InboundType, IngressMetadata, PeekableStream, Target, TargetHost,
    TcpAdmission, TrafficHandler,
};

use super::{DEFAULT_MTU, MAX_IP_PACKET, UdpRelay, WriterReplies, parse_udp, tun_io};

const MTU: usize = DEFAULT_MTU as usize;

/// Prepare the supervisor side of an isolated TUN on a Tokio runtime with I/O
/// and time enabled. Registration, queues and TCP setup complete before return
/// so the supervisor can acknowledge readiness before launching the child.
///
/// Poll the returned future to carry TCP and UDP, including DNS, through the
/// handler. Dropping it closes the TUN, cancels TCP tasks and closes the UDP
/// reply receiver that signals all relay flows to stop.
pub fn start_isolated(
    tun: File,
    handler: Arc<dyn TrafficHandler>,
) -> io::Result<impl Future<Output = io::Result<()>> + Send + 'static> {
    tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
    ioctl_fionbio(&tun, true)?;
    // SAFETY: AsyncFd owns the File and its stable, nonblocking descriptor
    // until deregistration. No handler receives a copy of the descriptor.
    let tun = unsafe { AsyncFd::register(tun) }?;
    let tun = Arc::new(tun);
    let (udp, replies) = UdpRelay::new("exec".into(), 0, None, handler);
    let pump = start_pump(Arc::downgrade(&tun), MTU, udp, replies, None)?;
    Ok(async move {
        let _owner = tun;
        pump.await
    })
}

pub(super) fn start_pump(
    tun: Weak<AsyncFd<File>>,
    mtu: usize,
    udp: UdpRelay,
    replies: WriterReplies,
    dns: Option<std::net::SocketAddr>,
) -> io::Result<impl Future<Output = io::Result<()>> + Send + 'static> {
    let limits = TcpLimits::default();
    let stack = SmoltcpNetStack::new(mtu, limits, Instant::now()).map_err(io::Error::other)?;
    let tcp = TcpHandlers {
        tasks: JoinSet::new(),
        limit: limits.max_flows,
        admission: udp.handler.tcp_admission(),
        handler: Arc::clone(&udp.handler),
        inbound: Arc::clone(&udp.inbound),
        inbound_port: udp.tcp_port,
        dns,
    };
    Ok(pump(tun, mtu, stack, tcp, udp, replies))
}

async fn pump(
    tun: Weak<AsyncFd<File>>,
    mtu: usize,
    mut stack: SmoltcpNetStack,
    mut tcp: TcpHandlers,
    udp: UdpRelay,
    mut replies: WriterReplies,
) -> io::Result<()> {
    let wake = stack.wake_source();
    let mut deadline = None;
    let mut ingress = vec![0; mtu + 1];
    let mut held = 0;
    let mut encoded = vec![0; MAX_IP_PACKET];
    let mut udp_len = 0;
    let mut prefer_udp = false;
    loop {
        // Alternate protocols when both have output. Neither head advances
        // until the complete packet has been accepted by the device.
        let (out, writing_udp) = match stack.packet() {
            Some(packet) if !prefer_udp || udp_len == 0 => (packet, false),
            _ => (&encoded[..udp_len], true),
        };
        tokio::select! {
            read = tun_io(&tun, Interest::READABLE, |fd| {
                retry_on_intr(|| read(fd, &mut ingress[..])).map_err(io::Error::from)
            }), if held == 0 => {
                let Some(read) = read else { return Ok(()) };
                if matches!(&read, Err(e) if e.kind() == io::ErrorKind::WouldBlock) { continue; }
                let n = read?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                if n > mtu {
                    continue;
                }
                if let Some(packet) = parse_udp(&ingress[..n]) {
                    udp.dispatch(packet);
                    continue;
                }
                held = n;
            }
            written = tun_io(&tun, Interest::WRITABLE, |fd| {
                retry_on_intr(|| write(fd, out)).map_err(io::Error::from)
            }), if !out.is_empty() => {
                let Some(written) = written else { return Ok(()) };
                if matches!(&written, Err(e) if e.kind() == io::ErrorKind::WouldBlock) { continue; }
                if written? != out.len() {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "short TUN write"));
                }
                prefer_udp = !writing_udp;
                if writing_udp {
                    udp_len = 0;
                    continue;
                }
                stack.consume_packet();
            }
            reply = replies.recv(), if udp_len == 0 => {
                let reply = reply.ok_or(io::ErrorKind::BrokenPipe)?;
                udp_len = reply.encode(&mut encoded).map_or(0, <[u8]>::len);
                continue;
            }
            _ = wake.notified() => {}
            _ = wait_for_poll(deadline) => {}
            Some(result) = tcp.tasks.join_next(), if !tcp.tasks.is_empty() => {
                let (id, success) = result.map_err(io::Error::other)?;
                stack.finish(id, success);
            }
        }

        // Retry held ingress before poll can refill a newly freed egress slot.
        let now = Instant::now();
        if held != 0 && stack.receive(now, &ingress[..held]) != PacketDisposition::Backpressured {
            held = 0;
        }
        stack.poll(now, |flow| tcp.accept(flow));
        deadline = stack.next_poll(now);
    }
}

async fn wait_for_poll(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at.into()).await,
        None => pending().await,
    }
}

struct TcpHandlers {
    tasks: JoinSet<(FlowId, bool)>,
    limit: usize,
    admission: Option<Arc<TcpAdmission>>,
    handler: Arc<dyn TrafficHandler>,
    inbound: Arc<str>,
    inbound_port: u16,
    dns: Option<std::net::SocketAddr>,
}

impl TcpHandlers {
    fn accept(&mut self, flow: TcpFlow) -> bool {
        // A reset can release a stack slot before its handler has exited.
        if self.tasks.len() >= self.limit {
            return false;
        }
        let dst = flow.original_dst;
        let Ok(target) = Target::new(TargetHost::Ip(dst.ip()), dst.port()) else {
            return false;
        };
        let permit = if let Some(admission) = &self.admission {
            let Some(permit) = admission.try_acquire() else {
                return false;
            };
            Some(permit)
        } else {
            None
        };
        let handler = Arc::clone(&self.handler);
        let meta = ConnectionMeta {
            inbound: Arc::clone(&self.inbound),
            inbound_port: self.inbound_port,
            source: flow.client,
            client_remote: Some(dst),
            process: None,
        };
        let dns = self.dns.filter(|_| dst.port() == 53);
        let ingress = IngressMetadata {
            dscp: Some(flow.dscp()),
            ..InboundType::Tun.into()
        };
        self.tasks.spawn(async move {
            let _permit = permit;
            let service = async move {
                if let Some(listener) = dns {
                    let mut upstream = Dialer::new(Some(crate::OUTBOUND_MARK), None)
                        .connect_addr(listener)
                        .await?;
                    let mut stream = flow.stream;
                    tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
                    return Ok(());
                }
                let stream = Box::new(PeekableTcp(flow.stream));
                handler
                    .handle_tcp_with_ingress(target, stream, meta, ingress)
                    .await
            };
            let success = tokio::select! {
                biased;
                _ = flow.cancelled => false,
                result = service => result.is_ok(),
            };
            (flow.id, success)
        });
        true
    }
}

struct PeekableTcp(TcpStream);

impl PeekableStream for PeekableTcp {
    fn poll_peek(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().0.poll_peek(cx, out)
    }
}

impl AsyncRead for PeekableTcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, out)
    }
}

impl AsyncWrite for PeekableTcp {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::time::Duration;

    use async_trait::async_trait;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixDatagram;
    use tokio::sync::oneshot;
    use tokio::time::timeout;
    use xudao_proxy::udp::{InboundPackets, OutboundReplies, QueuedUdpHandler, UdpFlow, UdpQueues};
    use xudao_proxy::{BoxedPeekableStream, ProxyError};

    use super::*;
    use crate::tun::{build_v6, checksum, checksum_parts, pseudo_v4};

    const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const DNS: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);
    const CLIENT6: SocketAddrV6 =
        SocketAddrV6::new(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1), 40000, 0, 0);
    const DNS6: SocketAddrV6 =
        SocketAddrV6::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9), 53, 0, 0);

    struct Echo {
        queues: Arc<UdpQueues>,
        admission: Arc<TcpAdmission>,
        _alive: oneshot::Sender<()>,
    }

    fn echo() -> (Arc<Echo>, oneshot::Receiver<()>) {
        let (alive, dropped) = oneshot::channel();
        let handler = Echo {
            queues: Arc::default(),
            admission: Arc::new(TcpAdmission::new(1)),
            _alive: alive,
        };
        (Arc::new(handler), dropped)
    }

    fn check(
        target: Target,
        meta: ConnectionMeta,
        kind: InboundType,
        src: SocketAddr,
        dst: SocketAddr,
    ) {
        assert_eq!(kind, InboundType::Tun);
        assert_eq!(&*meta.inbound, "exec");
        assert_eq!(meta.inbound_port, 0);
        assert_eq!(meta.source, src);
        assert_eq!(meta.client_remote, Some(dst));
        assert!(meta.process.is_none());
        assert_eq!((target.ip(), target.port), (Some(dst.ip()), dst.port()));
    }

    #[async_trait]
    impl TrafficHandler for Echo {
        fn tcp_admission(&self) -> Option<Arc<TcpAdmission>> {
            Some(Arc::clone(&self.admission))
        }

        fn queued_udp(self: Arc<Self>) -> Option<Arc<dyn QueuedUdpHandler>> {
            Some(self)
        }

        async fn handle_tcp(
            &self,
            _: Target,
            _: BoxedPeekableStream,
            _: ConnectionMeta,
        ) -> xudao_proxy::Result<()> {
            Err(ProxyError::Rejected)
        }

        async fn handle_tcp_with_inbound_type(
            &self,
            target: Target,
            mut stream: BoxedPeekableStream,
            meta: ConnectionMeta,
            kind: InboundType,
        ) -> xudao_proxy::Result<()> {
            check(target, meta, kind, (CLIENT, 40000).into(), (DNS, 53).into());
            let mut prefix = [0; 5];
            let n = poll_fn(|cx| Pin::new(&mut *stream).poll_peek(cx, &mut prefix)).await?;
            assert_eq!(&prefix[..n], b"query");
            let mut bytes = [0; 5];
            stream.read_exact(&mut bytes).await?;
            assert_eq!(bytes, prefix);
            stream.write_all(&bytes).await?;
            stream.flush().await?;
            pending().await
        }
    }

    #[async_trait]
    impl QueuedUdpHandler for Echo {
        fn queues(&self) -> Arc<UdpQueues> {
            Arc::clone(&self.queues)
        }

        async fn handle_queued_udp(
            &self,
            flow: UdpFlow,
            mut packets: InboundPackets,
            replies: OutboundReplies,
            kind: InboundType,
        ) -> xudao_proxy::Result<()> {
            check(flow.target, flow.meta, kind, CLIENT6.into(), DNS6.into());
            assert!(matches!(packets, InboundPackets::Charged(_)));
            let OutboundReplies::Charged(sender, queues) = replies else {
                return Err(ProxyError::Rejected);
            };
            let bytes = packets.recv().await.ok_or(ProxyError::Rejected)?;
            let reply = queues.try_reply(bytes).ok_or(ProxyError::Rejected)?;
            assert!(sender.send(reply).await.is_ok());
            pending().await
        }
    }

    fn device() -> io::Result<(File, UnixDatagram)> {
        let (tun, peer) = UnixDatagram::pair()?;
        Ok((File::from(OwnedFd::from(tun.into_std()?)), peer))
    }

    // A SYN followed by an ACK carrying the first application bytes.
    fn tcp(ack: Option<u32>, payload: &[u8]) -> Vec<u8> {
        let len = 40 + payload.len();
        let mut packet = vec![0; len];
        let (ip, tcp) = packet.split_at_mut(20);
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&CLIENT.octets());
        ip[16..20].copy_from_slice(&DNS.octets());
        let sum = checksum(ip);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        tcp[..2].copy_from_slice(&40000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&53u16.to_be_bytes());
        tcp[12] = 5 << 4;
        if let Some(ack) = ack {
            tcp[7] = 1;
            tcp[8..12].copy_from_slice(&ack.to_be_bytes());
            tcp[13] = 0x10;
        } else {
            tcp[13] = 0x02;
        }
        tcp[14..16].fill(0xff);
        tcp[20..].copy_from_slice(payload);
        let sum = checksum_parts(&[&pseudo_v4(CLIENT, DNS, tcp.len() as u16, 6), tcp]);
        tcp[16..18].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    #[tokio::test]
    async fn setup_rejects_unpollable_files_and_allows_rollback() -> io::Result<()> {
        let (handler, mut dropped) = echo();
        assert!(start_isolated(File::open("/dev/null")?, handler.clone()).is_err());
        let (tun, _peer) = device()?;
        let fd_path = format!("/proc/self/fd/{}", tun.as_raw_fd());
        let socket = std::fs::read_link(&fd_path)?;
        let pump = start_isolated(tun, handler)?;
        drop(pump);
        // A forked helper can keep the socket alive until exec, and another
        // test can reuse the descriptor number in this process.
        match std::fs::read_link(&fd_path) {
            Ok(current) => assert_ne!(current, socket, "pump left {fd_path} open"),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        assert_eq!(
            dropped.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );
        Ok(())
    }

    #[tokio::test]
    async fn dns_keeps_original_endpoints_and_drop_cancels_both_handlers() -> io::Result<()> {
        timeout(Duration::from_secs(3), async {
            let (handler, dropped) = echo();
            let queues = Arc::clone(&handler.queues);
            let admission = Arc::clone(&handler.admission);
            let (tun, peer) = device()?;
            let task = tokio::spawn(start_isolated(tun, handler)?);
            peer.send(&tcp(None, &[])).await?;
            let mut buf = [0; MTU];
            let n = peer.recv(&mut buf).await?;
            assert!(n >= 40);
            assert_eq!(buf[33] & 0x12, 0x12);
            let seq = u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]);
            peer.send(&tcp(Some(seq.wrapping_add(1)), b"query")).await?;
            loop {
                let n = peer.recv(&mut buf).await?;
                let header = 20 + usize::from(buf[32] >> 4) * 4;
                if n > header {
                    assert_eq!(&buf[header..n], b"query");
                    break;
                }
            }
            assert_eq!(admission.snapshot().active, 1);
            build_v6(&mut buf[..53], CLIENT6, DNS6, b"query");
            peer.send(&buf[..53]).await?;
            let n = peer.recv(&mut buf).await?;
            let reply = parse_udp(&buf[..n]).ok_or(io::ErrorKind::InvalidData)?;
            assert_eq!((reply.src, reply.dst), (DNS6.into(), CLIENT6.into()));
            assert_eq!(reply.payload, b"query");
            task.abort();
            assert!(matches!(task.await, Err(error) if error.is_cancelled()));
            assert!(dropped.await.is_err());
            assert_eq!(admission.snapshot().active, 0);
            let snapshot = queues.snapshot();
            assert_eq!(snapshot.ingress.charged_bytes, 0);
            assert_eq!(snapshot.replies.charged_bytes, 0);
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn stalled_tun_retries_held_ingress_and_reports_eof() -> io::Result<()> {
        timeout(Duration::from_secs(3), async {
            let (tun, peer) = device()?;
            socket2::SockRef::from(&tun).set_send_buffer_size(1024)?;
            let (handler, _) = echo();
            let task = tokio::spawn(start_isolated(tun, handler)?);
            // Unknown ACKs elicit one reset each. Fill both the device and
            // the 32-slot stack queue before allowing the writer to drain.
            for ack in 1..=64 {
                peer.send(&tcp(Some(ack), &[])).await?;
            }
            tokio::task::yield_now().await;
            let mut buf = [0; MTU];
            for ack in 1u32..=64 {
                let n = peer.recv(&mut buf).await?;
                assert!(n >= 40);
                assert_eq!(buf[33] & 4, 4);
                assert_eq!(&buf[24..28], &ack.to_be_bytes());
            }
            peer.send(&[]).await?;
            assert!(
                matches!(task.await?, Err(error) if error.kind() == io::ErrorKind::UnexpectedEof)
            );
            Ok(())
        })
        .await?
    }
}
