//! A custom [`AsyncUdpSocket`] that layers Salamander obfuscation and/or UDP
//! port hopping underneath quinn, mirroring the Go `obfs` and `udphop`
//! `net.PacketConn` wrappers.
//!
//! Both features live at the datagram layer:
//! - **Obfuscation**: outbound packets are XOR-masked + salted; inbound packets
//!   are unmasked. The wrapper disables GSO and splits GRO receives so each
//!   datagram uses its own salt.
//! - **Port hopping**: outbound packets are redirected to a rotating *destination*
//!   port out of a configured range, and the *source* address of inbound packets
//!   is rewritten back to the canonical server address so quinn never perceives a
//!   path change (equivalent to Go's `DisablePathManager: true`).
//!
//! Note: unlike Go's `udphop`, which also rebinds a fresh *local* socket on each
//! hop (rotating the client's source port for NAT-rebinding), this keeps one
//! local socket and only rotates the destination port. That is sufficient
//! against a standard server listening on a port range; it just doesn't rotate
//! the source port.

use std::{
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{ready, Context, Poll},
    time::Duration,
};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rand::Rng;

use super::obfs::Salamander;

/// Port-hopping parameters.
#[derive(Clone)]
pub struct HopConfig {
    /// Candidate server addresses (same IP, one per port in the range).
    pub addrs: Vec<SocketAddr>,
    /// Lower bound of the random hop interval.
    pub interval_min: Duration,
    /// Upper bound of the random hop interval (== min for a fixed interval).
    pub interval_max: Duration,
}

const SCRATCH_DATAGRAM: usize = 2048;
// UDP_GRO_CNT_MAX on Linux and Android, also used by quinn-udp.
const MAX_GRO_SEGMENTS: usize = 64;

#[derive(Default)]
struct RecvScratch {
    bytes: Vec<u8>,
    meta: RecvMeta,
    /// First unread segment when a GRO receive spans multiple polls.
    offset: usize,
}

impl RecvScratch {
    fn drain(
        &mut self,
        obfs: &Salamander,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> usize {
        let packet = self.meta;
        if packet.len > self.bytes.len()
            || !(1..=SCRATCH_DATAGRAM).contains(&packet.stride)
            || packet.len.div_ceil(packet.stride) > MAX_GRO_SEGMENTS
        {
            self.offset = packet.len;
            return 0;
        }

        let mut out = 0;
        for segment in self.bytes[self.offset..packet.len].chunks(packet.stride) {
            if out == bufs.len().min(meta.len()) {
                break;
            }
            self.offset += segment.len();
            let len = obfs.deobfuscate(segment, &mut bufs[out]);
            if len == 0 {
                continue;
            }
            meta[out] = RecvMeta {
                len,
                stride: len,
                ..packet
            };
            out += 1;
        }
        out
    }
}

/// Socket wrapper applying obfuscation and/or port hopping.
pub struct ObfsHopSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    obfs: Option<Salamander>,
    /// Rotating index into `hop_addrs`; `None` when port hopping is disabled.
    hop_index: Option<Arc<AtomicUsize>>,
    hop_addrs: Vec<SocketAddr>,
    /// The address quinn was told to dial — all inbound packets are reported as
    /// coming from here so path validation stays happy while we hop ports.
    canonical: SocketAddr,
    write_buf: Mutex<Vec<u8>>,
    recv_scratch: Mutex<RecvScratch>,
    _hop_task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for ObfsHopSocket {
    fn drop(&mut self) {
        // Dropping a JoinHandle only detaches; abort so the hop loop stops.
        if let Some(task) = &self._hop_task {
            task.abort();
        }
    }
}

impl fmt::Debug for ObfsHopSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObfsHopSocket")
            .field("obfs", &self.obfs.is_some())
            .field("hopping", &self.hop_index.is_some())
            .field("canonical", &self.canonical)
            .finish()
    }
}

impl ObfsHopSocket {
    /// Wrap quinn's inner socket. `canonical` is the address passed to
    /// `Endpoint::connect`. Returns `None` only if neither feature is requested
    /// (the caller should then use `inner` directly).
    pub fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        canonical: SocketAddr,
        obfs: Option<Salamander>,
        hop: Option<HopConfig>,
    ) -> Option<Arc<ObfsHopSocket>> {
        if obfs.is_none() && hop.is_none() {
            return None;
        }
        let (hop_index, hop_addrs, hop_task) = match hop {
            Some(cfg) if cfg.addrs.len() > 1 => {
                let index = Arc::new(AtomicUsize::new(
                    rand::rng().random_range(0..cfg.addrs.len()),
                ));
                let task = spawn_hop_task(
                    index.clone(),
                    cfg.addrs.len(),
                    cfg.interval_min,
                    cfg.interval_max,
                );
                (Some(index), cfg.addrs, Some(task))
            }
            // A single-port "range" needs no rotation; treat as no hopping.
            Some(cfg) => (None, cfg.addrs, None),
            None => (None, vec![canonical], None),
        };
        let recv_len = if obfs.is_some() {
            SCRATCH_DATAGRAM * inner.max_receive_segments().clamp(1, MAX_GRO_SEGMENTS)
        } else {
            0
        };
        Some(Arc::new(ObfsHopSocket {
            inner,
            obfs,
            hop_index,
            hop_addrs,
            canonical,
            write_buf: Mutex::new(vec![0u8; SCRATCH_DATAGRAM]),
            recv_scratch: Mutex::new(RecvScratch {
                bytes: vec![0; recv_len],
                ..RecvScratch::default()
            }),
            _hop_task: hop_task,
        }))
    }

    /// The destination to send to right now (rotates when hopping).
    fn current_dest(&self) -> SocketAddr {
        match &self.hop_index {
            Some(idx) => self.hop_addrs[idx.load(Ordering::Relaxed) % self.hop_addrs.len()],
            None => self.canonical,
        }
    }
}

fn spawn_hop_task(
    index: Arc<AtomicUsize>,
    n: usize,
    min: Duration,
    max: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let wait = if min >= max {
                min
            } else {
                let extra = rand::rng().random_range(0..=(max - min).as_millis() as u64);
                min + Duration::from_millis(extra)
            };
            tokio::time::sleep(wait).await;
            index.store(rand::rng().random_range(0..n), Ordering::Relaxed);
        }
    })
}

impl AsyncUdpSocket for ObfsHopSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let dest = if self.hop_index.is_some() {
            self.current_dest()
        } else {
            transmit.destination
        };

        match &self.obfs {
            None => {
                // Port hopping only: just redirect the destination.
                let t = Transmit {
                    destination: dest,
                    ecn: transmit.ecn,
                    contents: transmit.contents,
                    segment_size: transmit.segment_size,
                    src_ip: transmit.src_ip,
                };
                self.inner.try_send(&t)
            }
            Some(obfs) => {
                // Obfuscation forces single datagrams (GSO is disabled), so
                // `segment_size` is always None here.
                let mut buf = self.write_buf.lock().unwrap();
                let n = obfs.obfuscate(transmit.contents, &mut buf);
                if n == 0 {
                    // Oversized for the scratch buffer — drop silently (matches
                    // Go, which would also not emit a malformed packet).
                    return Ok(());
                }
                let t = Transmit {
                    destination: dest,
                    ecn: transmit.ecn,
                    contents: &buf[..n],
                    segment_size: None,
                    src_ip: transmit.src_ip,
                };
                self.inner.try_send(&t)
            }
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let rewrite_addr = self.hop_index.is_some();

        match &self.obfs {
            None => {
                // No obfuscation: receive straight into the caller's buffers,
                // then (when hopping) rewrite the source address.
                let n = match self.inner.poll_recv(cx, bufs, meta) {
                    Poll::Ready(Ok(n)) => n,
                    other => return other,
                };
                if rewrite_addr {
                    for m in meta.iter_mut().take(n) {
                        m.addr = self.canonical;
                    }
                }
                Poll::Ready(Ok(n))
            }
            Some(obfs) => {
                if bufs.is_empty() || meta.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                let mut scratch = self.recv_scratch.lock().unwrap_or_else(|e| e.into_inner());
                if scratch.offset == scratch.meta.len {
                    // The inner socket can use GRO even though we return one datagram per slot.
                    let mut packet = [RecvMeta::default()];
                    let n = ready!(self.inner.poll_recv(
                        cx,
                        &mut [IoSliceMut::new(&mut scratch.bytes)],
                        &mut packet,
                    ))?;
                    if n == 0 {
                        return Poll::Ready(Ok(0));
                    }
                    scratch.meta = packet[0];
                    if rewrite_addr {
                        scratch.meta.addr = self.canonical;
                    }
                    scratch.offset = 0;
                }
                let out = scratch.drain(obfs, bufs, meta);
                if out == 0 {
                    // The inner poll returned Ready, so arrange another poll after a bad batch.
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Poll::Ready(Ok(out))
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        if self.obfs.is_some() {
            1
        } else {
            self.inner.max_transmit_segments()
        }
    }

    fn max_receive_segments(&self) -> usize {
        if self.obfs.is_some() {
            1
        } else {
            self.inner.max_receive_segments()
        }
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn::udp::EcnCodepoint;
    use std::task::Waker;

    #[derive(Debug)]
    struct OneRecv(Mutex<Option<(Vec<u8>, RecvMeta)>>);

    impl AsyncUdpSocket for OneRecv {
        fn poll_recv(
            &self,
            _: &mut Context,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let Some((bytes, packet)) = self.0.lock().unwrap().take() else {
                return Poll::Pending;
            };
            let len = packet.len.min(bufs[0].len());
            bufs[0][..len].copy_from_slice(&bytes[..len]);
            meta[0] = RecvMeta { len, ..packet };
            Poll::Ready(Ok(1))
        }

        fn max_receive_segments(&self) -> usize {
            64
        }

        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unreachable!()
        }

        fn try_send(&self, _: &Transmit) -> io::Result<()> {
            unreachable!()
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            unreachable!()
        }
    }

    #[test]
    fn salamander_drains_gro_across_polls_including_short_tail() {
        let obfs = Salamander::new(b"test").unwrap();
        let mut bytes = vec![0; 2 * 1208 + 108];
        for (segment, plain) in bytes
            .chunks_mut(1208)
            .zip([&[1; 1200][..], &[2; 1200], &[3; 100]])
        {
            assert_eq!(obfs.obfuscate(plain, segment), segment.len());
        }
        let packet = RecvMeta {
            addr: ([127, 0, 0, 1], 443).into(),
            len: bytes.len(),
            stride: 1208,
            ecn: Some(EcnCodepoint::Ce),
            dst_ip: Some([127, 0, 0, 2].into()),
        };
        let inner = Arc::new(OneRecv(Mutex::new(Some((bytes, packet)))));
        let canonical = ([127, 0, 0, 1], 8443).into();
        let socket = ObfsHopSocket::new(inner, canonical, Some(obfs), None).unwrap();
        assert_eq!(socket.max_receive_segments(), 1);
        let mut cx = Context::from_waker(Waker::noop());
        let mut meta = [RecvMeta::default(); 2];
        let mut data = [[0; 1472]; 2];
        let mut bufs = data.each_mut().map(|b| IoSliceMut::new(b));
        assert!(matches!(
            socket.poll_recv(&mut cx, &mut bufs, &mut meta),
            Poll::Ready(Ok(2))
        ));
        for (i, m) in meta.iter().enumerate() {
            assert_eq!((m.len, m.stride), (1200, 1200));
            assert_eq!(&bufs[i][..m.len], &[i as u8 + 1; 1200]);
            assert_eq!(
                (m.addr, m.ecn, m.dst_ip),
                (packet.addr, packet.ecn, packet.dst_ip)
            );
        }
        assert!(matches!(
            socket.poll_recv(&mut cx, &mut bufs, &mut meta),
            Poll::Ready(Ok(1))
        ));
        assert_eq!((meta[0].len, meta[0].stride), (100, 100));
        assert_eq!(&bufs[0][..100], &[3; 100]);
        assert!(socket.poll_recv(&mut cx, &mut bufs, &mut meta).is_pending());
    }

    #[test]
    fn salamander_discards_runt_tail_and_invalid_gro_metadata() {
        let obfs = Salamander::new(b"test").unwrap();
        let mut scratch = RecvScratch {
            bytes: vec![0; 24],
            ..RecvScratch::default()
        };
        assert_eq!(obfs.obfuscate(b"datagram", &mut scratch.bytes), 16);
        let mut data = [[0; 24]; 2];
        let mut bufs = data.each_mut().map(|b| IoSliceMut::new(b));
        let mut meta = [RecvMeta::default(); 2];
        for (len, stride, expected) in [(24, 16, 1), (24, 0, 0), (25, 16, 0), (24, usize::MAX, 0)] {
            scratch.meta.len = len;
            scratch.meta.stride = stride;
            scratch.offset = 0;
            assert_eq!(scratch.drain(&obfs, &mut bufs, &mut meta), expected);
            assert_eq!(scratch.offset, len);
        }
        assert_eq!(&bufs[0][..meta[0].len], b"datagram");
    }
}
