//! Hysteria2 wire protocol: QUIC varints, TCP request/response framing, padding.
//! Mirrors the official Go implementation (core/internal/protocol).

use std::collections::VecDeque;
use std::sync::{atomic::Ordering, Arc};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use rand::Rng;

use crate::udp::UdpStats;

/// TCPRequest frame type id.
pub const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;

// DoS guards, same limits as the Go reference.
pub const MAX_MESSAGE_LENGTH: u64 = 2048;
pub const MAX_PADDING_LENGTH: u64 = 4096;

/// Largest QUIC datagram frame Hysteria2 advertises (Go `MaxDatagramFrameSize`).
pub const MAX_DATAGRAM_FRAME_SIZE: u64 = 1200;
/// Initial send scratch size (Go `MaxUDPSize`).
pub const MAX_UDP_SIZE: usize = 4096;

const MAX_UDP_PAYLOAD: usize = u16::MAX as usize;
const MAX_INCOMPLETE: usize = 4;
const EXPIRE_AFTER_DATAGRAMS: u8 = 4;
const MAX_RETAINED_BYTES: usize = 128 * 1024;
const MAX_RECENT_IDS: usize = 16;
const REASSEMBLY_TTL: Duration = Duration::from_secs(2);

const PADDING_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// Random alphanumeric padding of length in `[min, max)` (matches Go `padding.String`).
fn random_padding(min: usize, max: usize) -> Vec<u8> {
    let mut rng = rand::rng();
    // Defensive: an empty/invalid range yields exactly `min` bytes.
    let n = if max > min {
        min + rng.random_range(0..(max - min))
    } else {
        min
    };
    (0..n)
        .map(|_| PADDING_CHARS[rng.random_range(0..PADDING_CHARS.len())])
        .collect()
}

/// Auth request padding, Go `authRequestPadding = {256, 2048}`.
pub fn auth_request_padding() -> String {
    String::from_utf8(random_padding(256, 2048)).expect("alphanumeric is valid utf8")
}

/// TCP request padding, Go `tcpRequestPadding = {64, 512}`.
fn tcp_request_padding() -> Vec<u8> {
    random_padding(64, 512)
}

/// Append a QUIC varint (RFC 9000 §16) to `buf`.
fn put_varint(buf: &mut BytesMut, v: u64) {
    if v <= 63 {
        buf.put_u8(v as u8);
    } else if v <= 16383 {
        buf.put_u8((v >> 8) as u8 | 0x40);
        buf.put_u8(v as u8);
    } else if v <= 1_073_741_823 {
        buf.put_u8((v >> 24) as u8 | 0x80);
        buf.put_u8((v >> 16) as u8);
        buf.put_u8((v >> 8) as u8);
        buf.put_u8(v as u8);
    } else {
        buf.put_u8((v >> 56) as u8 | 0xc0);
        buf.put_u8((v >> 48) as u8);
        buf.put_u8((v >> 40) as u8);
        buf.put_u8((v >> 32) as u8);
        buf.put_u8((v >> 24) as u8);
        buf.put_u8((v >> 16) as u8);
        buf.put_u8((v >> 8) as u8);
        buf.put_u8(v as u8);
    }
}

/// Decode a QUIC varint from the front of `buf`.
/// Returns `(value, bytes_consumed)`, or `None` if `buf` is too short.
pub fn get_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | b as u64;
    }
    Some((val, len))
}

/// Serialize a TCPRequest frame:
/// `varint(0x401) | varint(addr_len) | addr | varint(pad_len) | pad`.
/// Padding is generated internally (matches Go `WriteTCPRequest`).
pub fn encode_tcp_request(address: &str) -> Bytes {
    let pad = tcp_request_padding();
    let mut buf = BytesMut::with_capacity(16 + address.len() + pad.len());
    put_varint(&mut buf, FRAME_TYPE_TCP_REQUEST);
    put_varint(&mut buf, address.len() as u64);
    buf.put_slice(address.as_bytes());
    put_varint(&mut buf, pad.len() as u64);
    buf.put_slice(&pad);
    buf.freeze()
}

/// Result of parsing a TCPResponse header from a byte buffer.
pub enum TcpResponseParse {
    /// Need more bytes before the full response header is available.
    NeedMore,
    /// Fully parsed: `ok` = status byte == 0; `consumed` bytes belong to the header.
    Done { ok: bool, consumed: usize },
    /// A length field exceeded its DoS guard — the server is misbehaving.
    Invalid,
}

/// Try to parse a TCPResponse header from `buf`:
/// `status(1) | varint(msg_len) | msg | varint(pad_len) | pad`.
pub fn parse_tcp_response(buf: &[u8]) -> TcpResponseParse {
    let mut pos = 0usize;
    let status = match buf.get(pos) {
        Some(&b) => b,
        None => return TcpResponseParse::NeedMore,
    };
    pos += 1;

    let (msg_len, n) = match buf.get(pos..).and_then(get_varint) {
        Some(v) => v,
        None => return TcpResponseParse::NeedMore,
    };
    if msg_len > MAX_MESSAGE_LENGTH {
        return TcpResponseParse::Invalid;
    }
    pos += n + msg_len as usize;
    if buf.len() < pos {
        return TcpResponseParse::NeedMore;
    }

    let (pad_len, n) = match buf.get(pos..).and_then(get_varint) {
        Some(v) => v,
        None => return TcpResponseParse::NeedMore,
    };
    if pad_len > MAX_PADDING_LENGTH {
        return TcpResponseParse::Invalid;
    }
    pos += n + pad_len as usize;
    if buf.len() < pos {
        return TcpResponseParse::NeedMore;
    }

    TcpResponseParse::Done {
        ok: status == 0x00,
        consumed: pos,
    }
}

// ---------------------------------------------------------------------------
// UDP relay (Go: UDPMessage in proxy.go, frag.go)
// ---------------------------------------------------------------------------

/// A UDP datagram encapsulated for relay over QUIC's unreliable datagram channel.
///
/// Wire format (big-endian, Go `UDPMessage`):
/// `SessionID(u32) | PacketID(u16) | FragID(u8) | FragCount(u8) |
///  varint(addr_len) | addr | data`
#[derive(Clone, Debug)]
pub struct UdpMessage {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: String,
    pub data: Vec<u8>,
}

impl UdpMessage {
    /// Size of everything before the payload.
    pub fn header_size(&self) -> usize {
        4 + 2 + 1 + 1 + varint_len(self.addr.len() as u64) + self.addr.len()
    }

    pub fn size(&self) -> usize {
        self.header_size() + self.data.len()
    }

    /// Serialize into `buf`, returning the number of bytes written, or `None`
    /// if `buf` is too small (Go returns -1).
    pub fn serialize(&self, buf: &mut [u8]) -> Option<usize> {
        let total = self.size();
        if buf.len() < total {
            return None;
        }
        buf[0..4].copy_from_slice(&self.session_id.to_be_bytes());
        buf[4..6].copy_from_slice(&self.packet_id.to_be_bytes());
        buf[6] = self.frag_id;
        buf[7] = self.frag_count;
        let mut i = 8;
        i += put_varint_slice(&mut buf[i..], self.addr.len() as u64);
        buf[i..i + self.addr.len()].copy_from_slice(self.addr.as_bytes());
        i += self.addr.len();
        buf[i..i + self.data.len()].copy_from_slice(&self.data);
        i += self.data.len();
        Some(i)
    }

    /// Parse a UDPMessage from a complete datagram (Go `ParseUDPMessage`).
    pub fn parse(msg: &[u8]) -> Option<UdpMessage> {
        if msg.len() < 8 {
            return None;
        }
        let session_id = u32::from_be_bytes([msg[0], msg[1], msg[2], msg[3]]);
        let packet_id = u16::from_be_bytes([msg[4], msg[5]]);
        let frag_id = msg[6];
        let frag_count = msg[7];
        if frag_id >= frag_count {
            return None;
        }
        let (addr_len, n) = get_varint(&msg[8..])?;
        // Go: `lAddr == 0 || lAddr > MaxMessageLength` is invalid.
        if addr_len == 0 || addr_len > MAX_MESSAGE_LENGTH {
            return None;
        }
        let addr_start = 8 + n;
        let addr_end = addr_start + addr_len as usize;
        // Go expects at least one byte of data after the address (uses `<=`).
        if msg.len() <= addr_end {
            return None;
        }
        let addr = String::from_utf8(msg[addr_start..addr_end].to_vec()).ok()?;
        let data = msg[addr_end..].to_vec();
        Some(UdpMessage {
            session_id,
            packet_id,
            frag_id,
            frag_count,
            addr,
            data,
        })
    }
}

/// Byte length of a QUIC varint encoding `v`.
fn varint_len(v: u64) -> usize {
    if v <= 63 {
        1
    } else if v <= 16383 {
        2
    } else if v <= 1_073_741_823 {
        4
    } else {
        8
    }
}

/// Write a varint into the front of `buf`; returns bytes written.
fn put_varint_slice(buf: &mut [u8], v: u64) -> usize {
    if v <= 63 {
        buf[0] = v as u8;
        1
    } else if v <= 16383 {
        buf[0] = (v >> 8) as u8 | 0x40;
        buf[1] = v as u8;
        2
    } else if v <= 1_073_741_823 {
        buf[0] = (v >> 24) as u8 | 0x80;
        buf[1] = (v >> 16) as u8;
        buf[2] = (v >> 8) as u8;
        buf[3] = v as u8;
        4
    } else {
        buf[0] = (v >> 56) as u8 | 0xc0;
        buf[1] = (v >> 48) as u8;
        buf[2] = (v >> 40) as u8;
        buf[3] = (v >> 32) as u8;
        buf[4] = (v >> 24) as u8;
        buf[5] = (v >> 16) as u8;
        buf[6] = (v >> 8) as u8;
        buf[7] = v as u8;
        8
    }
}

/// Split a UDP message into fragments no larger than `max_size` bytes on the
/// wire (Go `FragUDPMessage`). Returns the fragments in order, or an empty
/// vec if the payload, header or fragment count cannot fit.
pub fn frag_udp_message(m: &UdpMessage, max_size: usize) -> Vec<UdpMessage> {
    if m.data.len() > MAX_UDP_PAYLOAD {
        return Vec::new();
    }
    if m.size() <= max_size {
        return vec![m.clone()];
    }
    let max_payload = max_size.saturating_sub(m.header_size());
    if max_payload == 0 {
        return Vec::new();
    }
    let Ok(frag_count) = u8::try_from(m.data.len().div_ceil(max_payload)) else {
        return Vec::new();
    };
    (0..frag_count)
        .zip(m.data.chunks(max_payload))
        .map(|(frag_id, data)| UdpMessage {
            session_id: m.session_id,
            packet_id: m.packet_id,
            frag_id,
            frag_count,
            addr: m.addr.clone(),
            data: data.to_vec(),
        })
        .collect()
}

// Most tunneled QUIC packets need just two fragments. Keep their slots inline.
enum Fragments {
    Pair([Option<Vec<u8>>; 2]),
    Many(Vec<Option<Vec<u8>>>),
}

impl Fragments {
    fn slots(&mut self) -> &mut [Option<Vec<u8>>] {
        match self {
            Self::Pair(parts) => parts,
            Self::Many(parts) => parts,
        }
    }
}

struct Incomplete {
    packet_id: u16,
    session_id: u32,
    addr: String,
    expires: Instant,
    intervening: u8,
    fragments: Fragments,
    received: usize,
    bytes: usize,
}

/// Per-session window for interleaved QUIC DATAGRAMs, ordered by first arrival.
/// Packet IDs are random. Once a packet completes, even a full replay is
/// indistinguishable from a new datagram, so only failed IDs are quarantined.
#[derive(Default)]
pub struct Defragger {
    pending: VecDeque<Incomplete>,
    recent: VecDeque<(u16, Instant)>,
    bytes: usize,
    stats: Option<Arc<UdpStats>>,
}

impl Defragger {
    pub(crate) fn new(stats: Option<Arc<UdpStats>>) -> Self {
        Self {
            stats,
            ..Self::default()
        }
    }

    pub fn feed(&mut self, m: UdpMessage) -> Option<UdpMessage> {
        if m.frag_id >= m.frag_count || m.data.len() > MAX_UDP_PAYLOAD {
            return None;
        }
        if m.frag_count == 1 && self.pending.is_empty() {
            return Some(m);
        }
        self.feed_at(m, Instant::now())
    }

    fn feed_at(&mut self, m: UdpMessage, now: Instant) -> Option<UdpMessage> {
        // Expire before orphan and delivery-count eviction can release an ID.
        // Start quarantine at the original deadline so long-idle IDs can be reused.
        while let Some(packet) = self.pending.front() {
            if packet.expires > now {
                break;
            }
            self.retire(0, packet.expires)?;
        }
        while self
            .recent
            .front()
            .is_some_and(|&(_, expiry)| expiry <= now)
        {
            self.recent.pop_front();
        }

        // Only the newest entry can lack fragment zero. Allow contiguous reverse
        // order, but never carry an orphan tail across a different packet. A
        // colliding head and tail with no intervening packet remain ambiguous.
        if self.pending.back_mut().is_some_and(|p| {
            (m.frag_count == 1 || p.packet_id != m.packet_id) && p.fragments.slots()[0].is_none()
        }) {
            self.discard(self.pending.len() - 1)?;
        }
        let delivered = if m.frag_count == 1 {
            m
        } else {
            self.feed_fragment(m, now)?
        };

        // At high packet rates an ID may recur well before the TTL. Age only
        // on complete datagrams and release old heads without blocking ID reuse.
        for packet in &mut self.pending {
            packet.intervening += 1;
        }
        while self
            .pending
            .front()
            .is_some_and(|p| p.intervening >= EXPIRE_AFTER_DATAGRAMS)
        {
            self.discard(0)?;
        }
        Some(delivered)
    }

    fn remove(&mut self, index: usize) -> Option<Incomplete> {
        let packet = self.pending.remove(index)?;
        self.bytes -= packet.bytes;
        Some(packet)
    }

    fn discard(&mut self, index: usize) -> Option<Incomplete> {
        let packet = self.remove(index)?;
        if let Some(stats) = &self.stats {
            stats.reassembly_drops.fetch_add(1, Ordering::Relaxed);
        }
        Some(packet)
    }

    // Guard against late fragments after conflicts, expiry or eviction.
    fn retire(&mut self, index: usize, now: Instant) -> Option<()> {
        let packet = self.discard(index)?;
        if self.recent.len() == MAX_RECENT_IDS {
            self.recent.pop_front();
        }
        self.recent
            .push_back((packet.packet_id, now + REASSEMBLY_TTL));
        Some(())
    }

    fn feed_fragment(&mut self, mut m: UdpMessage, now: Instant) -> Option<UdpMessage> {
        if let Some(stats) = &self.stats {
            stats.fragments_received.fetch_add(1, Ordering::Relaxed);
        }
        let id = m.packet_id;
        let part = usize::from(m.frag_id);
        let total = usize::from(m.frag_count);
        let size = m.data.len();
        let Some(index) = self.pending.iter().position(|p| p.packet_id == id) else {
            if self.recent.iter().any(|&(recent, _)| recent == id) {
                return None;
            }
            // Missing tails must not block fresh packets for the entire TTL.
            while self.pending.len() == MAX_INCOMPLETE || self.bytes + size > MAX_RETAINED_BYTES {
                self.retire(0, now)?;
            }
            let mut fragments = if total == 2 {
                Fragments::Pair([None, None])
            } else {
                Fragments::Many(vec![None; total])
            };
            fragments.slots()[part] = Some(m.data);
            self.pending.push_back(Incomplete {
                packet_id: id,
                session_id: m.session_id,
                addr: m.addr,
                expires: now + REASSEMBLY_TTL,
                intervening: 0,
                fragments,
                received: 1,
                bytes: size,
            });
            self.bytes += size;
            return None;
        };

        let packet = &mut self.pending[index];
        let slots = packet.fragments.slots();
        if packet.session_id != m.session_id || packet.addr != m.addr || slots.len() != total {
            self.retire(index, now);
            return None;
        }
        if let Some(previous) = &slots[part] {
            if *previous != m.data {
                self.retire(index, now);
            }
            return None;
        }
        if packet.bytes + size > MAX_UDP_PAYLOAD || self.bytes + size > MAX_RETAINED_BYTES {
            self.retire(index, now);
            return None;
        }
        slots[part] = Some(m.data);
        packet.received += 1;
        packet.bytes += size;
        self.bytes += size;
        if packet.received < total {
            return None;
        }

        let mut packet = self.remove(index)?;
        let slots = packet.fragments.slots();
        m.data = slots[0].take()?;
        m.data.reserve_exact(packet.bytes - m.data.len());
        for data in &slots[1..] {
            m.data.extend_from_slice(data.as_deref()?);
        }
        m.frag_id = 0;
        m.frag_count = 1;
        if let Some(stats) = &self.stats {
            stats.reassembled.fetch_add(1, Ordering::Relaxed);
        }
        Some(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::UdpSnapshot;

    fn observed_defragger() -> (Defragger, Arc<UdpStats>) {
        let stats = Arc::new(UdpStats::default());
        (Defragger::new(Some(stats.clone())), stats)
    }

    fn msg(data: &[u8], frag_id: u8, frag_count: u8, packet_id: u16) -> UdpMessage {
        UdpMessage {
            session_id: 0xDEADBEEF,
            packet_id,
            frag_id,
            frag_count,
            addr: "example.com:53".into(),
            data: data.to_vec(),
        }
    }

    #[test]
    fn udp_message_roundtrip() {
        let m = msg(b"hello world", 0, 1, 0);
        let mut buf = vec![0u8; m.size()];
        let n = m.serialize(&mut buf).unwrap();
        assert_eq!(n, m.size());
        let parsed = UdpMessage::parse(&buf[..n]).unwrap();
        assert_eq!(parsed.session_id, m.session_id);
        assert_eq!(parsed.addr, m.addr);
        assert_eq!(parsed.data, m.data);
    }

    #[test]
    fn udp_message_rejects_out_of_range_fragment_ids() {
        let m = msg(b"tail", 254, 255, 7);
        let mut buf = vec![0; m.size()];
        m.serialize(&mut buf).unwrap();
        assert!(UdpMessage::parse(&buf).is_some());
        for (id, count) in [(0, 0), (1, 1), (2, 2), (3, 2), (255, 255)] {
            buf[6..8].copy_from_slice(&[id, count]);
            assert!(UdpMessage::parse(&buf).is_none(), "accepted {id}/{count}");
        }
    }

    #[test]
    fn udp_message_rejects_truncated_and_empty_data() {
        // No payload after the address is invalid (Go uses `<=`).
        let m = msg(b"", 0, 1, 0);
        let mut buf = vec![0u8; m.size() + 1];
        let n = m.serialize(&mut buf).unwrap();
        assert!(UdpMessage::parse(&buf[..n]).is_none());
        // Truncated header.
        assert!(UdpMessage::parse(&[0u8; 4]).is_none());
    }

    #[test]
    fn frag_then_defrag_reassembles() {
        let payload: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        let m = msg(&payload, 0, 1, 7);
        // Force fragmentation with a small max size.
        let frags = frag_udp_message(&m, m.header_size() + 100);
        assert!(frags.len() > 1);
        assert!(frags.iter().all(|f| f.frag_count as usize == frags.len()));

        let mut d = Defragger::default();
        let mut out = None;
        for f in frags {
            if let Some(full) = d.feed(f) {
                out = Some(full);
            }
        }
        let full = out.expect("reassembled");
        assert_eq!(full.data, payload);
        assert_eq!(full.frag_count, 1);
    }

    #[test]
    fn defrag_passes_through_unfragmented() {
        let m = msg(b"single", 0, 1, 0);
        let mut d = Defragger::default();
        let out = d.feed(m).unwrap();
        assert_eq!(out.data, b"single");
    }

    #[test]
    fn defrag_interleaved_packets_in_either_completion_order() {
        for (first, second) in [(1, 2), (2, 1)] {
            let (mut d, stats) = observed_defragger();
            assert!(d.feed(msg(b"A", 0, 2, 1)).is_none());
            assert!(d.feed(msg(b"B", 0, 2, 2)).is_none());
            assert_eq!(d.feed(msg(b"single", 0, 1, 0)).unwrap().data, b"single");
            for id in [first, second] {
                let out = d.feed(msg(&[id as u8], 1, 2, id)).unwrap();
                assert_eq!(out.packet_id, id);
                assert_eq!((out.frag_id, out.frag_count), (0, 1));
                assert_eq!(out.data, [b'A' + id as u8 - 1, id as u8]);
            }
            assert!(d.pending.is_empty());
            assert_eq!(d.bytes, 0);
            assert_eq!(
                stats.snapshot(),
                UdpSnapshot {
                    fragments_received: 4,
                    reassembled: 2,
                    ..UdpSnapshot::default()
                }
            );
        }
    }

    #[test]
    fn defrag_discards_both_orphans_in_a1_b1_a0_b0_order() {
        let (mut d, stats) = observed_defragger();
        for fragment in [
            msg(b"A1", 1, 2, 1),
            msg(b"B1", 1, 2, 2),
            msg(b"A0", 0, 2, 1),
            msg(b"B0", 0, 2, 2),
        ] {
            assert!(d.feed(fragment).is_none());
        }
        assert_eq!(d.pending.len(), 2);
        assert_eq!(d.bytes, 4);
        assert_eq!(
            stats.snapshot(),
            UdpSnapshot {
                fragments_received: 4,
                reassembly_drops: 2,
                ..UdpSnapshot::default()
            }
        );
        // Only the heads survived. Neither can inherit an earlier packet's tail.
        assert_eq!(d.feed(msg(b"x", 1, 2, 1)).unwrap().data, b"A0x");
        assert_eq!(d.feed(msg(b"y", 1, 2, 2)).unwrap().data, b"B0y");
        assert_eq!(stats.snapshot().reassembled, 2);
        assert_eq!(stats.snapshot().reassembly_drops, 2);
    }

    #[test]
    fn defrag_accepts_random_id_reuse_after_completion() {
        let mut d = Defragger::default();
        for (id, byte) in [(7, 1), (8, 2), (7, 3), (7, 4)] {
            assert!(d.feed(msg(&[byte; 1100], 0, 2, id)).is_none());
            let out = d.feed(msg(&[byte; 100], 1, 2, id)).unwrap();
            assert_eq!(out.data, [byte; 1200]);
        }
    }

    #[test]
    fn defrag_forgets_heads_after_four_other_datagrams() {
        for fragmented in [false, true] {
            let (mut d, stats) = observed_defragger();
            assert!(d.feed(msg(b"stale", 0, 2, 20)).is_none());
            for id in 1..=4 {
                if fragmented {
                    assert!(d.feed(msg(b"x", 0, 2, id)).is_none());
                    assert!(d.feed(msg(b"y", 1, 2, id)).is_some());
                } else {
                    assert!(d.feed(msg(b"whole", 0, 1, 0)).is_some());
                }
            }
            assert_eq!(d.bytes, 0);
            assert_eq!(stats.snapshot().reassembly_drops, 1);
            assert!(d.feed(msg(b"tail", 1, 2, 20)).is_none());
            assert_eq!(d.feed(msg(b"fresh", 0, 2, 20)).unwrap().data, b"freshtail");
        }
    }

    #[test]
    fn defrag_quarantines_expired_heads_before_four_whole_datagrams() {
        let (mut d, stats) = observed_defragger();
        let start = Instant::now();
        let late = start + REASSEMBLY_TTL + Duration::from_millis(1);
        assert!(d.feed_at(msg(b"old", 0, 2, 7), start).is_none());
        for _ in 0..4 {
            let whole = d.feed_at(msg(b"whole", 0, 1, 0), late).unwrap();
            assert_eq!(whole.data, b"whole");
        }
        assert!(d.feed_at(msg(b" old tail", 1, 2, 7), late).is_none());
        let mixed = d.feed_at(msg(b"new", 0, 2, 7), late);
        assert!(mixed.is_none(), "mixed packet: {mixed:?}");
        assert_eq!(d.bytes, 0);
        assert_eq!(
            stats.snapshot(),
            UdpSnapshot {
                fragments_received: 3,
                reassembly_drops: 1,
                ..UdpSnapshot::default()
            }
        );

        // The guard starts at the original deadline, even on lazy expiry.
        let reuse = start + REASSEMBLY_TTL * 2;
        assert!(d.feed_at(msg(b"new", 0, 2, 7), reuse).is_none());
        let out = d.feed_at(msg(b" tail", 1, 2, 7), reuse).unwrap();
        assert_eq!(out.data, b"new tail");
    }

    #[test]
    fn defrag_quarantines_expired_orphans_before_another_fragment() {
        let (mut d, stats) = observed_defragger();
        let start = Instant::now();
        let expiry = start + REASSEMBLY_TTL;
        assert!(d.feed_at(msg(b"old tail", 1, 2, 7), start).is_none());
        assert!(d.feed_at(msg(b"B", 0, 2, 8), expiry).is_none());
        assert!(d.feed_at(msg(b"late", 0, 2, 7), expiry).is_none());
        assert!(d.feed_at(msg(b"new tail", 1, 2, 7), expiry).is_none());
        assert_eq!(d.feed_at(msg(b"!", 1, 2, 8), expiry).unwrap().data, b"B!");
        assert_eq!(stats.snapshot().reassembly_drops, 1);
        assert_eq!(stats.snapshot().reassembled, 1);
    }

    #[test]
    fn defrag_keeps_four_interleaved_packets_until_completion() {
        let mut d = Defragger::default();
        for id in 1..=4 {
            assert!(d.feed(msg(&[id as u8], 0, 2, id)).is_none());
        }
        for id in (1..=4).rev() {
            let out = d.feed(msg(b"!", 1, 2, id)).unwrap();
            assert_eq!(out.data, [id as u8, b'!']);
        }
    }

    #[test]
    fn defrag_drops_orphan_before_another_packet() {
        let mut d = Defragger::default();
        assert!(d.feed(msg(&[4; 100], 1, 2, 9)).is_none());
        assert!(d.feed(msg(&[5; 1100], 0, 2, 10)).is_none());
        assert_eq!(d.feed(msg(&[5; 100], 1, 2, 10)).unwrap().data, [5; 1200]);
        assert!(d.feed(msg(&[6; 1100], 0, 2, 9)).is_none());
        assert_eq!(d.feed(msg(&[6; 100], 1, 2, 9)).unwrap().data, [6; 1200]);
        assert_eq!(d.bytes, 0);
    }

    #[test]
    fn defrag_drops_orphan_on_completion_or_whole_packet() {
        let mut d = Defragger::default();
        assert!(d.feed(msg(b"A", 0, 2, 10)).is_none());
        assert!(d.feed(msg(b"stale", 1, 2, 9)).is_none());
        assert_eq!(d.feed(msg(b"B", 1, 2, 10)).unwrap().data, b"AB");
        assert_eq!(d.bytes, 0);
        assert!(d.feed(msg(b"stale", 1, 2, 9)).is_none());
        assert_eq!(d.feed(msg(b"whole", 0, 1, 0)).unwrap().data, b"whole");
        assert_eq!(d.bytes, 0);
        assert!(d.feed(msg(b"fresh", 0, 2, 9)).is_none());
        assert_eq!(d.feed(msg(b" tail", 1, 2, 9)).unwrap().data, b"fresh tail");
    }

    #[test]
    fn defrag_ignores_identical_fragments_while_pending() {
        let (mut d, stats) = observed_defragger();
        for _ in 0..2 {
            assert!(d.feed(msg(b"tail", 1, 2, 7)).is_none());
            assert!(d.feed(msg(b"tail", 1, 2, 7)).is_none());
            assert_eq!(d.bytes, 4);
            assert_eq!(d.feed(msg(b"head", 0, 2, 7)).unwrap().data, b"headtail");
            assert_eq!(d.bytes, 0);
        }
        assert!(d.recent.is_empty());
        assert_eq!(stats.snapshot().fragments_received, 6);
        assert_eq!(stats.snapshot().reassembled, 2);
        assert_eq!(stats.snapshot().reassembly_drops, 0);
    }

    #[test]
    fn defrag_conflicts_discard_only_the_ambiguous_packet() {
        let head = msg(b"first", 0, 2, 1);
        let tail = msg(b"last", 1, 2, 1);
        let mut other_session = tail.clone();
        other_session.session_id += 1;
        let mut other_addr = tail.clone();
        other_addr.addr = "other.example:53".into();
        for conflict in [
            other_session,
            other_addr,
            msg(b"wrong count", 2, 3, 1),
            msg(b"different", 0, 2, 1),
        ] {
            let (mut d, stats) = observed_defragger();
            assert!(d.feed(head.clone()).is_none());
            assert!(d.feed(msg(b"x", 0, 2, 2)).is_none());
            assert!(d.feed(conflict).is_none());
            assert!(d.feed(tail.clone()).is_none());
            assert!(d.feed(head.clone()).is_none());
            assert_eq!(d.bytes, 1);
            assert_eq!(d.feed(msg(b"y", 1, 2, 2)).unwrap().data, b"xy");
            assert_eq!(stats.snapshot().reassembly_drops, 1);
            assert_eq!(stats.snapshot().reassembled, 1);
        }
    }

    #[test]
    fn defrag_rejects_invalid_numbers_and_oversized_payloads() {
        let mut d = Defragger::default();
        for (index, count) in [(0, 0), (1, 1), (2, 2), (255, 255)] {
            assert!(d.feed(msg(b"x", index, count, 1)).is_none());
        }
        let large = vec![0; MAX_UDP_PAYLOAD + 1];
        assert!(d.feed(msg(&large, 0, 1, 0)).is_none());
        assert!(d
            .feed(msg(&large[..MAX_UDP_PAYLOAD - 1], 0, 2, 1))
            .is_none());
        assert!(d.feed(msg(b"xx", 1, 2, 1)).is_none());
        assert!(d.pending.is_empty());
        assert_eq!(d.bytes, 0);
    }

    #[test]
    fn defrag_bounds_packet_count_and_retained_payload() {
        let (mut d, stats) = observed_defragger();
        for id in 1..=MAX_INCOMPLETE as u16 + 1 {
            assert!(d.feed(msg(b"x", 0, 2, id)).is_none());
        }
        assert_eq!(d.pending.len(), MAX_INCOMPLETE);
        assert!(d.feed(msg(b"late", 1, 2, 1)).is_none());
        assert_eq!(stats.snapshot().reassembly_drops, 1);
        assert_eq!(d.feed(msg(b"y", 1, 2, 2)).unwrap().data, b"xy");

        let (mut d, stats) = observed_defragger();
        let chunk = vec![0; MAX_RETAINED_BYTES / 4];
        for id in 1..=4 {
            assert!(d.feed(msg(&chunk, 0, 2, id)).is_none());
        }
        assert_eq!(d.bytes, MAX_RETAINED_BYTES);
        assert!(d.feed(msg(b"x", 1, 2, 1)).is_none());
        assert_eq!(d.bytes, MAX_RETAINED_BYTES - chunk.len());
        assert_eq!(stats.snapshot().reassembly_drops, 1);
        assert_eq!(
            d.feed(msg(b"y", 1, 2, 2)).unwrap().data.len(),
            chunk.len() + 1
        );
    }

    #[test]
    fn defrag_expiry_starts_at_first_arrival_and_recent_ids_are_bounded() {
        let (mut d, stats) = observed_defragger();
        let start = Instant::now();
        let later = start + REASSEMBLY_TTL / 2;
        let expiry = start + REASSEMBLY_TTL;
        assert!(d.feed_at(msg(b"a", 0, 3, 1), start).is_none());
        assert!(d.feed_at(msg(b"b", 1, 3, 1), later).is_none());
        assert!(d.feed_at(msg(b"c", 2, 3, 1), expiry).is_none());
        // The delayed tail must not seed a new packet with a reused ID.
        assert!(d.feed_at(msg(b"X", 0, 3, 1), expiry).is_none());
        assert!(d.feed_at(msg(b"Y", 1, 3, 1), expiry).is_none());
        assert_eq!(d.bytes, 0);
        assert_eq!(stats.snapshot().fragments_received, 5);
        assert_eq!(stats.snapshot().reassembly_drops, 1);
        assert_eq!(stats.snapshot().reassembled, 0);
        for id in 2..=MAX_RECENT_IDS as u16 + 2 {
            assert!(d.feed_at(msg(b"x", 0, 2, id), expiry).is_none());
            assert!(d.feed_at(msg(b"conflict", 0, 2, id), expiry).is_none());
        }
        assert_eq!(d.recent.len(), MAX_RECENT_IDS);
        let reuse = expiry + REASSEMBLY_TTL;
        assert!(d.feed_at(msg(b"y", 1, 2, 3), reuse).is_none());
        assert!(d.recent.is_empty());
        assert_eq!(d.feed_at(msg(b"x", 0, 2, 3), reuse).unwrap().data, b"xy");
        assert_eq!(d.bytes, 0);
    }

    #[test]
    fn defrag_allows_id_reuse_after_a_long_idle_gap() {
        let mut d = Defragger::default();
        let start = Instant::now();
        let reuse = start + REASSEMBLY_TTL * 2;
        assert!(d.feed_at(msg(b"old", 0, 2, 7), start).is_none());
        assert!(d.feed_at(msg(b"new", 0, 2, 7), reuse).is_none());
        let out = d.feed_at(msg(b" tail", 1, 2, 7), reuse).unwrap();
        assert_eq!(out.data, b"new tail");
    }

    #[test]
    fn fragment_count_fits_one_byte_without_truncating_large_datagrams() {
        let payload: Vec<_> = (0..MAX_UDP_PAYLOAD).map(|i| i as u8).collect();
        let packet = msg(&payload, 0, 1, 42);
        let header = packet.header_size();
        assert!(frag_udp_message(&packet, header).is_empty());
        assert!(frag_udp_message(&packet, header + 256).is_empty());
        let fragments = frag_udp_message(&packet, header + 257);
        assert_eq!(fragments.len(), 255);
        let mut d = Defragger::default();
        let out = fragments.into_iter().rev().find_map(|f| d.feed(f)).unwrap();
        assert_eq!(out.data, payload);
        assert_eq!(d.bytes, 0);
    }
}
