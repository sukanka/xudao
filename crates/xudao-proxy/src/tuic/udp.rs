use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::time::{Instant, timeout_at};

use super::Flow;
use super::wire::{self, Address, Host, MAX_FRAGMENTS, MAX_PAYLOAD, NO_ADDRESS, PACKET_HEADER_LEN};
use crate::error::{ProxyError, Result};
use crate::target::{Target, TargetHost};
use crate::udp::UdpSession;

const MAX_SENT_FRAME: usize = 1_200;
const MAX_INCOMPLETE: usize = 4;
const MAX_RETAINED_BYTES: usize = 128 * 1024;
const MAX_RECENT_IDS: usize = 64;
const REASSEMBLY_TTL: Duration = Duration::from_secs(2);
const RECEIVE_BURST: usize = 32;

pub(super) struct Session {
    flow: Flow,
    target: Target,
    encoded_target: Vec<u8>,
    next_packet_id: u16,
    reassembly: Reassembly,
}

impl Session {
    pub(super) fn new(flow: Flow, target: &Target, encoded_target: Vec<u8>) -> Self {
        Self {
            flow,
            target: target.clone(),
            encoded_target,
            next_packet_id: 0,
            reassembly: Reassembly::new(),
        }
    }
}

#[async_trait]
impl UdpSession for Session {
    async fn send(&mut self, payload: &[u8]) -> Result<()> {
        self.reassembly.expire(Instant::now());
        let connection = &self.flow.connection;
        let limit = connection
            .max_datagram_size()
            .ok_or_else(datagrams_unsupported)?;
        let fragments = Outgoing::new(payload, &self.encoded_target, self.next_packet_id, limit)?;
        // A canceled send may already have queued some fragments.
        self.next_packet_id = self.next_packet_id.wrapping_add(1);
        for frame in fragments {
            connection
                .send_datagram_wait(frame)
                .await
                .map_err(send_error)?;
        }
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        let mut skipped = 0;
        loop {
            let read = self.flow.connection.read_datagram();
            let result = if let Some(deadline) = self.reassembly.next_expiry() {
                match timeout_at(deadline, read).await {
                    Ok(result) => result,
                    Err(_) => {
                        self.reassembly.expire(Instant::now());
                        continue;
                    }
                }
            } else {
                read.await
            };
            let frame = result.map_err(|_| {
                ProxyError::Connect("TUIC connection closed while receiving UDP".to_owned())
            })?;
            if let Some(payload) = self
                .reassembly
                .receive(&frame, &self.target, Instant::now())
            {
                return Ok(payload);
            }
            skipped += 1;
            if skipped == RECEIVE_BURST {
                tokio::task::yield_now().await;
                skipped = 0;
            }
        }
    }
}

fn datagrams_unsupported() -> ProxyError {
    ProxyError::Unsupported("TUIC native UDP requires QUIC DATAGRAM support".to_owned())
}

fn send_error(error: quinn::SendDatagramError) -> ProxyError {
    match error {
        quinn::SendDatagramError::UnsupportedByPeer | quinn::SendDatagramError::Disabled => {
            datagrams_unsupported()
        }
        quinn::SendDatagramError::TooLarge => {
            ProxyError::Protocol("TUIC UDP fragment exceeds the QUIC datagram limit".to_owned())
        }
        quinn::SendDatagramError::ConnectionLost(_) => {
            ProxyError::Connect("TUIC connection closed while sending UDP".to_owned())
        }
    }
}

struct Outgoing<'a> {
    remaining: &'a [u8],
    address: &'a [u8],
    first_capacity: usize,
    later_capacity: usize,
    packet_id: u16,
    total: u8,
    index: u8,
}

impl<'a> Outgoing<'a> {
    fn new(payload: &'a [u8], address: &'a [u8], packet_id: u16, limit: usize) -> Result<Self> {
        if payload.len() > MAX_PAYLOAD {
            return Err(ProxyError::Protocol(format!(
                "TUIC UDP payload exceeds {MAX_PAYLOAD} bytes"
            )));
        }
        let limit = limit.min(MAX_SENT_FRAME);
        let first_capacity = limit
            .checked_sub(PACKET_HEADER_LEN + address.len())
            .ok_or_else(|| {
                ProxyError::Protocol(
                    "QUIC datagram limit is too small for the TUIC address".to_owned(),
                )
            })?;
        // Every encoded target is longer than the one-byte None address.
        let later_capacity = limit - PACKET_HEADER_LEN - 1;
        let total = 1 + payload
            .len()
            .saturating_sub(first_capacity)
            .div_ceil(later_capacity);
        if total > MAX_FRAGMENTS {
            return Err(ProxyError::Protocol(format!(
                "TUIC UDP payload requires more than {MAX_FRAGMENTS} fragments at the QUIC datagram limit"
            )));
        }
        Ok(Self {
            remaining: payload,
            address,
            first_capacity,
            later_capacity,
            packet_id,
            total: total as u8,
            index: 0,
        })
    }
}

impl Iterator for Outgoing<'_> {
    type Item = Bytes;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index == self.total {
            return None;
        }
        let (address, capacity) = if self.index == 0 {
            (self.address, self.first_capacity)
        } else {
            (&[NO_ADDRESS][..], self.later_capacity)
        };
        let (payload, remaining) = self.remaining.split_at(self.remaining.len().min(capacity));
        let mut out = Vec::with_capacity(PACKET_HEADER_LEN + address.len() + payload.len());
        wire::put_packet_header(
            &mut out,
            self.packet_id,
            self.total,
            self.index,
            payload.len() as u16,
        );
        out.extend_from_slice(address);
        out.extend_from_slice(payload);
        self.index += 1;
        self.remaining = remaining;
        Some(Bytes::from(out))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VerifiedSource {
    Ip(IpAddr),
    Domain,
}

fn verify_source(source: Address<'_>, target: &Target) -> Option<VerifiedSource> {
    if source.port != target.port {
        return None;
    }
    match (&target.host, source.host) {
        (TargetHost::Ip(target), Host::Ip(ip)) if target.to_canonical() == ip.to_canonical() => {
            Some(VerifiedSource::Ip(ip.to_canonical()))
        }
        (TargetHost::Domain(_), Host::Ip(ip)) => Some(VerifiedSource::Ip(ip.to_canonical())),
        (TargetHost::Domain(target), Host::Domain(domain)) => {
            let target = target.strip_suffix('.').unwrap_or(target);
            let domain = domain.strip_suffix('.').unwrap_or(domain);
            target
                .eq_ignore_ascii_case(domain)
                .then_some(VerifiedSource::Domain)
        }
        _ => None,
    }
}

struct Incomplete {
    id: u16,
    total: usize,
    expires: Instant,
    source: Option<VerifiedSource>,
    bytes: usize,
    count: usize,
    fragments: [Option<Box<[u8]>>; MAX_FRAGMENTS],
}

impl Incomplete {
    fn new(id: u16, total: usize, expires: Instant) -> Self {
        Self {
            id,
            total,
            expires,
            source: None,
            bytes: 0,
            count: 0,
            fragments: [const { None }; MAX_FRAGMENTS],
        }
    }
}

struct Reassembly {
    packets: Vec<Incomplete>,
    recent: VecDeque<(u16, Instant)>,
    bytes: usize,
}

impl Reassembly {
    fn new() -> Self {
        Self {
            packets: Vec::with_capacity(MAX_INCOMPLETE),
            recent: VecDeque::with_capacity(MAX_RECENT_IDS),
            bytes: 0,
        }
    }

    fn remove(&mut self, index: usize) -> Incomplete {
        let packet = self.packets.swap_remove(index);
        self.bytes -= packet.bytes;
        packet
    }

    fn next_expiry(&self) -> Option<Instant> {
        self.packets.iter().map(|packet| packet.expires).min()
    }

    fn expire(&mut self, now: Instant) {
        let mut index = 0;
        while index < self.packets.len() {
            if self.packets[index].expires <= now {
                self.remove(index);
            } else {
                index += 1;
            }
        }
        while self
            .recent
            .front()
            .is_some_and(|&(_, expires)| expires <= now)
        {
            self.recent.pop_front();
        }
    }

    // Briefly suppress late fragments for completed or ambiguous packet IDs.
    fn remember(&mut self, id: u16, now: Instant) {
        if self.recent.len() == MAX_RECENT_IDS {
            self.recent.pop_front();
        }
        self.recent.push_back((id, now + REASSEMBLY_TTL));
    }

    fn receive(&mut self, frame: &[u8], target: &Target, now: Instant) -> Option<Vec<u8>> {
        self.expire(now);
        let fragment = wire::read_fragment(frame)?;
        let id = fragment.packet_id;
        if self.recent.iter().any(|&(recent, _)| recent == id) {
            return None;
        }
        let existing = self.packets.iter().position(|packet| packet.id == id);
        let source = fragment
            .source
            .and_then(|address| verify_source(address, target));
        if fragment.index == 0 && source.is_none() {
            if let Some(index) = existing {
                self.remove(index);
            }
            self.remember(id, now);
            return None;
        }

        let size = fragment.payload.len();
        let index = if let Some(index) = existing {
            let packet = &self.packets[index];
            let previous = packet.fragments[fragment.index].as_deref();
            let conflict = packet.total != fragment.total
                || previous.is_some_and(|data| {
                    data != fragment.payload || (fragment.index == 0 && packet.source != source)
                });
            let too_large = previous.is_none() && packet.bytes + size > MAX_PAYLOAD;
            if conflict || too_large {
                self.remove(index);
                self.remember(id, now);
                return None;
            }
            if previous.is_some() || self.bytes + size > MAX_RETAINED_BYTES {
                return None;
            }
            index
        } else {
            if fragment.total == 1 {
                self.remember(id, now);
                return Some(fragment.payload.to_vec());
            }
            if self.packets.len() == MAX_INCOMPLETE || self.bytes + size > MAX_RETAINED_BYTES {
                return None;
            }
            self.packets
                .push(Incomplete::new(id, fragment.total, now + REASSEMBLY_TTL));
            self.packets.len() - 1
        };

        let packet = &mut self.packets[index];
        if source.is_some() {
            packet.source = source;
        }
        // Retain only the checked payload, since a Quinn Bytes slice can share a larger buffer.
        packet.fragments[fragment.index] = Some(Box::from(fragment.payload));
        packet.count += 1;
        packet.bytes += size;
        self.bytes += size;
        if packet.count != packet.total {
            return None;
        }

        let packet = self.remove(index);
        self.remember(id, now);
        let mut payload = Vec::with_capacity(packet.bytes);
        for data in packet.fragments[..packet.total].iter().flatten() {
            payload.extend_from_slice(data);
        }
        Some(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: &[u8] = &[1, 192, 0, 2, 9, 0, 53];

    fn frame(id: u16, total: u8, index: u8, address: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        wire::put_packet_header(&mut frame, id, total, index, payload.len() as u16);
        frame.extend_from_slice(if index == 0 { address } else { &[NO_ADDRESS] });
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn outbound_frames_fit_the_address_and_current_limit() {
        let domain = "a".repeat(255);
        let target = Target::new(TargetHost::Domain(domain.clone()), 53).unwrap();
        let mut address = Vec::new();
        wire::put_address(&mut address, &target).unwrap();
        let payload = vec![7; MAX_PAYLOAD];
        for (len, limit, total) in [
            (0, 269, 1),
            (1, 269, 2),
            (1, 270, 1),
            (931, 1200, 1),
            (932, 1200, 2),
            (MAX_PAYLOAD, 1040, 64),
            (MAX_PAYLOAD, 1400, 56),
        ] {
            let frames = Outgoing::new(&payload[..len], &address, 0xbeef, limit).unwrap();
            let mut restored = Vec::new();
            let mut count = 0;
            for (i, frame) in frames.enumerate() {
                assert!(frame.len() <= limit.min(MAX_SENT_FRAME));
                let fragment = wire::read_fragment(&frame).unwrap();
                assert_eq!(fragment.packet_id, 0xbeef);
                assert_eq!(fragment.total, total);
                assert_eq!(fragment.index, i);
                assert_eq!(
                    fragment.source,
                    (i == 0).then_some(Address {
                        host: Host::Domain(&domain),
                        port: 53,
                    })
                );
                restored.extend_from_slice(fragment.payload);
                count += 1;
            }
            assert_eq!(count, total);
            assert_eq!(restored, payload[..len]);
        }
        assert!(Outgoing::new(&[], &address, 0, 268).is_err());
        assert!(Outgoing::new(&payload, &address, 0, 1038).is_err());
        assert!(Outgoing::new(&[0; MAX_PAYLOAD + 1], &address, 0, 1200).is_err());
    }

    #[test]
    fn reassembles_in_order_and_drops_repeated_fragments() {
        let target = Target::parse_authority("192.0.2.9:53").unwrap();
        let now = Instant::now();
        let mut state = Reassembly::new();
        let frames = [
            frame(17, 3, 0, V4, b"first"),
            frame(17, 3, 1, V4, b"-"),
            frame(17, 3, 2, V4, b"last"),
        ];
        assert_eq!(state.receive(&frames[2], &target, now), None);
        assert_eq!(state.receive(&frames[2], &target, now), None);
        assert_eq!(state.bytes, 4);
        assert_eq!(state.receive(&frames[0], &target, now), None);
        let empty = frame(18, 1, 0, V4, b"");
        assert_eq!(state.receive(&empty, &target, now), Some(Vec::new()));
        assert_eq!(state.receive(&empty, &target, now), None);
        assert_eq!(
            state.receive(&frames[1], &target, now),
            Some(b"first-last".to_vec())
        );
        assert_eq!(state.receive(&frames[2], &target, now), None);
        assert_eq!(state.bytes, 0);
        assert!(state.packets.is_empty());
    }

    #[test]
    fn overlapping_fragments_and_conflicting_counts_discard_the_packet() {
        let target = Target::parse_authority("192.0.2.9:53").unwrap();
        let now = Instant::now();
        let mut state = Reassembly::new();
        for (id, conflict) in [
            (1, frame(1, 2, 0, V4, b"overlap")),
            (2, frame(2, 3, 1, V4, b"different count")),
            (3, frame(3, 1, 0, V4, b"unfragmented")),
        ] {
            let first = frame(id, 2, 0, V4, b"first");
            let last = frame(id, 2, 1, V4, b"last");
            assert_eq!(state.receive(&first, &target, now), None);
            assert_eq!(state.receive(&conflict, &target, now), None);
            assert_eq!(state.receive(&last, &target, now), None);
            assert_eq!(state.receive(&first, &target, now), None);
            assert!(state.packets.is_empty());
            assert_eq!(state.bytes, 0);
        }
    }

    #[test]
    fn accepts_only_matching_sources() {
        let v4 = Target::parse_authority("192.0.2.9:53").unwrap();
        let mapped = Target::parse_authority("[::ffff:192.0.2.9]:53").unwrap();
        let domain = Target::parse_authority("E.test.:53").unwrap();
        let mut mapped_addr = Vec::new();
        wire::put_address(&mut mapped_addr, &mapped).unwrap();
        let now = Instant::now();
        let mut state = Reassembly::new();
        let v4_reply = [1, 192, 0, 2, 9, 0, 53];
        let other_ip = [1, 192, 0, 2, 10, 0, 53];
        let other_port = [1, 192, 0, 2, 9, 0, 54];
        let domain_reply = b"\x00\x06e.test\x00\x35";
        let wrong_domain = b"\x00\x06x.test\x00\x35";
        for (id, target, reply, accepted) in [
            (1, &v4, &mapped_addr[..], true),
            (2, &mapped, &v4_reply, true),
            (3, &v4, &other_ip, false),
            (4, &v4, &other_port, false),
            (5, &v4, &domain_reply[..], false),
            (6, &domain, &other_ip, true),
            (7, &domain, &domain_reply[..], true),
            (8, &domain, &wrong_domain[..], false),
            (9, &domain, &other_port, false),
        ] {
            let data = frame(id, 1, 0, reply, b"reply");
            assert_eq!(
                state.receive(&data, target, now),
                accepted.then(|| b"reply".to_vec())
            );
        }

        assert_eq!(state.receive(&frame(10, 2, 1, V4, b"last"), &v4, now), None);
        assert_eq!(
            state.receive(&frame(10, 2, 0, &other_ip, b"first"), &v4, now),
            None
        );
        assert_eq!(
            state.receive(&frame(10, 2, 0, V4, b"first"), &v4, now),
            None
        );
        assert_eq!(
            state.receive(&frame(11, 2, 0, V4, b"first"), &domain, now),
            None
        );
        assert_eq!(
            state.receive(&frame(11, 2, 0, &other_ip, b"first"), &domain, now),
            None
        );
        assert_eq!(
            state.receive(&frame(11, 2, 1, V4, b"last"), &domain, now),
            None
        );
        assert_eq!(state.bytes, 0);
    }

    #[test]
    fn incomplete_capacity_and_expiry_are_bounded_from_first_fragment() {
        let target = Target::parse_authority("192.0.2.9:53").unwrap();
        let start = Instant::now();
        let later = start + Duration::from_secs(1);
        let mut state = Reassembly::new();
        for id in 0..5 {
            assert_eq!(
                state.receive(&frame(id, 3, 0, V4, b"x"), &target, start),
                None
            );
        }
        assert_eq!(state.packets.len(), MAX_INCOMPLETE);
        assert_eq!(state.bytes, 4);
        assert_eq!(
            state.receive(&frame(0, 3, 1, V4, b"y"), &target, later),
            None
        );
        assert_eq!(state.next_expiry(), Some(start + REASSEMBLY_TTL));
        state.expire(start + REASSEMBLY_TTL);
        assert!(state.packets.is_empty());
        assert_eq!(state.bytes, 0);
        let now = start + REASSEMBLY_TTL;
        assert_eq!(state.receive(&frame(4, 2, 0, V4, b"x"), &target, now), None);
        assert_eq!(
            state.receive(&frame(4, 2, 1, V4, b"y"), &target, now),
            Some(b"xy".to_vec())
        );
    }

    #[test]
    fn enforces_association_and_packet_byte_limits() {
        let target = Target::parse_authority("192.0.2.9:53").unwrap();
        let start = Instant::now();
        let later = start + Duration::from_secs(1);
        let mut state = Reassembly::new();
        let chunk = [0; 1200];
        for index in 0..54 {
            assert_eq!(
                state.receive(&frame(1, 64, index, V4, &chunk), &target, start),
                None
            );
            assert_eq!(
                state.receive(&frame(2, 64, index, V4, &chunk), &target, later),
                None
            );
        }
        assert_eq!(state.bytes, 129_600);
        assert_eq!(
            state.receive(&frame(3, 2, 0, V4, &chunk), &target, later),
            None
        );
        assert_eq!(state.bytes, 130_800);
        assert_eq!(
            state.receive(&frame(3, 2, 1, V4, &[0; 273]), &target, later),
            None
        );
        assert_eq!(state.bytes, 130_800);
        let now = start + REASSEMBLY_TTL;
        assert_eq!(
            state.receive(&frame(2, 64, 54, V4, &chunk), &target, now),
            None
        );
        assert_eq!(state.bytes, 1200);
        assert_eq!(
            state
                .receive(&frame(3, 2, 1, V4, &[0; 273]), &target, now)
                .unwrap()
                .len(),
            1473
        );
        assert_eq!(state.bytes, 0);
    }

    #[test]
    fn completed_history_stays_bounded_and_expires() {
        let target = Target::parse_authority("192.0.2.9:53").unwrap();
        let now = Instant::now();
        let mut state = Reassembly::new();
        for id in 0..=MAX_RECENT_IDS as u16 {
            assert_eq!(
                state.receive(&frame(id, 1, 0, V4, b"x"), &target, now),
                Some(vec![b'x'])
            );
        }
        assert_eq!(state.recent.len(), MAX_RECENT_IDS);
        state.expire(now + REASSEMBLY_TTL);
        assert!(state.recent.is_empty());
    }
}
