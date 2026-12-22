//! Deterministic frame builders shared by host parser tests and the ignored
//! `BPF_PROG_TEST_RUN` harness.
//!
//! Every builder allocates a small owned frame, so it is test-only. The
//! corpus covers the ADR 0010 parse matrix: IPv4/IPv6 TCP and UDP, DNS, QUIC,
//! fragments, extension headers, VLAN/MPLS/PPPoE, IPv4 options, truncation,
//! and unsupported protocols.

use std::vec::Vec;

use crate::abi::{AddrV4, AddrV6};
use crate::parser::{Address, Frame, Packet, Punt};

const SRC_V4: AddrV4 = [192, 0, 2, 1];
const DST_V4: AddrV4 = [203, 0, 113, 2];
const SRC_V6: AddrV6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const DST_V6: AddrV6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

/// Host view over a byte slice with an independent declared frame length.
pub(crate) struct View<'a> {
    bytes: &'a [u8],
    len: usize,
}

/// Views `bytes` with `len == bytes.len()`.
pub(crate) fn view(bytes: &[u8]) -> View<'_> {
    view_with_len(bytes, bytes.len())
}

/// Views `bytes` with an arbitrary declared length, mirroring a mismatched
/// `__sk_buff::len` or a truncated linear area.
pub(crate) fn view_with_len(bytes: &[u8], len: usize) -> View<'_> {
    View { bytes, len }
}

impl View<'_> {
    fn at(&self, offset: usize, size: usize) -> Result<&[u8], Punt> {
        let end = offset.checked_add(size).ok_or(Punt::Parse)?;
        if end > self.len {
            return Err(Punt::Parse);
        }
        self.bytes.get(offset..end).ok_or(Punt::Parse)
    }
}

impl Frame for View<'_> {
    fn frame_len(&self) -> usize {
        self.len
    }

    fn u8(&self, offset: usize) -> Result<u8, Punt> {
        Ok(self.at(offset, 1)?[0])
    }

    fn be_u16(&self, offset: usize) -> Result<u16, Punt> {
        let bytes = self.at(offset, 2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn ports_v4(&self, offset: usize) -> Result<[u16; 2], Punt> {
        let bytes = self.at(offset, 4)?;
        Ok([
            u16::from_ne_bytes([bytes[0], bytes[1]]),
            u16::from_ne_bytes([bytes[2], bytes[3]]),
        ])
    }

    fn addr_v4(&self, offset: usize) -> Result<AddrV4, Punt> {
        let bytes = self.at(offset, 4)?;
        Ok([bytes[0], bytes[1], bytes[2], bytes[3]])
    }

    fn addr_v6(&self, offset: usize) -> Result<AddrV6, Punt> {
        let bytes = self.at(offset, 16)?;
        let mut address = [0u8; 16];
        address.copy_from_slice(bytes);
        Ok(address)
    }
}

/// Expected result of the parse/DNS/QUIC stage.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Outcome {
    Punt(Punt),
    Packet(Packet),
}

/// One deterministic frame and its expected pre-rule outcome.
pub(crate) struct Case {
    pub(crate) name: &'static str,
    pub(crate) frame: Vec<u8>,
    pub(crate) outcome: Outcome,
}

/// Returns the focused ADR 0010 parser matrix.
pub(crate) fn focused_cases() -> Vec<Case> {
    let mut cases = Vec::new();

    let tcp = |src_port, dst_port| tcp_segment(src_port, dst_port, 5, 0);
    let udp = |src_port, dst_port| udp_segment(src_port, dst_port, 9, 1);

    cases.push(Case {
        name: "ipv4 tcp",
        frame: ipv4(6, 5, 40, 0, DST_V4, &tcp(12_345, 8080)),
        outcome: Outcome::Packet(v4(DST_V4, 8080, false, true)),
    });
    cases.push(Case {
        name: "ipv4 udp",
        frame: ipv4(17, 5, 29, 0, DST_V4, &udp(12_345, 5000)),
        outcome: Outcome::Packet(v4(DST_V4, 5000, true, true)),
    });
    cases.push(Case {
        name: "ipv4 tcp port 53",
        frame: ipv4(6, 5, 40, 0, DST_V4, &tcp(12_345, 53)),
        outcome: Outcome::Punt(Punt::Dns),
    });
    cases.push(Case {
        name: "ipv4 udp port 53",
        frame: ipv4(17, 5, 29, 0, DST_V4, &udp(12_345, 53)),
        outcome: Outcome::Punt(Punt::Dns),
    });
    cases.push(Case {
        name: "ipv4 udp port 443",
        frame: ipv4(17, 5, 29, 0, DST_V4, &udp(12_345, 443)),
        outcome: Outcome::Punt(Punt::Quic),
    });
    cases.push(Case {
        name: "ipv4 tcp port 443",
        frame: ipv4(6, 5, 40, 0, DST_V4, &tcp(12_345, 443)),
        outcome: Outcome::Packet(v4(DST_V4, 443, false, true)),
    });
    cases.push(Case {
        name: "ipv4 options",
        frame: ipv4(6, 6, 44, 0, DST_V4, &tcp(12_345, 8080)),
        outcome: Outcome::Packet(v4(DST_V4, 8080, false, false)),
    });
    cases.push(Case {
        name: "ipv4 more-fragments",
        frame: ipv4(6, 5, 40, 0x2000, DST_V4, &tcp(12_345, 8080)),
        outcome: Outcome::Punt(Punt::Fragment),
    });
    cases.push(Case {
        name: "ipv4 fragment offset",
        frame: ipv4(6, 5, 40, 0x0001, DST_V4, &tcp(12_345, 8080)),
        outcome: Outcome::Punt(Punt::Fragment),
    });
    cases.push(Case {
        name: "ipv4 tcp short data offset",
        frame: ipv4(6, 5, 40, 0, DST_V4, &tcp_segment(12_345, 8080, 4, 0)),
        outcome: Outcome::Punt(Punt::Parse),
    });
    cases.push(Case {
        name: "ipv4 udp short length",
        frame: ipv4(17, 5, 28, 0, DST_V4, &udp_segment(12_345, 5000, 7, 0)),
        outcome: Outcome::Punt(Punt::Parse),
    });
    cases.push(Case {
        name: "ipv4 udp length overrun",
        frame: ipv4(17, 5, 29, 0, DST_V4, &udp_segment(12_345, 5000, 10, 1)),
        outcome: Outcome::Punt(Punt::Parse),
    });
    cases.push(Case {
        name: "ipv4 zero total length",
        frame: ipv4(6, 5, 0, 0, DST_V4, &tcp(12_345, 8080)),
        outcome: Outcome::Punt(Punt::Parse),
    });
    cases.push(Case {
        name: "ipv4 total length beyond frame",
        frame: ipv4(6, 5, 80, 0, DST_V4, &tcp(12_345, 8080)),
        outcome: Outcome::Punt(Punt::Parse),
    });
    cases.push(Case {
        name: "ipv4 wrong version",
        frame: mutate_byte(ipv4(6, 5, 40, 0, DST_V4, &tcp(12_345, 8080)), 14, 0x65),
        outcome: Outcome::Punt(Punt::Parse),
    });
    cases.push(Case {
        name: "ipv4 header shorter than ihl",
        frame: ipv4(6, 4, 40, 0, DST_V4, &tcp(12_345, 8080)),
        outcome: Outcome::Punt(Punt::Parse),
    });
    cases.push(Case {
        name: "ipv4 icmp",
        frame: ipv4(1, 5, 40, 0, DST_V4, &[0u8; 20]),
        outcome: Outcome::Punt(Punt::OtherProto),
    });
    cases.push(Case {
        name: "ipv4 truncated l4 header",
        frame: ipv4(6, 5, 40, 0, DST_V4, &tcp(12_345, 8080))[..34].to_vec(),
        outcome: Outcome::Punt(Punt::Parse),
    });
    cases.push(Case {
        name: "unsupported ethertype",
        frame: eth(0x0806, &[0u8; 20]),
        outcome: Outcome::Punt(Punt::OtherProto),
    });
    for (name, ether_type) in [
        ("vlan 802.1q", 0x8100),
        ("vlan 802.1ad", 0x88a8),
        ("vlan qinq", 0x9100),
        ("mpls unicast", 0x8847),
        ("mpls multicast", 0x8848),
        ("pppoe discovery", 0x8863),
        ("pppoe session", 0x8864),
    ] {
        cases.push(Case {
            name,
            frame: eth(ether_type, &[0u8; 20]),
            outcome: Outcome::Punt(Punt::Vlan),
        });
    }

    cases.push(Case {
        name: "ipv6 tcp",
        frame: ipv6(6, 20, DST_V6, &tcp(12_345, 8080)),
        outcome: Outcome::Packet(v6(DST_V6, 8080, false)),
    });
    cases.push(Case {
        name: "ipv6 udp",
        frame: ipv6(17, 9, DST_V6, &udp(12_345, 5000)),
        outcome: Outcome::Packet(v6(DST_V6, 5000, true)),
    });
    cases.push(Case {
        name: "ipv6 tcp port 53",
        frame: ipv6(6, 20, DST_V6, &tcp(12_345, 53)),
        outcome: Outcome::Punt(Punt::Dns),
    });
    cases.push(Case {
        name: "ipv6 udp port 53",
        frame: ipv6(17, 9, DST_V6, &udp(12_345, 53)),
        outcome: Outcome::Punt(Punt::Dns),
    });
    cases.push(Case {
        name: "ipv6 udp port 443",
        frame: ipv6(17, 9, DST_V6, &udp(12_345, 443)),
        outcome: Outcome::Punt(Punt::Quic),
    });
    for (name, next_header) in [
        ("ipv6 hop-by-hop", 0),
        ("ipv6 routing", 43),
        ("ipv6 fragment", 44),
        ("ipv6 esp", 50),
        ("ipv6 ah", 51),
        ("ipv6 destination options", 60),
        ("ipv6 mobility", 135),
        ("ipv6 hip", 139),
        ("ipv6 shim6", 140),
    ] {
        cases.push(Case {
            name,
            frame: ipv6(next_header, 20, DST_V6, &[0u8; 20]),
            outcome: Outcome::Punt(Punt::ExtHeader),
        });
    }
    cases.push(Case {
        name: "ipv6 icmpv6",
        frame: ipv6(58, 20, DST_V6, &[0u8; 20]),
        outcome: Outcome::Punt(Punt::OtherProto),
    });
    cases.push(Case {
        name: "ipv6 ipv4-mapped destination",
        frame: ipv6(
            6,
            20,
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1],
            &tcp(12_345, 8080),
        ),
        outcome: Outcome::Punt(Punt::MappedV6),
    });
    cases.push(Case {
        name: "ipv6 short payload length",
        frame: ipv6(6, 7, DST_V6, &tcp(12_345, 8080)),
        outcome: Outcome::Punt(Punt::Parse),
    });
    cases.push(Case {
        name: "ipv6 payload length beyond frame",
        frame: ipv6(6, 60, DST_V6, &tcp(12_345, 8080)),
        outcome: Outcome::Punt(Punt::Parse),
    });
    cases.push(Case {
        name: "ipv6 wrong version",
        frame: mutate_byte(ipv6(6, 20, DST_V6, &tcp(12_345, 8080)), 14, 0x40),
        outcome: Outcome::Punt(Punt::Parse),
    });
    cases.push(Case {
        name: "ipv6 tcp short data offset",
        frame: ipv6(6, 20, DST_V6, &tcp_segment(12_345, 8080, 4, 0)),
        outcome: Outcome::Punt(Punt::Parse),
    });
    cases.push(Case {
        name: "ipv6 udp length over payload",
        frame: ipv6(17, 9, DST_V6, &udp_segment(12_345, 5000, 10, 1)),
        outcome: Outcome::Punt(Punt::Parse),
    });
    cases.push(Case {
        name: "ipv6 truncated l4 header",
        frame: ipv6(6, 20, DST_V6, &tcp(12_345, 8080))[..54].to_vec(),
        outcome: Outcome::Punt(Punt::Parse),
    });

    cases
}

/// Truncations that `BPF_PROG_TEST_RUN` rejects before the classifier runs.
/// The kernel requires the full L3 header for its skb setup, so these are
/// covered by the host parser tests only.
pub(crate) fn host_only_cases() -> Vec<Case> {
    std::vec![
        Case {
            name: "ethernet truncated",
            frame: std::vec![0u8; 13],
            outcome: Outcome::Punt(Punt::Parse),
        },
        Case {
            name: "ipv4 truncated inside header",
            frame: ipv4(6, 5, 40, 0, DST_V4, &tcp_segment(12_345, 8080, 5, 0))[..20].to_vec(),
            outcome: Outcome::Punt(Punt::Parse),
        },
        Case {
            name: "ipv6 truncated inside header",
            frame: ipv6(6, 20, DST_V6, &tcp_segment(12_345, 8080, 5, 0))[..40].to_vec(),
            outcome: Outcome::Punt(Punt::Parse),
        },
    ]
}

fn v4(address: AddrV4, dst_port: u16, is_udp: bool, ordinary_v4: bool) -> Packet {
    Packet {
        address: Address::V4(address),
        dst_port,
        is_udp,
        ordinary_v4,
    }
}

fn v6(address: AddrV6, dst_port: u16, is_udp: bool) -> Packet {
    Packet {
        address: Address::V6(address),
        dst_port,
        is_udp,
        ordinary_v4: false,
    }
}

fn mutate_byte(mut frame: Vec<u8>, index: usize, value: u8) -> Vec<u8> {
    frame[index] = value;
    frame
}

fn eth(ether_type: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = std::vec![0u8; 14];
    frame[12..14].copy_from_slice(&ether_type.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn ipv4(protocol: u8, ihl: u8, total_len: u16, fragment: u16, dst: AddrV4, l4: &[u8]) -> Vec<u8> {
    // Keep a full 20-byte header even for deliberately invalid `ihl` values so
    // the builder itself cannot index past its allocation.
    let header_len = (usize::from(ihl) * 4).max(20);
    let mut header = std::vec![0u8; header_len];
    header[0] = 0x40 | (ihl & 0x0f);
    header[2..4].copy_from_slice(&total_len.to_be_bytes());
    header[6..8].copy_from_slice(&fragment.to_be_bytes());
    header[8] = 64;
    header[9] = protocol;
    header[12..16].copy_from_slice(&SRC_V4);
    header[16..20].copy_from_slice(&dst);
    header.extend_from_slice(l4);
    eth(0x0800, &header)
}

fn ipv6(next_header: u8, payload_len: u16, dst: AddrV6, l4: &[u8]) -> Vec<u8> {
    let mut header = std::vec![0u8; 40];
    header[0] = 0x60;
    header[4..6].copy_from_slice(&payload_len.to_be_bytes());
    header[6] = next_header;
    header[7] = 64;
    header[8..24].copy_from_slice(&SRC_V6);
    header[24..40].copy_from_slice(&dst);
    header.extend_from_slice(l4);
    eth(0x86dd, &header)
}

fn tcp_segment(src_port: u16, dst_port: u16, data_offset_words: u8, payload_len: usize) -> Vec<u8> {
    let header_len = (usize::from(data_offset_words) * 4).max(20);
    let mut segment = std::vec![0u8; header_len + payload_len];
    segment[0..2].copy_from_slice(&src_port.to_be_bytes());
    segment[2..4].copy_from_slice(&dst_port.to_be_bytes());
    segment[12] = data_offset_words << 4;
    segment[13] = 0x02;
    segment
}

fn udp_segment(src_port: u16, dst_port: u16, udp_len: u16, payload_len: usize) -> Vec<u8> {
    let mut segment = std::vec![0u8; 8 + payload_len];
    segment[0..2].copy_from_slice(&src_port.to_be_bytes());
    segment[2..4].copy_from_slice(&dst_port.to_be_bytes());
    segment[4..6].copy_from_slice(&udp_len.to_be_bytes());
    segment
}
