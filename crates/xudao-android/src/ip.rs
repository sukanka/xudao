//! Strict raw IPv4/IPv6 UDP framing for an Android `VpnService` descriptor.
//!
//! [`crate::packet`] moves opaque packets; this module decides whether one
//! packet is a UDP datagram this datapath can serve, and builds the reply.
//!
//! The Linux TUN datapath keeps its own parser in
//! `xudao-datapath/src/tun.rs`. That parser is private, tolerates bytes past
//! the IP total length, and accepts IPv4 header options. Android framing is
//! deliberately stricter and standalone: one packet read must be exactly one
//! IP packet, the transport header must be UDP, and the reply must fit the
//! configured MTU. Sharing the code would either loosen these checks or change
//! Linux behavior, so the proven checksum fold and length checks are
//! reimplemented here instead of widening the datapath's write scope.
//!
//! Rules enforced on ingress:
//!
//! - the packet is a single IPv4 or IPv6 packet with no trailing bytes;
//! - IPv4: no options, no fragments, valid header checksum, UDP only;
//! - IPv6: no extension headers, UDP only;
//! - the UDP length field equals the IP payload length;
//! - source and destination ports are non-zero;
//! - the UDP checksum is validated when present, may be zero on IPv4 only, and
//!   is mandatory on IPv6.
//!
//! Anything else is a typed [`UdpPacketError`], so the caller can count a drop
//! instead of accepting a packet it cannot answer.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use thiserror::Error;

/// IPv4 header length without options.
pub const IPV4_HEADER_LEN: usize = 20;
/// IPv6 fixed header length.
pub const IPV6_HEADER_LEN: usize = 40;
/// UDP header length.
pub const UDP_HEADER_LEN: usize = 8;
/// Largest payload that fits the 16-bit UDP length field.
pub const MAX_UDP_PAYLOAD: usize = u16::MAX as usize - UDP_HEADER_LEN;
/// IPv4 protocol number for UDP.
pub const IPV4_PROTOCOL_UDP: u8 = 17;
/// TTL and hop limit used for synthesized replies.
pub const REPLY_TTL: u8 = 64;

/// One parsed UDP datagram borrowed from the caller's packet buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpDatagram<'a> {
    /// Client address from the IP and UDP headers.
    pub source: SocketAddr,
    /// Original destination from the IP and UDP headers.
    pub destination: SocketAddr,
    /// Application payload without the UDP header.
    pub payload: &'a [u8],
}

/// Reason a packet was rejected. The variant selects the drop counter.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum UdpPacketError {
    /// Well-formed traffic this datapath does not serve.
    #[error("unsupported packet: {reason}")]
    Unsupported { reason: UnsupportedPacket },
    /// Invalid length, checksum, port, or header.
    #[error("malformed packet: {reason}")]
    Malformed { reason: MalformedPacket },
    /// The packet or its reply cannot fit the MTU.
    #[error("packet length {len} exceeds the MTU {mtu}")]
    TooLarge { len: usize, mtu: usize },
}

/// Kinds of valid traffic that the first slice does not serve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedPacket {
    /// The IP version is neither 4 nor 6.
    NotIp,
    /// The transport protocol is not UDP.
    NotUdp,
    /// An IPv4 fragment (MF set or non-zero fragment offset).
    Fragment,
    /// An IPv4 header with options.
    Ipv4Options,
    /// An IPv6 packet whose next header is not UDP, including extension
    /// headers.
    ExtensionHeader,
    /// A reply whose source and destination families differ.
    FamilyMismatch,
}

impl fmt::Display for UnsupportedPacket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotIp => "not an IPv4 or IPv6 packet",
            Self::NotUdp => "transport protocol is not UDP",
            Self::Fragment => "IPv4 fragments are not served",
            Self::Ipv4Options => "IPv4 options are not served",
            Self::ExtensionHeader => "IPv6 next header is not UDP",
            Self::FamilyMismatch => "address families differ",
        })
    }
}

/// Kinds of invalid packet structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MalformedPacket {
    /// An empty packet.
    Empty,
    /// Shorter than the fixed IP header.
    TruncatedHeader,
    /// The IP length fields disagree with the buffer.
    IpLength,
    /// The UDP length field disagrees with the IP payload.
    UdpLength,
    /// The IPv4 header checksum is invalid.
    IpChecksum,
    /// The UDP checksum is invalid or missing where it is mandatory.
    UdpChecksum,
    /// A source or destination port is zero.
    ZeroPort,
    /// The IPv4 reserved flag is set.
    ReservedFlag,
}

impl fmt::Display for MalformedPacket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Empty => "empty packet",
            Self::TruncatedHeader => "truncated IP header",
            Self::IpLength => "IP length does not match the packet",
            Self::UdpLength => "UDP length does not match the IP payload",
            Self::IpChecksum => "IPv4 header checksum is invalid",
            Self::UdpChecksum => "UDP checksum is invalid",
            Self::ZeroPort => "UDP port is zero",
            Self::ReservedFlag => "IPv4 reserved flag is set",
        })
    }
}

/// Drop counter class for one rejected packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropClass {
    /// Valid but not served.
    Unsupported,
    /// Invalid structure.
    Malformed,
    /// Too large for the MTU.
    Mtu,
}

impl UdpPacketError {
    /// Drop counter class.
    pub const fn class(&self) -> DropClass {
        match self {
            Self::Unsupported { .. } => DropClass::Unsupported,
            Self::Malformed { .. } => DropClass::Malformed,
            Self::TooLarge { .. } => DropClass::Mtu,
        }
    }
}

const fn malformed(reason: MalformedPacket) -> UdpPacketError {
    UdpPacketError::Malformed { reason }
}

const fn unsupported(reason: UnsupportedPacket) -> UdpPacketError {
    UdpPacketError::Unsupported { reason }
}

/// Parse one raw IP packet as a UDP datagram.
///
/// `mtu` is the interface MTU reported to `VpnService.Builder`; a longer read
/// is rejected instead of being partially parsed.
pub fn parse_udp(packet: &[u8], mtu: usize) -> Result<UdpDatagram<'_>, UdpPacketError> {
    if packet.len() > mtu {
        return Err(UdpPacketError::TooLarge {
            len: packet.len(),
            mtu,
        });
    }
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => parse_v4(packet),
        Some(6) => parse_v6(packet),
        Some(_) => Err(unsupported(UnsupportedPacket::NotIp)),
        None => Err(malformed(MalformedPacket::Empty)),
    }
}

fn parse_v4(packet: &[u8]) -> Result<UdpDatagram<'_>, UdpPacketError> {
    if packet.len() < IPV4_HEADER_LEN {
        return Err(malformed(MalformedPacket::TruncatedHeader));
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < IPV4_HEADER_LEN {
        return Err(malformed(MalformedPacket::TruncatedHeader));
    }
    if header_len != IPV4_HEADER_LEN {
        return Err(unsupported(UnsupportedPacket::Ipv4Options));
    }
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total != packet.len() {
        return Err(malformed(MalformedPacket::IpLength));
    }
    if packet[9] != IPV4_PROTOCOL_UDP {
        return Err(unsupported(UnsupportedPacket::NotUdp));
    }
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x8000 != 0 {
        return Err(malformed(MalformedPacket::ReservedFlag));
    }
    if fragment & 0x3fff != 0 {
        return Err(unsupported(UnsupportedPacket::Fragment));
    }
    if checksum(&packet[..IPV4_HEADER_LEN]) != 0 {
        return Err(malformed(MalformedPacket::IpChecksum));
    }
    let source = IpAddr::V4(Ipv4Addr::new(
        packet[12], packet[13], packet[14], packet[15],
    ));
    let destination = IpAddr::V4(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ));
    parse_segment(&packet[IPV4_HEADER_LEN..], source, destination, true)
}

fn parse_v6(packet: &[u8]) -> Result<UdpDatagram<'_>, UdpPacketError> {
    if packet.len() < IPV6_HEADER_LEN {
        return Err(malformed(MalformedPacket::TruncatedHeader));
    }
    let payload_length = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if IPV6_HEADER_LEN + payload_length != packet.len() {
        return Err(malformed(MalformedPacket::IpLength));
    }
    if packet[6] != IPV4_PROTOCOL_UDP {
        return Err(unsupported(UnsupportedPacket::ExtensionHeader));
    }
    let source = IpAddr::V6(Ipv6Addr::from(
        <[u8; 16]>::try_from(&packet[8..24]).map_err(|_| malformed(MalformedPacket::IpLength))?,
    ));
    let destination = IpAddr::V6(Ipv6Addr::from(
        <[u8; 16]>::try_from(&packet[24..40]).map_err(|_| malformed(MalformedPacket::IpLength))?,
    ));
    parse_segment(&packet[IPV6_HEADER_LEN..], source, destination, false)
}

fn parse_segment<'a>(
    segment: &'a [u8],
    source: IpAddr,
    destination: IpAddr,
    zero_checksum_allowed: bool,
) -> Result<UdpDatagram<'a>, UdpPacketError> {
    if segment.len() < UDP_HEADER_LEN {
        return Err(malformed(MalformedPacket::UdpLength));
    }
    let length = usize::from(u16::from_be_bytes([segment[4], segment[5]]));
    if length != segment.len() {
        return Err(malformed(MalformedPacket::UdpLength));
    }
    let source_port = u16::from_be_bytes([segment[0], segment[1]]);
    let destination_port = u16::from_be_bytes([segment[2], segment[3]]);
    if source_port == 0 || destination_port == 0 {
        return Err(malformed(MalformedPacket::ZeroPort));
    }
    let stored = u16::from_be_bytes([segment[6], segment[7]]);
    if stored == 0 {
        if !zero_checksum_allowed {
            return Err(malformed(MalformedPacket::UdpChecksum));
        }
    } else if udp_checksum(source, destination, segment) != 0 {
        return Err(malformed(MalformedPacket::UdpChecksum));
    }
    Ok(UdpDatagram {
        source: SocketAddr::new(source, source_port),
        destination: SocketAddr::new(destination, destination_port),
        payload: &segment[UDP_HEADER_LEN..],
    })
}

/// Build one raw IP packet carrying `payload` from `source` to `destination`.
///
/// Replies pass the original destination as `source` and the client as
/// `destination`, so the client sees the exact tuple it addressed. TTL and hop
/// limit are [`REPLY_TTL`]. A computed UDP checksum of zero is encoded as
/// `0xffff`: zero would mean "no checksum" on IPv4 and is invalid on IPv6.
pub fn build_udp_packet(
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
    mtu: usize,
) -> Result<Vec<u8>, UdpPacketError> {
    let mut packet = Vec::new();
    encode_udp_packet(&mut packet, source, destination, payload, mtu)?;
    Ok(packet)
}

/// Encode one reply packet into a reusable buffer.
///
/// The buffer is cleared and refilled, so the steady-state reply path allocates
/// nothing when the buffer already holds `mtu` bytes of capacity. The content and
/// checks are identical to [`build_udp_packet`].
pub(crate) fn encode_udp_packet(
    buffer: &mut Vec<u8>,
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
    mtu: usize,
) -> Result<(), UdpPacketError> {
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err(UdpPacketError::TooLarge {
            len: UDP_HEADER_LEN + payload.len(),
            mtu,
        });
    }
    let (header_len, max_total) = match (source, destination) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) => (IPV4_HEADER_LEN, usize::from(u16::MAX)),
        (SocketAddr::V6(_), SocketAddr::V6(_)) => {
            (IPV6_HEADER_LEN, IPV6_HEADER_LEN + usize::from(u16::MAX))
        }
        _ => return Err(unsupported(UnsupportedPacket::FamilyMismatch)),
    };
    let total = header_len + UDP_HEADER_LEN + payload.len();
    if total > mtu || total > max_total {
        return Err(UdpPacketError::TooLarge { len: total, mtu });
    }
    buffer.clear();
    buffer.resize(total, 0);
    match (source, destination) {
        (SocketAddr::V4(source), SocketAddr::V4(destination)) => build_v4(
            buffer,
            *source.ip(),
            source.port(),
            *destination.ip(),
            destination.port(),
            payload,
        ),
        (SocketAddr::V6(source), SocketAddr::V6(destination)) => build_v6(
            buffer,
            *source.ip(),
            source.port(),
            *destination.ip(),
            destination.port(),
            payload,
        ),
        _ => return Err(unsupported(UnsupportedPacket::FamilyMismatch)),
    }
    Ok(())
}

fn build_v4(
    packet: &mut [u8],
    source: Ipv4Addr,
    source_port: u16,
    destination: Ipv4Addr,
    destination_port: u16,
    payload: &[u8],
) {
    packet[0] = 0x45;
    let total = packet.len() as u16;
    packet[2..4].copy_from_slice(&total.to_be_bytes());
    // Don't-fragment: a userspace UDP reply is never split.
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = REPLY_TTL;
    packet[9] = IPV4_PROTOCOL_UDP;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    let header = checksum(&packet[..IPV4_HEADER_LEN]);
    packet[10..12].copy_from_slice(&header.to_be_bytes());

    write_segment(
        &mut packet[IPV4_HEADER_LEN..],
        IpAddr::V4(source),
        IpAddr::V4(destination),
        source_port,
        destination_port,
        payload,
    );
}

fn build_v6(
    packet: &mut [u8],
    source: Ipv6Addr,
    source_port: u16,
    destination: Ipv6Addr,
    destination_port: u16,
    payload: &[u8],
) {
    let udp_length = UDP_HEADER_LEN + payload.len();
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(udp_length as u16).to_be_bytes());
    packet[6] = IPV4_PROTOCOL_UDP;
    packet[7] = REPLY_TTL;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());

    write_segment(
        &mut packet[IPV6_HEADER_LEN..],
        IpAddr::V6(source),
        IpAddr::V6(destination),
        source_port,
        destination_port,
        payload,
    );
}

fn write_segment(
    segment: &mut [u8],
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) {
    let length = segment.len();
    segment[0..2].copy_from_slice(&source_port.to_be_bytes());
    segment[2..4].copy_from_slice(&destination_port.to_be_bytes());
    segment[4..6].copy_from_slice(&(length as u16).to_be_bytes());
    segment[UDP_HEADER_LEN..].copy_from_slice(payload);
    let computed = udp_checksum(source, destination, segment);
    // Zero means "no checksum" on IPv4 and is invalid on IPv6; both are
    // represented by the all-ones encoding (RFC 768).
    let encoded = if computed == 0 { 0xffff } else { computed };
    segment[6..8].copy_from_slice(&encoded.to_be_bytes());
}

/// One's-complement UDP checksum over the IP pseudo-header and the segment.
/// Including a valid checksum field makes the result zero.
fn udp_checksum(source: IpAddr, destination: IpAddr, segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            accumulate(&mut sum, &source.octets());
            accumulate(&mut sum, &destination.octets());
            accumulate(&mut sum, &[0, IPV4_PROTOCOL_UDP]);
            accumulate(&mut sum, &(segment.len() as u16).to_be_bytes());
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            accumulate(&mut sum, &source.octets());
            accumulate(&mut sum, &destination.octets());
            accumulate(&mut sum, &(segment.len() as u32).to_be_bytes());
            accumulate(&mut sum, &[0, 0, 0, IPV4_PROTOCOL_UDP]);
        }
        _ => {}
    }
    fold(sum, segment)
}

fn accumulate(sum: &mut u32, data: &[u8]) {
    let mut words = data.chunks_exact(2);
    for word in &mut words {
        *sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
    }
    if let [last] = words.remainder() {
        *sum += u32::from(*last) << 8;
    }
}

fn fold(mut sum: u32, data: &[u8]) -> u16 {
    accumulate(&mut sum, data);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn checksum(data: &[u8]) -> u16 {
    fold(0, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MTU: usize = 1500;

    fn v4(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::from((ip, port))
    }

    fn v6(ip: &str, port: u16) -> SocketAddr {
        SocketAddr::new(ip.parse::<IpAddr>().expect("ipv6"), port)
    }

    fn client_v4() -> SocketAddr {
        v4([192, 0, 2, 10], 40_000)
    }

    fn target_v4() -> SocketAddr {
        v4([203, 0, 113, 5], 9999)
    }

    fn client_v6() -> SocketAddr {
        v6("2001:db8::10", 40_000)
    }

    fn target_v6() -> SocketAddr {
        v6("2001:db8::5", 9999)
    }

    fn client_to_target(source: SocketAddr, destination: SocketAddr, payload: &[u8]) -> Vec<u8> {
        build_udp_packet(source, destination, payload, MTU).expect("packet")
    }

    #[test]
    fn round_trips_ipv4_and_preserves_the_tuple() {
        for payload in [b"".as_slice(), b"hello", &[0x5a; 1200]] {
            let packet = client_to_target(client_v4(), target_v4(), payload);
            let parsed = parse_udp(&packet, MTU).expect("parse");
            assert_eq!(parsed.source, client_v4());
            assert_eq!(parsed.destination, target_v4());
            assert_eq!(parsed.payload, payload);
        }
    }

    #[test]
    fn round_trips_ipv6_and_preserves_the_tuple() {
        for payload in [b"".as_slice(), b"hello", &[0x5a; 1200]] {
            let packet = client_to_target(client_v6(), target_v6(), payload);
            let parsed = parse_udp(&packet, MTU).expect("parse");
            assert_eq!(parsed.source, client_v6());
            assert_eq!(parsed.destination, target_v6());
            assert_eq!(parsed.payload, payload);
        }
    }

    #[test]
    fn replies_reverse_the_exact_tuple_and_use_a_fixed_hop_limit() {
        let reply = build_udp_packet(target_v4(), client_v4(), b"reply", MTU).expect("reply");
        assert_eq!(reply[8], REPLY_TTL);
        assert_eq!(reply[9], IPV4_PROTOCOL_UDP);
        let parsed = parse_udp(&reply, MTU).expect("parse");
        assert_eq!(parsed.source, target_v4());
        assert_eq!(parsed.destination, client_v4());

        let reply = build_udp_packet(target_v6(), client_v6(), b"reply", MTU).expect("reply");
        assert_eq!(reply[7], REPLY_TTL);
        let parsed = parse_udp(&reply, MTU).expect("parse");
        assert_eq!(parsed.source, target_v6());
        assert_eq!(parsed.destination, client_v6());
    }

    #[test]
    fn a_computed_zero_udp_checksum_is_encoded_as_all_ones() {
        for (source, destination, headers) in [
            (client_v4(), target_v4(), IPV4_HEADER_LEN),
            (client_v6(), target_v6(), IPV6_HEADER_LEN),
        ] {
            let mut found = false;
            for value in 0..=u16::MAX {
                let packet = client_to_target(source, destination, &value.to_be_bytes());
                let mut zeroed = packet[headers..].to_vec();
                zeroed[6..8].fill(0);
                if udp_checksum(source.ip(), destination.ip(), &zeroed) == 0 {
                    assert_eq!(&packet[headers + 6..headers + 8], &[0xff, 0xff]);
                    // The all-ones encoding still parses as a valid datagram.
                    assert!(parse_udp(&packet, MTU).is_ok());
                    found = true;
                    break;
                }
            }
            assert!(found, "one payload produces a zero checksum");
        }
    }

    #[test]
    fn accepts_a_zero_ipv4_udp_checksum_but_not_ipv6() {
        let mut packet = client_to_target(client_v4(), target_v4(), b"offloaded");
        packet[26..28].fill(0);
        assert!(parse_udp(&packet, MTU).is_ok());

        let mut packet = client_to_target(client_v6(), target_v6(), b"offloaded");
        packet[46..48].fill(0);
        assert_eq!(
            parse_udp(&packet, MTU),
            Err(malformed(MalformedPacket::UdpChecksum))
        );
    }

    #[test]
    fn rejects_the_ipv4_reserved_flag() {
        let mut packet = client_to_target(client_v4(), target_v4(), b"hello");
        packet[6..8].copy_from_slice(&0x8000u16.to_be_bytes());
        let header = checksum(&packet[..IPV4_HEADER_LEN]);
        packet[10..12].copy_from_slice(&header.to_be_bytes());
        assert_eq!(
            parse_udp(&packet, MTU),
            Err(malformed(MalformedPacket::ReservedFlag))
        );
    }

    #[test]
    fn encoding_reuses_the_supplied_buffer() {
        let mut scratch = Vec::with_capacity(MTU);
        for (source, destination, payload) in [
            (target_v4(), client_v4(), b"short".as_slice()),
            (target_v4(), client_v4(), &[0x33; 1200]),
            (target_v6(), client_v6(), b"six".as_slice()),
        ] {
            encode_udp_packet(&mut scratch, source, destination, payload, MTU).expect("encode");
            assert_eq!(scratch.capacity(), MTU, "no reallocation on the reply path");
            assert_eq!(
                scratch,
                build_udp_packet(source, destination, payload, MTU).expect("build")
            );
            let parsed = parse_udp(&scratch, MTU).expect("parse");
            assert_eq!(parsed.payload, payload);
            assert_eq!(parsed.destination, destination);
        }
    }

    #[test]
    fn rejects_bad_checksums() {
        let mut packet = client_to_target(client_v4(), target_v4(), b"hello");
        packet[28] ^= 0xff;
        assert_eq!(
            parse_udp(&packet, MTU),
            Err(malformed(MalformedPacket::UdpChecksum))
        );

        let mut packet = client_to_target(client_v4(), target_v4(), b"hello");
        packet[11] ^= 0xff;
        assert_eq!(
            parse_udp(&packet, MTU),
            Err(malformed(MalformedPacket::IpChecksum))
        );

        let mut packet = client_to_target(client_v6(), target_v6(), b"hello");
        packet[48] ^= 0xff;
        assert_eq!(
            parse_udp(&packet, MTU),
            Err(malformed(MalformedPacket::UdpChecksum))
        );
    }

    #[test]
    fn rejects_length_mismatches() {
        let mut packet = client_to_target(client_v4(), target_v4(), b"hello");
        let wrong = packet.len() as u16 + 1;
        packet[2..4].copy_from_slice(&wrong.to_be_bytes());
        assert_eq!(
            parse_udp(&packet, MTU),
            Err(malformed(MalformedPacket::IpLength))
        );

        let packet = client_to_target(client_v4(), target_v4(), b"hello");
        let mut longer = packet.clone();
        longer.push(0);
        assert_eq!(
            parse_udp(&longer, MTU),
            Err(malformed(MalformedPacket::IpLength))
        );

        let mut packet = client_to_target(client_v4(), target_v4(), b"hello");
        packet[24..26].copy_from_slice(&7u16.to_be_bytes());
        assert_eq!(
            parse_udp(&packet, MTU),
            Err(malformed(MalformedPacket::UdpLength))
        );

        let mut packet = client_to_target(client_v6(), target_v6(), b"hello");
        packet[4..6].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            parse_udp(&packet, MTU),
            Err(malformed(MalformedPacket::IpLength))
        );
    }

    #[test]
    fn rejects_truncated_and_empty_packets() {
        assert_eq!(parse_udp(&[], MTU), Err(malformed(MalformedPacket::Empty)));
        assert_eq!(
            parse_udp(&[0x45], MTU),
            Err(malformed(MalformedPacket::TruncatedHeader))
        );
        assert_eq!(
            parse_udp(&[0x60; 39], MTU),
            Err(malformed(MalformedPacket::TruncatedHeader))
        );
        let packet = client_to_target(client_v4(), target_v4(), b"hello");
        assert_eq!(
            parse_udp(&packet[..24], MTU),
            Err(malformed(MalformedPacket::IpLength))
        );
        let packet = client_to_target(client_v4(), target_v4(), b"hello");
        assert_eq!(
            parse_udp(&packet[..26], MTU),
            Err(malformed(MalformedPacket::IpLength))
        );
    }

    #[test]
    fn rejects_zero_ports() {
        let mut packet = client_to_target(client_v4(), target_v4(), b"hello");
        packet[20..22].fill(0);
        assert_eq!(
            parse_udp(&packet, MTU),
            Err(malformed(MalformedPacket::ZeroPort))
        );
    }

    #[test]
    fn rejects_fragments_options_and_non_udp() {
        let mut packet = client_to_target(client_v4(), target_v4(), b"hello");
        packet[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        let header = checksum(&packet[..IPV4_HEADER_LEN]);
        packet[10..12].copy_from_slice(&header.to_be_bytes());
        assert_eq!(
            parse_udp(&packet, MTU),
            Err(unsupported(UnsupportedPacket::Fragment))
        );

        let mut packet = client_to_target(client_v4(), target_v4(), b"hello");
        packet[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
        let header = checksum(&packet[..IPV4_HEADER_LEN]);
        packet[10..12].copy_from_slice(&header.to_be_bytes());
        assert_eq!(
            parse_udp(&packet, MTU),
            Err(unsupported(UnsupportedPacket::Fragment))
        );

        let mut packet = client_to_target(client_v4(), target_v4(), b"hello");
        packet[9] = 6;
        let header = checksum(&packet[..IPV4_HEADER_LEN]);
        packet[10..12].copy_from_slice(&header.to_be_bytes());
        assert_eq!(
            parse_udp(&packet, MTU),
            Err(unsupported(UnsupportedPacket::NotUdp))
        );

        let mut packet = client_to_target(client_v4(), target_v4(), b"hello");
        packet[0] = 0x46;
        assert_eq!(
            parse_udp(&packet, MTU),
            Err(unsupported(UnsupportedPacket::Ipv4Options))
        );

        for next_header in [0, 43, 44, 51, 60] {
            let mut packet = client_to_target(client_v6(), target_v6(), b"hello");
            packet[6] = next_header;
            assert_eq!(
                parse_udp(&packet, MTU),
                Err(unsupported(UnsupportedPacket::ExtensionHeader))
            );
        }

        let mut packet = client_to_target(client_v4(), target_v4(), b"hello");
        packet[0] = 0x55;
        assert_eq!(
            parse_udp(&packet, MTU),
            Err(unsupported(UnsupportedPacket::NotIp))
        );
    }

    #[test]
    fn rejects_packets_and_replies_over_the_mtu() {
        let packet = client_to_target(client_v4(), target_v4(), b"hello");
        assert!(matches!(
            parse_udp(&packet, packet.len() - 1),
            Err(UdpPacketError::TooLarge { .. })
        ));
        assert_eq!(
            parse_udp(&packet, packet.len()).expect("exact mtu").payload,
            b"hello"
        );

        let payload = [0x11; MTU];
        assert_eq!(
            build_udp_packet(target_v4(), client_v4(), &payload, MTU),
            Err(UdpPacketError::TooLarge {
                len: MTU + IPV4_HEADER_LEN + UDP_HEADER_LEN,
                mtu: MTU,
            })
        );
        assert_eq!(
            build_udp_packet(target_v6(), client_v6(), &payload, MTU),
            Err(UdpPacketError::TooLarge {
                len: MTU + IPV6_HEADER_LEN + UDP_HEADER_LEN,
                mtu: MTU,
            })
        );
    }

    #[test]
    fn rejects_oversize_payloads_and_mixed_families() {
        let payload = [0; MAX_UDP_PAYLOAD + 1];
        assert!(matches!(
            build_udp_packet(target_v4(), client_v4(), &payload, usize::MAX),
            Err(UdpPacketError::TooLarge { .. })
        ));
        assert_eq!(
            build_udp_packet(target_v6(), client_v4(), b"x", MTU),
            Err(unsupported(UnsupportedPacket::FamilyMismatch))
        );
    }

    #[test]
    fn builds_the_largest_ipv4_and_ipv6_datagrams() {
        for (source, destination, headers) in [
            (target_v4(), client_v4(), IPV4_HEADER_LEN + UDP_HEADER_LEN),
            (target_v6(), client_v6(), IPV6_HEADER_LEN + UDP_HEADER_LEN),
        ] {
            let payload = vec![0x7e; usize::from(u16::MAX) - headers];
            let packet = build_udp_packet(source, destination, &payload, MAX_UDP_PAYLOAD + headers)
                .expect("packet");
            let parsed = parse_udp(&packet, MAX_UDP_PAYLOAD + headers).expect("parse");
            assert_eq!(parsed.payload.len(), payload.len());
            assert_eq!(parsed.source, source);
            assert_eq!(parsed.destination, destination);
        }
    }

    #[test]
    fn drop_classes_match_the_counters() {
        assert_eq!(
            malformed(MalformedPacket::IpLength).class(),
            DropClass::Malformed
        );
        assert_eq!(
            unsupported(UnsupportedPacket::NotUdp).class(),
            DropClass::Unsupported
        );
        assert_eq!(
            UdpPacketError::TooLarge { len: 1, mtu: 0 }.class(),
            DropClass::Mtu
        );
        assert_eq!(
            malformed(MalformedPacket::IpLength).to_string(),
            "malformed packet: IP length does not match the packet"
        );
    }
}
