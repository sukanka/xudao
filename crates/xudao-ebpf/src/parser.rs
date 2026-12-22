//! Shared frame parser for the TC ingress classifier.
//!
//! The parser is written against the [`Frame`] byte-access trait so the exact
//! same source compiles for `bpfel-unknown-none` (backed by `TcContext`) and
//! for host tests (backed by byte slices). It never indexes a slice directly
//! and never allocates; every short, malformed, or unsupported frame becomes a
//! [`Punt`].
//!
//! [`parse`] reads a frame with its declared length and returns the packet
//! description; the classifier applies the DNS/QUIC punts and then evaluates
//! the published LPM generation. Host tests use a test-only pre-rule wrapper
//! and the ignored kernel harness runs the real program.

use crate::abi::{
    AddrV4, AddrV6, STAT_PUNT_DISABLED, STAT_PUNT_DNS, STAT_PUNT_EXT_HEADER, STAT_PUNT_FRAGMENT,
    STAT_PUNT_MAPPED_V6, STAT_PUNT_NO_GENERATION, STAT_PUNT_NO_RULE_V4, STAT_PUNT_NO_RULE_V6,
    STAT_PUNT_OTHER_PROTO, STAT_PUNT_PARSE, STAT_PUNT_QUIC, STAT_PUNT_VLAN, ordinary_ipv4_udp,
};

const ETH_HDR_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88a8;
const ETH_P_QINQ: u16 = 0x9100;
const ETH_P_MPLS_UC: u16 = 0x8847;
const ETH_P_MPLS_MC: u16 = 0x8848;
const ETH_P_PPPOE_DISCOVERY: u16 = 0x8863;
const ETH_P_PPPOE_SESSION: u16 = 0x8864;

const IPV4_MIN_IHL: usize = 5;
const IPV4_FRAG_MASK: u16 = 0x3fff;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const TCP_MIN_DATA_OFFSET: usize = 5;
const UDP_HDR_LEN: usize = 8;
const MIN_L4_LEN: usize = UDP_HDR_LEN;

const IPV6_HDR_LEN: usize = 40;
const IPV6_EXT_HOP_BY_HOP: u8 = 0;
const IPV6_EXT_ROUTING: u8 = 43;
const IPV6_EXT_FRAGMENT: u8 = 44;
const IPV6_EXT_ESP: u8 = 50;
const IPV6_EXT_AH: u8 = 51;
const IPV6_EXT_DEST_OPTS: u8 = 60;
const IPV6_EXT_MOBILITY: u8 = 135;
const IPV6_EXT_HIP: u8 = 139;
const IPV6_EXT_SHIM6: u8 = 140;

const DNS_PORT: u16 = 53;
const QUIC_PORT: u16 = 443;

/// Byte access shared by the kernel context and host test views.
///
/// Implementations must return [`Punt::Parse`] instead of panicking when the
/// requested field is not fully present.
pub(crate) trait Frame {
    /// Declared frame length, matching `__sk_buff::len`; host tests only.
    #[cfg(test)]
    fn frame_len(&self) -> usize;
    /// Reads one byte at `offset`.
    fn u8(&self, offset: usize) -> Result<u8, Punt>;
    /// Reads a big-endian `u16` at `offset`.
    fn be_u16(&self, offset: usize) -> Result<u16, Punt>;
    /// Reads the raw IPv4 source and destination ports; the parser applies
    /// `u16::from_be` to each element.
    fn ports_v4(&self, offset: usize) -> Result<[u16; 2], Punt>;
    /// Reads an IPv4 destination at `offset`.
    fn addr_v4(&self, offset: usize) -> Result<AddrV4, Punt>;
    /// Reads an IPv6 destination at `offset`.
    fn addr_v6(&self, offset: usize) -> Result<AddrV6, Punt>;
}

/// Reason a packet is punted to the userspace datapath.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Punt {
    Vlan,
    Parse,
    Fragment,
    ExtHeader,
    MappedV6,
    OtherProto,
    Dns,
    Quic,
    Disabled,
    NoGeneration,
    NoRuleV4,
    NoRuleV6,
}

impl Punt {
    /// Stable index in the per-CPU stats array.
    pub(crate) const fn stat_index(self) -> u32 {
        match self {
            Self::Vlan => STAT_PUNT_VLAN,
            Self::Parse => STAT_PUNT_PARSE,
            Self::Fragment => STAT_PUNT_FRAGMENT,
            Self::ExtHeader => STAT_PUNT_EXT_HEADER,
            Self::MappedV6 => STAT_PUNT_MAPPED_V6,
            Self::OtherProto => STAT_PUNT_OTHER_PROTO,
            Self::Dns => STAT_PUNT_DNS,
            Self::Quic => STAT_PUNT_QUIC,
            Self::Disabled => STAT_PUNT_DISABLED,
            Self::NoGeneration => STAT_PUNT_NO_GENERATION,
            Self::NoRuleV4 => STAT_PUNT_NO_RULE_V4,
            Self::NoRuleV6 => STAT_PUNT_NO_RULE_V6,
        }
    }
}

/// Destination address of a supported packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Address {
    V4(AddrV4),
    V6(AddrV6),
}

/// Minimal packet description for classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Packet {
    pub(crate) address: Address,
    pub(crate) dst_port: u16,
    pub(crate) is_udp: bool,
    pub(crate) ordinary_v4: bool,
}

/// DNS/QUIC punts must happen before any prefix can direct the flow.
#[inline(always)]
pub(crate) fn check_pre_rule(packet: &Packet) -> Result<(), Punt> {
    if packet.dst_port == DNS_PORT {
        return Err(Punt::Dns);
    }
    if packet.is_udp && packet.dst_port == QUIC_PORT {
        return Err(Punt::Quic);
    }
    Ok(())
}

/// Parses a frame and applies the pre-rule punts. Test entry for host tests and
/// the kernel harness.
#[cfg(test)]
#[inline(always)]
pub(crate) fn parse_before_rules<F: Frame + ?Sized>(frame: &F) -> Result<Packet, Punt> {
    let packet = parse(frame, frame.frame_len())?;
    check_pre_rule(&packet)?;
    Ok(packet)
}

#[inline(always)]
pub(crate) fn parse<F: Frame + ?Sized>(frame: &F, frame_len: usize) -> Result<Packet, Punt> {
    let ether_type = frame.be_u16(12)?;
    match ether_type {
        ETH_P_IP => parse_ipv4(frame, frame_len),
        ETH_P_IPV6 => parse_ipv6(frame, frame_len),
        ETH_P_8021Q
        | ETH_P_8021AD
        | ETH_P_QINQ
        | ETH_P_MPLS_UC
        | ETH_P_MPLS_MC
        | ETH_P_PPPOE_DISCOVERY
        | ETH_P_PPPOE_SESSION => Err(Punt::Vlan),
        _ => Err(Punt::OtherProto),
    }
}

#[inline(always)]
fn parse_ipv4<F: Frame + ?Sized>(frame: &F, frame_len: usize) -> Result<Packet, Punt> {
    const IP_OFF: usize = ETH_HDR_LEN;

    let version_ihl = frame.u8(IP_OFF)?;
    if version_ihl >> 4 != 4 {
        return Err(Punt::Parse);
    }

    let ihl = usize::from(version_ihl & 0x0f);
    if ihl < IPV4_MIN_IHL {
        return Err(Punt::Parse);
    }
    let ip_header_len = ihl * 4;

    let total_len = usize::from(frame.be_u16(IP_OFF + 2)?);
    if total_len < ip_header_len + MIN_L4_LEN || IP_OFF + total_len > frame_len {
        return Err(Punt::Parse);
    }

    let fragment = frame.be_u16(IP_OFF + 6)?;
    if fragment & IPV4_FRAG_MASK != 0 {
        return Err(Punt::Fragment);
    }

    let protocol = frame.u8(IP_OFF + 9)?;
    let l4_off = IP_OFF + ip_header_len;
    if l4_off + MIN_L4_LEN > frame_len {
        return Err(Punt::Parse);
    }

    let address = frame.addr_v4(IP_OFF + 16)?;
    let [src_port, dst_port] = frame.ports_v4(l4_off)?;
    let src_port = u16::from_be(src_port);
    let dst_port = u16::from_be(dst_port);
    match protocol {
        IPPROTO_TCP => {
            let data_offset = usize::from(frame.u8(l4_off + 12)? >> 4);
            if data_offset < TCP_MIN_DATA_OFFSET {
                return Err(Punt::Parse);
            }
            let tcp_header_len = data_offset * 4;
            if ip_header_len + tcp_header_len > total_len || l4_off + tcp_header_len > frame_len {
                return Err(Punt::Parse);
            }

            Ok(Packet {
                address: Address::V4(address),
                dst_port,
                is_udp: false,
                ordinary_v4: ihl == IPV4_MIN_IHL
                    && fragment & 0xbfff == 0
                    && src_port != 0
                    && src_port != DNS_PORT
                    && dst_port != 0
                    && address[0] > 0
                    && address[0] < 224,
            })
        }
        IPPROTO_UDP => {
            let udp_len = usize::from(frame.be_u16(l4_off + 4)?);
            if udp_len < UDP_HDR_LEN || ip_header_len + udp_len > total_len {
                return Err(Punt::Parse);
            }

            Ok(Packet {
                address: Address::V4(address),
                dst_port,
                is_udp: true,
                ordinary_v4: ordinary_ipv4_udp(
                    ihl,
                    fragment,
                    total_len - ip_header_len,
                    udp_len,
                    [src_port, dst_port],
                    address[0],
                ),
            })
        }
        _ => Err(Punt::OtherProto),
    }
}

#[inline(always)]
fn parse_ipv6<F: Frame + ?Sized>(frame: &F, frame_len: usize) -> Result<Packet, Punt> {
    const IP_OFF: usize = ETH_HDR_LEN;

    let version = frame.u8(IP_OFF)?;
    if version >> 4 != 6 {
        return Err(Punt::Parse);
    }

    let payload_len = usize::from(frame.be_u16(IP_OFF + 4)?);
    if payload_len < MIN_L4_LEN || IP_OFF + IPV6_HDR_LEN + payload_len > frame_len {
        return Err(Punt::Parse);
    }

    let next_header = frame.u8(IP_OFF + 6)?;
    let address = frame.addr_v6(IP_OFF + 24)?;
    if is_ipv4_mapped(&address) {
        return Err(Punt::MappedV6);
    }

    let l4_off = IP_OFF + IPV6_HDR_LEN;
    if l4_off + MIN_L4_LEN > frame_len {
        return Err(Punt::Parse);
    }

    match next_header {
        IPPROTO_TCP => {
            if payload_len < TCP_MIN_DATA_OFFSET * 4 {
                return Err(Punt::Parse);
            }
            let data_offset = usize::from(frame.u8(l4_off + 12)? >> 4);
            if data_offset < TCP_MIN_DATA_OFFSET {
                return Err(Punt::Parse);
            }
            let tcp_header_len = data_offset * 4;
            if tcp_header_len > payload_len || l4_off + tcp_header_len > frame_len {
                return Err(Punt::Parse);
            }

            let dst_port = frame.be_u16(l4_off + 2)?;
            Ok(Packet {
                address: Address::V6(address),
                dst_port,
                is_udp: false,
                ordinary_v4: false,
            })
        }
        IPPROTO_UDP => {
            let udp_len = usize::from(frame.be_u16(l4_off + 4)?);
            if udp_len < UDP_HDR_LEN || udp_len > payload_len {
                return Err(Punt::Parse);
            }

            let dst_port = frame.be_u16(l4_off + 2)?;
            Ok(Packet {
                address: Address::V6(address),
                dst_port,
                is_udp: true,
                ordinary_v4: false,
            })
        }
        IPV6_EXT_HOP_BY_HOP | IPV6_EXT_ROUTING | IPV6_EXT_FRAGMENT | IPV6_EXT_ESP | IPV6_EXT_AH
        | IPV6_EXT_DEST_OPTS | IPV6_EXT_MOBILITY | IPV6_EXT_HIP | IPV6_EXT_SHIM6 => {
            Err(Punt::ExtHeader)
        }
        _ => Err(Punt::OtherProto),
    }
}

#[inline(always)]
fn is_ipv4_mapped(address: &AddrV6) -> bool {
    address[..10] == [0; 10] && address[10] == 0xff && address[11] == 0xff
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use super::*;
    use crate::abi::STATS_MAX_ENTRIES;
    use crate::test_frame::{Case, Outcome, focused_cases, host_only_cases, view, view_with_len};

    fn all_cases() -> impl Iterator<Item = Case> {
        focused_cases().into_iter().chain(host_only_cases())
    }

    fn expected(case: &Case) -> Result<Packet, Punt> {
        match case.outcome {
            Outcome::Punt(punt) => Err(punt),
            Outcome::Packet(packet) => Ok(packet),
        }
    }

    fn parse_frame(bytes: &[u8], declared: usize) -> Result<Packet, Punt> {
        parse_before_rules(&view_with_len(bytes, declared))
    }

    #[test]
    fn focused_frames_match_expected_outcomes_without_panicking() {
        for case in all_cases() {
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                parse_frame(&case.frame, case.frame.len())
            }))
            .unwrap_or_else(|_| panic!("{} panicked while parsing", case.name));
            assert_eq!(outcome, expected(&case), "{}", case.name);
        }
    }

    #[test]
    fn dns_and_quic_punts_have_a_structured_parse() {
        for case in all_cases() {
            if let Outcome::Punt(punt @ (Punt::Dns | Punt::Quic)) = case.outcome {
                let frame = view(&case.frame);
                assert!(parse(&frame, frame.frame_len()).is_ok(), "{}", case.name);
                assert_eq!(
                    parse_frame(&case.frame, case.frame.len()),
                    Err(punt),
                    "{}",
                    case.name
                );
            }
        }
    }

    #[test]
    fn sub_ethernet_lengths_punt_parse() {
        for case in all_cases() {
            for declared in 0..ETH_HDR_LEN {
                assert_eq!(
                    parse_frame(&case.frame, declared),
                    Err(Punt::Parse),
                    "{} at {declared}",
                    case.name
                );
            }
        }
    }

    #[test]
    fn one_byte_short_of_the_ip_length_punts_parse() {
        for name in ["ipv4 tcp", "ipv4 udp", "ipv6 tcp", "ipv6 udp"] {
            let case = all_cases()
                .find(|case| case.name == name)
                .unwrap_or_else(|| panic!("missing sample {name}"));
            assert_eq!(
                parse_frame(&case.frame, case.frame.len()),
                expected(&case),
                "{name}"
            );
            assert_eq!(
                parse_frame(&case.frame, case.frame.len() - 1),
                Err(Punt::Parse),
                "{name} one byte short"
            );
        }
    }

    /// Fixed-seed corpus over arbitrary bytes, declared-length mismatches, and
    /// bit flips. A real cargo-fuzz target needs a separate crate and a nightly
    /// sanitizer; this keeps the stable-toolchain tests hermetic.
    #[test]
    fn bounded_corpus_is_total_and_deterministic() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        for _ in 0..20_000 {
            let len = (next() % 192) as usize;
            let bytes = (0..len).map(|_| next() as u8).collect::<Vec<_>>();
            assert_bounded(&bytes, (next() as usize) % (len + 9));
        }

        for case in all_cases() {
            for declared in 0..=case.frame.len() + 8 {
                assert_bounded(&case.frame, declared);
            }
            for index in 0..case.frame.len() {
                let mut mutated = case.frame.clone();
                mutated[index] ^= 0x01;
                assert_bounded(&mutated, mutated.len());
            }
        }
    }

    fn assert_bounded(bytes: &[u8], declared: usize) {
        let outcome = catch_unwind(AssertUnwindSafe(|| parse_frame(bytes, declared)))
            .unwrap_or_else(|_| panic!("parser panicked for {declared} bytes of {bytes:?}"));
        match outcome {
            Ok(packet) => assert_eq!(parse_frame(bytes, declared), Ok(packet)),
            Err(punt) => assert!(punt.stat_index() < STATS_MAX_ENTRIES),
        }
    }

    #[test]
    fn every_punt_maps_to_a_small_stable_counter() {
        let cases = [
            (Punt::Vlan, STAT_PUNT_VLAN),
            (Punt::Parse, STAT_PUNT_PARSE),
            (Punt::Fragment, STAT_PUNT_FRAGMENT),
            (Punt::ExtHeader, STAT_PUNT_EXT_HEADER),
            (Punt::MappedV6, STAT_PUNT_MAPPED_V6),
            (Punt::OtherProto, STAT_PUNT_OTHER_PROTO),
            (Punt::Dns, STAT_PUNT_DNS),
            (Punt::Quic, STAT_PUNT_QUIC),
            (Punt::Disabled, STAT_PUNT_DISABLED),
            (Punt::NoGeneration, STAT_PUNT_NO_GENERATION),
            (Punt::NoRuleV4, STAT_PUNT_NO_RULE_V4),
            (Punt::NoRuleV6, STAT_PUNT_NO_RULE_V6),
        ];
        for (punt, expected) in cases {
            assert_eq!(punt.stat_index(), expected);
            assert!(expected < STATS_MAX_ENTRIES);
        }
    }
}
