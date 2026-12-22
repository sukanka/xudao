//! Shared frame parser for the TC ingress classifier.
//!
//! The parser is written against the [`Frame`] byte-access trait so the exact
//! same source compiles for `bpfel-unknown-none` (backed by `TcContext`) and
//! for host tests (backed by byte slices). It never indexes a slice directly
//! and never allocates; every short, malformed, or unsupported frame becomes a
//! [`Punt`].
//!
//! Classification is split in two: [`parse_before_rules`] parses the frame and
//! applies the DNS/QUIC punts that precede any rule lookup. The classifier
//! then evaluates the published LPM generation. Host tests exercise the first
//! half directly and the ignored kernel harness runs the real program.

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
    /// Declared frame length, matching `__sk_buff::len`.
    fn frame_len(&self) -> usize;
    /// Reads one byte at `offset`.
    fn u8(&self, offset: usize) -> Result<u8, Punt>;
    /// Reads a big-endian `u16` at `offset`.
    fn be_u16(&self, offset: usize) -> Result<u16, Punt>;
    /// Reads the IPv4 source and destination ports as one big-endian pair.
    ///
    /// The default performs two [`Frame::be_u16`] reads; the kernel and host
    /// implementations override it with a single four-byte load.
    #[inline(always)]
    fn ports_v4(&self, offset: usize) -> Result<[u16; 2], Punt> {
        Ok([self.be_u16(offset)?, self.be_u16(offset + 2)?])
    }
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

/// Parses a frame and applies the punts that precede rule evaluation.
#[inline(always)]
pub(crate) fn parse_before_rules<F: Frame + ?Sized>(frame: &F) -> Result<Packet, Punt> {
    let packet = parse(frame)?;
    match pre_rule_punt(&packet) {
        Some(punt) => Err(punt),
        None => Ok(packet),
    }
}

/// DNS and QUIC punts must happen before any prefix can direct the flow.
#[inline(always)]
fn pre_rule_punt(packet: &Packet) -> Option<Punt> {
    if packet.dst_port == DNS_PORT {
        Some(Punt::Dns)
    } else if packet.is_udp && packet.dst_port == QUIC_PORT {
        Some(Punt::Quic)
    } else {
        None
    }
}

#[inline(always)]
fn parse<F: Frame + ?Sized>(frame: &F) -> Result<Packet, Punt> {
    let ether_type = frame.be_u16(12)?;
    match ether_type {
        ETH_P_IP => parse_ipv4(frame),
        ETH_P_IPV6 => parse_ipv6(frame),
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
fn parse_ipv4<F: Frame + ?Sized>(frame: &F) -> Result<Packet, Punt> {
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
    if total_len < ip_header_len + MIN_L4_LEN || IP_OFF + total_len > frame.frame_len() {
        return Err(Punt::Parse);
    }

    let fragment = frame.be_u16(IP_OFF + 6)?;
    if fragment & IPV4_FRAG_MASK != 0 {
        return Err(Punt::Fragment);
    }

    let protocol = frame.u8(IP_OFF + 9)?;
    let l4_off = IP_OFF + ip_header_len;
    if l4_off + MIN_L4_LEN > frame.frame_len() {
        return Err(Punt::Parse);
    }

    let address = frame.addr_v4(IP_OFF + 16)?;
    let [src_port, dst_port] = frame.ports_v4(l4_off)?;
    match protocol {
        IPPROTO_TCP => {
            let data_offset = usize::from(frame.u8(l4_off + 12)? >> 4);
            if data_offset < TCP_MIN_DATA_OFFSET {
                return Err(Punt::Parse);
            }
            let tcp_header_len = data_offset * 4;
            if ip_header_len + tcp_header_len > total_len
                || l4_off + tcp_header_len > frame.frame_len()
            {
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
fn parse_ipv6<F: Frame + ?Sized>(frame: &F) -> Result<Packet, Punt> {
    const IP_OFF: usize = ETH_HDR_LEN;

    let version = frame.u8(IP_OFF)?;
    if version >> 4 != 6 {
        return Err(Punt::Parse);
    }

    let payload_len = usize::from(frame.be_u16(IP_OFF + 4)?);
    if payload_len < MIN_L4_LEN || IP_OFF + IPV6_HDR_LEN + payload_len > frame.frame_len() {
        return Err(Punt::Parse);
    }

    let next_header = frame.u8(IP_OFF + 6)?;
    let address = frame.addr_v6(IP_OFF + 24)?;
    if is_ipv4_mapped(&address) {
        return Err(Punt::MappedV6);
    }

    let l4_off = IP_OFF + IPV6_HDR_LEN;
    if l4_off + MIN_L4_LEN > frame.frame_len() {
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
            if tcp_header_len > payload_len || l4_off + tcp_header_len > frame.frame_len() {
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

    #[test]
    fn focused_frames_match_expected_outcomes_without_panicking() {
        for case in all_cases() {
            let outcome = catch_unwind(AssertUnwindSafe(|| parse_before_rules(&view(&case.frame))))
                .unwrap_or_else(|_| panic!("{} panicked while parsing", case.name));
            assert_eq!(outcome, expected(&case), "{}", case.name);
        }
    }

    /// The structured parse phase stays separate from the DNS/QUIC gate, so a
    /// pre-rule punt must still describe a fully parsed packet.
    #[test]
    fn pre_rule_punts_still_produce_a_structured_packet() {
        for case in all_cases() {
            let parsed = parse(&view(&case.frame));
            match case.outcome {
                Outcome::Punt(punt @ (Punt::Dns | Punt::Quic)) => {
                    let packet = parsed.unwrap_or_else(|error| {
                        panic!("{} should parse structurally, got {error:?}", case.name)
                    });
                    assert_eq!(pre_rule_punt(&packet), Some(punt), "{}", case.name);
                    let port = if punt == Punt::Dns {
                        DNS_PORT
                    } else {
                        QUIC_PORT
                    };
                    assert_eq!(packet.dst_port, port, "{}", case.name);
                }
                _ => assert_eq!(parsed, expected(&case), "{}", case.name),
            }
        }
    }

    /// Frames shorter than an Ethernet header cannot even expose the ethertype.
    #[test]
    fn declared_lengths_below_the_ethernet_header_always_punt_parse() {
        for case in all_cases() {
            for declared in 0..ETH_HDR_LEN {
                assert_eq!(
                    parse_before_rules(&view_with_len(&case.frame, declared)),
                    Err(Punt::Parse),
                    "{} at declared length {declared}",
                    case.name
                );
            }
        }
    }

    /// Complete TCP/UDP frames require their full IP length; one byte less must
    /// not parse.
    #[test]
    fn one_byte_short_of_the_ip_length_punts_parse() {
        for name in ["ipv4 tcp", "ipv4 udp", "ipv6 tcp", "ipv6 udp"] {
            let case = all_cases()
                .find(|case| case.name == name)
                .unwrap_or_else(|| panic!("missing sample {name}"));
            assert_eq!(
                parse_before_rules(&view(&case.frame)),
                expected(&case),
                "{name} full frame"
            );
            assert_eq!(
                parse_before_rules(&view_with_len(&case.frame, case.frame.len() - 1)),
                Err(Punt::Parse),
                "{name} one byte short"
            );
        }
    }

    /// Bounded deterministic corpus.
    ///
    /// This is a fast, hermetic regression check that complements the focused
    /// matrix: arbitrary bytes, declared-length mismatches, and single-bit
    /// mutations all go through the exact shared parser. A real `cargo fuzz`
    /// target can be layered on top later (it needs a separate crate and a
    /// nightly sanitizer); this corpus keeps the stable-toolchain tests
    /// hermetic, while the privileged `BPF_PROG_TEST_RUN` harness in `test_run`
    /// remains the check for the kernel program itself.
    #[test]
    fn bounded_deterministic_corpus_is_total_and_deterministic() {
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
            let declared = (next() as usize) % (len + 9);
            assert_parse_is_bounded(&bytes, declared);
        }

        for case in all_cases() {
            for declared in 0..=case.frame.len() + 8 {
                assert_parse_is_bounded(&case.frame, declared);
            }
            for index in 0..case.frame.len() {
                let mut mutated = case.frame.clone();
                mutated[index] ^= 0x01;
                assert_parse_is_bounded(&mutated, mutated.len());
            }
        }
    }

    /// A parse either punts with a bounded counter or yields a packet that
    /// survived the pre-rule DNS/QUIC gate, and repeating it is deterministic.
    fn assert_parse_is_bounded(bytes: &[u8], declared: usize) {
        let frame = view_with_len(bytes, declared);
        let outcome =
            catch_unwind(AssertUnwindSafe(|| parse_before_rules(&frame))).unwrap_or_else(|_| {
                panic!("parser panicked for {declared} declared bytes of {bytes:?}")
            });
        match outcome {
            Ok(packet) => {
                assert!(
                    declared >= ETH_HDR_LEN,
                    "parsed {packet:?} from a sub-Ethernet frame"
                );
                assert_ne!(
                    packet.dst_port, DNS_PORT,
                    "DNS packet escaped the pre-rule gate"
                );
                assert!(
                    !(packet.is_udp && packet.dst_port == QUIC_PORT),
                    "QUIC packet escaped the pre-rule gate"
                );
                assert_eq!(
                    parse_before_rules(&frame),
                    Ok(packet),
                    "parse is not deterministic"
                );
            }
            Err(punt) => assert!(
                punt.stat_index() < STATS_MAX_ENTRIES,
                "{punt:?} maps outside the stats array"
            ),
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
