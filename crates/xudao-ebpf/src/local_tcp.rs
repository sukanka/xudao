//! Local-output TCP DIRECT admission for the nft_compat `xt_bpf` hook.
//!
//! `xt_bpf` runs this `SOCKET_FILTER` from the `output_nat` LOCAL_OUT path, so
//! packet data starts at the IP header and never at an Ethernet header. The
//! program returns a positive match only for an ordinary, unmarked initial
//! TCP SYN whose destination is an exact literal DIRECT entry in the active
//! generation. Every parse or helper failure returns zero, which leaves the
//! packet on the existing redirect.

use crate::abi::{ACTION_DIRECT, AddrV4, AddrV6, RuleValue};

/// IPv4 header length without options.
const IPV4_HEADER_LEN: usize = 20;
/// Fixed IPv6 header length.
const IPV6_HEADER_LEN: usize = 40;
/// TCP header length without options.
const TCP_HEADER_LEN: usize = 20;
/// Bytes needed to inspect the largest ordinary TCP SYN: a fixed IPv6 header
/// followed by the first 20 bytes of the TCP header. TCP options are not read.
#[cfg(test)]
pub(crate) const HEADER_WINDOW: usize = IPV6_HEADER_LEN + TCP_HEADER_LEN;

const IPPROTO_TCP: u8 = 6;
const DNS_PORT: u16 = 53;
/// MF plus fragment offset. The don't-fragment bit is not a fragment.
const IPV4_FRAGMENT_MASK: u16 = 0x3fff;

const TCP_SYN: u8 = 0x02;
const TCP_ECE: u8 = 0x40;
const TCP_CWR: u8 = 0x80;
/// An initial SYN may still negotiate ECN with ECE and CWR. ACK, FIN, RST,
/// PSH, URG, and unknown bits are rejected.
const TCP_INITIAL_SYN_FLAGS: u8 = TCP_SYN | TCP_ECE | TCP_CWR;

const IPV6_EXT_HOP_BY_HOP: u8 = 0;
const IPV6_EXT_ROUTING: u8 = 43;
const IPV6_EXT_FRAGMENT: u8 = 44;
const IPV6_EXT_ESP: u8 = 50;
const IPV6_EXT_AH: u8 = 51;
const IPV6_EXT_DEST_OPTS: u8 = 60;
const IPV6_EXT_MOBILITY: u8 = 135;
const IPV6_EXT_HIP: u8 = 139;
const IPV6_EXT_SHIM6: u8 = 140;

/// Why a packet was not admitted.
///
/// The program does not write the ABI stats array; the nft rule counter is the
/// positive observation point. These values only document and test the
/// fail-closed paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reject {
    /// A packet-data helper failed.
    Helper,
    /// The header, length, flags, or ports were not an ordinary SYN.
    Parse,
    /// The IPv4 packet was a fragment.
    Fragment,
    /// The IPv6 packet carried an extension header instead of plain TCP.
    ExtHeader,
    /// A source or destination was an IPv4-mapped IPv6 address.
    MappedV6,
    /// The skb carried a non-zero mark.
    Marked,
    /// The state word suspended decisions.
    Disabled,
    /// The active generation's inner map was not available.
    NoGeneration,
    /// The matched rule was not an exact unconditional DIRECT in the active
    /// generation.
    Rule,
    /// The active generation changed while the packet was being classified.
    GenerationChanged,
}

/// Address family and destination selected from an ordinary packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Family {
    V4(AddrV4),
    V6(AddrV6),
}

/// The tuple needed for an LPM lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LocalTcp {
    pub(crate) family: Family,
    pub(crate) src_port: u16,
    pub(crate) dst_port: u16,
}

/// Parse an L3 packet window taken from the LOCAL_OUT skb.
///
/// `frame` is the leading bytes copied from packet data and `frame_len` is the
/// complete skb length. All slicing is bounded by both.
#[cfg(test)]
pub(crate) fn parse_local_tcp(frame: &[u8], frame_len: usize) -> Result<LocalTcp, Reject> {
    if frame_len < frame.len() {
        return Err(Reject::Parse);
    }
    let version = frame.first().ok_or(Reject::Parse)? >> 4;
    match version {
        4 => parse_ipv4(frame, frame_len),
        6 => parse_ipv6(frame, frame_len),
        _ => Err(Reject::Parse),
    }
}

pub(crate) fn parse_ipv4(frame: &[u8], frame_len: usize) -> Result<LocalTcp, Reject> {
    if frame_len < IPV4_HEADER_LEN + TCP_HEADER_LEN
        || frame.len() < IPV4_HEADER_LEN + TCP_HEADER_LEN
    {
        return Err(Reject::Parse);
    }

    let version_ihl = frame[0];
    if version_ihl >> 4 != 4 || version_ihl & 0x0f != 5 {
        return Err(Reject::Parse);
    }

    let total_len = usize::from(u16::from_be_bytes([frame[2], frame[3]]));
    if total_len < IPV4_HEADER_LEN + TCP_HEADER_LEN || total_len > frame_len {
        return Err(Reject::Parse);
    }

    let fragment = u16::from_be_bytes([frame[6], frame[7]]);
    if fragment & IPV4_FRAGMENT_MASK != 0 {
        return Err(Reject::Fragment);
    }
    if frame[9] != IPPROTO_TCP {
        return Err(Reject::Parse);
    }

    let address = [frame[16], frame[17], frame[18], frame[19]];
    let (src_port, dst_port) = parse_tcp(&frame[IPV4_HEADER_LEN..], total_len - IPV4_HEADER_LEN)?;
    Ok(LocalTcp {
        family: Family::V4(address),
        src_port,
        dst_port,
    })
}

#[cfg(test)]
fn parse_ipv6(frame: &[u8], frame_len: usize) -> Result<LocalTcp, Reject> {
    if frame_len < IPV6_HEADER_LEN + TCP_HEADER_LEN
        || frame.len() < IPV6_HEADER_LEN + TCP_HEADER_LEN
    {
        return Err(Reject::Parse);
    }
    parse_ipv6_parts(
        &frame[..IPV6_HEADER_LEN],
        &frame[IPV6_HEADER_LEN..],
        frame_len,
    )
}

/// Parse the fixed IPv6 header and copied TCP prefix separately.
///
/// The BPF path must not build a zero-initialized combined frame: LLVM lowers
/// that to a `memset` subprogram, and the non-root verifier rejects the
/// resulting variable stack-pointer arithmetic.
pub(crate) fn parse_ipv6_parts(
    header: &[u8],
    tcp: &[u8],
    frame_len: usize,
) -> Result<LocalTcp, Reject> {
    if header.len() < IPV6_HEADER_LEN
        || tcp.len() < TCP_HEADER_LEN
        || frame_len < IPV6_HEADER_LEN + TCP_HEADER_LEN
    {
        return Err(Reject::Parse);
    }
    if header[0] >> 4 != 6 {
        return Err(Reject::Parse);
    }

    let payload_len = usize::from(u16::from_be_bytes([header[4], header[5]]));
    // A zero payload length is a jumbogram or an empty packet; neither is an
    // ordinary TCP SYN. Extension headers are rejected below.
    if payload_len < TCP_HEADER_LEN || IPV6_HEADER_LEN + payload_len > frame_len {
        return Err(Reject::Parse);
    }

    match header[6] {
        IPPROTO_TCP => {}
        IPV6_EXT_HOP_BY_HOP | IPV6_EXT_ROUTING | IPV6_EXT_FRAGMENT | IPV6_EXT_ESP | IPV6_EXT_AH
        | IPV6_EXT_DEST_OPTS | IPV6_EXT_MOBILITY | IPV6_EXT_HIP | IPV6_EXT_SHIM6 => {
            return Err(Reject::ExtHeader);
        }
        _ => return Err(Reject::Parse),
    }

    let source: AddrV6 = [
        header[8], header[9], header[10], header[11], header[12], header[13], header[14],
        header[15], header[16], header[17], header[18], header[19], header[20], header[21],
        header[22], header[23],
    ];
    let destination: AddrV6 = [
        header[24], header[25], header[26], header[27], header[28], header[29], header[30],
        header[31], header[32], header[33], header[34], header[35], header[36], header[37],
        header[38], header[39],
    ];
    if is_ipv4_mapped(&source) || is_ipv4_mapped(&destination) {
        return Err(Reject::MappedV6);
    }

    let (src_port, dst_port) = parse_tcp(tcp, payload_len)?;
    Ok(LocalTcp {
        family: Family::V6(destination),
        src_port,
        dst_port,
    })
}

fn parse_tcp(segment: &[u8], segment_len: usize) -> Result<(u16, u16), Reject> {
    if segment_len < TCP_HEADER_LEN || segment.len() < TCP_HEADER_LEN {
        return Err(Reject::Parse);
    }

    let data_offset_byte = segment[12];
    let data_offset = usize::from(data_offset_byte >> 4);
    if data_offset < 5 || (data_offset_byte & 0x0f) != 0 {
        return Err(Reject::Parse);
    }
    if data_offset * 4 > segment_len {
        return Err(Reject::Parse);
    }

    let flags = segment[13];
    if (flags & TCP_SYN) == 0 || (flags & !TCP_INITIAL_SYN_FLAGS) != 0 {
        return Err(Reject::Parse);
    }

    let src_port = u16::from_be_bytes([segment[0], segment[1]]);
    let dst_port = u16::from_be_bytes([segment[2], segment[3]]);
    if src_port == 0 || dst_port == 0 || src_port == DNS_PORT || dst_port == DNS_PORT {
        return Err(Reject::Parse);
    }
    Ok((src_port, dst_port))
}

fn is_ipv4_mapped(address: &AddrV6) -> bool {
    address[..10] == [0; 10] && address[10] == 0xff && address[11] == 0xff
}

/// Admit only an exact unconditional DIRECT value in the active generation.
///
/// Conditional TCP/UDP proxy actions, PUNT, stale generations, and unknown
/// actions or operands never admit.
pub(crate) fn rule_admits(rule: &RuleValue, generation: u32) -> bool {
    generation != 0
        && rule.generation == generation
        && rule.action == ACTION_DIRECT
        && rule.condition == 0
}

#[cfg(target_arch = "bpf")]
mod program {
    use aya_ebpf::{
        EbpfContext, bindings::__sk_buff, macros::socket_filter, maps::lpm_trie::Key,
        programs::SkBuffContext,
    };

    use crate::abi::{AddrV4, AddrV6, generation_slot};
    use crate::classifier::{XUDAO_RULES_V4, XUDAO_RULES_V6, read_generation};

    use super::{
        Family, IPV6_HEADER_LEN, Reject, TCP_HEADER_LEN, parse_ipv4, parse_ipv6_parts, rule_admits,
    };

    /// Return one only for an admitted literal-DIRECT initial SYN.
    #[socket_filter]
    pub fn xudao_local_tcp(ctx: SkBuffContext) -> i64 {
        admit(&ctx).map_or(0, |()| 1)
    }

    #[inline(always)]
    fn admit(ctx: &SkBuffContext) -> Result<(), Reject> {
        let generation = read_generation();
        if generation == 0 {
            return Err(Reject::Disabled);
        }

        // SAFETY: Aya supplies the kernel's verifier-checked socket-filter
        // context pointer for this invocation. Reading `mark` is allowed for
        // SOCKET_FILTER programs and does not mutate the skb.
        let mark = unsafe { (*ctx.as_ptr().cast::<__sk_buff>()).mark };
        if mark != 0 {
            return Err(Reject::Marked);
        }

        let frame_len = usize::try_from(ctx.len()).map_err(|_| Reject::Parse)?;
        // Load the fixed header and TCP prefix directly. Building a zeroed
        // combined window compiles to a memset subprogram whose stack pointer
        // arithmetic the non-root verifier rejects.
        let header = ctx
            .load::<[u8; IPV6_HEADER_LEN]>(0)
            .map_err(|_| Reject::Helper)?;
        let packet = if header[0] >> 4 == 6 {
            let tcp = ctx
                .load::<[u8; TCP_HEADER_LEN]>(IPV6_HEADER_LEN)
                .map_err(|_| Reject::Helper)?;
            parse_ipv6_parts(&header, &tcp, frame_len)?
        } else {
            parse_ipv4(&header, frame_len)?
        };

        let slot = generation_slot(generation);
        let admitted = match packet.family {
            Family::V4(address) => lookup_v4(slot, address, generation)?,
            Family::V6(address) => lookup_v6(slot, address, generation)?,
        };
        if !admitted {
            return Err(Reject::Rule);
        }

        if read_generation() != generation {
            return Err(Reject::GenerationChanged);
        }
        Ok(())
    }

    #[inline(always)]
    fn lookup_v4(slot: u32, address: AddrV4, generation: u32) -> Result<bool, Reject> {
        let rules = XUDAO_RULES_V4.get(slot).ok_or(Reject::NoGeneration)?;
        let Some(rule) = rules.get(&Key::new(32, address)) else {
            return Ok(false);
        };
        Ok(rule_admits(rule, generation))
    }

    #[inline(always)]
    fn lookup_v6(slot: u32, address: AddrV6, generation: u32) -> Result<bool, Reject> {
        let rules = XUDAO_RULES_V6.get(slot).ok_or(Reject::NoGeneration)?;
        let Some(rule) = rules.get(&Key::new(128, address)) else {
            return Ok(false);
        };
        Ok(rule_admits(rule, generation))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{ACTION_DIRECT_TCP4, ACTION_PROXY_UDP4, ACTION_PUNT};

    const TCP_ACK: u8 = 0x10;
    const TCP_FIN: u8 = 0x01;
    const TCP_RST: u8 = 0x04;
    const TCP_PSH: u8 = 0x08;
    const TCP_URG: u8 = 0x20;

    const SRC_PORT: u16 = 12_345;
    const DST_PORT: u16 = 19_000;

    fn ipv4_syn() -> [u8; 40] {
        let mut packet = [0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[9] = IPPROTO_TCP;
        packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
        packet[16..20].copy_from_slice(&[203, 0, 113, 2]);
        write_tcp(&mut packet[20..40], TCP_SYN);
        packet
    }

    fn ipv6_syn() -> [u8; 60] {
        let mut packet = [0u8; 60];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&20u16.to_be_bytes());
        packet[6] = IPPROTO_TCP;
        packet[8..24]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        packet[24..40]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        write_tcp(&mut packet[40..60], TCP_SYN);
        packet
    }

    fn write_tcp(segment: &mut [u8], flags: u8) {
        segment[0..2].copy_from_slice(&SRC_PORT.to_be_bytes());
        segment[2..4].copy_from_slice(&DST_PORT.to_be_bytes());
        segment[12] = 0x50;
        segment[13] = flags;
    }

    fn parse_v4(packet: &[u8]) -> Result<LocalTcp, Reject> {
        parse_local_tcp(packet, packet.len())
    }

    fn parse_v6(packet: &[u8]) -> Result<LocalTcp, Reject> {
        parse_local_tcp(packet, packet.len())
    }

    #[test]
    fn ipv4_initial_syn_is_parsed_from_the_ip_header() {
        assert_eq!(
            parse_v4(&ipv4_syn()),
            Ok(LocalTcp {
                family: Family::V4([203, 0, 113, 2]),
                src_port: SRC_PORT,
                dst_port: DST_PORT,
            })
        );
    }

    #[test]
    fn ipv6_initial_syn_is_parsed_from_the_ip_header() {
        assert_eq!(
            parse_v6(&ipv6_syn()),
            Ok(LocalTcp {
                family: Family::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,]),
                src_port: SRC_PORT,
                dst_port: DST_PORT,
            })
        );
    }

    #[test]
    fn ipv6_parts_parse_without_a_combined_frame() {
        let packet = ipv6_syn();
        assert_eq!(
            parse_ipv6_parts(
                &packet[..IPV6_HEADER_LEN],
                &packet[IPV6_HEADER_LEN..],
                packet.len()
            ),
            parse_v6(&packet)
        );
    }

    #[test]
    fn ecn_setup_syn_is_admitted() {
        let mut packet = ipv4_syn();
        packet[33] = TCP_SYN | TCP_ECE | TCP_CWR;
        assert!(parse_v4(&packet).is_ok());

        let mut packet = ipv6_syn();
        packet[53] = TCP_SYN | TCP_ECE | TCP_CWR;
        assert!(parse_v6(&packet).is_ok());
    }

    #[test]
    fn non_initial_or_non_plain_tcp_flags_are_rejected() {
        for flags in [
            0,
            TCP_ACK,
            TCP_FIN,
            TCP_RST,
            TCP_PSH,
            TCP_URG,
            TCP_SYN | TCP_ACK,
            TCP_SYN | TCP_FIN,
            TCP_SYN | TCP_RST,
            TCP_SYN | TCP_PSH,
            TCP_SYN | TCP_URG,
            TCP_SYN | TCP_ACK | TCP_ECE,
            TCP_SYN | 0x08,
        ] {
            let mut packet = ipv4_syn();
            packet[33] = flags;
            assert_eq!(parse_v4(&packet), Err(Reject::Parse), "flags {flags:#x}");
        }
    }

    #[test]
    fn tcp_ports_must_be_non_zero_and_not_dns() {
        for (src, dst) in [
            (0, DST_PORT),
            (SRC_PORT, 0),
            (DNS_PORT, DST_PORT),
            (SRC_PORT, DNS_PORT),
        ] {
            let mut packet = ipv4_syn();
            packet[20..22].copy_from_slice(&src.to_be_bytes());
            packet[22..24].copy_from_slice(&dst.to_be_bytes());
            assert_eq!(parse_v4(&packet), Err(Reject::Parse), "{src} -> {dst}");
        }
    }

    #[test]
    fn tcp_options_are_allowed_when_bounded() {
        let mut packet = [0u8; 56];
        packet[..40].copy_from_slice(&ipv4_syn());
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&56u16.to_be_bytes());
        packet[32] = 0x90;
        assert!(parse_v4(&packet).is_ok());
    }

    #[test]
    fn tcp_reserved_bits_and_header_bounds_are_rejected() {
        let mut packet = ipv4_syn();
        packet[32] = 0x51;
        assert_eq!(parse_v4(&packet), Err(Reject::Parse));

        let mut packet = ipv4_syn();
        packet[32] = 0x60;
        assert_eq!(parse_v4(&packet), Err(Reject::Parse));

        let mut packet = ipv4_syn();
        packet[32] = 0x40;
        assert_eq!(parse_v4(&packet), Err(Reject::Parse));
    }

    #[test]
    fn ipv4_options_fragments_and_bounds_are_rejected() {
        let mut packet = ipv4_syn();
        packet[0] = 0x46;
        assert_eq!(parse_v4(&packet), Err(Reject::Parse));

        let mut packet = ipv4_syn();
        packet[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert_eq!(parse_v4(&packet), Err(Reject::Fragment));

        let mut packet = ipv4_syn();
        packet[7] = 1;
        assert_eq!(parse_v4(&packet), Err(Reject::Fragment));

        let mut packet = ipv4_syn();
        packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        assert!(parse_v4(&packet).is_ok());

        let mut packet = ipv4_syn();
        packet[2..4].copy_from_slice(&39u16.to_be_bytes());
        assert_eq!(parse_v4(&packet), Err(Reject::Parse));

        let mut packet = ipv4_syn();
        packet[2..4].copy_from_slice(&41u16.to_be_bytes());
        assert_eq!(parse_v4(&packet), Err(Reject::Parse));

        let mut packet = ipv4_syn();
        packet[9] = 17;
        assert_eq!(parse_v4(&packet), Err(Reject::Parse));
    }

    #[test]
    fn ipv6_extension_jumbo_and_mapped_forms_are_rejected() {
        for next_header in [
            IPV6_EXT_HOP_BY_HOP,
            IPV6_EXT_ROUTING,
            IPV6_EXT_FRAGMENT,
            IPV6_EXT_ESP,
            IPV6_EXT_AH,
            IPV6_EXT_DEST_OPTS,
            IPV6_EXT_MOBILITY,
            IPV6_EXT_HIP,
            IPV6_EXT_SHIM6,
        ] {
            let mut packet = ipv6_syn();
            packet[6] = next_header;
            assert_eq!(parse_v6(&packet), Err(Reject::ExtHeader));
        }

        let mut packet = ipv6_syn();
        packet[4..6].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(parse_v6(&packet), Err(Reject::Parse));

        let mut packet = ipv6_syn();
        packet[4..6].copy_from_slice(&19u16.to_be_bytes());
        assert_eq!(parse_v6(&packet), Err(Reject::Parse));

        let mut packet = ipv6_syn();
        packet[24..34].copy_from_slice(&[0; 10]);
        packet[34] = 0xff;
        packet[35] = 0xff;
        packet[36..40].copy_from_slice(&[192, 0, 2, 1]);
        assert_eq!(parse_v6(&packet), Err(Reject::MappedV6));

        let mut packet = ipv6_syn();
        packet[8..18].copy_from_slice(&[0; 10]);
        packet[18] = 0xff;
        packet[19] = 0xff;
        packet[20..24].copy_from_slice(&[192, 0, 2, 1]);
        assert_eq!(parse_v6(&packet), Err(Reject::MappedV6));

        let mut packet = ipv6_syn();
        packet[4..6].copy_from_slice(&21u16.to_be_bytes());
        assert_eq!(parse_v6(&packet), Err(Reject::Parse));
    }

    #[test]
    fn unknown_versions_and_short_frames_are_rejected() {
        let mut packet = ipv4_syn();
        packet[0] = 0x00;
        assert_eq!(parse_v4(&packet), Err(Reject::Parse));

        let mut packet = ipv4_syn();
        packet[0] = 0x50;
        assert_eq!(parse_v4(&packet), Err(Reject::Parse));

        assert_eq!(parse_local_tcp(&[0x45; 39], 39), Err(Reject::Parse));
        assert_eq!(parse_local_tcp(&[0x60; 59], 59), Err(Reject::Parse));
        assert_eq!(
            parse_local_tcp(&ipv4_syn(), 39),
            Err(Reject::Parse),
            "frame_len must cover the frame slice"
        );
    }

    #[test]
    fn rule_admission_is_exactly_unconditional_direct() {
        let mut rule = RuleValue {
            action: ACTION_DIRECT,
            rule_id: 42,
            generation: 7,
            condition: 0,
        };
        assert!(rule_admits(&rule, 7));
        assert!(!rule_admits(&rule, 0));
        assert!(!rule_admits(&rule, 5));

        for (action, condition) in [
            (ACTION_PUNT, 0),
            (ACTION_PROXY_UDP4, 0),
            (ACTION_DIRECT_TCP4, 0),
            (ACTION_DIRECT_TCP4, 9000),
            (ACTION_DIRECT, 1),
            (99, 0),
        ] {
            rule.action = action;
            rule.condition = condition;
            assert!(
                !rule_admits(&rule, 7),
                "action {action}, condition {condition}"
            );
        }
    }

    #[test]
    fn header_window_covers_the_largest_ordinary_syn() {
        assert_eq!(HEADER_WINDOW, 60);
        assert!(HEADER_WINDOW >= ipv4_syn().len());
        assert!(HEADER_WINDOW >= ipv6_syn().len());
    }

    #[test]
    fn every_rejection_reason_is_representable() {
        let reasons = [
            Reject::Helper,
            Reject::Parse,
            Reject::Fragment,
            Reject::ExtHeader,
            Reject::MappedV6,
            Reject::Marked,
            Reject::Disabled,
            Reject::NoGeneration,
            Reject::Rule,
            Reject::GenerationChanged,
        ];
        assert_eq!(reasons.len(), 10);
    }
}
