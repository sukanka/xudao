//! TC ingress classifier. Marks request DIRECT or guarded IPv4 UDP capture.
//! All paths return `TC_ACT_OK`.

use aya_ebpf::{
    EbpfContext,
    bindings::{__sk_buff, TC_ACT_OK},
    btf_maps::{Array, ArrayOfMaps, LpmTrie, PerCpuArray},
    macros::{btf_map, classifier},
    maps::lpm_trie::Key,
    programs::TcContext,
};

use crate::abi::{
    ABI_VERSION, AddrV4, AddrV6, FastPathState, MAX_RULES_HARD, RULE_SLOTS, RuleValue,
    STAT_DIRECT_V4, STAT_DIRECT_V6, STAT_PUNT_DISABLED, STAT_PUNT_DNS, STAT_PUNT_EXT_HEADER,
    STAT_PUNT_FRAGMENT, STAT_PUNT_GENERATION_MISMATCH, STAT_PUNT_MAPPED_V6,
    STAT_PUNT_NO_GENERATION, STAT_PUNT_NO_RULE_V4, STAT_PUNT_NO_RULE_V6, STAT_PUNT_OTHER_PROTO,
    STAT_PUNT_PARSE, STAT_PUNT_QUIC, STAT_PUNT_VLAN, STATE_MAX_ENTRIES, STATS_MAX_ENTRIES,
    Transport4, generation_slot, ordinary_ipv4_udp, rule_decision,
};

#[used]
#[unsafe(link_section = "xudao_abi")]
#[unsafe(no_mangle)]
static XUDAO_ABI_VERSION: [u8; 4] = ABI_VERSION.to_le_bytes();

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

/// IPv4 rules keyed by destination address.
type LpmTrieV4 = LpmTrie<AddrV4, RuleValue, { MAX_RULES_HARD as usize }>;
/// IPv6 rules keyed by destination address.
type LpmTrieV6 = LpmTrie<AddrV6, RuleValue, { MAX_RULES_HARD as usize }>;

#[btf_map]
pub(crate) static XUDAO_STATE: Array<FastPathState, { STATE_MAX_ENTRIES as usize }> = Array::new();

#[btf_map]
static XUDAO_STATS: PerCpuArray<u64, { STATS_MAX_ENTRIES as usize }> = PerCpuArray::new();

#[btf_map]
pub(crate) static XUDAO_RULES_V4: ArrayOfMaps<LpmTrieV4, { RULE_SLOTS as usize }> =
    ArrayOfMaps::new();

#[btf_map]
pub(crate) static XUDAO_RULES_V6: ArrayOfMaps<LpmTrieV6, { RULE_SLOTS as usize }> =
    ArrayOfMaps::new();

/// Reason a packet is punted to the userspace datapath.
#[derive(Clone, Copy)]
enum Punt {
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
    const fn stat_index(self) -> u32 {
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
enum Address {
    V4(AddrV4),
    V6(AddrV6),
}

/// Minimal packet description for classification.
struct Packet {
    address: Address,
    dst_port: u16,
    is_udp: bool,
    ordinary_v4: bool,
}

/// TC ingress classifier entry point.
#[classifier]
pub fn xudao_classify(ctx: TcContext) -> i32 {
    match classify(&ctx) {
        Ok((mark, stat)) => {
            if mark != 0 {
                set_mark(&ctx, mark);
            }
            bump(stat);
        }
        Err(reason) => bump(reason.stat_index()),
    }
    TC_ACT_OK
}

#[inline(always)]
fn classify(ctx: &TcContext) -> Result<(u32, u32), Punt> {
    let generation = read_generation();
    if generation == 0 {
        return Err(Punt::Disabled);
    }

    // SAFETY: Aya supplies the kernel's verifier-checked TC context pointer.
    let skb = unsafe { &*ctx.as_ptr().cast::<__sk_buff>() };
    if skb.vlan_present != 0 {
        return Err(Punt::Vlan);
    }
    if skb.mark != 0 || skb.pkt_type != 0 {
        return Err(Punt::OtherProto);
    }

    let packet = parse_packet(ctx, skb.len as usize)?;
    if packet.dst_port == DNS_PORT {
        return Err(Punt::Dns);
    }
    if packet.is_udp && packet.dst_port == QUIC_PORT {
        return Err(Punt::Quic);
    }

    let slot = generation_slot(generation);
    let (mark, stat) = match packet.address {
        Address::V4(address) => {
            let rules = XUDAO_RULES_V4.get(slot).ok_or(Punt::NoGeneration)?;
            let rule = rules.get(&Key::new(32, address)).ok_or(Punt::NoRuleV4)?;
            let mut transport = None;
            if packet.ordinary_v4 && skb.gso_size == 0 && skb.gso_segs <= 1 {
                transport = Some(if packet.is_udp {
                    Transport4::Udp
                } else {
                    Transport4::Tcp(packet.dst_port)
                });
            }
            rule_decision(rule, generation, STAT_DIRECT_V4, transport)
        }
        Address::V6(address) => {
            let rules = XUDAO_RULES_V6.get(slot).ok_or(Punt::NoGeneration)?;
            let rule = rules.get(&Key::new(128, address)).ok_or(Punt::NoRuleV6)?;
            rule_decision(rule, generation, STAT_DIRECT_V6, None)
        }
    };
    if mark != 0 && read_generation() != generation {
        return Ok((0, STAT_PUNT_GENERATION_MISMATCH));
    }
    Ok((mark, stat))
}

#[inline(always)]
pub(crate) fn read_generation() -> u32 {
    XUDAO_STATE.get_ptr(0).map_or(0, |value| {
        // SAFETY: The array lookup returns an aligned u32 valid for this TC
        // invocation. Volatile forces a fresh read across userspace updates.
        unsafe { value.read_volatile() }
    })
}

#[inline(always)]
fn parse_packet(ctx: &TcContext, frame_len: usize) -> Result<Packet, Punt> {
    let ether_type = u16::from_be(load::<u16>(ctx, 12)?);
    match ether_type {
        ETH_P_IP => parse_ipv4(ctx, frame_len),
        ETH_P_IPV6 => parse_ipv6(ctx, frame_len),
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
fn parse_ipv4(ctx: &TcContext, frame_len: usize) -> Result<Packet, Punt> {
    const IP_OFF: usize = ETH_HDR_LEN;

    let version_ihl = load::<u8>(ctx, IP_OFF)?;
    if version_ihl >> 4 != 4 {
        return Err(Punt::Parse);
    }

    let ihl = usize::from(version_ihl & 0x0f);
    if ihl < IPV4_MIN_IHL {
        return Err(Punt::Parse);
    }
    let ip_header_len = ihl * 4;

    let total_len = usize::from(u16::from_be(load::<u16>(ctx, IP_OFF + 2)?));
    if total_len < ip_header_len + MIN_L4_LEN || IP_OFF + total_len > frame_len {
        return Err(Punt::Parse);
    }

    let fragment = u16::from_be(load::<u16>(ctx, IP_OFF + 6)?);
    if fragment & IPV4_FRAG_MASK != 0 {
        return Err(Punt::Fragment);
    }

    let protocol = load::<u8>(ctx, IP_OFF + 9)?;
    let l4_off = IP_OFF + ip_header_len;
    if l4_off + MIN_L4_LEN > frame_len {
        return Err(Punt::Parse);
    }

    let address = load::<AddrV4>(ctx, IP_OFF + 16)?;
    let [src_port, dst_port] = load::<[u16; 2]>(ctx, l4_off)?;
    let src_port = u16::from_be(src_port);
    let dst_port = u16::from_be(dst_port);
    match protocol {
        IPPROTO_TCP => {
            let data_offset = usize::from(load::<u8>(ctx, l4_off + 12)? >> 4);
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
            let udp_len = usize::from(u16::from_be(load::<u16>(ctx, l4_off + 4)?));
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
fn parse_ipv6(ctx: &TcContext, frame_len: usize) -> Result<Packet, Punt> {
    const IP_OFF: usize = ETH_HDR_LEN;

    let version = load::<u8>(ctx, IP_OFF)?;
    if version >> 4 != 6 {
        return Err(Punt::Parse);
    }

    let payload_len = usize::from(u16::from_be(load::<u16>(ctx, IP_OFF + 4)?));
    if payload_len < MIN_L4_LEN || IP_OFF + IPV6_HDR_LEN + payload_len > frame_len {
        return Err(Punt::Parse);
    }

    let next_header = load::<u8>(ctx, IP_OFF + 6)?;
    let address = load::<AddrV6>(ctx, IP_OFF + 24)?;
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
            let data_offset = usize::from(load::<u8>(ctx, l4_off + 12)? >> 4);
            if data_offset < TCP_MIN_DATA_OFFSET {
                return Err(Punt::Parse);
            }
            let tcp_header_len = data_offset * 4;
            if tcp_header_len > payload_len || l4_off + tcp_header_len > frame_len {
                return Err(Punt::Parse);
            }

            let dst_port = u16::from_be(load::<u16>(ctx, l4_off + 2)?);
            Ok(Packet {
                address: Address::V6(address),
                dst_port,
                is_udp: false,
                ordinary_v4: false,
            })
        }
        IPPROTO_UDP => {
            let udp_len = usize::from(u16::from_be(load::<u16>(ctx, l4_off + 4)?));
            if udp_len < UDP_HDR_LEN || udp_len > payload_len {
                return Err(Punt::Parse);
            }

            let dst_port = u16::from_be(load::<u16>(ctx, l4_off + 2)?);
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

/// Reads a fixed-size field from the packet.
///
/// `load` returns an error when fewer than `size_of::<T>()` bytes remain, so
/// truncated packets are rejected without direct packet access.
#[inline(always)]
fn load<T>(ctx: &TcContext, offset: usize) -> Result<T, Punt> {
    ctx.load::<T>(offset).map_err(|_| Punt::Parse)
}

/// Increments one per-CPU stats counter.
#[inline(always)]
fn bump(index: u32) {
    if let Some(counter) = XUDAO_STATS.get_ptr_mut(index) {
        // SAFETY: `XUDAO_STATS` has `STATS_MAX_ENTRIES` slots and every call
        // site passes an ABI counter index, so the lookup returns this CPU's
        // valid `u64` slot for the duration of the program. Per-CPU storage
        // means this CPU is the only writer, so a non-atomic update cannot
        // race; `wrapping_add` defines overflow behavior.
        unsafe {
            *counter = (*counter).wrapping_add(1);
        }
    }
}

#[inline(always)]
fn set_mark(ctx: &TcContext, mark: u32) {
    // SAFETY: `ctx` is the live verifier-checked TC context and `mark` is
    // writable by this program type. Classification requires a zero skb mark.
    unsafe { (*ctx.as_ptr().cast::<__sk_buff>()).mark = mark };
}
