//! Shared ABI between the eBPF classifier and the userspace loader.
//!
//! Changes to a layout, map name, or counter index require a new version of
//! the corresponding ABI. Loopback socket assignment is independent of the
//! classification maps and their publication protocol.

use core::mem::{offset_of, size_of};

/// Version of the LAN and local TCP classification maps.
pub const ABI_VERSION: u32 = 3;

/// Linux loopback assignment has no rule generation. Each slot holds one
/// daemon socket, with an absent IPv6 socket represented by an empty slot.
pub mod udp_socket {
    pub const ABI_VERSION: u32 = 1;
    pub const ABI_SECTION: &str = "xudao_udp_abi";
    /// Section of the generic Linux object containing the standalone UDP ELF.
    pub const OBJECT_SECTION: &str = "xudao_udp_elf";
    pub const PROGRAM_NAME: &str = "xudao_udp_sock";
    pub const MAP_NAME: &str = "XUDAO_UDP_SOCKS";
    pub const V4: u32 = 0;
    pub const V6: u32 = 1;
    pub const SLOTS: u32 = 2;
    pub const REQUEST_MARK: u32 = 0x21;
    pub const ASSIGNED_MARK: u32 = 0x1;

    const _: () = {
        assert!(PROGRAM_NAME.len() <= 15 && MAP_NAME.len() <= 15);
        assert!(V4 == 0 && V6 == 1 && SLOTS == 2);
    };
}

/// Linux loopback SYN assignment. Each enabled family has a private listener.
pub mod tcp_socket {
    pub const ABI_VERSION: u32 = 1;
    pub const ABI_SECTION: &str = "xudao_tcp_abi";
    pub const OBJECT_SECTION: &str = "xudao_tcp_elf";
    pub const PROGRAM_NAME: &str = "xudao_tcp_sock";
    pub const MAP_NAME: &str = "XUDAO_TCP_SOCKS";
    pub const V4: u32 = 0;
    pub const V6: u32 = 1;
    pub const SLOTS: u32 = 2;
    pub const CONNTRACK_MARK: u32 = 0x40;
    pub const REQUEST_MARK: u32 = 0x41;
    pub const ASSIGNED_MARK: u32 = 0x1;

    const _: () = {
        assert!(PROGRAM_NAME.len() <= 15 && MAP_NAME.len() <= 15);
        assert!(V4 == 0 && V6 == 1 && SLOTS == 2);
        assert!(REQUEST_MARK == CONNTRACK_MARK | ASSIGNED_MARK);
    };
}

/// Mark bit set on packets that the fast path forwards directly.
pub const DIRECT_MARK: u32 = 0x8;
/// Temporary skb request for guarded delivery to the IPv4 TUN relay.
pub const PROXY_UDP4_MARK: u32 = 0x10;
/// ELF section carrying the native object build’s ABI version.
pub const ABI_SECTION: &str = "xudao_abi";

/// Rule action: punt the packet to the userspace datapath.
pub const ACTION_PUNT: u32 = 0;
/// Rule action: forward the packet without userspace involvement.
pub const ACTION_DIRECT: u32 = 1;
/// Rule action: request guarded capture of ordinary forwarded IPv4 UDP.
pub const ACTION_PROXY_UDP4: u32 = 2;
/// Rule action: request DIRECT for an ordinary IPv4 TCP match.
pub const ACTION_DIRECT_TCP4: u32 = 3;

/// TCP wildcard condition. Values 1 through 65535 except 53 encode a port.
pub const TCP4_ANY_PORT: u32 = 0x10000;

/// Default maximum number of rules per address family.
pub const MAX_RULES_DEFAULT: u32 = 16_384;
/// Hard maximum number of rules per address family.
pub const MAX_RULES_HARD: u32 = 65_536;

/// Number of generation slots in each outer map-in-map.
pub const RULE_SLOTS: u32 = 2;

/// IPv4 address in network byte order.
pub type AddrV4 = [u8; 4];
/// IPv6 address in network byte order.
pub type AddrV6 = [u8; 16];

/// Name of the single-entry state array.
pub const MAP_STATE: &str = "XUDAO_STATE";
/// Name of the per-CPU stats array.
pub const MAP_STATS: &str = "XUDAO_STATS";
/// Name of the IPv4 generation array of maps.
pub const MAP_RULES_V4: &str = "XUDAO_RULES_V4";
/// Name of the IPv6 generation array of maps.
pub const MAP_RULES_V6: &str = "XUDAO_RULES_V6";

/// Number of entries in the state array.
pub const STATE_MAX_ENTRIES: u32 = 1;
/// Number of per-CPU stats counters.
pub const STATS_MAX_ENTRIES: u32 = 19;

/// Size of an IPv4 LPM trie key: `u32` prefix length plus the address.
pub const LPM_KEY_V4_SIZE: usize = 8;
/// Size of an IPv6 LPM trie key: `u32` prefix length plus the address.
pub const LPM_KEY_V6_SIZE: usize = 20;

/// Single publication word at `XUDAO_STATE[0]`. Zero suspends decisions.
pub type FastPathState = u32;

/// Value stored in the inner LPM tries.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleValue {
    /// The ABI action code.
    pub action: u32,
    /// Index in the validated userspace rule list; diagnostics only.
    pub rule_id: u32,
    /// Publication generation that owns this entry.
    pub generation: u32,
    /// Action operand. Zero for unconditional actions.
    pub condition: u32,
}

/// DIRECT IPv4 packets.
pub const STAT_DIRECT_V4: u32 = 0;
/// DIRECT IPv6 packets.
pub const STAT_DIRECT_V6: u32 = 1;
/// Punt: no matching IPv4 rule.
pub const STAT_PUNT_NO_RULE_V4: u32 = 2;
/// Punt: no matching IPv6 rule.
pub const STAT_PUNT_NO_RULE_V6: u32 = 3;
/// Punt: DNS destination port 53.
pub const STAT_PUNT_DNS: u32 = 4;
/// Punt: QUIC destination port 443 over UDP.
pub const STAT_PUNT_QUIC: u32 = 5;
/// Punt: IPv4 fragment.
pub const STAT_PUNT_FRAGMENT: u32 = 6;
/// Punt: IPv6 extension header.
pub const STAT_PUNT_EXT_HEADER: u32 = 7;
/// Punt: malformed or truncated packet.
pub const STAT_PUNT_PARSE: u32 = 8;
/// Punt: fast path disabled or ABI mismatch.
pub const STAT_PUNT_DISABLED: u32 = 9;
/// Punt: missing or invalid active generation.
pub const STAT_PUNT_NO_GENERATION: u32 = 10;
/// Punt: rule action is PUNT.
pub const STAT_PUNT_RULE: u32 = 11;
/// Punt: IPv4-mapped IPv6 destination.
pub const STAT_PUNT_MAPPED_V6: u32 = 12;
/// Punt: VLAN, QinQ, MPLS, or PPPoE frame.
pub const STAT_PUNT_VLAN: u32 = 13;
/// Punt: unsupported L3 or L4 protocol.
pub const STAT_PUNT_OTHER_PROTO: u32 = 14;
/// Reserved for future use; always zero.
pub const STAT_RESERVED: u32 = 15;
/// TC requests for guarded IPv4 UDP TUN delivery.
pub const STAT_PROXY_UDP4_REQUEST: u32 = 16;
/// A PROXY_UDP4 prefix matched an ineligible packet.
pub const STAT_PUNT_PROXY_INELIGIBLE: u32 = 17;
/// The entry or the final publication word differed from the sampled generation.
pub const STAT_PUNT_GENERATION_MISMATCH: u32 = 18;

/// Outer-map slot for a published generation.
#[inline(always)]
pub const fn generation_slot(generation: u32) -> u32 {
    generation & 1
}

/// Parsed transport, supplied only for an ordinary IPv4 packet.
#[cfg(any(
    test,
    all(
        target_arch = "bpf",
        not(any(feature = "tcp-socket-object", feature = "udp-socket-object"))
    )
))]
#[derive(Clone, Copy)]
pub(crate) enum Transport4 {
    Tcp(u16),
    Udp,
}

/// Select the rule action, keeping both family and packet eligibility explicit.
#[cfg(any(
    test,
    all(
        target_arch = "bpf",
        not(any(feature = "tcp-socket-object", feature = "udp-socket-object"))
    )
))]
#[inline(always)]
pub(crate) fn rule_decision(
    rule: &RuleValue,
    generation: u32,
    direct_stat: u32,
    transport: Option<Transport4>,
) -> (u32, u32) {
    if generation == 0 || rule.generation != generation {
        return (0, STAT_PUNT_GENERATION_MISMATCH);
    }
    match (rule.action, rule.condition) {
        (ACTION_DIRECT, 0) => (DIRECT_MARK, direct_stat),
        (ACTION_PROXY_UDP4, 0)
            if direct_stat == STAT_DIRECT_V4 && matches!(transport, Some(Transport4::Udp)) =>
        {
            (PROXY_UDP4_MARK, STAT_PROXY_UDP4_REQUEST)
        }
        (ACTION_PROXY_UDP4, 0) => (0, STAT_PUNT_PROXY_INELIGIBLE),
        (ACTION_DIRECT_TCP4, condition)
            if direct_stat == STAT_DIRECT_V4
                && matches!(transport, Some(Transport4::Tcp(port))
                    if port != 0 && port != 53
                        && (condition == TCP4_ANY_PORT || condition == u32::from(port))) =>
        {
            (DIRECT_MARK, direct_stat)
        }
        _ => (0, STAT_PUNT_RULE),
    }
}

/// Reject uncertain IPv4 UDP shapes before asking nftables to commit delivery.
#[cfg(any(
    test,
    all(
        target_arch = "bpf",
        not(any(feature = "tcp-socket-object", feature = "udp-socket-object"))
    )
))]
#[inline(always)]
pub(crate) fn ordinary_ipv4_udp(
    ihl: usize,
    fragment: u16,
    payload_len: usize,
    udp_len: usize,
    ports: [u16; 2],
    first_destination_octet: u8,
) -> bool {
    ihl == 5
        && fragment & 0xbfff == 0
        && udp_len >= 8
        && payload_len == udp_len
        && ports[0] != 0
        && ports[0] != 53
        && ports[1] != 0
        && ports[1] != 53
        && ports[1] != 443
        && first_destination_octet > 0
        && first_destination_octet < 224
}

// The map ABI is a wire format shared with the kernel and userspace; keep the
// layout and constants pinned at compile time.
const _: () = {
    assert!(ABI_VERSION == 3);
    assert!(DIRECT_MARK == 0x8);
    assert!(ACTION_PUNT == 0);
    assert!(ACTION_DIRECT == 1);
    assert!(ACTION_PROXY_UDP4 == 2);
    assert!(ACTION_DIRECT_TCP4 == 3);
    assert!(MAX_RULES_DEFAULT == 16_384);
    assert!(MAX_RULES_HARD == 65_536);
    assert!(RULE_SLOTS == 2);

    assert!(size_of::<FastPathState>() == 4);
    assert!(core::mem::align_of::<FastPathState>() == 4);

    assert!(size_of::<RuleValue>() == 16);
    assert!(core::mem::align_of::<RuleValue>() == 4);
    assert!(offset_of!(RuleValue, action) == 0);
    assert!(offset_of!(RuleValue, rule_id) == 4);
    assert!(offset_of!(RuleValue, generation) == 8);
    assert!(offset_of!(RuleValue, condition) == 12);

    assert!(size_of::<AddrV4>() == 4);
    assert!(size_of::<AddrV6>() == 16);
    assert!(LPM_KEY_V4_SIZE == size_of::<u32>() + size_of::<AddrV4>());
    assert!(LPM_KEY_V6_SIZE == size_of::<u32>() + size_of::<AddrV6>());

    assert!(STATE_MAX_ENTRIES == 1);
    assert!(STATS_MAX_ENTRIES == 19);
    assert!(STAT_PUNT_GENERATION_MISMATCH + 1 == STATS_MAX_ENTRIES);

    assert!(MAP_STATE.len() <= 15);
    assert!(MAP_STATS.len() <= 15);
    assert!(MAP_RULES_V4.len() <= 15);
    assert!(MAP_RULES_V6.len() <= 15);
};

// The actual aya key type is only available for the BPF target. The userspace
// loader uses the same `aya::maps::lpm_trie::Key` layout through aya-object.
#[cfg(target_arch = "bpf")]
const _: () = {
    use aya_ebpf::maps::lpm_trie::Key;

    assert!(size_of::<Key<AddrV4>>() == LPM_KEY_V4_SIZE);
    assert!(size_of::<Key<AddrV6>>() == LPM_KEY_V6_SIZE);
};

#[cfg(feature = "userspace")]
// SAFETY: `RuleValue` is `#[repr(C)]`, contains only `u32` fields, has no
// padding, and every bit pattern of its 16 bytes is a valid value.
unsafe impl aya::Pod for RuleValue {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_layout_is_stable() {
        assert_eq!(size_of::<FastPathState>(), 4);
    }

    #[test]
    fn rule_value_layout_is_stable() {
        assert_eq!(size_of::<RuleValue>(), 16);
        assert_eq!(offset_of!(RuleValue, action), 0);
        assert_eq!(offset_of!(RuleValue, rule_id), 4);
        assert_eq!(offset_of!(RuleValue, generation), 8);
        assert_eq!(offset_of!(RuleValue, condition), 12);
    }

    #[test]
    fn lpm_key_sizes_match_kernel_layout() {
        assert_eq!(size_of::<u32>() + size_of::<AddrV4>(), LPM_KEY_V4_SIZE);
        assert_eq!(size_of::<u32>() + size_of::<AddrV6>(), LPM_KEY_V6_SIZE);
    }

    #[test]
    fn constants_match_the_adr() {
        assert_eq!(ABI_VERSION, 3);
        assert_eq!(DIRECT_MARK, 0x8);
        assert_eq!(ACTION_PUNT, 0);
        assert_eq!(ACTION_DIRECT, 1);
        assert_eq!(ACTION_PROXY_UDP4, 2);
        assert_eq!(ACTION_DIRECT_TCP4, 3);
        assert_eq!(TCP4_ANY_PORT, 0x10000);
        assert_eq!(PROXY_UDP4_MARK, 0x10);
        assert_eq!(MAX_RULES_DEFAULT, 16_384);
        assert_eq!(MAX_RULES_HARD, 65_536);
        assert_eq!(STATE_MAX_ENTRIES, 1);
        assert_eq!(STATS_MAX_ENTRIES, 19);
        assert_eq!(RULE_SLOTS, 2);
    }

    #[test]
    fn stats_indices_match_the_adr() {
        assert_eq!(STAT_DIRECT_V4, 0);
        assert_eq!(STAT_DIRECT_V6, 1);
        assert_eq!(STAT_PUNT_NO_RULE_V4, 2);
        assert_eq!(STAT_PUNT_NO_RULE_V6, 3);
        assert_eq!(STAT_PUNT_DNS, 4);
        assert_eq!(STAT_PUNT_QUIC, 5);
        assert_eq!(STAT_PUNT_FRAGMENT, 6);
        assert_eq!(STAT_PUNT_EXT_HEADER, 7);
        assert_eq!(STAT_PUNT_PARSE, 8);
        assert_eq!(STAT_PUNT_DISABLED, 9);
        assert_eq!(STAT_PUNT_NO_GENERATION, 10);
        assert_eq!(STAT_PUNT_RULE, 11);
        assert_eq!(STAT_PUNT_MAPPED_V6, 12);
        assert_eq!(STAT_PUNT_VLAN, 13);
        assert_eq!(STAT_PUNT_OTHER_PROTO, 14);
        assert_eq!(STAT_RESERVED, 15);
        assert_eq!(STAT_PROXY_UDP4_REQUEST, 16);
        assert_eq!(STAT_PUNT_PROXY_INELIGIBLE, 17);
        assert_eq!(STAT_PUNT_GENERATION_MISMATCH, 18);
        assert_eq!(STAT_PUNT_GENERATION_MISMATCH + 1, STATS_MAX_ENTRIES);
    }

    #[test]
    fn classifier_rejects_unknown_actions_and_stale_generations() {
        let mut rule = RuleValue {
            action: ACTION_PROXY_UDP4,
            rule_id: 0,
            generation: 7,
            condition: 0,
        };
        let udp = Some(Transport4::Udp);
        assert_eq!(generation_slot(7), generation_slot(5));
        assert_eq!(rule_decision(&rule, 5, STAT_DIRECT_V4, udp), (0, 18));
        assert_eq!(rule_decision(&rule, 7, STAT_DIRECT_V4, udp), (0x10, 16));
        assert_eq!(rule_decision(&rule, 7, STAT_DIRECT_V4, None), (0, 17));
        rule.action = ACTION_DIRECT;
        assert_eq!(rule_decision(&rule, 7, STAT_DIRECT_V4, None), (0x8, 0));
        rule.condition = TCP4_ANY_PORT;
        assert_eq!(rule_decision(&rule, 7, STAT_DIRECT_V4, None), (0, 11));
        rule.action = 99;
        assert_eq!(rule_decision(&rule, 7, STAT_DIRECT_V4, udp), (0, 11));
    }

    #[test]
    fn tcp_action_requires_an_ordinary_ipv4_tcp_packet_and_valid_operand() {
        let mut rule = RuleValue {
            action: ACTION_DIRECT_TCP4,
            rule_id: 1,
            generation: 7,
            condition: 0,
        };
        for (condition, matches_tcp) in [
            (9000, true),
            (9001, false),
            (TCP4_ANY_PORT, true),
            (0, false),
            (53, false),
            (TCP4_ANY_PORT | 9000, false),
            (0x20000, false),
            (0x30000, false),
            (u32::MAX, false),
        ] {
            rule.condition = condition;
            for (packet, matched) in [
                (Transport4::Tcp(9000), matches_tcp),
                (Transport4::Udp, false),
            ] {
                let result = if matched { (0x8, 0) } else { (0, 11) };
                assert_eq!(
                    rule_decision(&rule, 7, STAT_DIRECT_V4, Some(packet)),
                    result
                );
                assert_eq!(
                    rule_decision(&rule, 5, STAT_DIRECT_V4, Some(packet)),
                    (0, 18)
                );
                assert_eq!(
                    rule_decision(&rule, 7, STAT_DIRECT_V6, Some(packet)),
                    (0, 11)
                );
            }
            assert_eq!(rule_decision(&rule, 7, STAT_DIRECT_V4, None), (0, 11));
        }
        rule.condition = 53;
        assert_eq!(
            rule_decision(&rule, 7, STAT_DIRECT_V4, Some(Transport4::Tcp(53))),
            (0, 11)
        );
    }

    #[test]
    fn ordinary_udp_shape_is_deliberately_narrow() {
        assert!(ordinary_ipv4_udp(5, 0x4000, 9, 9, [1024, 5000], 198));
        for (ihl, fragment, payload_len, udp_len, ports, dst) in [
            (6, 0, 9, 9, [1024, 5000], 198),
            (5, 0x2000, 9, 9, [1024, 5000], 198),
            (5, 1, 9, 9, [1024, 5000], 198),
            (5, 0x8000, 9, 9, [1024, 5000], 198),
            (5, 0, 9, 8, [1024, 5000], 198),
            (5, 0, 7, 7, [1024, 5000], 198),
            (5, 0, 9, 9, [53, 5000], 198),
            (5, 0, 9, 9, [1024, 53], 198),
            (5, 0, 9, 9, [1024, 443], 198),
            (5, 0, 9, 9, [1024, 5000], 224),
        ] {
            assert!(!ordinary_ipv4_udp(
                ihl,
                fragment,
                payload_len,
                udp_len,
                ports,
                dst
            ));
        }
    }

    #[test]
    fn map_names_fit_the_kernel_limit() {
        for name in [MAP_STATE, MAP_STATS, MAP_RULES_V4, MAP_RULES_V6] {
            assert!(
                name.len() <= 15,
                "{name} exceeds the 15-byte map-name limit"
            );
        }
    }
}
