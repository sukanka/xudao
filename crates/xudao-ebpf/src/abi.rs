//! Shared ABI between the eBPF classifier and the userspace loader.
//!
//! Every layout, map name, or counter index below is part of the kernel and
//! userspace contract. Changing any of them requires a new [`ABI_VERSION`].

use core::mem::{offset_of, size_of};

/// Version of the map ABI.
///
/// The loader and classifier must agree on this value and on every layout,
/// map name, and counter index in this module.
pub const ABI_VERSION: u32 = 1;

/// Mark bit set on packets that the fast path forwards directly.
pub const DIRECT_MARK: u32 = 0x8;

/// Rule action: punt the packet to the userspace datapath.
pub const ACTION_PUNT: u32 = 0;
/// Rule action: forward the packet without userspace involvement.
pub const ACTION_DIRECT: u32 = 1;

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
pub const STATS_MAX_ENTRIES: u32 = 16;

/// Size of an IPv4 LPM trie key: `u32` prefix length plus the address.
pub const LPM_KEY_V4_SIZE: usize = 8;
/// Size of an IPv6 LPM trie key: `u32` prefix length plus the address.
pub const LPM_KEY_V6_SIZE: usize = 20;

/// State value stored at `XUDAO_STATE[0]`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FastPathState {
    /// Must equal [`ABI_VERSION`].
    pub abi_version: u32,
    /// `1` while the fast path may mark packets, `0` otherwise.
    pub enabled: u32,
    /// Active generation slot: `0` or `1`.
    pub active_gen: u32,
    /// Reserved flags; zero in v1.
    pub flags: u32,
}

/// Value stored in the inner LPM tries.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleValue {
    /// [`ACTION_PUNT`] or [`ACTION_DIRECT`].
    pub action: u32,
    /// Index in the validated userspace rule list; diagnostics only.
    pub rule_id: u32,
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
/// Reserved for future use; always zero in v1.
pub const STAT_RESERVED: u32 = 15;

// The map ABI is a wire format shared with the kernel and userspace; keep the
// layout and constants pinned at compile time.
const _: () = {
    assert!(ABI_VERSION == 1);
    assert!(DIRECT_MARK == 0x8);
    assert!(ACTION_PUNT == 0);
    assert!(ACTION_DIRECT == 1);
    assert!(MAX_RULES_DEFAULT == 16_384);
    assert!(MAX_RULES_HARD == 65_536);
    assert!(RULE_SLOTS == 2);

    assert!(size_of::<FastPathState>() == 16);
    assert!(offset_of!(FastPathState, abi_version) == 0);
    assert!(offset_of!(FastPathState, enabled) == 4);
    assert!(offset_of!(FastPathState, active_gen) == 8);
    assert!(offset_of!(FastPathState, flags) == 12);

    assert!(size_of::<RuleValue>() == 8);
    assert!(offset_of!(RuleValue, action) == 0);
    assert!(offset_of!(RuleValue, rule_id) == 4);

    assert!(size_of::<AddrV4>() == 4);
    assert!(size_of::<AddrV6>() == 16);
    assert!(LPM_KEY_V4_SIZE == size_of::<u32>() + size_of::<AddrV4>());
    assert!(LPM_KEY_V6_SIZE == size_of::<u32>() + size_of::<AddrV6>());

    assert!(STATE_MAX_ENTRIES == 1);
    assert!(STATS_MAX_ENTRIES == 16);
    assert!(STAT_RESERVED + 1 == STATS_MAX_ENTRIES);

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
// SAFETY: `FastPathState` is `#[repr(C)]`, contains only `u32` fields, has no
// padding, and every bit pattern of its 16 bytes is a valid value.
unsafe impl aya::Pod for FastPathState {}

#[cfg(feature = "userspace")]
// SAFETY: `RuleValue` is `#[repr(C)]`, contains only `u32` fields, has no
// padding, and every bit pattern of its 8 bytes is a valid value.
unsafe impl aya::Pod for RuleValue {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_layout_is_stable() {
        assert_eq!(size_of::<FastPathState>(), 16);
        assert_eq!(offset_of!(FastPathState, abi_version), 0);
        assert_eq!(offset_of!(FastPathState, enabled), 4);
        assert_eq!(offset_of!(FastPathState, active_gen), 8);
        assert_eq!(offset_of!(FastPathState, flags), 12);
    }

    #[test]
    fn rule_value_layout_is_stable() {
        assert_eq!(size_of::<RuleValue>(), 8);
        assert_eq!(offset_of!(RuleValue, action), 0);
        assert_eq!(offset_of!(RuleValue, rule_id), 4);
    }

    #[test]
    fn lpm_key_sizes_match_kernel_layout() {
        assert_eq!(size_of::<u32>() + size_of::<AddrV4>(), LPM_KEY_V4_SIZE);
        assert_eq!(size_of::<u32>() + size_of::<AddrV6>(), LPM_KEY_V6_SIZE);
    }

    #[test]
    fn constants_match_the_adr() {
        assert_eq!(ABI_VERSION, 1);
        assert_eq!(DIRECT_MARK, 0x8);
        assert_eq!(ACTION_PUNT, 0);
        assert_eq!(ACTION_DIRECT, 1);
        assert_eq!(MAX_RULES_DEFAULT, 16_384);
        assert_eq!(MAX_RULES_HARD, 65_536);
        assert_eq!(STATE_MAX_ENTRIES, 1);
        assert_eq!(STATS_MAX_ENTRIES, 16);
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
        assert_eq!(STAT_RESERVED + 1, STATS_MAX_ENTRIES);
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
