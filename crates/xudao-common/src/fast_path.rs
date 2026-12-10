//! Neutral data model for the eBPF fast-path rule plan.
//!
//! The plan is produced by `xudao-rules` and consumed by the datapath loader.
//! It deliberately contains no rule AST: every entry is a prefix, a decision,
//! and the index of the userspace rule that produced it. The datapath can
//! translate entries into LPM-trie keys without learning about domains,
//! providers or proxy groups.
//!
//! Addresses are stored as raw, network-order (big-endian) bytes, exactly as
//! they appear on the wire. IPv4 prefixes use the first four bytes; IPv6
//! prefixes use all sixteen. This matches `Ipv4Addr::octets()` and
//! `Ipv6Addr::octets()` and lets the loader copy bytes into an ABI key.
//!
//! This module is not an ABI definition. The eBPF crate owns the versioned
//! `#[repr(C)]` map key/value layout; the loader converts plan entries into it.

use std::net::Ipv4Addr;

/// The default plan limit per address family.
///
/// The ADR defines this as the default `ebpf.max_rules` value, not as the
/// inner-map allocation limit. A plan larger than the active limit is rejected
/// rather than truncated.
pub const MAX_RULES_DEFAULT: u32 = 16_384;

/// The hard plan limit per address family.
///
/// Configuration may not raise `ebpf.max_rules` above this value. Plans larger
/// than the active limit are rejected, never truncated.
pub const MAX_RULES_HARD: u32 = 65_536;

/// The address family of a [`FastPathPrefix`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FastPathFamily {
    /// IPv4: 4-byte addresses, prefix lengths 0-32.
    V4,
    /// IPv6: 16-byte addresses, prefix lengths 0-128.
    V6,
}

impl FastPathFamily {
    /// Number of bits in an address of this family.
    pub const fn bits(self) -> u8 {
        match self {
            Self::V4 => 32,
            Self::V6 => 128,
        }
    }
}

impl std::fmt::Display for FastPathFamily {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        })
    }
}

/// The destination port predicate on an IPv4 TCP DIRECT fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FastPathTcp {
    /// Match the exact TCP destination port.
    DstPort(u16),
    /// Match any eligible TCP destination port.
    AnyPort,
}

/// The kernel decision for a matching destination prefix.
///
/// The variants carry no counters. The datapath records DIRECT and punt
/// decisions in its per-CPU stats map; the plan only describes the decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FastPathAction {
    /// Stop the fast path and let userspace apply the complete rule set.
    Punt,
    /// Apply the DIRECT bypass in the kernel.
    Direct,
    /// Request DIRECT on an ordinary IPv4 TCP packet matching the predicate.
    DirectTcp4(FastPathTcp),
    /// Request guarded capture of forwarded IPv4 UDP for userspace proxying.
    ProxyUdp4,
}

impl FastPathAction {
    /// Whether this action is unconditional [`FastPathAction::Direct`].
    pub const fn is_direct(self) -> bool {
        matches!(self, Self::Direct)
    }
}

/// A destination prefix in the neutral fast-path plan.
///
/// The prefix length is in bits. Address bytes are stored in network order and
/// canonicalized: bits beyond the prefix length are zero, so two prefixes are
/// equal exactly when they describe the same network. Unused bytes in the
/// internal sixteen-byte storage are always zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FastPathPrefix {
    family: FastPathFamily,
    prefix_len: u8,
    bytes: [u8; 16],
}

impl FastPathPrefix {
    /// Build an IPv4 prefix from four network-order octets.
    ///
    /// Returns `None` when `prefix_len` is greater than 32. Host bits beyond
    /// `prefix_len` are cleared.
    pub fn v4(bytes: [u8; 4], prefix_len: u8) -> Option<Self> {
        let mut raw = [0u8; 16];
        raw[..4].copy_from_slice(&bytes);
        Self::new(FastPathFamily::V4, prefix_len, raw)
    }

    /// Build an IPv6 prefix from sixteen network-order octets.
    ///
    /// Returns `None` when `prefix_len` is greater than 128. Host bits beyond
    /// `prefix_len` are cleared.
    pub fn v6(bytes: [u8; 16], prefix_len: u8) -> Option<Self> {
        Self::new(FastPathFamily::V6, prefix_len, bytes)
    }

    fn new(family: FastPathFamily, prefix_len: u8, mut bytes: [u8; 16]) -> Option<Self> {
        if prefix_len > family.bits() {
            return None;
        }
        let width_bytes = usize::from(family.bits() / 8);
        clear_host_bits(&mut bytes[..width_bytes], prefix_len);
        Some(Self {
            family,
            prefix_len,
            bytes,
        })
    }

    /// The address family of this prefix.
    pub const fn family(&self) -> FastPathFamily {
        self.family
    }

    /// The prefix length in bits.
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Network-order address bytes: four for IPv4, sixteen for IPv6.
    pub fn bytes(&self) -> &[u8] {
        match self.family {
            FastPathFamily::V4 => &self.bytes[..4],
            FastPathFamily::V6 => &self.bytes,
        }
    }

    /// Whether this prefix is the default route (`/0`) of its family.
    pub const fn is_default(&self) -> bool {
        self.prefix_len == 0
    }

    /// Whether this prefix contains `other`.
    ///
    /// Prefixes of different families never contain each other.
    pub fn contains(&self, other: &Self) -> bool {
        if self.family != other.family || self.prefix_len > other.prefix_len {
            return false;
        }
        let whole = usize::from(self.prefix_len / 8);
        if self.bytes[..whole] != other.bytes[..whole] {
            return false;
        }
        let remainder = self.prefix_len % 8;
        if remainder == 0 {
            return true;
        }
        let mask = 0xffu8 << (8 - remainder);
        (self.bytes[whole] & mask) == (other.bytes[whole] & mask)
    }

    /// Whether this prefix and `other` overlap.
    ///
    /// CIDR prefixes overlap exactly when one contains the other, so this is
    /// true for nested or equal prefixes of the same family.
    pub fn overlaps(&self, other: &Self) -> bool {
        self.contains(other) || other.contains(self)
    }
}

fn clear_host_bits(bytes: &mut [u8], prefix_len: u8) {
    let whole = usize::from(prefix_len / 8);
    let remainder = prefix_len % 8;
    if remainder != 0 {
        bytes[whole] &= 0xffu8 << (8 - remainder);
    }
    bytes[whole + usize::from(remainder != 0)..].fill(0);
}

/// One compiled fast-path entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastPathRule {
    /// The destination prefix to match.
    pub prefix: FastPathPrefix,
    /// The action to apply when the prefix matches.
    pub action: FastPathAction,
    /// Zero-based index in the validated userspace rule list.
    ///
    /// This identifier is for diagnostics only. Within one family the values
    /// are increasing but may have gaps when rules of the other family were
    /// interleaved. A synthesized `/0` uses the fallback rule's index.
    pub rule_id: u32,
}

/// A complete kernel decision set for both address families.
///
/// Each vector preserves userspace rule order. The rules compiler guarantees
/// that prefixes collected from the leading `IP-CIDR` run do not overlap, but a
/// synthesized `/0` fallback intentionally overlaps every more-specific
/// prefix. The kernel uses longest-prefix match to preserve first match.
/// A miss, including a TCP predicate miss, represents punt.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FastPathPlan {
    v4: Vec<FastPathRule>,
    v6: Vec<FastPathRule>,
    tcp_excluded_v4: Option<Vec<Ipv4Addr>>,
}

impl FastPathPlan {
    /// Build a plan from per-family rule vectors.
    ///
    /// This is an unchecked container. Callers must preserve userspace rule
    /// order and keep the explicitly compiled prefixes of a family
    /// non-overlapping. A synthesized `/0` default may overlap them and relies
    /// on longest-prefix matching.
    pub fn new(v4: Vec<FastPathRule>, v6: Vec<FastPathRule>) -> Self {
        Self {
            v4,
            v6,
            tcp_excluded_v4: None,
        }
    }

    /// Supply the complete set of IPv4 infrastructure destinations excluded
    /// by the TCP fallback. An empty set explicitly asserts there are none.
    pub fn with_tcp_excluded_v4(mut self, addresses: Vec<Ipv4Addr>) -> Self {
        self.tcp_excluded_v4 = Some(addresses);
        self
    }

    /// Infrastructure destinations excluded by the TCP fallback, when known.
    pub fn tcp_excluded_v4(&self) -> Option<&[Ipv4Addr]> {
        self.tcp_excluded_v4.as_deref()
    }

    /// The terminal IPv4 TCP predicate, if present.
    pub fn tcp_direct(&self) -> Option<FastPathTcp> {
        match self.v4.last()?.action {
            FastPathAction::DirectTcp4(selector) => Some(selector),
            _ => None,
        }
    }

    /// IPv4 rules in userspace rule order.
    pub fn v4_rules(&self) -> &[FastPathRule] {
        &self.v4
    }

    /// IPv6 rules in userspace rule order.
    pub fn v6_rules(&self) -> &[FastPathRule] {
        &self.v6
    }

    /// Number of rules in both families.
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// Whether the plan contains no rules.
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// Number of IPv4 rules.
    pub fn v4_len(&self) -> usize {
        self.v4.len()
    }

    /// Number of IPv6 rules.
    pub fn v6_len(&self) -> usize {
        self.v6.len()
    }

    /// Whether the plan can accelerate any traffic.
    ///
    pub fn should_attach(&self) -> bool {
        self.v4
            .iter()
            .chain(&self.v6)
            .any(|rule| rule.action.is_direct())
            || (self.tcp_direct().is_some() && self.tcp_excluded_v4.is_some())
            || self.has_proxy_udp4()
    }

    /// Whether the plan requires the IPv4 UDP request consumer.
    pub fn has_proxy_udp4(&self) -> bool {
        self.v4
            .iter()
            .any(|rule| rule.action == FastPathAction::ProxyUdp4)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(bytes: [u8; 4], prefix_len: u8) -> FastPathPrefix {
        FastPathPrefix::v4(bytes, prefix_len).expect("valid IPv4 prefix")
    }

    fn v6(bytes: [u8; 16], prefix_len: u8) -> FastPathPrefix {
        FastPathPrefix::v6(bytes, prefix_len).expect("valid IPv6 prefix")
    }

    #[test]
    fn limits_match_the_adr() {
        assert_eq!(MAX_RULES_DEFAULT, 16_384);
        assert_eq!(MAX_RULES_HARD, 65_536);
    }

    #[test]
    fn v4_prefix_is_network_order_with_host_bits_cleared() {
        let prefix = v4([10, 1, 2, 3], 8);
        assert_eq!(prefix.family(), FastPathFamily::V4);
        assert_eq!(prefix.prefix_len(), 8);
        assert_eq!(prefix.bytes(), &[10, 0, 0, 0]);
        assert!(!prefix.is_default());

        let exact = v4([192, 0, 2, 1], 32);
        assert_eq!(exact.bytes(), &[192, 0, 2, 1]);
    }

    #[test]
    fn v6_prefix_is_network_order_with_host_bits_cleared() {
        let mut raw = [0u8; 16];
        raw[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        raw[15] = 0xff;
        let prefix = v6(raw, 32);
        assert_eq!(prefix.family(), FastPathFamily::V6);
        assert_eq!(prefix.prefix_len(), 32);
        assert_eq!(
            prefix.bytes(),
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );

        let default = v6([0; 16], 0);
        assert!(default.is_default());
        assert_eq!(default.bytes(), &[0u8; 16]);
    }

    #[test]
    fn canonicalization_preserves_significant_bits_in_partial_bytes() {
        assert_eq!(v4([192, 0, 2, 255], 25).bytes(), &[192, 0, 2, 128]);
        let mut address = [0xff; 16];
        let prefix = v6(address, 9);
        address[1] = 0x80;
        address[2..].fill(0);
        assert_eq!(prefix.bytes(), &address);
    }

    #[test]
    fn prefix_lengths_are_bounded_by_the_family_width() {
        assert!(FastPathPrefix::v4([0; 4], 32).is_some());
        assert!(FastPathPrefix::v4([0; 4], 33).is_none());
        assert!(FastPathPrefix::v6([0; 16], 128).is_some());
        assert!(FastPathPrefix::v6([0; 16], 129).is_none());
    }

    #[test]
    fn contains_and_overlaps_follow_cidr_semantics() {
        let broad = v4([10, 0, 0, 0], 8);
        let narrow = v4([10, 1, 0, 0], 16);
        let sibling = v4([10, 2, 0, 0], 16);
        let disjoint = v4([11, 0, 0, 0], 8);

        assert!(broad.contains(&broad));
        assert!(broad.contains(&narrow));
        assert!(!narrow.contains(&broad));
        assert!(narrow.contains(&narrow));
        assert!(!narrow.contains(&sibling));
        assert!(!broad.contains(&disjoint));

        assert!(broad.overlaps(&narrow));
        assert!(narrow.overlaps(&broad));
        assert!(!narrow.overlaps(&sibling));
        assert!(!broad.overlaps(&disjoint));

        let v6_broad = v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            32,
        );
        assert!(!broad.overlaps(&v6_broad));
        assert!(!broad.contains(&v6_broad));
    }

    #[test]
    fn plan_requires_a_direct_entry_to_attach() {
        let empty = FastPathPlan::default();
        assert!(empty.is_empty());
        assert!(!empty.should_attach());

        let punt = FastPathRule {
            prefix: v4([10, 0, 0, 0], 8),
            action: FastPathAction::Punt,
            rule_id: 0,
        };
        let direct = FastPathRule {
            prefix: v6([0; 16], 0),
            action: FastPathAction::Direct,
            rule_id: 1,
        };

        let punt_only = FastPathPlan::new(vec![punt], vec![]);
        assert_eq!(punt_only.len(), 1);
        assert_eq!(punt_only.v4_len(), 1);
        assert_eq!(punt_only.v6_len(), 0);
        assert!(!punt_only.should_attach());
        assert_eq!(punt_only.v4_rules(), &[punt]);

        let with_direct = FastPathPlan::new(vec![punt], vec![direct]);
        assert_eq!(with_direct.len(), 2);
        assert!(with_direct.should_attach());
        assert_eq!(with_direct.v4_rules(), &[punt]);
        assert_eq!(with_direct.v6_rules(), &[direct]);
        assert!(FastPathAction::Direct.is_direct());
        assert!(!FastPathAction::Punt.is_direct());
    }
}
