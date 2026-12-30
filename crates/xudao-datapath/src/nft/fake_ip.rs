use std::time::Instant;

use ipnet::IpNet;

use super::{
    BYPASS_V4, Capture, DataPathError, Families, Guard, TABLE_NAME, current_table, health, run_nft,
};

// Exempt only synthetic destinations from the normal LAN bypass. Operator
// exclusions are checked for conflicts before staging any effective prefix.
pub(super) const REAL4: &str = "ip daddr != @fake4 ip daddr != @retired4";
pub(super) const REAL6: &str = "ip6 daddr != @fake6 ip6 daddr != @retired6";

/// Only the implicit private LAN bypass may yield to a synthetic range.
/// Explicit capture exclusions and special-use addresses remain authoritative.
pub fn validate_fake_ip_capture(ranges: &[IpNet], excluded: &[IpNet]) -> Result<(), &'static str> {
    let overlaps = |other: &IpNet| {
        ranges
            .iter()
            .any(|pool| pool.contains(&other.network()) || other.contains(&pool.network()))
    };
    if excluded.iter().any(overlaps) {
        return Err(
            "a Fake-IP network overlaps an explicit TUN route exclusion [fake-ip-route-exclude]",
        );
    }
    // The IPv6 allocator already rejects overlap with special-use ranges.
    for prefix in BYPASS_V4 {
        let net = prefix
            .parse::<ipnet::Ipv4Net>()
            .map_err(|_| "invalid built-in IPv4 bypass")?;
        if !net.network().is_private() && overlaps(&IpNet::V4(net)) {
            return Err(
                "a Fake-IP network overlaps a special-use IPv4 bypass [fake-ip-special-use]",
            );
        }
    }
    Ok(())
}

#[derive(Default, PartialEq, Eq)]
pub(super) struct Ranges {
    active: Vec<IpNet>,
    retired: Vec<(IpNet, Instant)>,
}

impl Guard {
    /// Update all four sets in one nft transaction. The caller stages a
    /// conservative union, then supplies the final handoff deadlines.
    pub(crate) fn set_fake_ip_ranges(
        &mut self,
        active: &[IpNet],
        retired: &[(IpNet, Instant)],
    ) -> Result<(), DataPathError> {
        let now = Instant::now();
        let next = Ranges {
            active: IpNet::aggregate(&active.to_vec()),
            retired: retired
                .iter()
                .copied()
                .filter(|(_, until)| *until > now)
                .collect(),
        };
        if next == self.fake_ranges {
            return Ok(());
        }
        current_table(health::deadline())?.check(&self.owner, self.handle, &self.rules)?;
        let mut batch = String::new();
        for set in ["fake4", "fake6", "retired4", "retired6"] {
            batch.push_str(&format!("flush set inet {TABLE_NAME} {set}\n"));
        }
        for net in &next.active {
            let set = if matches!(net, IpNet::V4(_)) {
                "fake4"
            } else {
                "fake6"
            };
            batch.push_str(&format!(
                "add element inet {TABLE_NAME} {set} {{ {net} }}\n"
            ));
        }
        let retired: Vec<_> = next.retired.iter().map(|(net, _)| *net).collect();
        for net in IpNet::aggregate(&retired) {
            let set = if matches!(net, IpNet::V4(_)) {
                "retired4"
            } else {
                "retired6"
            };
            let Some(until) = next
                .retired
                .iter()
                .filter(|(old, _)| net.contains(old))
                .map(|(_, until)| *until)
                .max()
            else {
                continue;
            };
            let millis = (until - now).as_nanos().div_ceil(1_000_000);
            batch.push_str(&format!(
                "add element inet {TABLE_NAME} {set} {{ {net} timeout {millis}ms }}\n"
            ));
        }
        run_nft(&batch)?;
        self.fake_ranges = next;
        Ok(())
    }
}

/// A disabled address family or absent UDP backend cannot safely forward a
/// synthetic destination. The outbound mark and local DNS have precedence.
pub(super) fn unsupported(tcp: Families, capture: Capture<'_>) -> String {
    let (udp4, udp6) = match capture {
        Capture::Tcp => (false, false),
        Capture::Tun(udp) => (true, udp.ipv6),
        #[cfg(feature = "ebpf")]
        Capture::Socket(udp) => (true, udp.v6_port.is_some()),
    };
    let mut rules = String::new();
    for (proto, v4, v6) in [("tcp", tcp.v4, tcp.v6), ("udp", udp4, udp6)] {
        for (enabled, ip, suffix) in [(v4, "ip", 4), (v6, "ip6", 6)] {
            if !enabled {
                for prefix in ["fake", "retired"] {
                    rules.push_str(&format!(
                        "        meta l4proto {proto} {ip} daddr @{prefix}{suffix} drop\n"
                    ));
                }
            }
        }
    }
    rules
}
