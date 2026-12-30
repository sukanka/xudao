use std::net::IpAddr;
use std::time::Instant;

use ipnet::IpNet;

use super::{
    BYPASS_V4, Capture, DataPathError, Families, Guard, TABLE_NAME, current_table, health, run_nft,
};

// Exempt only synthetic destinations from the normal LAN bypass. Operator
// exclusions are checked for conflicts before staging any effective prefix.
pub(super) const REAL4: &str = "ip daddr != @fake4 ip daddr != @retired4";
pub(super) const REAL6: &str = "ip6 daddr != @fake6 ip6 daddr != @retired6";

// nft auto-merge would apply one neighbour's timeout to both intervals.
pub(super) const SETS: &str = r#"    set fake4 { type ipv4_addr; flags interval; auto-merge; }
    set fake6 { type ipv6_addr; flags interval; auto-merge; }
    set retired4 { type ipv4_addr; flags interval,timeout; }
    set retired6 { type ipv6_addr; flags interval,timeout; }
"#;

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

pub(super) fn bits(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(ip) => u128::from(ip.to_bits()),
        IpAddr::V6(ip) => ip.to_bits(),
    }
}

fn address(value: u128, v6: bool) -> IpAddr {
    if v6 {
        IpAddr::V6(value.into())
    } else {
        IpAddr::V4((value as u32).into())
    }
}

// At most two boundaries per retained prefix. Overlap takes the latest
// deadline only on the intersection, without enumerating any host addresses.
fn intervals(retired: &[(IpNet, Instant)], v6: bool) -> Vec<(u128, u128, Instant)> {
    let mut boundaries = Vec::new();
    for (net, _) in retired.iter().filter(|(net, _)| net.addr().is_ipv6() == v6) {
        boundaries.push(bits(net.network()));
        if let Some(end) = bits(net.broadcast()).checked_add(1) {
            boundaries.push(end);
        }
    }
    boundaries.sort_unstable();
    boundaries.dedup();
    let mut result: Vec<(u128, u128, Instant)> = Vec::new();
    for (i, &start) in boundaries.iter().enumerate() {
        if !v6 && start > u128::from(u32::MAX) {
            break;
        }
        let ip = address(start, v6);
        let Some(until) = retired
            .iter()
            .filter_map(|(net, until)| net.contains(&ip).then_some(*until))
            .max()
        else {
            continue;
        };
        let end = boundaries.get(i + 1).map_or(u128::MAX, |next| next - 1);
        if let Some((_, last, deadline)) = result.last_mut()
            && *deadline == until
            && last.checked_add(1) == Some(start)
        {
            *last = end;
        } else {
            result.push((start, end, until));
        }
    }
    result
}

impl Ranges {
    pub(super) fn live(&self) -> bool {
        let now = Instant::now();
        !self.active.is_empty() || self.retired.iter().any(|(_, until)| *until > now)
    }

    pub(super) fn check(&self, deadline: Instant) -> Result<(), DataPathError> {
        if !self.live() {
            return Ok(());
        }
        let active: Vec<_> = self.active.iter().map(|net| (*net, deadline)).collect();
        for (v6, current, held) in [(false, "fake4", "retired4"), (true, "fake6", "retired6")] {
            for (name, ranges, timed) in [
                (current, active.as_slice(), false),
                (held, self.retired.as_slice(), true),
            ] {
                let mut expected = intervals(ranges, v6);
                let elements = health::fake_ip_elements(name, v6, timed, deadline)?;
                let now = Instant::now();
                for (start, end, expires) in elements {
                    let Some(index) = expected
                        .iter()
                        .position(|&(first, last, _)| start == first && end == last)
                    else {
                        return Err(DataPathError::NftCapture("unexpected Fake-IP range"));
                    };
                    let (_, _, until) = expected.swap_remove(index);
                    // nft reports integer seconds, including zero during the final second.
                    if expires.is_some_and(|seconds| {
                        seconds.abs_diff(until.saturating_duration_since(now).as_secs()) > 1
                    }) {
                        return Err(DataPathError::NftCapture("Fake-IP deadline changed"));
                    }
                }
                // A timed element may expire while the listing is in flight.
                if expected.iter().any(|(_, _, until)| !timed || *until > now) {
                    return Err(DataPathError::NftCapture("active Fake-IP coverage changed"));
                }
            }
        }
        Ok(())
    }
}

impl Guard {
    pub(crate) fn has_live_fake_ip_ranges(&self) -> bool {
        self.fake_ranges.live()
    }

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
        if !self.fake_ranges.live() && next == self.fake_ranges {
            return Ok(());
        }
        let deadline = health::deadline();
        current_table(deadline)?.check(&self.owner, self.handle, &self.rules)?;
        self.fake_ranges.check(deadline)?;
        if next == self.fake_ranges {
            return Ok(());
        }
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
        let now = Instant::now();
        for (v6, set) in [(false, "retired4"), (true, "retired6")] {
            for (start, end, until) in intervals(&next.retired, v6) {
                let millis = until
                    .saturating_duration_since(now)
                    .as_nanos()
                    .div_ceil(1_000_000);
                if millis == 0 {
                    continue;
                }
                let mut interval = address(start, v6).to_string();
                if start != end {
                    interval.push('-');
                    interval.push_str(&address(end, v6).to_string());
                }
                batch.push_str(&format!(
                    "add element inet {TABLE_NAME} {set} {{ {interval} timeout {millis}ms }}\n"
                ));
            }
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
