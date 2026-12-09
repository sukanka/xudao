//! On-demand per-CPU counter scrape.
//!
//! Core calls [`crate::ebpf::EbpfServer::stats`] on a timer; nothing here runs
//! on the packet path. Counters are summed across CPUs with saturating
//! arithmetic, so a scrape can never wrap or panic.

use aya::maps::{Array, MapData, PerCpuArray};
use xudao_ebpf::abi::{
    FastPathState, STAT_DIRECT_V4, STAT_DIRECT_V6, STAT_RESERVED, STATS_MAX_ENTRIES,
};

use crate::ebpf::error::{EbpfError, map_update};

/// Kernel fast-path counters and published state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastPathStats {
    /// The published state value (`abi`, `enabled`, `active_gen`, `flags`).
    pub state: FastPathState,
    /// Per-CPU counters summed across CPUs, indexed by the ABI table.
    pub counters: [u64; STATS_MAX_ENTRIES as usize],
    /// DIRECT IPv4 packets.
    pub direct_v4: u64,
    /// DIRECT IPv6 packets.
    pub direct_v6: u64,
    /// DIRECT IPv4 plus DIRECT IPv6 packets.
    pub direct_total: u64,
    /// Every punt reason except the reserved slot.
    pub punt_total: u64,
    /// IPv4 entries in the installed plan.
    pub installed_v4_rules: u32,
    /// IPv6 entries in the installed plan.
    pub installed_v6_rules: u32,
}

/// Read the state array and sum every per-CPU counter.
pub(crate) fn scrape(
    state_map: &Array<MapData, FastPathState>,
    stats_map: &PerCpuArray<MapData, u64>,
) -> Result<FastPathStats, EbpfError> {
    let state = state_map
        .get(&0, 0)
        .map_err(|error| map_update("cannot read fast-path state", error))?;

    let mut counters = [0u64; STATS_MAX_ENTRIES as usize];
    for index in 0..STATS_MAX_ENTRIES {
        let values = stats_map
            .get(&index, 0)
            .map_err(|error| map_update("cannot read a fast-path counter", error))?;
        counters[index as usize] = values.iter().copied().fold(0u64, u64::saturating_add);
    }

    Ok(from_counters(state, counters))
}

/// Build the public stats view from an already-summed counter array.
pub(crate) fn from_counters(
    state: FastPathState,
    counters: [u64; STATS_MAX_ENTRIES as usize],
) -> FastPathStats {
    let direct_v4 = counters[STAT_DIRECT_V4 as usize];
    let direct_v6 = counters[STAT_DIRECT_V6 as usize];
    let direct_total = direct_v4.saturating_add(direct_v6);
    // Slot `STAT_RESERVED` is reserved and excluded from the punt total.
    let punt_total = counters[2..STAT_RESERVED as usize]
        .iter()
        .copied()
        .fold(0u64, u64::saturating_add);

    FastPathStats {
        state,
        counters,
        direct_v4,
        direct_v6,
        direct_total,
        punt_total,
        installed_v4_rules: 0,
        installed_v6_rules: 0,
    }
}

#[cfg(test)]
mod tests {
    use xudao_ebpf::abi::{ABI_VERSION, STAT_PUNT_DNS, STAT_PUNT_QUIC, STAT_PUNT_RULE};

    use super::*;

    fn state(enabled: u32, active_gen: u32) -> FastPathState {
        FastPathState {
            abi_version: ABI_VERSION,
            enabled,
            active_gen,
            flags: 0,
        }
    }

    #[test]
    fn totals_cover_direct_and_punt_counters_only() {
        let mut counters = [0u64; STATS_MAX_ENTRIES as usize];
        counters[STAT_DIRECT_V4 as usize] = 4;
        counters[STAT_DIRECT_V6 as usize] = 6;
        counters[STAT_PUNT_DNS as usize] = 1;
        counters[STAT_PUNT_QUIC as usize] = 2;
        counters[STAT_PUNT_RULE as usize] = 3;
        counters[STAT_RESERVED as usize] = 999;

        let stats = from_counters(state(1, 1), counters);
        assert_eq!(stats.direct_v4, 4);
        assert_eq!(stats.direct_v6, 6);
        assert_eq!(stats.direct_total, 10);
        assert_eq!(stats.punt_total, 6);
        assert_eq!(stats.state.enabled, 1);
        assert_eq!(stats.state.active_gen, 1);
        assert_eq!(stats.state.abi_version, ABI_VERSION);
        assert_eq!(stats.counters[STAT_RESERVED as usize], 999);
    }

    #[test]
    fn totals_saturate_instead_of_wrapping() {
        let mut counters = [0u64; STATS_MAX_ENTRIES as usize];
        counters[STAT_DIRECT_V4 as usize] = u64::MAX;
        counters[STAT_DIRECT_V6 as usize] = 1;

        let stats = from_counters(state(1, 0), counters);
        assert_eq!(stats.direct_total, u64::MAX);
    }
}
