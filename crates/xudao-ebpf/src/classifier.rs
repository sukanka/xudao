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
    STAT_DIRECT_V4, STAT_DIRECT_V6, STAT_PUNT_GENERATION_MISMATCH, STATE_MAX_ENTRIES,
    STATS_MAX_ENTRIES, Transport4, generation_slot, rule_decision,
};
use crate::parser::{Address, DNS_PORT, Frame, Punt, QUIC_PORT, parse};

#[used]
#[unsafe(link_section = "xudao_abi")]
#[unsafe(no_mangle)]
static XUDAO_ABI_VERSION: [u8; 4] = ABI_VERSION.to_le_bytes();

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

impl Frame for TcContext {
    #[inline(always)]
    fn u8(&self, offset: usize) -> Result<u8, Punt> {
        self.load::<u8>(offset).map_err(|_| Punt::Parse)
    }

    #[inline(always)]
    fn be_u16(&self, offset: usize) -> Result<u16, Punt> {
        self.load::<u16>(offset)
            .map(u16::from_be)
            .map_err(|_| Punt::Parse)
    }

    #[inline(always)]
    fn ports_v4(&self, offset: usize) -> Result<[u16; 2], Punt> {
        let [src, dst] = self.load::<[u16; 2]>(offset).map_err(|_| Punt::Parse)?;
        Ok([u16::from_be(src), u16::from_be(dst)])
    }

    #[inline(always)]
    fn addr_v4(&self, offset: usize) -> Result<AddrV4, Punt> {
        self.load::<AddrV4>(offset).map_err(|_| Punt::Parse)
    }

    #[inline(always)]
    fn addr_v6(&self, offset: usize) -> Result<AddrV6, Punt> {
        self.load::<AddrV6>(offset).map_err(|_| Punt::Parse)
    }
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

    let packet = parse(ctx, skb.len as usize)?;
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
