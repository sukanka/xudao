//! Common TCX ingress checks for Linux loopback socket assignment.

// TC ingress on lo includes the synthetic Ethernet header.
pub const ETH: usize = 14;
pub const IP4: usize = 20;
pub const IP6: usize = 40;
pub const ETH_P_IP: u32 = 0x0800u16.to_be() as u32;
pub const ETH_P_IPV6: u32 = 0x86ddu16.to_be() as u32;

#[inline(always)]
pub fn requested<const MARK: u32>(
    mark: u32,
    pkt_type: u32,
    vlan: u32,
    gso_size: u32,
    gso_segs: u32,
) -> bool {
    mark == MARK && pkt_type == 0 && vlan == 0 && gso_size == 0 && gso_segs <= 1
}

#[inline(always)]
fn unicast_v6(address: &[u8]) -> bool {
    address[0] != 0xff
        && address != [0; 16]
        && !(address[..10] == [0; 10] && address[10..12] == [0xff; 2])
}

/// Return the transport offset and exact segment length. The prefix can be
/// shorter than the skb, but must include the fixed transport header.
#[inline(always)]
pub fn transport(
    protocol: u32,
    frame: &[u8],
    frame_len: usize,
    next: u8,
    minimum: usize,
) -> Option<(usize, usize)> {
    let (offset, length) = match protocol {
        ETH_P_IP if frame.len() >= ETH + IP4 + minimum => {
            let ip = &frame[ETH..];
            let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
            if frame[12..14] != [0x08, 0x00]
                || ip[0] != 0x45
                || ip[9] != next
                || u16::from_be_bytes([ip[6], ip[7]]) & 0xbfff != 0
                || total < IP4 + minimum
                || !(1..224).contains(&ip[12])
                || !(1..224).contains(&ip[16])
            {
                return None;
            }
            (ETH + IP4, total - IP4)
        }
        ETH_P_IPV6 if frame.len() >= ETH + IP6 + minimum => {
            let ip = &frame[ETH..];
            if frame[12..14] != [0x86, 0xdd]
                || ip[0] >> 4 != 6
                || ip[6] != next
                || !unicast_v6(&ip[8..24])
                || !unicast_v6(&ip[24..40])
            {
                return None;
            }
            (ETH + IP6, usize::from(u16::from_be_bytes([ip[4], ip[5]])))
        }
        _ => return None,
    };
    (length >= minimum && offset + length == frame_len).then_some((offset, length))
}

#[cfg(target_arch = "bpf")]
use aya_ebpf::{
    EbpfContext,
    bindings::{__sk_buff, bpf_sock},
    btf_maps::SockMap,
    helpers::{bpf_map_lookup_elem, bpf_sk_assign, bpf_sk_release},
    programs::TcContext,
};

#[cfg(target_arch = "bpf")]
#[inline(always)]
pub fn request<const MARK: u32>(ctx: &TcContext) -> Option<(u32, usize)> {
    // SAFETY: Aya supplies the verifier-checked TC context for this invocation.
    let skb = unsafe { &*ctx.as_ptr().cast::<__sk_buff>() };
    requested::<MARK>(
        skb.mark,
        skb.pkt_type,
        skb.vlan_present,
        skb.gso_size,
        skb.gso_segs,
    )
    .then_some((skb.protocol, skb.len as usize))
}

#[cfg(target_arch = "bpf")]
#[inline(always)]
pub fn assign<const N: usize>(
    ctx: &TcContext,
    map: &SockMap<N>,
    slot: u32,
    eligible: impl FnOnce(&bpf_sock) -> bool,
) -> bool {
    use core::ptr;

    // TC uses the skb form of the helper, with its own reference on success.
    // SAFETY: A sockmap has u32 keys. Each non-null lookup returns one live
    // socket reference, released here once even on rejection or assignment error.
    unsafe {
        let sk = bpf_map_lookup_elem(
            ptr::from_ref(map).cast_mut().cast(),
            ptr::from_ref(&slot).cast(),
        );
        if sk.is_null() {
            return false;
        }
        let assigned = eligible(&*sk.cast()) && bpf_sk_assign(ctx.as_ptr().cast(), sk, 0) == 0;
        bpf_sk_release(sk);
        assigned
    }
}
