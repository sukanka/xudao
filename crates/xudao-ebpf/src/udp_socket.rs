//! TCX ingress on Linux loopback. Leave misses to the prerouting TPROXY rule.

use crate::abi::udp_socket::{REQUEST_MARK, V4, V6};

// TC ingress on lo includes the synthetic Ethernet header. Never infer the
// family from the IP version alone or accept a truncated UDP header.
const ETH: usize = 14;
const IP4: usize = 20;
const IP6: usize = 40;
const UDP: usize = 8;
const IPPROTO_UDP: u8 = 17;
const ETH_P_IP: u32 = 0x0800u16.to_be() as u32;
const ETH_P_IPV6: u32 = 0x86ddu16.to_be() as u32;

#[inline(always)]
fn requested(mark: u32, pkt_type: u32, vlan: u32, gso_size: u32, gso_segs: u32) -> bool {
    mark == REQUEST_MARK && pkt_type == 0 && vlan == 0 && gso_size == 0 && gso_segs <= 1
}

#[inline(always)]
fn unicast_v6(address: &[u8]) -> bool {
    address[0] != 0xff
        && address != [0; 16]
        && !(address[..10] == [0; 10] && address[10..12] == [0xff; 2])
}

#[inline(always)]
fn socket_slot(protocol: u32, frame: &[u8], frame_len: usize) -> Option<u32> {
    let (slot, offset, length) = match protocol {
        ETH_P_IP if frame.len() >= ETH + IP4 + UDP => {
            let ip = &frame[ETH..];
            let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
            if frame[12..14] != [0x08, 0x00]
                || ip[0] != 0x45
                || ip[9] != IPPROTO_UDP
                || u16::from_be_bytes([ip[6], ip[7]]) & 0xbfff != 0
                || total < IP4 + UDP
                || !(1..224).contains(&ip[12])
                || !(1..224).contains(&ip[16])
            {
                return None;
            }
            (V4, ETH + IP4, total - IP4)
        }
        ETH_P_IPV6 if frame.len() >= ETH + IP6 + UDP => {
            let ip = &frame[ETH..];
            if frame[12..14] != [0x86, 0xdd]
                || ip[0] >> 4 != 6
                || ip[6] != IPPROTO_UDP
                || !unicast_v6(&ip[8..24])
                || !unicast_v6(&ip[24..40])
            {
                return None;
            }
            (
                V6,
                ETH + IP6,
                usize::from(u16::from_be_bytes([ip[4], ip[5]])),
            )
        }
        _ => return None,
    };
    let udp = &frame[offset..];
    if length < UDP
        || offset + length != frame_len
        || usize::from(u16::from_be_bytes([udp[4], udp[5]])) != length
        || udp[..2] == [0; 2]
        || udp[2..4] == [0; 2]
        || (slot == V6 && udp[6..8] == [0; 2])
    {
        return None;
    }
    Some(slot)
}

#[cfg(target_arch = "bpf")]
mod program {
    use core::ptr;

    use aya_ebpf::{
        EbpfContext,
        bindings::{__sk_buff, tcx_action_base::TCX_NEXT},
        btf_maps::SockMap,
        helpers::{bpf_map_lookup_elem, bpf_sk_assign, bpf_sk_release},
        macros::{btf_map, classifier},
        programs::TcContext,
    };

    use super::*;
    use crate::abi::udp_socket::{ABI_VERSION, ASSIGNED_MARK, SLOTS};

    #[used]
    #[unsafe(link_section = "xudao_udp_abi")]
    #[unsafe(no_mangle)]
    static XUDAO_UDP_ABI_VERSION: [u8; 4] = ABI_VERSION.to_le_bytes();

    #[btf_map]
    static XUDAO_UDP_SOCKS: SockMap<{ SLOTS as usize }> = SockMap::new();

    #[classifier]
    pub fn xudao_udp_sock(ctx: TcContext) -> i32 {
        if let Some(slot) = request(&ctx)
            && assign(&ctx, slot)
        {
            ctx.set_mark(ASSIGNED_MARK);
        }
        TCX_NEXT
    }

    #[inline(always)]
    fn request(ctx: &TcContext) -> Option<u32> {
        // SAFETY: Aya supplies the verifier-checked TC context for this invocation.
        let skb = unsafe { &*ctx.as_ptr().cast::<__sk_buff>() };
        if !requested(
            skb.mark,
            skb.pkt_type,
            skb.vlan_present,
            skb.gso_size,
            skb.gso_segs,
        ) {
            return None;
        }
        let len = skb.len as usize;
        match skb.protocol {
            ETH_P_IP => socket_slot(ETH_P_IP, &ctx.load::<[u8; ETH + IP4 + UDP]>(0).ok()?, len),
            ETH_P_IPV6 => socket_slot(ETH_P_IPV6, &ctx.load::<[u8; ETH + IP6 + UDP]>(0).ok()?, len),
            _ => None,
        }
    }

    #[inline(always)]
    fn assign(ctx: &TcContext, slot: u32) -> bool {
        // Aya's redirect_sk_lookup takes an SK_LOOKUP context. TC uses the skb
        // form of the helper, with zero flags and its own reference on success.
        // SAFETY: The BTF sockmap has u32 keys. Each non-null lookup returns
        // one socket reference, released here once regardless of assignment.
        unsafe {
            let sk = bpf_map_lookup_elem(
                ptr::from_ref(&XUDAO_UDP_SOCKS).cast_mut().cast(),
                ptr::from_ref(&slot).cast(),
            );
            if sk.is_null() {
                return false;
            }
            let result = bpf_sk_assign(ctx.as_ptr().cast(), sk, 0);
            bpf_sk_release(sk);
            result == 0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(protocol: u32) -> Vec<u8> {
        let header_len = if protocol == ETH_P_IP { IP4 } else { IP6 };
        let mut frame = vec![0; ETH + header_len + UDP];
        frame[12..14].copy_from_slice(&(protocol as u16).to_ne_bytes());
        let ip = &mut frame[ETH..];
        let udp = if protocol == ETH_P_IP {
            ip[0] = 0x45;
            ip[3] = (IP4 + UDP) as u8;
            ip[6] = 0x40;
            ip[9] = IPPROTO_UDP;
            ip[12..16].copy_from_slice(&[192, 0, 2, 1]);
            ip[16..20].copy_from_slice(&[203, 0, 113, 1]);
            &mut ip[IP4..]
        } else {
            ip[0] = 0x60;
            ip[5] = UDP as u8;
            ip[6] = IPPROTO_UDP;
            ip[23] = 1;
            ip[24..28].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
            &mut ip[IP6..]
        };
        udp.copy_from_slice(&[0, 53, 1, 187, 0, 8, 1, 2]);
        frame
    }

    #[test]
    fn only_exact_requests_for_ordinary_host_packets_are_eligible() {
        assert!(requested(0x21, 0, 0, 0, 1));
        for mark in [0, 1, 2, 4, 8, 0x10, 0x20, 0x25, 0x121] {
            assert!(!requested(mark, 0, 0, 0, 1));
        }
        assert!(!requested(0x21, 1, 0, 0, 1));
        assert!(!requested(0x21, 0, 1, 0, 1));
        assert!(!requested(0x21, 0, 0, 1, 1));
        assert!(!requested(0x21, 0, 0, 0, 2));
    }

    #[test]
    fn family_and_lengths_must_agree_even_for_empty_datagrams() {
        for (protocol, slot) in [(ETH_P_IP, V4), (ETH_P_IPV6, V6)] {
            let mut frame = headers(protocol);
            let len = frame.len();
            assert_eq!(socket_slot(protocol, &frame, len), Some(slot));
            for end in 0..len {
                assert_eq!(socket_slot(protocol, &frame[..end], len), None);
            }
            assert_eq!(socket_slot(protocol, &frame, len - 1), None);
            assert_eq!(socket_slot(protocol, &frame, len + 1), None);
            assert_eq!(socket_slot(0, &frame, len), None);
            let udp = len - UDP;
            for pos in [12, ETH, udp, udp + 2, udp + 4] {
                let mut bad = frame.clone();
                bad[pos..pos + 2].fill(0);
                assert_eq!(socket_slot(protocol, &bad, len), None);
            }
            frame[udp + 5] = 11;
            assert_eq!(socket_slot(protocol, &frame, len + 3), None);
            frame[ETH + if slot == V4 { 3 } else { 5 }] += 3;
            assert_eq!(socket_slot(protocol, &frame, len + 3), Some(slot));
        }
    }

    #[test]
    fn reject_ip_options_fragments_and_extensions() {
        for (pos, byte) in [(0, 0x46), (6, 0x80), (6, 0x20), (7, 1), (9, 6), (16, 224)] {
            let mut frame = headers(ETH_P_IP);
            frame[ETH + pos] = byte;
            assert_eq!(socket_slot(ETH_P_IP, &frame, frame.len()), None);
        }
        for next in [0, 6, 43, 44, 60] {
            let mut frame = headers(ETH_P_IPV6);
            frame[ETH + 6] = next;
            assert_eq!(socket_slot(ETH_P_IPV6, &frame, frame.len()), None);
        }
    }

    #[test]
    fn reject_non_unicast_or_mapped_ipv6_and_absent_ipv6_checksums() {
        for start in [ETH + 8, ETH + 24] {
            let mut frame = headers(ETH_P_IPV6);
            frame[start] = 0xff;
            assert_eq!(socket_slot(ETH_P_IPV6, &frame, frame.len()), None);
            frame[start..start + 16].fill(0);
            assert_eq!(socket_slot(ETH_P_IPV6, &frame, frame.len()), None);
            frame[start + 10..start + 12].fill(0xff);
            assert_eq!(socket_slot(ETH_P_IPV6, &frame, frame.len()), None);
        }
        let mut frame = headers(ETH_P_IPV6);
        frame[ETH + IP6 + 6..].fill(0);
        assert_eq!(socket_slot(ETH_P_IPV6, &frame, frame.len()), None);
    }
}
