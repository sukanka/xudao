//! Assign a local SYN on loopback only when Linux has no socket for its tuple.

use crate::loopback::{self, ETH, ETH_P_IP, ETH_P_IPV6, IP4, IP6};

const TCP: usize = 20;
const IPPROTO_TCP: u8 = 6;
const SYN: u8 = 0x02;
const ECE_CWR: u8 = 0xc0;

// Without IP options or extensions the two addresses and ports are contiguous
// on the wire, in exactly the order of the two bpf_sock_tuple union members.
const TUPLE4: usize = 12;
const TUPLE6: usize = 36;

#[inline(always)]
fn syn_tuple<const N: usize>(
    protocol: u32,
    frame: &[u8],
    frame_len: usize,
    read: impl Fn(usize) -> Option<u8>,
) -> Option<[u8; N]> {
    let (offset, length) = loopback::transport(protocol, frame, frame_len, IPPROTO_TCP, TCP)?;
    let tcp = &frame[offset..];
    // Exact equality excludes SYN data (including TCP Fast Open) as well as
    // truncated options. Allow ECN negotiation but no other control flags.
    if tcp[..2] == [0; 2]
        || tcp[2..4] == [0; 2]
        || tcp[12] & 0x0f != 0
        || usize::from(tcp[12] >> 4) * 4 != length
        || tcp[13] & !ECE_CWR != SYN
        || tcp[18..20] != [0; 2]
    {
        return None;
    }
    options(offset + TCP, frame_len, read)?;
    let start = match protocol {
        ETH_P_IP => ETH + 12,
        ETH_P_IPV6 => ETH + 8,
        _ => return None,
    };
    frame[start..offset + 4].try_into().ok()
}

// A TCP header has at most 40 option bytes. Keep a single loop back edge
// and read variable offsets directly from the skb for the verifier.
#[inline(always)]
fn options(mut pos: usize, end: usize, read: impl Fn(usize) -> Option<u8>) -> Option<()> {
    let mut seen = 0u32;
    for _ in 0..40 {
        if pos == end {
            return Some(());
        }
        let kind = read(pos)?;
        // After EOL only zero padding is valid.
        let size = match kind {
            0 => 1,
            _ if seen & 1 != 0 => return None,
            1 => 1,
            2 => 4,  // MSS
            3 => 3,  // Window scale
            4 => 2,  // SACK permitted
            8 => 10, // Timestamps
            _ => return None,
        };
        if size > 1
            && (pos + size > end
                || seen & (1 << kind) != 0
                || usize::from(read(pos + 1)?) != size
                || (kind == 2 && read(pos + 2)? == 0 && read(pos + 3)? == 0)
                || (kind == 3 && read(pos + 2)? > 14))
        {
            return None;
        }
        seen |= 1 << kind;
        pos += size;
    }
    (pos == end).then_some(())
}

#[cfg(target_arch = "bpf")]
mod program {
    use core::ptr;

    use aya_ebpf::{
        EbpfContext,
        bindings::{BPF_F_CURRENT_NETNS, BPF_TCP_LISTEN, tcx_action_base::TCX_NEXT},
        btf_maps::SockMap,
        helpers::{bpf_sk_release, bpf_skc_lookup_tcp},
        macros::{btf_map, classifier},
        programs::TcContext,
    };

    use super::*;
    use crate::abi::tcp_socket::{ABI_VERSION, ASSIGNED_MARK, REQUEST_MARK, SLOTS, V4, V6};

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 10;

    #[used]
    #[unsafe(link_section = "xudao_tcp_abi")]
    #[unsafe(no_mangle)]
    static XUDAO_TCP_ABI_VERSION: [u8; 4] = ABI_VERSION.to_le_bytes();

    #[btf_map]
    static XUDAO_TCP_SOCKS: SockMap<{ SLOTS as usize }> = SockMap::new();

    #[classifier]
    pub fn xudao_tcp_sock(ctx: TcContext) -> i32 {
        if let Some((slot, family)) = new_syn(&ctx)
            && loopback::assign(&ctx, &XUDAO_TCP_SOCKS, slot, |sk| {
                sk.state == BPF_TCP_LISTEN
                    && sk.family == family
                    && sk.protocol == u32::from(IPPROTO_TCP)
            })
        {
            ctx.set_mark(ASSIGNED_MARK);
        }
        TCX_NEXT
    }

    #[inline(always)]
    fn new_syn(ctx: &TcContext) -> Option<(u32, u32)> {
        let (protocol, len) = loopback::request::<REQUEST_MARK>(ctx)?;
        match protocol {
            ETH_P_IP => {
                let frame = ctx.load::<[u8; ETH + IP4 + TCP]>(0).ok()?;
                vacant::<TUPLE4>(ctx, ETH_P_IP, &frame, len)?;
                Some((V4, AF_INET))
            }
            ETH_P_IPV6 => {
                let frame = ctx.load::<[u8; ETH + IP6 + TCP]>(0).ok()?;
                vacant::<TUPLE6>(ctx, ETH_P_IPV6, &frame, len)?;
                Some((V6, AF_INET6))
            }
            _ => None,
        }
    }

    #[inline(always)]
    fn vacant<const N: usize>(
        ctx: &TcContext,
        protocol: u32,
        frame: &[u8],
        len: usize,
    ) -> Option<()> {
        #[repr(C, align(4))]
        struct Tuple<const N: usize>([u8; N]);

        let mut tuple = Tuple(syn_tuple::<N>(protocol, frame, len, |pos| {
            ctx.load(pos).ok()
        })?);
        // skc also finds request sockets and TIME_WAIT. Leave every hit to
        // prerouting, including retransmissions and existing listeners.
        // SAFETY: N is the exact constant size of the initialized IPv4 or IPv6
        // tuple. The helper borrows it only for this call. Release any returned
        // socket reference once, without assuming it is a full socket.
        unsafe {
            let sk = bpf_skc_lookup_tcp(
                ctx.as_ptr(),
                ptr::from_mut(&mut tuple).cast(),
                N as u32,
                BPF_F_CURRENT_NETNS as u64,
                0,
            );
            if sk.is_null() {
                return Some(());
            }
            bpf_sk_release(sk.cast());
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::tcp_socket::{ASSIGNED_MARK, CONNTRACK_MARK, REQUEST_MARK};

    const V4: [u8; TUPLE4] = [192, 0, 2, 3, 203, 0, 113, 7, 0xc0, 0x11, 1, 0xbb];
    const V6: [u8; TUPLE6] = [
        0x20, 1, 0x0d, 0xb8, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0x20, 1, 0x0d, 0xb8, 0, 7, 0, 8,
        0, 9, 0, 10, 0, 11, 0, 12, 0xc0, 0x11, 1, 0xbb,
    ];
    const LINUX_OPTIONS: [u8; 20] = [
        2, 4, 5, 180, 4, 2, 8, 10, 1, 2, 3, 4, 0, 0, 0, 0, 1, 3, 3, 7,
    ];

    fn syn(protocol: u32, options: &[u8]) -> Vec<u8> {
        let ip = if protocol == ETH_P_IP { IP4 } else { IP6 };
        let length = TCP + options.len();
        let mut frame = vec![0; ETH + ip + length];
        frame[12..14].copy_from_slice(&(protocol as u16).to_ne_bytes());
        if protocol == ETH_P_IP {
            frame[ETH] = 0x45;
            frame[ETH + 3] = (IP4 + length) as u8;
            frame[ETH + 6] = 0x40;
            frame[ETH + 9] = IPPROTO_TCP;
            frame[ETH + 12..ETH + IP4 + 4].copy_from_slice(&V4);
        } else {
            frame[ETH] = 0x60;
            frame[ETH + 5] = length as u8;
            frame[ETH + 6] = IPPROTO_TCP;
            frame[ETH + 8..ETH + IP6 + 4].copy_from_slice(&V6);
        }
        let tcp = &mut frame[ETH + ip..];
        tcp[12] = (length as u8 / 4) << 4;
        tcp[13] = SYN;
        tcp[TCP..].copy_from_slice(options);
        frame
    }

    fn parse<const N: usize>(protocol: u32, frame: &[u8]) -> Option<[u8; N]> {
        syn_tuple(protocol, frame, frame.len(), |pos| frame.get(pos).copied())
    }

    #[test]
    fn only_exact_host_requests_are_candidates() {
        let requested = loopback::requested::<REQUEST_MARK>;
        assert_eq!(
            (REQUEST_MARK, ASSIGNED_MARK, CONNTRACK_MARK),
            (0x41, 1, 0x40)
        );
        assert!(requested(0x41, 0, 0, 0, 1));
        for mark in [0, 1, 2, 4, 8, 0x10, 0x21, 0x40, 0x45, 0x141] {
            assert!(!requested(mark, 0, 0, 0, 1));
        }
        assert!(!requested(0x41, 1, 0, 0, 1));
        assert!(!requested(0x41, 0, 1, 0, 1));
        assert!(!requested(0x41, 0, 0, 1, 1));
        assert!(!requested(0x41, 0, 0, 0, 2));
    }

    #[test]
    fn preserves_the_original_network_order_tuple_with_or_without_options() {
        for options in [&[][..], &LINUX_OPTIONS, &[1; 40], &[1, 0, 0, 0]] {
            let v4 = syn(ETH_P_IP, options);
            assert_eq!(parse(ETH_P_IP, &v4), Some(V4));
            let mut v6 = syn(ETH_P_IPV6, options);
            v6[ETH + IP6 + 13] |= ECE_CWR;
            assert_eq!(parse(ETH_P_IPV6, &v6), Some(V6));
            assert_eq!(parse::<TUPLE4>(ETH_P_IPV6, &v6), None);
        }
    }

    fn check_rejections<const N: usize>(protocol: u32, ip: usize, len_byte: usize) {
        let tcp = ETH + ip;
        let frame = syn(protocol, &LINUX_OPTIONS);
        for end in 0..frame.len() {
            assert_eq!(parse::<N>(protocol, &frame[..end]), None);
        }
        assert_eq!(
            syn_tuple::<N>(protocol, &frame, frame.len(), |_| None),
            None
        );
        for (pos, byte) in [(12, 0), (ETH, 0), (tcp, 0), (tcp + 2, 0), (tcp + 18, 1)] {
            let mut bad = frame.clone();
            bad[pos..pos + 2].fill(byte);
            assert_eq!(parse::<N>(protocol, &bad), None);
        }
        for flags in [0, 0x10, 0x12, 0x03, 0x06, 0x0a, 0x22, 0xff] {
            let mut bad = frame.clone();
            bad[tcp + 13] = flags;
            assert_eq!(parse::<N>(protocol, &bad), None);
        }
        for data_offset in [0x40, 0x50, 0xa1, 0xf0] {
            let mut bad = frame.clone();
            bad[tcp + 12] = data_offset;
            assert_eq!(parse::<N>(protocol, &bad), None);
        }
        let mut data = frame;
        data.extend_from_slice(b"data");
        assert_eq!(parse::<N>(protocol, &data), None);
        data[ETH + len_byte] += 4;
        assert_eq!(parse::<N>(protocol, &data), None);
    }

    #[test]
    fn defer_non_syn_data_malformed_headers_and_failed_reads() {
        check_rejections::<TUPLE4>(ETH_P_IP, IP4, 3);
        check_rejections::<TUPLE6>(ETH_P_IPV6, IP6, 5);
    }

    #[test]
    fn defer_fragments_extensions_and_non_unicast_addresses() {
        for (pos, byte) in [
            (0, 0x46),
            (6, 0x80),
            (6, 0x20),
            (7, 1),
            (9, 17),
            (12, 0),
            (16, 224),
        ] {
            let mut frame = syn(ETH_P_IP, &[]);
            frame[ETH + pos] = byte;
            assert_eq!(parse::<TUPLE4>(ETH_P_IP, &frame), None);
        }
        for next in [0, 17, 43, 44, 60] {
            let mut frame = syn(ETH_P_IPV6, &[]);
            frame[ETH + 6] = next;
            assert_eq!(parse::<TUPLE6>(ETH_P_IPV6, &frame), None);
        }
        for start in [ETH + 8, ETH + 24] {
            let mut frame = syn(ETH_P_IPV6, &[]);
            frame[start] = 0xff;
            assert_eq!(parse::<TUPLE6>(ETH_P_IPV6, &frame), None);
            frame[start..start + 16].fill(0);
            assert_eq!(parse::<TUPLE6>(ETH_P_IPV6, &frame), None);
            frame[start + 10..start + 12].fill(0xff);
            assert_eq!(parse::<TUPLE6>(ETH_P_IPV6, &frame), None);
        }
    }

    #[test]
    fn defer_malformed_duplicate_or_unsupported_tcp_options() {
        for opts in [
            [0, 0, 1, 0],
            [2, 3, 1, 2],
            [2, 4, 0, 0],
            [3, 3, 15, 1],
            [4, 2, 4, 2],
            [8, 10, 0, 0],
            [1, 1, 1, 2],
            [254, 4, 0, 0],
        ] {
            assert_eq!(parse::<TUPLE4>(ETH_P_IP, &syn(ETH_P_IP, &opts)), None);
        }
    }
}
