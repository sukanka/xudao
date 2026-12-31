//! Linux attaches the saved SYN to the accepted socket. It has no separate
//! tuple cache that could survive an earlier incarnation of the connection.

use std::net::SocketAddr;
use std::os::fd::AsRawFd;

use socket2::Socket;
use tokio::net::TcpStream;
use xudao_proxy::{InboundType, IngressMetadata};

pub(super) fn save(listener: &Socket) {
    // Mode 2 includes the original link header where the skb has one. A
    // kernel that cannot save it leaves the connection without evidence.
    let mode: libc::c_int = 2;
    // SAFETY: The socket and initialized integer live throughout setsockopt.
    let _ = unsafe {
        libc::setsockopt(
            listener.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_SAVE_SYN,
            (&raw const mode).cast(),
            size_of_val(&mode) as _,
        )
    };
}

pub(super) fn ingress(stream: &TcpStream, peer: SocketAddr, kind: InboundType) -> IngressMetadata {
    let mut ingress = IngressMetadata::from(kind);
    // REDIRECT can change the local tuple before TCP sees the SYN. Check the
    // socket's actual tuple here and leave original-destination recovery alone.
    let Ok(local) = stream.local_addr() else {
        return ingress;
    };
    let local = super::canonical_addr(local);
    let mut packet = [0u8; 14 + 60 + 60];
    let mut len = packet.len() as libc::socklen_t;
    // SAFETY: The live stream owns the descriptor, and packet and len are
    // writable for exactly the capacity supplied to getsockopt.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_SAVED_SYN,
            packet.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if result == 0
        && let Some(bytes) = packet.get(..len as usize)
        && let Some((dscp, mac)) = parse(bytes, peer, local)
    {
        ingress.dscp = Some(dscp);
        if kind == InboundType::TProxy {
            ingress.mac = mac;
        }
    }
    ingress
}

fn parse(bytes: &[u8], peer: SocketAddr, local: SocketAddr) -> Option<(u8, Option<[u8; 6]>)> {
    let ip = |packet: &[u8]| -> Option<u8> {
        let (offset, dscp) = match (peer, local) {
            (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
                let h = packet.get(..20)?;
                let offset = usize::from(h[0] & 15) * 4;
                if h[0] >> 4 != 4
                    || offset < 20
                    || h[9] != 6
                    || u16::from_be_bytes([h[6], h[7]]) & 0x3fff != 0
                    || usize::from(u16::from_be_bytes([h[2], h[3]])) != packet.len()
                    || h[12..16] != src.ip().octets()
                    || h[16..20] != dst.ip().octets()
                {
                    return None;
                }
                (offset, h[1] >> 2)
            }
            (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
                let h = packet.get(..40)?;
                if h[0] >> 4 != 6
                    || h[6] != 6
                    || 40 + usize::from(u16::from_be_bytes([h[4], h[5]])) != packet.len()
                    || h[8..24] != src.ip().octets()
                    || h[24..40] != dst.ip().octets()
                {
                    return None;
                }
                (40, ((h[0] & 15) << 2) | (h[1] >> 6))
            }
            _ => return None,
        };
        let tcp = packet.get(offset..)?;
        if tcp.len() < 20
            || usize::from(tcp[12] >> 4) * 4 != tcp.len()
            || tcp[13] & 0x17 != 0x02
            || tcp[..2] != peer.port().to_be_bytes()
            || tcp[2..4] != local.port().to_be_bytes()
        {
            return None;
        }
        Some(dscp)
    };
    // The kernel returns the concatenated headers without a link-length
    // field. Accept only one exact parse. Loopback uses a zeroed link pair.
    let ether_type = if peer.is_ipv4() {
        [0x08, 0x00]
    } else {
        [0x86, 0xdd]
    };
    let ethernet = bytes
        .get(12..14)
        .filter(|value| **value == ether_type)
        .and_then(|_| ip(&bytes[14..]));
    match (ip(bytes), ethernet) {
        (Some(dscp), None) => Some((dscp, None)),
        (None, Some(dscp)) => {
            let source: [u8; 6] = bytes[6..12].try_into().ok()?;
            let unicast = source != [0; 6] && source[0] & 1 == 0 && bytes[..6] != [0; 6];
            Some((dscp, unicast.then_some(source)))
        }
        _ => None,
    }
}
