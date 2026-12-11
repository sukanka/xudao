//! Check assigned interface addresses in the calling network namespace.

use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::time::Instant;

use super::linux::{
    netlink_socket, read_ip, read_u16_ne, read_u32_ne, receive_kernel, send_request,
};

const HEADER: usize = 16;
const IFADDR: usize = 8;
const MAX_DATAGRAMS: usize = 16;
const DATAGRAM_BYTES: usize = 16 * 1024;
// This socket is private to a single request and has no multicast subscriptions.
const SEQUENCE: u32 = 1;

pub(super) fn assigned(local: SocketAddr, deadline: Instant) -> Option<()> {
    if Instant::now() >= deadline {
        return None;
    }
    let family = if local.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    } as u8;
    let socket = netlink_socket(libc::NETLINK_ROUTE)?;
    let mut request = [0; HEADER + IFADDR];
    request[..4].copy_from_slice(&((HEADER + IFADDR) as u32).to_ne_bytes());
    request[4..6].copy_from_slice(&libc::RTM_GETADDR.to_ne_bytes());
    request[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    request[8..12].copy_from_slice(&SEQUENCE.to_ne_bytes());
    request[HEADER] = family;
    if !send_request(socket.as_raw_fd(), &request) {
        return None;
    }
    let mut found = false;
    let mut buffer = [0; DATAGRAM_BYTES];
    for _ in 0..MAX_DATAGRAMS {
        let reply = receive_kernel(socket.as_raw_fd(), &mut buffer, deadline)?;
        if address_reply(reply, family, local, &mut found)? {
            return (found && Instant::now() < deadline).then_some(());
        }
    }
    None
}

// Both netlink messages and their attributes are padded to four-byte boundaries.
fn record<'a>(data: &mut &'a [u8], length: usize, header: usize) -> Option<&'a [u8]> {
    let item = data.get(..length)?;
    if length < header {
        return None;
    }
    *data = data.get(length.next_multiple_of(4)..)?;
    Some(item)
}

/// True only on a successful end of dump. A partial match cannot prove locality.
fn address_reply(mut data: &[u8], family: u8, local: SocketAddr, found: &mut bool) -> Option<bool> {
    while !data.is_empty() {
        let length = read_u32_ne(data)? as usize;
        let message = record(&mut data, length, HEADER)?;
        let flags = read_u16_ne(&message[6..])?;
        if read_u32_ne(&message[8..])? != SEQUENCE || i32::from(flags) & libc::NLM_F_DUMP_INTR != 0
        {
            return None;
        }
        let payload = &message[HEADER..];
        match read_u16_ne(&message[4..])? {
            libc::RTM_NEWADDR => *found |= address_matches(payload, family, local)?,
            kind if i32::from(kind) == libc::NLMSG_DONE => {
                return (data.is_empty() && read_u32_ne(payload)? == 0).then_some(true);
            }
            _ => return None,
        }
    }
    Some(false)
}

fn address_matches(payload: &[u8], family: u8, local: SocketAddr) -> Option<bool> {
    let mut attrs = payload.get(IFADDR..)?;
    if payload[0] != family {
        return None;
    }
    let index = read_u32_ne(&payload[4..])?;
    if let SocketAddr::V6(v6) = local
        && v6.scope_id() != 0
        && v6.scope_id() != index
    {
        return Some(false);
    }
    let mut local_ip = None;
    let mut address = None;
    while !attrs.is_empty() {
        let length = usize::from(read_u16_ne(attrs)?);
        let attr = record(&mut attrs, length, 4)?;
        let slot = match read_u16_ne(&attr[2..])? {
            libc::IFA_LOCAL => &mut local_ip,
            libc::IFA_ADDRESS => &mut address,
            _ => continue,
        };
        if slot.replace(read_ip(family, &attr[4..])?).is_some() {
            return None;
        }
    }
    // On point-to-point links IFA_ADDRESS can be the peer, and IFA_LOCAL is our end.
    Some(local_ip.or(address)? == local.ip())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn locality_requires_the_assigned_end_and_a_complete_kernel_dump() {
        let family = libc::AF_INET as u8;
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let peer = SocketAddr::from(([192, 0, 2, 1], 0));
        let mut row = [0; HEADER + IFADDR + 16];
        let len = row.len() as u32;
        row[..4].copy_from_slice(&len.to_ne_bytes());
        row[4..6].copy_from_slice(&libc::RTM_NEWADDR.to_ne_bytes());
        row[8..12].copy_from_slice(&SEQUENCE.to_ne_bytes());
        row[HEADER] = family;
        for (attr, (kind, ip)) in row[HEADER + IFADDR..]
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip([
                (libc::IFA_ADDRESS, [192, 0, 2, 1]),
                (libc::IFA_LOCAL, Ipv4Addr::LOCALHOST.octets()),
            ])
        {
            attr[..2].copy_from_slice(&8u16.to_ne_bytes());
            attr[2..4].copy_from_slice(&kind.to_ne_bytes());
            attr[4..].copy_from_slice(&ip);
        }
        let mut found = false;
        assert_eq!(address_reply(&row, family, peer, &mut found), Some(false));
        assert!(!found);
        assert_eq!(address_reply(&row, family, local, &mut found), Some(false));
        assert!(found);
        let mut done = [0; HEADER + 4];
        done[..4].copy_from_slice(&((HEADER + 4) as u32).to_ne_bytes());
        done[4..6].copy_from_slice(&(libc::NLMSG_DONE as u16).to_ne_bytes());
        done[8..12].copy_from_slice(&SEQUENCE.to_ne_bytes());
        assert_eq!(address_reply(&done, family, local, &mut found), Some(true));
        assert!(address_reply(&done[..HEADER], family, local, &mut found).is_none());
        done[6..8].copy_from_slice(&(libc::NLM_F_DUMP_INTR as u16).to_ne_bytes());
        assert!(address_reply(&done, family, local, &mut found).is_none());
    }
}
