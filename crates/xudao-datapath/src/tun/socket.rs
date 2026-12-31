//! Transparent UDP reception and marked full-packet replies (ADR 0048).

use std::io;
use std::mem::{size_of, size_of_val};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::sync::Arc;

use socket2::{Domain, Protocol, SockAddr, SockAddrStorage, Socket, Type};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use super::{MAX_IP_PACKET, OUTBOUND_MARK, READ_BUFFER, UdpPacket, UdpRelay, WriterReplies};

pub(super) struct Sockets {
    v4: Family,
    v6: Option<Family>,
}

struct Family {
    address: SocketAddr,
    listener: AsyncFd<Socket>,
    reply: Socket,
}

impl Sockets {
    pub(super) fn bind(ipv6: bool) -> io::Result<Self> {
        Ok(Self {
            v4: Family::bind(Ipv4Addr::LOCALHOST.into())?,
            v6: ipv6
                .then(|| Family::bind(Ipv6Addr::LOCALHOST.into()))
                .transpose()?,
        })
    }

    pub(super) fn listeners(&self) -> (BorrowedFd<'_>, Option<BorrowedFd<'_>>) {
        (
            self.v4.listener.get_ref().as_fd(),
            self.v6.as_ref().map(|v6| v6.listener.get_ref().as_fd()),
        )
    }

    pub(super) fn ports(&self) -> (u16, Option<u16>) {
        (
            self.v4.address.port(),
            self.v6.as_ref().map(|v6| v6.address.port()),
        )
    }

    pub(super) fn check(&self) -> io::Result<()> {
        self.v4.check()?;
        if let Some(v6) = &self.v6 {
            v6.check()?;
        }
        Ok(())
    }

    pub(super) async fn reader(self: Arc<Self>, relay: UdpRelay) {
        if let Err(error) = self.read_loop(relay).await {
            tracing::error!(%error, "transparent UDP socket reader stopped");
        }
    }

    async fn read_loop(&self, relay: UdpRelay) -> io::Result<()> {
        // One consumer owns the receive buffer and admits both families into
        // the same flow table. Only wait for readiness in the select branches.
        let mut buffer = vec![0; READ_BUFFER];
        loop {
            let (family, mut ready) = match &self.v6 {
                Some(v6) => tokio::select! {
                    ready = self.v4.listener.readable() => (&self.v4, ready?),
                    ready = v6.listener.readable() => (v6, ready?),
                },
                None => (&self.v4, self.v4.listener.readable().await?),
            };
            match ready.try_io(|fd| receive(fd.get_ref(), family.address, &mut buffer)) {
                Ok(Ok(Some(packet))) => relay.dispatch(packet),
                Ok(Ok(None)) | Err(_) => continue,
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(error)) => return Err(error),
            }
        }
    }

    pub(super) async fn writer(self: Arc<Self>, mut replies: WriterReplies) {
        let mut buffer = vec![0; MAX_IP_PACKET];
        let mut warned = [false; 2];
        while let Some(reply) = replies.recv().await {
            let Some(packet) = reply.encode(&mut buffer) else {
                continue;
            };
            let ipv6 = reply.key.client.is_ipv6();
            let family = if ipv6 {
                self.v6.as_ref()
            } else {
                Some(&self.v4)
            };
            let Some(family) = family else { continue };
            // A full send buffer, oversized packet or unreachable client drops
            // just this datagram. Never retry from a different source tuple.
            if let Err(error) = family
                .reply
                .send_to(packet, &raw_destination(reply.key.client))
                && !warned[usize::from(ipv6)]
            {
                warned[usize::from(ipv6)] = true;
                tracing::warn!(code = "ebpf.udp_socket.reply", ipv6, %error,
                    "raw UDP reply failed, suppressing further send warnings for this family");
            }
        }
    }
}

fn raw_destination(mut client: SocketAddr) -> SockAddr {
    // Linux raw IPv6 interprets sin6_port as a protocol. Let the socket select
    // IPPROTO_RAW. The client's actual port is already in the UDP header.
    client.set_port(0);
    client.into()
}

impl Family {
    fn bind(loopback: IpAddr) -> io::Result<Self> {
        let domain = if loopback.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let listener = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        listener.set_nonblocking(true)?;
        listener.set_reuse_address(false)?;
        listener.set_reuse_port(false)?;
        if loopback.is_ipv6() {
            listener.set_only_v6(true)?;
            listener.set_ip_transparent_v6(true)?;
            listener.set_recv_tclass_v6(true)?;
        } else {
            listener.set_ip_transparent_v4(true)?;
            listener.set_recv_tos_v4(true)?;
        }
        enable_original_destination(&listener, loopback.is_ipv6())?;
        listener.bind(&SocketAddr::new(loopback, 0).into())?;
        let address = listener
            .local_addr()?
            .as_socket()
            .filter(|address| address.ip() == loopback && address.port() != 0)
            .ok_or_else(|| io::Error::other("invalid transparent UDP listener address"))?;

        // One unbound raw socket per family avoids UDP port conflicts and
        // never requires binding the original service's low source port.
        let reply = Socket::new(domain, Type::RAW, Some(Protocol::from(libc::IPPROTO_RAW)))?;
        reply.set_nonblocking(true)?;
        reply.set_mark(OUTBOUND_MARK)?;
        if loopback.is_ipv6() {
            reply.set_header_included_v6(true)?;
        } else {
            reply.set_header_included_v4(true)?;
        }
        // SAFETY: AsyncFd takes sole ownership of the nonblocking socket. It
        // stays open and registered exactly once for the lifetime of the wrapper.
        let listener = unsafe { AsyncFd::register_with_interest(listener, Interest::READABLE) }?;
        let family = Self {
            address,
            listener,
            reply,
        };
        family.check()?;
        Ok(family)
    }

    fn check(&self) -> io::Result<()> {
        let listener = self.listener.get_ref();
        let ipv6 = self.address.is_ipv6();
        let transparent = if ipv6 {
            listener.only_v6()? && listener.ip_transparent_v6()? && listener.recv_tclass_v6()?
        } else {
            listener.ip_transparent_v4()? && listener.recv_tos_v4()?
        };
        let (level, option) = original_destination_option(ipv6);
        if listener.local_addr()?.as_socket() != Some(self.address)
            || !listener.nonblocking()?
            || listener.mark()? != 0
            || listener.reuse_address()?
            || listener.reuse_port()?
            || !transparent
            || !enabled(listener, level, option)?
        {
            return Err(io::Error::other(
                "transparent UDP listener configuration changed",
            ));
        }
        // Check IPV6_HDRINCL explicitly. Some socket2 versions read the IPv4
        // option number at SOL_IPV6 in header_included_v6().
        let header = if ipv6 {
            libc::IPV6_HDRINCL
        } else {
            libc::IP_HDRINCL
        };
        if !self.reply.nonblocking()?
            || self.reply.mark()? != OUTBOUND_MARK
            || !enabled(&self.reply, level, header)?
        {
            return Err(io::Error::other(
                "raw UDP reply socket configuration changed",
            ));
        }
        Ok(())
    }
}

fn original_destination_option(ipv6: bool) -> (libc::c_int, libc::c_int) {
    if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVORIGDSTADDR)
    } else {
        (libc::IPPROTO_IP, libc::IP_RECVORIGDSTADDR)
    }
}

fn enable_original_destination(socket: &Socket, ipv6: bool) -> io::Result<()> {
    let (level, option) = original_destination_option(ipv6);
    let value: libc::c_int = 1;
    // SAFETY: The socket stays open and the initialized integer has the
    // size and alignment required by both original-destination options.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (&raw const value).cast(),
            size_of_val(&value) as _,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn enabled(socket: &Socket, level: libc::c_int, option: libc::c_int) -> io::Result<bool> {
    let mut value: libc::c_int = 0;
    let mut len = size_of_val(&value) as libc::socklen_t;
    // SAFETY: The socket stays open and the kernel may write at most len
    // bytes to the integer and update the writable length during this call.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (&raw mut value).cast(),
            &mut len,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(len as usize == size_of_val(&value) && value != 0)
}

// Room for both padded Linux control records, in either order.
#[repr(align(8))]
struct Control([u8; 128]);

fn receive<'a>(
    socket: &Socket,
    listener: SocketAddr,
    buffer: &'a mut [u8],
) -> io::Result<Option<UdpPacket<'a>>> {
    let mut client = SockAddrStorage::zeroed();
    let mut control = Control([0; 128]);
    // SAFETY: msghdr contains only integers and raw pointers, all zeroable.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    msg.msg_name = (&raw mut client).cast();
    msg.msg_namelen = client.size_of();
    msg.msg_control = control.0.as_mut_ptr().cast();
    msg.msg_controllen = control.0.len() as _;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    // SAFETY: All three non-overlapping writable buffers and the single iovec
    // live through recvmsg. The lengths passed are the actual capacities.
    let len = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT) };
    if len < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buffer
        .get(..len as usize)
        .and_then(|payload| control.parse(listener, client, &msg, payload)))
}

impl Control {
    fn parse<'a>(
        &self,
        listener: SocketAddr,
        client: SockAddrStorage,
        msg: &libc::msghdr,
        payload: &'a [u8],
    ) -> Option<UdpPacket<'a>> {
        let (level, kind, family, size, max_payload) = if listener.is_ipv6() {
            (
                libc::IPPROTO_IPV6,
                libc::IPV6_ORIGDSTADDR,
                libc::AF_INET6,
                size_of::<libc::sockaddr_in6>(),
                65_527,
            )
        } else {
            (
                libc::IPPROTO_IP,
                libc::IP_ORIGDSTADDR,
                libc::AF_INET,
                size_of::<libc::sockaddr_in>(),
                65_507,
            )
        };
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
            || payload.len() > max_payload
            || msg.msg_namelen as usize != size
        {
            return None;
        }
        // Linux libc uses either size_t or socklen_t for this field.
        #[allow(clippy::unnecessary_cast)]
        let mut bytes = self.0.get(..msg.msg_controllen as usize)?;
        let mut address = None;
        let mut dscp = None;
        while !bytes.is_empty() {
            let header = bytes.get(..size_of::<libc::cmsghdr>())?;
            // SAFETY: The slice contains a complete integer-only cmsghdr.
            let header = unsafe { header.as_ptr().cast::<libc::cmsghdr>().read_unaligned() };
            if header.cmsg_level != level {
                return None;
            }
            let len = header.cmsg_len as usize;
            let data = bytes.get(size_of::<libc::cmsghdr>()..len)?;
            // len is bounded by the control buffer, including the last
            // record's mandatory Linux alignment padding.
            bytes = bytes.get(len.next_multiple_of(size_of::<usize>())..)?;
            match header.cmsg_type {
                t if t == kind && address.is_none() && data.len() == size => {
                    let mut storage = SockAddrStorage::zeroed();
                    // SAFETY: The checked sockaddr fits the initialized storage
                    // and the source slice is separate from the destination.
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            data.as_ptr(),
                            (&raw mut storage).cast(),
                            size,
                        )
                    };
                    address = Some(storage);
                }
                libc::IP_TOS if !listener.is_ipv6() && dscp.is_none() => {
                    let [tos] = data else { return None };
                    dscp = Some(tos >> 2);
                }
                libc::IPV6_TCLASS if listener.is_ipv6() && dscp.is_none() => {
                    let class = libc::c_int::from_ne_bytes(data.try_into().ok()?);
                    dscp = Some(u8::try_from(class).ok()? >> 2);
                }
                _ => return None,
            }
        }
        let endpoint = |mut storage: SockAddrStorage| {
            // SAFETY: The initialized storage has the platform sockaddr_storage
            // layout. Check the family before constructing a typed address.
            let actual = unsafe { storage.view_as::<libc::sockaddr_storage>() }.ss_family;
            if actual != family as libc::sa_family_t {
                return None;
            }
            // SAFETY: Both lengths and the family were verified above. The
            // entire storage was initialized before the kernel wrote to it.
            let addr = unsafe { SockAddr::new(storage, size as _) }.as_socket()?;
            if addr.port() == 0
                || addr.ip().is_unspecified()
                || addr.ip().is_multicast()
                || (addr.ip() == listener.ip() && addr.port() == listener.port())
                || match addr.ip() {
                    IpAddr::V4(ip) => ip.is_broadcast(),
                    IpAddr::V6(ip) => ip.to_ipv4_mapped().is_some(),
                }
            {
                return None;
            }
            Some(addr)
        };
        let src = endpoint(client)?;
        let dst = endpoint(address?)?;
        Some(UdpPacket {
            src,
            dst,
            dscp,
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun::{FlowKey, Reply, parse_udp};

    struct Message {
        listener: SocketAddr,
        client: SocketAddr,
        target: SocketAddr,
        header: libc::cmsghdr,
        msg: libc::msghdr,
    }

    impl Message {
        fn new(ipv6: bool) -> Self {
            let (listener, client, target, level, kind, size) = if ipv6 {
                (
                    "[::1]:48000",
                    "[2001:db8::1]:32768",
                    "[2001:db8::2]:53",
                    libc::SOL_IPV6,
                    libc::IPV6_ORIGDSTADDR,
                    size_of::<libc::sockaddr_in6>(),
                )
            } else {
                (
                    "127.0.0.1:48000",
                    "192.0.2.10:32768",
                    "203.0.113.2:53",
                    libc::SOL_IP,
                    libc::IP_ORIGDSTADDR,
                    size_of::<libc::sockaddr_in>(),
                )
            };
            // SAFETY: All integer and pointer fields accept zero. The parser
            // never follows msghdr pointers, so no real socket is required.
            let (mut header, mut msg): (libc::cmsghdr, libc::msghdr) =
                unsafe { std::mem::zeroed() };
            let len = size_of::<libc::cmsghdr>() + size;
            header.cmsg_len = len as _;
            header.cmsg_level = level;
            header.cmsg_type = kind;
            msg.msg_controllen = len.next_multiple_of(size_of::<usize>()) as _;
            msg.msg_namelen = size as _;
            Self {
                listener: listener.parse().expect("listener"),
                client: client.parse().expect("client"),
                target: target.parse().expect("target"),
                header,
                msg,
            }
        }

        fn parse<'a>(&self, payload: &'a [u8]) -> Option<UdpPacket<'a>> {
            let mut control = Control([0; 128]);
            let target = SockAddr::from(self.target);
            // SAFETY: The initialized header and real socket address together
            // fit in the control buffer regardless of the mutated lengths.
            unsafe {
                control
                    .0
                    .as_mut_ptr()
                    .cast::<libc::cmsghdr>()
                    .write_unaligned(self.header);
                std::ptr::copy_nonoverlapping(
                    target.as_ptr().cast(),
                    control.0[size_of::<libc::cmsghdr>()..].as_mut_ptr(),
                    target.len() as usize,
                );
            }
            control.parse(
                self.listener,
                SockAddr::from(self.client).as_storage(),
                &self.msg,
                payload,
            )
        }
    }

    #[test]
    fn preserves_client_and_low_or_colliding_target_ports() {
        for ipv6 in [false, true] {
            let mut message = Message::new(ipv6);
            for port in [53, 123, message.listener.port()] {
                message.target.set_port(port);
                let packet = message.parse(&[]).expect("empty datagram");
                assert_eq!(packet.src, message.client);
                assert_eq!(packet.dst, message.target);
                assert!(packet.payload.is_empty());
                let reply = Reply {
                    key: FlowKey {
                        client: packet.src,
                        target: packet.dst,
                    },
                    payload: b"reply".to_vec(),
                };
                let mut buffer = [0xaa; 64];
                let udp = parse_udp(reply.encode(&mut buffer).expect("packet")).expect("reply");
                assert_eq!((udp.src, udp.dst), (message.target, message.client));
                let route = raw_destination(packet.src)
                    .as_socket()
                    .expect("raw destination");
                assert_eq!(route.ip(), message.client.ip());
                assert_eq!(route.port(), 0);
            }
        }
    }

    #[test]
    fn rejects_truncation_missing_duplicate_and_malformed_control() {
        for ipv6 in [false, true] {
            let mutations: &[fn(&mut Message)] = &[
                |m: &mut Message| m.msg.msg_flags = libc::MSG_TRUNC,
                |m: &mut Message| m.msg.msg_flags = libc::MSG_CTRUNC,
                |m: &mut Message| m.msg.msg_controllen = 0,
                |m: &mut Message| m.msg.msg_controllen -= 1,
                |m: &mut Message| m.msg.msg_controllen *= 2,
                |m: &mut Message| m.msg.msg_namelen -= 1,
                |m: &mut Message| m.msg.msg_namelen += 1,
                |m: &mut Message| m.header.cmsg_len = 0,
                |m: &mut Message| m.header.cmsg_len -= 1,
                |m: &mut Message| m.header.cmsg_len = !0,
                |m: &mut Message| m.header.cmsg_level = libc::SOL_SOCKET,
                |m: &mut Message| m.header.cmsg_type = 0,
            ];
            for mutate in mutations {
                let mut message = Message::new(ipv6);
                mutate(&mut message);
                assert!(message.parse(b"query").is_none());
            }
            assert!(Message::new(ipv6).parse(&vec![0; READ_BUFFER]).is_none());
        }
    }

    #[test]
    fn rejects_internal_invalid_and_mismatched_endpoints() {
        for ipv6 in [false, true] {
            let mut m = Message::new(ipv6);
            let other = Message::new(!ipv6);
            m.header = other.header;
            assert!(m.parse(b"query").is_none());
            let invalid = if ipv6 {
                [
                    "[::]:53",
                    "[ff02::1]:123",
                    "[::ffff:192.0.2.1]:53",
                    "[2001:db8::1]:0",
                ]
            } else {
                [
                    "0.0.0.0:53",
                    "224.0.0.1:123",
                    "255.255.255.255:53",
                    "192.0.2.1:0",
                ]
            };
            for addr in [m.listener, other.target]
                .into_iter()
                .chain(invalid.map(|addr| addr.parse().expect("address")))
            {
                let mut m = Message::new(ipv6);
                m.target = addr;
                assert!(m.parse(b"query").is_none(), "target {addr}");
                let mut m = Message::new(ipv6);
                m.client = addr;
                assert!(m.parse(b"query").is_none(), "client {addr}");
            }
        }
    }
}
