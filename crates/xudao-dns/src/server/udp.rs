use std::io;
use std::net::SocketAddr;
use std::task::{Context, Poll, ready};

use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
pub(super) enum ReplySource {
    V4(std::net::Ipv4Addr),
    V6 {
        address: std::net::Ipv6Addr,
        interface: u32,
    },
}

#[cfg(not(target_os = "linux"))]
pub(super) type ReplySource = ();

pub(super) struct Listener {
    socket: UdpSocket,
    #[cfg(target_os = "linux")]
    packet_info: bool,
}

impl Listener {
    pub(super) fn new(socket: std::net::UdpSocket) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let packet_info = linux::enable_packet_info(&socket)?;
        Ok(Self {
            socket: UdpSocket::from_std(socket)?,
            #[cfg(target_os = "linux")]
            packet_info,
        })
    }

    pub(super) fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr, Option<ReplySource>)>> {
        #[cfg(target_os = "linux")]
        if self.packet_info {
            loop {
                ready!(self.socket.poll_recv_ready(cx))?;
                match self.socket.try_io(tokio::io::Interest::READABLE, || {
                    linux::recv(&self.socket, buffer)
                }) {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    result => return Poll::Ready(result),
                }
            }
        }
        let mut buffer = ReadBuf::new(buffer);
        let peer = ready!(self.socket.poll_recv_from(cx, &mut buffer))?;
        Poll::Ready(Ok((buffer.filled().len(), peer, None)))
    }

    pub(super) async fn reply(
        &self,
        response: &[u8],
        peer: SocketAddr,
        source: Option<ReplySource>,
    ) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        if let Some(source) = source {
            return self
                .socket
                .async_io(tokio::io::Interest::WRITABLE, || {
                    linux::reply(&self.socket, response, peer, source)
                })
                .await;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = source;
        self.socket.send_to(response, peer).await
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{self, IoSlice, IoSliceMut};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::AsRawFd;

    use nix::sys::socket::{
        ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, cmsg_space, recvmsg,
        sendmsg, setsockopt, sockopt,
    };
    use tokio::net::UdpSocket;

    use super::ReplySource;

    pub(super) fn enable_packet_info(socket: &std::net::UdpSocket) -> io::Result<bool> {
        let listen = socket.local_addr()?;
        if !listen.ip().to_canonical().is_unspecified() {
            return Ok(false);
        }
        if listen.is_ipv4() || !socket2::SockRef::from(socket).only_v6()? {
            setsockopt(socket, sockopt::Ipv4PacketInfo, &true)?;
        }
        if listen.is_ipv6() {
            setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true)?;
        }
        Ok(true)
    }

    pub(super) fn recv(
        socket: &UdpSocket,
        buffer: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<ReplySource>)> {
        const SPACE: usize = cmsg_space::<libc::in_pktinfo>() + cmsg_space::<libc::in6_pktinfo>();
        #[repr(C)]
        struct ControlBuffer {
            _align: [libc::cmsghdr; 0],
            bytes: [u8; SPACE],
        }
        let mut control = ControlBuffer {
            _align: [],
            bytes: [0; SPACE],
        };
        let mut data = [IoSliceMut::new(buffer)];
        let datagram = recvmsg::<SockaddrStorage>(
            socket.as_raw_fd(),
            &mut data,
            Some(&mut control.bytes),
            MsgFlags::empty(),
        )?;
        let peer = datagram
            .address
            .and_then(|addr| {
                addr.as_sockaddr_in()
                    .copied()
                    .map(SocketAddr::from)
                    .or_else(|| addr.as_sockaddr_in6().copied().map(SocketAddr::from))
            })
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing UDP peer address")
            })?;
        // For redirected traffic, the source must match the translated
        // destination so conntrack can reverse the NAT on the reply.
        let source = datagram.cmsgs()?.find_map(|cmsg| match cmsg {
            ControlMessageOwned::Ipv4PacketInfo(info) => Some(ReplySource::V4(Ipv4Addr::from(
                info.ipi_spec_dst.s_addr.to_ne_bytes(),
            ))),
            ControlMessageOwned::Ipv6PacketInfo(info) => {
                let address = Ipv6Addr::from(info.ipi6_addr.s6_addr);
                // A global peer has no scope ID to select the interface for
                // a link-local reply source.
                let interface = if address.is_unicast_link_local() {
                    info.ipi6_ifindex
                } else {
                    0
                };
                (!address.is_multicast()).then_some(ReplySource::V6 { address, interface })
            }
            _ => None,
        });
        Ok((datagram.bytes, peer, source))
    }

    pub(super) fn reply(
        socket: &UdpSocket,
        response: &[u8],
        peer: SocketAddr,
        source: ReplySource,
    ) -> io::Result<usize> {
        let data = [IoSlice::new(response)];
        let peer = SockaddrStorage::from(peer);
        let flags = MsgFlags::empty();
        let fd = socket.as_raw_fd();
        let result = match source {
            ReplySource::V4(ip) => {
                let info = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from_ne_bytes(ip.octets()),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                sendmsg(
                    fd,
                    &data,
                    &[ControlMessage::Ipv4PacketInfo(&info)],
                    flags,
                    Some(&peer),
                )
            }
            ReplySource::V6 { address, interface } => {
                let info = libc::in6_pktinfo {
                    ipi6_addr: libc::in6_addr {
                        s6_addr: address.octets(),
                    },
                    ipi6_ifindex: interface,
                };
                sendmsg(
                    fd,
                    &data,
                    &[ControlMessage::Ipv6PacketInfo(&info)],
                    flags,
                    Some(&peer),
                )
            }
        };
        Ok(result?)
    }
}
