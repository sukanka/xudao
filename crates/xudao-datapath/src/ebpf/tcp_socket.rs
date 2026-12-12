//! TCX ingress for transparent TCP. The accept tasks retain the listener fds.

use std::ops::RangeInclusive;
use std::os::fd::BorrowedFd;

use socket2::{Protocol, Type};

use super::{EbpfError, error::map_update, loader, socket::SocketLink};
use crate::OUTBOUND_MARK;

#[must_use = "dropping the link detaches TCP socket assignment"]
pub(crate) struct TcpSocketLink(SocketLink);

impl TcpSocketLink {
    pub(crate) fn attach(
        v4: Option<BorrowedFd<'_>>,
        v6: Option<BorrowedFd<'_>>,
    ) -> Result<Self, EbpfError> {
        if v4.is_none() && v6.is_none() {
            return Err(EbpfError::MapUpdate {
                message: "TCP socket assignment requires at least one listener".into(),
            });
        }
        // Both families use the namespace's local port range. A borrowed fd
        // exposes the chosen port but cannot tell us whether bind requested 0.
        let range = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
            .map_err(|error| map_update("cannot read ephemeral TCP port range", error))?;
        let ports = ephemeral_ports(&range).ok_or_else(|| EbpfError::MapUpdate {
            message: "invalid ephemeral TCP port range".into(),
        })?;
        SocketLink::attach(&loader::TCP, v4, v6, |socket, bound| {
            Ok(ports.contains(&bound.port())
                && socket.r#type()? == Type::STREAM
                && socket.protocol()? == Some(Protocol::TCP)
                && socket.is_listener()?
                && socket.mark()? == OUTBOUND_MARK
                && socket.nonblocking()?
                && socket.device()?.is_none()
                && (bound.is_ipv4() || socket.only_v6()?))
        })
        .map(Self)
    }

    pub(crate) fn check(&self) -> Result<(), EbpfError> {
        self.0.check()
    }
}

fn ephemeral_ports(range: &str) -> Option<RangeInclusive<u16>> {
    let mut values = range.split_ascii_whitespace();
    let first = values.next()?.parse().ok()?;
    let last = values.next()?.parse().ok()?;
    (first != 0 && first <= last && values.next().is_none()).then_some(first..=last)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::AsFd;
    use std::time::Duration;

    use socket2::{Domain, Protocol, Socket, Type};
    use xudao_ebpf::abi::tcp_socket::REQUEST_MARK;

    use super::ephemeral_ports;
    use crate::OUTBOUND_MARK;
    use crate::ebpf::{EbpfError, TcpSocketLink, UdpSocketLink};

    const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
    const TIMEOUT: Duration = Duration::from_secs(2);

    #[test]
    fn rejects_empty_registration_before_accessing_the_kernel() {
        assert!(matches!(
            TcpSocketLink::attach(None, None),
            Err(EbpfError::MapUpdate { .. })
        ));
    }

    fn bound_tcp(ip: IpAddr) -> io::Result<Socket> {
        let address = SocketAddr::new(ip, 0);
        let socket = Socket::new(
            Domain::for_address(address),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        if ip.is_ipv6() {
            socket.set_only_v6(true)?;
            socket.set_ip_transparent_v6(true)?;
        } else {
            socket.set_ip_transparent_v4(true)?;
        }
        socket.set_nonblocking(true)?;
        socket.set_mark(OUTBOUND_MARK)?;
        socket.bind(&address.into())?;
        Ok(socket)
    }

    #[test]
    #[ignore = "requires CAP_BPF/CAP_NET_ADMIN and an active lo in a disposable netns"]
    fn rejects_non_private_or_non_listening_fds() -> io::Result<()> {
        let reject = |socket: &Socket| {
            assert!(matches!(
                TcpSocketLink::attach(Some(socket.as_fd()), None),
                Err(EbpfError::MapUpdate { .. })
            ));
        };
        let socket = bound_tcp(V4)?;
        reject(&socket);
        socket.listen(8)?;
        socket.set_nonblocking(false)?;
        reject(&socket);
        socket.set_nonblocking(true)?;
        socket.set_mark(0)?;
        reject(&socket);
        socket.set_mark(OUTBOUND_MARK)?;
        socket.set_reuse_address(true)?;
        reject(&socket);
        socket.set_reuse_address(false)?;
        socket.set_reuse_port(true)?;
        reject(&socket);
        socket.set_reuse_port(false)?;
        socket.set_ip_transparent_v4(false)?;
        reject(&socket);
        socket.set_ip_transparent_v4(true)?;
        socket.bind_device(Some(b"lo"))?;
        reject(&socket);
        for ip in [
            V6,
            Ipv4Addr::UNSPECIFIED.into(),
            Ipv4Addr::new(127, 0, 0, 2).into(),
        ] {
            let socket = bound_tcp(ip)?;
            socket.listen(8)?;
            reject(&socket);
        }
        Ok(())
    }

    fn connect(target: SocketAddr, mark: u32) -> io::Result<Socket> {
        let client = Socket::new(
            Domain::for_address(target),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        client.set_mark(mark)?;
        client.connect_timeout(&target.into(), TIMEOUT)?;
        Ok(client)
    }

    fn check_delivery(ip: IpAddr, listener: &Socket) -> io::Result<()> {
        // Reserve an unused destination without listening on it. No nftables
        // rule is installed, so only TCX can complete this marked handshake.
        let original = bound_tcp(ip)?;
        let target = original.local_addr()?.as_socket().unwrap();
        assert_ne!(Some(target), listener.local_addr()?.as_socket());
        assert!(connect(target, REQUEST_MARK | 4).is_err());
        let mut client = connect(target, REQUEST_MARK)?;
        let (mut accepted, peer) = listener.accept()?;
        assert_eq!(peer.as_socket(), client.local_addr()?.as_socket());
        assert_eq!(accepted.local_addr()?.as_socket(), Some(target));
        assert_eq!(accepted.mark()?, OUTBOUND_MARK);
        accepted.set_read_timeout(Some(TIMEOUT))?;
        client.set_read_timeout(Some(TIMEOUT))?;
        client.write_all(b"ping")?;
        let mut data = [0; 4];
        accepted.read_exact(&mut data)?;
        assert_eq!(&data, b"ping");
        accepted.write_all(b"pong")?;
        client.read_exact(&mut data)?;
        assert_eq!(&data, b"pong");

        // An existing listener for the original tuple must win even when the
        // request mark and packet would otherwise qualify for assignment.
        let existing = bound_tcp(ip)?;
        existing.listen(8)?;
        let client = connect(existing.local_addr()?.as_socket().unwrap(), REQUEST_MARK)?;
        let (_, peer) = existing.accept()?;
        assert_eq!(peer.as_socket(), client.local_addr()?.as_socket());
        assert!(matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        Ok(())
    }

    #[test]
    #[ignore = "requires an embedded generic ELF, CAP_BPF/CAP_NET_ADMIN and an active lo in a disposable netns"]
    fn assigns_only_new_syns_and_coexists_with_udp() -> Result<(), Box<dyn std::error::Error>> {
        let v4 = bound_tcp(V4)?;
        let v6 = bound_tcp(V6)?;
        v4.listen(8)?;
        v6.listen(8)?;
        let udp = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        udp.set_ip_transparent_v4(true)?;
        udp.bind(&SocketAddr::new(V4, 0).into())?;
        let udp_link = UdpSocketLink::attach(udp.as_fd(), None)?;
        for (ipv4, ipv6) in [(true, false), (false, true), (true, true)] {
            let link =
                TcpSocketLink::attach(ipv4.then_some(v4.as_fd()), ipv6.then_some(v6.as_fd()))?;
            link.check()?;
            for (ip, listener, enabled) in [(V4, &v4, ipv4), (V6, &v6, ipv6)] {
                if enabled {
                    check_delivery(ip, listener)?;
                } else {
                    let unused = bound_tcp(ip)?;
                    assert!(
                        connect(unused.local_addr()?.as_socket().unwrap(), REQUEST_MARK).is_err()
                    );
                }
            }
            if ipv4 && ipv6 {
                link.0.detach_for_test()?;
                assert!(matches!(
                    link.check(),
                    Err(EbpfError::AttachInterface { .. })
                ));
            }
            drop(link);
            udp_link.check()?;
        }
        assert!(v4.is_listener()? && v6.is_listener()?);
        let unused = bound_tcp(V4)?;
        assert!(connect(unused.local_addr()?.as_socket().unwrap(), REQUEST_MARK).is_err());
        Ok(())
    }

    #[test]
    fn accepts_only_well_formed_namespace_port_ranges() {
        assert_eq!(ephemeral_ports("32768\t60999\n"), Some(32768..=60999));
        assert_eq!(ephemeral_ports("20000 65535"), Some(20000..=65535));
        for bad in ["", "1", "1 2 3", "0 1", "2 1", "1 65536", "bad 2"] {
            assert_eq!(ephemeral_ports(bad), None);
        }
    }
}
