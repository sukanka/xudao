use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use tokio::net::TcpListener;

use super::{Listeners, bind_tcp, bind_udp, udp};

const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

impl Listeners {
    pub(super) fn with_loopbacks(mut self, mark: Option<u32>) -> io::Result<Self> {
        let ipv4 = self.cover_loopback(V4, mark)?;
        let ipv6 = self.cover_loopback(V6, mark)?;
        // Encode the union for the datapath, not a new address to bind.
        let target = match (ipv4, ipv6) {
            (true, true) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            (true, false) => V4,
            (false, true) => V6,
            (false, false) => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "no loopback family available for DNS capture",
                ));
            }
        };
        self.capture = SocketAddr::new(target, self.listen.port());
        self.ipv6_only = (!ipv4, !ipv4);
        tracing::info!(
            listen = %self.listen,
            bound_for_ipv4 = ipv4,
            bound_for_ipv6 = ipv6,
            "DNS TCP and UDP sockets bound; datapath checks loopback reachability"
        );
        Ok(self)
    }

    fn cover_loopback(&mut self, ip: IpAddr, mark: Option<u32>) -> io::Result<bool> {
        let address = SocketAddr::new(ip, self.listen.port());
        let (tcp_only_v6, udp_only_v6) = self.ipv6_only;
        // A system setting can change between the primary UDP and TCP binds.
        // Stage both siblings so an unavailable family never leaves half a pair.
        let bind = || -> io::Result<_> {
            let udp = (!covers(self.listen.ip(), udp_only_v6, ip))
                .then(|| bind_udp(address, mark))
                .transpose()?;
            let tcp = (!covers(self.listen.ip(), tcp_only_v6, ip))
                .then(|| bind_tcp(address, mark))
                .transpose()?;
            Ok((udp, tcp))
        };
        let (udp, tcp) = match bind() {
            Ok(sockets) => sockets,
            Err(error) if unavailable(ip, &error) => {
                tracing::warn!(%address, %error, "DNS capture loopback unavailable");
                return Ok(false);
            }
            Err(error) => {
                tracing::error!(%address, %error, "DNS capture loopback bind failed");
                return Err(error);
            }
        };
        if let Some(socket) = udp {
            self.udp.push(Arc::new(udp::Listener::new(socket)?));
        }
        if let Some(socket) = tcp {
            self.tcp.push(TcpListener::from_std(socket)?);
        }
        Ok(true)
    }
}

fn covers(bound: IpAddr, only_v6: bool, loopback: IpAddr) -> bool {
    let bound = bound.to_canonical();
    if loopback.is_ipv4() {
        !only_v6 && (bound == loopback || bound.is_unspecified())
    } else {
        bound == loopback || bound == IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    }
}

fn unavailable(ip: IpAddr, error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
    ) || (ip.is_ipv6() && error.raw_os_error() == Some(libc::EADDRNOTAVAIL))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_is_specific_to_the_redirect_target_and_socket_mode() {
        for (bound, only_v6, v4, v6) in [
            ("0.0.0.0", false, true, false),
            ("127.0.0.1", false, true, false),
            ("127.0.0.2", false, false, false),
            ("::", false, true, true),
            ("::", true, false, true),
            ("::1", false, false, true),
            ("::ffff:127.0.0.1", false, true, false),
            ("::ffff:0.0.0.0", false, true, false),
            ("fe80::1", true, false, false),
        ] {
            let ip = bound.parse().expect("IP address");
            assert_eq!(covers(ip, only_v6, V4), v4, "{bound}, v6-only={only_v6}");
            assert_eq!(covers(ip, only_v6, V6), v6, "{bound}, v6-only={only_v6}");
        }
    }

    #[test]
    fn only_unsupported_families_or_missing_ipv6_loopback_can_be_skipped() {
        for ip in [V4, V6] {
            for errno in [libc::EAFNOSUPPORT, libc::EPROTONOSUPPORT] {
                assert!(unavailable(ip, &io::Error::from_raw_os_error(errno)));
            }
            for errno in [libc::EADDRINUSE, libc::EPERM, libc::EMFILE] {
                assert!(!unavailable(ip, &io::Error::from_raw_os_error(errno)));
            }
            assert_eq!(
                unavailable(ip, &io::Error::from_raw_os_error(libc::EADDRNOTAVAIL)),
                ip == V6
            );
        }
    }
}
