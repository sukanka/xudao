//! Read-only route, address, and link change notifications.

use std::io;
use std::os::fd::OwnedFd;

use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{self, AddressFamily, RecvFlags, SocketFlags, SocketType};
use tokio::io::{Interest, unix::AsyncFd};

const MAX_NOTIFICATION_BATCH: usize = 64;
const ROUTE_GROUPS: u32 = (libc::RTMGRP_LINK
    | libc::RTMGRP_IPV4_IFADDR
    | libc::RTMGRP_IPV6_IFADDR
    | libc::RTMGRP_IPV4_ROUTE
    | libc::RTMGRP_IPV6_ROUTE) as u32;

/// A notification socket in the network namespace where it was opened.
pub struct RouteEvents(AsyncFd<OwnedFd>);

impl RouteEvents {
    pub fn subscribe() -> io::Result<Self> {
        let fd = net::socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )?;
        net::bind(&fd, &SocketAddrNetlink::new(0, ROUTE_GROUPS))?;
        // SAFETY: the nonblocking OwnedFd is exclusively owned by AsyncFd after
        // registration and stays open until Tokio deregisters it.
        let fd = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }?;
        Ok(Self(fd))
    }

    /// Wait for a change or an overrun. Both call for a fresh route snapshot.
    pub async fn changed(&self) -> io::Result<()> {
        loop {
            let mut ready = self.0.readable().await?;
            let result = ready.try_io(|fd| {
                for index in 0..MAX_NOTIFICATION_BATCH {
                    match net::recv(fd.get_ref(), &mut [0u8; 1][..], RecvFlags::empty()) {
                        Ok(_) | Err(Errno::NOBUFS) => (),
                        Err(Errno::AGAIN) if index > 0 => break,
                        Err(error) => return Err(error.into()),
                    }
                }
                Ok(())
            });
            if let Ok(result) = result {
                return result;
            }
        }
    }
}
