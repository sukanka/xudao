//! Namespace-local TCX ingress for transparent UDP, independent of the rule plan.

use std::io;
use std::os::fd::BorrowedFd;

use socket2::{Protocol, Type};

use super::{EbpfError, loader, socket::SocketLink};

#[must_use = "dropping the link detaches UDP socket assignment"]
pub(crate) struct UdpSocketLink(SocketLink);

impl UdpSocketLink {
    pub(crate) fn attach(
        v4: BorrowedFd<'_>,
        v6: Option<BorrowedFd<'_>>,
    ) -> Result<Self, EbpfError> {
        SocketLink::attach(&loader::UDP, Some(v4), v6, |socket, _| {
            Ok(socket.r#type()? == Type::DGRAM
                && socket.protocol()? == Some(Protocol::UDP)
                && matches!(socket.peer_addr(), Err(e) if e.kind() == io::ErrorKind::NotConnected))
        })
        .map(Self)
    }

    pub(crate) fn check(&self) -> Result<(), EbpfError> {
        self.0.check()
    }
}
