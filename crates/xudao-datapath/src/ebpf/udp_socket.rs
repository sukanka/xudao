//! Namespace-local TCX ingress for transparent UDP, independent of the rule plan.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::ptr;

use aya::maps::SockMap;
use aya::programs::{
    LinkOrder, MultiProgLink, SchedClassifier, TcAttach, TcAttachType, tc::SchedClassifierLink,
};
use aya_obj::generated::{bpf_attach_type, bpf_attr, bpf_cmd, bpf_link_info, bpf_link_type};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use xudao_ebpf::abi::udp_socket::{MAP_NAME, PROGRAM_NAME, V4, V6};

use super::error::{EbpfError, abi_mismatch, attach_error, map_update};
use super::{embed, interfaces, loader, probe};

const LOOPBACK: &str = "lo";

/// The TCX fd owns the attachment, which keeps the program and sockmap live.
/// The caller owns the UDP sockets and stops capture before dropping the link.
#[must_use = "dropping the link detaches UDP socket assignment"]
pub(crate) struct UdpSocketLink {
    link: SchedClassifierLink,
    program_id: u32,
    netns: u64,
}

impl UdpSocketLink {
    pub(crate) fn attach(
        v4: BorrowedFd<'_>,
        v6: Option<BorrowedFd<'_>>,
    ) -> Result<Self, EbpfError> {
        probe::kernel_supported()?;
        probe::btf_available()?;
        probe::capabilities_available()?;
        let (netns, ifindex) = loopback()?;
        validate_listener(v4, Ipv4Addr::LOCALHOST.into(), netns)
            .map_err(|error| map_update("invalid IPv4 UDP listener", error))?;
        if let Some(fd) = v6 {
            validate_listener(fd, Ipv6Addr::LOCALHOST.into(), netns)
                .map_err(|error| map_update("invalid IPv6 UDP listener", error))?;
        }

        let mut bpf = loader::load_object(embed::object())?;
        let map = bpf
            .map_mut(MAP_NAME)
            .ok_or_else(|| abi_mismatch("missing UDP socket map"))?;
        let mut sockets =
            SockMap::try_from(map).map_err(|error| abi_mismatch(error.to_string()))?;
        sockets
            .set(V4, &v4, 0)
            .map_err(|error| map_update("cannot register IPv4 UDP listener", error))?;
        if let Some(fd) = v6 {
            sockets
                .set(V6, &fd, 0)
                .map_err(|error| map_update("cannot register IPv6 UDP listener", error))?;
        }

        let program: &mut SchedClassifier = bpf
            .program_mut(PROGRAM_NAME)
            .ok_or_else(|| abi_mismatch("missing UDP socket classifier"))?
            .try_into()
            .map_err(|_| abi_mismatch("UDP socket program is not a TC classifier"))?;
        program.load().map_err(loader::classify_program_error)?;
        let program_id = program.info().map_err(loader::classify_program_error)?.id();
        let id = program
            .attach(
                ifindex,
                TcAttach::Tcx {
                    attach_type: TcAttachType::Ingress,
                    order: LinkOrder::last(),
                },
            )
            .map_err(|error| {
                attach_error(LOOPBACK, format!("cannot attach UDP TCX ingress: {error}"))
            })?;
        let link = program
            .take_link(id)
            .map_err(|error| attach_error(LOOPBACK, format!("cannot own UDP TCX link: {error}")))?;
        let owner = Self {
            link,
            program_id,
            netns,
        };
        owner.check()?;
        Ok(owner)
    }

    pub(crate) fn check(&self) -> Result<(), EbpfError> {
        let (netns, ifindex) = loopback()?;
        let fd = self
            .link
            .fd()
            .map_err(|error| attach_error(LOOPBACK, error.to_string()))?;
        let info = link_info(fd).map_err(|error| {
            attach_error(LOOPBACK, format!("cannot inspect UDP TCX link: {error}"))
        })?;
        if netns != self.netns
            || info.type_ != bpf_link_type::BPF_LINK_TYPE_TCX as u32
            || info.prog_id != self.program_id
        {
            return Err(attach_error(
                LOOPBACK,
                "UDP TCX namespace or program changed",
            ));
        }
        // SAFETY: The kernel reported BPF_LINK_TYPE_TCX, selecting this union member.
        let tcx = unsafe { info.__bindgen_anon_1.tcx };
        if tcx.ifindex != ifindex || tcx.attach_type != bpf_attach_type::BPF_TCX_INGRESS as u32 {
            return Err(attach_error(LOOPBACK, "UDP TCX ingress link lost"));
        }
        Ok(())
    }
}

fn validate_listener(fd: BorrowedFd<'_>, address: IpAddr, netns: u64) -> io::Result<()> {
    let socket = SockRef::from(&fd);
    let bound = socket.local_addr()?.as_socket();
    let unconnected =
        matches!(socket.peer_addr(), Err(e) if e.kind() == io::ErrorKind::NotConnected);
    if socket.r#type()? != Type::DGRAM
        || socket.protocol()? != Some(Protocol::UDP)
        || !bound.is_some_and(|local| local.ip() == address && local.port() != 0)
        || !unconnected
        || socket.reuse_address()?
        || socket.reuse_port()?
        || netns_cookie(fd)? != netns
        || !match address {
            IpAddr::V4(_) => socket.ip_transparent_v4()?,
            IpAddr::V6(_) => socket.ip_transparent_v6()?,
        }
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a private transparent UDP socket bound to this namespace's loopback",
        ));
    }
    Ok(())
}

fn loopback() -> Result<(u64, u32), EbpfError> {
    let error = |e: io::Error| attach_error(LOOPBACK, format!("cannot inspect loopback: {e}"));
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).map_err(error)?;
    let flags = interfaces::interface_flags(&socket, LOOPBACK).map_err(error)?;
    let required = (libc::IFF_LOOPBACK | libc::IFF_UP) as u32;
    if flags & required != required {
        return Err(attach_error(
            LOOPBACK,
            "expected an active loopback interface",
        ));
    }
    let index =
        rustix::net::netdevice::name_to_index(&socket, LOOPBACK).map_err(|e| error(e.into()))?;
    Ok((netns_cookie(socket.as_fd()).map_err(error)?, index))
}

fn netns_cookie(fd: BorrowedFd<'_>) -> io::Result<u64> {
    let mut cookie = 0u64;
    let mut len = size_of::<u64>() as libc::socklen_t;
    // SAFETY: SO_NETNS_COOKIE writes a u64 to the supplied output buffer.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NETNS_COOKIE,
            ptr::from_mut(&mut cookie).cast(),
            &mut len,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<u64>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid network namespace cookie",
        ));
    }
    Ok(cookie)
}

// Aya's LinkInfo omits TCX ifindex (zero after detach) and attach type. Query
// our fd only, without fetching descriptors for unrelated ingress programs.
fn link_info(fd: BorrowedFd<'_>) -> io::Result<bpf_link_info> {
    // SAFETY: Both UAPI structs permit zero initialization. The borrowed link
    // and the output buffer remain valid for the synchronous BPF syscall.
    unsafe {
        let mut attr: bpf_attr = std::mem::zeroed();
        let mut info: bpf_link_info = std::mem::zeroed();
        attr.info.bpf_fd = fd.as_raw_fd() as u32;
        attr.info.info_len = size_of::<bpf_link_info>() as u32;
        attr.info.info = ptr::from_mut(&mut info).expose_provenance() as u64;
        if libc::syscall(
            libc::SYS_bpf,
            bpf_cmd::BPF_OBJ_GET_INFO_BY_FD as u32,
            &mut attr,
            size_of::<bpf_attr>(),
        ) < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(info)
    }
}
