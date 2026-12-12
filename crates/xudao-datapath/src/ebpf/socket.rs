//! Shared loopback TCX attachment, listener validation and ownership checks.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::ptr;

use aya::maps::SockMap;
use aya::programs::{
    LinkOrder, MultiProgLink, SchedClassifier, TcAttach, TcAttachType, tc::SchedClassifierLink,
};
use aya_obj::generated::{bpf_attach_type, bpf_attr, bpf_cmd, bpf_link_info, bpf_link_type};
use socket2::{Domain, SockRef, Socket, Type};

use super::error::{EbpfError, abi_mismatch, attach_error, map_update};
use super::{interfaces, loader, probe};

const LOOPBACK: &str = "lo";

/// The TCX fd owns the attachment, which keeps the program and sockmap live.
/// The caller owns the sockets and stops capture before dropping the link.
pub(super) struct SocketLink {
    link: SchedClassifierLink,
    program_id: u32,
    netns: u64,
}

impl SocketLink {
    pub(super) fn attach(
        abi: &loader::SocketAbi,
        v4: Option<BorrowedFd<'_>>,
        v6: Option<BorrowedFd<'_>>,
        validate: impl Fn(&Socket, SocketAddr) -> io::Result<bool>,
    ) -> Result<Self, EbpfError> {
        probe::kernel_supported()?;
        probe::btf_available()?;
        probe::capabilities_available()?;
        let (netns, ifindex) = loopback()?;
        let listeners = [
            (v4, IpAddr::V4(Ipv4Addr::LOCALHOST), abi.v4),
            (v6, IpAddr::V6(Ipv6Addr::LOCALHOST), abi.v6),
        ];
        for (fd, address, _) in listeners {
            if let Some(fd) = fd {
                validate_listener(fd, address, netns, &validate).map_err(|error| {
                    map_update(
                        &format!("invalid {address} listener for `{}`", abi.map),
                        error,
                    )
                })?;
            }
        }

        let mut bpf = loader::load_socket(abi)?;
        let map = bpf
            .map_mut(abi.map)
            .ok_or_else(|| abi_mismatch(format!("missing socket map `{}`", abi.map)))?;
        let mut sockets =
            SockMap::try_from(map).map_err(|error| abi_mismatch(error.to_string()))?;
        for (fd, address, slot) in listeners {
            if let Some(fd) = fd {
                sockets.set(slot, &fd, 0).map_err(|error| {
                    map_update(
                        &format!("cannot register {address} listener in `{}`", abi.map),
                        error,
                    )
                })?;
            }
        }

        let program: &mut SchedClassifier = bpf
            .program_mut(abi.program)
            .ok_or_else(|| abi_mismatch(format!("missing classifier `{}`", abi.program)))?
            .try_into()
            .map_err(|_| abi_mismatch(format!("`{}` is not a TC classifier", abi.program)))?;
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
                attach_error(
                    LOOPBACK,
                    format!("cannot attach `{}` at TCX ingress: {error}", abi.program),
                )
            })?;
        let link = program
            .take_link(id)
            .map_err(|error| attach_error(LOOPBACK, format!("cannot own TCX link: {error}")))?;
        let owner = Self {
            link,
            program_id,
            netns,
        };
        owner.check()?;
        Ok(owner)
    }

    #[cfg(test)]
    pub(super) fn detach_for_test(&self) -> io::Result<()> {
        let fd = self.link.fd().map_err(io::Error::other)?;
        // SAFETY: The zeroed UAPI attribute contains only this test's live
        // link fd. Detach it without closing the fd used by the health check.
        let rc = unsafe {
            let mut attr: bpf_attr = std::mem::zeroed();
            attr.link_detach.link_fd = fd.as_raw_fd() as u32;
            libc::syscall(
                libc::SYS_bpf,
                bpf_cmd::BPF_LINK_DETACH as u32,
                &attr,
                size_of::<bpf_attr>(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn check(&self) -> Result<(), EbpfError> {
        let (netns, ifindex) = loopback()?;
        let fd = self
            .link
            .fd()
            .map_err(|error| attach_error(LOOPBACK, error.to_string()))?;
        let info = link_info(fd)
            .map_err(|error| attach_error(LOOPBACK, format!("cannot inspect TCX link: {error}")))?;
        if netns != self.netns
            || info.type_ != bpf_link_type::BPF_LINK_TYPE_TCX as u32
            || info.prog_id != self.program_id
        {
            return Err(attach_error(LOOPBACK, "TCX namespace or program changed"));
        }
        // SAFETY: The kernel reported BPF_LINK_TYPE_TCX, selecting this union member.
        let tcx = unsafe { info.__bindgen_anon_1.tcx };
        if tcx.ifindex != ifindex || tcx.attach_type != bpf_attach_type::BPF_TCX_INGRESS as u32 {
            return Err(attach_error(LOOPBACK, "TCX ingress link lost"));
        }
        Ok(())
    }
}

fn validate_listener(
    fd: BorrowedFd<'_>,
    address: IpAddr,
    netns: u64,
    validate: &impl Fn(&Socket, SocketAddr) -> io::Result<bool>,
) -> io::Result<()> {
    let socket = SockRef::from(&fd);
    let bound = socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "expected an IP socket"))?;
    if bound.port() == 0
        || bound != SocketAddr::new(address, bound.port())
        || !validate(&socket, bound)?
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
            "expected a private transparent listener bound to this namespace's loopback",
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
