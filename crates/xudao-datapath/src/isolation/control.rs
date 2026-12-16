//! Tagged SOCK_SEQPACKET handoffs. Only the hidden helpers inherit fd 3.

use std::fs::File;
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};

use rustix::io::Errno;
use rustix::net::{
    self, AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType, sockopt,
};
use rustix::process;

const CONTROL: RawFd = 3;
const TUN: u8 = b'T';
// The largest packet is the seed's TUN, user, mount and network descriptors.
const RIGHTS_SPACE: usize = rustix::cmsg_space!(ScmRights(4));
const READY: &[u8] = b"R";

pub(super) fn check_stdio() -> io::Result<()> {
    for fd in [
        io::stdin().as_fd(),
        io::stdout().as_fd(),
        io::stderr().as_fd(),
    ] {
        match sockopt::socket_type(fd) {
            Err(Errno::NOTSOCK) => (),
            Err(error) => return Err(error.into()),
            Ok(_) => return Err(io::Error::other("socket-backed stdio is not allowed")),
        }
    }
    Ok(())
}

pub(super) fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let (socket, peer) = net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    rustix::io::ioctl_fionbio(&socket, true)?;
    Ok((socket, peer))
}

pub(super) fn close_on_exec(first: u32) -> io::Result<()> {
    // SAFETY: Scalar arguments only. CLOEXEC preserves Rust's exec error pipe
    // until a successful exec and never closes a live Rust-owned descriptor.
    if unsafe {
        libc::syscall(
            libc::SYS_close_range,
            first,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn spawn(mut command: Command, peer: OwnedFd) -> io::Result<Child> {
    // SAFETY: Only async-signal-safe descriptor operations and direct Linux
    // syscalls run between fork and exec. The closure owns the socket endpoint.
    unsafe {
        command.pre_exec(move || {
            let fd = peer.as_raw_fd();
            let result = if fd == CONTROL {
                libc::fcntl(fd, libc::F_SETFD, 0)
            } else {
                libc::dup2(fd, CONTROL)
            };
            if result < 0 {
                return Err(io::Error::last_os_error());
            }
            close_on_exec(CONTROL as u32 + 1)?;
            super::namespace::no_new_privs()
        });
    }
    command.spawn()
}

pub(super) fn inherited() -> io::Result<OwnedFd> {
    // The original inherited number might not exist on direct invocation of
    // the hidden CLI. Take ownership only of a successful duplicate.
    close_on_exec(CONTROL as u32)?;
    // SAFETY: F_DUPFD_CLOEXEC accepts a raw integer and returns EBADF if closed.
    let fd = unsafe { libc::fcntl(CONTROL, libc::F_DUPFD_CLOEXEC, CONTROL + 1) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fcntl returned a fresh descriptor exclusively owned here.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };

    if Some(check_peer(socket.as_fd())?) != process::getppid() {
        return Err(io::Error::other("invalid isolation helper parent"));
    }
    Ok(socket)
}

pub(super) fn check_peer(socket: BorrowedFd<'_>) -> io::Result<process::Pid> {
    if sockopt::socket_domain(socket)? != AddressFamily::UNIX
        || sockopt::socket_type(socket)? != SocketType::SEQPACKET
    {
        return Err(io::Error::other("invalid isolation control socket"));
    }
    let peer = sockopt::socket_peercred(socket)?;
    if peer.uid != process::getuid() {
        return Err(io::Error::other("isolation peer UID mismatch"));
    }
    Ok(peer.pid)
}

pub(super) fn send_tun(socket: &OwnedFd, tun: File) -> io::Result<()> {
    // Drop the helper's copy before waiting for the supervisor.
    send_fds(socket.as_fd(), TUN, &[tun.as_fd()])
}

pub(super) fn receive_tun(socket: &OwnedFd) -> io::Result<File> {
    let [tun] = receive_fds(socket.as_fd(), TUN)?;
    Ok(tun.into())
}

pub(super) fn send_fds(socket: BorrowedFd<'_>, tag: u8, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); RIGHTS_SPACE];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(fds))
        || net::sendmsg(
            socket,
            &[IoSlice::new(&[tag])],
            &mut control,
            SendFlags::NOSIGNAL,
        )? != 1
    {
        return Err(io::Error::other("failed to transfer isolation descriptors"));
    }
    Ok(())
}

pub(super) fn receive_fds<const N: usize>(
    socket: BorrowedFd<'_>,
    tag: u8,
) -> io::Result<[OwnedFd; N]> {
    let mut data = [0];
    let mut space = [MaybeUninit::uninit(); RIGHTS_SPACE];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let message = net::recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut data)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    if message.bytes == 0 {
        return Err(io::Error::other(
            "isolation peer closed before descriptor handoff",
        ));
    }
    if data == [tag]
        && !message
            .flags
            .intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC)
    {
        let mut messages = control.drain();
        if let Some(RecvAncillaryMessage::ScmRights(rights)) = messages.next()
            && messages.next().is_none()
            && let Ok(fds) = rights.collect::<Vec<_>>().try_into()
        {
            return Ok(fds);
        }
    }
    Err(io::Error::other("invalid isolation descriptor handoff"))
}

pub(super) fn ready(socket: &OwnedFd) -> io::Result<()> {
    if net::send(socket, READY, SendFlags::NOSIGNAL)? != READY.len() {
        return Err(io::Error::other("failed to acknowledge isolated TUN"));
    }
    Ok(())
}

pub(super) fn wait_ready(socket: &OwnedFd) -> io::Result<()> {
    let mut data = [0; 2];
    let (_, len) = net::recv(socket, &mut data, RecvFlags::empty())?;
    if data.get(..len) != Some(READY) {
        return Err(io::Error::other(
            "isolation supervisor did not acknowledge readiness",
        ));
    }
    Ok(())
}
