//! Rootless Linux namespaces retained by a host-side TUN supervisor.

use std::env;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::process::Command;

use rustix::process::{Pid, PidfdFlags, pidfd_open};

use super::{Reap, control, monitor, namespace};

const SEED: u8 = b'S';
const JOIN: u8 = b'N';

/// Entry point for `__netns-seed`, before any threads or async runtime start.
/// The helper exits immediately after transferring its four descriptors.
pub fn seed(dns: IpAddr) -> io::Result<()> {
    let ids = namespace::caller()?;
    control::check_stdio()?;
    let socket = control::inherited()?;
    let tun = namespace::setup(ids, dns)?;
    let user = File::open("/proc/self/ns/user")?;
    let mount = File::open("/proc/self/ns/mnt")?;
    let network = File::open("/proc/self/ns/net")?;
    control::send_fds(
        socket.as_fd(),
        SEED,
        &[tun.as_fd(), user.as_fd(), mount.as_fd(), network.as_fd()],
    )
}

/// Create a private environment without moving the supervisor out of the host.
/// Only the supervisor's packet pump should retain the returned TUN.
pub async fn prepare(dns: IpAddr) -> io::Result<(File, Namespaces)> {
    let (uid, _) = namespace::caller()?;
    control::check_stdio()?;
    let (socket, peer) = control::pair()?;
    let mut helper = Command::new(env::current_exe()?);
    helper.args(["__netns-seed", "--dns"]).arg(dns.to_string());
    let mut child = Reap(control::spawn(helper, peer)?);
    let pidfd = monitor(pidfd_open(Pid::from_child(&child.0), PidfdFlags::empty())?)?;
    // One small packet fits in the private socket queue. The seed needs no
    // acknowledgement, so wait for a clean exit before accepting its handoff.
    let _ready = pidfd.readable().await?;
    let status = child.0.wait()?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "namespace seed failed ({status})"
        )));
    }
    let [tun, user, mount, network] = control::receive_fds(socket.as_fd(), SEED)?;
    let namespaces = Namespaces::validate([user, mount, network], uid)?;
    let tun = File::from(tun);
    check_namespace(&tun, libc::TUNGETDEVNETNS, &namespaces.network)?;
    Ok((tun, namespaces))
}

/// The three namespace handles that can be shared with authenticated joiners.
pub struct Namespaces {
    user: File,
    mount: File,
    network: File,
}

impl Namespaces {
    /// Reply to one authenticated join request with a single SOCK_SEQPACKET record.
    pub fn send(&self, socket: BorrowedFd<'_>) -> io::Result<()> {
        control::check_peer(socket)?;
        control::send_fds(
            socket,
            JOIN,
            &[self.user.as_fd(), self.mount.as_fd(), self.network.as_fd()],
        )
    }

    fn validate([user, mount, network]: [OwnedFd; 3], uid: u32) -> io::Result<Self> {
        let user = File::from(user);
        let mount = File::from(mount);
        let network = File::from(network);
        let parent = File::open("/proc/self/ns/user")?;
        let nsfs = parent.metadata()?.dev();
        for (file, kind) in [
            (&user, libc::CLONE_NEWUSER),
            (&mount, libc::CLONE_NEWNS),
            (&network, libc::CLONE_NEWNET),
        ] {
            if file.metadata()?.dev() != nsfs
                // SAFETY: NS_GET_NSTYPE takes no argument on an open nsfs file.
                || unsafe { libc::ioctl(file.as_raw_fd(), libc::NS_GET_NSTYPE) } != kind
            {
                return Err(io::Error::other("unexpected namespace descriptor type"));
            }
        }
        let mut owner: libc::uid_t = 0;
        // SAFETY: The user namespace and writable uid_t live through the ioctl.
        if unsafe { libc::ioctl(user.as_raw_fd(), libc::NS_GET_OWNER_UID, &mut owner) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if owner != uid {
            return Err(io::Error::other("namespace owner UID mismatch"));
        }
        check_namespace(&user, libc::NS_GET_PARENT, &parent)?;
        check_namespace(&mount, libc::NS_GET_USERNS, &user)?;
        check_namespace(&network, libc::NS_GET_USERNS, &user)?;
        Ok(Self {
            user,
            mount,
            network,
        })
    }
}

fn check_namespace(file: &File, request: libc::Ioctl, expected: &File) -> io::Result<()> {
    // SAFETY: NS_GET_PARENT, NS_GET_USERNS and TUNGETDEVNETNS take no pointer
    // argument and return a fresh descriptor on success.
    let fd = unsafe { libc::ioctl(file.as_raw_fd(), request) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The successful ioctl transferred sole ownership of this descriptor.
    let actual = unsafe { File::from_raw_fd(fd) }.metadata()?;
    let expected = expected.metadata()?;
    if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
        return Err(io::Error::other("inconsistent namespace descriptors"));
    }
    Ok(())
}

fn setns(file: &File, kind: libc::c_int) -> io::Result<()> {
    // SAFETY: The single-threaded client holds the validated namespace file open.
    if unsafe { libc::setns(file.as_raw_fd(), kind) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Replace the single-threaded join client with the command. Call before
/// starting a runtime and exit on error, as namespace changes can be partial.
pub fn enter(socket: OwnedFd, command: Vec<OsString>) -> io::Result<()> {
    let (program, args) = command
        .split_first()
        .filter(|(program, _)| !program.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing command"))?;
    let ids = namespace::caller()?;
    control::check_stdio()?;
    control::check_peer(socket.as_fd())?;
    let fds = control::receive_fds(socket.as_fd(), JOIN)?;
    drop(socket);
    let ns = Namespaces::validate(fds, ids.0)?;
    // Pin the inode across setns, even for an execute-only working directory.
    let original_cwd = File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(".")?;
    let cwd = env::current_dir()?;
    control::close_on_exec(3)?;
    namespace::no_new_privs()?;
    setns(&ns.user, libc::CLONE_NEWUSER)?;
    // Read cap_last_cap from the original procfs. Dropping the bounding set
    // leaves the effective capabilities needed for the remaining setns calls.
    let joined = namespace::drop_bounding_set()
        .and_then(|()| setns(&ns.mount, libc::CLONE_NEWNS))
        .and_then(|()| setns(&ns.network, libc::CLONE_NEWNET));
    drop(ns);
    // Joining a user namespace grants capabilities even to a nonzero UID.
    // Relinquish them on partial joins too, before returning any error.
    namespace::clear_capabilities()?;
    joined?;
    if namespace::caller()? != ids {
        return Err(io::Error::other(
            "namespace changed the caller's UID or GID",
        ));
    }
    // Resolve inside the joined mount tree, never fchdir back into a covered
    // host directory. A bind mount can give the same path a different meaning.
    env::set_current_dir(cwd).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("cannot restore working directory in the joined namespace: {err}"),
        )
    })?;
    let expected = original_cwd.metadata()?;
    let actual = fs::metadata(".")?;
    if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
        return Err(io::Error::other(
            "working directory changed or is covered in the joined namespace",
        ));
    }
    drop(original_cwd);
    Err(Command::new(program).args(args).exec())
}

#[cfg(test)]
mod tests {
    use rustix::io::{FdFlags, fcntl_getfd};

    use super::*;

    #[test]
    fn join_reply_preserves_namespace_order_and_sets_cloexec() -> io::Result<()> {
        let ns = Namespaces {
            user: File::open("/proc/self/ns/user")?,
            mount: File::open("/proc/self/ns/mnt")?,
            network: File::open("/proc/self/ns/net")?,
        };
        let (client, server) = control::pair()?;
        ns.send(server.as_fd())?;
        let [user, mount, network] = control::receive_fds(client.as_fd(), JOIN)?;
        for (fd, original) in [(user, ns.user), (mount, ns.mount), (network, ns.network)] {
            assert!(fcntl_getfd(&fd)?.contains(FdFlags::CLOEXEC));
            assert_eq!(File::from(fd).metadata()?.ino(), original.metadata()?.ino());
        }
        Ok(())
    }

    #[test]
    fn join_rejects_wrong_tags_and_descriptor_counts() -> io::Result<()> {
        let (client, server) = control::pair()?;
        let file = File::open("/dev/null")?;
        for (tag, count) in [(SEED, 3), (JOIN, 2), (JOIN, 4)] {
            control::send_fds(server.as_fd(), tag, &[file.as_fd(); 4][..count])?;
            assert!(control::receive_fds::<3>(client.as_fd(), JOIN).is_err());
        }
        Ok(())
    }
}
