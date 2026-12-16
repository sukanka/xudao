//! User-owned, named Linux namespace sessions (ADR 0063).

mod registry;

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, IoSliceMut, Read, Write};
use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustix::net::{self, RecvAncillaryBuffer, RecvFlags, ReturnFlags, SendFlags, SocketFlags};
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use tokio::io::{Interest, unix::AsyncFd};
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::JoinSet;
use tokio::time::{self, sleep, timeout};
use xudao_proxy::AcceptBackoff;

use super::{Reap, control, monitor, namespace, session};
use registry::{Registry, Reservation};

const STATUS: u8 = b'S';
const JOIN: u8 = b'J';
const DELETE: u8 = b'D';
const ACK: u8 = b'K';
const MAX_CLIENTS: usize = 32;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(6);
const CLEANUP_GRACE: Duration = Duration::from_millis(500);
const SEED_TIMEOUT: Duration = Duration::from_secs(4);
const CLIENT_TIMEOUT: Duration = Duration::from_secs(1);
const REQUEST_TIMEOUT: Duration = Duration::from_millis(250);
const REGISTRY_CHECK_INTERVAL: Duration = Duration::from_millis(500);

/// Start the hidden `__netns-serve` command synchronously. Its stdout is a
/// private readiness pipe. Leave it untouched during offline preparation and
/// return an error on failure. EOF conveys failure without forwarding logs.
pub fn create(mut server: Command) -> io::Result<()> {
    namespace::caller()?;
    server
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // SAFETY: Only async-signal-safe operations and direct Linux syscalls run
    // here. CLOEXEC preserves Command's internal exec error pipe until exec.
    unsafe {
        server.pre_exec(|| {
            rustix::process::setsid()?;
            libc::umask(0o077);
            control::close_on_exec(3)?;
            namespace::no_new_privs()
        });
    }
    let mut child = server.spawn()?;
    let result = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing readiness pipe"))
        .and_then(confirm);
    if let Err(error) = &result {
        // Slow offline preparation can leave less than SEED_TIMEOUT. Let the
        // supervisor reap its seed and unlink its entries before forcing exit.
        if matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
        ) && let Ok(pidfd) = pidfd_open(Pid::from_child(&child), PidfdFlags::empty())
            && pidfd_send_signal(&pidfd, Signal::TERM).is_ok()
        {
            let _ = wait_readable(&pidfd, CLEANUP_GRACE);
        }
        drop(Reap(child));
    }
    result
}

fn wait_readable(file: &impl AsRawFd, wait: Duration) -> io::Result<()> {
    let mut fd = libc::pollfd {
        fd: file.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let millis = wait.as_millis().min(i32::MAX as u128) as i32;
    // SAFETY: poll receives one initialized pollfd and the descriptor stays open.
    match unsafe { libc::poll(&mut fd, 1, millis) } {
        -1 => Err(io::Error::last_os_error()),
        0 => Err(io::ErrorKind::TimedOut.into()),
        _ => Ok(()),
    }
}

fn confirm(mut pipe: std::process::ChildStdout) -> io::Result<()> {
    wait_readable(&pipe, STARTUP_TIMEOUT)?;
    let mut reply = [0; 16];
    let len = pipe.read(&mut reply)?;
    match &reply[..len] {
        b"READY" => Ok(()),
        b"EXISTS" => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "namespace already exists",
        )),
        b"INVALID" => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid namespace name",
        )),
        b"ISOLATED" => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cannot create a named namespace inside xudao isolation",
        )),
        b"REGISTRY" => Err(io::Error::other(
            "cannot open private namespace registry under XDG_RUNTIME_DIR",
        )),
        b"SETUP" => Err(io::Error::other("failed to start namespace networking")),
        _ => Err(io::Error::other(
            "failed to prepare namespace configuration",
        )),
    }
}

fn startup_pipe() -> io::Result<File> {
    let pipe = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    if !pipe.metadata()?.file_type().is_fifo() {
        return Err(io::Error::other("expected namespace readiness pipe"));
    }
    // SAFETY: Atomically replace stdout with the supervisor's /dev/null stderr.
    // The private CLOEXEC duplicate is the only writer during seed setup.
    if unsafe { libc::dup2(libc::STDERR_FILENO, libc::STDOUT_FILENO) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pipe)
}

/// Serve a prepared offline selection in the host namespaces. `start` must
/// synchronously prepare the pump and transfer sole TUN ownership to its future.
/// Dropping that future must close the TUN, including on cancellation.
pub async fn serve<F, P>(name: &str, dns: IpAddr, start: F) -> io::Result<()>
where
    F: FnOnce(File) -> io::Result<P>,
    P: Future<Output = io::Result<()>>,
{
    let mut pipe = startup_pipe()?;
    // A nested seed would have the wrong parent user namespace for host joins.
    // Only xudao's private /run carries this marker, including for one-shot exec.
    if Path::new("/run/.xudao-isolated").try_exists()? {
        pipe.write_all(b"ISOLATED")?;
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let mut reservation = Registry::open()
        .and_then(|r| r.reserve(name))
        .inspect_err(|e| {
            let _ = pipe.write_all(match e.kind() {
                io::ErrorKind::AlreadyExists => b"EXISTS",
                io::ErrorKind::InvalidInput => b"INVALID",
                _ => b"REGISTRY",
            });
        })?;
    let mut notify = Some(pipe);
    let result = tokio::select! {
        biased;
        _ = interrupt.recv() => None,
        _ = terminate.recv() => None,
        _ = hangup.recv() => None,
        result = async {
            // Give the seed's reaper time to run before create's hard deadline.
            let (tun, namespaces) = timeout(SEED_TIMEOUT, session::prepare(dns)).await??;
            let pump = start(tun)?;
            tokio::select! {
                // Poll once before publication to reject immediately failed pumps.
                biased;
                result = pump => {
                    result?;
                    Err(io::Error::other("named namespace packet pump stopped"))
                }
                peer = async {
                    let listener = reservation.publish()?;
                    if let Some(mut pipe) = notify.take() {
                        pipe.write_all(b"READY")?;
                    }
                    requests(listener, &namespaces, &reservation).await
                } => peer,
            }
        } => Some(result),
    };
    // Both select futures (including the pump) have dropped. Unpublish and
    // release the name before acknowledging deletion or reporting failure.
    drop(reservation);
    if let Some(mut pipe) = notify {
        let _ = pipe.write_all(b"SETUP");
    }
    if let Some(result) = result {
        send(&result?, ACK)?;
    }
    Ok(())
}

fn send(peer: &OwnedFd, tag: u8) -> io::Result<()> {
    if net::send(peer, &[tag], SendFlags::NOSIGNAL)? != 1 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

fn receive(peer: &OwnedFd) -> io::Result<u8> {
    let mut tag = [0];
    let msg = net::recvmsg(
        peer,
        &mut [IoSliceMut::new(&mut tag)],
        &mut RecvAncillaryBuffer::default(),
        RecvFlags::CMSG_CLOEXEC,
    )?;
    if msg.bytes != 1
        || msg
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
    {
        return Err(io::Error::other("invalid namespace control packet"));
    }
    Ok(tag[0])
}

async fn request(peer: OwnedFd) -> io::Result<(u8, OwnedFd)> {
    control::check_peer(peer.as_fd())?;
    let peer = monitor(peer)?;
    let tag = timeout(REQUEST_TIMEOUT, peer.async_io(Interest::READABLE, receive)).await??;
    Ok((tag, peer.into_inner()))
}

async fn accept(listener: &AsyncFd<OwnedFd>) -> io::Result<OwnedFd> {
    let mut backoff = AcceptBackoff::default();
    loop {
        let peer = listener
            .async_io(Interest::READABLE, |fd| {
                Ok(net::accept_with(
                    fd,
                    SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
                )?)
            })
            .await;
        let Err(error) = peer else { return peer };
        match error.raw_os_error() {
            Some(
                libc::EMFILE
                | libc::ENFILE
                | libc::ENOBUFS
                | libc::ENOMEM
                | libc::EINTR
                | libc::ECONNABORTED
                | libc::ECONNRESET
                | libc::EPROTO,
            ) => sleep(backoff.delay(&error)).await,
            _ => return Err(error),
        }
    }
}

async fn requests(
    listener: AsyncFd<OwnedFd>,
    ns: &session::Namespaces,
    reservation: &Reservation,
) -> io::Result<OwnedFd> {
    let mut checks = time::interval_at(
        time::Instant::now() + REGISTRY_CHECK_INTERVAL,
        REGISTRY_CHECK_INTERVAL,
    );
    checks.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
    let mut clients = JoinSet::new();
    // Keep the retry timer alive while existing clients finish and free descriptors.
    let accepting = accept(&listener);
    tokio::pin!(accepting);
    loop {
        tokio::select! {
            biased;
            _ = checks.tick() => reservation.check()?,
            Some(reply) = clients.join_next(), if !clients.is_empty() => {
                if let Ok(Ok((tag, peer))) = reply {
                    // All responses are nonblocking. A disconnected or malformed
                    // client affects only its own request.
                    match tag {
                        STATUS => { let _ = send(&peer, ACK); }
                        JOIN => { let _ = ns.send(peer.as_fd()); }
                        DELETE => return Ok(peer),
                        _ => (),
                    }
                }
            }
            peer = &mut accepting, if clients.len() < MAX_CLIENTS => {
                clients.spawn(request(peer?));
                accepting.set(accept(&listener));
            }
        }
        // A continuously readable accept queue must yield to the packet pump.
        tokio::task::yield_now().await;
    }
}

fn call(registry: &Registry, name: &str, tag: u8) -> io::Result<OwnedFd> {
    let peer = registry.connect(name)?;
    send(&peer, tag)?;
    Ok(peer)
}

fn acknowledge(peer: &OwnedFd, wait: Duration) -> io::Result<()> {
    wait_readable(peer, wait)?;
    if receive(peer)? != ACK {
        return Err(io::Error::other("invalid namespace control reply"));
    }
    Ok(())
}

/// Return the caller's responsive namespace names in lexical order.
pub fn list() -> io::Result<Vec<String>> {
    let registry = Registry::open()?;
    let mut names = Vec::new();
    // Issue probes before waiting. Bound open descriptors and share one wait
    // budget so stalled or fake listeners cannot each delay list by a second.
    let candidates = registry.names()?;
    let batches = candidates.chunks(MAX_CLIENTS);
    let budget = CLIENT_TIMEOUT / (batches.len() as u32).max(1);
    for batch in batches {
        let probes: Vec<_> = batch
            .iter()
            .filter_map(|name| call(&registry, name, STATUS).ok().map(|peer| (name, peer)))
            .collect();
        let deadline = Instant::now() + budget;
        for (name, peer) in probes {
            if acknowledge(&peer, deadline.saturating_duration_since(Instant::now())).is_ok() {
                names.push(name.clone());
            }
        }
    }
    names.sort_unstable();
    Ok(names)
}

/// Wait for the supervisor to close the TUN and release the name.
pub fn delete(name: &str) -> io::Result<()> {
    let peer = call(&Registry::open()?, name, DELETE)?;
    acknowledge(&peer, CLIENT_TIMEOUT)
}

/// Call before starting threads or a runtime. The client becomes the program
/// on success. Exit on failure because entering namespaces can partially succeed.
pub fn join(name: &str, command: Vec<OsString>) -> io::Result<()> {
    let peer = call(&Registry::open()?, name, JOIN)?;
    wait_readable(&peer, CLIENT_TIMEOUT)?;
    session::enter(peer, command)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_rejects_trailing_data_and_descriptors() -> io::Result<()> {
        let (server, client) = control::pair()?;
        net::send(&client, b"DD", SendFlags::NOSIGNAL)?;
        assert!(receive(&server).is_err());
        control::send_fds(client.as_fd(), DELETE, &[File::open("/dev/null")?.as_fd()])?;
        assert!(receive(&server).is_err());
        send(&client, STATUS)?;
        assert_eq!(receive(&server)?, STATUS);
        Ok(())
    }
}
