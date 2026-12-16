//! Rootless, per-command Linux network isolation. The filesystem remains shared
//! apart from resolver mounts, so applications can still use host filesystem IPC.

mod control;
pub mod named;
mod namespace;
mod resolver;
pub mod session;

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus};

use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use tokio::io::{Interest, unix::AsyncFd};
use tokio::signal::unix::{SignalKind, signal};

// Also covers cancellation of run() during setup or while the pump is running.
struct Reap(Child);

impl Drop for Reap {
    fn drop(&mut self) {
        // Child caches wait results and won't signal an already reaped PID.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn monitor(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: OwnedFd keeps the same descriptor open until AsyncFd drops it.
    unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }.map_err(Into::into)
}

/// Launch the single-threaded helper in this executable. `start` must take
/// ownership of the TUN and synchronously prepare the packet pump. Dropping
/// the returned future must release the TUN and any associated workers.
pub async fn run<F, P>(dns: IpAddr, command: Vec<OsString>, start: F) -> io::Result<ExitStatus>
where
    F: FnOnce(File) -> io::Result<P>,
    P: Future<Output = io::Result<()>>,
{
    namespace::caller()?;
    control::check_stdio()?;
    if command.first().is_none_or(|s| s.is_empty()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing command",
        ));
    }

    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let (socket, peer) = control::pair()?;
    let socket = monitor(socket)?;
    let mut helper = Command::new(std::env::current_exe()?);
    helper
        .args(["__exec-child", "--dns"])
        .arg(dns.to_string())
        .arg("--")
        .args(command);
    let mut child = Reap(control::spawn(helper, peer)?);
    let pidfd = monitor(pidfd_open(Pid::from_child(&child.0), PidfdFlags::empty())?)?;

    let supervise = async {
        let tun = socket
            .async_io(Interest::READABLE, control::receive_tun)
            .await?;
        let pump = start(tun)?;
        tokio::select! {
            // Catch an immediately failed pump before releasing the helper.
            biased;
            result = pump => {
                result?;
                Err(io::Error::other("isolated packet pump stopped"))
            }
            status = async {
                control::ready(socket.get_ref())?;
                drop(socket);
                let _ready = pidfd.readable().await?;
                child.0.wait()
            } => status,
        }
    };
    tokio::pin!(supervise);
    loop {
        let sig = tokio::select! {
            result = &mut supervise => return result,
            _ = interrupt.recv() => Signal::INT,
            _ = terminate.recv() => Signal::TERM,
            _ = hangup.recv() => Signal::HUP,
        };
        match pidfd_send_signal(pidfd.get_ref(), sig) {
            Ok(()) | Err(Errno::SRCH) => (),
            Err(error) => return Err(error.into()),
        }
    }
}

/// Entry point for `__exec-child`, called before creating threads or a runtime.
/// On success this process becomes the command, preserving its PID and status.
pub fn child(dns: IpAddr, command: Vec<OsString>) -> io::Result<()> {
    let (program, args) = command
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing command"))?;
    let ids = namespace::caller()?;
    control::check_stdio()?;
    let socket = control::inherited()?;
    let tun = namespace::setup(ids, dns)?;
    control::send_tun(&socket, tun)?;
    control::wait_ready(&socket)?;
    drop(socket);
    Err(Command::new(program).args(args).exec())
}
