//! Blocking management interface for one unrooted VPN service generation.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc as sync};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use thiserror::Error;
use tokio::runtime::{Builder, Handle};
use tokio::sync::{mpsc, oneshot, watch};
use xudao_common::net::OutboundSockets;
use xudao_config::Config;
use xudao_core::{CoreError, Engine};
use xudao_proxy::Dialer;

use crate::pump::{PacketPump, StatsRequest};
use crate::{
    DnsForwarding, DnsSocketFactory, FdTun, OwnerUidResolver, StopHandle, TcpAdapter, TcpLimits,
    TcpStats, TerminalReason, UdpEngineOptions, UdpLimits, UdpStatsSnapshot, config,
};

const START_TIMEOUT: Duration = Duration::from_secs(10);
const RELOAD_QUEUE_TIMEOUT: Duration = Duration::from_secs(1);
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct ForwarderOptions {
    pub sockets: OutboundSockets,
    pub owner_uid: Option<OwnerUidResolver>,
    pub tcp_limits: TcpLimits,
    pub udp_limits: UdpLimits,
}

impl Default for ForwarderOptions {
    fn default() -> Self {
        Self {
            sockets: OutboundSockets::default(),
            owner_uid: OwnerUidResolver::for_vpn_service(),
            tcp_limits: TcpLimits::default(),
            udp_limits: UdpLimits::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ForwarderStats {
    pub tcp: TcpStats,
    pub udp: UdpStatsSnapshot,
    pub tcp_ingress: u64,
    pub tcp_egress: u64,
    pub oversized_reads: u64,
    pub unhandled_packets: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwarderReport {
    pub terminal: TerminalReason,
    pub stats: ForwarderStats,
}

/// Sanitized ADR 0011 status suitable for the native management boundary.
#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ForwarderError {
    #[error("Invalid VPN argument, packet descriptor mode or flow limits")]
    InvalidArgument = 1,
    #[error("Could not load or validate the private VPN configuration")]
    Config = 2,
    #[error("VPN engine is already running")]
    AlreadyRunning = 3,
    #[error("VPN engine is stopped")]
    NotRunning = 4,
    #[error("Could not attach or poll the VPN packet descriptor")]
    Tun = 5,
    #[error("Could not start the VPN packet engine")]
    Netstack = 6,
    #[error("VPN configuration change requires a restart")]
    RestartRequired = 7,
    #[error("VPN socket protection is unavailable")]
    Protect = 8,
    #[error("VPN worker failed")]
    Internal = 9,
    #[error("VPN configuration requests an unsupported feature")]
    Unsupported = 10,
    #[error("VPN management I/O failed")]
    Io = 11,
    #[error("VPN worker exceeded the shutdown deadline")]
    ShutdownTimeout = 12,
}

impl ForwarderError {
    pub const fn code(self) -> i32 {
        self as i32
    }

    pub(crate) fn from_code(code: i32) -> Self {
        match code {
            1 => Self::InvalidArgument,
            2 => Self::Config,
            3 => Self::AlreadyRunning,
            5 => Self::Tun,
            8 => Self::Protect,
            10 => Self::Unsupported,
            11 => Self::Io,
            _ => Self::Internal,
        }
    }

    fn core(error: CoreError) -> Self {
        match error {
            CoreError::Protect(_) => Self::Protect,
            CoreError::AlreadyRunning => Self::AlreadyRunning,
            CoreError::RestartRequired(_) => Self::RestartRequired,
            CoreError::Unsupported(_) => Self::Unsupported,
            _ => Self::Config,
        }
    }
}

type Outcome = Result<ForwarderReport, ForwarderError>;
pub(crate) struct Ready {
    dns: Option<SocketAddr>,
    #[cfg(feature = "jni")]
    pub(crate) controls: crate::control::Controls,
}

type Startup = sync::Receiver<Ready>;

struct Reload {
    config: Box<Config>,
    same_profile: bool,
    pending: Arc<AtomicBool>,
    reply: sync::SyncSender<Result<(), ForwarderError>>,
}

/// Owns the stop pipe, worker and its embedded core. Management calls may block.
pub struct AndroidForwarder {
    profiles: Option<config::ProfileLoader>,
    active_profile: PathBuf,
    tcp_defaults: TcpLimits,
    tcp_limits: TcpLimits,
    dns: Option<SocketAddr>,
    stats: Option<mpsc::Sender<StatsRequest>>,
    reloads: mpsc::Sender<Reload>,
    stop: Option<StopHandle>,
    worker: Option<JoinHandle<()>>,
    done: sync::Receiver<()>,
    exit: watch::Receiver<Option<Outcome>>,
}

fn apply_global_consent(config: &mut Config, global_nodes: bool) -> Result<(), ForwarderError> {
    if global_nodes {
        // Recheck the exact snapshot that will be published, including expanded providers.
        if !config::pure_proxy_list(config) {
            return Err(ForwarderError::Config);
        }
        config.mode = xudao_config::Mode::Global;
    }
    Ok(())
}

impl AndroidForwarder {
    pub fn start(
        private_dir: &Path,
        path: &Path,
        packet: BorrowedFd<'_>,
        mtu: i32,
        options: ForwarderOptions,
    ) -> Result<Self, ForwarderError> {
        let (mut forwarder, started) = Self::launch(
            private_dir,
            path,
            packet.as_raw_fd(),
            mtu,
            options,
            false,
            None,
        )?;
        forwarder.wait_ready(started)?;
        Ok(forwarder)
    }

    // The JNI owner keeps the handle even if stopping a partial start times out.
    // The caller keeps the original fd open until the synchronous startup reply.
    pub(crate) fn launch(
        private_dir: &Path,
        path: &Path,
        packet: RawFd,
        mtu: i32,
        options: ForwarderOptions,
        global_nodes: bool,
        expected_dns: Option<bool>,
    ) -> Result<(Self, Startup), ForwarderError> {
        let (profiles, mut loaded) = config::ProfileLoader::open(private_dir, path, mtu)
            .map_err(|error| ForwarderError::from_code(error.code()))?;
        // The private file can be replaced after Kotlin configures the interface.
        // Check the snapshot we will run before duplicating its borrowed TUN fd.
        if expected_dns.is_some_and(|expected| expected != loaded.config.dns.enable) {
            return Err(ForwarderError::Config);
        }
        apply_global_consent(&mut loaded.config, global_nodes)?;
        let tcp_defaults = options.tcp_limits;
        let tcp_limits = config::tcp_limits(&loaded.config, tcp_defaults)
            .map_err(|error| ForwarderError::from_code(error.code()))?;
        let engine = Arc::new(
            Engine::new_protected(loaded.config, options.sockets.clone())
                .map_err(ForwarderError::core)?,
        );
        let tcp = TcpAdapter::new(
            mtu as usize,
            tcp_limits,
            engine.clone(),
            options.owner_uid.clone(),
        )
        .map_err(|error| ForwarderError::from_code(error.code()))?;
        options
            .udp_limits
            .validate()
            .map_err(|error| ForwarderError::from_code(error.code()))?;
        let (tun, stop) =
            FdTun::attach_raw(packet).map_err(|error| ForwarderError::from_code(error.code()))?;
        tun.require_nonblocking()
            .map_err(|error| ForwarderError::from_code(error.code()))?;
        let (stats, requests) = mpsc::channel(1);
        let (reloads, changes) = mpsc::channel(1);
        let (ready, started) = sync::sync_channel(1);
        let (finished, done) = sync::sync_channel(1);
        let (completed, exit) = watch::channel(None);
        let work = Worker {
            tun,
            mtu: mtu as usize,
            options,
            tcp,
            engine,
            requests,
            changes,
            ready,
        };
        let worker = thread::Builder::new()
            .name("xudao-vpn".into())
            .spawn(move || {
                let outcome = catch_unwind(AssertUnwindSafe(|| work.run_on_thread()))
                    .unwrap_or(Err(ForwarderError::Internal));
                completed.send_replace(Some(outcome));
                let _ = finished.send(());
            })
            .map_err(|_| ForwarderError::Io)?;
        let forwarder = Self {
            profiles: Some(profiles),
            active_profile: path.to_owned(),
            tcp_defaults,
            tcp_limits,
            dns: None,
            stats: Some(stats),
            reloads,
            stop: Some(stop),
            worker: Some(worker),
            done,
            exit,
        };
        Ok((forwarder, started))
    }

    pub(crate) fn wait_ready(&mut self, started: Startup) -> Result<Ready, ForwarderError> {
        match started.recv_timeout(START_TIMEOUT) {
            Ok(ready) => {
                self.dns = ready.dns;
                Ok(ready)
            }
            Err(error) => {
                let fallback = match error {
                    sync::RecvTimeoutError::Timeout => ForwarderError::Netstack,
                    sync::RecvTimeoutError::Disconnected => ForwarderError::Internal,
                };
                Err(self.stop().err().unwrap_or(fallback))
            }
        }
    }

    /// Actual address shared by both DNS transports while the generation is live.
    pub fn dns_listener(&self) -> Option<SocketAddr> {
        self.dns
            .filter(|_| self.stop.is_some() && self.exit.borrow().is_none())
    }

    /// Receivers can await `changed()` independently of the management executor.
    pub fn termination(&self) -> watch::Receiver<Option<Result<ForwarderReport, ForwarderError>>> {
        self.exit.clone()
    }

    pub fn stats(&self) -> Result<ForwarderStats, ForwarderError> {
        if let Some(outcome) = *self.exit.borrow() {
            return outcome.map(|report| report.stats);
        }
        let (reply, result) = sync::sync_channel(1);
        self.stats
            .as_ref()
            .ok_or(ForwarderError::NotRunning)?
            .try_send(reply)
            .map_err(|error| match error {
                mpsc::error::TrySendError::Closed(_) => ForwarderError::NotRunning,
                mpsc::error::TrySendError::Full(_) => ForwarderError::Io,
            })?;
        result
            .recv_timeout(STOP_TIMEOUT)
            .map_err(|_| ForwarderError::Io)
    }

    pub fn reload(&mut self, path: &Path) -> Result<(), ForwarderError> {
        self.reload_with_consent(path, false)
    }

    pub(crate) fn reload_with_consent(
        &mut self,
        path: &Path,
        global_nodes: bool,
    ) -> Result<(), ForwarderError> {
        if self.exit.borrow().is_some() {
            return Err(ForwarderError::NotRunning);
        }
        let mut loaded = self
            .profiles
            .as_ref()
            .ok_or(ForwarderError::NotRunning)?
            .load(path)
            .map_err(|error| ForwarderError::from_code(error.code()))?;
        apply_global_consent(&mut loaded.config, global_nodes)?;
        let tcp_limits = config::tcp_limits(&loaded.config, self.tcp_defaults)
            .map_err(|error| ForwarderError::from_code(error.code()))?;
        if tcp_limits.max_flows != self.tcp_limits.max_flows {
            // Validate the candidate offline before reporting a restart. An
            // invalid profile must fail with its real error instead of hiding
            // behind the cap change. The ordinary reload path needs no engine.
            Engine::new(loaded.config).map_err(ForwarderError::core)?;
            return Err(ForwarderError::RestartRequired);
        }
        let (reply, result) = sync::sync_channel(1);
        let same_profile = self.active_profile == path;
        let pending = Arc::new(AtomicBool::new(true));
        self.reloads
            .try_send(Reload {
                config: Box::new(loaded.config),
                same_profile,
                pending: pending.clone(),
                reply,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Closed(_) => ForwarderError::NotRunning,
                mpsc::error::TrySendError::Full(_) => ForwarderError::Io,
            })?;
        // A stalled protect callback can starve the reload task and hold up stop.
        // Only one side can take the pending request. Once the worker claims it,
        // wait for its actual result so a reported failure cannot publish later.
        match result.recv_timeout(RELOAD_QUEUE_TIMEOUT) {
            Ok(status) => status?,
            Err(sync::RecvTimeoutError::Disconnected) => return Err(ForwarderError::NotRunning),
            Err(sync::RecvTimeoutError::Timeout) => {
                if pending.swap(false, Ordering::Relaxed) {
                    return Err(ForwarderError::Io);
                }
                result.recv().map_err(|_| ForwarderError::NotRunning)??;
            }
        }
        if !same_profile {
            self.active_profile = path.to_owned();
        }
        Ok(())
    }

    pub fn stop(&mut self) -> Result<ForwarderReport, ForwarderError> {
        drop(self.stop.take());
        // Closing the request queue also wakes the packet thread directly if a
        // synchronous platform callback has stalled the runtime I/O driver.
        drop(self.stats.take());
        drop(self.profiles.take());
        if self.worker.is_some() {
            if let Err(sync::RecvTimeoutError::Timeout) = self.done.recv_timeout(STOP_TIMEOUT) {
                return Err(ForwarderError::ShutdownTimeout);
            }
            if let Some(worker) = self.worker.take() {
                worker.join().map_err(|_| ForwarderError::Internal)?;
            }
        }
        self.exit.borrow().unwrap_or(Err(ForwarderError::Internal))
    }
}

impl Drop for AndroidForwarder {
    fn drop(&mut self) {
        if self.worker.is_some() {
            let _ = self.stop();
        }
    }
}

struct Worker {
    tun: FdTun,
    mtu: usize,
    options: ForwarderOptions,
    tcp: TcpAdapter,
    engine: Arc<Engine>,
    requests: mpsc::Receiver<StatsRequest>,
    changes: mpsc::Receiver<Reload>,
    ready: sync::SyncSender<Ready>,
}

impl Worker {
    fn run_on_thread(self) -> Outcome {
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| ForwarderError::Io)?;
        // Always run bounded runtime shutdown, including after a packet-thread panic.
        let outcome = catch_unwind(AssertUnwindSafe(|| runtime.block_on(self.run())))
            .unwrap_or(Err(ForwarderError::Internal));
        runtime.shutdown_timeout(STOP_TIMEOUT);
        outcome
    }

    async fn run(mut self) -> Outcome {
        let mut server =
            self.engine
                .clone()
                .start_embedded()
                .await
                .map_err(|error| match error {
                    CoreError::Dns { .. } => ForwarderError::Io,
                    other => ForwarderError::core(other),
                })?;
        let dns = server
            .addresses()
            .iter()
            .find(|(name, _)| name == "dns")
            .map(|(_, addr)| *addr);
        if self.engine.config().dns.enable != dns.is_some()
            || dns.is_some_and(|addr| !addr.ip().is_loopback() || addr.port() == 0)
        {
            return Err(ForwarderError::Internal);
        }
        let ready = Ready {
            dns,
            #[cfg(feature = "jni")]
            controls: crate::control::Controls::new(&self.engine),
        };
        let mut udp = UdpEngineOptions::new(self.mtu, "vpn", self.engine, Handle::current());
        udp.owner_uid = self.options.owner_uid;
        udp.limits = self.options.udp_limits;
        if let Some(listener) = dns {
            self.tcp.capture_dns(
                listener,
                Dialer::new(None, None).with_socket_policy(self.options.sockets.clone()),
            );
            udp.dns = Some(DnsForwarding {
                listen: listener,
                factory: Arc::new(ProtectedDns(self.options.sockets)),
            });
        }
        let pump = PacketPump::new(self.tun, self.tcp, udp)?;
        // Keep snapshot preparation and provider I/O off the packet thread.
        let mut changes = self.changes;
        let (serving, server_lost) = oneshot::channel();
        let control = tokio::spawn(async move {
            let _serving = serving;
            while let Some(change) = changes.recv().await {
                if !change.pending.swap(false, Ordering::Relaxed) {
                    continue;
                }
                let result = server
                    .reload_embedded_profile(*change.config, change.same_profile)
                    .map_err(ForwarderError::core);
                let _ = change.reply.try_send(result);
            }
        });
        let _ = self.ready.try_send(ready);
        drop(self.ready);
        let outcome = pump.run(self.requests, server_lost).await;
        control.abort();
        if control.await.is_err_and(|error| error.is_panic()) {
            return Err(ForwarderError::Internal);
        }
        outcome
    }
}

struct ProtectedDns(OutboundSockets);

impl DnsSocketFactory for ProtectedDns {
    fn connect(&self, target: SocketAddr) -> io::Result<UdpSocket> {
        let socket = Socket::new(
            Domain::for_address(target),
            Type::DGRAM,
            Some(Protocol::UDP),
        )?;
        self.0.protect(&socket, None).map_err(io::Error::other)?;
        socket.set_nonblocking(true)?;
        socket.connect(&target.into())?;
        Ok(socket.into())
    }
}
