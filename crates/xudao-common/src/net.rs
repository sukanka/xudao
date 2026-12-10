//! Socket creation policy shared by the DNS resolver and proxy dialer.

use std::io;
use std::net::IpAddr;
use std::os::fd::{AsFd, BorrowedFd};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use thiserror::Error;

/// I/O failures that indicate a temporary loss of connectivity.
pub fn is_transient_connection_error(kind: io::ErrorKind) -> bool {
    use io::ErrorKind::*;
    matches!(
        kind,
        ConnectionRefused
            | ConnectionReset
            | ConnectionAborted
            | NetworkUnreachable
            | HostUnreachable
            | NetworkDown
            | TimedOut
            | BrokenPipe
    )
}

/// Identify a peer close during a TLS handshake without a protocol error.
pub fn is_tls_handshake_eof(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::UnexpectedEof
        && error.get_ref().is_none_or(|cause| {
            // tokio-rustls attaches this message when EOF leaves the session handshaking.
            cause.to_string() == "tls handshake eof"
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    pub fn matches(self, address: IpAddr) -> bool {
        matches!(
            (self, address),
            (Self::V4, IpAddr::V4(_)) | (Self::V6, IpAddr::V6(_))
        )
    }
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("E_PROTECT: outbound socket protection failed")]
pub struct ProtectError;

/// Called synchronously on a newly created, unbound socket. The caller owns it.
pub trait SocketProtector: Send + Sync {
    fn protect(&self, socket: BorrowedFd<'_>) -> Result<(), ProtectError>;
}

impl<F> SocketProtector for F
where
    F: Fn(BorrowedFd<'_>) -> Result<(), ProtectError> + Send + Sync,
{
    fn protect(&self, socket: BorrowedFd<'_>) -> Result<(), ProtectError> {
        self(socket)
    }
}

/// Each entry identifies the code that opens the socket, including library probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketPath {
    DialerTcp,
    DialerUdp,
    DnsTcp,
    DnsUdp,
    SystemLookup,
    Hysteria2,
    Tuic,
    DirectDoq,
    ProviderDownload,
}

#[derive(Debug, Error)]
#[error("a socket protector is already installed")]
pub struct AlreadyInstalled;

/// One VPN service registration at a time, shared by existing and new dialers.
#[derive(Default)]
pub struct ProtectorSlot {
    callback: RwLock<Option<Arc<dyn SocketProtector>>>,
    failures: AtomicU64,
}

impl ProtectorSlot {
    pub fn install(
        &self,
        callback: impl SocketProtector + 'static,
    ) -> Result<(), AlreadyInstalled> {
        let mut current = self.callback.write().unwrap_or_else(|e| e.into_inner());
        if current.is_some() {
            return Err(AlreadyInstalled);
        }
        *current = Some(Arc::new(callback));
        Ok(())
    }

    pub fn revoke(&self) {
        let old = self
            .callback
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        drop(old);
    }

    /// A snapshot of paths that can attempt protection. Each fd still needs approval.
    pub fn can_protect(&self, path: SocketPath) -> bool {
        matches!(
            path,
            SocketPath::DialerTcp
                | SocketPath::DialerUdp
                | SocketPath::DnsTcp
                | SocketPath::DnsUdp
                | SocketPath::DirectDoq
        ) && self.active()
    }

    fn active(&self) -> bool {
        self.callback.read().is_ok_and(|current| current.is_some())
    }

    pub fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }

    fn protect(&self, socket: BorrowedFd<'_>, mark: Option<u32>) -> Result<(), ProtectError> {
        // SO_MARK would replace the Android routing mark installed by the service.
        let result = match mark {
            Some(_) => Err(ProtectError),
            None => self.request_approval(socket),
        };
        result.inspect_err(|_| {
            self.failures.fetch_add(1, Ordering::Relaxed);
        })
    }

    fn request_approval(&self, socket: BorrowedFd<'_>) -> Result<(), ProtectError> {
        let callback = self
            .callback
            .read()
            .map_err(|_| ProtectError)?
            .clone()
            .ok_or(ProtectError)?;
        catch_unwind(AssertUnwindSafe(|| callback.protect(socket))).map_err(|_| ProtectError)??;
        // Revocation can run while the socket-creation thread is in Java.
        let current = self.callback.read().map_err(|_| ProtectError)?;
        match current.as_ref() {
            Some(active) if Arc::ptr_eq(active, &callback) => Ok(()),
            _ => Err(ProtectError),
        }
    }
}

/// Process-wide service slot. Revoking it also affects previously created resolvers.
#[cfg(target_os = "android")]
pub fn android_protector() -> &'static Arc<ProtectorSlot> {
    static SLOT: std::sync::OnceLock<Arc<ProtectorSlot>> = std::sync::OnceLock::new();
    SLOT.get_or_init(Arc::default)
}

/// Platform policy used at the point where a socket or a library transport opens.
#[derive(Clone)]
#[cfg_attr(not(target_os = "android"), derive(Default))]
pub struct OutboundSockets(Option<Arc<ProtectorSlot>>);

#[cfg(target_os = "android")]
impl Default for OutboundSockets {
    fn default() -> Self {
        Self(Some(Arc::clone(android_protector())))
    }
}

impl OutboundSockets {
    /// Enforce the same policy on a host using a local service registration.
    #[cfg(not(target_os = "android"))]
    pub fn protected(slot: Arc<ProtectorSlot>) -> Self {
        Self(Some(slot))
    }

    /// Whether sockets require approval, even while no service is registered.
    pub fn requires_protection(&self) -> bool {
        self.0.is_some()
    }

    pub fn permits(&self, path: SocketPath) -> bool {
        self.0.as_ref().is_none_or(|slot| slot.can_protect(path))
    }

    /// A third-party resolver or dialer must enforce protection on every socket it opens.
    pub fn check_delegate(
        &self,
        protects_sockets: impl FnOnce() -> bool,
    ) -> Result<(), ProtectError> {
        if let Some(slot) = &self.0
            && !(slot.active() && protects_sockets())
        {
            return Err(ProtectError);
        }
        Ok(())
    }

    pub fn protect(&self, socket: &impl AsFd, mark: Option<u32>) -> Result<(), ProtectError> {
        match &self.0 {
            Some(slot) => slot.protect(socket.as_fd(), mark),
            None => Ok(()),
        }
    }

    pub fn shares_policy(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        }
    }
}
