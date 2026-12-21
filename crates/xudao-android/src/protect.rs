//! Synchronous adapter for the active service's `VpnService.protect(int)` callback.

use std::os::fd::{AsRawFd, BorrowedFd, RawFd};

use xudao_common::net::ProtectError;
#[cfg(target_os = "android")]
pub use xudao_common::net::android_protector;
pub use xudao_common::net::{AlreadyInstalled, ProtectorSlot, SocketPath};

/// The host JNI fixture needs the same mandatory policy on its own sockets.
#[cfg(all(feature = "jni", target_os = "linux"))]
pub(crate) fn android_protector() -> &'static std::sync::Arc<ProtectorSlot> {
    static SLOT: std::sync::LazyLock<std::sync::Arc<ProtectorSlot>> =
        std::sync::LazyLock::new(Default::default);
    &SLOT
}

/// JNI capability IDs identify xudao-owned socket constructors. All other IDs
/// fail closed, including library transports and future, unknown constructors.
pub fn can_protect_socket(slot: &ProtectorSlot, path: i32) -> bool {
    let path = match path {
        1 => SocketPath::DialerTcp,
        2 => SocketPath::DialerUdp,
        3 => SocketPath::DnsTcp,
        4 => SocketPath::DnsUdp,
        _ => return false,
    };
    slot.can_protect(path)
}

/// Install once per service start. The callback may borrow the integer only for
/// this call. Return `true` only after Android has protected this exact socket.
pub fn install_protect_fd(
    slot: &ProtectorSlot,
    protect_fd: impl Fn(RawFd) -> bool + Send + Sync + 'static,
) -> Result<(), AlreadyInstalled> {
    slot.install(move |socket: BorrowedFd<'_>| {
        protect_fd(socket.as_raw_fd())
            .then_some(())
            .ok_or(ProtectError)
    })
}

#[cfg(all(test, not(target_os = "android")))]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Barrier};

    use xudao_common::net::OutboundSockets;

    use super::*;

    #[test]
    fn callback_errors_and_revocation_leave_descriptor_ownership_with_the_caller() {
        let slot = Arc::new(ProtectorSlot::default());
        let sockets = OutboundSockets::protected(slot.clone());
        let (mut caller, mut peer) = UnixStream::pair().unwrap();
        let fd = caller.as_raw_fd();
        assert_eq!(sockets.protect(&caller, None), Err(ProtectError));
        assert!(!can_protect_socket(&slot, 1));
        install_protect_fd(&slot, move |value| value == fd).unwrap();
        assert!(install_protect_fd(&slot, |_| false).is_err());
        for path in 1..=4 {
            assert!(can_protect_socket(&slot, path));
        }
        for path in [0, 5, -1, i32::MAX] {
            assert!(!can_protect_socket(&slot, path));
        }
        assert!(sockets.permits(SocketPath::DirectDoq));
        assert!(sockets.permits(SocketPath::Hysteria2));
        assert!(sockets.permits(SocketPath::Tuic));
        for path in [SocketPath::SystemLookup, SocketPath::ProviderDownload] {
            assert!(!slot.can_protect(path));
            assert!(!sockets.permits(path));
        }
        assert_eq!(sockets.protect(&caller, None), Ok(()));
        assert_eq!(sockets.protect(&caller, Some(0)), Err(ProtectError));
        slot.revoke();
        slot.revoke();
        assert!(!can_protect_socket(&slot, 2));
        assert!(!sockets.permits(SocketPath::DirectDoq));
        assert!(!sockets.permits(SocketPath::Tuic));
        assert_eq!(sockets.protect(&caller, None), Err(ProtectError));
        install_protect_fd(&slot, |_| false).unwrap();
        assert_eq!(sockets.protect(&caller, None), Err(ProtectError));
        slot.revoke();
        install_protect_fd(&slot, |_| panic!("callback failed")).unwrap();
        assert_eq!(sockets.protect(&caller, None), Err(ProtectError));
        assert_eq!(slot.failures(), 5);
        caller.write_all(b"x").unwrap();
        let mut received = [0];
        peer.read_exact(&mut received).unwrap();
        assert_eq!(received, *b"x");
    }

    #[test]
    fn late_callback_success_cannot_approve_a_socket_after_revoke_and_restart() {
        let slot = Arc::new(ProtectorSlot::default());
        let sockets = OutboundSockets::protected(slot.clone());
        let (caller, _peer) = UnixStream::pair().unwrap();
        let barrier = Arc::new(Barrier::new(2));
        install_protect_fd(&slot, {
            let barrier = barrier.clone();
            move |_| {
                barrier.wait();
                barrier.wait();
                true
            }
        })
        .unwrap();
        std::thread::scope(|scope| {
            let pending = scope.spawn(|| sockets.protect(&caller, None));
            barrier.wait();
            slot.revoke();
            install_protect_fd(&slot, |_| true).unwrap();
            barrier.wait();
            assert_eq!(pending.join().unwrap(), Err(ProtectError));
        });
        assert_eq!(sockets.protect(&caller, None), Ok(()));
    }
}
