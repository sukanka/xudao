//! Interface preflight for the attach set.
//!
//! The configured list must be non-empty, contain unique names, and exclude
//! loopback. Every interface must exist in the calling process's current
//! network namespace and be administratively up before any kernel state is
//! created. The checks run once at startup, never on the packet path.
//!
//! Existence and `IFF_UP` come from `SIOCGIFFLAGS`, which is evaluated in the
//! caller's network namespace. `/sys/class/net` is deliberately not used here:
//! an existing sysfs mount keeps showing the namespace it was mounted in, so a
//! daemon that enters a fresh namespace could mistake a host interface for one
//! it can attach to.

use std::collections::HashSet;
use std::io;
use std::os::fd::AsRawFd;

use socket2::{Domain, Socket, Type};

use crate::ebpf::error::{EbpfError, attach_error};

const IFF_UP: u32 = 0x1;
const MAX_INTERFACE_NAME: usize = 15;

/// Validate the configured interface names and probe each one.
pub(crate) fn validate_and_probe(interfaces: &[String]) -> Result<(), EbpfError> {
    validate_configured(interfaces)?;
    for interface in interfaces {
        probe(interface)?;
    }
    Ok(())
}

/// Validate names without touching the network namespace.
pub(crate) fn validate_configured(interfaces: &[String]) -> Result<(), EbpfError> {
    if interfaces.is_empty() {
        return Err(EbpfError::Disabled);
    }

    let mut seen = HashSet::with_capacity(interfaces.len());
    for interface in interfaces {
        validate_name(interface)?;
        if !seen.insert(interface.as_str()) {
            return Err(attach_error(interface, "duplicate interface"));
        }
    }
    Ok(())
}

fn validate_name(interface: &str) -> Result<(), EbpfError> {
    if interface.is_empty() {
        return Err(attach_error(interface, "interface name is empty"));
    }
    if interface.len() > MAX_INTERFACE_NAME {
        return Err(attach_error(
            interface,
            "interface name exceeds the 15-byte kernel limit",
        ));
    }
    if interface == "lo" {
        return Err(attach_error(
            interface,
            "loopback is not a fast-path interface",
        ));
    }
    if interface == "." || interface == ".." || interface.contains('/') || interface.contains('\0')
    {
        return Err(attach_error(interface, "invalid interface name"));
    }
    if interface
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(attach_error(interface, "invalid interface name"));
    }
    Ok(())
}

fn probe(interface: &str) -> Result<(), EbpfError> {
    match query_interface_flags(interface) {
        Ok(flags) => flags_status(interface, flags),
        Err(error) if error.raw_os_error() == Some(libc::ENODEV) => {
            Err(attach_error(interface, "interface does not exist"))
        }
        Err(error) => Err(attach_error(
            interface,
            format!("cannot query interface state: {error}"),
        )),
    }
}

fn flags_status(interface: &str, flags: u32) -> Result<(), EbpfError> {
    if flags & IFF_UP == 0 {
        return Err(attach_error(interface, "interface is down"));
    }
    Ok(())
}

/// Query `IFF_*` flags for the calling process's current network namespace.
fn query_interface_flags(interface: &str) -> io::Result<u32> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    interface_flags(&socket, interface)
}

pub(super) fn interface_flags(socket: &Socket, interface: &str) -> io::Result<u32> {
    let name = interface.as_bytes();
    if name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name exceeds IFNAMSIZ",
        ));
    }

    // SAFETY: `libc::ifreq` is a C POD structure whose zero bit pattern is a
    // valid empty request. It is filled with a NUL-terminated interface name
    // that fits in `ifr_name`, then passed as a writable pointer to
    // `SIOCGIFFLAGS`, which initializes `ifr_ifru.ifru_flags` on success.
    unsafe {
        let mut request: libc::ifreq = std::mem::zeroed();
        for (slot, byte) in request.ifr_name.iter_mut().zip(name) {
            *slot = *byte as libc::c_char;
        }

        let result = libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS, &mut request);
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(u32::from(request.ifr_ifru.ifru_flags as u16))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn names_must_be_unique_and_non_loopback() {
        assert!(validate_configured(&names(&["lan0", "lan1"])).is_ok());
        assert_eq!(
            validate_configured(&[]).expect_err("empty list").code(),
            "ebpf.disabled"
        );
        assert_eq!(
            validate_configured(&names(&["lan0", "lan0"]))
                .expect_err("duplicate")
                .code(),
            "ebpf.attach.interface"
        );
        assert_eq!(
            validate_configured(&names(&["lo"]))
                .expect_err("loopback")
                .code(),
            "ebpf.attach.interface"
        );
        assert!(validate_configured(&names(&["bad/name"])).is_err());
        assert!(validate_configured(&names(&["bad name"])).is_err());
        assert!(validate_configured(&names(&[""])).is_err());
        assert!(validate_configured(&names(&["abcdefghijklmnop"])).is_err());
    }

    #[test]
    fn administrative_state_requires_iff_up() {
        assert!(flags_status("lan0", 0x1003).is_ok());
        assert!(flags_status("lan0", 0x1002).is_err());
        assert!(flags_status("lan0", 0).is_err());
    }

    #[test]
    fn ioctl_reports_the_current_namespace() {
        let flags = query_interface_flags("lo").expect("loopback flags");
        assert_ne!(flags & IFF_UP, 0);

        let error = query_interface_flags("xudao-missing0").expect_err("missing interface");
        assert_eq!(error.raw_os_error(), Some(libc::ENODEV));
    }

    #[test]
    fn probe_rejects_missing_interfaces() {
        let error = probe("xudao-missing0").expect_err("missing interface");
        assert_eq!(error.code(), "ebpf.attach.interface");
        assert!(error.to_string().contains("does not exist"));
    }
}
