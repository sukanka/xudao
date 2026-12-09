//! Startup probes for kernel version, BTF, and capabilities.
//!
//! These run once at startup, never on the packet path. When a probe cannot be
//! evaluated (for example `/proc` is restricted), the loader proceeds and lets
//! the corresponding syscall fail with its own stable error.

use std::fs;

use crate::ebpf::error::EbpfError;

const MIN_KERNEL: (u32, u32) = (6, 18);
const CAP_NET_ADMIN: u32 = 12;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_BPF: u32 = 39;

/// Require Linux 6.18 or newer.
pub(crate) fn kernel_supported() -> Result<(), EbpfError> {
    let release = match fs::read_to_string("/proc/sys/kernel/osrelease") {
        Ok(release) => release,
        Err(_) => {
            return Err(EbpfError::UnavailableKernel {
                version: "unknown".to_owned(),
            });
        }
    };
    let Some(version) = parse_kernel_release(&release) else {
        return Err(EbpfError::UnavailableKernel {
            version: release.trim().to_owned(),
        });
    };
    if version < MIN_KERNEL {
        return Err(EbpfError::UnavailableKernel {
            version: release.trim().to_owned(),
        });
    }
    Ok(())
}

/// Require the kernel BTF file used for CO-RE relocations.
pub(crate) fn btf_available() -> Result<(), EbpfError> {
    match fs::metadata("/sys/kernel/btf/vmlinux") {
        Ok(metadata) if metadata.is_file() => Ok(()),
        _ => Err(EbpfError::UnavailableBtf),
    }
}

/// Require `CAP_BPF` plus `CAP_NET_ADMIN`, or the legacy `CAP_SYS_ADMIN`.
///
/// When `/proc/self/status` cannot be read the probe is skipped; the actual
/// `bpf()`/netlink calls then classify a permission failure as
/// `ebpf.unavailable.cap`.
pub(crate) fn capabilities_available() -> Result<(), EbpfError> {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return Ok(());
    };
    let Some(effective) = parse_cap_eff(&status) else {
        return Ok(());
    };

    let has = |bit: u32| effective & (1u64 << bit) != 0;
    if (has(CAP_BPF) && has(CAP_NET_ADMIN)) || has(CAP_SYS_ADMIN) {
        Ok(())
    } else {
        Err(EbpfError::UnavailableCap)
    }
}

/// Parse the leading `major.minor` components of a kernel release string.
pub(crate) fn parse_kernel_release(release: &str) -> Option<(u32, u32)> {
    let (major, rest) = release.trim().split_once('.')?;
    let major = leading_digits(major)?;
    let minor = leading_digits(rest)?;
    Some((major, minor))
}

fn leading_digits(value: &str) -> Option<u32> {
    let end = value
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(value.len());
    if end == 0 {
        return None;
    }
    value[..end].parse().ok()
}

/// Parse the effective capability mask from `/proc/self/status`.
pub(crate) fn parse_cap_eff(status: &str) -> Option<u64> {
    status.lines().find_map(|line| {
        let value = line.trim_start().strip_prefix("CapEff:")?.trim();
        u64::from_str_radix(value, 16).ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_releases_parse_to_major_and_minor() {
        assert_eq!(parse_kernel_release("6.18.0"), Some((6, 18)));
        assert_eq!(parse_kernel_release("7.3.7-zen1-1-zen\n"), Some((7, 3)));
        assert_eq!(parse_kernel_release("6.18.0-rc1"), Some((6, 18)));
        assert_eq!(parse_kernel_release("6.17.9"), Some((6, 17)));
        assert_eq!(parse_kernel_release("6.18"), Some((6, 18)));
    }

    #[test]
    fn malformed_kernel_releases_are_rejected() {
        assert_eq!(parse_kernel_release(""), None);
        assert_eq!(parse_kernel_release("6"), None);
        assert_eq!(parse_kernel_release("6."), None);
        assert_eq!(parse_kernel_release("linux"), None);
        assert_eq!(parse_kernel_release("x.y"), None);
    }

    #[test]
    fn cap_eff_is_parsed_as_hex() {
        let status = "\
Name:\txudao
Uid:\t0\t0\t0\t0
CapEff:\t000001ffffffffff
";
        let effective = parse_cap_eff(status).expect("effective capabilities");
        assert_ne!(effective & (1u64 << CAP_NET_ADMIN), 0);
        assert_ne!(effective & (1u64 << CAP_BPF), 0);
        assert_ne!(effective & (1u64 << CAP_SYS_ADMIN), 0);

        let restricted = "\
CapEff:\t0000000000000000
";
        let effective = parse_cap_eff(restricted).expect("effective capabilities");
        assert_eq!(effective & (1u64 << CAP_NET_ADMIN), 0);
        assert_eq!(effective & (1u64 << CAP_BPF), 0);
    }

    #[test]
    fn missing_cap_eff_line_is_none() {
        assert_eq!(parse_cap_eff("Name:\txudao\n"), None);
        assert_eq!(parse_cap_eff("CapEff:\tnot-hex\n"), None);
    }
}
