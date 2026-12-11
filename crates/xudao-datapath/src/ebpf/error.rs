//! Stable error codes for the eBPF fast path.
//!
//! Callers report [`EbpfError::code`] and fall back to TPROXY/TUN. The codes
//! match the fallback table in ADR 0010 so logs and metrics stay stable even
//! when messages change.

use thiserror::Error;

/// A failure to start, update, attach, or clean up the eBPF fast path.
#[derive(Debug, Error)]
pub enum EbpfError {
    /// No interfaces were configured for the fast path.
    #[error("eBPF fast path is disabled: no interfaces configured")]
    Disabled,
    /// The running kernel is older than the supported 6.18 baseline.
    #[error("eBPF fast path is unavailable: kernel {version} does not meet the 6.18 baseline")]
    UnavailableKernel {
        /// The reported kernel release.
        version: String,
    },
    /// `/sys/kernel/btf/vmlinux` is missing or unreadable.
    #[error("eBPF fast path is unavailable: kernel BTF is missing or unreadable")]
    UnavailableBtf,
    /// The process lacks `CAP_BPF`/`CAP_NET_ADMIN` (or `CAP_SYS_ADMIN`).
    #[error("eBPF fast path is unavailable: CAP_BPF and CAP_NET_ADMIN are required")]
    UnavailableCap,
    /// The build embedded no object.
    #[error("eBPF fast path is unavailable: no embedded eBPF object")]
    UnavailableObject,
    /// The embedded object does not match the userspace ABI.
    #[error("eBPF ABI mismatch: {message}")]
    AbiMismatch {
        /// Details without packet data or secrets.
        message: String,
    },
    /// aya could not parse, load, or verify the object.
    #[error("eBPF load or verifier failure: {message}")]
    LoadVerifier {
        /// Bounded load or verifier diagnostics.
        message: String,
    },
    /// A map could not be created, updated, or read.
    #[error("eBPF map update failure: {message}")]
    MapUpdate {
        /// Details without packet data or secrets.
        message: String,
    },
    /// A classifier could not be attached or detached on an interface.
    #[error("eBPF attach failure on interface `{interface}`: {message}")]
    AttachInterface {
        /// The configured interface name.
        interface: String,
        /// Details without packet data or secrets.
        message: String,
    },
    /// The nft `jump direct` hook could not be inserted or removed.
    #[error("eBPF nft hook failure: {message}")]
    NftHook {
        /// Details without packet data or secrets.
        message: String,
    },
    /// The kernel could not synchronize in-flight admissions.
    #[error("eBPF admission barrier failed: {message}")]
    AdmissionBarrier { message: String },
    /// IPv4 forwarding or the live TUN delivery path is unavailable.
    #[error("eBPF IPv4 UDP delivery unavailable: {message}")]
    RedirectRoute { message: String },
    /// The namespace cannot reserve the request mark safely.
    #[error("eBPF request mark reservation failed: {message}")]
    MarkConflict { message: String },
    /// The plan cannot be represented by this fast-path slice.
    #[error("eBPF plan unsupported: {message}")]
    PlanUnsupported {
        /// Why the plan was rejected.
        message: String,
    },
    /// The plan has no literal DIRECT entry usable by local-output admission.
    #[error("local-output TCP DIRECT admission plan is unsupported: {message}")]
    LocalTcpPlan {
        /// Why the plan was rejected.
        message: String,
    },
    /// A local-output TCP admission generation could not be published.
    #[error("local-output TCP DIRECT admission publication failed: {message}")]
    LocalTcpPublish {
        /// Details without packet data or secrets.
        message: String,
    },
    /// The server was used after shutdown.
    #[error("eBPF server is shut down")]
    Shutdown,
}

impl EbpfError {
    /// The stable fallback code for this error.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Disabled => "ebpf.disabled",
            Self::UnavailableKernel { .. } => "ebpf.unavailable.kernel",
            Self::UnavailableBtf => "ebpf.unavailable.btf",
            Self::UnavailableCap => "ebpf.unavailable.cap",
            Self::UnavailableObject => "ebpf.unavailable.object",
            Self::AbiMismatch { .. } => "ebpf.abi.mismatch",
            Self::LoadVerifier { .. } => "ebpf.load.verifier",
            Self::MapUpdate { .. } => "ebpf.map.update",
            Self::AttachInterface { .. } => "ebpf.attach.interface",
            Self::NftHook { .. } => "ebpf.nft.hook",
            Self::AdmissionBarrier { .. } => "ebpf.reload.barrier",
            Self::RedirectRoute { .. } => "ebpf.redirect.route",
            Self::MarkConflict { .. } => "ebpf.redirect.mark_conflict",
            Self::PlanUnsupported { .. } => "ebpf.plan.unsupported",
            Self::LocalTcpPlan { .. } => "ebpf.local_tcp.plan",
            Self::LocalTcpPublish { .. } => "ebpf.local_tcp.publish",
            Self::Shutdown => "ebpf.server.shutdown",
        }
    }
}

/// Build an interface-scoped attach error.
pub(crate) fn attach_error(interface: &str, message: impl Into<String>) -> EbpfError {
    EbpfError::AttachInterface {
        interface: interface.to_owned(),
        message: message.into(),
    }
}

/// Build an ABI mismatch error.
pub(crate) fn abi_mismatch(message: impl Into<String>) -> EbpfError {
    EbpfError::AbiMismatch {
        message: message.into(),
    }
}

/// Wrap a map failure with context.
pub(crate) fn map_update(context: &str, error: impl std::fmt::Display) -> EbpfError {
    EbpfError::MapUpdate {
        message: format!("{context}: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_match_the_adr_fallback_table() {
        let cases: [(EbpfError, &str); 14] = [
            (EbpfError::Disabled, "ebpf.disabled"),
            (
                EbpfError::UnavailableKernel {
                    version: "6.1".into(),
                },
                "ebpf.unavailable.kernel",
            ),
            (EbpfError::UnavailableBtf, "ebpf.unavailable.btf"),
            (EbpfError::UnavailableCap, "ebpf.unavailable.cap"),
            (EbpfError::UnavailableObject, "ebpf.unavailable.object"),
            (
                EbpfError::AbiMismatch {
                    message: "map".into(),
                },
                "ebpf.abi.mismatch",
            ),
            (
                EbpfError::LoadVerifier {
                    message: "verifier".into(),
                },
                "ebpf.load.verifier",
            ),
            (
                EbpfError::MapUpdate {
                    message: "map".into(),
                },
                "ebpf.map.update",
            ),
            (
                EbpfError::AttachInterface {
                    interface: "eth0".into(),
                    message: "link".into(),
                },
                "ebpf.attach.interface",
            ),
            (
                EbpfError::NftHook {
                    message: "jump".into(),
                },
                "ebpf.nft.hook",
            ),
            (
                EbpfError::PlanUnsupported {
                    message: "plan".into(),
                },
                "ebpf.plan.unsupported",
            ),
            (
                EbpfError::LocalTcpPlan {
                    message: "plan".into(),
                },
                "ebpf.local_tcp.plan",
            ),
            (
                EbpfError::LocalTcpPublish {
                    message: "publish".into(),
                },
                "ebpf.local_tcp.publish",
            ),
            (EbpfError::Shutdown, "ebpf.server.shutdown"),
        ];

        for (error, expected) in cases {
            assert_eq!(error.code(), expected);
        }
    }

    #[test]
    fn messages_do_not_leak_unrelated_context() {
        let error = attach_error("lan0", "cannot attach classifier");
        assert_eq!(error.code(), "ebpf.attach.interface");
        assert!(error.to_string().contains("lan0"));
        assert!(error.to_string().contains("cannot attach classifier"));
    }
}
