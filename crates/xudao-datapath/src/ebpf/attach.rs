//! TC ingress attach, detach, and startup reconciliation.
//!
//! Attach uses the netlink backend with a fixed clsact ingress parent,
//! priority, and handle. The loader records whether this attempt created the
//! clsact qdisc so cleanup only removes qdiscs it owns. Before attaching, a
//! stale `xudao_classify` filter from a crashed process is removed; a stale
//! qdisc is deleted only when that stale filter was the last one on the
//! interface. A pre-existing qdisc that still holds other filters is left
//! untouched.

use std::ffi::CString;
use std::io;
use std::process::Command;

use aya::Ebpf;
use aya::programs::tc::{
    self, NlOptions, SchedClassifierLinkId, TcAttach, TcAttachType, TcError, TcHandle,
};

use crate::ebpf::error::{EbpfError, attach_error};
use crate::ebpf::loader::{PROGRAM_NAME, program_mut};

/// Fixed filter priority. Lower numbers run first; this priority is reserved
/// for xudao's direct classifier on the configured interfaces.
const TC_PRIORITY: u16 = 0x8000;
/// Fixed filter handle, unique at the configured priority.
const TC_HANDLE: TcHandle = TcHandle::new(0x8000, 0);
const TC_PROGRAM: &str = "tc";

/// One successfully attached interface.
pub(crate) struct Attachment {
    pub(crate) interface: String,
    pub(crate) link_id: SchedClassifierLinkId,
    pub(crate) created_qdisc: bool,
}

/// Attach the loaded classifier to every interface, atomically from the
/// caller's perspective: on any failure all previous attachments are removed
/// and created qdiscs are deleted before the error is returned.
pub(crate) fn attach_all(
    bpf: &mut Ebpf,
    interfaces: &[String],
) -> Result<Vec<Attachment>, EbpfError> {
    let mut attached = Vec::with_capacity(interfaces.len());
    for interface in interfaces {
        if let Err(error) = attach_one(bpf, interface, &mut attached) {
            drop(detach_all(bpf, &mut attached));
            return Err(error);
        }
    }
    Ok(attached)
}

fn attach_one(
    bpf: &mut Ebpf,
    interface: &str,
    attached: &mut Vec<Attachment>,
) -> Result<(), EbpfError> {
    let name = cstring(interface)?;
    let created_qdisc = match tc::qdisc_add_clsact(name.as_c_str()) {
        Ok(()) => true,
        Err(TcError::AlreadyAttached) => false,
        Err(TcError::NetlinkError(error)) if error.raw_os_error() == Some(libc::EEXIST) => false,
        Err(error) => {
            return Err(attach_error(
                interface,
                format!("cannot add the clsact qdisc: {error}"),
            ));
        }
    };

    let program = match program_mut(bpf) {
        Ok(program) => program,
        Err(error) => {
            if created_qdisc {
                drop(delete_clsact(interface));
            }
            return Err(error);
        }
    };

    let options = NlOptions {
        priority: TC_PRIORITY,
        handle: TC_HANDLE,
        classid: None,
    };
    match program.attach(
        name.as_c_str(),
        TcAttach::Netlink {
            parent: TcAttachType::Ingress.into(),
            options,
        },
    ) {
        Ok(link_id) => {
            attached.push(Attachment {
                interface: interface.to_owned(),
                link_id,
                created_qdisc,
            });
            Ok(())
        }
        Err(error) => {
            if created_qdisc {
                drop(delete_clsact(interface));
            }
            Err(attach_error(
                interface,
                format!("cannot attach the classifier: {error}"),
            ))
        }
    }
}

/// Detach every recorded link and delete every qdisc this server created.
///
/// Links are detached before their qdisc is deleted. Cleanup continues after
/// the first error so one bad interface cannot leak the others; the first
/// error is returned.
pub(crate) fn detach_all(
    bpf: &mut Ebpf,
    attachments: &mut Vec<Attachment>,
) -> Result<(), EbpfError> {
    if attachments.is_empty() {
        return Ok(());
    }

    let mut first_error = None;
    let mut program = program_mut(bpf).ok();
    for attachment in attachments.drain(..) {
        if let Some(program) = program.as_mut() {
            if let Err(error) = program.detach(attachment.link_id) {
                if first_error.is_none() {
                    first_error = Some(attach_error(
                        &attachment.interface,
                        format!("cannot detach the classifier: {error}"),
                    ));
                }
            }
        }
        if attachment.created_qdisc {
            if let Err(error) = delete_clsact(&attachment.interface) {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }

    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Remove a stale classifier left by a previous xudao process.
///
/// The xudao filter is always removed when present. The clsact qdisc is
/// deleted only if the removed filter was the only remaining filter on both
/// ingress and egress; otherwise a pre-existing qdisc and its filters stay.
/// The exact original owner of an empty qdisc cannot be recovered after a
/// crash, so an empty qdisc is treated as a leftover only when a stale xudao
/// filter was found on it.
pub(crate) fn reconcile(interface: &str) -> Result<(), EbpfError> {
    let name = cstring(interface)?;
    let removed =
        match tc::qdisc_detach_program(name.as_c_str(), TcAttachType::Ingress.into(), PROGRAM_NAME)
        {
            Ok(()) => true,
            Err(TcError::IoError(error)) if error.kind() == io::ErrorKind::NotFound => false,
            Err(TcError::NetlinkError(error)) if is_missing_object(error.raw_os_error()) => false,
            Err(error) => {
                return Err(attach_error(
                    interface,
                    format!("cannot remove a stale xudao classifier: {error}"),
                ));
            }
        };

    if !removed {
        return Ok(());
    }
    if !no_filters_left(interface) || !has_clsact(interface) {
        return Ok(());
    }
    drop(delete_clsact(interface));
    Ok(())
}

fn is_missing_object(code: Option<i32>) -> bool {
    matches!(
        code,
        Some(libc::ENOENT) | Some(libc::ENODEV) | Some(libc::EINVAL)
    )
}

fn no_filters_left(interface: &str) -> bool {
    let Some(ingress) = tc_stdout(&["filter", "show", "dev", interface, "ingress"]) else {
        return false;
    };
    let Some(egress) = tc_stdout(&["filter", "show", "dev", interface, "egress"]) else {
        return false;
    };
    parse_tc_filter_count(&ingress) == 0 && parse_tc_filter_count(&egress) == 0
}

fn has_clsact(interface: &str) -> bool {
    tc_stdout(&["qdisc", "show", "dev", interface])
        .is_some_and(|output| parse_tc_has_clsact(&output))
}

fn tc_stdout(args: &[&str]) -> Option<String> {
    let output = Command::new(TC_PROGRAM)
        .env("LC_ALL", "C")
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn delete_clsact(interface: &str) -> Result<(), EbpfError> {
    let output = Command::new(TC_PROGRAM)
        .env("LC_ALL", "C")
        .args(["qdisc", "del", "dev", interface, "clsact"])
        .output()
        .map_err(|error| attach_error(interface, format!("cannot run tc: {error}")))?;
    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("No such file or directory")
        || stderr.contains("Cannot find device")
        || stderr.contains("No such device")
    {
        return Ok(());
    }
    Err(attach_error(
        interface,
        format!("cannot delete the clsact qdisc: {}", stderr.trim()),
    ))
}

fn cstring(interface: &str) -> Result<CString, EbpfError> {
    CString::new(interface)
        .map_err(|_| attach_error(interface, "interface name contains a NUL byte"))
}

/// Count `tc filter show` entries.
pub(crate) fn parse_tc_filter_count(output: &str) -> usize {
    output
        .lines()
        .filter(|line| line.trim_start().starts_with("filter "))
        .count()
}

/// Whether `tc qdisc show` lists a clsact qdisc.
pub(crate) fn parse_tc_has_clsact(output: &str) -> bool {
    output
        .lines()
        .any(|line| line.split_whitespace().any(|token| token == "clsact"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_output_counts_only_filter_lines() {
        let output = "\
filter parent ffff: protocol all pref 49152 bpf chain 0
filter parent ffff: protocol all pref 49152 bpf chain 0 handle 0x1 \
xudao_classify direct-action not_in_hw id 1337 tag abc
";
        assert_eq!(parse_tc_filter_count(output), 2);
        assert_eq!(parse_tc_filter_count(""), 0);
        assert_eq!(
            parse_tc_filter_count("qdisc clsact ffff: dev eth0 parent ffff:fff1\n"),
            0
        );
    }

    #[test]
    fn qdisc_output_detects_clsact() {
        assert!(parse_tc_has_clsact(
            "qdisc clsact ffff: dev eth0 parent ffff:fff1\n"
        ));
        assert!(!parse_tc_has_clsact(
            "qdisc noqueue 0: dev lo root refcnt 2\n"
        ));
        assert!(!parse_tc_has_clsact(""));
    }

    #[test]
    fn missing_netlink_objects_are_ignored() {
        assert!(is_missing_object(Some(libc::ENOENT)));
        assert!(is_missing_object(Some(libc::ENODEV)));
        assert!(is_missing_object(Some(libc::EINVAL)));
        assert!(!is_missing_object(Some(libc::EPERM)));
        assert!(!is_missing_object(None));
    }

    #[test]
    fn interface_names_with_nul_are_rejected() {
        let error = cstring("bad\0name").expect_err("NUL in interface name");
        assert_eq!(error.code(), "ebpf.attach.interface");
    }
}
