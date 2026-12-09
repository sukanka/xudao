//! TC ingress attach, detach, and startup reconciliation.
//!
//! Attach uses the netlink backend with a fixed clsact ingress parent,
//! priority, and handle. The loader records whether this attempt created the
//! clsact qdisc so cleanup only removes qdiscs it owns. Before attaching, a
//! stale `xudao_classify` filter is reconciled by its reserved priority and
//! handle. Empty qdiscs from previous processes lack proven ownership.

use std::ffi::CString;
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
        if attachment.created_qdisc && no_filters_left(&attachment.interface) {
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

/// Reconcile filters from a confirmed stale owner, including interfaces
/// omitted from the configuration of its replacement.
pub(crate) fn reconcile_namespace() -> Result<(), EbpfError> {
    let output = Command::new("ip")
        .args(["-j", "link", "show"])
        .output()
        .map_err(|error| attach_error("namespace", error.to_string()))?;
    if !output.status.success() {
        return Err(attach_error(
            "namespace",
            "cannot enumerate ingress devices",
        ));
    }
    let links: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout)
        .map_err(|error| attach_error("namespace", error.to_string()))?;
    for name in links.iter().filter_map(|link| link["ifname"].as_str()) {
        if let Some(filters) = tc_stdout(&["filter", "show", "dev", name, "ingress"])
            && filters
                .lines()
                .any(|line| line.split_whitespace().any(|word| word == PROGRAM_NAME))
        {
            reconcile(name)?;
        }
    }
    Ok(())
}

/// Remove exactly the reserved classifier slot, preserving foreign filters
/// including a similarly named program at a different priority or handle.
pub(crate) fn reconcile(interface: &str) -> Result<(), EbpfError> {
    let json = tc_stdout(&["-j", "filter", "show", "dev", interface, "ingress"])
        .ok_or_else(|| attach_error(interface, "cannot inspect existing ingress filters"))?;
    let filters: Vec<serde_json::Value> =
        serde_json::from_str(&json).map_err(|error| attach_error(interface, error.to_string()))?;
    let owned = filters.iter().any(|filter| {
        let options = &filter["options"];
        let name = options["bpf_name"]
            .as_str()
            .or_else(|| options["name"].as_str());
        filter["kind"] == "bpf"
            && filter["pref"] == TC_PRIORITY
            && filter["chain"] == 0
            && options["handle"] == "0x80000000"
            && name == Some(PROGRAM_NAME)
    });
    if !owned {
        return Ok(());
    }
    let priority = TC_PRIORITY.to_string();
    match tc_stdout(&[
        "filter",
        "del",
        "dev",
        interface,
        "ingress",
        "protocol",
        "all",
        "pref",
        &priority,
        "handle",
        "0x80000000",
        "bpf",
    ]) {
        Some(_) => Ok(()),
        None => Err(attach_error(interface, "cannot remove stale classifier")),
    }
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
    fn interface_names_with_nul_are_rejected() {
        let error = cstring("bad\0name").expect_err("NUL in interface name");
        assert_eq!(error.code(), "ebpf.attach.interface");
    }
}
