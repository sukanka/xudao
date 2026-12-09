//! eBPF DIRECT fast path for forwarded ingress.
//!
//! This module owns the embedded aya object, the TC classifier links, the
//! versioned maps, the nft `jump direct`, and the record of which interfaces
//! had a clsact qdisc created by this process. It is compiled only with the
//! `ebpf` feature on Linux.
//!
//! # Lifecycle
//!
//! Startup runs in a fixed order:
//!
//! 1. validate and probe the configured interfaces in the current namespace;
//! 2. probe the kernel version, BTF, capabilities, and embedded object;
//! 3. load the object and verify the program and map ABI;
//! 4. install the initial rule generation and write `enabled = 0`;
//! 5. load the classifier once, reconcile stale filters, and attach ingress;
//! 6. insert the nft `jump direct`;
//! 7. write `enabled = 1`.
//!
//! Any failure after attach removes the links and qdiscs created by this
//! attempt; the nft jump is inserted only after every attach succeeds. The
//! existing TPROXY/TUN path is never modified, so an absence of the jump is a
//! complete fallback.
//!
//! # Reload barrier
//!
//! Core performs its userspace snapshot swap between [`EbpfServer::suspend`]
//! and [`EbpfServer::resume`], with [`EbpfServer::install`] in between:
//!
//! ```text
//! server.suspend()?;          // STATE.enabled = 0
//! // swap the userspace EngineState snapshot
//! server.install(&plan)?;     // build + publish the inactive slot, still disabled
//! server.resume()?;           // STATE.enabled = 1
//! ```
//!
//! [`EbpfServer::install`] builds complete new inner maps while the old
//! generation may still be live, then publishes them into the inactive outer
//! slot and writes the new `active_gen` with `enabled = 0`. It never enables
//! the fast path itself. On a failure while enabled it restores the previous
//! generation and enabled state when possible; otherwise it leaves the fast
//! path disabled. [`EbpfServer::update`] is a convenience wrapper for callers
//! that do not need to interleave a userspace swap.
//!
//! # Cleanup
//!
//! [`EbpfServer::shutdown`] is idempotent: it disables the state map, removes
//! the nft jump, detaches every link, deletes only qdiscs this server created,
//! and then closes the aya object. [`Drop`] makes the same best-effort call.
//! A crash can leave only a TC filter/qdisc behind; the next start removes a
//! stale `xudao_classify` filter. An empty clsact qdisc is deleted only when a
//! stale xudao filter was found on it and no other filters remain, so a
//! pre-existing qdisc with other programs is preserved.
//!
//! # Known limitations
//!
//! - Qdisc creation, filter attach, and filter detach use aya's netlink API.
//!   Qdisc deletion and reconciliation inspection use the `tc` utility from
//!   iproute2. If `tc` is unavailable, links are still detached and the leftover
//!   qdisc is inert without filters, but `shutdown` reports the cleanup error.
//! - Ownership of an empty clsact qdisc cannot be proven after a crash. Such a
//!   qdisc is deleted only when a stale xudao filter was found on it; an empty
//!   qdisc with no xudao filter is left in place.
//! - This first slice compiles only the supported IPv4/IPv6 DIRECT prefix
//!   subset. Unsupported, oversized, wrong-family, or duplicate plans are
//!   rejected with `ebpf.plan.unsupported`; they are never truncated.
//! - Only one classifier instance and one fixed filter priority/handle are
//!   supported per interface. A conflicting filter is an attach error, not a
//!   silent replacement.

mod attach;
mod embed;
mod error;
mod interfaces;
mod loader;
mod plan;
mod probe;
mod stats;

pub use error::EbpfError;
pub use stats::FastPathStats;

use aya::Ebpf;
use xudao_common::fast_path::FastPathPlan;
use xudao_ebpf::abi::RULE_SLOTS;

use crate::nft;

use attach::Attachment;

/// One running DIRECT fast path.
pub struct EbpfServer {
    bpf: Option<Ebpf>,
    maps: loader::Maps,
    attachments: Vec<Attachment>,
    jump_inserted: bool,
    active_gen: u32,
    enabled: bool,
    installed_has_direct: bool,
    plan_v4_rules: u32,
    plan_v6_rules: u32,
}

impl EbpfServer {
    /// Load the embedded object and attach the DIRECT classifier.
    ///
    /// `interfaces` must be the configured, non-empty, unique set of
    /// non-loopback interfaces. The initial plan is installed before attach;
    /// a plan without any DIRECT entry is rejected with
    /// `ebpf.plan.unsupported` because attaching it would only add cost.
    pub fn start(interfaces: &[String], initial_plan: &FastPathPlan) -> Result<Self, EbpfError> {
        interfaces::validate_and_probe(interfaces)?;
        probe::kernel_supported()?;
        probe::btf_available()?;
        probe::capabilities_available()?;

        let object = embed::object();
        if object.is_empty() {
            return Err(EbpfError::UnavailableObject);
        }

        let compiled = plan::compile(initial_plan)?;
        if !compiled.has_direct() {
            return Err(EbpfError::PlanUnsupported {
                message: "plan contains no DIRECT entries".to_owned(),
            });
        }
        let plan_v4_rules = compiled.v4_len() as u32;
        let plan_v6_rules = compiled.v6_len() as u32;

        let (mut bpf, mut maps) = loader::load(object)?;
        let v4 = loader::build_inner_v4(&compiled.v4.entries)?;
        let v6 = loader::build_inner_v6(&compiled.v6.entries)?;
        loader::publish(&mut maps, 0, &v4, &v6)?;
        loader::write_state(&mut maps, false, 0)?;
        loader::load_program(&mut bpf)?;

        for interface in interfaces {
            attach::reconcile(interface)?;
        }
        let mut attachments = attach::attach_all(&mut bpf, interfaces)?;

        if let Err(error) = nft::insert_direct_jump() {
            drop(attach::detach_all(&mut bpf, &mut attachments));
            return Err(nft_error(error));
        }
        if let Err(error) = loader::write_state(&mut maps, true, 0) {
            drop(nft::remove_direct_jump());
            drop(attach::detach_all(&mut bpf, &mut attachments));
            return Err(error);
        }

        Ok(Self {
            bpf: Some(bpf),
            maps,
            attachments,
            jump_inserted: true,
            active_gen: 0,
            enabled: true,
            installed_has_direct: true,
            plan_v4_rules,
            plan_v6_rules,
        })
    }

    /// Stop the kernel fast path before a userspace snapshot swap.
    ///
    /// Writes `STATE.enabled = 0` and is idempotent. The nft jump and links
    /// remain in place so the path can be resumed without re-attaching.
    pub fn suspend(&mut self) -> Result<(), EbpfError> {
        self.ensure_running()?;
        if !self.enabled {
            return Ok(());
        }
        loader::write_state(&mut self.maps, false, self.active_gen)?;
        self.enabled = false;
        Ok(())
    }

    /// Build and publish a complete new generation into the inactive slot.
    ///
    /// The new inner maps are fully populated before publication and the state
    /// is left disabled. On failure the previous generation and enabled state
    /// are restored when possible; otherwise the fast path stays disabled.
    pub fn install(&mut self, plan: &FastPathPlan) -> Result<(), EbpfError> {
        self.ensure_running()?;
        let compiled = plan::compile(plan)?;

        // Build while the old generation may still be serving traffic.
        let v4 = loader::build_inner_v4(&compiled.v4.entries)?;
        let v6 = loader::build_inner_v6(&compiled.v6.entries)?;

        let was_enabled = self.enabled;
        if was_enabled {
            loader::write_state(&mut self.maps, false, self.active_gen)?;
            self.enabled = false;
        }

        let previous_gen = self.active_gen;
        let next_gen = (previous_gen + 1) % RULE_SLOTS;
        if let Err(error) = loader::publish(&mut self.maps, next_gen, &v4, &v6) {
            self.restore_state(previous_gen, was_enabled);
            return Err(error);
        }
        if let Err(error) = loader::write_state(&mut self.maps, false, next_gen) {
            self.restore_state(previous_gen, was_enabled);
            return Err(error);
        }

        self.active_gen = next_gen;
        self.enabled = false;
        self.installed_has_direct = compiled.has_direct();
        self.plan_v4_rules = compiled.v4_len() as u32;
        self.plan_v6_rules = compiled.v6_len() as u32;
        Ok(())
    }

    /// Enable the installed generation.
    ///
    /// Writes `STATE.enabled = 1` when the installed plan contains a DIRECT
    /// entry. A plan that only punts stays disabled. Idempotent.
    pub fn resume(&mut self) -> Result<(), EbpfError> {
        self.ensure_running()?;
        if self.enabled || !self.installed_has_direct {
            return Ok(());
        }
        loader::write_state(&mut self.maps, true, self.active_gen)?;
        self.enabled = true;
        Ok(())
    }

    /// Replace the plan and preserve the previous enabled state.
    ///
    /// Equivalent to `suspend`, `install`, and `resume` when the fast path was
    /// enabled; when it was disabled only the new generation is installed.
    /// Callers that must wrap a userspace snapshot swap should use the three
    /// explicit operations instead.
    pub fn update(&mut self, plan: &FastPathPlan) -> Result<(), EbpfError> {
        self.ensure_running()?;
        let was_enabled = self.enabled;
        self.install(plan)?;
        if was_enabled && self.installed_has_direct {
            self.resume()?;
        }
        Ok(())
    }

    /// Read the published state and sum the per-CPU counters on demand.
    pub fn stats(&mut self) -> Result<FastPathStats, EbpfError> {
        self.ensure_running()?;
        let mut stats = stats::scrape(&self.maps.state, &self.maps.stats)?;
        stats.installed_v4_rules = self.plan_v4_rules;
        stats.installed_v6_rules = self.plan_v6_rules;
        Ok(stats)
    }

    /// Disable the fast path and remove every artifact this process owns.
    ///
    /// Order: `enabled = 0`, remove the nft jump, detach links, delete only
    /// created qdiscs, then close the aya object. Idempotent and panic-free;
    /// the first cleanup error is returned after the remaining cleanup runs.
    pub fn shutdown(&mut self) -> Result<(), EbpfError> {
        let mut first_error = None;

        if self.enabled {
            if let Err(error) = loader::write_state(&mut self.maps, false, self.active_gen) {
                first_error = Some(error);
            }
            self.enabled = false;
        }

        if self.jump_inserted {
            match nft::remove_direct_jump() {
                Ok(()) => self.jump_inserted = false,
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(nft_error(error));
                    }
                }
            }
        }

        if let Some(mut bpf) = self.bpf.take() {
            if let Err(error) = attach::detach_all(&mut bpf, &mut self.attachments) {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
            // Dropping `bpf` closes the program and maps after the links were
            // detached and the qdiscs we created were removed.
        } else {
            self.attachments.clear();
        }

        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn ensure_running(&self) -> Result<(), EbpfError> {
        if self.bpf.is_some() {
            Ok(())
        } else {
            Err(EbpfError::Shutdown)
        }
    }

    fn restore_state(&mut self, active_gen: u32, enabled: bool) {
        match loader::write_state(&mut self.maps, enabled, active_gen) {
            Ok(()) => self.enabled = enabled,
            Err(_) => self.enabled = false,
        }
    }
}

impl Drop for EbpfServer {
    fn drop(&mut self) {
        drop(self.shutdown());
    }
}

fn nft_error(error: crate::DataPathError) -> EbpfError {
    EbpfError::NftHook {
        message: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_without_interfaces_is_disabled() {
        match EbpfServer::start(&[], &FastPathPlan::default()) {
            Err(error) => assert_eq!(error.code(), "ebpf.disabled"),
            Ok(_) => panic!("start must reject an empty interface list"),
        }
    }
}
