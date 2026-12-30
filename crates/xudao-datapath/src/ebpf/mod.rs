//! Forwarded ingress classification, local TCP admission and loopback socket assignment.
//!
//! The TC producer starts disabled. nftables owns the final admission decision
//! and keeps existing DIRECT conntrack entries authoritative across publication.

mod attach;
mod embed;
mod error;
mod interfaces;
mod loader;
mod local_tcp;
mod plan;
mod probe;
mod socket;
mod stats;
mod tcp_socket;
mod udp_socket;

pub use error::EbpfError;
pub use local_tcp::LocalTcpServer;
pub use stats::FastPathStats;
pub(crate) use tcp_socket::TcpSocketLink;
pub(crate) use udp_socket::UdpSocketLink;

/// A failed scope staging attempt.
///
/// `touched` is true when the attempt may have changed active kernel state
/// (published a generation, suspended admissions, changed the request chain,
/// or a partial write). It is false when validation failed before any active
/// state was changed, which lets the coordinator avoid reinstalling an
/// otherwise unaffected live scope.
#[derive(Debug)]
pub struct StageFailure {
    pub touched: bool,
    pub error: EbpfError,
}

impl StageFailure {
    fn untouched(error: EbpfError) -> Self {
        Self {
            touched: false,
            error,
        }
    }

    fn touched(error: EbpfError) -> Self {
        Self {
            touched: true,
            error,
        }
    }
}

use aya::Ebpf;
use xudao_common::FastPathPlan;
use xudao_ebpf::abi::generation_slot;

use crate::{nft, tun::HybridServer};

/// One running TC classifier and its generation and admission state.
pub struct EbpfServer {
    bpf: Option<Ebpf>,
    maps: loader::Maps,
    attachments: Vec<attach::Attachment>,
    hook: Option<nft::FastPathHook>,
    interface_names: Vec<String>,
    ingress: Vec<u32>,
    program_id: u32,
    generation: u32,
    last_epoch: u32,
    enabled: bool,
    allow_udp_direct: bool,
    plan: FastPathPlan,
}

impl EbpfServer {
    /// Start with a DIRECT-only plan and an already installed capture table.
    pub fn start(interfaces: &[String], plan: &FastPathPlan) -> Result<Self, EbpfError> {
        let mut server = Self::start_paused(interfaces, plan, None, true)?;
        server.resume()?;
        Ok(server)
    }

    /// Attach and prepare a plan with both packet producers disabled.
    /// `allow_udp_direct` applies only to initial daemon startup.
    pub fn start_paused(
        interfaces: &[String],
        initial_plan: &FastPathPlan,
        hybrid: Option<&HybridServer>,
        allow_udp_direct: bool,
    ) -> Result<Self, EbpfError> {
        check_classifier_capture(initial_plan, hybrid)?;
        interfaces::validate_and_probe(interfaces)?;
        let ingress = nft::interface_indices(interfaces)?;
        let generation = 1;
        let compiled = plan::compile(initial_plan, generation)?;
        check_usable(initial_plan)?;
        if initial_plan.has_proxy_udp4() && hybrid.is_none() {
            return Err(EbpfError::RedirectRoute {
                message: "PROXY_UDP4 requires the IPv4 TUN relay".into(),
            });
        }
        probe::kernel_supported()?;
        probe::btf_available()?;
        probe::capabilities_available()?;
        synchronize_network()?;

        let (mut bpf, mut maps) = loader::load(embed::object())?;
        let v4 = loader::build_inner_v4(&compiled.v4.entries)?;
        let v6 = loader::build_inner_v6(&compiled.v6.entries)?;
        loader::publish(&mut maps, generation_slot(generation), &v4, &v6)?;
        loader::load_program(&mut bpf)?;
        let program_id = loader::program_mut(&mut bpf)?
            .info()
            .map_err(|error| EbpfError::LoadVerifier {
                message: error.to_string(),
            })?
            .id();

        for interface in interfaces {
            attach::reconcile(interface)?;
        }
        check_guarded_plan(initial_plan, hybrid, interfaces, None)?;
        let attachments = attach::attach_all(&mut bpf, interfaces)?;
        let mut server = Self {
            bpf: Some(bpf),
            maps,
            attachments,
            hook: None,
            interface_names: interfaces.to_vec(),
            ingress,
            program_id,
            generation,
            last_epoch: generation,
            enabled: false,
            allow_udp_direct,
            plan: initial_plan.clone(),
        };
        let request_ingress = initial_plan
            .has_proxy_udp4()
            .then_some(server.ingress.as_slice());
        server.hook = Some(nft::FastPathHook::install(request_ingress)?);
        server.revalidate_guarded(hybrid)?;
        Ok(server)
    }

    /// Close new DIRECT admissions and stop publishing TC decisions.
    /// Pending IPv4 UDP requests can still reach the live userspace relay.
    pub fn suspend(&mut self) -> Result<(), EbpfError> {
        self.hook()?.suspend_admissions()?;
        loader::write_state(&mut self.maps, 0)?;
        self.enabled = false;
        self.allow_udp_direct = false;
        synchronize_network()
    }

    /// Stage and install an inactive DIRECT-only generation.
    pub fn install(&mut self, plan: &FastPathPlan) -> Result<(), EbpfError> {
        self.install_with_hybrid(plan, None)
    }

    /// Prepare a complete candidate. All fallible validation and map staging
    /// happens while the old publication remains usable.
    ///
    /// This wrapper discards the failure disposition. Coordination uses
    /// [`Self::stage_with_hybrid`] so an untouched active scope is not
    /// reinstalled after an early validation failure.
    pub fn install_with_hybrid(
        &mut self,
        plan: &FastPathPlan,
        hybrid: Option<&HybridServer>,
    ) -> Result<(), EbpfError> {
        self.stage_with_hybrid(plan, hybrid)
            .map_err(|failure| failure.error)
    }

    /// Stage a candidate generation and report whether a failure may have
    /// changed active kernel state. Validation failures before the first
    /// mutation are reported as untouched.
    pub fn stage_with_hybrid(
        &mut self,
        plan: &FastPathPlan,
        hybrid: Option<&HybridServer>,
    ) -> Result<(), StageFailure> {
        check_usable(plan).map_err(StageFailure::untouched)?;
        self.hook
            .as_ref()
            .ok_or_else(|| StageFailure::untouched(EbpfError::Shutdown))?
            .revalidate()
            .map_err(StageFailure::untouched)?;
        interfaces::validate_and_probe(&self.interface_names).map_err(StageFailure::untouched)?;
        if self.ingress
            != nft::interface_indices(&self.interface_names).map_err(StageFailure::untouched)?
        {
            return Err(StageFailure::untouched(EbpfError::NftHook {
                message: "ingress interface identity has changed".into(),
            }));
        }
        let Some(next) = next_generation(self.last_epoch, self.generation) else {
            self.suspend().map_err(StageFailure::touched)?;
            return Err(StageFailure::touched(EbpfError::MapUpdate {
                message: "generation exhausted; restart the daemon".into(),
            }));
        };
        let compiled = plan::compile(plan, next).map_err(StageFailure::untouched)?;
        // This validates the namespace reservation, forwarding path, and TUN
        // delivery before any active state changes. A failure here must not
        // trigger a previous-generation reinstall.
        check_guarded_plan(plan, hybrid, &self.interface_names, Some(self.program_id))
            .map_err(StageFailure::untouched)?;
        let mut touched = false;
        if plan.has_proxy_udp4() {
            touched = true;
            self.hook
                .as_mut()
                .ok_or_else(|| StageFailure::untouched(EbpfError::Shutdown))?
                .install_request(&self.ingress)
                .map_err(StageFailure::touched)?;
        }
        self.hook
            .as_ref()
            .ok_or_else(|| StageFailure::untouched(EbpfError::Shutdown))?
            .check_admissions(plan, &self.ingress)
            .map_err(|error| StageFailure { touched, error })?;
        let v4 = loader::build_inner_v4(&compiled.v4.entries)
            .map_err(|error| StageFailure { touched, error })?;
        let v6 = loader::build_inner_v6(&compiled.v6.entries)
            .map_err(|error| StageFailure { touched, error })?;
        self.last_epoch = next;
        // Publishing writes the inactive slot and the following suspend closes
        // admissions. From here on a failure is conservatively touched.
        loader::publish(&mut self.maps, generation_slot(next), &v4, &v6)
            .map_err(StageFailure::touched)?;
        self.suspend().map_err(StageFailure::touched)?;
        self.generation = next;
        self.plan = plan.clone();
        Ok(())
    }

    /// Enable the installed generation after userspace publishes its snapshot.
    pub fn resume(&mut self) -> Result<(), EbpfError> {
        if self.enabled {
            return Ok(());
        }
        if self.plan.tcp_direct().is_some() {
            nft::validate_transport_admission(&self.interface_names, Some(self.program_id))?;
        }
        if !self.plan.has_proxy_udp4() {
            self.hook
                .as_mut()
                .ok_or(EbpfError::Shutdown)?
                .disable_redirect()?;
        }
        self.hook()?
            .set_admissions(&self.plan, &self.ingress, self.allow_udp_direct)?;
        if let Err(error) = loader::write_state(&mut self.maps, self.generation) {
            if let Err(cleanup) = self.hook()?.suspend_admissions() {
                tracing::error!(code = cleanup.code(), %cleanup, "could not close eBPF admissions");
            }
            return Err(error);
        }
        self.enabled = true;
        Ok(())
    }

    /// Replace the plan while preserving whether the classifier was enabled.
    pub fn update(&mut self, plan: &FastPathPlan) -> Result<(), EbpfError> {
        let was_enabled = self.enabled;
        self.install(plan)?;
        if was_enabled {
            self.resume()?;
        }
        Ok(())
    }

    /// Whether the active plan has a TC request producer to supervise.
    pub fn redirect_active(&self) -> bool {
        self.enabled && self.plan.has_proxy_udp4()
    }

    /// Whether the active plan depends on a reserved ingress layout.
    pub fn guarded_active(&self) -> bool {
        self.enabled && (self.plan.has_proxy_udp4() || self.plan.tcp_direct().is_some())
    }

    /// Recheck prerequisites after startup on the control path.
    pub fn revalidate_redirect(&self, hybrid: Option<&HybridServer>) -> Result<(), EbpfError> {
        check_redirect(hybrid, &self.interface_names, Some(self.program_id), false)?;
        self.hook()?.revalidate()
    }

    /// Recheck the current plan's namespace reservation and dispatch.
    pub fn revalidate_guarded(&self, hybrid: Option<&HybridServer>) -> Result<(), EbpfError> {
        check_guarded_plan(
            &self.plan,
            hybrid,
            &self.interface_names,
            Some(self.program_id),
        )?;
        self.hook()?.revalidate()
    }

    /// Withdraw new kernel decisions while retaining conntrack and request clearing.
    pub fn degrade(&mut self) -> Result<(), EbpfError> {
        let disable = loader::write_state(&mut self.maps, 0);
        self.enabled = false;
        self.allow_udp_direct = false;
        let hook = self.hook.as_mut().ok_or(EbpfError::Shutdown)?;
        let admissions = hook.suspend_admissions();
        let drained = synchronize_network();
        let redirect = hook.disable_redirect();
        disable.and(admissions).and(drained).and(redirect)
    }

    /// The userspace generation prepared for publication.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Scrape accumulated TC and nft counters for this instance.
    pub fn stats(&mut self) -> Result<FastPathStats, EbpfError> {
        let mut stats = stats::scrape(&self.maps.state, &self.maps.stats)?;
        stats.installed_v4_rules = self.plan.v4_len() as u32;
        stats.installed_v6_rules = self.plan.v6_len() as u32;
        (stats.proxy_udp4_commits, stats.proxy_udp4_fallthroughs) = self.hook()?.counters()?;
        Ok(stats)
    }

    /// Stop producers before disabling the nft consumer's delivery rule.
    pub fn shutdown(&mut self) -> Result<(), EbpfError> {
        let Some(mut bpf) = self.bpf.take() else {
            return Ok(());
        };
        let disable = loader::write_state(&mut self.maps, 0);
        self.enabled = false;
        let detach = attach::detach_all(&mut bpf, &mut self.attachments);
        let drained = synchronize_network();
        let producer_stopped = disable.is_ok() || detach.is_ok();
        let cleanup = self.hook.take().map_or(Ok(()), |mut hook| {
            hook.shutdown(producer_stopped && drained.is_ok())
        });
        disable.and(detach).and(drained).and(cleanup)
    }

    fn hook(&self) -> Result<&nft::FastPathHook, EbpfError> {
        self.hook.as_ref().ok_or(EbpfError::Shutdown)
    }
}

impl Drop for EbpfServer {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown() {
            tracing::warn!(code = error.code(), %error, "eBPF cleanup failed");
        }
    }
}

pub(crate) fn next_generation(last: u32, previous: u32) -> Option<u32> {
    let next = last.checked_add(1)?;
    if generation_slot(next) == generation_slot(previous) {
        next.checked_add(1)
    } else {
        Some(next)
    }
}

fn check_usable(plan: &FastPathPlan) -> Result<(), EbpfError> {
    if plan.should_attach() {
        Ok(())
    } else {
        Err(EbpfError::PlanUnsupported {
            message: "plan contains no usable DIRECT or PROXY_UDP4 entry".into(),
        })
    }
}

fn check_redirect(
    hybrid: Option<&HybridServer>,
    interfaces: &[String],
    program_id: Option<u32>,
    reserve_direct: bool,
) -> Result<(), EbpfError> {
    let hybrid = hybrid
        .filter(|server| server.udp_relay_is_running())
        .ok_or_else(|| EbpfError::RedirectRoute {
            message: "PROXY_UDP4 requires a live IPv4 TUN relay".into(),
        })?;
    nft::validate_redirect(hybrid.device(), interfaces, program_id, reserve_direct)
}

fn check_guarded_plan(
    plan: &FastPathPlan,
    hybrid: Option<&HybridServer>,
    interfaces: &[String],
    program_id: Option<u32>,
) -> Result<(), EbpfError> {
    check_classifier_capture(plan, hybrid)?;
    let reserve_direct = plan.tcp_direct().is_some();
    if plan.has_proxy_udp4() {
        check_redirect(hybrid, interfaces, program_id, reserve_direct)
    } else if reserve_direct {
        nft::validate_transport_admission(interfaces, program_id)
    } else {
        Ok(())
    }
}

fn check_classifier_capture(
    plan: &FastPathPlan,
    hybrid: Option<&HybridServer>,
) -> Result<(), EbpfError> {
    if hybrid.is_some_and(|server| !server.supports_lan_classifier()) {
        return Err(EbpfError::PlanUnsupported {
            message:
                "forwarded eBPF classification requires hybrid capture without forwarded scopes"
                    .into(),
        });
    }
    if plan.tcp_direct().is_some() && !hybrid.is_some_and(HybridServer::ipv4_tcp_capture_is_running)
    {
        return Err(EbpfError::PlanUnsupported {
            message: "TCP DIRECT requires live IPv4 hybrid TCP capture".into(),
        });
    }
    Ok(())
}

pub(crate) fn synchronize_network() -> Result<(), EbpfError> {
    // Linux implements MEMBARRIER_CMD_GLOBAL with synchronize_rcu() on SMP.
    // Wait for existing receive-path RCU readers, including ones evaluating
    // the previous nft rule blob. Skbs arriving later see the new gate.
    // SAFETY: the command uses only scalar arguments and takes no pointers.
    let result = unsafe { libc::syscall(libc::SYS_membarrier, libc::MEMBARRIER_CMD_GLOBAL, 0, 0) };
    if result == 0 {
        Ok(())
    } else {
        Err(EbpfError::AdmissionBarrier {
            message: std::io::Error::last_os_error().to_string(),
        })
    }
}

pub(crate) fn reconcile_stale(listing: &str) -> Result<(), EbpfError> {
    if listing.contains("xudao eBPF") {
        attach::reconcile_namespace()?;
        synchronize_network()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use xudao_common::{FastPathAction, FastPathPrefix, FastPathRule, FastPathTcp};

    use super::*;

    #[test]
    fn start_without_interfaces_is_disabled() {
        match EbpfServer::start(&[], &FastPathPlan::default()) {
            Err(error) => assert_eq!(error.code(), "ebpf.disabled"),
            Ok(_) => panic!("start must reject an empty interface list"),
        }
    }

    #[test]
    fn standalone_start_rejects_tcp_fallback_without_live_capture() {
        let plan = FastPathPlan::new(
            vec![FastPathRule {
                prefix: FastPathPrefix::v4([0; 4], 0).expect("default prefix"),
                action: FastPathAction::DirectTcp4(FastPathTcp::AnyPort),
                rule_id: 0,
            }],
            vec![],
        )
        .with_tcp_excluded_v4(vec![]);
        let error = EbpfServer::start(&["lan0".into()], &plan)
            .err()
            .expect("capture is required");
        assert_eq!(error.code(), "ebpf.plan.unsupported");
    }

    #[test]
    fn generations_never_recycle_and_skip_a_live_slot_after_failed_staging() {
        assert_eq!(next_generation(1, 1), Some(2));
        assert_eq!(next_generation(2, 1), Some(4));
        assert_eq!(next_generation(3, 3), Some(4));
        assert_eq!(next_generation(u32::MAX - 1, 1), None);
        assert_eq!(next_generation(u32::MAX, u32::MAX), None);
    }
}
