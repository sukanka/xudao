//! Local-output IPv4/IPv6 TCP DIRECT admission (ADR 0039).
//!
//! This server is deliberately independent of the forwarded LAN TC classifier
//! in [`super::EbpfServer`]. It owns its own maps, generation counter, and
//! nftables hook, so either scope may be unavailable without discarding the
//! other. Only unconditional `FastPathAction::Direct` entries are admitted;
//! every other action, including conditional TCP and UDP request actions, is
//! projected as a suppressing [`ACTION_PUNT`] entry so that exceptions keep
//! punting to userspace.
//!
//! The object and maps are the same ABI as the forwarded fast path. Only the
//! program attached to the private output chain differs, which is why the map
//! handles are taken from a separate [`loader::load`] instance.

use aya::maps::lpm_trie::Key;
use xudao_common::FastPathPlan;
use xudao_ebpf::abi::{ACTION_DIRECT, ACTION_PUNT, AddrV4, AddrV6, RuleValue, generation_slot};

use super::error::EbpfError;
use super::{StageFailure, embed, loader, next_generation, plan, probe, synchronize_network};
use crate::nft;

/// One independent local-output admission server.
pub struct LocalTcpServer {
    maps: loader::Maps,
    hook: Option<nft::LocalTcpHook>,
    generation: u32,
    last_epoch: u32,
    enabled: bool,
}

impl LocalTcpServer {
    /// Start and enable local-output admission for `plan`.
    pub fn start(plan: &FastPathPlan) -> Result<Self, EbpfError> {
        let mut server = Self::start_paused(plan)?;
        server.resume()?;
        Ok(server)
    }

    /// Load the program, publish generation 1, and install the hook while
    /// leaving admission disabled. The caller enables it after the userspace
    /// snapshot belonging to the plan is live.
    pub fn start_paused(plan: &FastPathPlan) -> Result<Self, EbpfError> {
        let generation = 1;
        let compiled = compile(plan, generation)?;
        probe::kernel_supported()?;
        probe::btf_available()?;
        probe::capabilities_available()?;
        synchronize_network()?;

        let (mut bpf, mut maps) = loader::load(embed::object())?;
        let v4 = loader::build_inner_v4(&compiled.v4)?;
        let v6 = loader::build_inner_v6(&compiled.v6)?;
        loader::publish(&mut maps, generation_slot(generation), &v4, &v6).map_err(publish_error)?;

        let hook = {
            let fd = loader::load_local_tcp(&mut bpf)?;
            nft::LocalTcpHook::install(fd)?
        };
        // The compat rule holds a kernel reference to the program. The Aya
        // descriptor may be closed after successful insertion.
        drop(bpf);

        Ok(Self {
            maps,
            hook: Some(hook),
            generation,
            last_epoch: generation,
            enabled: false,
        })
    }

    /// Stage a complete new generation while the old publication remains
    /// usable, then quiesce admission before returning so the caller may swap
    /// the userspace snapshot.
    ///
    /// This wrapper discards the failure disposition. Coordination uses
    /// [`Self::stage`] so an untouched active scope is not reinstalled after an
    /// early validation failure.
    pub fn install(&mut self, plan: &FastPathPlan) -> Result<(), EbpfError> {
        self.stage(plan).map_err(|failure| failure.error)
    }

    /// Stage a candidate generation and report whether a failure may have
    /// changed active state. Hook revalidation, plan validation, and off-side
    /// map construction happen before any active change and are reported as
    /// untouched; suspension and publication are conservatively touched.
    pub fn stage(&mut self, plan: &FastPathPlan) -> Result<(), StageFailure> {
        self.hook
            .as_ref()
            .ok_or_else(|| StageFailure::untouched(EbpfError::Shutdown))?
            .revalidate()
            .map_err(StageFailure::untouched)?;
        let Some(next) = next_generation(self.last_epoch, self.generation) else {
            self.suspend().map_err(StageFailure::touched)?;
            return Err(StageFailure::touched(EbpfError::MapUpdate {
                message: "local-output generation exhausted; restart the daemon".into(),
            }));
        };
        let compiled = compile(plan, next).map_err(StageFailure::untouched)?;
        let v4 = loader::build_inner_v4(&compiled.v4)
            .map_err(|error| StageFailure::untouched(publish_error(error)))?;
        let v6 = loader::build_inner_v6(&compiled.v6)
            .map_err(|error| StageFailure::untouched(publish_error(error)))?;
        self.last_epoch = next;
        loader::publish(&mut self.maps, generation_slot(next), &v4, &v6)
            .map_err(|error| StageFailure::touched(publish_error(error)))?;
        self.suspend().map_err(StageFailure::touched)?;
        self.generation = next;
        Ok(())
    }

    /// Enable the staged generation. Must run only after the matching
    /// userspace snapshot is visible.
    pub fn resume(&mut self) -> Result<(), EbpfError> {
        if self.enabled {
            return Ok(());
        }
        self.hook()?.revalidate()?;
        loader::write_state(&mut self.maps, self.generation)?;
        self.enabled = true;
        Ok(())
    }

    /// Close new admissions while retaining the installed hook.
    pub fn suspend(&mut self) -> Result<(), EbpfError> {
        loader::write_state(&mut self.maps, 0)?;
        self.enabled = false;
        synchronize_network()
    }

    /// Recheck that the private chain and its jumps still exist.
    pub fn revalidate(&self) -> Result<(), EbpfError> {
        self.hook()?.revalidate()
    }

    /// Whether new local SYNs may currently be admitted.
    pub fn active(&self) -> bool {
        self.enabled
    }

    /// The currently published generation, for diagnostics.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Withdraw local decisions. The hook is left installed and the empty
    /// program state is the stable fallback to the existing redirect.
    pub fn degrade(&mut self) -> Result<(), EbpfError> {
        let disable = loader::write_state(&mut self.maps, 0);
        self.enabled = false;
        let drained = synchronize_network();
        disable.and(drained)
    }

    /// Remove the hook, disable admission, and wait for in-flight evaluations
    /// to finish.
    pub fn shutdown(&mut self) -> Result<(), EbpfError> {
        let disable = loader::write_state(&mut self.maps, 0);
        self.enabled = false;
        let drained = synchronize_network();
        let cleanup = self.hook.take().map_or(Ok(()), |mut hook| hook.shutdown());
        disable.and(drained).and(cleanup)
    }

    fn hook(&self) -> Result<&nft::LocalTcpHook, EbpfError> {
        self.hook.as_ref().ok_or(EbpfError::Shutdown)
    }
}

impl Drop for LocalTcpServer {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown() {
            tracing::warn!(code = error.code(), %error, "local-output TCP admission cleanup failed");
        }
    }
}

struct CompiledLocal {
    v4: Vec<(Key<AddrV4>, RuleValue)>,
    v6: Vec<(Key<AddrV6>, RuleValue)>,
}

/// Compile the conservative local-output subset.
///
/// The validation and key layout come from the shared plan compiler. The
/// local projection then keeps only unconditional `ACTION_DIRECT`; every other
/// action becomes `ACTION_PUNT`. A plan with no literal DIRECT entry is not
/// eligible and is rejected rather than installed as an all-punt chain.
fn compile(plan: &FastPathPlan, generation: u32) -> Result<CompiledLocal, EbpfError> {
    let compiled = plan::compile(plan, generation).map_err(|error| EbpfError::LocalTcpPlan {
        message: error.to_string(),
    })?;
    let (v4, direct_v4) = project(compiled.v4.entries);
    let (v6, direct_v6) = project(compiled.v6.entries);
    if !direct_v4 && !direct_v6 {
        return Err(EbpfError::LocalTcpPlan {
            message: "plan contains no literal FastPathAction::Direct entry".into(),
        });
    }
    Ok(CompiledLocal { v4, v6 })
}

fn project<K>(entries: Vec<(Key<K>, RuleValue)>) -> (Vec<(Key<K>, RuleValue)>, bool) {
    let mut direct = false;
    let entries = entries
        .into_iter()
        .map(|(key, mut value)| {
            if value.action == ACTION_DIRECT && value.condition == 0 {
                direct = true;
            } else {
                value.action = ACTION_PUNT;
                value.condition = 0;
            }
            (key, value)
        })
        .collect();
    (entries, direct)
}

fn publish_error(error: EbpfError) -> EbpfError {
    EbpfError::LocalTcpPublish {
        message: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use xudao_common::{FastPathAction, FastPathPrefix, FastPathRule, FastPathTcp};

    use super::*;

    fn v4_rule(bytes: [u8; 4], prefix_len: u8, action: FastPathAction) -> FastPathRule {
        FastPathRule {
            prefix: FastPathPrefix::v4(bytes, prefix_len).expect("valid IPv4 prefix"),
            action,
            rule_id: 0,
        }
    }

    fn v6_rule(bytes: [u8; 16], prefix_len: u8, action: FastPathAction) -> FastPathRule {
        FastPathRule {
            prefix: FastPathPrefix::v6(bytes, prefix_len).expect("valid IPv6 prefix"),
            action,
            rule_id: 0,
        }
    }

    fn actions_v4(entries: &[(Key<AddrV4>, RuleValue)]) -> Vec<u32> {
        entries.iter().map(|(_, value)| value.action).collect()
    }

    #[test]
    fn literal_direct_is_the_only_admitted_action() {
        let plan = FastPathPlan::new(
            vec![
                v4_rule([192, 0, 2, 0], 24, FastPathAction::Direct),
                v4_rule([198, 51, 100, 0], 24, FastPathAction::Punt),
                v4_rule([203, 0, 113, 0], 24, FastPathAction::ProxyUdp4),
            ],
            vec![v6_rule(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                32,
                FastPathAction::Direct,
            )],
        );

        let compiled = compile(&plan, 7).expect("literal DIRECT is eligible");
        assert_eq!(
            actions_v4(&compiled.v4),
            [ACTION_DIRECT, ACTION_PUNT, ACTION_PUNT]
        );
        assert_eq!(compiled.v4[0].1.generation, 7);
        assert_eq!(compiled.v6[0].1.action, ACTION_DIRECT);
    }

    #[test]
    fn default_direct_keeps_specific_exceptions_suppressing() {
        let plan = FastPathPlan::new(
            vec![
                v4_rule([10, 0, 0, 0], 8, FastPathAction::Punt),
                v4_rule([0, 0, 0, 0], 0, FastPathAction::Direct),
            ],
            vec![],
        );

        let compiled = compile(&plan, 3).expect("the default is literal DIRECT");
        assert_eq!(actions_v4(&compiled.v4), [ACTION_PUNT, ACTION_DIRECT]);
    }

    #[test]
    fn conditional_tcp_and_udp_actions_are_suppressing_and_not_eligible() {
        let conditional = FastPathPlan::new(
            vec![FastPathRule {
                prefix: FastPathPrefix::v4([0, 0, 0, 0], 0).expect("default"),
                action: FastPathAction::DirectTcp4(FastPathTcp::AnyPort),
                rule_id: 0,
            }],
            vec![],
        )
        .with_tcp_excluded_v4(vec![]);
        let error = compile(&conditional, 1)
            .err()
            .expect("conditional TCP is not local eligible");
        assert_eq!(error.code(), "ebpf.local_tcp.plan");

        let proxy_udp = FastPathPlan::new(
            vec![v4_rule([192, 0, 2, 0], 24, FastPathAction::ProxyUdp4)],
            vec![],
        );
        let error = compile(&proxy_udp, 1)
            .err()
            .expect("UDP request is not local eligible");
        assert_eq!(error.code(), "ebpf.local_tcp.plan");
    }

    #[test]
    fn conditional_default_is_suppressed_when_literal_direct_exists() {
        let plan = FastPathPlan::new(
            vec![
                v4_rule([192, 0, 2, 0], 24, FastPathAction::Direct),
                FastPathRule {
                    prefix: FastPathPrefix::v4([0, 0, 0, 0], 0).expect("default"),
                    action: FastPathAction::DirectTcp4(FastPathTcp::DstPort(443)),
                    rule_id: 1,
                },
            ],
            vec![],
        )
        .with_tcp_excluded_v4(vec![]);

        let compiled = compile(&plan, 5).expect("literal DIRECT still admits");
        assert_eq!(actions_v4(&compiled.v4), [ACTION_DIRECT, ACTION_PUNT]);
        assert_eq!(compiled.v4[1].1.condition, 0);
    }
}
