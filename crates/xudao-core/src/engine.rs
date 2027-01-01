use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
#[cfg(target_os = "linux")]
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use thiserror::Error;
#[cfg(target_os = "linux")]
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Notify, OwnedMutexGuard, Semaphore, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, timeout_at};
use xudao_common::fast_path::{FastPathPlan, FastPathPrefix};
use xudao_common::net::{IpFamily, OutboundSockets, ProtectError, SocketPath};
use xudao_common::subscription::ProviderDownload;
use xudao_common::vless::VlessUdpMode;
use xudao_config::{
    CacheAlgorithm as ConfigCacheAlgorithm, Config, ConfigError, DIRECT, DnsConfig,
    DnsMode as ConfigDnsMode, DnsServerSpec, EBPF_MAX_RULES_DEFAULT,
    FakeIpFilterMode as ConfigFakeIpFilterMode, FindProcessMode, GroupKind, Inbound,
    LoadBalanceStrategy, Mode, Outbound as ConfigOutbound, PreparedConfig, PreparedProviderUpdate,
    ProviderCachePublication, ProviderCacheStatus, ProviderRefreshError, ProviderSource,
    ProxyGroup, ProxyProviderKind, REJECT, SnifferProtocol as ConfigSnifferProtocol,
    StreamTransport as ConfigTransport,
};
#[cfg(target_os = "linux")]
use xudao_config::{GeoDatabase, GeoFetcher, InboundProtocols, PreparedGeoUpdate};
#[cfg(all(target_os = "linux", feature = "ebpf"))]
use xudao_datapath::ebpf::{EbpfError, EbpfServer, LocalTcpServer, StageFailure};
#[cfg(target_os = "linux")]
use xudao_datapath::nft::DnsListener;
use xudao_datapath::process::{ProcessProtocol, ProcessQuery, ProcessResolver};
#[cfg(target_os = "linux")]
use xudao_datapath::tun::{self, DnsCapture, HybridOptions};
use xudao_dns::{
    BoxedIo, DnsDatagramSession, DnsDialer, DnsError, DnsMode, DnsService, DomainMap,
    FallbackFilterOptions, ListenerOptions, Resolver, ResolverOptions, start_with_resolver,
};
#[cfg(target_os = "linux")]
use xudao_proxy::TcpAdmission;
use xudao_proxy::probe;
use xudao_proxy::sniff;
use xudao_proxy::{
    ConnectionMeta, Dialer, HostResolver, Hysteria2HopConfig, Hysteria2Outbound, InboundType,
    IngressMetadata, KeepAliveOptions, Outbound as ProxyOutbound, ProxyError, SmuxPool,
    StreamTransport as ProxyTransport, Target, TargetHost, TcpOptions, TrafficHandler,
    TuicOutbound, UdpCounters, UdpFlow, UdpSession, WsOptions as ProxyWsOptions, udp,
};
use xudao_rules::IpMatcher;
use xudao_rules::{
    DomainMatcher, Engine as RuleEngine, Flow, Network, Rule, compile_fast_path_with_exclusions,
};

#[cfg(target_os = "linux")]
use crate::egress::{Egress, EgressMonitor};
#[cfg(target_os = "linux")]
use crate::geo_refresh::GeoRefreshTask;
use crate::health::{
    DEFAULT_HEALTH_TOLERANCE_MS, DEFAULT_MAX_FAILED_TIMES, HealthState,
    MAX_CONCURRENT_HEALTH_PROBES, MAX_HEALTH_PROVIDERS, MAX_PROVIDER_HEALTH_NODES, MemberHealth,
    ProbeSettings,
};
use crate::provider_refresh::{ProviderRefreshTask, ProviderUpdates, ReloadNotifier};
use crate::sniffer::SnifferSettings;
use crate::tracker::{ConnectionInfo, ConnectionNetwork, MAX_TRACKED_CONNECTIONS, Tracker};

mod access;
mod backup;
mod balance;
pub(crate) mod dashboard;
mod domain;
#[cfg(all(test, target_os = "linux"))]
mod domain_tests;
mod geo_rules;
#[cfg(all(test, target_os = "linux"))]
mod process_tests;
#[cfg(target_os = "linux")]
pub mod profile;
#[cfg(target_os = "linux")]
mod quality;
mod quic_fallback;
mod tcp;
mod udp_relay;
mod udp_route;

pub use quic_fallback::QuicFallbackSnapshot;

/// Shared by socket verification and optional executable lookup during flow setup.
const PROCESS_RESOLVE_TIMEOUT: Duration = Duration::from_millis(250);
/// Bound resolution, dialing and negotiation together, preserving shorter phase deadlines.
const OUTBOUND_SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const SOCKET_WORKERS: usize = 8;
const PROCESS_NAME_WORKERS: usize = 8;
const EMBEDDED_DNS_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

#[derive(Debug, Error)]
pub enum CoreError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("configuration loader failed: {0}")]
    ConfigWorker(tokio::task::JoinError),
    #[error("failed to bind inbound `{name}` on {addr}: {source}")]
    Bind {
        name: String,
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("no inbound listeners are configured")]
    NoInbounds,
    #[error("engine already has a running server or a start in progress")]
    AlreadyRunning,
    #[error(transparent)]
    Protect(#[from] xudao_common::net::ProtectError),
    #[error("unsupported runtime feature: {0}")]
    Unsupported(String),
    #[error("failed to start transparent inbound `{name}`: {source}")]
    DataPath {
        name: String,
        #[source]
        source: xudao_datapath::DataPathError,
    },
    #[cfg(target_os = "linux")]
    #[error(
        "E_NFT_CAPTURE: cannot verify transparent capture in inet xudao. Check firewall reloads and table ownership, then restart xudao"
    )]
    Capture(#[source] xudao_datapath::DataPathError),
    #[cfg(target_os = "linux")]
    #[error(
        "E_ROUTE_CAPTURE: cannot verify transparent capture policy routing. Check ip rules and capture table defaults, then restart xudao"
    )]
    RouteCapture(#[source] xudao_datapath::DataPathError),
    #[error("datapath check worker failed: {0}")]
    DatapathWorker(#[source] tokio::task::JoinError),
    #[cfg(target_os = "linux")]
    #[error("E_TUN_EGRESS: failed to start Linux default-uplink monitor: {0}")]
    Egress(#[source] io::Error),
    #[error("failed to start DNS service: {source}")]
    Dns {
        #[source]
        source: xudao_dns::DnsError,
    },
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    #[error("eBPF fast path failed: {source}")]
    Ebpf {
        #[source]
        source: xudao_datapath::ebpf::EbpfError,
    },
    #[error("eBPF fast path is required but unavailable: {reason}")]
    EbpfUnavailable { reason: String },
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("{0} changes require a process restart")]
    RestartRequired(&'static str),
    #[error("the configuration changed while the reload was being prepared")]
    StaleReload,
}

/// Stable handle to the running configuration.
///
/// The routing snapshot is replaced atomically on reload. Every accepted
/// connection or UDP flow loads the current state once and keeps it for its
/// lifetime, so in-flight traffic never observes a partially applied reload.
pub struct Engine {
    state: ArcSwap<EngineState>,
    running: RwLock<Option<RunningControl>>,
    #[cfg(target_os = "linux")]
    profile: Option<Arc<profile::ProfileRuntime>>,
    #[cfg(target_os = "linux")]
    tcp_admission: Option<Arc<TcpAdmission>>,
    #[cfg(target_os = "linux")]
    udp_queues: Arc<udp::UdpQueues>,
    shared: Arc<SharedState>,
    start_lock: Arc<tokio::sync::Mutex<()>>,
}

/// Immutable routing snapshot built from one validated configuration.
pub(crate) struct EngineState {
    pub(crate) config: Arc<Config>,
    rules: RuleEngine,
    suspended_rules: geo_rules::SuspendedRules,
    /// Candidate for Rule mode, independent of the initial or live mode.
    /// Only the effective plan may be published to the kernel.
    fast_path_plan: Option<FastPathPlan>,
    #[cfg(target_os = "linux")]
    fake_capture: Vec<ipnet::IpNet>,
    outbounds: BTreeMap<String, RuntimeOutbound>,
    groups: BTreeMap<String, ProxyGroup>,
    /// True when any configured group rejects application UDP; ordinary
    /// configurations keep the unfiltered rule-evaluation path.
    has_udp_disabled: bool,
    /// True when any load-balance group hashes flows; ordinary flows then skip
    /// building balance keys entirely.
    has_hashed_balance: bool,
    sticky_admissions: Option<Box<balance::Admissions>>,
    /// Sticky pins belong to the newest build; a retired snapshot may not write.
    balance_generation: u64,
    member_aliases: HashMap<String, String>,
    /// Selectors whose configured members are all direct proxy leaves. Cached
    /// at build time so a routing decision never rescans a large selector.
    direct_selectors: BTreeSet<String>,
    /// Each route walk pins one revision. Retired snapshots keep their last choices.
    group_selection: ArcSwap<Selections>,
    group_health: BTreeMap<String, GroupHealthPlan>,
    provider_health: BTreeMap<String, ProviderHealthPlan>,
    provider_nodes: BTreeMap<String, String>,
    /// Fence selector writes, provider routes and health writes against retirement.
    generation_active: RwLock<bool>,
    // Provider snapshots copy the live mode into config.mode. Keep the last
    // full load's mode as the baseline for embedded profile refreshes.
    profile_mode: Mode,
    mode: RwLock<Mode>,
    outbound_mark: Option<u32>,
    sockets: OutboundSockets,
    #[cfg(target_os = "linux")]
    egress: Option<Arc<Egress>>,
    resolver: Arc<Resolver>,
    process_resolver: Arc<dyn ProcessResolver>,
    process_resolution: FindProcessMode,
    sniffer: Option<SnifferSettings>,
    quic_fallback: Option<quic_fallback::Fallback>,
    dialer: Dialer,
    dns_dialer: Arc<EngineDnsDialer>,
    shared: Arc<SharedState>,
}

impl AsRef<Resolver> for EngineState {
    fn as_ref(&self) -> &Resolver {
        &self.resolver
    }
}

/// Keep the routes behind the resolver's weak DNS dialer alive for one query.
pub struct DnsSnapshot(Arc<EngineState>);

impl std::ops::Deref for DnsSnapshot {
    type Target = Resolver;

    fn deref(&self) -> &Resolver {
        &self.0.resolver
    }
}

struct RuntimeOutbound {
    proxy: ProxyOutbound,
    udp: Option<udp_route::UdpHealth>,
}

fn rule_flow<'a>(
    target: &'a Target,
    domain: Option<&'a str>,
    meta: &'a ConnectionMeta,
    network: Network,
) -> Flow<'a> {
    let process = meta.process.as_deref();
    Flow {
        ingress: Default::default(),
        domain: domain.or_else(|| target.domain()),
        dst_ip: target.ip(),
        dst_port: target.port,
        src_ip: Some(meta.source.ip()),
        src_port: meta.source.port(),
        inbound: Some(meta.inbound.as_ref()),
        inbound_port: meta.inbound_port,
        network,
        process_name: process.and_then(|p| p.name.as_deref()),
        process_path: process.and_then(|p| p.path.as_deref()),
        uid: process.map(|p| p.uid),
    }
}

#[derive(Clone)]
struct SelectorChoice {
    member: String,
    explicit: bool,
}

#[derive(Clone, Default)]
struct Selections {
    groups: HashMap<String, SelectorChoice>,
    // Keep the last pin edit even after a clear, so an old backup cannot return.
    pin_revisions: HashMap<String, u64>,
    revision: u64,
    // Overlapping probe rounds must fence user edits, not each other's expirations.
    manual_revision: u64,
}

impl Selections {
    fn for_groups(&self, groups: &BTreeMap<String, ProxyGroup>) -> Self {
        let explicit: HashMap<_, _> = self
            .groups
            .iter()
            .filter(|(_, choice)| choice.explicit)
            .map(|(name, choice)| (name.to_ascii_lowercase(), choice.member.as_str()))
            .collect();
        let mut next = Self {
            revision: self.revision,
            manual_revision: self.manual_revision,
            ..Self::default()
        };
        for (name, group) in groups {
            if group.kind == GroupKind::LoadBalance {
                continue;
            }
            if group.kind == GroupKind::UrlTest
                && let Some(&version) = self.pin_revisions.get(name)
            {
                next.pin_revisions.insert(name.clone(), version);
            }
            let retained = explicit.get(&name.to_ascii_lowercase()).and_then(|member| {
                group
                    .members
                    .iter()
                    .find(|candidate| candidate.eq_ignore_ascii_case(member))
            });
            let member = match group.kind {
                GroupKind::Select => retained.or_else(|| group.default_member()),
                _ => retained,
            };
            if let Some(member) = member {
                next.groups.insert(
                    name.clone(),
                    SelectorChoice {
                        member: member.clone(),
                        explicit: retained.is_some(),
                    },
                );
            }
        }
        next
    }

    fn fixed(&self, name: &str) -> Option<&String> {
        self.groups
            .get(name)
            .filter(|choice| choice.explicit)
            .map(|choice| &choice.member)
    }

    fn preference(&self, name: &str, group: &ProxyGroup) -> Option<&String> {
        match group.kind {
            GroupKind::UrlTest | GroupKind::Fallback => self.fixed(name),
            GroupKind::Select | GroupKind::LoadBalance => None,
        }
    }

    fn member<'a>(&'a self, name: &str, group: &'a ProxyGroup) -> Option<&'a String> {
        self.groups
            .get(name)
            .map(|choice| &choice.member)
            .or_else(|| group.members.first())
    }
}

#[derive(Default)]
struct GroupCounters {
    shared: AtomicU64,
    filtered_udp: AtomicU64,
    /// Sticky-session pins, retained across reloads and bounded per group.
    sticky: Mutex<balance::StickySessions>,
}

#[derive(Clone, Copy)]
enum Rotation {
    Shared,
    FilteredUdp,
}

/// State that survives a reload and is shared by every snapshot.
pub(crate) struct SharedState {
    sockets: OutboundSockets,
    #[cfg(target_os = "linux")]
    isolated_exec: bool,
    #[cfg(target_os = "linux")]
    isolated_policy: Option<quality::Policy>,
    // Capture identity and the optional route monitor survive pin changes on reload.
    #[cfg(target_os = "linux")]
    egress: OnceLock<Arc<Egress>>,
    tracker: Arc<Tracker>,
    health: Arc<HealthState>,
    udp_epoch: Instant,
    hysteria2_udp: Arc<xudao_proxy::Hysteria2UdpStats>,
    /// One limit shared by group and provider health checks.
    health_probes: Arc<Semaphore>,
    domain_map: Arc<DomainMap>,
    /// Bound outstanding blocking work across routing snapshot reloads.
    socket_workers: Arc<Semaphore>,
    process_name_workers: Arc<Semaphore>,
    process_resolver: Arc<dyn ProcessResolver>,
    /// Round-robin counters for load-balance groups.
    group_counters: RwLock<HashMap<String, GroupCounters>>,
    /// Build generation that owns sticky pins; only the newest build may write.
    balance_generation: AtomicU64,
    #[cfg(test)]
    health_task_peak: std::sync::atomic::AtomicUsize,
}

struct RetainedHealth {
    outbounds: BTreeSet<String>,
    changed_provider: Option<String>,
}

impl SharedState {
    fn new() -> Self {
        Self {
            sockets: OutboundSockets::default(),
            #[cfg(target_os = "linux")]
            isolated_exec: false,
            #[cfg(target_os = "linux")]
            isolated_policy: None,
            #[cfg(target_os = "linux")]
            egress: OnceLock::new(),
            tracker: Arc::new(Tracker::new(MAX_TRACKED_CONNECTIONS)),
            health: Arc::new(HealthState::new()),
            udp_epoch: Instant::now(),
            hysteria2_udp: Arc::default(),
            health_probes: Arc::new(Semaphore::new(MAX_CONCURRENT_HEALTH_PROBES)),
            domain_map: Arc::new(DomainMap::new()),
            socket_workers: Arc::new(Semaphore::new(SOCKET_WORKERS)),
            process_name_workers: Arc::new(Semaphore::new(PROCESS_NAME_WORKERS)),
            process_resolver: xudao_datapath::process::platform_process_resolver(),
            group_counters: RwLock::new(HashMap::new()),
            balance_generation: AtomicU64::new(0),
            #[cfg(test)]
            health_task_peak: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[cfg(target_os = "linux")]
    fn isolated_policy(&self) -> Option<&quality::Policy> {
        if self.isolated_exec {
            self.isolated_policy.as_ref()
        } else {
            None
        }
    }

    fn update_group_counters(&self, groups: &BTreeMap<String, ProxyGroup>, generation: u64) {
        let mut counters = self
            .group_counters
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        counters.retain(|name, _| {
            groups
                .get(name)
                .is_some_and(|group| group.kind == GroupKind::LoadBalance)
        });
        for (name, group) in groups {
            if group.kind != GroupKind::LoadBalance {
                continue;
            }
            let counters = counters.entry(name.clone()).or_default();
            counters
                .sticky
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .adopt(group, generation);
        }
    }

    /// Drop runtime health state for proxies and groups that no longer exist.
    fn retain_health(
        &self,
        state: &EngineState,
        previous: &EngineState,
        track_provider: bool,
    ) -> RetainedHealth {
        let mut outbounds = BTreeSet::new();
        let mut changed_provider = None;
        let mut ambiguous = false;
        for (name, config) in &state.config.outbounds {
            match previous.config.outbounds.get(name) {
                Some(old) if old == config => {
                    outbounds.insert(name.clone());
                    // Copy at publication. Late feedback stays on the retired snapshot.
                    if let Some(next) = state.outbounds.get(name).and_then(|leaf| leaf.udp.as_ref())
                        && let Some(old) = previous
                            .outbounds
                            .get(name)
                            .and_then(|leaf| leaf.udp.as_ref())
                    {
                        next.inherit(old);
                    }
                }
                Some(_) if track_provider => {
                    match (
                        state.provider_nodes.get(name),
                        previous.provider_nodes.get(name),
                    ) {
                        (Some(new_owner), Some(old_owner)) if new_owner == old_owner => {
                            match &changed_provider {
                                Some(owner) if owner != new_owner => ambiguous = true,
                                Some(_) => {}
                                None => changed_provider = Some(new_owner.clone()),
                            }
                        }
                        _ => ambiguous = true,
                    }
                }
                _ => {}
            }
        }
        self.health.retain(&outbounds, &state.groups);
        RetainedHealth {
            outbounds,
            changed_provider: if ambiguous { None } else { changed_provider },
        }
    }
}

struct Route<'a> {
    outbound_name: &'a str,
    outbound: &'a ProxyOutbound,
    groups: Vec<String>,
    rule: Option<String>,
    tcp: Option<tcp::Retry<'a>>,
    udp: Option<udp_route::Feedback<'a>>,
}

struct LazyActivation {
    activated: AtomicBool,
    notify: Notify,
}

impl LazyActivation {
    fn new(lazy: bool) -> Option<Self> {
        lazy.then(|| Self {
            activated: AtomicBool::new(false),
            notify: Notify::new(),
        })
    }

    fn activate(&self) -> bool {
        if self.is_active() || self.activated.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.notify.notify_one();
        true
    }

    fn is_active(&self) -> bool {
        self.activated.load(Ordering::Acquire)
    }
}

struct GroupHealthPlan {
    settings: ProbeSettings,
    activation: Option<LazyActivation>,
    /// Interned per build; only the immutable membership is shared.
    targets: Arc<BTreeSet<String>>,
    shared_providers: BTreeSet<String>,
    /// Provider-owned nodes that require a distinct check for this group.
    overrides: Arc<BTreeSet<String>>,
    observations: HealthState,
    url_test_refresh: Mutex<()>,
    scoped_backup: bool,
    tcp_preference: arc_swap::ArcSwapOption<tcp::Preference>,
}

#[derive(Clone, Copy)]
struct HealthView<'a> {
    group: Option<&'a GroupHealthPlan>,
    max_failed_times: u32,
    activate_nested_groups: bool,
}

struct ProviderHealthPlan {
    settings: ProbeSettings,
    activation: Option<LazyActivation>,
    nodes: BTreeSet<String>,
    url_test_groups: Vec<String>,
}

pub struct RunningServer {
    addresses: Vec<(String, SocketAddr)>,
    handles: Vec<JoinHandle<()>>,
    generation: Arc<Mutex<RunningGeneration>>,
    _start_guard: OwnedMutexGuard<()>,
}

/// Pin the published snapshot a reload was prepared from. Publication refuses
/// the candidate when another generation was published in the meantime.
pub struct ReloadToken(Arc<EngineState>);

impl ReloadToken {
    pub(crate) fn state(&self) -> Arc<EngineState> {
        Arc::clone(&self.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReloadPolicy {
    Standard,
    Provider,
    RefreshProfile,
    SwitchProfile,
}

struct RunningControl {
    generation: Weak<Mutex<RunningGeneration>>,
    updates: ProviderUpdates,
    dashboard: Option<Arc<dashboard::DashboardControl>>,
}

#[derive(Clone, Copy, Default)]
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
struct ScopeState {
    resume: bool,
    touched: bool,
}

#[derive(Clone, Copy, Default)]
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
struct KernelStage {
    tc: ScopeState,
    local: ScopeState,
}

#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
impl KernelStage {
    fn any_touched(self) -> bool {
        self.tc.touched || self.local.touched
    }

    fn set(&mut self, scope: KernelScope, state: ScopeState) {
        match scope {
            KernelScope::Tc => self.tc = state,
            KernelScope::Local => self.local = state,
        }
    }
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
struct ScopeFailure {
    touched: bool,
    error: EbpfError,
}

#[derive(Clone, Copy)]
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
enum KernelScope {
    Tc,
    Local,
}

/// Control-plane ownership of resources that follow a published snapshot.
/// Traffic handlers never take this lock.
pub(crate) struct RunningGeneration {
    engine: Arc<Engine>,
    /// Actual bound listener addresses, including ephemeral ports.
    listeners: Vec<(String, SocketAddr)>,
    health_handles: Vec<JoinHandle<()>>,
    embedded: bool,
    // Declared before the datapath fields so its `Drop` runs after packet tasks
    // are aborted in `Drop` and before the TPROXY/TUN nft tables are removed.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    ebpf: Option<EbpfServer>,
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    local_ebpf: Option<LocalTcpServer>,
    #[cfg(test)]
    #[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
    restore_attempts: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    #[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
    restore_scope_attempts: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(target_os = "linux")]
    _tproxy: Vec<xudao_datapath::tproxy::TproxyServer>,
    #[cfg(target_os = "linux")]
    _hybrid: Option<xudao_datapath::tun::HybridServer>,
    #[cfg(target_os = "linux")]
    fake_capture_pending: bool,
    #[cfg(target_os = "linux")]
    _egress: Option<EgressMonitor>,
    dns: Option<DnsService<EngineState>>,
    refresh: Option<ProviderRefreshTask>,
    #[cfg(target_os = "linux")]
    geo_refresh: Option<GeoRefreshTask>,
    observer: Option<ReloadNotifier>,
}

impl RunningServer {
    fn new(
        addresses: Vec<(String, SocketAddr)>,
        handles: Vec<JoinHandle<()>>,
        mut live: RunningGeneration,
        start_guard: OwnedMutexGuard<()>,
    ) -> Self {
        live.listeners = addresses.clone();
        let config = live.engine.config();
        let generation = Arc::new(Mutex::new(live));
        generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .start_updates(&config, Arc::downgrade(&generation));
        Self {
            addresses,
            handles,
            generation,
            _start_guard: start_guard,
        }
    }

    /// The live traffic handler and administrative handle shared across reloads.
    pub fn engine(&self) -> Arc<Engine> {
        Arc::clone(
            &self
                .generation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .engine,
        )
    }

    pub fn addresses(&self) -> &[(String, SocketAddr)] {
        &self.addresses
    }

    /// Apply a validated configuration without restarting the process.
    ///
    /// The new snapshot is built and validated before it is published. Changes
    /// to listener or datapath topology, including the `[ebpf]` section, and to
    /// the Linux daemon's `max_tcp_connections` setting are rejected with
    /// [`CoreError::RestartRequired`]. Rules, outbounds, groups, DNS contents,
    /// sniffer settings, mode, geo data, and fast-path rule maps apply in process. The DNS
    /// listening socket and the TPROXY/TUN servers keep running and pick up
    /// the new snapshot through the shared [`Engine`] handle.
    ///
    /// With the `ebpf` feature, the fast path is a barrier around the userspace
    /// swap: the new plan is installed while the kernel path is disabled and
    /// before the snapshot is stored, then resumed afterwards. A failure before
    /// the store keeps the old snapshot and may suspend acceleration. A
    /// resume failure after the store logs `ebpf.reload.degraded` and keeps the
    /// new snapshot with eBPF disabled. DNS, group, health, and provider-refresh
    /// updates only run after every fallible barrier decision has succeeded.
    pub fn reload(&mut self, config: Config) -> Result<(), CoreError> {
        self.reload_loaded(config, ReloadPolicy::Standard)
    }

    /// Refreshing the same embedded profile retains valid selections and a live
    /// mode override. Switching profiles starts with the new profile's defaults.
    pub fn reload_embedded_profile(
        &mut self,
        config: Config,
        same_profile: bool,
    ) -> Result<(), CoreError> {
        let policy = if same_profile {
            ReloadPolicy::RefreshProfile
        } else {
            ReloadPolicy::SwitchProfile
        };
        self.reload_loaded(config, policy)
    }

    fn reload_loaded(&mut self, config: Config, policy: ReloadPolicy) -> Result<(), CoreError> {
        let source = config.provider_source.clone();
        self.reload_inner(config, policy, || {
            ProviderCachePublication::for_loaded(source.as_deref())
        })
    }

    /// Install a prepared load and its staged caches as one generation.
    pub fn reload_prepared(&mut self, prepared: PreparedConfig) -> Result<(), CoreError> {
        let generation = Arc::downgrade(&self.generation);
        let mut live = self
            .generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        live.reload_prepared_locked(prepared, &generation, None)
    }

    /// Install a prepared load only when the caller's [`ReloadToken`] still
    /// matches the published generation. A newer publication wins instead of
    /// being overwritten by a stale candidate.
    pub fn reload_prepared_from(
        &mut self,
        prepared: PreparedConfig,
        token: &ReloadToken,
    ) -> Result<(), CoreError> {
        let generation = Arc::downgrade(&self.generation);
        let mut live = self
            .generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        live.reload_prepared_locked(prepared, &generation, Some(token))
    }

    #[cfg(test)]
    fn reload_with(
        &mut self,
        config: Config,
        publish: impl FnOnce() -> Result<ProviderCachePublication, ConfigError>,
    ) -> Result<(), CoreError> {
        self.reload_inner(config, ReloadPolicy::Standard, publish)
    }

    fn reload_inner(
        &mut self,
        config: Config,
        policy: ReloadPolicy,
        publish: impl FnOnce() -> Result<ProviderCachePublication, ConfigError>,
    ) -> Result<(), CoreError> {
        let generation = Arc::downgrade(&self.generation);
        let mut live = self
            .generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        live.reload_locked(config, policy, publish, &generation, None)
    }

    /// Only live Linux capture or guarded acceleration needs a periodic check.
    pub fn monitors_datapath(&self) -> bool {
        let live = self
            .generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        #[cfg(target_os = "linux")]
        if live._hybrid.is_some() || !live._tproxy.is_empty() {
            return true;
        }
        live.monitors_fast_path()
    }

    /// Serialize the blocking kernel queries with reload and provider updates.
    pub async fn check_datapath(&mut self) -> Result<(), CoreError> {
        let generation = Arc::clone(&self.generation);
        tokio::task::spawn_blocking(move || {
            let mut live = generation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            #[cfg(target_os = "linux")]
            {
                let capture_error = |error| match error {
                    xudao_datapath::DataPathError::RouteCapture(_) => {
                        CoreError::RouteCapture(error)
                    }
                    _ => CoreError::Capture(error),
                };
                if live.fake_capture_pending {
                    // A failed post-handoff refinement leaves the safe staged
                    // union in place. Retry from the live allocator once. A
                    // second failure follows normal capture-loss shutdown.
                    let current = live.current();
                    live.refine_fake_capture(&current)?;
                }
                if let Some(hybrid) = &mut live._hybrid {
                    hybrid.release_expired_fake_ip_guard();
                    hybrid.check_capture().map_err(capture_error)?;
                }
                for server in &live._tproxy {
                    server.check_capture().map_err(capture_error)?;
                }
            }
            live.check_fast_path()
        })
        .await
        .map_err(CoreError::DatapathWorker)?
    }

    pub fn monitors_fast_path(&self) -> bool {
        self.generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .monitors_fast_path()
    }

    pub fn check_fast_path(&mut self) -> Result<(), CoreError> {
        self.generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .check_fast_path()
    }

    pub fn shutdown(self) {
        drop(self);
    }
}

impl RunningGeneration {
    /// The reload transaction. The caller holds the generation lock.
    fn reload_locked(
        &mut self,
        config: Config,
        policy: ReloadPolicy,
        publish: impl FnOnce() -> Result<ProviderCachePublication, ConfigError>,
        generation: &Weak<Mutex<Self>>,
        token: Option<&ReloadToken>,
    ) -> Result<(), CoreError> {
        let current = self.engine.current();
        if token.is_some_and(|token| !Arc::ptr_eq(&token.0, &current)) {
            return Err(CoreError::StaleReload);
        }
        // Compare the effective topology, including the same optional fallbacks
        // used when the caller passed its original Config to Engine::new.
        #[cfg(target_os = "linux")]
        let mut config = config;
        #[cfg(target_os = "linux")]
        normalize_tun_ebpf(&mut config)?;
        validate_reload_topology(&current.config, &config, self.embedded)?;
        if self.embedded {
            validate_embedded_config(&config)?;
            require_embedded_socket_protection(&self.engine.shared.sockets)?;
        } else if policy != ReloadPolicy::Standard {
            return Err(CoreError::Unsupported(
                "profile reload requires an embedded server".into(),
            ));
        }
        // A full reload cannot share mutable allocator or transport state.
        // Read the predecessor only to stage exclusions for outstanding DNS answers.
        let state = EngineState::build_staged(
            config,
            Arc::clone(&self.engine.shared),
            None,
            Some(&current.resolver),
            None,
        )?;
        if policy == ReloadPolicy::RefreshProfile {
            let mode = current.mode();
            if mode != current.profile_mode {
                state.set_mode(mode, None).map_err(CoreError::Unsupported)?;
            }
        }
        let staged = self.prepare_kernel(&current, &state)?;
        let _publication = self.publish_reload(&current, staged, publish)?;
        current.retire();
        self.install_state(&current, &state, staged, policy);
        self.start_updates(&state.config, generation.clone());
        Ok(())
    }

    /// Install a prepared configuration while the caller already holds the
    /// generation lock, for dashboard reloads.
    pub(crate) fn reload_prepared_locked(
        &mut self,
        prepared: PreparedConfig,
        generation: &Weak<Mutex<Self>>,
        token: Option<&ReloadToken>,
    ) -> Result<(), CoreError> {
        let config = prepared.loaded.config.clone();
        self.reload_locked(
            config,
            ReloadPolicy::Standard,
            || {
                let publication = prepared.begin_publication()?;
                publication.publish(prepared)?;
                Ok(publication)
            },
            generation,
            token,
        )
    }

    fn start_updates(&mut self, config: &Config, generation: Weak<Mutex<Self>>) {
        let task = ProviderRefreshTask::spawn(
            config,
            &self.engine,
            generation.clone(),
            self.observer.clone(),
        );
        // A dashboard controller survives reloads and provider refreshes.
        let dashboard = self
            .engine
            .running
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|control| control.dashboard.clone());
        // Enqueueing a PUT must not block a Tokio thread on fsync or reload.
        *self
            .engine
            .running
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(RunningControl {
            generation: generation.clone(),
            updates: task.updates(),
            dashboard,
        });
        self.refresh = Some(task);
        #[cfg(target_os = "linux")]
        {
            let pending = GeoDatabase::ALL
                .into_iter()
                .any(|db| config.geo_pending(db));
            self.geo_refresh = (!self.embedded && (pending || config.geo_refresh_enabled()))
                .then(|| GeoRefreshTask::spawn(Arc::downgrade(&self.engine), generation));
        }
    }

    pub(crate) fn current(&self) -> Arc<EngineState> {
        self.engine.current()
    }

    pub(crate) fn install_provider(
        &mut self,
        current: &Arc<EngineState>,
        mut prepared: PreparedProviderUpdate,
        state: Option<Arc<EngineState>>,
    ) -> Result<ProviderCacheStatus, ProviderRefreshError> {
        if self.refresh.is_none() || !Arc::ptr_eq(current, &self.engine.current()) {
            return Err(crate::provider_refresh::retired());
        }
        let Some(state) = state else {
            return prepared.publish(|| {});
        };
        if state.config.mode != current.mode() {
            return Err(ProviderRefreshError::new(
                "provider-generation-conflict",
                "routing mode changed during provider validation",
            ));
        }
        let staged = self.prepare_data_kernel(current, &state).map_err(|_| {
            ProviderRefreshError::new(
                "provider-generation-rejected",
                "kernel rejected the provider routing generation",
            )
        })?;
        let warnings = std::mem::take(&mut prepared.warnings);
        prepared
            .publish(|| self.install_data_state(current, &state, staged))
            .inspect_err(|_| self.restore_kernel(current, staged))?;
        for warning in warnings {
            tracing::warn!(code = "provider-candidate-warning", "{warning}");
        }
        Ok(ProviderCacheStatus::Changed)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn install_geo(
        &mut self,
        current: &Arc<EngineState>,
        prepared: PreparedGeoUpdate,
        state: &Arc<EngineState>,
    ) -> Result<bool, CoreError> {
        if !Arc::ptr_eq(current, &self.engine.current()) || state.config.mode != current.mode() {
            return Ok(false);
        }
        let staged = self.prepare_data_kernel(current, state)?;
        prepared
            .publish(|| {
                Self::retire_and_inherit_health(current, state);
                self.install_state(current, state, staged, ReloadPolicy::Standard);
            })
            .inspect_err(|_| self.restore_kernel(current, staged))?;
        Ok(true)
    }

    /// Commit a changed provider only after the cache publication has succeeded.
    fn install_data_state(
        &mut self,
        current: &EngineState,
        state: &Arc<EngineState>,
        staged: KernelStage,
    ) {
        Self::retire_and_inherit_health(current, state);
        self.install_state(current, state, staged, ReloadPolicy::Provider);
    }

    fn retire_and_inherit_health(current: &EngineState, state: &EngineState) {
        current.retire();
        // Preserve first-use activation across provider and geo updates.
        for (name, previous) in &current.provider_health {
            if previous
                .activation
                .as_ref()
                .is_some_and(LazyActivation::is_active)
            {
                state.activate_provider(name);
            }
        }
        for (name, previous) in &current.group_health {
            if previous
                .activation
                .as_ref()
                .is_some_and(LazyActivation::is_active)
            {
                state.activate_group(name);
            }
            if let Some(plan) = state.group_health.get(name)
                && plan.settings == previous.settings
            {
                plan.observations
                    .inherit_entries(&previous.observations, |node| {
                        plan.overrides.contains(node)
                            && state.config.outbounds.get(node)
                                == current.config.outbounds.get(node)
                    });
            }
        }
    }

    fn prepare_data_kernel(
        &mut self,
        current: &EngineState,
        state: &EngineState,
    ) -> Result<KernelStage, CoreError> {
        if current.needs_kernel_update(state) {
            return self.prepare_kernel(current, state);
        }
        // An unchanged eBPF plan does not establish that the live nft sets
        // still cover the allocator shared by a provider or geo publication.
        #[cfg(target_os = "linux")]
        if !self.embedded && (!current.fake_capture.is_empty() || self.fake_capture_pending) {
            self.refine_fake_capture(current)?;
        }
        Ok(KernelStage::default())
    }

    fn prepare_kernel(
        &mut self,
        _previous: &EngineState,
        _state: &EngineState,
    ) -> Result<KernelStage, CoreError> {
        _state.validate_live_fake_ip()?;
        if self.embedded {
            return Ok(KernelStage::default());
        }
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        let staged = self.prepare_fast_path_reload(_previous, _state, _state.mode())?;
        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
        let staged = {
            #[cfg(target_os = "linux")]
            reject_unsupported_fast_path(_state)?;
            KernelStage::default()
        };
        #[cfg(target_os = "linux")]
        if let Err(error) = set_fake_capture(
            self._hybrid.as_mut(),
            &mut self._tproxy,
            _state,
            Some(_previous),
        ) {
            self.restore_kernel(_previous, staged);
            return Err(error);
        }
        Ok(staged)
    }

    #[cfg(target_os = "linux")]
    fn refine_fake_capture(&mut self, state: &EngineState) -> Result<(), CoreError> {
        let result = set_fake_capture(self._hybrid.as_mut(), &mut self._tproxy, state, None);
        self.fake_capture_pending = result.is_err();
        result
    }

    fn restore_kernel(&mut self, _previous: &EngineState, _staged: KernelStage) {
        #[cfg(target_os = "linux")]
        if let Err(error) = self.refine_fake_capture(_previous) {
            tracing::error!(%error, "cannot restore the previous Fake-IP capture ranges");
        }
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        if _staged.any_touched() {
            // A reload stages generations and suspends admissions even when the
            // plan value is unchanged. Restore only the scopes that may have
            // changed; validation failures against an untouched active scope
            // must not reinstall it or advance its generation.
            self.restore_previous_plan(_previous, _staged);
        }
    }

    fn publish_reload<T>(
        &mut self,
        previous: &EngineState,
        staged: KernelStage,
        publish: impl FnOnce() -> Result<T, ConfigError>,
    ) -> Result<T, ConfigError> {
        publish().inspect_err(|_| self.restore_kernel(previous, staged))
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    fn resume_kernel(&mut self, stage: KernelStage) {
        if stage.tc.resume
            && let Some(server) = self.ebpf.as_mut()
            && let Err(error) = server.resume()
        {
            log_degraded_reload(&error);
        }
        if stage.local.resume
            && let Some(server) = self.local_ebpf.as_mut()
            && let Err(error) = server.resume()
        {
            log_degraded_reload(&error);
        }
    }

    /// Restore the still-live userspace snapshot without publishing a candidate.
    /// Only scopes marked in `selection` are attempted, so an early validation
    /// failure on one scope does not churn another unaffected live scope. Scope
    /// preparation never calls this method, which keeps restoration free of
    /// recursion and retry loops.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    fn restore_previous_plan(&mut self, previous: &EngineState, selection: KernelStage) {
        if !selection.any_touched() {
            return;
        }
        #[cfg(test)]
        self.restore_attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let ebpf = &previous.config.ebpf;
        if !ebpf.enable {
            return;
        }
        let Some(plan) = previous.effective_plan() else {
            let (_, result) = self.degrade_kernel_scopes(selection);
            if let Err(error) = result {
                tracing::warn!(
                    code = error.code(),
                    %error,
                    "could not quiesce eBPF scopes while restoring the previous snapshot"
                );
            }
            return;
        };

        let mut resume = KernelStage::default();
        if selection.tc.touched && ebpf.attachment_requested() {
            #[cfg(test)]
            self.restore_scope_attempts
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            match self.prepare_tc_scope(&previous.config, plan, false) {
                Ok(state) => resume.tc = state,
                Err(failure) => {
                    tracing::warn!(
                        code = failure.error.code(),
                        error = %failure.error,
                        "could not restore the forwarded eBPF scope"
                    );
                    if let Some(server) = self.ebpf.as_mut()
                        && let Err(cleanup) = server.degrade()
                    {
                        tracing::warn!(
                            code = cleanup.code(),
                            %cleanup,
                            "could not quiesce the forwarded eBPF scope after a restore failure"
                        );
                    }
                }
            }
        }
        if selection.local.touched && ebpf.local_tcp_requested() {
            #[cfg(test)]
            self.restore_scope_attempts
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            match self.prepare_local_scope(plan, false) {
                Ok(state) => resume.local = state,
                Err(failure) => {
                    tracing::warn!(
                        code = failure.error.code(),
                        error = %failure.error,
                        "could not restore the local-output TCP scope"
                    );
                    if let Some(server) = self.local_ebpf.as_mut()
                        && let Err(cleanup) = server.degrade()
                    {
                        tracing::warn!(
                            code = cleanup.code(),
                            %cleanup,
                            "could not quiesce the local-output TCP scope after a restore failure"
                        );
                    }
                }
            }
        }
        self.resume_kernel(resume);
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    fn record_scope(
        &mut self,
        previous: &EngineState,
        stage: &mut KernelStage,
        scope: KernelScope,
        result: Result<ScopeState, ScopeFailure>,
    ) -> Result<(), EbpfError> {
        match result {
            Ok(state) => {
                stage.set(scope, state);
                Ok(())
            }
            Err(failure) => {
                stage.set(
                    scope,
                    ScopeState {
                        resume: false,
                        touched: failure.touched,
                    },
                );
                // Restore only scopes that may have changed: an earlier scope
                // staged in this candidate or the failing scope when its own
                // failure was after a mutation. An untouched active scope is
                // left exactly as it is.
                if stage.any_touched() {
                    self.restore_previous_plan(previous, *stage);
                }
                Err(failure.error)
            }
        }
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    fn degrade_kernel_scopes(
        &mut self,
        selection: KernelStage,
    ) -> (KernelStage, Result<(), EbpfError>) {
        let mut touched = KernelStage::default();
        let mut result = Ok(());
        if selection.tc.touched
            && let Some(server) = self.ebpf.as_mut()
        {
            touched.tc.touched = true;
            if let Err(error) = server.degrade() {
                result = Err(error);
            }
        }
        if selection.local.touched
            && let Some(server) = self.local_ebpf.as_mut()
        {
            touched.local.touched = true;
            if let Err(error) = server.degrade() {
                result = Err(error);
            }
        }
        (touched, result)
    }

    fn install_state(
        &mut self,
        current: &EngineState,
        state: &Arc<EngineState>,
        _staged: KernelStage,
        policy: ReloadPolicy,
    ) {
        if policy == ReloadPolicy::SwitchProfile {
            state.initialize_groups(&Selections::default());
        } else {
            // Provider and geo candidates may predate the latest selection. Both
            // callers have fenced writes to the retiring generation.
            state.initialize_groups(&current.group_selection.load());
        }
        let retained =
            self.engine
                .shared
                .retain_health(state, current, policy == ReloadPolicy::Provider);
        if policy == ReloadPolicy::Provider {
            #[cfg(target_os = "linux")]
            state.restore_recovered_saved_selections(current);
            state.inherit_provider_backups(current);
            if let Some(provider) = retained.changed_provider.as_deref() {
                state.drop_replaced_winner(current, &retained.outbounds, provider);
            }
        }
        // Retire the old allocator only after all fallible checks and group work.
        // Provider and geo updates already share it, so handoff is a no-op there.
        state.resolver.inherit_fake_ip(&current.resolver);
        // All active and potentially held networks were staged before publication.
        // Failure to refine them to exact deadlines leaves conservative capture.
        #[cfg(target_os = "linux")]
        if let Err(error) = self.refine_fake_capture(state) {
            tracing::warn!(%error, "retaining staged Fake-IP capture ranges");
        }
        // New flows must see the reverse map before DNS can issue its first new answer.
        self.engine.state.store(Arc::clone(state));
        if let Some(dns) = &self.dns {
            dns.replace_resolver(Arc::clone(state));
        }
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        self.resume_kernel(_staged);
        for handle in self.health_handles.drain(..) {
            handle.abort();
        }
        self.health_handles = spawn_health_loops(state);
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    fn prepare_fast_path_reload(
        &mut self,
        previous: &EngineState,
        state: &EngineState,
        mode: Mode,
    ) -> Result<KernelStage, CoreError> {
        let ebpf = &state.config.ebpf;
        if !ebpf.enable {
            return Ok(KernelStage::default());
        }
        let tc_requested = ebpf.attachment_requested();
        let local_conflict = strict_local_tcp_conflict(&state.config);
        if local_conflict {
            let error = local_strict_route_error();
            tracing::warn!(
                code = error.code(),
                %error,
                required = ebpf.require,
                "local-output TCP DIRECT admission unavailable"
            );
            if ebpf.require {
                return Err(CoreError::Ebpf { source: error });
            }
        }
        let local_requested = ebpf.local_tcp_requested() && !local_conflict;
        if !tc_requested && !local_requested {
            return Ok(KernelStage::default());
        }
        let required = ebpf.require;
        let Some(plan) = state.plan_for_mode(mode) else {
            let error = EbpfError::PlanUnsupported {
                message: "configuration has no usable fast-path plan".into(),
            };
            if required {
                // Strict preflight: no scope has been touched, so do not
                // reinstall or advance the live generation.
                tracing::error!(code = error.code(), %error, "eBPF reload rejected");
                return Err(CoreError::Ebpf { source: error });
            }
            let selection = KernelStage {
                tc: ScopeState {
                    resume: false,
                    touched: tc_requested,
                },
                local: ScopeState {
                    resume: false,
                    touched: local_requested,
                },
            };
            let (degraded, result) = self.degrade_kernel_scopes(selection);
            if let Err(source) = result {
                self.restore_previous_plan(previous, degraded);
                return Err(CoreError::Ebpf { source });
            }
            if mode == Mode::Rule {
                log_degraded_reload(&error);
            }
            return Ok(degraded);
        };

        let mut stage = KernelStage::default();
        if tc_requested {
            let result = self.prepare_tc_scope(&state.config, plan, required);
            self.record_scope(previous, &mut stage, KernelScope::Tc, result)
                .map_err(|source| CoreError::Ebpf { source })?;
        }
        if local_requested {
            let result = self.prepare_local_scope(plan, required);
            self.record_scope(previous, &mut stage, KernelScope::Local, result)
                .map_err(|source| CoreError::Ebpf { source })?;
        }
        Ok(stage)
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    fn prepare_tc_scope(
        &mut self,
        config: &Config,
        plan: &FastPathPlan,
        required: bool,
    ) -> Result<ScopeState, ScopeFailure> {
        let Some(server) = self.ebpf.as_mut() else {
            return match attach_tc_paused(config, plan, self._hybrid.as_ref(), false) {
                Ok(server) => {
                    self.ebpf = Some(server);
                    Ok(ScopeState {
                        resume: true,
                        touched: true,
                    })
                }
                Err(error) => {
                    if required {
                        tracing::error!(code = error.code(), %error, "eBPF reload rejected");
                        Err(ScopeFailure {
                            touched: false,
                            error,
                        })
                    } else {
                        log_degraded_reload(&error);
                        Ok(ScopeState {
                            resume: false,
                            touched: false,
                        })
                    }
                }
            };
        };
        match server.stage_with_hybrid(plan, self._hybrid.as_ref()) {
            Ok(()) => Ok(ScopeState {
                resume: true,
                touched: true,
            }),
            Err(failure) => {
                let StageFailure { touched, error } = failure;
                let can_fallback = matches!(
                    &error,
                    EbpfError::PlanUnsupported { .. }
                        | EbpfError::RedirectRoute { .. }
                        | EbpfError::MarkConflict { .. }
                        | EbpfError::AttachInterface { .. }
                );
                if required || !can_fallback {
                    tracing::error!(code = error.code(), %error, "eBPF reload rejected");
                    return Err(ScopeFailure { touched, error });
                }
                match server.degrade() {
                    Ok(()) => {
                        log_degraded_reload(&error);
                        Ok(ScopeState {
                            resume: false,
                            touched: true,
                        })
                    }
                    Err(cleanup) => Err(ScopeFailure {
                        touched: true,
                        error: cleanup,
                    }),
                }
            }
        }
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    fn prepare_local_scope(
        &mut self,
        plan: &FastPathPlan,
        required: bool,
    ) -> Result<ScopeState, ScopeFailure> {
        let Some(server) = self.local_ebpf.as_mut() else {
            return match LocalTcpServer::start_paused(plan) {
                Ok(server) => {
                    self.local_ebpf = Some(server);
                    Ok(ScopeState {
                        resume: true,
                        touched: true,
                    })
                }
                Err(error) => {
                    if required {
                        tracing::error!(code = error.code(), %error, "local-output TCP admission rejected");
                        Err(ScopeFailure {
                            touched: false,
                            error,
                        })
                    } else {
                        log_degraded_reload(&error);
                        Ok(ScopeState {
                            resume: false,
                            touched: false,
                        })
                    }
                }
            };
        };
        match server.stage(plan) {
            Ok(()) => Ok(ScopeState {
                resume: true,
                touched: true,
            }),
            Err(failure) => {
                let StageFailure { touched, error } = failure;
                if required {
                    tracing::error!(code = error.code(), %error, "local-output TCP admission rejected");
                    return Err(ScopeFailure { touched, error });
                }
                // A failed degrade is fatal: the old admission could still
                // bypass userspace under the new snapshot.
                match server.degrade() {
                    Ok(()) => {
                        log_degraded_reload(&error);
                        Ok(ScopeState {
                            resume: false,
                            touched: true,
                        })
                    }
                    Err(cleanup) => Err(ScopeFailure {
                        touched: true,
                        error: cleanup,
                    }),
                }
            }
        }
    }

    /// Whether the live fast path needs periodic admission and delivery checks.
    pub fn monitors_fast_path(&self) -> bool {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        return self.ebpf.as_ref().is_some_and(EbpfServer::guarded_active)
            || self.local_ebpf.as_ref().is_some_and(LocalTcpServer::active);
        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
        false
    }

    /// Suspend acceleration on loss of the namespace reservation or delivery path.
    pub fn check_fast_path(&mut self) -> Result<(), CoreError> {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            let required = self.engine.current().config.ebpf.require;
            let mut fatal = None;
            if let Some(server) = self.ebpf.as_mut()
                && server.guarded_active()
                && let Err(error) = server.revalidate_guarded(self._hybrid.as_ref())
            {
                tracing::warn!(code = error.code(), %error, "eBPF delivery prerequisites changed");
                server
                    .degrade()
                    .map_err(|source| CoreError::Ebpf { source })?;
                if matches!(
                    error,
                    EbpfError::RedirectRoute { .. } | EbpfError::NftHook { .. }
                ) || required
                {
                    fatal = Some(error);
                }
            }
            if let Some(server) = self.local_ebpf.as_mut()
                && server.active()
                && let Err(error) = server.revalidate()
            {
                tracing::warn!(code = error.code(), %error, "local-output TCP admission prerequisites changed");
                server
                    .degrade()
                    .map_err(|source| CoreError::Ebpf { source })?;
                if required {
                    fatal = Some(error);
                }
            }
            if let Some(error) = fatal {
                return Err(CoreError::Ebpf { source: error });
            }
        }
        Ok(())
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        for handle in &self.handles {
            handle.abort();
        }
        let mut live = self
            .generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut running = live
            .engine
            .running
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if running
            .as_ref()
            .is_some_and(|control| control.generation.ptr_eq(&Arc::downgrade(&self.generation)))
        {
            *running = None;
        }
        drop(running);
        live.refresh = None;
        #[cfg(target_os = "linux")]
        {
            live.geo_refresh = None;
        }
        for handle in &live.health_handles {
            handle.abort();
        }
        if live.embedded {
            // A provider worker can still hold the generation while it retires.
            // Close the embedded listener with the server owner.
            live.dns = None;
        }
    }
}

fn spawn_health_loops(state: &Arc<EngineState>) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::new();
    for (name, plan) in &state.group_health {
        if plan.targets.is_empty() {
            continue;
        }
        let state = Arc::clone(state);
        let name = name.clone();
        handles.push(tokio::spawn(async move {
            state.run_group_health_loop(&name).await;
        }));
    }
    for (name, plan) in &state.provider_health {
        if plan.nodes.is_empty() {
            continue;
        }
        let state = Arc::clone(state);
        let name = name.clone();
        handles.push(tokio::spawn(async move {
            state.run_provider_health_loop(&name).await;
        }));
    }
    handles
}

/// Check the listener, admission and kernel settings fixed at startup.
fn validate_reload_topology(
    current: &Config,
    next: &Config,
    embedded: bool,
) -> Result<(), CoreError> {
    if sorted_inbounds(current, false) != sorted_inbounds(next, false) {
        return Err(CoreError::RestartRequired(
            "non-transparent inbound listener",
        ));
    }
    if sorted_inbounds(current, true) != sorted_inbounds(next, true) {
        return Err(CoreError::RestartRequired("transparent inbound listener"));
    }
    if !current.inbound_access_unchanged(next) {
        return Err(CoreError::RestartRequired("inbound access policy"));
    }
    if current.tun != next.tun {
        return Err(CoreError::RestartRequired("TUN"));
    }
    if current.ebpf != next.ebpf {
        return Err(CoreError::RestartRequired("eBPF topology"));
    }
    #[cfg(target_os = "linux")]
    if !embedded && current.max_tcp_connections != next.max_tcp_connections {
        return Err(CoreError::RestartRequired("max_tcp_connections"));
    }
    let listen = if embedded {
        embedded_dns_listen_addr
    } else {
        dns_listen_addr
    };
    if listen(&current.dns) != listen(&next.dns) || current.dns.enable != next.dns.enable {
        return Err(CoreError::RestartRequired("DNS listener"));
    }
    if embedded && current.log_level != next.log_level {
        return Err(CoreError::RestartRequired("log level"));
    }
    if outbound_mark_for(current) != outbound_mark_for(next) {
        return Err(CoreError::RestartRequired("outbound mark"));
    }
    Ok(())
}

fn sorted_inbounds(config: &Config, transparent: bool) -> Vec<&Inbound> {
    let mut inbounds: Vec<&Inbound> = config
        .inbounds
        .iter()
        .filter(|inbound| inbound.transparent == transparent)
        .collect();
    inbounds.sort_by(|left, right| left.name.cmp(&right.name));
    inbounds
}

fn has_capture_path(config: &Config) -> bool {
    config.tun.as_ref().is_some_and(|tun| tun.enable)
        || config.inbounds.iter().any(|inbound| inbound.transparent)
}

pub(crate) fn outbound_mark_for(config: &Config) -> Option<u32> {
    has_capture_path(config).then_some(xudao_datapath::OUTBOUND_MARK)
}

#[cfg(target_os = "linux")]
fn tcp_admission_limit(
    configured: Option<usize>,
    descriptor_limit: usize,
) -> Result<usize, CoreError> {
    let requested = configured.unwrap_or(8192);
    if !(1..=65_536).contains(&requested) {
        return Err(CoreError::InvalidConfig(
            "general.max_tcp_connections must be in 1..=65536 [max-tcp-connections]".into(),
        ));
    }
    Ok(requested.min(descriptor_limit))
}

/// Translate the mihomo general TCP settings into dialer policy.
pub(crate) fn tcp_options_for(config: &Config) -> TcpOptions {
    TcpOptions::new(
        config.tcp_concurrent.unwrap_or(false),
        keep_alive_options(config.keep_alive_idle_secs, config.keep_alive_interval_secs),
    )
}

/// mihomo enables TCP keep-alive with operating-system defaults unless
/// `disable-keep-alive` is set, and forces it off on Android.
fn keep_alive_options(idle: Option<u64>, interval: Option<u64>) -> Option<KeepAliveOptions> {
    if cfg!(target_os = "android") {
        return None;
    }
    Some(KeepAliveOptions::new(
        idle.filter(|secs| *secs != 0).map(Duration::from_secs),
        interval.filter(|secs| *secs != 0).map(Duration::from_secs),
    ))
}

fn dns_listen_addr(dns: &DnsConfig) -> SocketAddr {
    dns.listen
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 1053)))
}

fn embedded_dns_listen_addr(dns: &DnsConfig) -> SocketAddr {
    dns.listen.unwrap_or(EMBEDDED_DNS_LISTEN)
}

fn validate_embedded_config(config: &Config) -> Result<(), CoreError> {
    let unsupported = |feature: &str| CoreError::Unsupported(format!("{feature} in embedded mode"));
    if !config.inbounds.is_empty() || config.api.is_some() {
        return Err(unsupported("configured inbound listeners or control API"));
    }
    if !config.ebpf.interfaces.is_empty()
        || config.ebpf.local_tcp
        || config.ebpf.tcp_socket
        || config.ebpf.udp_socket
        || config.ebpf.require
        || config.ebpf.max_rules != EBPF_MAX_RULES_DEFAULT
    {
        return Err(unsupported("eBPF settings"));
    }
    if config
        .tun
        .as_ref()
        .is_some_and(|tun| tun.enable || !tun.route_exclude_address.is_empty())
        || config.routing_mark.is_some()
        || config.interface_name.is_some()
    {
        return Err(unsupported(
            "Linux TUN capture, route exclusions, or socket routing settings",
        ));
    }
    if embedded_dns_listen_addr(&config.dns) != EMBEDDED_DNS_LISTEN {
        return Err(unsupported("DNS listen address other than 127.0.0.1:0"));
    }
    let remote_proxy = config
        .proxy_providers
        .values()
        .any(|provider| match provider.kind {
            ProxyProviderKind::File => provider.url.is_some(),
            // A pure inline payload carries no URL, download selector or file origin.
            ProxyProviderKind::Inline => {
                provider.url.is_some()
                    || provider.proxy.is_some()
                    || !provider.path.as_os_str().is_empty()
            }
            ProxyProviderKind::Http => true,
        });
    let remote_rule = config
        .rule_provider_caches
        .values()
        .any(|provider| provider.kind != ProxyProviderKind::File || provider.url.is_some())
        || config.rule_providers.values().any(|provider| {
            !matches!(
                provider.kind,
                ProxyProviderKind::File | ProxyProviderKind::Inline
            )
        });
    if remote_proxy || remote_rule {
        return Err(unsupported("remote providers"));
    }
    Ok(())
}

fn require_embedded_socket_protection(sockets: &OutboundSockets) -> Result<(), CoreError> {
    if !sockets.permits(SocketPath::DialerTcp) {
        return Err(ProtectError.into());
    }
    Ok(())
}

/// TCP and UDP socket delivery are part of capture and never consume a rule plan.
fn needs_fast_path_plan(config: &Config) -> bool {
    config.ebpf.attachment_requested() || config.ebpf.local_tcp_requested()
}

/// Compile the subset whose kernel decisions are invariant under sniffing and
/// Fake-IP.
///
/// A DIRECT decision is only provable when userspace cannot change the first
/// match or the egress after classification:
///
/// - An explicit outbound interface pin binds proxy and resolver sockets with
///   `SO_BINDTODEVICE`, never forwarded or local kernel traffic, so a kernel
///   bypass could leave through another uplink (ADR 0053). No plan.
/// - An `override-destination` HTTP/TLS sniff rewrites the dial destination
///   after rule matching, so a DIRECT first match can still leave for a
///   different address. No plan while pure-IP destinations can be sniffed.
/// - A Fake-IP destination is mapped to its domain before userspace matching,
///   so IP predicates never see the fake address and the fake address itself is
///   not routable. The active pool (either family) is excluded, so those
///   packets punt to userspace where domain policy, per-domain blocks and the
///   real dial target still apply.
fn compile_fast_path_plan(
    rules: &RuleEngine,
    config: &Config,
    fake_capture: &[ipnet::IpNet],
) -> Option<FastPathPlan> {
    if config.interface_name.is_some() {
        tracing::debug!(
            code = "ebpf.plan.pinned-egress",
            "eBPF fast path unavailable: an outbound interface pin cannot bind kernel traffic"
        );
        return None;
    }
    if config.sniffer.enable
        && config.sniffer.parse_pure_ip
        && (config
            .sniffer
            .override_destination_for(ConfigSnifferProtocol::Http)
            || config
                .sniffer
                .override_destination_for(ConfigSnifferProtocol::Tls))
    {
        tracing::debug!(
            code = "ebpf.plan.rewritten-destination",
            "eBPF fast path unavailable: sniffing may rewrite the matched destination"
        );
        return None;
    }
    let linux_ebpf = cfg!(all(feature = "ebpf", target_os = "linux"));
    if linux_ebpf
        && (!matches!(
            config.resolve_outbound(DIRECT),
            Some(ConfigOutbound::Direct)
        ) || config.outbounds.iter().any(|(name, outbound)| {
            name.eq_ignore_ascii_case(DIRECT) && !matches!(outbound, ConfigOutbound::Direct)
        }))
    {
        return None;
    }

    // Endpoint exclusion is part of the proof. A DNS name can change outside
    // reload, so it prevents us from establishing a complete endpoint set.
    let mut endpoints = BTreeSet::<Ipv4Addr>::new();
    let mut targets = BTreeSet::new();
    let mut endpoints_known = true;
    for (name, outbound) in &config.outbounds {
        let (server, udp) = match outbound {
            ConfigOutbound::Direct | ConfigOutbound::Reject => continue,
            ConfigOutbound::Socks5(settings) => (&settings.server, true),
            ConfigOutbound::Shadowsocks(settings) => (&settings.server, true),
            ConfigOutbound::Trojan(settings) => (&settings.server, true),
            ConfigOutbound::Vless(settings) => {
                (&settings.server, settings.udp != VlessUdpMode::Disabled)
            }
            ConfigOutbound::Vmess(settings) => (&settings.server, true),
            ConfigOutbound::Hysteria2(settings) => (&settings.server, true),
            // Exclude the QUIC peer and leave TUIC flows on the ordinary userspace path.
            ConfigOutbound::Tuic(settings) => (&settings.server, false),
            ConfigOutbound::Http(settings) => (&settings.server, false),
            ConfigOutbound::Ssh(settings) => (&settings.server, false),
        };
        match server
            .parse::<IpAddr>()
            .map(|address| address.to_canonical())
        {
            Ok(IpAddr::V4(address)) => {
                endpoints.insert(address);
            }
            Ok(IpAddr::V6(_)) => {}
            Err(_) => endpoints_known = false,
        }
        if udp {
            targets.insert(name.to_ascii_lowercase());
        }
    }

    let max_rules = config.ebpf.max_rules;
    // Only a UDP socket request rules out PROXY_UDP4, even on fallback to a TUN.
    let eligible = |prefix: &ipnet::Ipv4Net, target: &str| {
        !config.ebpf.udp_socket_requested()
            && endpoints_known
            && targets.contains(&target.to_ascii_lowercase())
            && endpoints
                .range(prefix.network()..=prefix.broadcast())
                .next()
                .is_none()
    };
    let tcp_endpoints = (linux_ebpf
        && config.tun.as_ref().is_some_and(|tun| tun.enable)
        && config
            .inbounds
            .iter()
            .find(|inbound| inbound.transparent)
            .is_none_or(|inbound| inbound.listen.is_ipv4())
        && endpoints_known
        && config.proxy_providers.is_empty())
    .then_some(&endpoints);
    let excluded = fast_path_exclusions(fake_capture)?;
    match compile_fast_path_with_exclusions(
        rules.rules(),
        max_rules,
        eligible,
        tcp_endpoints,
        &excluded,
    ) {
        Ok(outcome) if outcome.should_attach() => Some(outcome.into_plan()),
        Ok(outcome) => {
            tracing::debug!(
                rules = outcome.plan().len(),
                stop = ?outcome.stop(),
                "eBPF fast path plan has no actionable decisions"
            );
            None
        }
        Err(error) => {
            tracing::warn!(
                code = "ebpf.plan.unsupported",
                max_rules,
                %error,
                "eBPF fast path plan compilation failed; continuing with userspace routing"
            );
            None
        }
    }
}

/// Destination prefixes the kernel must never treat directly.
///
/// Both families must reach userspace for reverse ownership checks, including
/// addresses in the active prefixes that have no live mapping.
fn fast_path_exclusions(fake_capture: &[ipnet::IpNet]) -> Option<Vec<FastPathPrefix>> {
    let mut excluded = Vec::new();
    for &range in fake_capture {
        let Some(prefix) = fast_path_prefix(range) else {
            tracing::warn!(
                code = "ebpf.plan.fake-ip-range",
                network = %range,
                "eBPF fast path unavailable: the active Fake-IP pool is invalid"
            );
            return None;
        };
        excluded.push(prefix);
    }
    Some(excluded)
}

fn fast_path_prefix(value: ipnet::IpNet) -> Option<FastPathPrefix> {
    match value.trunc() {
        ipnet::IpNet::V4(net) => FastPathPrefix::v4(net.addr().octets(), net.prefix_len()),
        ipnet::IpNet::V6(net) => FastPathPrefix::v6(net.addr().octets(), net.prefix_len()),
    }
}

#[cfg(target_os = "linux")]
fn normalize_tun_ebpf(config: &mut Config) -> Result<(), CoreError> {
    if let Some(warning) = config.normalize_tun_ebpf()? {
        tracing::warn!("{warning}");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_fake_capture(
    hybrid: Option<&mut xudao_datapath::tun::HybridServer>,
    tproxy: &mut [xudao_datapath::tproxy::TproxyServer],
    state: &EngineState,
    previous: Option<&EngineState>,
) -> Result<(), CoreError> {
    // Only an active IPv6 pool changes the implicit LAN bypass for new
    // allocations. Existing DNS answers keep their own deadlines even when
    // the last remaining reservation is IPv4 and Fake-IP has been disabled.
    let active = state.resolver.fake_ip_ranges();
    let mut ranges = Vec::new();
    if active[1].is_some() {
        ranges.extend(active.into_iter().flatten());
    }
    let held = previous
        .unwrap_or(state)
        .resolver
        .retired_fake_ip_deadlines();
    if let Some(previous) = previous {
        let prior = previous.resolver.fake_ip_ranges();
        // The old resolver can still issue answers until handoff. Already
        // retired ranges must remain timed during staging and rollback.
        if prior[1].is_some()
            || active[1].is_some()
            || held
                .iter()
                .any(|(_, until)| *until > std::time::Instant::now())
        {
            for net in prior.into_iter().flatten() {
                if prior[1].is_some() || !active.contains(&Some(net)) {
                    ranges.push(net);
                }
            }
        }
    }
    if let Some(server) = hybrid {
        server
            .set_fake_ip_ranges(&ranges, held)
            .map_err(CoreError::Capture)?;
    }
    for server in tproxy {
        server
            .set_fake_ip_ranges(&ranges, held)
            .map_err(CoreError::Capture)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn reject_unsupported_fast_path(state: &EngineState) -> Result<(), CoreError> {
    let ebpf = &state.config.ebpf;
    if !ebpf.any_attachment_requested() {
        return Ok(());
    }
    // Programmatic callers can construct Config without the file loader's checks.
    let tun_enabled = state.config.tun.as_ref().is_some_and(|tun| tun.enable);
    let reason = if !cfg!(feature = "ebpf") {
        "this build was compiled without the `ebpf` cargo feature"
    } else if ebpf.udp_socket_requested() && !tun_enabled {
        "ebpf.udp_socket requires tun.enable"
    } else if ebpf.tcp_socket_requested() && !tun_enabled {
        "ebpf.tcp_socket requires tun.enable"
    } else {
        return Ok(());
    };
    if ebpf.require {
        return Err(CoreError::EbpfUnavailable {
            reason: reason.to_string(),
        });
    }
    tracing::warn!(
        code = "ebpf.unavailable.unsupported",
        plan_attachable = state.effective_plan().is_some(),
        reason,
        "requested eBPF support is unavailable; continuing with the configured capture path"
    );
    Ok(())
}

/// Strict routing rejects traffic the capture cannot classify, but the
/// mark-free `local_tcp_direct` admission has no observable marker. Disable
/// that scope rather than weakening strict routing or ADR 0039.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
fn strict_local_tcp_conflict(config: &Config) -> bool {
    config.ebpf.local_tcp_requested()
        && config
            .tun
            .as_ref()
            .is_some_and(|tun| tun.enable && tun.strict_route.unwrap_or(false))
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
fn local_strict_route_error() -> EbpfError {
    EbpfError::LocalTcpPlan {
        message: "tun.strict-route cannot prove mark-free local-output TCP DIRECT admission; disable ebpf.local_tcp or tun.strict-route"
            .into(),
    }
}

/// Start LAN TC and local TCP admission after the capture server creates its
/// nft table. The hybrid server already owns any TCP and UDP socket attachments.
///
/// A `require = true` failure drops the bound listeners and the hybrid owner,
/// which stops its relay tasks and removes the capture state. An optional
/// failure leaves the other scope running.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
fn start_kernel_servers(
    state: &EngineState,
    hybrid: Option<&xudao_datapath::tun::HybridServer>,
) -> Result<(Option<EbpfServer>, Option<LocalTcpServer>), CoreError> {
    let ebpf = &state.config.ebpf;
    let tc_requested = ebpf.attachment_requested();
    // The local DIRECT path admits a mark-free SYN, which strict routing cannot
    // distinguish from traffic that escaped capture. Degrade only this scope
    // instead of changing the ADR 0039 mark-free local-output model.
    let local_conflict = strict_local_tcp_conflict(&state.config);
    if local_conflict {
        let error = local_strict_route_error();
        tracing::warn!(
            code = error.code(),
            %error,
            required = ebpf.require,
            "local-output TCP DIRECT admission unavailable"
        );
        if ebpf.require {
            return Err(CoreError::Ebpf { source: error });
        }
    }
    let local_requested = ebpf.local_tcp_requested() && !local_conflict;
    if !tc_requested && !local_requested {
        if ebpf.require && ebpf.enable && !ebpf.any_attachment_requested() {
            return Err(CoreError::EbpfUnavailable {
                reason: "ebpf.require is true but no eBPF scope is configured".into(),
            });
        }
        return Ok((None, None));
    }
    let Some(plan) = state.effective_plan() else {
        let error = EbpfError::PlanUnsupported {
            message: "configuration has no usable fast-path plan".into(),
        };
        tracing::warn!(code = error.code(), %error, required = ebpf.require, "eBPF fast path unavailable");
        if ebpf.require {
            return Err(CoreError::Ebpf { source: error });
        }
        return Ok((None, None));
    };

    let mut tc = None;
    if tc_requested {
        match start_tc_scope(state, plan, hybrid) {
            Ok(server) => tc = Some(server),
            Err(error) => {
                tracing::warn!(code = error.code(), %error, required = ebpf.require, "eBPF fast path unavailable");
                if ebpf.require {
                    return Err(CoreError::Ebpf { source: error });
                }
            }
        }
    }

    let mut local = None;
    if local_requested {
        match LocalTcpServer::start(plan) {
            Ok(server) => {
                tracing::info!(
                    generation = server.generation(),
                    ipv4_rules = plan.v4_len(),
                    ipv6_rules = plan.v6_len(),
                    "local-output TCP DIRECT admission started"
                );
                local = Some(server);
            }
            Err(error) => {
                tracing::warn!(code = error.code(), %error, required = ebpf.require, "local-output TCP DIRECT admission unavailable");
                if ebpf.require {
                    return Err(CoreError::Ebpf { source: error });
                }
            }
        }
    }

    Ok((tc, local))
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
fn attach_tc_paused(
    config: &Config,
    plan: &FastPathPlan,
    hybrid: Option<&xudao_datapath::tun::HybridServer>,
    allow_udp_direct: bool,
) -> Result<EbpfServer, EbpfError> {
    if !has_capture_path(config) && !plan.has_proxy_udp4() {
        return Err(EbpfError::Disabled);
    }
    EbpfServer::start_paused(&config.ebpf.interfaces, plan, hybrid, allow_udp_direct)
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
fn start_tc_scope(
    state: &EngineState,
    plan: &FastPathPlan,
    hybrid: Option<&xudao_datapath::tun::HybridServer>,
) -> Result<EbpfServer, EbpfError> {
    let ebpf = &state.config.ebpf;
    let mut server = attach_tc_paused(&state.config, plan, hybrid, true)?;
    server.resume()?;
    tracing::info!(interfaces = ?ebpf.interfaces, generation = server.generation(), ipv4_rules = plan.v4_len(), ipv6_rules = plan.v6_len(), proxy_udp4 = plan.has_proxy_udp4(), "eBPF fast path started");
    Ok(server)
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
fn log_degraded_reload(error: &EbpfError) {
    tracing::warn!(code = "ebpf.reload.degraded", reason = error.code(), %error, "eBPF reload is using the userspace datapath");
}

#[cfg(target_os = "linux")]
const EPHEMERAL_BIND_RETRIES: usize = 8;

#[cfg(target_os = "linux")]
async fn bind_inbound(
    inbound: &Inbound,
    udp_enabled: bool,
    mut bind_udp: impl AsyncFnMut(SocketAddr) -> io::Result<UdpSocket>,
) -> Result<(SocketAddr, TcpListener, Option<UdpSocket>), CoreError> {
    let bind_error = |addr, source| CoreError::Bind {
        name: inbound.name.clone(),
        addr,
        source,
    };
    let mut retries_left = if inbound.listen.port() == 0 {
        EPHEMERAL_BIND_RETRIES
    } else {
        0
    };
    loop {
        let listener = TcpListener::bind(inbound.listen)
            .await
            .map_err(|source| bind_error(inbound.listen, source))?;
        let address = listener
            .local_addr()
            .map_err(|source| bind_error(inbound.listen, source))?;
        if !inbound.protocols.socks || !udp_enabled {
            return Ok((address, listener, None));
        }
        // SOCKS UDP ASSOCIATE advertises the TCP port, but TCP and UDP
        // allocate ephemeral ports independently. Drop this listener on retry.
        match bind_udp(address).await {
            Ok(udp) => return Ok((address, listener, Some(udp))),
            Err(source) if retries_left > 0 && source.kind() == io::ErrorKind::AddrInUse => {
                retries_left -= 1;
            }
            Err(source) => return Err(bind_error(address, source)),
        }
    }
}

impl Engine {
    pub fn new(config: Config) -> Result<Self, CoreError> {
        Self::with_shared(config, Arc::new(SharedState::new()))
    }

    /// Use the VPN service's mandatory socket policy for every routing generation,
    /// including DNS bootstrap, provider health probes and DNS upstreams.
    pub fn new_protected(config: Config, sockets: OutboundSockets) -> Result<Self, CoreError> {
        validate_embedded_config(&config)?;
        if !sockets.requires_protection() {
            return Err(ProtectError.into());
        }
        require_embedded_socket_protection(&sockets)?;
        let shared = SharedState {
            sockets,
            ..SharedState::new()
        };
        Self::with_shared(config, Arc::new(shared))
    }

    /// Build a handle over existing shared state.
    ///
    /// Reload and embedded users use this to preserve connection tracking and
    /// health history across configuration changes.
    pub(crate) fn with_shared(config: Config, shared: Arc<SharedState>) -> Result<Self, CoreError> {
        Self::with_fake_ip_snapshot(config, shared, None)
    }

    fn with_fake_ip_snapshot(
        config: Config,
        shared: Arc<SharedState>,
        snapshot: Option<xudao_dns::FakeIpSnapshot>,
    ) -> Result<Self, CoreError> {
        // The exec TUN uses daemon admission limits without owning a listener.
        #[cfg(target_os = "linux")]
        let tcp_admission = if !shared.isolated_exec && config.inbounds.is_empty() {
            None
        } else {
            let limit = tcp_admission_limit(
                config.max_tcp_connections,
                xudao_datapath::tproxy::tcp_descriptor_limit(),
            )?;
            Some(Arc::new(TcpAdmission::new(limit)))
        };
        let state = EngineState::build_staged(config, Arc::clone(&shared), None, None, snapshot)?;
        state.initialize_groups(&Selections::default());
        Ok(Self {
            state: ArcSwap::from(state),
            running: RwLock::default(),
            #[cfg(target_os = "linux")]
            profile: None,
            #[cfg(target_os = "linux")]
            tcp_admission,
            #[cfg(target_os = "linux")]
            udp_queues: Arc::default(),
            shared,
            start_lock: Arc::default(),
        })
    }

    pub(crate) fn current(&self) -> Arc<EngineState> {
        self.state.load_full()
    }

    fn reserve_start(&self) -> Result<OwnedMutexGuard<()>, CoreError> {
        Arc::clone(&self.start_lock)
            .try_lock_owned()
            .map_err(|_| CoreError::AlreadyRunning)
    }

    /// Start the userspace services for a normalized configuration.
    /// The caller owns the packet dispatcher and cancels its flows on shutdown.
    pub async fn start_embedded(self: Arc<Self>) -> Result<RunningServer, CoreError> {
        let start_guard = self.reserve_start()?;
        let state = self.current();
        validate_embedded_config(&state.config)?;
        require_embedded_socket_protection(&self.shared.sockets)?;
        let dns = start_dns(&state, EMBEDDED_DNS_LISTEN).await?;
        let addresses = dns
            .iter()
            .map(|service| ("dns".to_string(), service.listen_addr()))
            .collect();
        Ok(RunningServer::new(
            addresses,
            Vec::new(),
            RunningGeneration {
                engine: self,
                listeners: Vec::new(),
                health_handles: spawn_health_loops(&state),
                embedded: true,
                #[cfg(all(target_os = "linux", feature = "ebpf"))]
                ebpf: None,
                #[cfg(all(target_os = "linux", feature = "ebpf"))]
                local_ebpf: None,
                #[cfg(test)]
                restore_attempts: Default::default(),
                #[cfg(test)]
                restore_scope_attempts: Default::default(),
                #[cfg(target_os = "linux")]
                _tproxy: Vec::new(),
                #[cfg(target_os = "linux")]
                _hybrid: None,
                #[cfg(target_os = "linux")]
                fake_capture_pending: false,
                #[cfg(target_os = "linux")]
                _egress: None,
                dns,
                refresh: None,
                #[cfg(target_os = "linux")]
                geo_refresh: None,
                observer: None,
            },
            start_guard,
        ))
    }

    #[cfg(target_os = "linux")]
    pub async fn start(self: Arc<Self>) -> Result<RunningServer, CoreError> {
        self.start_inner(None).await
    }

    /// Start with an observer for changed scheduled rounds. Updates are live
    /// before the notification, including when the daemon has no observer.
    #[cfg(target_os = "linux")]
    pub async fn start_with_reload(
        self: Arc<Self>,
        observer: ReloadNotifier,
    ) -> Result<RunningServer, CoreError> {
        self.start_inner(Some(observer)).await
    }

    #[cfg(target_os = "linux")]
    async fn start_inner(
        self: Arc<Self>,
        observer: Option<ReloadNotifier>,
    ) -> Result<RunningServer, CoreError> {
        let start_guard = self.reserve_start()?;
        let state = self.current();
        if state.config.inbounds.is_empty() {
            return Err(CoreError::NoInbounds);
        }

        // Reject unavailable required attachments before binding listeners.
        reject_unsupported_fast_path(&state)?;

        // Keep the selector active until capture has been torn down, including on startup errors.
        let egress;
        let pending_egress = match &state.egress {
            Some(egress) => Some(
                egress
                    .prepare(auto_detect_interface(&state.config))
                    .await
                    .map_err(CoreError::Egress)?,
            ),
            None => None,
        };
        let transparent = state.config.tun.as_ref().is_some_and(|tun| tun.enable)
            || state
                .config
                .inbounds
                .iter()
                .any(|inbound| inbound.transparent);
        if transparent && !state.fake_capture.is_empty() {
            state.resolver.set_fake_ip_capture_pending(true);
        }
        let dns = start_dns(&state, dns_listen_addr(&state.config.dns)).await?;

        let mut bound = Vec::with_capacity(state.config.inbounds.len());
        for inbound in &state.config.inbounds {
            if inbound.transparent {
                continue;
            }
            let (address, listener, udp) = bind_inbound(
                inbound,
                state.config.inbound_udp_enabled(&inbound.name),
                UdpSocket::bind,
            )
            .await?;
            bound.push((
                inbound.name.clone(),
                address,
                inbound.protocols,
                listener,
                udp,
            ));
        }

        let mut addresses = Vec::with_capacity(state.config.inbounds.len());
        if let Some(service) = &dns {
            addresses.push(("dns".to_string(), service.listen_addr()));
        }
        let mut tproxy = Vec::new();
        let mut hybrid = None;
        if let Some(tun) = state.config.tun.as_ref().filter(|tun| tun.enable) {
            let transparent = state
                .config
                .inbounds
                .iter()
                .find(|inbound| inbound.transparent);
            let (name, listen, block_quic, fallback) = match transparent {
                Some(inbound) => (
                    inbound.name.clone(),
                    inbound.listen,
                    inbound.block_quic,
                    false,
                ),
                None => (
                    "tun".to_string(),
                    SocketAddr::from(([0, 0, 0, 0], 7893)),
                    false,
                    true,
                ),
            };
            let dns_capture = dns.as_ref().map(|service| DnsCapture {
                listen: service.capture_addr(),
                hijack_udp: tun.hijacks_dns(Network::Udp),
                hijack_tcp: tun.hijacks_dns(Network::Tcp),
            });
            let handler: Arc<dyn TrafficHandler> = self.clone();
            let options = HybridOptions {
                inbound: name.clone(),
                tcp_listen: listen,
                tcp_port_fallback: fallback,
                tun_device: tun.device.clone(),
                tun_mtu: tun.mtu,
                dns: dns_capture,
                block_quic,
                route_exclude: tun.route_exclude_address.clone(),
                route_address: tun.route_address.clone(),
                include_interface: tun.include_interface.clone(),
                exclude_interface: tun.exclude_interface.clone(),
                include_uid: tun
                    .include_uid
                    .iter()
                    .map(|range| (range.start, range.end))
                    .collect(),
                exclude_uid: tun
                    .exclude_uid
                    .iter()
                    .map(|range| (range.start, range.end))
                    .collect(),
                include_mac_address: tun.include_mac_address.clone(),
                exclude_mac_address: tun.exclude_mac_address.clone(),
                strict_route: tun.strict_route.unwrap_or(false),
                handler,
            };
            let ipv6_only = dns.as_ref().map(DnsService::ipv6_only).unwrap_or_default();
            let auto_route = tun.auto_route.unwrap_or(true);
            let server = if !auto_route || tun.auto_redirect == Some(false) {
                let local_tcp = !auto_route
                    && cfg!(feature = "ebpf")
                    && state.config.ebpf.local_tcp_requested()
                    && !options.strict_route;
                tun::start_routed(options, ipv6_only, auto_route, local_tcp).await
            } else {
                #[cfg(feature = "ebpf")]
                {
                    let ebpf = &state.config.ebpf;
                    let udp_socket = ebpf.udp_socket_requested();
                    if ebpf.tcp_socket_requested() {
                        tun::start_with_tcp_socket(options, ipv6_only, udp_socket, ebpf.require)
                            .await
                    } else if udp_socket {
                        tun::start_with_udp_socket(options, ipv6_only, ebpf.require).await
                    } else {
                        tun::start_with_dns_socket_modes(options, ipv6_only).await
                    }
                }
                #[cfg(not(feature = "ebpf"))]
                tun::start_with_dns_socket_modes(options, ipv6_only).await
            };
            let server = server.map_err(|source| CoreError::DataPath {
                name: name.clone(),
                source,
            })?;
            if tun.strict_route == Some(true) {
                tracing::warn!(
                    code = "tun.strict_route",
                    "tun.strict-route is enforced: traffic the hybrid capture cannot take over is rejected unless it is loopback, LAN, excluded or an established/related reply"
                );
            }
            egress = pending_egress.map(|pending| pending.start(server.device()));
            if server.has_tcp_listener() {
                addresses.push((name, server.local_addr()));
            }
            hybrid = Some(server);
        } else {
            egress = pending_egress.map(|pending| pending.start(""));
            let dns_listener = dns
                .as_ref()
                .map(|service| DnsListener::new(service.capture_addr(), service.ipv6_only()));
            for inbound in &state.config.inbounds {
                if !inbound.transparent {
                    continue;
                }
                let handler: Arc<dyn TrafficHandler> = self.clone();
                let server = xudao_datapath::tproxy::start_with_dns_listener(
                    inbound.name.clone(),
                    inbound.listen,
                    dns_listener,
                    inbound.block_quic,
                    handler,
                )
                .await
                .map_err(|source| CoreError::DataPath {
                    name: inbound.name.clone(),
                    source,
                })?;
                addresses.push((inbound.name.clone(), server.local_addr()));
                tproxy.push(server);
            }
        }

        set_fake_capture(hybrid.as_mut(), &mut tproxy, &state, None)?;
        // The hybrid relay and capture state must be ready before rule-based admission.
        // On a required failure the hybrid owner takes care of teardown.
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        let (ebpf, local_ebpf) = start_kernel_servers(&state, hybrid.as_ref())?;
        state.resolver.set_fake_ip_capture_pending(false);

        let mut handles = Vec::with_capacity(bound.len());
        for (name, address, protocols, listener, udp) in bound {
            addresses.push((name.clone(), address));
            let handler: Arc<dyn TrafficHandler> = self.clone();
            handles.push(tokio::spawn(async move {
                tracing::info!(inbound = %name, %address, udp = udp.is_some(), "listening");
                let inbound_name: Arc<str> = Arc::from(name.as_str());
                if let Err(error) = xudao_proxy::serve(
                    listener,
                    udp,
                    inbound_name,
                    to_proxy_protocols(protocols),
                    handler,
                )
                .await
                {
                    tracing::error!(inbound = %name, %error, "inbound stopped");
                }
            }));
        }

        Ok(RunningServer::new(
            addresses,
            handles,
            RunningGeneration {
                engine: self,
                listeners: Vec::new(),
                health_handles: spawn_health_loops(&state),
                embedded: false,
                #[cfg(feature = "ebpf")]
                ebpf,
                #[cfg(feature = "ebpf")]
                local_ebpf,
                #[cfg(test)]
                restore_attempts: Default::default(),
                #[cfg(test)]
                restore_scope_attempts: Default::default(),
                _tproxy: tproxy,
                _hybrid: hybrid,
                fake_capture_pending: false,
                _egress: egress,
                dns,
                refresh: None,
                #[cfg(target_os = "linux")]
                geo_refresh: None,
                observer,
            },
            start_guard,
        ))
    }
}

async fn start_dns(
    state: &Arc<EngineState>,
    listen: SocketAddr,
) -> Result<Option<DnsService<EngineState>>, CoreError> {
    if !state.config.dns.enable {
        return Ok(None);
    }
    state.validate_live_fake_ip()?;
    let options = ListenerOptions {
        listen,
        resolver: Arc::clone(state),
        mark: state.outbound_mark,
    };
    start_with_resolver(options)
        .await
        .map(Some)
        .map_err(|source| CoreError::Dns { source })
}

/// Keep the admission permit until the blocking task exits, including after timeout or cancellation.
async fn process_worker<T: Send + 'static>(
    workers: &Arc<Semaphore>,
    deadline: Instant,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let permit = Arc::clone(workers).try_acquire_owned().ok()?;
    let worker = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        // A job queued on Tokio's blocking pool can start after the caller has timed out.
        (Instant::now() < deadline).then(work)
    });
    timeout_at(deadline, worker).await.ok()?.ok()?
}

const GLOBAL: &str = "GLOBAL";

fn runtime_groups(config: &Config) -> BTreeMap<String, ProxyGroup> {
    let mut groups = config.groups.clone();
    // A cold provider projection can omit a referenced group. Never turn a
    // missing GLOBAL into a back edge or resolve a pending bootstrap route.
    if config.startup_pending_dns_groups.contains("global")
        || groups
            .keys()
            .chain(config.outbounds.keys())
            .chain(groups.values().flat_map(|group| &group.members))
            .any(|name| name.eq_ignore_ascii_case(GLOBAL))
    {
        return groups;
    }

    // A selector with no explicit choice follows its first member. Keep the
    // old global route preference even when a reload changes that default.
    let members = groups
        .keys()
        .chain(config.outbounds.keys().filter(|name| {
            !name.eq_ignore_ascii_case(DIRECT) && !name.eq_ignore_ascii_case(REJECT)
        }))
        .cloned()
        .chain([DIRECT.to_owned(), REJECT.to_owned()])
        .collect();
    groups.insert(
        GLOBAL.into(),
        ProxyGroup::new(GLOBAL, GroupKind::Select, members),
    );
    groups
}

/// Keep configured spellings for selectors and the API. Only mismatched
/// references need a permanent index to avoid a linear search per member.
fn member_aliases(config: &Config) -> HashMap<String, String> {
    let mut aliases = HashMap::new();
    let mut folded = None;
    for member in config.groups.values().flat_map(|group| &group.members) {
        if config.outbounds.contains_key(member)
            || config.groups.contains_key(member)
            || aliases.contains_key(member)
        {
            continue;
        }
        let names = folded.get_or_insert_with(|| {
            config
                .outbounds
                .keys()
                .chain(config.groups.keys())
                .map(|name| (name.to_ascii_lowercase(), name))
                .collect::<HashMap<_, _>>()
        });
        if let Some(&canonical) = names.get(&member.to_ascii_lowercase()) {
            aliases.insert(member.clone(), canonical.clone());
        }
    }
    aliases
}

impl EngineState {
    fn validate_live_fake_ip(&self) -> Result<(), CoreError> {
        self.resolver
            .validate_live_fake_ip()
            .map_err(|source| CoreError::Dns { source })?;
        #[cfg(target_os = "linux")]
        if !self.fake_capture.is_empty() {
            let tun = self.config.tun.as_ref().filter(|tun| tun.enable);
            if tun.is_some()
                || self
                    .config
                    .inbounds
                    .iter()
                    .any(|inbound| inbound.transparent)
            {
                let excluded = tun.map_or(&[][..], |tun| tun.route_exclude_address.as_slice());
                xudao_datapath::nft::validate_fake_ip_capture(&self.fake_capture, excluded)
                    .map_err(|reason| CoreError::InvalidConfig(reason.into()))?;
            }
        }
        Ok(())
    }

    /// Build and fully validate one immutable routing snapshot.
    fn build(
        config: Config,
        shared: Arc<SharedState>,
        previous: Option<&Self>,
    ) -> Result<Arc<Self>, CoreError> {
        Self::build_staged(
            config,
            shared,
            previous,
            previous.map(|p| p.resolver.as_ref()),
            None,
        )
    }

    fn build_staged(
        mut config: Config,
        shared: Arc<SharedState>,
        previous: Option<&Self>,
        previous_dns: Option<&Resolver>,
        snapshot: Option<xudao_dns::FakeIpSnapshot>,
    ) -> Result<Arc<Self>, CoreError> {
        #[cfg(target_os = "linux")]
        {
            normalize_tun_ebpf(&mut config)?;
            config
                .validate_routing()
                .map_err(|error| CoreError::InvalidConfig(error.to_string()))?;
        }
        config
            .validate_provider_routes()
            .map_err(|error| CoreError::InvalidConfig(error.to_string()))?;
        let mut outbounds = BTreeMap::new();
        for (name, outbound) in &config.outbounds {
            let existing = previous
                .filter(|state| state.config.outbounds.get(name) == Some(outbound))
                .and_then(|state| state.outbounds.get(name));
            let proxy = match existing {
                Some(existing) => existing.proxy.clone(),
                None => convert_outbound(outbound)?,
            };
            let udp = proxy.supports_udp().then(udp_route::UdpHealth::default);
            outbounds.insert(name.clone(), RuntimeOutbound { proxy, udp });
        }
        let (rules, suspended_rules) = geo_rules::take_rules(&mut config)?;
        let mut process_resolution = config.find_process_mode.unwrap_or_default();
        // The VPN adapter supplies its own attribution for the original tuple.
        if shared.sockets.requires_protection()
            || (process_resolution == FindProcessMode::Strict
                && rules.metadata_requirements().is_empty())
        {
            process_resolution = FindProcessMode::Off;
        }
        let groups = runtime_groups(&config);
        let has_udp_disabled = groups.values().any(|group| group.disable_udp)
            || !config.isolated_udp_disabled.is_empty();
        let has_hashed_balance = groups
            .values()
            .any(|group| group.kind == GroupKind::LoadBalance && group.strategy.hashes());
        let sticky_admissions = groups
            .values()
            .any(|group| {
                group.kind == GroupKind::LoadBalance
                    && group.strategy == LoadBalanceStrategy::StickySessions
            })
            .then(Box::default);
        let balance_generation = shared.balance_generation.fetch_add(1, Ordering::Relaxed) + 1;
        let member_aliases = member_aliases(&config);
        let outbound_mark = outbound_mark_for(&config);
        #[cfg(not(target_os = "linux"))]
        let sockets = shared.sockets.clone();
        #[cfg(target_os = "linux")]
        let (egress, sockets) = linux_egress_policy(&config, previous, &shared);

        let initial_mode = config.mode;
        let dns_dialer = Arc::new(EngineDnsDialer::new());
        let resolver = Arc::new(build_resolver(
            &config,
            rules.rules(),
            outbound_mark,
            Arc::clone(&dns_dialer) as Arc<dyn DnsDialer>,
            &shared,
            sockets.clone(),
            previous.map(|state| state.resolver.as_ref()),
        )?);
        if let Some(snapshot) = snapshot
            && let Err(error) = resolver.restore_fake_ip(snapshot)
        {
            // A valid profile can reach the retirement bound when the operator
            // switches networks at restart. Do not silently discard its guards.
            if matches!(error, DnsError::Policy(_)) {
                return Err(CoreError::Dns { source: error });
            }
            tracing::warn!(%error, "cannot restore fake-IP snapshot [profile-fake-ip-invalid]");
        }
        let fake_capture = resolver
            .fake_ip_capture_ranges(previous_dns)
            .map_err(|source| CoreError::Dns { source })?;
        // Compile the kernel plan after the resolver publishes the active
        // Fake-IP pool, and before any listener or reload state is touched. A
        // compiler limit is a fast-path-only failure: log it and keep the
        // userspace configuration authoritative.
        let fast_path_plan = if needs_fast_path_plan(&config) {
            compile_fast_path_plan(&rules, &config, &fake_capture)
        } else {
            None
        };
        // The fast path excludes all active pools. The nft LAN override is
        // narrower: a new legacy IPv4 pool alone does not activate it.
        #[cfg(target_os = "linux")]
        let fake_capture = {
            let active = resolver.fake_ip_ranges();
            let prior = previous_dns.unwrap_or(&resolver);
            let retained = prior.retired_fake_ip_deadlines();
            fake_capture
                .into_iter()
                .filter(|net| {
                    active[1].is_some()
                        || active[0] != Some(*net)
                        || prior.fake_ip_ranges()[1].is_some()
                            && prior.fake_ip_ranges()[0] == Some(*net)
                        || retained.iter().any(|(old, _)| old == net)
                })
                .collect()
        };
        let dialer = Dialer::new(
            outbound_mark,
            Some(Arc::new(EngineHostResolver {
                resolver: Arc::clone(&resolver),
            })),
        )
        .with_socket_policy(sockets.clone())
        .with_hysteria2_udp_stats(Arc::clone(&shared.hysteria2_udp))
        .with_tcp_options(tcp_options_for(&config));
        #[cfg(target_os = "linux")]
        let dialer = if shared.isolated_exec {
            dialer.with_isolated_proxy()
        } else {
            dialer
        };
        let sniffer = SnifferSettings::from_config(&config.sniffer);
        tracing::debug!(
            mark = ?outbound_mark,
            sniffer = sniffer.is_some(),
            dns_enabled = config.dns.enable,
            dns_strict = config.dns.strict,
            dns_respect_rules = config.dns.respect_rules,
            "engine configured"
        );
        let mut state = Self {
            quic_fallback: config.adaptive_quic.then(quic_fallback::Fallback::default),
            config: Arc::new(config),
            rules,
            suspended_rules,
            fast_path_plan,
            #[cfg(target_os = "linux")]
            fake_capture,
            outbounds,
            groups,
            has_udp_disabled,
            has_hashed_balance,
            sticky_admissions,
            balance_generation,
            member_aliases,
            direct_selectors: BTreeSet::new(),
            group_selection: ArcSwap::default(),
            group_health: BTreeMap::new(),
            provider_health: BTreeMap::new(),
            provider_nodes: BTreeMap::new(),
            generation_active: RwLock::new(true),
            profile_mode: previous.map_or(initial_mode, |state| state.profile_mode),
            mode: RwLock::new(initial_mode),
            outbound_mark,
            sockets,
            #[cfg(target_os = "linux")]
            egress,
            resolver,
            process_resolver: Arc::clone(&shared.process_resolver),
            process_resolution,
            sniffer,
            dialer,
            dns_dialer,
            shared,
        };
        state.build_health_checks()?;
        if state.ordinary_daemon() {
            state.cache_direct_selectors();
        }
        let state = Arc::new(state);
        // Attach the DNS dialer to its own snapshot so DNS upstream proxying
        // keeps using the routes this resolver was built with.
        state.dns_dialer.set_engine(Arc::downgrade(&state));
        Ok(state)
    }

    fn build_health_checks(&mut self) -> Result<(), CoreError> {
        for (name, provider) in &self.config.proxy_providers {
            if !provider.health_check.enabled {
                continue;
            }
            if self.provider_health.len() == MAX_HEALTH_PROVIDERS {
                return Err(CoreError::InvalidConfig(format!(
                    "at most {MAX_HEALTH_PROVIDERS} proxy providers can enable health checks"
                )));
            }
            let settings = ProbeSettings::new(&provider.health_check);
            validate_probe_url("proxy provider", name, &settings)?;
            let mut nodes = BTreeSet::new();
            for node in &provider.nodes {
                let (canonical, _) = self.find_outbound(node).ok_or_else(|| {
                    CoreError::InvalidConfig(format!(
                        "proxy provider `{name}` health check references unknown outbound `{node}`"
                    ))
                })?;
                let canonical = canonical.to_string();
                if !nodes.insert(canonical.clone()) {
                    continue;
                }
                if self.provider_nodes.len() == MAX_PROVIDER_HEALTH_NODES {
                    return Err(CoreError::InvalidConfig(format!(
                        "at most {MAX_PROVIDER_HEALTH_NODES} proxy provider nodes can enable health checks"
                    )));
                }
                if self
                    .provider_nodes
                    .insert(canonical.clone(), name.clone())
                    .is_some()
                {
                    return Err(CoreError::InvalidConfig(format!(
                        "outbound `{canonical}` has multiple proxy provider health checks"
                    )));
                }
            }
            self.provider_health.insert(
                name.clone(),
                ProviderHealthPlan {
                    activation: LazyActivation::new(settings.lazy),
                    settings,
                    nodes,
                    url_test_groups: Vec::new(),
                },
            );
        }

        let mut interned_sets = HashSet::new();
        for (name, group) in &self.groups {
            if group.kind == GroupKind::Select {
                continue;
            }
            let settings = ProbeSettings::new(&group.health_check());
            validate_probe_url("proxy group", name, &settings)?;
            let mut targets = BTreeSet::new();
            let mut shared_providers = BTreeSet::new();
            let mut overrides = BTreeSet::new();
            for target in self.probe_targets(&group.members) {
                if let Some(provider_name) = self.provider_nodes.get(&target) {
                    if self
                        .provider_health
                        .get(provider_name)
                        .is_some_and(|provider| provider.settings.covers(&settings))
                    {
                        shared_providers.insert(provider_name.clone());
                        continue;
                    }
                    overrides.insert(target.clone());
                }
                targets.insert(target);
            }
            if group.kind == GroupKind::UrlTest {
                for provider_name in &shared_providers {
                    if let Some(provider) = self.provider_health.get_mut(provider_name) {
                        provider.url_test_groups.push(name.clone());
                    }
                }
            }
            let targets = intern_health_set(&mut interned_sets, targets);
            let overrides = intern_health_set(&mut interned_sets, overrides);
            self.group_health.insert(
                name.clone(),
                GroupHealthPlan {
                    activation: LazyActivation::new(settings.lazy),
                    settings,
                    targets,
                    shared_providers,
                    overrides,
                    observations: HealthState::new(),
                    url_test_refresh: Mutex::new(()),
                    scoped_backup: self.can_scope_backup(name, group),
                    tcp_preference: arc_swap::ArcSwapOption::empty(),
                },
            );
        }
        Ok(())
    }

    fn initialize_groups(&self, previous: &Selections) {
        self.group_selection
            .store(Arc::new(previous.for_groups(&self.groups)));
        self.shared
            .update_group_counters(&self.groups, self.balance_generation);
    }

    /// On a successful provider publication, drop the saved automatic winner
    /// only when its full definition changed and a measured same-source sibling
    /// survived. A stable group may now be backed by several unchanged eager
    /// sources, but only members owned by the replaced provider can witness;
    /// this preserves ordinary missed-probe tolerance everywhere else.
    fn drop_replaced_winner(
        &self,
        previous: &EngineState,
        retained: &BTreeSet<String>,
        provider: &str,
    ) {
        if !self.ordinary_daemon() || !previous.ordinary_daemon() {
            return;
        }
        let Some(plan) = self.provider_health.get(provider) else {
            return;
        };
        let Some(old_plan) = previous.provider_health.get(provider) else {
            return;
        };
        if plan.settings != old_plan.settings || plan.settings.lazy {
            return;
        }
        for name in &plan.url_test_groups {
            self.reconcile_replaced_winner(previous, retained, provider, name);
        }
    }

    fn reconcile_replaced_winner(
        &self,
        previous: &EngineState,
        retained: &BTreeSet<String>,
        provider: &str,
        name: &str,
    ) {
        let Some(group) = self.groups.get(name) else {
            return;
        };
        let Some(old_group) = previous.groups.get(name) else {
            return;
        };
        if group.kind != GroupKind::UrlTest
            || old_group.kind != GroupKind::UrlTest
            || group.members.len() != old_group.members.len()
        {
            return;
        }
        let max_failed_times = group_max_failed_times(group);
        if max_failed_times <= 1 || max_failed_times != group_max_failed_times(old_group) {
            return;
        }
        let Some(plan) = self.group_health.get(name) else {
            return;
        };
        let Some(old_plan) = previous.group_health.get(name) else {
            return;
        };
        if !plan.scoped_backup
            || !old_plan.scoped_backup
            || plan.settings != old_plan.settings
            || plan.settings.lazy
            || !plan.targets.is_empty()
            || !old_plan.targets.is_empty()
            || !plan.overrides.is_empty()
            || !old_plan.overrides.is_empty()
            || plan.shared_providers.is_empty()
            || plan.shared_providers != old_plan.shared_providers
            || !plan.shared_providers.contains(provider)
        {
            return;
        }
        let selected = self.group_selection.load();
        let old_selected = previous.group_selection.load();
        if selected.fixed(name).is_some() || old_selected.fixed(name).is_some() {
            return;
        }
        // The retained set already compared definitions. Resolve the saved
        // identity once, allowing only the spelling case retained across the
        // earlier publication.
        let Some((index, saved, winner)) = self
            .shared
            .health
            .selected_alias_indexed(name, &group.members)
        else {
            return;
        };
        let Some(old_member) = old_group.members.get(index) else {
            return;
        };
        if old_member != winner {
            return;
        }
        let Some((canonical, _)) = self.find_outbound(winner) else {
            return;
        };
        if !self.config.outbounds.contains_key(canonical)
            || !previous.config.outbounds.contains_key(canonical)
            || retained.contains(canonical)
        {
            return;
        }
        if !previous
            .find_outbound(old_member)
            .is_some_and(|(old, _)| old == canonical)
            || self.provider_nodes.get(canonical).map(String::as_str) != Some(provider)
            || previous.provider_nodes.get(canonical).map(String::as_str) != Some(provider)
        {
            return;
        }
        // Only a confirmed replaced winner reaches the full membership check
        // and the ordered witness search.
        if group.members != old_group.members {
            return;
        }
        // Multiple sources are admitted only while every directly listed
        // member keeps its provider ownership; a re-owned group cannot expose
        // a stale winner with a sibling witness from the wrong source.
        for member in &group.members {
            let Some((member_canonical, _)) = self.find_outbound(member) else {
                return;
            };
            let Some((old_canonical, _)) = previous.find_outbound(member) else {
                return;
            };
            if member_canonical != old_canonical
                || self.provider_nodes.get(member_canonical)
                    != previous.provider_nodes.get(member_canonical)
            {
                return;
            }
        }
        let health = self.group_health_view(name, group);
        for member in &group.members {
            let Some((member, _)) = self.find_outbound(member) else {
                continue;
            };
            if member == canonical
                || !retained.contains(member)
                || self.provider_nodes.get(member).map(String::as_str) != Some(provider)
                || previous.provider_nodes.get(member).map(String::as_str) != Some(provider)
            {
                continue;
            }
            let (failures, delay, rank) = self
                .outbound_observations(member, health)
                .routing_status(member);
            if failures == 0
                && delay.is_some_and(|delay| delay > 0)
                && rank.is_some_and(|rank| rank > 0 && rank != u32::MAX)
            {
                self.shared
                    .health
                    .remove_selected_if(name, saved.as_str(), Some(index));
                break;
            }
        }
    }

    fn cache_direct_selectors(&mut self) {
        let selectors: BTreeSet<String> = self
            .groups
            .iter()
            .filter(|(_, group)| {
                group.kind == GroupKind::Select
                    && !group.members.is_empty()
                    && group.members.iter().all(|member| {
                        self.find_outbound(member).is_some_and(|(_, outbound)| {
                            !matches!(outbound, ProxyOutbound::Direct | ProxyOutbound::Reject)
                        })
                    })
            })
            .map(|(name, _)| name.clone())
            .collect();
        self.direct_selectors = selectors;
    }

    fn retire(&self) {
        *self
            .generation_active
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = false;
    }

    async fn enrich_process(&self, meta: &mut ConnectionMeta, network: Network) {
        if meta.process.is_some() {
            return;
        }
        let Some(client_remote) = meta.client_remote else {
            return;
        };
        let query = ProcessQuery {
            protocol: match network {
                Network::Tcp => ProcessProtocol::Tcp,
                Network::Udp => ProcessProtocol::Udp,
            },
            client_local: meta.source,
            client_remote,
            need_process: true,
        };
        let deadline = Instant::now() + PROCESS_RESOLVE_TIMEOUT;
        let resolver = Arc::clone(&self.process_resolver);
        let Some(Some(socket)) = process_worker(&self.shared.socket_workers, deadline, move || {
            resolver.verify_socket(query)
        })
        .await
        else {
            return;
        };
        meta.process = Some(Arc::new(socket.uid_only()));
        let resolver = Arc::clone(&self.process_resolver);
        if let Some(Some(holder)) =
            process_worker(&self.shared.process_name_workers, deadline, move || {
                resolver.resolve_process(query, socket)
            })
            .await
        {
            meta.process = Some(Arc::new(holder));
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    async fn select<'a>(
        &'a self,
        target: &Target,
        domain: Option<&str>,
        meta: &mut ConnectionMeta,
        network: Network,
    ) -> Result<Route<'a>, ProxyError> {
        let mut lookup = self.lookup_target(target.clone())?;
        if let Some(host) = domain {
            lookup.flow.host = Some(host.to_owned());
        }
        self.select_flow(lookup, None, meta, network)
            .await
            .map(|(_, route)| route)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RoutePurpose {
    Application,
    /// Below another automatic group, keep TCP preferences but never change exits for UDP.
    NestedApplication,
    Infrastructure,
    Preview,
    NestedPreview,
}

impl RoutePurpose {
    fn is_preview(self) -> bool {
        matches!(self, Self::Preview | Self::NestedPreview)
    }

    fn below(self, group: &ProxyGroup) -> Self {
        if group.kind == GroupKind::Select {
            return self;
        }
        match self {
            Self::Application => Self::NestedApplication,
            Self::Preview => Self::NestedPreview,
            purpose => purpose,
        }
    }
}

/// Fixed context of one TCP route walk.
#[derive(Clone, Copy)]
struct TcpWalk {
    purpose: RoutePurpose,
    /// Whether an automatic group on this path may align UDP and TCP exits.
    align_udp: bool,
    /// Admitted application flows retain their keys even on DNS ports.
    /// Previews and internal resolver requests have no application identity.
    keys: Option<balance::Keys>,
}

/// One automatic-group decision. `Secondary` carries the verified URL-test and
/// its verified current recovered-winner leaf so the walk cannot elect another member.
enum MemberChoice<'a> {
    Member(String),
    Secondary {
        /// Configured spelling of the URL-test for preview and the API.
        member: &'a str,
        url_test: &'a str,
        leaf: &'a str,
        outbound: &'a ProxyOutbound,
    },
}

impl MemberChoice<'_> {
    fn into_member(self) -> String {
        match self {
            Self::Member(member) => member,
            Self::Secondary { member, .. } => member.to_owned(),
        }
    }
}

/// Fixed facts for an adjacent `Selector`, pinned `URL-test` pair.
struct NestedFallback<'a> {
    fallback: &'a ProxyGroup,
    picked: usize,
    selector: &'a str,
    selector_group: &'a ProxyGroup,
    url_test: &'a str,
    url_test_group: &'a ProxyGroup,
    pinned: &'a str,
    pinned_outbound: &'a ProxyOutbound,
    selected_leaf: &'a str,
}

/// Statuses observed while the existing Selector aggregate pass looks for a
/// healthy member. Missing entries are supplemented before the decision.
#[derive(Default)]
struct SelectorScan {
    alive: bool,
    selected_leaf: Option<(u32, Option<u32>)>,
    pinned: Option<(u32, Option<u32>)>,
}

impl EngineState {
    fn outbound_udp(&self, name: &str) -> bool {
        let Some((name, leaf)) = self.find_runtime(name) else {
            return false;
        };
        leaf.udp.is_some() && !self.config.isolated_udp_disabled.contains(name)
    }

    fn group_udp(&self, name: &str) -> bool {
        let selected = self.group_selection.load();
        self.group_udp_at(name, &selected, 0)
    }

    fn group_udp_at(&self, name: &str, selected: &Selections, depth: usize) -> bool {
        if depth > 16 {
            return false;
        }
        if self.find_runtime(name).is_some() {
            return self.outbound_udp(name);
        }
        let Some((canonical, group)) = self.find_group(name) else {
            return false;
        };
        if group.disable_udp {
            return false;
        }
        // Reference LoadBalance reports its own disable flag only; it has no
        // fixed selected member. Other group kinds follow the current leaf.
        if group.kind == GroupKind::LoadBalance {
            return true;
        }
        let Some(choice) = self.preview_choice(canonical, group, selected) else {
            return false;
        };
        let member = choice.into_member();
        let implicit_global =
            canonical.eq_ignore_ascii_case(GLOBAL) && !self.config.groups.contains_key(canonical);
        let next_depth = depth + usize::from(!implicit_global);
        self.group_udp_at(&member, selected, next_depth)
    }

    /// Bounded, non-mutating UDP eligibility for a target subtree.
    ///
    /// A group is ineligible when it sets the programmatic `disable_udp`.
    /// Select groups follow the pinned member; automatic groups qualify when
    /// any member subtree qualifies. No activation, ranking, probe, pin change
    /// or rotation happens here, and the selected revision is caller-supplied.
    fn udp_subtree_eligible(&self, target: &str, selected: &Selections) -> bool {
        let mut memo = HashMap::new();
        self.udp_subtree_eligible_at(target, selected, 0, &mut memo)
    }

    fn udp_subtree_eligible_at<'s>(
        &'s self,
        target: &str,
        selected: &Selections,
        depth: usize,
        memo: &mut HashMap<(&'s str, usize), bool>,
    ) -> bool {
        if depth > 16 {
            // Not proven disabled: existing walk/planner depth checks reject
            // impossible routes instead of letting filtering fall to DIRECT.
            return true;
        }
        if let Some((name, _)) = self.find_outbound(target) {
            return !self.config.isolated_udp_disabled.contains(name);
        }
        let Some((name, group)) = self.find_group(target) else {
            return true;
        };
        // Diamonds can revisit the same group at one remaining depth many
        // times; cache that exact decision so the walk is bounded by groups x
        // depth rather than by the number of paths.
        if let Some(verdict) = memo.get(&(name, depth)) {
            return *verdict;
        }
        if group.disable_udp {
            memo.insert((name, depth), false);
            return false;
        }
        let verdict = match group.kind {
            GroupKind::Select => selected.member(name, group).is_some_and(|member| {
                self.udp_subtree_eligible_at(member, selected, depth + 1, memo)
            }),
            _ => group
                .members
                .iter()
                .any(|member| self.udp_subtree_eligible_at(member, selected, depth + 1, memo)),
        };
        memo.insert((name, depth), verdict);
        verdict
    }

    /// Test-only entry point that resolves a policy route without flow keys.
    #[cfg(test)]
    fn resolve_policy(
        &self,
        mode: Mode,
        target: &Target,
        network: Network,
        policy: Option<(&str, String)>,
    ) -> Result<Route<'_>, ProxyError> {
        self.resolve_policy_keyed(mode, target, network, policy, None)
    }

    /// Only the admitted application flow supplies an authenticated identity.
    fn balance_keys(
        &self,
        host: Option<&str>,
        dst_ip: Option<IpAddr>,
        meta: &ConnectionMeta,
        ingress: &IngressMetadata,
    ) -> balance::Keys {
        balance::Keys::new(
            host,
            dst_ip,
            Some(meta.source.ip()),
            ingress.user(),
            self.has_hashed_balance,
        )
    }

    /// Resolve a policy route with the balance keys of the admitted flow.
    fn resolve_policy_keyed(
        &self,
        mode: Mode,
        target: &Target,
        network: Network,
        policy: Option<(&str, String)>,
        keys: Option<balance::Keys>,
    ) -> Result<Route<'_>, ProxyError> {
        #[cfg(target_os = "linux")]
        if let Some(paths) = self.shared.isolated_policy() {
            // The ordinary Match rule only satisfies snapshot validation. A
            // policy flow can use exactly one canonical leaf, or no route.
            let name = paths.pick(target, network).ok_or(ProxyError::Rejected)?;
            let leaf = self.outbounds.get(name).ok_or(ProxyError::Rejected)?;
            if leaf.udp.is_none()
                || matches!(leaf.proxy, ProxyOutbound::Direct | ProxyOutbound::Reject)
            {
                return Err(ProxyError::Rejected);
            }
            return Ok(Route {
                outbound_name: name,
                outbound: &leaf.proxy,
                groups: Vec::new(),
                rule: None,
                tcp: None,
                udp: None,
            });
        }
        if network == Network::Udp && self.has_udp_disabled {
            // Revalidate the admitted target against the effective selection;
            // a pinned revision that no longer qualifies is rejected rather
            // than dispatched through a disabled branch or replaced by DIRECT.
            let selected = self.group_selection.load();
            let rejected = match mode {
                Mode::Global => {
                    let target = self
                        .implicit_global_member(GLOBAL, &selected)
                        .unwrap_or_else(|| GLOBAL.to_string());
                    !self.udp_subtree_eligible(&target, &selected)
                }
                Mode::Rule => policy
                    .as_ref()
                    .is_some_and(|(name, _)| !self.udp_subtree_eligible(name, &selected)),
                Mode::Direct => false,
            };
            if rejected {
                return Err(ProxyError::Protocol(
                    "UDP rule target is disabled or its admission is stale".to_string(),
                ));
            }
        }
        let resolve = |name: &str| match network {
            Network::Tcp if target.port == 53 => {
                self.resolve_tcp_route(name, None, RoutePurpose::Infrastructure, keys)
            }
            Network::Tcp => self.resolve_tcp_route(name, None, RoutePurpose::Application, keys),
            Network::Udp => self.resolve_udp_route_keyed(name, None, target.port, keys),
        };
        match mode {
            Mode::Direct => {
                let (outbound_name, outbound) = self.find_outbound(DIRECT).ok_or_else(|| {
                    ProxyError::Protocol("DIRECT outbound is missing".to_string())
                })?;
                Ok(Route {
                    outbound_name,
                    outbound,
                    groups: Vec::new(),
                    rule: None,
                    tcp: None,
                    udp: None,
                })
            }
            Mode::Global => resolve(GLOBAL)
                .ok_or_else(|| ProxyError::Protocol("GLOBAL has no available route".into())),
            Mode::Rule => {
                let (name, reason) = policy.ok_or_else(|| {
                    ProxyError::Protocol(format!("no rule matched target {target}"))
                })?;
                let mut route = resolve(name).ok_or_else(|| {
                    ProxyError::Protocol(format!("rule targets unknown outbound `{name}`"))
                })?;
                route.rule = Some(reason);
                Ok(route)
            }
        }
    }

    fn find_outbound(&self, name: &str) -> Option<(&str, &ProxyOutbound)> {
        self.find_runtime(name)
            .map(|(name, leaf)| (name, &leaf.proxy))
    }

    fn find_runtime(&self, name: &str) -> Option<(&str, &RuntimeOutbound)> {
        self.outbounds
            .get_key_value(name)
            .or_else(|| {
                if let Some(canonical) = self.member_aliases.get(name) {
                    return self.outbounds.get_key_value(canonical);
                }
                // Configured groups and outbounds share one case-insensitive namespace.
                if self.groups.contains_key(name) {
                    return None;
                }
                self.outbounds
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(name))
            })
            .map(|(key, value)| (key.as_str(), value))
    }

    fn find_group<'a>(&'a self, name: &str) -> Option<(&'a str, &'a ProxyGroup)> {
        self.groups
            .get_key_value(name)
            .or_else(|| {
                if let Some(canonical) = self.member_aliases.get(name) {
                    return self.groups.get_key_value(canonical);
                }
                self.groups
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(name))
            })
            .map(|(key, group)| (key.as_str(), group))
    }

    // Start traffic and delay lookups at the implicit selector's member so
    // the extra runtime group does not consume a configured nesting level.
    fn implicit_global_member(&self, name: &str, selected: &Selections) -> Option<String> {
        if !name.eq_ignore_ascii_case(GLOBAL) || self.config.groups.contains_key(GLOBAL) {
            return None;
        }
        selected.member(GLOBAL, self.groups.get(GLOBAL)?).cloned()
    }

    pub(crate) fn stage_provider(
        &self,
        source: ProviderSource,
        name: &str,
        download: Option<ProviderDownload>,
    ) -> Result<(PreparedProviderUpdate, Option<Arc<Self>>), ProviderRefreshError> {
        let mut prepared = self.config.prepare_provider_download(
            &self.rules_for_update(),
            source,
            name,
            download,
        )?;
        let candidate = prepared
            .config
            .take()
            .map(|mut config| {
                if self.config.inbounds.is_empty() {
                    validate_embedded_config(&config).map_err(|_| {
                        ProviderRefreshError::new(
                            "provider-candidate-engine-invalid",
                            "engine rejected the embedded provider snapshot",
                        )
                    })?;
                }
                config.mode = self.mode();
                Self::build(config, Arc::clone(&self.shared), Some(self)).map_err(|_| {
                    ProviderRefreshError::new(
                        "provider-candidate-engine-invalid",
                        "engine rejected the provider snapshot",
                    )
                })
            })
            .transpose()?;
        Ok((prepared, candidate))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn direct_download_dialer(&self) -> Dialer {
        if self.config.dns.strict {
            self.dialer.clone()
        } else {
            // Compatibility mode keeps private mirror names away from public DNS defaults.
            self.dialer_with_resolver(None)
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn geo_route(
        &self,
        host: &str,
        port: u16,
    ) -> Result<(&ProxyOutbound, Dialer), &'static str> {
        let selector = match self.mode() {
            Mode::Direct => DIRECT,
            Mode::Global => GLOBAL,
            Mode::Rule => {
                // URL hosts include brackets around IPv6 literals.
                let dst_ip = host.trim_matches(['[', ']']).parse().ok();
                self.rules
                    .route(&inner_rule_flow(host, dst_ip, port, Network::Tcp))
                    .ok_or("geo-route-unmatched")?
            }
        };
        let (outbound, dialer) = self
            .provider_route(selector)
            .map_err(|_| "geo-route-unavailable")?;
        match outbound {
            ProxyOutbound::Reject => Err("geo-route-rejected"),
            ProxyOutbound::Direct => Ok((outbound, self.direct_download_dialer())),
            _ => Ok((outbound, dialer.clone())),
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn stage_geo_refresh(
        &self,
        db: Option<GeoDatabase>,
        fetch: &GeoFetcher<'_>,
    ) -> Result<Option<(PreparedGeoUpdate, Arc<Self>)>, CoreError> {
        let prepared = if let Some(db) = db {
            self.config
                .prepare_pending_geo(&self.rules_for_update(), db, fetch)?
        } else {
            // Avoid rebuilding suspended rules when only pending sources exist.
            if GeoDatabase::ALL.into_iter().all(|db| {
                self.config.geo_pending(db) || !self.config.geox_url.contains_key(db.key())
            }) {
                return Ok(None);
            }
            if self.config.geo_update_follow_mode {
                self.config
                    .prepare_geo_refresh(&self.rules_for_update(), fetch)?
            } else {
                crate::with_geo_fetcher(Some(self), |fetch| {
                    self.config
                        .prepare_geo_refresh(&self.rules_for_update(), fetch)
                })?
            }
        };
        let Some(mut prepared) = prepared else {
            return Ok(None);
        };
        let mut config = std::mem::take(&mut prepared.config);
        config.mode = self.mode();
        let state = Self::build(config, Arc::clone(&self.shared), Some(self))?;
        Ok(Some((prepared, state)))
    }

    pub(crate) fn provider_route(
        &self,
        selector: &str,
    ) -> Result<(&ProxyOutbound, &Dialer), ProviderRefreshError> {
        // Do not start a provider download for a retired generation.
        let active = self
            .generation_active
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !*active {
            return Err(crate::provider_refresh::retired());
        }
        self.resolve_route(selector, 0)
            .map(|(_, outbound)| (outbound, &self.dialer))
            .ok_or_else(|| {
                ProviderRefreshError::new(
                    "provider-route-unavailable",
                    "download selector has no available outbound",
                )
            })
    }

    /// Test-only entry point that resolves an application route without flow keys.
    #[cfg(test)]
    fn resolve_flow_route(&self, name: &str, rule: Option<&Rule>) -> Option<Route<'_>> {
        self.resolve_tcp_route(name, rule, RoutePurpose::Application, None)
    }

    fn resolve_tcp_route(
        &self,
        name: &str,
        rule: Option<&Rule>,
        purpose: RoutePurpose,
        keys: Option<balance::Keys>,
    ) -> Option<Route<'_>> {
        let mut groups = Vec::new();
        let selected = self.group_selection.load();
        let walk = TcpWalk {
            purpose,
            align_udp: true,
            keys,
        };
        let (outbound_name, outbound) = self.walk_tcp(name, 0, &selected, walk, |group| {
            groups.push(group.to_owned())
        })?;
        Some(Route {
            outbound_name,
            outbound,
            tcp: if purpose == RoutePurpose::Application {
                tcp::Retry::capture(self, &groups, outbound, &selected)
            } else {
                None
            },
            groups,
            rule: rule.map(describe_rule),
            udp: None,
        })
    }

    fn resolve_route<'a>(
        &'a self,
        name: &str,
        depth: usize,
    ) -> Option<(&'a str, &'a ProxyOutbound)> {
        self.walk_route(name, depth, &self.group_selection.load(), &mut |_| {})
    }

    fn walk_route<'a>(
        &'a self,
        name: &str,
        depth: usize,
        selected: &Selections,
        on_group: &mut impl FnMut(&str),
    ) -> Option<(&'a str, &'a ProxyOutbound)> {
        let walk = TcpWalk {
            purpose: RoutePurpose::Infrastructure,
            align_udp: false,
            keys: None,
        };
        self.walk_tcp(name, depth, selected, walk, on_group)
    }

    fn walk_tcp<'a>(
        &'a self,
        name: &str,
        depth: usize,
        selected: &Selections,
        walk: TcpWalk,
        on_group: impl FnMut(&'a str),
    ) -> Option<(&'a str, &'a ProxyOutbound)> {
        self.admit_route(walk.keys, on_group, |observe| {
            let mut commits = Vec::new();
            let route = self.walk_tcp_inner(name, depth, selected, walk, &mut commits, observe)?;
            if !walk.purpose.is_preview() {
                for commit in commits {
                    self.commit_sticky(commit);
                }
            }
            Some(route)
        })
    }

    fn walk_tcp_inner<'a>(
        &'a self,
        name: &str,
        depth: usize,
        selected: &Selections,
        walk: TcpWalk,
        commits: &mut Vec<balance::StickyCommit>,
        on_group: &mut dyn FnMut(&'a str),
    ) -> Option<(&'a str, &'a ProxyOutbound)> {
        let purpose = walk.purpose;
        if depth > 16 {
            return None;
        }
        let global = self.implicit_global_member(name, selected);
        if global.is_some() {
            on_group(GLOBAL);
        }
        let name = global.as_deref().unwrap_or(name);
        if let Some(outbound) = self.find_outbound(name) {
            if !purpose.is_preview() {
                self.activate_provider_node(outbound.0);
            }
            return Some(outbound);
        }
        let (canonical, group) = self.find_group(name)?;
        let choice =
            self.choose_member_resolved(canonical, group, purpose, walk.keys, selected, commits)?;
        on_group(canonical);
        let member = match choice {
            MemberChoice::Member(member) => member,
            MemberChoice::Secondary {
                url_test,
                leaf,
                outbound,
                ..
            } => {
                // The original walk reached this leaf through two more levels.
                if depth + 2 > 16 {
                    return None;
                }
                on_group(url_test);
                if !purpose.is_preview() {
                    self.activate_group(url_test);
                    self.activate_provider_node(leaf);
                }
                return Some((leaf, outbound));
            }
        };
        // A disabled selector rules out alignment for its entire path. Keep
        // ordinary application ranking and setup retries on the TCP route.
        let allow_udp_alignment = walk.align_udp && !group.disable_udp;
        let next = purpose.below(group);
        let member = if allow_udp_alignment && next != purpose {
            self.udp_alternative(canonical, group, selected, depth + 1, &member)
                .unwrap_or(&member)
        } else {
            &member
        };
        self.walk_tcp_inner(
            member,
            depth + 1,
            selected,
            TcpWalk {
                purpose: next,
                align_udp: allow_udp_alignment,
                keys: walk.keys,
            },
            commits,
            on_group,
        )
    }

    #[cfg(target_os = "linux")]
    fn choose_member(
        &self,
        canonical: &str,
        group: &ProxyGroup,
        purpose: RoutePurpose,
        selected: &Selections,
    ) -> Option<String> {
        self.choose_member_resolved(canonical, group, purpose, None, selected, &mut Vec::new())
            .map(MemberChoice::into_member)
    }

    fn choose_member_resolved<'a>(
        &'a self,
        canonical: &str,
        group: &'a ProxyGroup,
        purpose: RoutePurpose,
        keys: Option<balance::Keys>,
        selected: &Selections,
        commits: &mut Vec<balance::StickyCommit>,
    ) -> Option<MemberChoice<'a>> {
        let first = group.members.first()?;
        if !purpose.is_preview() {
            self.activate_group(canonical);
        }
        if let Some(member) = self.live_preference(canonical, group, selected) {
            return Some(MemberChoice::Member(member.clone()));
        }
        let health = HealthView {
            activate_nested_groups: !purpose.is_preview(),
            ..self.group_health_view(canonical, group)
        };
        let backup = match purpose {
            RoutePurpose::Infrastructure => None,
            _ => tcp::preferred(self, group, health, selected),
        };
        // Do not revisit the failed pin during ranking and wake its lazy children.
        let dead_pin = selected.preference(canonical, group);
        let preferred_path = dead_pin.or(backup).map(|_| selected);
        let alive = |member: &str| {
            !dead_pin.is_some_and(|pin| pin.eq_ignore_ascii_case(member))
                && self.member_alive(member, 0, health, preferred_path)
        };
        if let Some(member) = backup.filter(|member| alive(member)) {
            return Some(MemberChoice::Member(member.clone()));
        }
        match group.kind {
            GroupKind::Select => selected
                .member(canonical, group)
                .cloned()
                .map(MemberChoice::Member),
            GroupKind::UrlTest => {
                if let Some(member) = self.shared.health.selected_for(canonical, &group.members)
                    && alive(member)
                {
                    return Some(MemberChoice::Member(member.clone()));
                }
                // A fresh ordinary daemon flow has no stored pin, confirmed
                // backup or live saved winner here, so rank the provisional
                // choice by the same HTTP median that periodic selection uses
                // instead of the latest raw sample.
                let short_rank =
                    matches!(purpose, RoutePurpose::Application | RoutePurpose::Preview)
                        && self.ordinary_daemon()
                        && dead_pin.is_none()
                        && backup.is_none()
                        && health.group.is_some_and(|plan| plan.scoped_backup);
                let rank = |member: &str| {
                    if short_rank {
                        self.member_delay_by(
                            member,
                            0,
                            health,
                            selected,
                            HealthState::url_test_delay,
                        )
                    } else {
                        self.member_delay(member, 0, health, selected)
                    }
                };
                let mut best: Option<(&String, u32)> = None;
                for member in &group.members {
                    if !alive(member) {
                        continue;
                    }
                    let delay = rank(member).unwrap_or(u32::MAX);
                    if best.is_none_or(|(_, current)| delay < current) {
                        best = Some((member, delay));
                    }
                }
                Some(MemberChoice::Member(
                    best.map_or_else(|| first.clone(), |(member, _)| member.clone()),
                ))
            }
            GroupKind::Fallback => {
                // The nested second choice needs an unpinned fallback with no
                // confirmed preference. Everything else keeps the old order.
                let nested = matches!(purpose, RoutePurpose::Application | RoutePurpose::Preview)
                    && self.ordinary_daemon()
                    && dead_pin.is_none()
                    && backup.is_none();
                let mut picked = None;
                let mut secondary = None;
                if nested {
                    for (index, member) in group.members.iter().enumerate() {
                        let candidate = group.members.get(index + 1).and_then(|next| {
                            self.nested_fallback(selected, group, index, member, next)
                                .map(|facts| (index, next, facts))
                        });
                        if let Some((index, next, facts)) = candidate {
                            let scan = self.scan_selector(&facts, health);
                            if scan.alive {
                                picked = Some(index);
                                secondary = self.finish_nested(facts, scan, next, selected, health);
                                break;
                            }
                            continue;
                        }
                        if alive(member) {
                            picked = Some(index);
                            break;
                        }
                    }
                } else {
                    picked = group.members.iter().position(|member| alive(member));
                }
                if let Some(choice) = secondary {
                    return Some(choice);
                }
                Some(MemberChoice::Member(picked.map_or_else(
                    || first.clone(),
                    |picked| group.members[picked].clone(),
                )))
            }
            GroupKind::LoadBalance => {
                let advance = !purpose.is_preview();
                let flags: Vec<bool> = group.members.iter().map(|member| alive(member)).collect();
                let (candidates, candidate_members): (Vec<&String>, Vec<usize>) =
                    if flags.iter().any(|alive| *alive) {
                        let mut candidates = Vec::new();
                        let mut members = Vec::new();
                        for (index, (member, alive)) in group.members.iter().zip(&flags).enumerate()
                        {
                            if *alive {
                                candidates.push(member);
                                members.push(index);
                            }
                        }
                        (candidates, members)
                    } else {
                        (
                            group.members.iter().collect(),
                            (0..group.members.len()).collect(),
                        )
                    };
                // A walk without a key (preview, infrastructure, retry, or a
                // destination with no usable key) keeps the existing
                // round-robin cursor, which is also the native default.
                if let Some(key) = keys.and_then(|keys| keys.hash(group.strategy, group.hash_key)) {
                    let member = match group.strategy {
                        LoadBalanceStrategy::ConsistentHashing => {
                            // Buckets follow the configured membership, so a dead
                            // member only moves the flows that hashed to it.
                            let bucket = balance::jump_hash(key, group.members.len());
                            let mut picked = None;
                            for attempt in 0..balance::HASH_ATTEMPTS {
                                let index = (bucket + attempt) % group.members.len();
                                if flags[index] {
                                    picked = Some(&group.members[index]);
                                    break;
                                }
                            }
                            picked
                                .or_else(|| {
                                    flags
                                        .iter()
                                        .position(|alive| *alive)
                                        .map(|index| &group.members[index])
                                })
                                .unwrap_or(first)
                        }
                        LoadBalanceStrategy::StickySessions => {
                            let (position, fresh) = self.sticky_index(canonical, key, &candidates);
                            let index = candidate_members[position];
                            if fresh {
                                commits.push(balance::StickyCommit {
                                    group: canonical.to_owned(),
                                    key,
                                    member: index,
                                });
                            }
                            &group.members[index]
                        }
                        LoadBalanceStrategy::RoundRobin => first,
                    };
                    return Some(MemberChoice::Member(member.clone()));
                }
                let index = self.balance_index(canonical, Rotation::Shared, advance);
                candidates
                    .get(index % candidates.len())
                    .map(|member| MemberChoice::Member((*member).clone()))
            }
        }
    }

    /// Read-only sticky choice over the current candidates. A live pin that
    /// still names a configured member wins; otherwise the deterministic seeded
    /// member is reported as fresh so the committed walk can publish it. A pin
    /// that is merely ineligible for this flow is retained, not rewritten.
    fn sticky_index(&self, canonical: &str, key: u64, candidates: &[&String]) -> (usize, bool) {
        let seeded = balance::jump_hash(key, candidates.len());
        let pinned = balance::with_pins(&self.shared, canonical, |pins| {
            let member = pins.live(key, self.balance_generation)?;
            Some(
                candidates
                    .iter()
                    .position(|candidate| candidate.eq_ignore_ascii_case(member)),
            )
        })
        .flatten();
        match pinned {
            Some(Some(position)) => (position, false),
            // A configured pin that is not currently selectable stays pinned;
            // this flow uses the seeded member without rewriting the pin.
            Some(None) => (seeded, false),
            None => (seeded, true),
        }
    }

    /// Publish sticky decisions only after the walked route is final.
    fn commit_sticky(&self, commit: balance::StickyCommit) {
        balance::publish(&self.shared, self.balance_generation, &self.groups, commit);
    }

    /// Resolve a configured group reference without `find_group`'s linear
    /// fallback for unknown spellings.
    fn configured_group<'a>(&'a self, name: &str) -> Option<(&'a str, &'a ProxyGroup)> {
        if let Some((canonical, group)) = self.groups.get_key_value(name) {
            return Some((canonical.as_str(), group));
        }
        let canonical = self.member_aliases.get(name)?;
        self.groups
            .get_key_value(canonical)
            .map(|(canonical, group)| (canonical.as_str(), group))
    }

    /// In configured order, an unpinned Fallback would pick its first healthy
    /// member. When that member is a pure proxy Selector, its reported health
    /// is only the aggregate of its leaves, so the flow can follow a failed
    /// selected leaf while a healthy sibling keeps the Selector alive. If a
    /// directly pinned pure proxy URL-test follows immediately, its pinned
    /// proxy is the configured second choice once the selected leaf reaches
    /// this Fallback's own failure threshold and that proxy has a current
    /// success in both health scopes. Only the ordinary application route and
    /// its preview qualify; unused siblings, mixed shapes and a stale
    /// generation keep the original member.
    fn nested_fallback<'a>(
        &'a self,
        selected: &Selections,
        fallback: &'a ProxyGroup,
        picked: usize,
        selector_name: &str,
        url_test_name: &str,
    ) -> Option<NestedFallback<'a>> {
        let (selector, selector_group) = self.configured_group(selector_name)?;
        if selector_group.kind != GroupKind::Select
            || !self.direct_selectors.contains(selector)
            || self.implicit_global_member(selector, selected).is_some()
        {
            return None;
        }
        let (url_test, url_test_group) = self.configured_group(url_test_name)?;
        if url_test_group.kind != GroupKind::UrlTest
            || !self
                .group_health
                .get(url_test)
                .is_some_and(|plan| plan.scoped_backup)
        {
            return None;
        }
        let pinned = selected.fixed(url_test)?;
        let (pinned, pinned_outbound) = self.find_outbound(pinned)?;
        if !self.permits_tcp_alternative(pinned_outbound) {
            return None;
        }
        let selected_leaf = selected.member(selector, selector_group)?;
        let (selected_leaf, selected_outbound) = self.find_outbound(selected_leaf)?;
        if matches!(
            selected_outbound,
            ProxyOutbound::Direct | ProxyOutbound::Reject
        ) || selected_leaf == pinned
        {
            return None;
        }
        Some(NestedFallback {
            fallback,
            picked,
            selector,
            selector_group,
            url_test,
            url_test_group,
            pinned,
            pinned_outbound,
            selected_leaf,
        })
    }

    /// The existing aggregate pass, plus the selected and pinned leaf statuses
    /// it happens to read. Missing entries are supplemented by the caller.
    fn scan_selector(&self, nested: &NestedFallback<'_>, health: HealthView<'_>) -> SelectorScan {
        self.activate_group(nested.selector);
        let mut scan = SelectorScan::default();
        for member in &nested.selector_group.members {
            let Some((canonical, _)) = self.find_outbound(member) else {
                continue;
            };
            let observations = self.outbound_observations(canonical, health);
            let status = observations.status(canonical);
            if canonical == nested.selected_leaf {
                scan.selected_leaf = Some(status);
            }
            if canonical == nested.pinned {
                scan.pinned = Some(status);
            }
            if status.0 < health.max_failed_times {
                scan.alive = true;
                break;
            }
        }
        scan
    }

    /// Commit the verified URL-test and its current recovered-winner leaf as one decision.
    fn finish_nested<'a>(
        &'a self,
        nested: NestedFallback<'a>,
        scan: SelectorScan,
        member: &'a str,
        selected: &Selections,
        health: HealthView<'_>,
    ) -> Option<MemberChoice<'a>> {
        let selected_status = match scan.selected_leaf {
            Some(status) => status,
            None => self
                .outbound_observations(nested.selected_leaf, health)
                .status(nested.selected_leaf),
        };
        if selected_status.0 < health.max_failed_times {
            return None;
        }
        // Only a failed selected leaf can reach this branch. An identical
        // definition cannot be the distinct backup this path expects, so keep
        // the original member.
        if let (Some(selected), Some(pinned_config)) = (
            self.config.outbounds.get(nested.selected_leaf),
            self.config.outbounds.get(nested.pinned),
        ) && selected == pinned_config
        {
            return None;
        }
        let fallback_observations = self.outbound_observations(nested.pinned, health);
        let (failures, delay) = match scan.pinned {
            Some(status) => status,
            None => fallback_observations.status(nested.pinned),
        };
        let url_test_health = self.group_health_view(nested.url_test, nested.url_test_group);
        let url_test_observations = self.outbound_observations(nested.pinned, url_test_health);
        if delay.is_some() && failures < health.max_failed_times {
            // Both scopes may share one store; keep that read and check both limits.
            if std::ptr::eq(fallback_observations, url_test_observations) {
                if failures >= url_test_health.max_failed_times {
                    return None;
                }
            } else {
                let (failures, delay) = url_test_observations.status(nested.pinned);
                if delay.is_none() || failures >= url_test_health.max_failed_times {
                    return None;
                }
            }
            // A retired generation or a changed selection must keep the old member.
            if !self.secondary_generation_current(selected) {
                return None;
            }
            return Some(MemberChoice::Secondary {
                member,
                url_test: nested.url_test,
                leaf: nested.pinned,
                outbound: nested.pinned_outbound,
            });
        }
        // The pinned leaf has no usable latest result. Only a strict two-child
        // fallback whose explicit primary and pinned leaf are both dead may
        // consider the URL-test's saved automatic winner.
        if failures < health.max_failed_times {
            return None;
        }
        self.finish_recovered_winner(nested, member, selected, health)
    }

    /// A failed explicit primary and a pinned leaf that reached both of its
    /// thresholds may still leave the URL-test's saved automatic winner usable.
    /// Only the exact two-child application shape qualifies, and the bounded
    /// reads and identity checks are repeated before commit.
    fn finish_recovered_winner<'a>(
        &'a self,
        nested: NestedFallback<'a>,
        member: &'a str,
        selected: &Selections,
        health: HealthView<'_>,
    ) -> Option<MemberChoice<'a>> {
        if nested.picked != 0 || nested.fallback.members.len() != 2 {
            return None;
        }
        // The Selector must carry an explicit saved choice, not a default or
        // first member.
        let explicit = selected.fixed(nested.selector)?;
        let (explicit, _) = self.find_outbound(explicit)?;
        if explicit != nested.selected_leaf {
            return None;
        }
        let url_test_health = self.group_health_view(nested.url_test, nested.url_test_group);
        // B must have reached its own threshold in two independent sources.
        let fallback_source = self.outbound_observations(nested.pinned, health);
        let url_test_source = self.outbound_observations(nested.pinned, url_test_health);
        if std::ptr::eq(fallback_source, url_test_source) {
            return None;
        }
        let (fallback_failures, fallback_delay) = fallback_source.status(nested.pinned);
        let (url_test_failures, url_test_delay) = url_test_source.status(nested.pinned);
        if fallback_delay.is_some()
            || fallback_failures < health.max_failed_times
            || url_test_delay.is_some()
            || url_test_failures < url_test_health.max_failed_times
        {
            return None;
        }
        // Only the URL-test's already saved automatic winner qualifies.
        let members = &nested.url_test_group.members;
        let (saved_index, saved) = self
            .shared
            .health
            .selected_indexed(nested.url_test, members)?;
        let (winner, winner_outbound) = self.find_outbound(saved)?;
        if matches!(
            winner_outbound,
            ProxyOutbound::Direct | ProxyOutbound::Reject
        ) || winner == nested.selected_leaf
            || winner == nested.pinned
            || !self.permits_tcp_alternative(winner_outbound)
            || self.udp_alignment_conflict(winner)
        {
            return None;
        }
        // A confirmed URL-test preference that is still effective outranks this choice.
        if tcp::preferred(self, nested.url_test_group, url_test_health, selected).is_some() {
            return None;
        }
        // All three resolved definitions must be readable and pairwise distinct.
        let (Some(a_definition), Some(b_definition), Some(c_definition)) = (
            self.config.outbounds.get(nested.selected_leaf),
            self.config.outbounds.get(nested.pinned),
            self.config.outbounds.get(winner),
        ) else {
            return None;
        };
        if a_definition == b_definition
            || a_definition == c_definition
            || b_definition == c_definition
        {
            return None;
        }
        // The saved winner needs its own latest positive, failure-free result
        // in both independent sources.
        let winner_fallback = self.outbound_observations(winner, health);
        let winner_url_test = self.outbound_observations(winner, url_test_health);
        if std::ptr::eq(winner_fallback, winner_url_test)
            || !latest_positive(winner_fallback.status(winner))
            || !latest_positive(winner_url_test.status(winner))
        {
            return None;
        }
        // Recheck the same saved index and name, current generation and
        // revision, and that no leaf or preference changed priority.
        let current = self
            .shared
            .health
            .selected_indexed(nested.url_test, members)?;
        if current.0 != saved_index
            || current.1 != saved
            || !latest_positive(winner_fallback.status(winner))
            || !latest_positive(winner_url_test.status(winner))
            || self
                .outbound_observations(nested.selected_leaf, health)
                .status(nested.selected_leaf)
                .0
                < health.max_failed_times
            || fallback_source.status(nested.pinned).0 < health.max_failed_times
            || url_test_source.status(nested.pinned).0 < url_test_health.max_failed_times
            || tcp::preferred(self, nested.url_test_group, url_test_health, selected).is_some()
            || tcp::preferred(self, nested.fallback, health, selected).is_some()
            || self.udp_alignment_conflict(winner)
            || !self.secondary_generation_current(selected)
        {
            return None;
        }
        Some(MemberChoice::Secondary {
            member,
            url_test: nested.url_test,
            leaf: winner,
            outbound: winner_outbound,
        })
    }

    fn secondary_generation_current(&self, selected: &Selections) -> bool {
        let Ok(active) = self.generation_active.try_read() else {
            return false;
        };
        *active && self.group_selection.load().revision == selected.revision
    }

    fn balance_index(&self, canonical: &str, rotation: Rotation, advance: bool) -> usize {
        self.shared
            .group_counters
            .read()
            .ok()
            .and_then(|counters| {
                counters.get(canonical).map(|group| {
                    let counter = match rotation {
                        Rotation::Shared => &group.shared,
                        Rotation::FilteredUdp => &group.filtered_udp,
                    };
                    if advance {
                        counter.fetch_add(1, Ordering::Relaxed)
                    } else {
                        counter.load(Ordering::Relaxed)
                    }
                })
            })
            .unwrap_or(0) as usize
    }

    fn activate_group(&self, canonical: &str) {
        let Some(plan) = self.group_health.get(canonical) else {
            return;
        };
        if plan
            .activation
            .as_ref()
            .is_some_and(LazyActivation::activate)
        {
            for provider in &plan.shared_providers {
                self.activate_provider(provider);
            }
        }
    }

    fn activate_provider_node(&self, canonical: &str) {
        if let Some(provider) = self.provider_nodes.get(canonical) {
            self.activate_provider(provider);
        }
    }

    fn activate_provider(&self, name: &str) {
        if let Some(activation) = self
            .provider_health
            .get(name)
            .and_then(|plan| plan.activation.as_ref())
        {
            activation.activate();
        }
    }

    fn group_health_view(&self, canonical: &str, group: &ProxyGroup) -> HealthView<'_> {
        HealthView {
            group: self.group_health.get(canonical),
            max_failed_times: group_max_failed_times(group),
            activate_nested_groups: true,
        }
    }

    /// A stored pin can outlive its HTTP route. Checking it must not wake lazy groups.
    fn live_preference<'s>(
        &self,
        canonical: &str,
        group: &ProxyGroup,
        selected: &'s Selections,
    ) -> Option<&'s String> {
        let member = selected.preference(canonical, group)?;
        let health = HealthView {
            activate_nested_groups: false,
            ..self.group_health_view(canonical, group)
        };
        self.member_alive(member, 0, health, Some(selected))
            .then_some(member)
    }

    fn outbound_observations<'a>(
        &'a self,
        canonical: &str,
        health: HealthView<'a>,
    ) -> &'a HealthState {
        health
            .group
            .filter(|plan| plan.overrides.contains(canonical))
            .map_or(&self.shared.health, |plan| &plan.observations)
    }

    fn outbound_health(&self, canonical: &str, health: HealthView<'_>) -> (u32, Option<u32>) {
        self.outbound_observations(canonical, health)
            .status(canonical)
    }

    fn member_alive(
        &self,
        name: &str,
        depth: usize,
        health: HealthView<'_>,
        preferred_path: Option<&Selections>,
    ) -> bool {
        if depth > 16 {
            return false;
        }
        if let Some((canonical, _)) = self.find_outbound(name) {
            let (failures, _) = self.outbound_health(canonical, health);
            return failures < health.max_failed_times;
        }
        self.find_group(name).is_some_and(|(canonical, group)| {
            if health.activate_nested_groups {
                self.activate_group(canonical);
            }
            // An unused sibling cannot make a preferred selector's route healthy.
            // Ordinary automatic ranking keeps its existing aggregate group view.
            if group.kind == GroupKind::Select
                && let Some(selected) = preferred_path
            {
                return selected.member(canonical, group).is_some_and(|member| {
                    self.member_alive(member, depth + 1, health, preferred_path)
                });
            }
            group
                .members
                .iter()
                .any(|member| self.member_alive(member, depth + 1, health, preferred_path))
        })
    }

    fn member_delay(
        &self,
        name: &str,
        depth: usize,
        health: HealthView<'_>,
        selected: &Selections,
    ) -> Option<u32> {
        self.member_delay_by(name, depth, health, selected, |observations, name| {
            observations.status(name).1
        })
    }

    fn member_delay_by(
        &self,
        name: &str,
        depth: usize,
        health: HealthView<'_>,
        selected: &Selections,
        delay: impl Fn(&HealthState, &str) -> Option<u32> + Copy,
    ) -> Option<u32> {
        if depth > 16 {
            return None;
        }
        let global = self.implicit_global_member(name, selected);
        let name = global.as_deref().unwrap_or(name);
        if let Some((canonical, _)) = self.find_outbound(name) {
            return delay(self.outbound_observations(canonical, health), canonical);
        }
        let (canonical, group) = self.find_group(name)?;
        if health.activate_nested_groups {
            self.activate_group(canonical);
        }
        let preference = selected.preference(canonical, group);
        let alive = |member: &str| {
            self.member_alive(member, depth + 1, health, preference.map(|_| selected))
        };
        let nested_delay =
            |member: &String| self.member_delay_by(member, depth + 1, health, selected, delay);
        if let Some(member) = preference.filter(|member| alive(member)) {
            return nested_delay(member);
        }
        match group.kind {
            GroupKind::Select => selected.member(canonical, group).and_then(nested_delay),
            GroupKind::Fallback => group
                .members
                .iter()
                .find(|member| alive(member))
                .and_then(nested_delay)
                .or_else(|| group.members.first().and_then(nested_delay)),
            GroupKind::UrlTest | GroupKind::LoadBalance => group
                .members
                .iter()
                .filter(|member| alive(member))
                .filter_map(nested_delay)
                .min(),
        }
    }

    /// Map a connection target for routing and dialing.
    ///
    /// Fake-IP destinations are replaced by their associated domain so rules and
    /// outbounds never see or dial a fake-IP address. Domain targets are
    /// returned as-is. Real-IP associations are considered separately for routing.
    fn map_target(&self, target: Target) -> Result<(Target, Option<String>), ProxyError> {
        let Some(address) = target.ip() else {
            let domain = target.domain().map(str::to_string);
            return Ok((target, domain));
        };
        if self.resolver.is_fake_ip(address) {
            let domain = self.resolver.domain_for_ip(address).ok_or_else(|| {
                ProxyError::Protocol(format!(
                    "fake-IP destination {address} has no domain mapping; refusing to connect"
                ))
            })?;
            let mapped = Target::new(TargetHost::Domain(domain.clone()), target.port)?;
            return Ok((mapped, Some(domain)));
        }
        Ok((target, None))
    }

    async fn dial_dns_upstream(
        &self,
        proxy: Option<&str>,
        host: &str,
        port: u16,
    ) -> Result<BoxedIo, DnsError> {
        match proxy {
            None => {
                let address = host.parse::<IpAddr>().map_err(|_| {
                    DnsError::Resolve(format!(
                        "DNS upstream host `{host}` must be an IP address when dialed directly; \
                         configure an IP upstream or route it through a proxy"
                    ))
                })?;
                let stream = self
                    .dialer
                    .connect_addr(SocketAddr::new(address, port))
                    .await
                    .map_err(|error| {
                        dns_proxy_error(
                            error,
                            format_args!("direct DNS connection to {address}:{port} failed"),
                        )
                    })?;
                Ok(Box::new(stream))
            }
            Some(proxy) if proxy.eq_ignore_ascii_case(DIRECT) => {
                // Bootstrap outside the normal resolver policy to avoid recursion.
                let stream = self
                    .dns_bootstrap_dialer()
                    .connect_proxy_server(host, port)
                    .await
                    .map_err(|error| {
                        dns_proxy_error(
                            error,
                            format_args!("direct DNS connection to `{host}:{port}` failed"),
                        )
                    })?;
                Ok(Box::new(stream))
            }
            Some(proxy) => {
                let (_, outbound, target) = self.dns_proxy_route(proxy, host, port)?;
                let bootstrap_dialer;
                let dialer =
                    if matches!(outbound, ProxyOutbound::Direct) && target.domain().is_some() {
                        // The normal direct resolver can contain this same upstream.
                        bootstrap_dialer = self.dns_bootstrap_dialer();
                        &bootstrap_dialer
                    } else {
                        &self.dialer
                    };
                let stream = outbound.connect(&target, dialer).await.map_err(|error| {
                    dns_proxy_error(
                        error,
                        format_args!("DNS upstream `{target}` via `{proxy}` failed"),
                    )
                })?;
                Ok(Box::new(stream))
            }
        }
    }

    async fn dial_dns_udp_upstream(
        &self,
        proxy: &str,
        host: &str,
        port: u16,
    ) -> Result<Box<dyn DnsDatagramSession>, DnsError> {
        let (outbound_name, outbound, mut target) =
            self.dns_route(proxy, host, port, Network::Udp)?;
        let tcp_peer_ip = if let ProxyOutbound::Vless {
            udp: VlessUdpMode::Xudp,
            ..
        } = outbound
            && let Some(domain) = target.domain()
        {
            // XUDP needs a numeric peer. Bootstrap only the DNS endpoint so
            // target policy cannot recurse and the proxy node keeps its own resolver.
            tracing::debug!(target: "xudao_dns", "bootstrapping XUDP DNS endpoint");
            let address = self
                .resolver
                .bootstrap_host(domain)
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| DnsError::NoAddresses(domain.to_owned()))?;
            target.host = TargetHost::Ip(address);
            Some(address)
        } else {
            None
        };
        let bootstrap_dialer;
        let dialer = if matches!(outbound, ProxyOutbound::Direct) && target.domain().is_some() {
            bootstrap_dialer = self.dns_bootstrap_dialer();
            &bootstrap_dialer
        } else {
            &self.dialer
        };
        let session = outbound
            .connect_udp(&target, dialer)
            .await
            .map_err(|error| {
                dns_proxy_error(
                    error,
                    format_args!("UDP DNS upstream `{target}` via `{outbound_name}` failed"),
                )
            })?;
        Ok(Box::new(EngineDnsDatagramSession {
            session,
            outbound_name: outbound_name.to_owned(),
            tcp_peer_ip,
        }))
    }

    fn dns_bootstrap_dialer(&self) -> Dialer {
        let resolver = Arc::new(EngineBootstrapResolver(Arc::clone(&self.resolver)));
        self.dialer_with_resolver(Some(resolver))
    }

    pub(super) fn dialer_with_resolver(&self, resolver: Option<Arc<dyn HostResolver>>) -> Dialer {
        Dialer::new(self.outbound_mark, resolver)
            .with_socket_policy(self.sockets.clone())
            .with_tcp_options(tcp_options_for(&self.config))
    }

    fn dns_proxy_route(
        &self,
        proxy: &str,
        host: &str,
        port: u16,
    ) -> Result<(&str, &ProxyOutbound, Target), DnsError> {
        self.dns_route(proxy, host, port, Network::Tcp)
    }

    fn dns_route(
        &self,
        proxy: &str,
        host: &str,
        port: u16,
        network: Network,
    ) -> Result<(&str, &ProxyOutbound, Target), DnsError> {
        let target_host = match dns_upstream_ip(host) {
            Some(address) => TargetHost::Ip(address),
            None => TargetHost::Domain(host.to_string()),
        };
        let target = Target::new(target_host, port).map_err(|error| {
            DnsError::Resolve(format!(
                "invalid DNS upstream target `{host}:{port}`: {error}"
            ))
        })?;
        let (name, outbound) = match network {
            Network::Tcp => self.resolve_route(proxy, 0),
            Network::Udp => self
                .walk_udp(proxy, port, RoutePurpose::Infrastructure, |_| {})
                .map(|(name, outbound, _)| (name, outbound)),
        }
        .ok_or_else(|| {
            if self.config.startup_dns_route_pending(proxy) {
                DnsError::StartupRoutePending(proxy.to_owned())
            } else {
                DnsError::Resolve(format!("DNS upstream proxy `{proxy}` is unknown"))
            }
        })?;
        if matches!(outbound, ProxyOutbound::Reject) {
            return Err(DnsError::Resolve(format!(
                "DNS upstream proxy `{proxy}` resolves to REJECT"
            )));
        }
        Ok((name, outbound, target))
    }

    fn rules(&self) -> &[Rule] {
        self.rules.rules()
    }

    fn mode(&self) -> Mode {
        *self
            .mode
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn plan_for_mode(&self, mode: Mode) -> Option<&FastPathPlan> {
        self.fast_path_plan.as_ref().filter(|_| mode == Mode::Rule)
    }

    fn effective_plan(&self) -> Option<&FastPathPlan> {
        self.plan_for_mode(self.mode())
    }

    fn needs_kernel_update(&self, next: &Self) -> bool {
        #[cfg(target_os = "linux")]
        if self.fake_capture != next.fake_capture
            || self.resolver.fake_ip_ranges() != next.resolver.fake_ip_ranges()
        {
            return true;
        }
        self.effective_plan() != next.effective_plan()
    }

    /// The caller holds the generation lock or has excluded startup.
    fn set_mode(&self, mode: Mode, _live: Option<&mut RunningGeneration>) -> Result<(), String> {
        let current = self.mode();
        if current == mode {
            return Ok(());
        }
        if self.config.ebpf.require
            && needs_fast_path_plan(&self.config)
            && self.plan_for_mode(mode).is_none()
        {
            return Err("The requested mode is incompatible with required eBPF.".into());
        }

        // Keep the lock used by new connections out of blocking kernel work.
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        if let Some(live) = _live
            && !live.embedded
            && (current == Mode::Rule || mode == Mode::Rule)
        {
            let staged = live
                .prepare_fast_path_reload(self, self, mode)
                .map_err(|_| "Could not safely switch eBPF routing mode.")?;
            self.publish_mode(mode)
                .inspect_err(|_| live.restore_kernel(self, staged))?;
            live.resume_kernel(staged);
            return Ok(());
        }
        self.publish_mode(mode)
    }

    fn publish_mode(&self, mode: Mode) -> Result<(), String> {
        *self
            .mode
            .write()
            .map_err(|_| "Routing mode state is unavailable.")? = mode;
        Ok(())
    }

    fn preview_choice<'a>(
        &'a self,
        canonical: &'a str,
        group: &'a ProxyGroup,
        selected: &'a Selections,
    ) -> Option<MemberChoice<'a>> {
        let choice = self.choose_member_resolved(
            canonical,
            group,
            RoutePurpose::Preview,
            None,
            selected,
            &mut Vec::new(),
        )?;
        Some(match choice {
            MemberChoice::Member(member) => {
                let member = self
                    .udp_alternative(canonical, group, selected, 1, &member)
                    .cloned()
                    .unwrap_or(member);
                MemberChoice::Member(member)
            }
            secondary => secondary,
        })
    }

    fn group_now(&self, name: &str) -> Option<String> {
        let selected = self.group_selection.load();
        let (canonical, group) = self.find_group(name)?;
        self.activate_group(canonical);
        self.preview_choice(canonical, group, &selected)
            .map(MemberChoice::into_member)
    }

    /// Configured member spelling and the public record of its selected leaf.
    fn group_preview(&self, name: &str) -> Option<(String, u32, Option<MemberHealth>)> {
        let selected = self.group_selection.load();
        self.group_preview_with_udp(name, &selected)
            .map(|(now, delay, health, _)| (now, delay, health))
    }

    /// One preview choice yields the API now, delay, health and UDP verdict for
    /// the same selection revision.
    fn group_preview_with_udp(
        &self,
        name: &str,
        selected: &Selections,
    ) -> Option<(String, u32, Option<MemberHealth>, bool)> {
        let (canonical, group) = self.find_group(name)?;
        // Only the queried group gets a first-use notification. Following its
        // selected path for metrics must not activate additional checks.
        self.activate_group(canonical);
        let Some(choice) = self.preview_choice(canonical, group, selected) else {
            // An empty enabled LoadBalance follows only its own flag.
            let udp = !group.disable_udp && group.kind == GroupKind::LoadBalance;
            return Some((String::new(), 0, None, udp));
        };
        // The root group owns its disable flag; LoadBalance reports only that
        // flag. Configured groups start at depth 1, synthetic GLOBAL at 0.
        let implicit_global =
            canonical.eq_ignore_ascii_case(GLOBAL) && !self.config.groups.contains_key(canonical);
        let root_depth = usize::from(!implicit_global);
        let health = match &choice {
            MemberChoice::Secondary { leaf, .. } => self.shared.health.get(leaf),
            MemberChoice::Member(member) => self
                .walk_tcp(
                    member,
                    root_depth,
                    selected,
                    TcpWalk {
                        purpose: RoutePurpose::Preview.below(group),
                        align_udp: !group.disable_udp,
                        keys: None,
                    },
                    |_| {},
                )
                .and_then(|(leaf, _)| self.shared.health.get(leaf)),
        };
        let delay = health.as_ref().and_then(|entry| entry.delay).unwrap_or(0);
        let now = choice.into_member();
        let udp = !group.disable_udp
            && (group.kind == GroupKind::LoadBalance
                || self.group_udp_at(&now, selected, root_depth));
        Some((now, delay, health, udp))
    }

    fn activate_health(&self, name: &str) -> HealthView<'_> {
        if let Some((canonical, group)) = self.find_group(name) {
            self.activate_group(canonical);
            return self.group_health_view(canonical, group);
        }
        if let Some((canonical, _)) = self.find_outbound(name) {
            self.activate_provider_node(canonical);
        }
        HealthView {
            group: None,
            max_failed_times: DEFAULT_MAX_FAILED_TIMES,
            activate_nested_groups: true,
        }
    }

    /// Whether an outbound or group currently has a healthy route.
    fn is_alive(&self, name: &str) -> bool {
        self.member_alive(name, 0, self.activate_health(name), None)
    }

    /// Latest delay in milliseconds for an outbound or group.
    fn delay(&self, name: &str) -> Option<u32> {
        self.member_delay(
            name,
            0,
            self.activate_health(name),
            &self.group_selection.load(),
        )
    }

    /// Whether an outbound or group with this name exists.
    fn knows_proxy(&self, name: &str) -> bool {
        self.find_outbound(name).is_some() || self.find_group(name).is_some()
    }

    /// Probe the current route for a proxy or group and record the result.
    async fn probe_delay(
        &self,
        selected: &Selections,
        name: &str,
        url: &str,
        timeout: Duration,
        expected: &[RangeInclusive<u16>],
    ) -> Result<u32, String> {
        let (outbound_name, outbound) = self
            .walk_route(name, 0, selected, &mut |_| {})
            .ok_or_else(|| format!("unknown proxy or group `{name}`"))?;
        let unified_delay = self.config.unified_delay.unwrap_or(false);
        let response =
            probe::http_probe_response(outbound, url, &self.dialer, timeout, unified_delay)
                .await
                .map_err(|error| error.to_string())?;
        if !expected.is_empty()
            && !expected
                .iter()
                .any(|range| range.contains(&response.status))
        {
            return Err(format!(
                "latency probe returned unexpected status {}",
                response.status
            ));
        }
        let millis = u32::try_from(response.delay.as_millis())
            .unwrap_or(u32::MAX)
            .max(1);
        let canonical = outbound_name.to_string();
        let active = self
            .generation_active
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *active {
            self.shared.health.record(&canonical, Some(millis));
        }
        Ok(millis)
    }

    /// Health entry for an outbound, including check history.
    fn health_entry(&self, name: &str) -> Option<MemberHealth> {
        let (canonical, _) = self.find_outbound(name)?;
        self.activate_provider_node(canonical);
        self.shared.health.get(canonical)
    }

    fn select_group(&self, name: &str, member: &str) -> Result<(), String> {
        let (canonical, group) = self
            .find_group(name)
            .ok_or_else(|| format!("unknown proxy group `{name}`"))?;
        if group.kind == GroupKind::LoadBalance {
            return Err(format!("proxy group `{name}` is not a selector"));
        }
        let member = group
            .members
            .iter()
            .find(|candidate| candidate.eq_ignore_ascii_case(member))
            .ok_or_else(|| format!("proxy group `{name}` has no member `{member}`"))?;
        self.write_group_selection(canonical, Some(member))
    }

    fn clear_group_selection(&self, name: &str) -> Result<(), String> {
        let (canonical, group) = self
            .find_group(name)
            .ok_or_else(|| format!("unknown proxy group `{name}`"))?;
        if !matches!(group.kind, GroupKind::UrlTest | GroupKind::Fallback) {
            return Err(format!("proxy group `{name}` is not an automatic selector"));
        }
        self.write_group_selection(canonical, None)
    }

    fn write_group_selection(
        &self,
        canonical: &str,
        member: Option<&String>,
    ) -> Result<(), String> {
        // Also serialize writers before a running server has been registered.
        let active = self
            .generation_active
            .write()
            .map_err(|_| "proxy group state is poisoned".to_string())?;
        if !*active {
            return Err("proxy group belongs to a retired generation".into());
        }
        let selected = self.group_selection.load();
        if selected.fixed(canonical) == member {
            return Ok(());
        }
        let mut next = Selections::clone(&selected);
        if let Some(member) = member {
            next.groups.insert(
                canonical.to_owned(),
                SelectorChoice {
                    member: member.clone(),
                    explicit: true,
                },
            );
        } else {
            next.groups.remove(canonical);
        }
        next.manual_revision = next.manual_revision.wrapping_add(1);
        if self
            .group_health
            .get(canonical)
            .is_some_and(|plan| plan.scoped_backup)
        {
            next.pin_revisions
                .insert(canonical.to_owned(), next.manual_revision);
        }
        self.publish_selections(next);
        Ok(())
    }

    // Callers hold the generation write guard through publication.
    fn publish_selections(&self, mut next: Selections) {
        next.revision = next.revision.wrapping_add(1);
        self.group_selection.store(Arc::new(next));
    }

    async fn run_group_health_loop(&self, name: &str) {
        let Some(plan) = self.group_health.get(name) else {
            return;
        };
        if let Some(activation) = &plan.activation {
            activation.notify.notified().await;
        }
        loop {
            self.check_targets(name, &plan.targets, &plan.settings, Some(plan))
                .await;
            self.refresh_url_test(name);
            tokio::time::sleep(plan.settings.interval).await;
        }
    }

    async fn run_provider_health_loop(&self, name: &str) {
        let Some(plan) = self.provider_health.get(name) else {
            return;
        };
        if let Some(activation) = &plan.activation {
            activation.notify.notified().await;
        }
        loop {
            self.check_targets(name, &plan.nodes, &plan.settings, None)
                .await;
            for group in &plan.url_test_groups {
                self.refresh_url_test(group);
            }
            tokio::time::sleep(plan.settings.interval).await;
        }
    }

    async fn check_targets(
        &self,
        owner: &str,
        targets: &BTreeSet<String>,
        settings: &ProbeSettings,
        group: Option<&GroupHealthPlan>,
    ) {
        let semaphore = &self.shared.health_probes;
        let manual_revision = self.group_selection.load().manual_revision;
        let mut failed = false;
        let mut targets = targets.iter();
        let mut tasks = JoinSet::new();
        loop {
            while tasks.len() < MAX_CONCURRENT_HEALTH_PROBES {
                let Some(target) = targets.next() else {
                    break;
                };
                let Some((outbound_name, outbound)) = self.find_outbound(target) else {
                    continue;
                };
                // Hold the permit before cloning the outbound and connection
                // settings so queued targets cost nothing beyond their name.
                // The acquisition is queued once and pinned: dropping and
                // re-creating the future would give up this owner's place in
                // line. Finished probes are published while that single
                // acquisition is pending, so a completed observation never
                // waits behind the next slot.
                let acquire = Arc::clone(semaphore).acquire_owned();
                tokio::pin!(acquire);
                let permit = loop {
                    let has_tasks = !tasks.is_empty();
                    tokio::select! {
                        biased;
                        Some(joined) = tasks.join_next(), if has_tasks => {
                            if !self.record_probe_outcome(owner, group, joined, &mut failed) {
                                return;
                            }
                        }
                        permit = &mut acquire => break permit,
                    }
                };
                let Ok(permit) = permit else {
                    break;
                };
                let outbound = outbound.clone();
                let outbound_name = outbound_name.to_string();
                let url = settings.url.clone();
                let timeout = settings.timeout;
                let expected_status = settings.expected_status;
                let unified_delay = self.config.unified_delay.unwrap_or(false);
                let dialer = self.dialer.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let result = probe::http_probe(
                        &outbound,
                        &url,
                        &dialer,
                        timeout,
                        expected_status,
                        unified_delay,
                    )
                    .await;
                    (outbound_name, result)
                });
                #[cfg(test)]
                self.shared
                    .health_task_peak
                    .fetch_max(tasks.len(), Ordering::Relaxed);
            }

            let Some(joined) = tasks.join_next().await else {
                break;
            };
            if !self.record_probe_outcome(owner, group, joined, &mut failed) {
                return;
            }
        }
        if failed {
            self.clear_failed_fallbacks(manual_revision);
        }
    }

    /// Record one joined probe observation for this owner.
    ///
    /// Returns `false` once the generation has been retired, so the caller stops
    /// the round without publishing to a replacement snapshot.
    fn record_probe_outcome(
        &self,
        owner: &str,
        group: Option<&GroupHealthPlan>,
        joined: Result<(String, xudao_proxy::Result<probe::ProbeResponse>), tokio::task::JoinError>,
        failed: &mut bool,
    ) -> bool {
        let Ok((name, result)) = joined else {
            return true;
        };
        let delay = match result {
            Ok(probe) => Some(
                u32::try_from(probe.delay.as_millis())
                    .unwrap_or(u32::MAX)
                    .max(1),
            ),
            Err(error) => {
                tracing::debug!(%owner, outbound = %name, %error, "health check failed");
                *failed = true;
                None
            }
        };
        let active = self
            .generation_active
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !*active {
            return false;
        }
        let health = group
            .filter(|plan| plan.overrides.contains(&name))
            .map_or(&*self.shared.health, |plan| &plan.observations);
        health.record(&name, delay);
        true
    }

    fn clear_failed_fallbacks(&self, manual_revision: u64) {
        // Both provider and group probes can update shared health. Recheck each
        // preference against its own observations, without waking lazy groups.
        if self.group_selection.load().groups.is_empty() {
            return;
        }
        // Never upgrade a probe's read guard. Fence retirement, recovery and
        // newer dashboard choices (including clear followed by re-selection).
        let active = self
            .generation_active
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let selected = self.group_selection.load();
        if !*active || selected.manual_revision != manual_revision {
            return;
        }
        let mut next = None;
        for (name, choice) in &selected.groups {
            let Some(group) = self
                .groups
                .get(name)
                .filter(|group| choice.explicit && group.kind == GroupKind::Fallback)
            else {
                continue;
            };
            let health = HealthView {
                activate_nested_groups: false,
                ..self.group_health_view(name, group)
            };
            if !self.member_alive(&choice.member, 0, health, Some(&selected)) {
                next.get_or_insert_with(|| Selections::clone(&selected))
                    .groups
                    .remove(name);
            }
        }
        if let Some(next) = next {
            self.publish_selections(next);
        }
    }

    fn probe_targets(&self, members: &[String]) -> BTreeSet<String> {
        let mut targets = BTreeSet::new();
        let mut visited_groups = BTreeMap::new();
        for member in members {
            self.collect_probe_targets(member, 0, &mut targets, &mut visited_groups);
        }
        targets
    }

    fn collect_probe_targets<'a>(
        &'a self,
        name: &str,
        depth: usize,
        targets: &mut BTreeSet<String>,
        visited_groups: &mut BTreeMap<&'a str, usize>,
    ) {
        if depth > 16 {
            return;
        }
        if let Some((canonical, _)) = self.find_outbound(name) {
            targets.insert(canonical.to_string());
            return;
        }
        if let Some((canonical, group)) = self.find_group(name) {
            // A shorter path can reach more leaves within the depth limit.
            let previous_depth = visited_groups.entry(canonical).or_insert(usize::MAX);
            if depth >= *previous_depth {
                return;
            }
            *previous_depth = depth;
            for member in &group.members {
                self.collect_probe_targets(member, depth + 1, targets, visited_groups);
            }
        }
    }

    fn refresh_url_test(&self, canonical: &str) {
        let Some(group) = self
            .groups
            .get(canonical)
            .filter(|group| group.kind == GroupKind::UrlTest)
        else {
            return;
        };
        // Keep lazy nested groups idle during background selection updates.
        let health = HealthView {
            activate_nested_groups: false,
            ..self.group_health_view(canonical, group)
        };
        let Some(plan) = health.group else {
            return;
        };
        if plan
            .activation
            .as_ref()
            .is_some_and(|activation| !activation.is_active())
        {
            return;
        }
        // Group and provider rounds can finish together. Compare against the
        // last published winner without blocking readers during the scan.
        let _refresh = plan
            .url_test_refresh
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = self
            .generation_active
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !*active {
            return;
        }
        let selected = self.group_selection.load();
        let current = self.shared.health.selected_for(canonical, &group.members);
        let current_delay = current.and_then(|member| {
            self.member_delay_by(member, 0, health, &selected, HealthState::url_test_delay)
        });
        // Only the selected route can keep a nested selector through a missed probe.
        if current_delay.is_none()
            && current.is_some_and(|member| self.member_alive(member, 0, health, Some(&selected)))
        {
            return;
        }
        // Filter at each leaf before taking the minimum, including in nested groups.
        let rank = |observations: &HealthState, name: &str| {
            observations.url_test_candidate_delay(name, current_delay)
        };
        let mut fastest: Option<(&str, u32, usize)> = None;
        for (index, member) in group.members.iter().enumerate() {
            if current.is_some_and(|name| name.eq_ignore_ascii_case(member)) {
                continue;
            }
            let Some(delay) = self.member_delay_by(member, 0, health, &selected, rank) else {
                continue;
            };
            if fastest.is_none_or(|(_, best, _)| delay < best) {
                fastest = Some((member, delay, index));
            }
        }
        let Some((fastest_member, fastest_delay, fastest_index)) = fastest else {
            return;
        };
        let tolerance = u32::try_from(group.tolerance_ms.unwrap_or(DEFAULT_HEALTH_TOLERANCE_MS))
            .unwrap_or(u32::MAX);
        if current_delay.is_none_or(|delay| delay > fastest_delay.saturating_add(tolerance)) {
            self.shared
                .health
                .set_selected_index(canonical, fastest_member, fastest_index);
        }
    }
}

/// Outbounds and runtime groups from one published routing snapshot.
#[derive(Clone)]
pub struct ProxyView {
    state: Arc<EngineState>,
    selections: Arc<Selections>,
}

impl ProxyView {
    pub fn config(&self) -> &Config {
        &self.state.config
    }

    pub fn groups(&self) -> &BTreeMap<String, ProxyGroup> {
        &self.state.groups
    }

    pub fn find_group(&self, name: &str) -> Option<(&str, &ProxyGroup)> {
        self.state.find_group(name)
    }

    pub fn knows_proxy(&self, name: &str) -> bool {
        self.state.knows_proxy(name)
    }

    async fn probe_permit(&self) -> Result<tokio::sync::SemaphorePermit<'_>, String> {
        self.state
            .shared
            .health_probes
            .acquire()
            .await
            .map_err(|error| error.to_string())
    }

    /// Probe this view's route within the dashboard deadline, including admission.
    pub async fn probe_delay_with_options(
        &self,
        name: &str,
        url: &str,
        deadline: Instant,
        expected: &[RangeInclusive<u16>],
    ) -> Result<u32, String> {
        timeout_at(deadline, async {
            let _permit = self.probe_permit().await?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("latency probe timed out".to_string());
            }
            self.state
                .probe_delay(&self.selections, name, url, remaining, expected)
                .await
        })
        .await
        .map_err(|error| error.to_string())?
    }

    /// A manual provider check gets its per-node timeout after admission, like a
    /// scheduled check. Only successful dashboard probes update the history.
    pub async fn probe_provider_node(
        &self,
        name: &str,
        check: &xudao_config::HealthCheckConfig,
    ) -> Result<u32, String> {
        let _permit = self.probe_permit().await?;
        let settings = ProbeSettings::new(check);
        let expected = settings
            .expected_status
            .map_or(200..=299, |status| status..=status);
        self.state
            .probe_delay(
                &self.selections,
                name,
                &settings.url,
                settings.timeout,
                std::slice::from_ref(&expected),
            )
            .await
    }

    /// Effective UDP capability of one runtime outbound. Transport capability
    /// and the explicit `udp: false` metadata are both consulted; no probe runs.
    pub fn outbound_udp(&self, name: &str) -> bool {
        self.state.outbound_udp(name)
    }

    /// Effective UDP capability of the group's current selected leaf. It follows
    /// implicit GLOBAL and selector nesting without activation or rotation.
    pub fn group_udp(&self, name: &str) -> bool {
        self.state.group_udp_at(name, &self.selections, 0)
    }

    /// Current group preview from this published snapshot.
    pub fn group_preview(&self, name: &str) -> Option<(String, u32, Option<MemberHealth>)> {
        self.state
            .group_preview_with_udp(name, &self.selections)
            .map(|(now, delay, health, _)| (now, delay, health))
    }

    /// Combined now/delay/health/udp from one pinned selection revision.
    pub fn group_view(&self, name: &str) -> Option<(String, u32, Option<MemberHealth>, bool)> {
        self.state.group_preview_with_udp(name, &self.selections)
    }

    /// Fixed preference from the same revision as the rest of this view.
    pub fn group_fixed(&self, name: &str) -> Option<String> {
        let (canonical, _) = self.state.find_group(name)?;
        self.selections.fixed(canonical).cloned()
    }
}

/// Resolve a provider name like the control API: exact first, then the first
/// case-insensitive match in BTree order. Manual updates must target the same
/// provider the caller observed through GET.
fn find_provider<'a, T>(
    providers: &'a BTreeMap<String, T>,
    name: &str,
) -> Option<(&'a str, &'a T)> {
    providers
        .get_key_value(name)
        .or_else(|| {
            providers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
        })
        .map(|(key, provider)| (key.as_str(), provider))
}

impl Engine {
    fn running(&self) -> Option<Arc<Mutex<RunningGeneration>>> {
        self.running
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|control| control.generation.upgrade())
    }

    /// Pin the current generation for a reload candidate. Passing the token to
    /// [`RunningServer::reload_prepared_from`] refuses stale publication.
    pub fn reload_token(&self) -> ReloadToken {
        ReloadToken(self.current())
    }

    /// Read the configuration and effective mode from one published snapshot.
    pub fn config_and_mode(&self) -> (Arc<Config>, Mode) {
        let state = self.current();
        (Arc::clone(&state.config), state.mode())
    }

    /// Refresh a provider through the running server and await its commit.
    pub async fn refresh_provider(
        &self,
        source: ProviderSource,
        name: &str,
    ) -> Result<(), ProviderRefreshError> {
        // Resolve the same canonical provider GET exposes, then make an
        // inline refresh a verified no-op instead of a file or cache read.
        let config = Arc::clone(&self.current().config);
        let resolved = match source {
            ProviderSource::Proxy => find_provider(&config.proxy_providers, name)
                .map(|(canonical, provider)| (canonical, provider.kind)),
            ProviderSource::Rule => find_provider(&config.rule_providers, name)
                .map(|(canonical, provider)| (canonical, provider.kind)),
        };
        let name = match resolved {
            Some((_, ProxyProviderKind::Inline)) => return Ok(()),
            Some((canonical, _)) => canonical,
            None => name,
        };
        let updates = self
            .running
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|control| control.updates.clone())
            .ok_or_else(|| {
                ProviderRefreshError::new(
                    "provider-refresh-unavailable",
                    "provider updater is unavailable",
                )
            })?;
        updates.request(source, name).await.map(|_| ())
    }

    /// Current validated configuration snapshot.
    pub fn config(&self) -> Arc<Config> {
        Arc::clone(&self.current().config)
    }

    /// Pin the configured outbounds and effective groups, including the implicit GLOBAL.
    pub fn proxy_view(&self) -> ProxyView {
        let state = self.current();
        let selections = state.group_selection.load_full();
        ProxyView { state, selections }
    }

    /// Effective UDP capability of one runtime outbound, from the current view.
    pub fn outbound_udp(&self, name: &str) -> bool {
        self.current().outbound_udp(name)
    }

    /// Effective UDP capability of a group's current selected leaf.
    pub fn group_udp(&self, name: &str) -> bool {
        self.current().group_udp(name)
    }

    /// Return the enabled resolver. Use [`Self::enabled_dns_snapshot`] for
    /// exchanges that need the resolver's routes across a reload.
    pub fn enabled_dns_resolver(&self) -> Option<Arc<Resolver>> {
        self.enabled_dns_snapshot()
            .map(|snapshot| Arc::clone(&snapshot.0.resolver))
    }

    /// Pin the enabled resolver and its routing generation together.
    pub fn enabled_dns_snapshot(&self) -> Option<DnsSnapshot> {
        let state = self.current();
        state.config.dns.enable.then_some(DnsSnapshot(state))
    }

    pub fn flush_dns_cache(&self) -> Result<(), DnsError> {
        self.current().resolver.flush_cache()
    }

    /// Flush the fake-IP mappings owned by the snapshot current at this call.
    pub fn flush_fake_ip(&self) -> Result<(), DnsError> {
        // Fence a flush against the transfer of assignments during full reload.
        let live = self.running();
        let generation = live.as_ref().map(|live| {
            live.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        });
        let state = self.current();
        state.resolver.flush_fake_ip()?;
        drop(generation);
        #[cfg(target_os = "linux")]
        if state.config.profile.store_fake_ip
            && let Some(profile) = &self.profile
        {
            profile.save_flush(self).map_err(|_| {
                DnsError::Resolve("cannot save flushed mappings [profile-flush-failed]".into())
            })?;
        }
        Ok(())
    }

    /// Rules from the current compiled snapshot.
    pub fn rules(&self) -> Vec<Rule> {
        self.current().rules().to_vec()
    }

    pub fn mode(&self) -> Mode {
        self.current().mode()
    }

    /// Change routing for new connections. May block on kernel publication.
    pub fn set_mode(&self, mode: Mode) -> Result<(), String> {
        let Some(generation) = self.running() else {
            if self.mode() == mode {
                return Ok(());
            }
            // Startup attaches before registering the running generation. Never
            // change the mode between its plan lookup and registration.
            let _guard = self
                .start_lock
                .try_lock()
                .map_err(|_| "The engine is starting or stopping.")?;
            return self.current().set_mode(mode, None);
        };
        let mut live = generation
            .lock()
            .map_err(|_| "Routing state is unavailable.")?;
        if live.refresh.is_none() {
            return Err("The engine is stopping.".into());
        }
        self.current().set_mode(mode, Some(&mut live))
    }

    pub fn group_now(&self, name: &str) -> Option<String> {
        self.current().group_now(name)
    }

    /// Current preview with the public health record of the selected leaf.
    pub fn group_preview(&self, name: &str) -> Option<(String, u32, Option<MemberHealth>)> {
        self.current().group_preview(name)
    }

    /// Explicit preference in the group's configured spelling, independent of health.
    pub fn group_fixed(&self, name: &str) -> Option<String> {
        let state = self.current();
        let (canonical, _) = state.find_group(name)?;
        state.group_selection.load().fixed(canonical).cloned()
    }

    pub fn health(&self) -> &HealthState {
        &self.shared.health
    }

    pub fn tracker(&self) -> &Tracker {
        &self.shared.tracker
    }

    /// Shared Linux listener capacity and counters. Embedded engines have no listener slots.
    #[cfg(target_os = "linux")]
    pub fn tcp_admission_snapshot(&self) -> xudao_proxy::TcpAdmissionSnapshot {
        match &self.tcp_admission {
            Some(admission) => admission.snapshot(),
            None => xudao_proxy::TcpAdmissionSnapshot {
                limit: 0,
                active: 0,
                accepted: 0,
                rejected: 0,
                handshake_timeouts: 0,
                emfile: 0,
                enfile: 0,
            },
        }
    }

    /// Adaptive QUIC fallback evidence resets when a new routing snapshot is published.
    pub fn quic_fallback_snapshot(&self) -> QuicFallbackSnapshot {
        self.state
            .load()
            .quic_fallback
            .as_ref()
            .map(quic_fallback::Fallback::snapshot)
            .unwrap_or_default()
    }

    /// Hysteria2 UDP observations from all sessions, including those opened before reload.
    pub fn hysteria2_udp_snapshot(&self) -> xudao_proxy::Hysteria2UdpSnapshot {
        self.shared.hysteria2_udp.snapshot()
    }

    /// Transparent UDP queue reservations and cumulative drops across reloads.
    #[cfg(target_os = "linux")]
    pub fn udp_queue_snapshot(&self) -> udp::UdpQueueSnapshot {
        self.udp_queues.snapshot()
    }

    /// Register a connection manually; primarily useful for tests and embedded
    /// users that relay traffic outside the built-in inbounds.
    pub fn track_connection(
        &self,
        info: ConnectionInfo,
    ) -> Option<crate::tracker::TrackedConnection> {
        self.shared.tracker.track(info)
    }

    /// Whether an outbound or group currently has a healthy route.
    pub fn is_alive(&self, name: &str) -> bool {
        self.current().is_alive(name)
    }

    /// Latest delay in milliseconds for an outbound or group.
    pub fn delay(&self, name: &str) -> Option<u32> {
        self.current().delay(name)
    }

    /// Whether an outbound or group with this name exists.
    pub fn knows_proxy(&self, name: &str) -> bool {
        self.current().knows_proxy(name)
    }

    /// Probe the current route for a proxy or group and record the result.
    pub async fn probe_delay(&self, name: &str, url: &str) -> Result<u32, String> {
        self.probe_delay_with_options(
            name,
            url,
            Instant::now() + probe::DEFAULT_PROBE_TIMEOUT,
            std::slice::from_ref(&(200..=299)),
        )
        .await
    }

    /// Probe a dashboard route within a deadline that includes waiting for a probe slot.
    /// An empty list of expected ranges accepts any HTTP status.
    pub async fn probe_delay_with_options(
        &self,
        name: &str,
        url: &str,
        deadline: Instant,
        expected: &[RangeInclusive<u16>],
    ) -> Result<u32, String> {
        self.proxy_view()
            .probe_delay_with_options(name, url, deadline, expected)
            .await
    }

    /// Health entry for an outbound, including check history.
    pub fn health_entry(&self, name: &str) -> Option<crate::health::MemberHealth> {
        self.current().health_entry(name)
    }

    /// Select a member, or prefer it while healthy in a URL-test or fallback group.
    pub fn select_group(&self, name: &str, member: &str) -> Result<(), String> {
        self.update_group_selection(|state| state.select_group(name, member))
    }

    /// Return a URL-test or fallback group to automatic selection.
    pub fn clear_group_selection(&self, name: &str) -> Result<(), String> {
        self.update_group_selection(|state| state.clear_group_selection(name))
    }

    fn update_group_selection(
        &self,
        update: impl FnOnce(&EngineState) -> Result<(), String>,
    ) -> Result<(), String> {
        let live = self.running();
        let _generation = live.as_ref().map(|live| {
            live.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        });
        update(&self.current())
    }
}

fn transient_transport_error(error: &ProxyError) -> bool {
    use std::io::ErrorKind::{NetworkDown, NetworkUnreachable, UnexpectedEof};

    match error {
        ProxyError::Dns { .. } => false,
        // Local uplink policy can return NetworkUnreachable (E_TUN_EGRESS).
        ProxyError::Io(e) if matches!(e.kind(), NetworkUnreachable | NetworkDown) => false,
        // A peer can close during a handshake or drop a UDP control stream.
        ProxyError::Io(e) if e.kind() == UnexpectedEof => true,
        _ => error.is_transient_transport(),
    }
}

async fn setup_outbound<T>(
    connect: impl Future<Output = xudao_proxy::Result<T>>,
) -> xudao_proxy::Result<T> {
    setup_until(Instant::now() + OUTBOUND_SETUP_TIMEOUT, connect).await
}

async fn setup_until<T>(
    deadline: Instant,
    connect: impl Future<Output = xudao_proxy::Result<T>>,
) -> xudao_proxy::Result<T> {
    timeout_at(deadline, connect)
        .await
        .map_err(|_| ProxyError::Timeout("outbound setup [outbound-setup-timeout]".into()))?
}

// A client-supplied domain is not necessarily a hostname. Never print userinfo,
// paths or control characters, even when routing leaves the target untouched.
fn tcp_log_host(host: &str) -> &str {
    if host.len() <= 255
        && host
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        host
    } else {
        "<redacted>"
    }
}

struct TcpTarget<'a>(&'a Target);

impl fmt::Display for TcpTarget<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0.host {
            TargetHost::Ip(ip) => SocketAddr::new(*ip, self.0.port).fmt(f),
            TargetHost::Domain(host) => write!(f, "{}:{}", tcp_log_host(host), self.0.port),
        }
    }
}

// Protocol errors and nested I/O sources can contain arbitrary peer replies.
struct TcpError<'a>(&'a ProxyError);

impl fmt::Display for TcpError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            ProxyError::Io(error) => write!(f, "I/O error: {}", error.kind()),
            ProxyError::SocketMark(error) => write!(f, "setting SO_MARK failed: {}", error.kind()),
            ProxyError::Tls(_, error) => write!(f, "TLS error: {}", error.kind()),
            ProxyError::Protect(_) => f.write_str("socket protection failed"),
            ProxyError::Dns { .. } => f.write_str("DNS resolution failed"),
            ProxyError::Protocol(_) | ProxyError::XudpPeerError => f.write_str("protocol error"),
            ProxyError::Unsupported(_) => f.write_str("unsupported operation"),
            ProxyError::Connect(_) => f.write_str("connection error"),
            ProxyError::Timeout(_) => f.write_str("timed out"),
            ProxyError::Rejected => f.write_str("connection rejected"),
        }
    }
}

fn log_tcp_failure(
    peer: SocketAddr,
    target: impl fmt::Display,
    outbound: Option<&str>,
    error: &ProxyError,
    message: &'static str,
) {
    if !matches!(error, ProxyError::Rejected) {
        tracing::debug!(%peer, %target, outbound = outbound.map(tracing::field::display), error = %TcpError(error), "{message}");
    }
}

impl EngineState {
    async fn handle_tcp(
        &self,
        target: Target,
        mut stream: xudao_proxy::BoxedPeekableStream,
        mut meta: ConnectionMeta,
        ingress: IngressMetadata,
    ) -> xudao_proxy::Result<()> {
        let inbound_type = ingress.inbound_type;
        let peer = meta.source;
        let original_ip = target.ip();
        let port = target.port;
        let lookup = self.lookup_target(target).inspect_err(|error| {
            if let Some(ip) = original_ip {
                log_tcp_failure(
                    peer,
                    SocketAddr::new(ip, port),
                    None,
                    error,
                    "TCP fake-IP mapping failed",
                );
            }
        })?;
        let sniffed = self
            .sniff_tcp(&lookup, stream.as_mut(), meta.source.ip())
            .await;
        let (mut flow, mut route) = self
            .select_flow_with_ingress(lookup, sniffed, &mut meta, Network::Tcp, &ingress)
            .await?;
        tracing::debug!(
            %peer,
            target = %TcpTarget(&flow.target),
            host = flow.host.as_deref()
                .filter(|host| Some(*host) != flow.target.domain())
                .map(|host| tracing::field::display(tcp_log_host(host))),
            rule = %route.rule.as_deref().unwrap_or("-"),
            groups = ?route.groups,
            outbound = %route.outbound_name,
            "TCP route"
        );
        let tracker = &self.shared.tracker;
        let close_all = tracker.all_closed();
        let mut tracked = flow.track(
            tracker,
            &mut route,
            &meta,
            ConnectionNetwork::Tcp,
            inbound_type,
        );
        let target = &flow.target;
        let retry = route.tcp.take().filter(|_| port != 53);
        let mut backup = None;
        let deadline = Instant::now() + OUTBOUND_SETUP_TIMEOUT;
        let remote = {
            tokio::pin!(close_all);
            loop {
                let outbound = route.outbound_name;
                let first = retry.filter(|_| backup.is_none());
                #[cfg(target_os = "linux")]
                let timing = self
                    .shared
                    .isolated_policy()
                    .map(|paths| (paths, Instant::now()));
                // The dialer setup future is large; box it so idle tracked flows
                // keep a pointer instead of inlining that state in this future.
                let connect = Box::pin(route.outbound.connect(target, &self.dialer));
                // A later flow may defer a silent cached Hysteria2 first hop on
                // the ordinary daemon. The snapshot is taken at the attempt,
                // before any byte reaches it and only for a scoped group flow.
                let session = if self.ordinary_daemon() {
                    first.and(match route.outbound {
                        ProxyOutbound::Hysteria2(settings) => Some((settings, &self.dialer)),
                        _ => None,
                    })
                } else {
                    None
                };
                let setup = setup_until(
                    deadline,
                    tcp::attempt_with_session(first, outbound, deadline, session, connect),
                );
                let Some(result) =
                    tcp::while_open(tracked.as_ref(), close_all.as_mut(), setup).await
                else {
                    tracing::debug!(%peer, target = %TcpTarget(target), %outbound, "connection closed through the API");
                    return Ok(());
                };
                let setup = match result {
                    Ok(tcp::Attempt::Retry(next)) => {
                        tracing::debug!(%peer, target = %TcpTarget(target), previous = %outbound, outbound = %next.name, "retrying TCP setup");
                        if let Some(connection) = &mut tracked {
                            connection.retarget(next.name);
                        }
                        route.outbound_name = next.name;
                        route.outbound = next.outbound;
                        self.activate_provider_node(next.name);
                        backup = Some(next);
                        continue;
                    }
                    Ok(tcp::Attempt::Connected(remote)) => Ok(remote),
                    Err(error) => Err(error),
                };
                #[cfg(target_os = "linux")]
                let setup = match timing {
                    Some((paths, started)) => paths.tcp_setup(target, &route, started, setup),
                    None => setup,
                };
                let remote = setup.inspect_err(|error| {
                    log_tcp_failure(
                        peer,
                        TcpTarget(target),
                        Some(outbound),
                        error,
                        "TCP connect failed",
                    );
                })?;
                if let (Some(retry), Some(backup)) = (retry, backup) {
                    break retry.observe(backup, remote, deadline);
                }
                break remote;
            }
        };
        let outbound = route.outbound_name;
        let destination = TcpTarget(target);
        // Only a stream replaying one bounded request reports the synthetic end
        // that must not become an upstream shutdown. Genuine client end-of-file
        // keeps propagating for upgrades, chunked bodies, CONNECT, SOCKS and an
        // incomplete declared body.
        let bounded_completion = xudao_proxy::PeekableStream::bounded_completion(stream.as_ref());
        if bounded_completion.is_some() {
            // A bounded request hides a later client reset behind its synthetic
            // end. Watch for a confirmed reset so a pending origin connection is
            // released instead of waiting for the origin; an orderly half-close
            // and an idle client keep waiting.
            xudao_proxy::PeekableStream::watch_client_abort(stream.as_mut());
        }
        let relay = async {
            // A bounded forward HTTP request reports end-of-file once its
            // declared body was replayed. Forwarding that as an upstream
            // shutdown would send FIN before an asynchronous origin has written
            // its response, which some servers treat as a client abort. Defer
            // only that completed bounded request so the response still
            // completes; the origin socket is dropped after the relay ends.
            match (&tracked, bounded_completion) {
                (Some(connection), Some(completed)) => {
                    let remote = xudao_proxy::relay::DeferredShutdown::new(remote, completed);
                    xudao_proxy::relay::relay_counted(
                        stream,
                        remote,
                        connection.upload_counter(),
                        connection.download_counter(),
                    )
                    .await
                }
                (None, Some(completed)) => {
                    let remote = xudao_proxy::relay::DeferredShutdown::new(remote, completed);
                    xudao_proxy::relay::relay(stream, remote).await
                }
                (Some(connection), None) => {
                    xudao_proxy::relay::relay_counted(
                        stream,
                        remote,
                        connection.upload_counter(),
                        connection.download_counter(),
                    )
                    .await
                }
                (None, None) => xudao_proxy::relay::relay(stream, remote).await,
            }
            .inspect_err(|error| {
                log_tcp_failure(
                    peer,
                    &destination,
                    Some(outbound),
                    error,
                    "TCP relay failed",
                )
            })
        };
        let (uplink, downlink) = match &tracked {
            Some(connection) => tokio::select! {
                biased;
                _ = connection.closed() => {
                    tracing::debug!(%peer, target = %destination, %outbound, "connection closed through the API");
                    (0, 0)
                }
                result = relay => result?,
            },
            None => relay.await?,
        };
        drop(tracked);
        tracing::debug!(%peer, target = %destination, %outbound, uplink, downlink, "connection closed");
        Ok(())
    }

    async fn handle_udp(
        &self,
        flow: UdpFlow,
        mut packets: udp::InboundPackets,
        replies: udp::OutboundReplies,
        ingress: IngressMetadata,
    ) -> xudao_proxy::Result<()> {
        let inbound_type = ingress.inbound_type;
        let source = flow.client.ip();
        let lookup = self.lookup_target(flow.target)?;
        let admission_deadline = (self.quic_fallback.is_some()
            && lookup.flow.target.port == 443
            && lookup.flow.target.ip().is_some())
        .then(|| Instant::now() + udp::UDP_IDLE_TIMEOUT);
        let (sniffed, first_packet) =
            if let Some(protocols) = self.sniff_protocols(&lookup, Network::Udp, source) {
                let idle = udp::UDP_IDLE_TIMEOUT;
                let packet = tokio::time::timeout(idle, packets.recv())
                    .await
                    .map_err(|_| {
                        ProxyError::Timeout(format!("UDP flow idle for {}s", idle.as_secs()))
                    })?;
                let Some(packet) = packet else {
                    return Ok(());
                };
                (sniff::sniff_udp(&packet, &protocols), Some(packet))
            } else {
                (None, None)
            };

        // The datapath reports the client separately; use it for source rules.
        let mut meta = ConnectionMeta {
            source: flow.client,
            ..flow.meta
        };
        let (mut admitted, mut route) = self
            .select_flow_with_ingress(lookup, sniffed, &mut meta, Network::Udp, &ingress)
            .await?;
        let mut retry = udp_relay::RetryRoute::capture(self, &route);
        let mut client = udp_relay::Client {
            packets,
            suppressed: None,
            replies,
            first_packet,
            retry_deadline: None,
            source,
        };
        loop {
            let tracked = admitted.track(
                &self.shared.tracker,
                &mut route,
                &meta,
                ConnectionNetwork::Udp,
                inbound_type,
            );
            let target = &admitted.target;
            tracing::debug!(
                target = %TcpTarget(target),
                client = %flow.client,
                outbound = %udp_relay::log_outbound(route.outbound_name),
                "opening UDP flow"
            );

            let relay_meta = udp_relay::RelayMeta {
                fallback: self.quic_session(&route, &admitted),
                admission_deadline,
                host: admitted.host.as_deref(),
                wire_target: admitted.wire_target,
                inbound_type,
                tracked: tracked.as_ref(),
            };
            let next = client.relay(&route, target, self, Some(relay_meta)).await;
            let error = match next {
                Ok(Some(udp_relay::Next::Retry)) => {
                    // A retry can lack the admitting SNI. Only repeat the group choice.
                    if let Some(replacement) = retry
                        .as_mut()
                        .and_then(|retry| retry.resolve(target.port, route.udp))
                    {
                        route = replacement;
                        continue;
                    }
                    ProxyError::Rejected
                }
                Ok(Some(udp_relay::Next::NewHost(admission, deadline))) => {
                    let (lookup, sniffed) = *admission;
                    let selection = tokio::select! {
                        biased;
                        _ = udp_relay::client_closed(&client.replies, tracked.as_ref()) => return Ok(()),
                        _ = tokio::time::sleep_until(deadline) => return Err(udp_relay::idle_error()),
                        result = self.select_flow_with_ingress(lookup, Some(sniffed), &mut meta, Network::Udp, &ingress) => result,
                    };
                    match selection {
                        Ok((flow, selected)) => {
                            admitted = flow;
                            route = selected;
                            retry = udp_relay::RetryRoute::capture(self, &route);
                            continue;
                        }
                        Err(error) => error,
                    }
                }
                Ok(None) => {
                    tracing::debug!(
                        target = %TcpTarget(target),
                        outbound = %udp_relay::log_outbound(route.outbound_name),
                        "UDP flow closed"
                    );
                    return Ok(());
                }
                Err(error) => {
                    tracing::debug!(
                        target = %TcpTarget(target),
                        outbound = %udp_relay::log_outbound(route.outbound_name),
                        error = %udp_relay::LogError(&error),
                        "UDP relay failed"
                    );
                    error
                }
            };
            return client
                .finish_error(error, admission_deadline, tracked.as_ref())
                .await;
        }
    }
}

#[async_trait]
impl TrafficHandler for Engine {
    fn inbound_access(
        &self,
        inbound: &str,
        source: IpAddr,
    ) -> xudao_common::inbound::InboundAccess {
        self.resolve_inbound_access(inbound, source)
    }

    fn http_origin_form(&self) -> bool {
        // Production proxy browsing must reach the origin in origin form with a
        // canonical Host, and each client connection must map to one origin.
        true
    }

    #[cfg(target_os = "linux")]
    fn tcp_admission(&self) -> Option<Arc<TcpAdmission>> {
        self.tcp_admission.clone()
    }

    #[cfg(target_os = "linux")]
    fn queued_udp(self: Arc<Self>) -> Option<Arc<dyn udp::QueuedUdpHandler>> {
        if !self.shared.isolated_exec && self.state.load().config.inbounds.is_empty() {
            return None;
        }
        Some(self)
    }

    async fn handle_tcp(
        &self,
        target: Target,
        stream: xudao_proxy::BoxedPeekableStream,
        meta: ConnectionMeta,
    ) -> xudao_proxy::Result<()> {
        self.handle_tcp_with_inbound_type(target, stream, meta, InboundType::Unknown)
            .await
    }

    async fn handle_tcp_with_inbound_type(
        &self,
        target: Target,
        stream: xudao_proxy::BoxedPeekableStream,
        meta: ConnectionMeta,
        inbound_type: InboundType,
    ) -> xudao_proxy::Result<()> {
        self.handle_tcp_with_ingress(target, stream, meta, inbound_type.into())
            .await
    }

    async fn handle_tcp_with_ingress(
        &self,
        target: Target,
        stream: xudao_proxy::BoxedPeekableStream,
        meta: ConnectionMeta,
        ingress: IngressMetadata,
    ) -> xudao_proxy::Result<()> {
        // Pin one immutable snapshot for the connection's whole lifetime.
        self.current()
            .handle_tcp(target, stream, meta, ingress)
            .await
    }

    async fn handle_udp(
        &self,
        flow: UdpFlow,
        packets: mpsc::Receiver<Vec<u8>>,
        replies: mpsc::Sender<Vec<u8>>,
    ) -> xudao_proxy::Result<()> {
        self.handle_udp_with_inbound_type(flow, packets, replies, InboundType::Unknown)
            .await
    }

    async fn handle_udp_with_inbound_type(
        &self,
        flow: UdpFlow,
        packets: mpsc::Receiver<Vec<u8>>,
        replies: mpsc::Sender<Vec<u8>>,
        inbound_type: InboundType,
    ) -> xudao_proxy::Result<()> {
        self.handle_udp_with_ingress(flow, packets, replies, inbound_type.into())
            .await
    }

    async fn handle_udp_with_ingress(
        &self,
        flow: UdpFlow,
        packets: mpsc::Receiver<Vec<u8>>,
        replies: mpsc::Sender<Vec<u8>>,
        ingress: IngressMetadata,
    ) -> xudao_proxy::Result<()> {
        self.current()
            .handle_udp(
                flow,
                udp::InboundPackets::Plain(packets),
                udp::OutboundReplies::Plain(replies),
                ingress,
            )
            .await
    }
}

#[cfg(target_os = "linux")]
#[async_trait]
impl udp::QueuedUdpHandler for Engine {
    fn queues(&self) -> Arc<udp::UdpQueues> {
        Arc::clone(&self.udp_queues)
    }

    async fn handle_queued_udp(
        &self,
        flow: UdpFlow,
        packets: udp::InboundPackets,
        replies: udp::OutboundReplies,
        inbound_type: InboundType,
    ) -> xudao_proxy::Result<()> {
        self.handle_queued_udp_with_ingress(flow, packets, replies, inbound_type.into())
            .await
    }

    async fn handle_queued_udp_with_ingress(
        &self,
        flow: UdpFlow,
        packets: udp::InboundPackets,
        replies: udp::OutboundReplies,
        ingress: IngressMetadata,
    ) -> xudao_proxy::Result<()> {
        // The relay survives reloads. Pin the routing snapshot per flow.
        self.current()
            .handle_udp(flow, packets, replies, ingress)
            .await
    }
}

fn dns_upstream_ip(host: &str) -> Option<IpAddr> {
    // URL hosts can retain the brackets around IPv6 literals.
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
        .parse()
        .ok()
}

fn dns_rule_flow(host: &str, port: u16, network: Network) -> Flow<'_> {
    // Match only the endpoint as configured. Resolving a hostname here could
    // re-enter the very DNS policy whose upstream we are selecting.
    inner_rule_flow(host, dns_upstream_ip(host), port, network)
}

// Rule-driven DNS and Geo requests originate in the daemon. They have no
// client tuple, authenticated user, process or observed packet metadata.
fn inner_rule_flow(host: &str, dst_ip: Option<IpAddr>, port: u16, network: Network) -> Flow<'_> {
    Flow {
        ingress: xudao_rules::IngressFacts {
            inbound_type: Some("INNER"),
            ..Default::default()
        },
        domain: dst_ip.is_none().then_some(host),
        dst_ip,
        dst_port: port,
        network,
        src_ip: None,
        src_port: 0,
        inbound: None,
        inbound_port: 0,
        process_name: None,
        process_path: None,
        uid: None,
    }
}

struct EngineDnsDialer {
    engine: OnceLock<Weak<EngineState>>,
}

impl EngineDnsDialer {
    fn new() -> Self {
        Self {
            engine: OnceLock::new(),
        }
    }

    fn set_engine(&self, engine: Weak<EngineState>) {
        if self.engine.set(engine).is_err() {
            tracing::debug!("DNS dialer was already attached to an engine");
        }
    }

    fn engine(&self) -> Result<Arc<EngineState>, DnsError> {
        self.engine.get().and_then(Weak::upgrade).ok_or_else(|| {
            DnsError::Resolve("DNS dialer is not attached to a running engine".to_string())
        })
    }
}

#[async_trait]
impl DnsDialer for EngineDnsDialer {
    fn supports_socket_protection(&self, _proxy: &str) -> bool {
        // All routes use Dialer, including DIRECT bootstrap. Unsupported
        // library-owned socket paths are rejected by the outbound itself.
        true
    }

    fn select_upstream(
        &self,
        selector: Option<&str>,
        host: &str,
        port: u16,
        udp: bool,
    ) -> Result<String, DnsError> {
        let engine = self.engine()?;
        let network = if udp { Network::Udp } else { Network::Tcp };
        let (source, proxy) = match selector {
            Some(proxy) => ("selector", proxy),
            None => match engine.mode() {
                Mode::Direct => ("direct", DIRECT),
                Mode::Global => ("global", GLOBAL),
                Mode::Rule => {
                    let flow = dns_rule_flow(host, port, network);
                    let proxy = engine.rules.route(&flow).ok_or_else(|| {
                        DnsError::Resolve("no rule matched the DNS upstream".into())
                    })?;
                    ("rule", proxy)
                }
            },
        };
        let (name, outbound, _) = engine.dns_route(proxy, host, port, network)?;
        let direct = matches!(outbound, ProxyOutbound::Direct);
        tracing::debug!(target: "xudao_dns", source, ?network, direct, "selected DNS upstream route");
        // A named DIRECT alias must not look like a proxy to strict DNS.
        Ok(if direct { DIRECT } else { name }.to_owned())
    }

    async fn dial(&self, proxy: Option<&str>, host: &str, port: u16) -> Result<BoxedIo, DnsError> {
        self.engine()?.dial_dns_upstream(proxy, host, port).await
    }

    async fn dial_udp(
        &self,
        proxy: &str,
        host: &str,
        port: u16,
    ) -> Result<Box<dyn DnsDatagramSession>, DnsError> {
        self.engine()?
            .dial_dns_udp_upstream(proxy, host, port)
            .await
    }
}

struct EngineDnsDatagramSession {
    session: Box<dyn UdpSession>,
    outbound_name: String,
    tcp_peer_ip: Option<IpAddr>,
}

#[async_trait]
impl DnsDatagramSession for EngineDnsDatagramSession {
    async fn send(&mut self, message: &[u8]) -> Result<(), DnsError> {
        self.session.send(message).await.map_err(|error| {
            dns_proxy_error(
                error,
                format_args!("sending UDP DNS via `{}` failed", self.outbound_name),
            )
        })
    }

    async fn recv(&mut self) -> Result<Vec<u8>, DnsError> {
        self.session.recv().await.map_err(|error| {
            dns_proxy_error(
                error,
                format_args!("receiving UDP DNS via `{}` failed", self.outbound_name),
            )
        })
    }

    fn tcp_proxy(&self) -> Option<&str> {
        Some(&self.outbound_name)
    }

    fn tcp_peer_ip(&self) -> Option<IpAddr> {
        self.tcp_peer_ip
    }
}

struct EngineHostResolver {
    resolver: Arc<Resolver>,
}

#[async_trait]
impl HostResolver for EngineHostResolver {
    fn supports_socket_protection(&self) -> bool {
        true
    }

    async fn resolve_proxy_server(&self, host: &str) -> xudao_proxy::Result<Vec<IpAddr>> {
        self.resolver
            .resolve_proxy_server(host)
            .await
            .map_err(|error| {
                proxy_dns_error(
                    error,
                    format_args!("proxy server DNS resolution for `{host}` failed"),
                )
            })
    }

    async fn resolve_proxy_target(&self, host: &str) -> xudao_proxy::Result<Vec<IpAddr>> {
        self.resolver
            .resolve_proxy_target(host)
            .await
            .map_err(|error| {
                proxy_dns_error(
                    error,
                    format_args!("proxy target DNS resolution for `{host}` failed"),
                )
            })
    }

    async fn resolve_direct(&self, host: &str) -> xudao_proxy::Result<Vec<IpAddr>> {
        self.resolver.resolve_direct(host).await.map_err(|error| {
            proxy_dns_error(
                error,
                format_args!("direct DNS resolution for `{host}` failed"),
            )
        })
    }

    async fn resolve_direct_family(
        &self,
        host: &str,
        family: IpFamily,
    ) -> xudao_proxy::Result<Vec<IpAddr>> {
        match self
            .resolver
            .resolve_direct_family(host, Some(family))
            .await
        {
            Err(DnsError::NoAddresses(_)) => Ok(Vec::new()),
            Err(error) => Err(proxy_dns_error(
                error,
                format_args!("direct DNS resolution for `{host}` failed"),
            )),
            Ok(addresses) => Ok(addresses),
        }
    }
}

struct EngineBootstrapResolver(Arc<Resolver>);
#[async_trait]
impl HostResolver for EngineBootstrapResolver {
    fn supports_socket_protection(&self) -> bool {
        true
    }

    async fn resolve_proxy_server(&self, host: &str) -> xudao_proxy::Result<Vec<IpAddr>> {
        self.0.bootstrap_host(host).await.map_err(|error| {
            proxy_dns_error(error, format_args!("DNS bootstrap for `{host}` failed"))
        })
    }

    async fn resolve_direct(&self, host: &str) -> xudao_proxy::Result<Vec<IpAddr>> {
        self.resolve_proxy_server(host).await
    }
}

fn dns_proxy_error(error: ProxyError, context: std::fmt::Arguments<'_>) -> DnsError {
    match error {
        ProxyError::Protect(error) => DnsError::Protect(error),
        ProxyError::SocketMark(error) => DnsError::SocketMark(error),
        ProxyError::Unsupported(_) => DnsError::Unsupported(format!("{context}: {error}")),
        ProxyError::Io(_)
        | ProxyError::Tls(..)
        | ProxyError::Dns { .. }
        | ProxyError::Timeout(_) => DnsError::Upstream {
            context: context.to_string(),
            temporary: error.is_transient_transport(),
            source: Box::new(error),
        },
        error => DnsError::Resolve(format!("{context}: {error}")),
    }
}

fn proxy_dns_error(error: DnsError, context: std::fmt::Arguments<'_>) -> ProxyError {
    match error {
        DnsError::Protect(error) => ProxyError::Protect(error),
        DnsError::SocketMark(error) => ProxyError::SocketMark(error),
        error => ProxyError::Dns {
            context: context.to_string(),
            temporary: error.is_temporary(),
            source: Arc::new(error),
        },
    }
}

#[cfg(target_os = "linux")]
fn auto_detect_interface(config: &Config) -> bool {
    config
        .tun
        .as_ref()
        .is_some_and(|tun| tun.enable && tun.auto_detect_interface == Some(true))
}

#[cfg(target_os = "linux")]
fn linux_egress_policy(
    config: &Config,
    previous: Option<&EngineState>,
    shared: &SharedState,
) -> (Option<Arc<Egress>>, OutboundSockets) {
    let sockets = shared.sockets.clone();
    if sockets.requires_protection() {
        return (None, sockets);
    }
    let previous = previous.filter(|state| state.config.tun == config.tun);
    if let Some(state) =
        previous.filter(|state| state.config.interface_name == config.interface_name)
    {
        return (state.egress.clone(), state.sockets.clone());
    }
    // Track the live capture device even when the first pin arrives on reload.
    let egress = shared.egress.get_or_init(|| {
        let device = config
            .tun
            .as_ref()
            .filter(|tun| tun.enable)
            .map_or("", |tun| {
                tun.device.as_deref().unwrap_or(tun::DEFAULT_DEVICE)
            });
        Arc::new(Egress::new(device))
    });
    let pin = config.interface_name.as_deref().map(Arc::from);
    if pin.is_none() && !auto_detect_interface(config) {
        return (Some(Arc::clone(egress)), sockets);
    }
    let selector = Arc::clone(egress);
    let sockets =
        sockets.with_egress_selector(move |address| selector.device_for(address, pin.as_ref()));
    (Some(Arc::clone(egress)), sockets)
}

fn build_resolver(
    config: &Config,
    rules: &[Rule],
    mark: Option<u32>,
    dialer: Arc<dyn DnsDialer>,
    shared: &SharedState,
    sockets: OutboundSockets,
    previous: Option<&Resolver>,
) -> Result<Resolver, CoreError> {
    let dns = &config.dns;
    let geosites = load_dns_geosites(config, rules)?;
    let fallback_filter = if dns.fallback.is_empty() {
        None
    } else {
        build_dns_fallback_filter(dns, load_dns_fallback_geoip(config)?)
    };

    let mut nameservers = dns_server_values(&dns.nameservers);
    let mut proxy_server_nameservers = dns_server_values(&dns.proxy_server_nameservers);
    let mut fallback = dns_server_values(&dns.fallback);
    if !dns.strict && !dns.enable && nameservers.iter().all(|value| is_system_server(value)) {
        // DNS is disabled, but hostnames still need resolution. Prefer the
        // system resolver locally, falling back to public defaults.
        if nameservers.is_empty() {
            nameservers = vec!["system".to_string()];
        }
        if proxy_server_nameservers.is_empty() {
            proxy_server_nameservers = vec![
                "system".to_string(),
                "1.1.1.1".to_string(),
                "8.8.8.8".to_string(),
            ];
        }
        if fallback.is_empty() {
            fallback = vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()];
        }
    }

    let options = ResolverOptions {
        strict: dns.strict,
        respect_rules: dns.respect_rules,
        mode: if dns.enable && dns.mode == ConfigDnsMode::FakeIp {
            DnsMode::FakeIp
        } else {
            DnsMode::Normal
        },
        nameservers,
        fallback,
        // Never speculate against implicit infrastructure resolvers.
        fallback_lazy_query: dns.fallback.is_empty() || dns.fallback_lazy_query,
        fallback_filter,
        default_nameservers: dns_server_values(&dns.default_nameservers),
        proxy_server_nameservers,
        direct_nameservers: dns_server_values(&dns.direct_nameservers),
        direct_nameserver_follow_policy: dns.direct_nameserver_follow_policy,
        prefer_h3: dns.prefer_h3.unwrap_or(false),
        ipv6: dns.ipv6,
        nameserver_policy: build_dns_policy(dns),
        geosites,
        rule_sets: config
            .dns_rule_sets
            .iter()
            .map(|(name, matcher)| (name.clone(), Arc::clone(matcher)))
            .collect(),
        fake_ip_range: dns.fake_ip_range,
        fake_ip_disable_v4: dns.fake_ip_disable_v4,
        fake_ip_range6: dns.fake_ip_range6,
        fake_ip_check_ipv6: dns.fake_ip_check_ipv6,
        fake_ip_filter_mode: match dns.fake_ip_filter_mode {
            ConfigFakeIpFilterMode::Blacklist => xudao_dns::FakeIpFilterMode::Blacklist,
            ConfigFakeIpFilterMode::Whitelist => xudao_dns::FakeIpFilterMode::Whitelist,
        },
        fake_ip_filter: dns.fake_ip_filter.clone(),
        cache_algorithm: match dns.cache_algorithm {
            ConfigCacheAlgorithm::Lru => xudao_dns::CacheAlgorithm::Lru,
            ConfigCacheAlgorithm::Arc => xudao_dns::CacheAlgorithm::Arc,
        },
        cache_size: dns.cache_max_size,
        hosts: dns
            .hosts
            .iter()
            .map(|(name, addresses)| (name.clone(), addresses.clone()))
            .collect(),
        host_aliases: dns
            .host_aliases
            .iter()
            .map(|(name, target)| (name.clone(), target.clone()))
            .collect(),
        use_hosts: dns.use_hosts,
        use_system_hosts: dns.use_system_hosts,
        system_hosts_file: dns.use_system_hosts.then(|| PathBuf::from("/etc/hosts")),
        listen: dns.enable.then(|| {
            dns.listen
                .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 1053)))
        }),
        mark,
        dialer: Some(dialer),
        domain_map: Arc::clone(&shared.domain_map),
        ..ResolverOptions::default()
    };
    Resolver::new_with_fake_ip_from(options, previous)
        .map(|resolver| {
            resolver
                .with_terminal_nameserver_policy(dns.nameserver_policy_terminal)
                .with_socket_policy(sockets)
        })
        .map_err(|source| CoreError::Dns { source })
}

fn dns_server_values(servers: &[DnsServerSpec]) -> Vec<String> {
    servers
        .iter()
        .map(|server| match &server.proxy {
            Some(proxy) => format!("{}#{proxy}", server.value),
            None => server.value.clone(),
        })
        .collect()
}

fn is_system_server(value: &str) -> bool {
    let value = value
        .rsplit_once('#')
        .map(|(value, _)| value)
        .unwrap_or(value);
    value.trim().eq_ignore_ascii_case("system")
}

fn load_dns_geosites(
    config: &Config,
    rules: &[Rule],
) -> Result<HashMap<String, Arc<DomainMatcher>>, CoreError> {
    let matchers = config
        .dns_geosite_matchers(rules)
        .map_err(|error| match error {
            ConfigError::Invalid(message) => CoreError::InvalidConfig(message),
            error => error.into(),
        })?;
    if let Some(compiled) = matchers {
        return Ok(compiled);
    }
    tracing::warn!(
        codes = ?config.dns.geosite_codes(),
        "dns geosite entries are configured but geosite data is unavailable; they will be skipped"
    );
    Ok(HashMap::new())
}

/// Compile the `dns.fallback-filter` country once per resolver build. A
/// missing database skips country matching instead of guessing a country.
fn load_dns_fallback_geoip(config: &Config) -> Result<Option<Arc<IpMatcher>>, CoreError> {
    let matcher = config
        .dns_fallback_geoip_matcher()
        .map_err(|error| match error {
            ConfigError::Invalid(message) => CoreError::InvalidConfig(message),
            error => error.into(),
        })?;
    if matcher.is_none()
        && let Some(filter) = config.dns.fallback_filter.as_ref()
        && filter.geoip
    {
        tracing::warn!(
            code = %filter.geoip_code,
            "dns.fallback-filter.geoip is configured but no readable GeoIP data supplies this country; country matching is skipped"
        );
    }
    Ok(matcher)
}

fn build_dns_fallback_filter(
    dns: &DnsConfig,
    geoip: Option<Arc<IpMatcher>>,
) -> Option<FallbackFilterOptions> {
    dns.fallback_filter
        .as_ref()
        .map(|filter| FallbackFilterOptions {
            domain: filter.domain.clone(),
            geosite: filter.geosite.clone(),
            ipcidr: filter.ipcidr.clone(),
            geoip,
        })
}

fn build_dns_policy(dns: &DnsConfig) -> Vec<(String, Vec<String>)> {
    dns.nameserver_policy
        .iter()
        // An empty strict match is terminal, not permission to try other upstreams.
        .filter(|(_, servers)| dns.strict || !servers.is_empty())
        .map(|(pattern, servers)| (pattern.clone(), dns_server_values(servers)))
        .collect()
}

fn group_max_failed_times(group: &ProxyGroup) -> u32 {
    group
        .max_failed_times
        .unwrap_or(DEFAULT_MAX_FAILED_TIMES)
        .max(1)
}

fn latest_positive(status: (u32, Option<u32>)) -> bool {
    status.0 == 0 && status.1.is_some_and(|delay| delay > 0)
}

fn intern_health_set(
    interned: &mut HashSet<Arc<BTreeSet<String>>>,
    set: BTreeSet<String>,
) -> Arc<BTreeSet<String>> {
    if let Some(existing) = interned.get(&set) {
        return Arc::clone(existing);
    }
    let set = Arc::new(set);
    interned.insert(Arc::clone(&set));
    set
}

fn validate_probe_url(owner: &str, name: &str, settings: &ProbeSettings) -> Result<(), CoreError> {
    probe::HttpUrl::parse(&settings.url).map_err(|_| {
        CoreError::InvalidConfig(format!(
            "{owner} `{name}` health check URL is invalid; expected an HTTP or HTTPS URL"
        ))
    })?;
    Ok(())
}

fn describe_rule(rule: &xudao_rules::Rule) -> String {
    let payload = rule.payload();
    if payload.is_empty() {
        rule.kind().to_string()
    } else {
        format!("{},{payload}", rule.kind())
    }
}

fn convert_outbound(outbound: &ConfigOutbound) -> Result<ProxyOutbound, CoreError> {
    Ok(match outbound {
        ConfigOutbound::Direct => ProxyOutbound::Direct,
        ConfigOutbound::Reject => ProxyOutbound::Reject,
        ConfigOutbound::Socks5(settings) => ProxyOutbound::Socks5 {
            server: settings.server.clone(),
            port: settings.port,
            username: settings.username.clone(),
            password: settings.password.clone(),
        },
        ConfigOutbound::Http(settings) => ProxyOutbound::Http {
            server: settings.server.clone(),
            port: settings.port,
            username: settings.username.clone(),
            password: settings.password.clone(),
        },
        ConfigOutbound::Shadowsocks(settings) => ProxyOutbound::Shadowsocks {
            server: settings.server.clone(),
            port: settings.port,
            method: settings.method.clone(),
            password: settings.password.clone(),
        },
        ConfigOutbound::Trojan(settings) => ProxyOutbound::Trojan {
            server: settings.server.clone(),
            port: settings.port,
            password: settings.password.clone(),
            sni: settings.sni.clone(),
            skip_cert_verify: settings.skip_cert_verify,
            transport: convert_transport(&settings.transport),
            smux: settings.smux.map(convert_smux),
        },
        ConfigOutbound::Vless(settings) => ProxyOutbound::Vless {
            server: settings.server.clone(),
            port: settings.port,
            uuid: settings.uuid.clone(),
            tls: settings.tls,
            sni: settings.sni.clone(),
            skip_cert_verify: settings.skip_cert_verify,
            tls_profile: settings.tls_profile,
            udp: settings.udp,
            transport: convert_transport(&settings.transport),
            smux: settings.smux.map(convert_smux),
        },
        ConfigOutbound::Vmess(settings) => ProxyOutbound::Vmess {
            server: settings.server.clone(),
            port: settings.port,
            uuid: settings.uuid.clone(),
            cipher: settings.cipher.clone(),
            tls: settings.tls,
            sni: settings.sni.clone(),
            skip_cert_verify: settings.skip_cert_verify,
            transport: convert_transport(&settings.transport),
            smux: settings.smux.map(convert_smux),
        },
        ConfigOutbound::Tuic(settings) => ProxyOutbound::Tuic(TuicOutbound::new(
            &settings.server,
            settings.port,
            settings.uuid,
            &settings.password,
            settings.sni.as_deref(),
        )),
        #[cfg(not(feature = "ssh"))]
        ConfigOutbound::Ssh(_) => {
            return Err(CoreError::InvalidConfig(
                "SSH outbound requires the Cargo feature `ssh` [ssh-feature]".into(),
            ));
        }
        #[cfg(feature = "ssh")]
        ConfigOutbound::Ssh(settings) => ProxyOutbound::Ssh(xudao_proxy::SshOutbound::new(
            settings.server.clone(),
            settings.port,
            settings.username.clone(),
            settings.password.clone(),
            settings.private_key.clone(),
            Arc::clone(&settings.host_keys),
            settings.host_key_algorithms.clone(),
        )),
        ConfigOutbound::Hysteria2(settings) => {
            ProxyOutbound::Hysteria2(Hysteria2Outbound::new_with_tls(
                &settings.server,
                settings.port,
                &settings.password,
                xudao_proxy::Hysteria2Tls {
                    sni: settings.sni.as_deref(),
                    skip_cert_verify: settings.skip_cert_verify,
                    fingerprint: settings.fingerprint,
                },
                settings.obfs_password.as_deref(),
                settings.hopping.as_ref().map(|hopping| Hysteria2HopConfig {
                    ports: hopping.port_spec(),
                    interval_secs: hopping.interval_secs(),
                }),
            ))
        }
    })
}

fn convert_smux(settings: xudao_config::SmuxConfig) -> Arc<SmuxPool> {
    let protocol = match settings.protocol {
        xudao_config::SmuxProtocol::Smux => xudao_proxy::SmuxProtocol::Smux,
        xudao_config::SmuxProtocol::H2mux => xudao_proxy::SmuxProtocol::H2mux,
        xudao_config::SmuxProtocol::Yamux => xudao_proxy::SmuxProtocol::Yamux,
    };
    Arc::new(SmuxPool::with_protocol(
        protocol,
        settings.max_connections,
        settings.min_streams,
        settings.max_streams,
        settings.padding,
    ))
}

fn convert_transport(transport: &ConfigTransport) -> ProxyTransport {
    match transport {
        ConfigTransport::Tcp => ProxyTransport::Tcp,
        ConfigTransport::WebSocket(options) => ProxyTransport::WebSocket(ProxyWsOptions {
            path: options.path.clone(),
            host: options.host.clone(),
            headers: options.headers.clone(),
        }),
        ConfigTransport::HttpCamouflage(options) => ProxyTransport::HttpCamouflage(options.clone()),
        ConfigTransport::Http2(options) => ProxyTransport::Http2(options.clone()),
    }
}

#[cfg(target_os = "linux")]
fn to_proxy_protocols(protocols: InboundProtocols) -> xudao_proxy::Protocols {
    xudao_proxy::Protocols {
        socks: protocols.socks,
        http: protocols.http,
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use hickory_proto::op::{Message, OpCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record, RecordType};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    #[cfg(all(feature = "ebpf", target_os = "linux"))]
    use xudao_config::ConfigError;
    use xudao_config::{
        HealthCheckConfig, Inbound, InboundProtocols, PortRange, ProxyProvider, ProxyProviderKind,
        SnifferConfig, SnifferProtocol, TunConfig, load_from_path,
    };
    use xudao_proxy::ProcessMetadata;

    use super::*;

    mod auto_choice;
    mod dns;
    #[cfg(target_os = "linux")]
    mod fake_ip;
    #[cfg(target_os = "linux")]
    mod interface_pin;
    #[cfg(target_os = "linux")]
    mod mode;
    #[cfg(target_os = "linux")]
    mod tcp_admission;
    #[cfg(target_os = "linux")]
    mod udp_queues;
    mod udp_selection;

    fn engine(kind: GroupKind, members: &[&str]) -> Engine {
        let mut config = Config::default();
        config.groups.insert(
            "auto".to_string(),
            ProxyGroup::new(
                "auto",
                kind,
                members.iter().map(|member| member.to_string()).collect(),
            ),
        );
        Engine::new(config).expect("engine")
    }

    fn test_tun() -> TunConfig {
        TunConfig {
            enable: true,
            device: None,
            stack: None,
            auto_route: None,
            auto_redirect: None,
            auto_detect_interface: None,
            strict_route: None,
            dns_hijack: Vec::new(),
            route_exclude_address: Vec::new(),
            route_address: Vec::new(),
            include_interface: Vec::new(),
            exclude_interface: Vec::new(),
            include_uid: Vec::new(),
            exclude_uid: Vec::new(),
            include_mac_address: Vec::new(),
            exclude_mac_address: Vec::new(),
            mtu: None,
        }
    }

    /// A local-output request whose compiled plan has no literal DIRECT entry.
    /// `LocalTcpServer` rejects it before probing or touching the kernel, which
    /// makes reload sequencing tests deterministic for unprivileged runs.
    #[cfg(target_os = "linux")]
    fn local_ineligible_plan_config() -> Config {
        let mut config = Config::default();
        config.ebpf.enable = true;
        config.ebpf.interfaces.clear();
        config.ebpf.local_tcp = true;
        config.rules =
            vec![Rule::parse_mihomo("IP-CIDR,198.51.100.0/24,fixed").expect("valid rule")];
        config.outbounds.insert(
            "fixed".into(),
            ConfigOutbound::Socks5(xudao_config::Socks5Outbound {
                server: "192.0.2.1".into(),
                port: 1080,
                username: None,
                password: None,
            }),
        );
        config
    }

    #[test]
    fn transparent_datapath_uses_the_outbound_mark() {
        let config = Config {
            tun: Some(test_tun()),
            ..Config::default()
        };
        let engine = Engine::new(config).expect("engine");
        assert_eq!(
            engine.current().outbound_mark,
            Some(xudao_datapath::OUTBOUND_MARK)
        );

        let mut config = Config::default();
        config.inbounds.push(Inbound {
            name: "tproxy".to_string(),
            listen: "127.0.0.1:7891".parse().expect("listen"),
            protocols: InboundProtocols::MIXED,
            transparent: true,
            block_quic: false,
        });
        let engine = Engine::new(config).expect("engine");
        assert_eq!(
            engine.current().outbound_mark,
            Some(xudao_datapath::OUTBOUND_MARK)
        );

        let engine = Engine::new(Config::default()).expect("engine");
        assert_eq!(engine.current().outbound_mark, None);
    }

    #[cfg(target_os = "linux")]
    pub(super) fn server_without_listeners(engine: &Arc<Engine>) -> RunningServer {
        RunningServer::new(
            Vec::new(),
            Vec::new(),
            running_generation(Arc::clone(engine)),
            engine.reserve_start().expect("start guard"),
        )
    }

    #[cfg(target_os = "linux")]
    fn running_generation(engine: Arc<Engine>) -> RunningGeneration {
        RunningGeneration {
            engine,
            listeners: Vec::new(),
            health_handles: Vec::new(),
            embedded: false,
            #[cfg(feature = "ebpf")]
            ebpf: None,
            #[cfg(feature = "ebpf")]
            local_ebpf: None,
            #[cfg(test)]
            restore_attempts: Default::default(),
            #[cfg(test)]
            restore_scope_attempts: Default::default(),
            _tproxy: Vec::new(),
            _hybrid: None,
            fake_capture_pending: false,
            _egress: None,
            dns: None,
            refresh: None,
            geo_refresh: None,
            observer: None,
        }
    }

    #[test]
    fn fast_path_plan_requires_an_explicit_interface() {
        let mut config = Config::default();
        config.ebpf.enable = true;
        config.ebpf.interfaces.clear();
        config.rules = vec![
            Rule::IpCidr {
                value: "10.0.0.0/8".parse().expect("prefix"),
                target: "DIRECT".to_string(),
                no_resolve: false,
            },
            Rule::Match {
                target: "DIRECT".to_string(),
            },
        ];
        assert!(!config.ebpf.attachment_requested());
        let engine = Engine::new(config).expect("engine");
        assert!(engine.current().fast_path_plan.is_none());
    }

    #[test]
    fn local_tcp_only_compiles_without_interfaces() {
        let mut config = Config::default();
        config.ebpf.enable = true;
        config.ebpf.interfaces.clear();
        config.ebpf.local_tcp = true;
        config.rules = vec![Rule::Match {
            target: "DIRECT".to_string(),
        }];
        assert!(!config.ebpf.attachment_requested());
        assert!(config.ebpf.local_tcp_requested());
        assert!(config.ebpf.any_attachment_requested());
        let engine = Engine::new(config).expect("engine");
        let current = engine.current();
        let plan = current.fast_path_plan.as_ref().expect("local-only plan");
        assert!(plan.v4_rules().iter().any(|rule| rule.action.is_direct()));
    }

    #[cfg(all(feature = "ebpf", target_os = "linux"))]
    #[test]
    fn local_only_optional_without_a_plan_does_not_fail_startup() {
        let mut config = Config::default();
        config.ebpf.enable = true;
        config.ebpf.interfaces.clear();
        config.ebpf.local_tcp = true;
        config.rules = vec![Rule::Match {
            target: "REJECT".to_string(),
        }];
        let engine = Engine::new(config).expect("engine");
        assert!(engine.current().fast_path_plan.is_none());
        let (tc, local) =
            start_kernel_servers(&engine.current(), None).expect("optional local fallback");
        assert!(tc.is_none());
        assert!(local.is_none());
    }

    #[cfg(all(feature = "ebpf", target_os = "linux"))]
    #[test]
    fn local_only_required_without_a_plan_rejects_startup() {
        let mut config = Config::default();
        config.ebpf.enable = true;
        config.ebpf.interfaces.clear();
        config.ebpf.local_tcp = true;
        config.ebpf.require = true;
        config.rules = vec![Rule::Match {
            target: "REJECT".to_string(),
        }];
        let engine = Engine::new(config).expect("engine");
        assert!(start_kernel_servers(&engine.current(), None).is_err());
    }

    #[test]
    fn disabled_ebpf_opts_local_tcp_out() {
        let mut config = Config::default();
        config.ebpf.enable = false;
        config.ebpf.local_tcp = true;
        assert!(!config.ebpf.local_tcp_requested());
        assert!(!config.ebpf.any_attachment_requested());
    }

    #[cfg(all(not(feature = "ebpf"), target_os = "linux"))]
    #[test]
    fn optional_empty_ebpf_is_silent_without_the_feature() {
        let mut config = Config::default();
        config.ebpf.enable = true;
        config.ebpf.interfaces.clear();
        let engine = Engine::new(config).expect("engine");
        assert!(reject_unsupported_fast_path(&engine.current()).is_ok());
    }

    #[cfg(all(feature = "ebpf", target_os = "linux"))]
    #[test]
    fn optional_empty_ebpf_does_not_attach_with_the_feature() {
        let mut config = Config::default();
        config.ebpf.enable = true;
        config.ebpf.interfaces.clear();
        let engine = Engine::new(config).expect("engine");
        let (tc, local) =
            start_kernel_servers(&engine.current(), None).expect("inactive eBPF must not attach");
        assert!(tc.is_none());
        assert!(local.is_none());
    }

    #[cfg(all(feature = "ebpf", target_os = "linux"))]
    #[test]
    fn optional_empty_ebpf_does_not_stage_kernel_state_on_reload() {
        let mut config = Config::default();
        config.ebpf.enable = true;
        config.ebpf.interfaces.clear();
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let state = engine.current();
        let mut live = running_generation(Arc::clone(&engine));
        let staged = live
            .prepare_kernel(&state, &state)
            .expect("inactive eBPF reload");
        assert!(!staged.tc.touched && !staged.local.touched);
        assert!(!staged.any_touched());
        assert!(live.ebpf.is_none());
        assert!(live.local_ebpf.is_none());
    }

    #[cfg(all(feature = "ebpf", target_os = "linux"))]
    #[test]
    fn tc_early_validation_failure_is_untouched() {
        let mut config = local_ineligible_plan_config();
        config.ebpf.interfaces.push("lan0".into());
        let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
        let previous = engine.current();
        let mut live = running_generation(engine);
        let plan = previous.fast_path_plan.as_ref().expect("plan");
        let failure = live
            .prepare_tc_scope(&config, plan, true)
            .err()
            .expect("early validation must fail");
        assert!(!failure.touched, "validation failed before staging");
        assert_eq!(failure.error.code(), "ebpf.attach.interface");
    }

    #[cfg(all(feature = "ebpf", target_os = "linux"))]
    #[tokio::test(flavor = "current_thread")]
    async fn identical_plan_failed_publication_keeps_untouched_scopes() {
        let config = local_ineligible_plan_config();
        let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
        assert!(
            engine
                .current()
                .fast_path_plan
                .as_ref()
                .is_some_and(FastPathPlan::has_proxy_udp4)
        );
        let guard = engine.reserve_start().expect("start guard");
        let mut server = RunningServer::new(
            Vec::new(),
            Vec::new(),
            running_generation(Arc::clone(&engine)),
            guard,
        );
        let restore_before = server
            .generation
            .lock()
            .unwrap()
            .restore_attempts
            .load(std::sync::atomic::Ordering::Relaxed);
        let scope_before = server
            .generation
            .lock()
            .unwrap()
            .restore_scope_attempts
            .load(std::sync::atomic::Ordering::Relaxed);
        let result = server.reload_with(config, || {
            Err(ConfigError::Invalid("forced publication failure".into()))
        });
        assert!(matches!(result, Err(CoreError::Config(_))));
        let live = server.generation.lock().unwrap();
        assert_eq!(
            live.restore_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            restore_before
        );
        assert_eq!(
            live.restore_scope_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            scope_before
        );
    }

    #[cfg(all(feature = "ebpf", target_os = "linux"))]
    #[test]
    fn touched_stage_restores_only_selected_scope_on_failed_publication() {
        let mut config = local_ineligible_plan_config();
        config.ebpf.interfaces.push("lan0".into());
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let previous = engine.current();
        let mut live = running_generation(engine);
        let staged = KernelStage {
            tc: ScopeState {
                resume: true,
                touched: true,
            },
            local: ScopeState::default(),
        };
        let restore_before = live
            .restore_attempts
            .load(std::sync::atomic::Ordering::Relaxed);
        let scope_before = live
            .restore_scope_attempts
            .load(std::sync::atomic::Ordering::Relaxed);
        let result = live.publish_reload(&previous, staged, || {
            Err::<(), _>(ConfigError::Invalid("forced publication failure".into()))
        });
        assert!(result.is_err());
        assert_eq!(
            live.restore_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            restore_before + 1
        );
        assert_eq!(
            live.restore_scope_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            scope_before + 1,
            "only the selected scope is restored"
        );
    }

    #[cfg(all(feature = "ebpf", target_os = "linux"))]
    #[test]
    fn second_scope_failure_restores_first_staged_scope_without_churning_second() {
        let mut config = local_ineligible_plan_config();
        config.ebpf.interfaces.push("lan0".into());
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let previous = engine.current();
        let mut live = running_generation(engine);
        let mut stage = KernelStage::default();

        // Simulate the first scope staging successfully. The second scope then
        // fails before touching active state, so only the first scope is
        // restored and the second remains untouched.
        live.record_scope(
            &previous,
            &mut stage,
            KernelScope::Tc,
            Ok(ScopeState {
                resume: true,
                touched: true,
            }),
        )
        .expect("first scope stages");
        assert!(stage.tc.touched);
        let restore_before = live
            .restore_attempts
            .load(std::sync::atomic::Ordering::Relaxed);
        let scope_before = live
            .restore_scope_attempts
            .load(std::sync::atomic::Ordering::Relaxed);
        let error = live
            .record_scope(
                &previous,
                &mut stage,
                KernelScope::Local,
                Err(ScopeFailure {
                    touched: false,
                    error: EbpfError::LocalTcpPlan {
                        message: "second scope".into(),
                    },
                }),
            )
            .expect_err("second scope fails");
        assert_eq!(error.code(), "ebpf.local_tcp.plan");
        assert_eq!(
            live.restore_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            restore_before + 1
        );
        assert_eq!(
            live.restore_scope_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            scope_before + 1,
            "the untouched second scope is not reinstalled"
        );
    }

    #[cfg(all(feature = "ebpf", target_os = "linux"))]
    #[test]
    fn clean_failure_on_untouched_scope_does_not_restore() {
        let mut config = local_ineligible_plan_config();
        config.ebpf.interfaces.push("lan0".into());
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let previous = engine.current();
        let mut live = running_generation(engine);
        let mut stage = KernelStage::default();
        let restore_before = live
            .restore_attempts
            .load(std::sync::atomic::Ordering::Relaxed);
        let scope_before = live
            .restore_scope_attempts
            .load(std::sync::atomic::Ordering::Relaxed);
        let error = live
            .record_scope(
                &previous,
                &mut stage,
                KernelScope::Tc,
                Err(ScopeFailure {
                    touched: false,
                    error: EbpfError::RedirectRoute {
                        message: "early rejection".into(),
                    },
                }),
            )
            .expect_err("clean early rejection");
        assert_eq!(error.code(), "ebpf.redirect.route");
        assert!(!stage.any_touched());
        assert_eq!(
            live.restore_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            restore_before
        );
        assert_eq!(
            live.restore_scope_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            scope_before
        );
    }

    #[test]
    fn embedded_accepts_inert_ebpf_defaults_but_rejects_topology() {
        let mut enabled = Config::default();
        enabled.ebpf.enable = true;
        enabled.ebpf.interfaces.clear();
        assert!(validate_embedded_config(&enabled).is_ok());

        let mut disabled = Config::default();
        disabled.ebpf.enable = false;
        assert!(validate_embedded_config(&disabled).is_ok());

        let mut interfaces = Config::default();
        interfaces.ebpf.enable = false;
        interfaces.ebpf.interfaces.push("lan0".into());
        assert!(validate_embedded_config(&interfaces).is_err());

        let mut required = Config::default();
        required.ebpf.interfaces.push("lan0".into());
        required.ebpf.require = true;
        assert!(validate_embedded_config(&required).is_err());

        let mut max_rules = Config::default();
        max_rules.ebpf.max_rules = 1;
        assert!(validate_embedded_config(&max_rules).is_err());

        let mut local_tcp = Config::default();
        local_tcp.ebpf.local_tcp = true;
        assert!(validate_embedded_config(&local_tcp).is_err());

        for mut config in [enabled, disabled] {
            config.ebpf.tcp_socket = true;
            assert!(matches!(
                validate_embedded_config(&config),
                Err(CoreError::Unsupported(_))
            ));
            config.ebpf.tcp_socket = false;
            config.ebpf.udp_socket = true;
            assert!(matches!(
                validate_embedded_config(&config),
                Err(CoreError::Unsupported(_))
            ));
        }
    }

    #[test]
    fn fast_path_plan_compiles_leading_cidrs_and_terminal_match() {
        let mut config = Config::default();
        config.ebpf.enable = true;
        config.ebpf.interfaces.push("lan0".to_string());
        config.rules = vec![
            Rule::IpCidr {
                value: "10.0.0.0/8".parse().expect("prefix"),
                target: "DIRECT".to_string(),
                no_resolve: false,
            },
            Rule::Match {
                target: "DIRECT".to_string(),
            },
        ];

        let engine = Engine::new(config).expect("engine");
        let state = engine.current();
        let plan = state.fast_path_plan.as_ref().expect("attachable plan");
        assert!(plan.should_attach());
        assert_eq!(plan.v4_len(), 2); // 10.0.0.0/8 plus the /0 default.
        assert_eq!(plan.v6_len(), 1); // The terminal MATCH adds a v6 default.
        assert!(
            plan.v4_rules()
                .iter()
                .any(|rule| rule.prefix.is_default() && rule.action.is_direct())
        );
    }

    #[test]
    fn fast_path_requires_fixed_udp_proxy_and_provable_endpoint_exclusion() {
        let mut config = Config::default();
        config.ebpf.enable = true;
        config.ebpf.interfaces.push("lan0".into());
        config.rules = ["IP-CIDR,198.51.100.0/24,fixed", "MATCH,REJECT"]
            .iter()
            .map(|rule| Rule::parse_mihomo(rule).expect("valid rule"))
            .collect();
        let socks = |server: &str| {
            ConfigOutbound::Socks5(xudao_config::Socks5Outbound {
                server: server.into(),
                port: 1080,
                username: None,
                password: None,
            })
        };
        config.outbounds.insert("fixed".into(), socks("192.0.2.1"));
        let engine = Engine::new(config.clone()).expect("engine");
        assert!(
            engine
                .current()
                .fast_path_plan
                .as_ref()
                .is_some_and(FastPathPlan::has_proxy_udp4)
        );
        engine
            .set_mode(Mode::Global)
            .expect("switch before startup");
        assert!(engine.current().effective_plan().is_none());

        for (udp, eligible) in [(VlessUdpMode::Xudp, true), (VlessUdpMode::Disabled, false)] {
            let mut vision = config.clone();
            vision.outbounds.insert(
                "fixed".into(),
                ConfigOutbound::Vless(xudao_config::VlessOutbound {
                    server: "192.0.2.1".into(),
                    port: 443,
                    uuid: "00000000-0000-4000-8000-000000000001".into(),
                    udp,
                    tls: true,
                    tls_profile: xudao_common::vless::VlessTlsProfile::RealityVision {
                        fingerprint: xudao_common::vless::ClientFingerprint::Ios,
                        public_key: [1; 32],
                        short_id: [0; 8],
                    },
                    sni: Some("cover.invalid".into()),
                    skip_cert_verify: false,
                    transport: ConfigTransport::Tcp,
                    smux: None,
                }),
            );
            assert_eq!(
                Engine::new(vision)
                    .unwrap()
                    .current()
                    .fast_path_plan
                    .as_ref()
                    .is_some_and(FastPathPlan::has_proxy_udp4),
                eligible
            );
        }

        for (name, server) in [
            ("other", "198.51.100.10"),
            ("other", "peer.invalid"),
            ("fixed", "192.0.2.2"),
        ] {
            let mut guarded = config.clone();
            guarded.outbounds.insert(
                name.into(),
                ConfigOutbound::Tuic(xudao_config::TuicOutbound {
                    server: server.into(),
                    port: 443,
                    uuid: [1; 16],
                    password: "fixture".into(),
                    sni: None,
                }),
            );
            assert!(
                Engine::new(guarded)
                    .expect("engine")
                    .current()
                    .fast_path_plan
                    .is_none()
            );
        }

        for server in ["example.org", "198.51.100.10", "::ffff:198.51.100.10"] {
            config.outbounds.insert("fixed".into(), socks(server));
            let engine = Engine::new(config.clone()).expect("engine");
            assert!(engine.current().fast_path_plan.is_none());
        }
        config.outbounds.insert("fixed".into(), socks("192.0.2.1"));
        for mode in [Mode::Direct, Mode::Global] {
            config.mode = mode;
            let engine = Engine::new(config.clone()).expect("engine");
            assert!(engine.current().effective_plan().is_none());
            engine.set_mode(Mode::Rule).expect("restore rule mode");
            assert!(engine.current().effective_plan().is_some());
        }
        config.mode = Mode::Rule;
        config.sniffer.enable = true;
        // A sniffer that cannot rewrite the destination leaves the IP
        // first-match proof intact.
        assert!(
            Engine::new(config.clone())
                .expect("engine")
                .current()
                .fast_path_plan
                .as_ref()
                .is_some_and(FastPathPlan::has_proxy_udp4)
        );
        // An overriding HTTP or TLS sniff rewrites the dial target after
        // classification, so a DIRECT first match can leave for another
        // address.
        config.sniffer.parse_pure_ip = true;
        config.sniffer.override_destination = true;
        assert!(
            Engine::new(config.clone())
                .expect("engine")
                .current()
                .fast_path_plan
                .is_none()
        );
        config.sniffer.override_destination = false;
        config
            .sniffer
            .protocol_overrides
            .insert(ConfigSnifferProtocol::Tls, true);
        assert!(
            Engine::new(config.clone())
                .expect("engine")
                .current()
                .fast_path_plan
                .is_none()
        );
        config.sniffer.protocol_overrides.clear();
        config.sniffer.parse_pure_ip = false;
        // A pinned uplink binds sockets only; kernel forwarding and local SYNs
        // would still use the default route (ADR 0053).
        config.interface_name = Some("eth0".into());
        assert!(
            Engine::new(config.clone())
                .expect("engine")
                .current()
                .fast_path_plan
                .is_none()
        );
        config.interface_name = None;

        #[cfg(all(feature = "ebpf", target_os = "linux"))]
        {
            config.sniffer.enable = false;
            config.tun = Some(test_tun());
            config
                .rules
                .insert(1, Rule::parse_mihomo("NETWORK,udp,DIRECT").expect("rule"));
            let engine = Engine::new(config.clone()).expect("engine");
            let state = engine.current();
            let plan = state.fast_path_plan.as_ref().expect("CIDR plan");
            assert!(plan.has_proxy_udp4());
            assert_eq!(plan.tcp_direct(), None);
            assert_eq!(plan.tcp_excluded_v4(), None);

            config.rules[1] = Rule::parse_mihomo("NETWORK,tcp,DIRECT").expect("rule");
            let engine = Engine::new(config.clone()).expect("engine");
            let state = engine.current();
            let plan = state.fast_path_plan.as_ref().expect("mixed plan");
            assert!(plan.has_proxy_udp4());
            assert!(plan.tcp_direct().is_some());
            assert_eq!(
                plan.tcp_excluded_v4(),
                Some([Ipv4Addr::new(192, 0, 2, 1)].as_slice())
            );
            config.proxy_providers.insert(
                "provider".into(),
                proxy_provider(vec![], HealthCheckConfig::default()),
            );
            let engine = Engine::new(config.clone()).expect("engine");
            let state = engine.current();
            let plan = state
                .fast_path_plan
                .as_ref()
                .expect("earlier UDP proxy plan");
            assert!(plan.has_proxy_udp4());
            assert_eq!(plan.tcp_direct(), None);
            config.proxy_providers.clear();
            config
                .outbounds
                .insert("fixed".into(), socks("example.org"));
            assert!(
                Engine::new(config)
                    .expect("engine")
                    .current()
                    .fast_path_plan
                    .is_none()
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn udp_socket_punts_proxy_prefixes_and_preserves_direct_rules() {
        use xudao_common::fast_path::FastPathAction;

        let mut config = local_ineligible_plan_config();
        config.ebpf.interfaces.push("lan0".into());
        config.tun = Some(test_tun());
        config
            .rules
            .push(Rule::parse_mihomo("MATCH,DIRECT").unwrap());
        let legacy = Engine::new(config.clone()).unwrap();
        assert!(legacy.current().effective_plan().unwrap().has_proxy_udp4());

        config.ebpf.udp_socket = true;
        let engine = Engine::new(config).unwrap();
        let state = engine.current();
        let plan = state
            .effective_plan()
            .expect("DIRECT with a punt exception");
        assert!(!plan.has_proxy_udp4());
        assert_eq!(plan.v4_rules()[0].action, FastPathAction::Punt);
        assert_eq!(plan.v4_rules()[1].action, FastPathAction::Direct);
        assert_eq!(plan.v6_rules()[0].action, FastPathAction::Direct);
    }

    #[test]
    fn fast_path_plan_without_direct_is_not_retained() {
        let mut config = Config::default();
        config.ebpf.enable = true;
        config.ebpf.interfaces.push("lan0".to_string());
        config
            .outbounds
            .insert("alt".to_string(), ConfigOutbound::Direct);
        config.rules = vec![
            Rule::IpCidr {
                value: "10.0.0.0/8".parse().expect("prefix"),
                target: "alt".to_string(),
                no_resolve: false,
            },
            Rule::Match {
                target: "alt".to_string(),
            },
        ];

        let engine = Engine::new(config).expect("engine");
        assert!(engine.current().fast_path_plan.is_none());
    }

    #[test]
    fn fast_path_tcp_requires_linux_opt_in_capture_and_an_unrewritten_direct_target() {
        use xudao_common::FastPathTcp;

        let mut config = Config {
            tun: Some(test_tun()),
            ..Config::default()
        };
        config
            .rules
            .push(Rule::parse_mihomo("DST-PORT,9000,DIRECT").expect("rule"));
        assert!(
            Engine::new(config.clone())
                .expect("engine")
                .current()
                .fast_path_plan
                .is_none()
        );
        config.ebpf.enable = true;
        config.ebpf.interfaces.push("lan0".into());
        let engine = Engine::new(config.clone()).expect("engine");
        let fallback = engine
            .current()
            .fast_path_plan
            .as_ref()
            .and_then(FastPathPlan::tcp_direct);
        if cfg!(all(feature = "ebpf", target_os = "linux")) {
            assert_eq!(fallback, Some(FastPathTcp::DstPort(9000)));
        } else {
            assert_eq!(fallback, None);
        }
        engine
            .set_mode(Mode::Global)
            .expect("switch before startup");
        assert!(engine.current().effective_plan().is_none());

        // Fake-IP keeps the terminal fallback but excludes the active pool:
        // userspace maps a fake address to its domain, so the kernel must punt
        // it instead of forwarding an unroutable address.
        if cfg!(all(feature = "ebpf", target_os = "linux")) {
            let mut fake_ip = config.clone();
            fake_ip.dns.enable = true;
            fake_ip.dns.mode = ConfigDnsMode::FakeIp;
            let engine = Engine::new(fake_ip).expect("engine");
            let state = engine.current();
            let plan = state.effective_plan().expect("fake-IP plan");
            assert_eq!(plan.tcp_direct(), Some(FastPathTcp::DstPort(9000)));
            assert!(
                plan.v4_rules().iter().any(|rule| {
                    rule.action == xudao_common::fast_path::FastPathAction::Punt
                        && rule.prefix
                            == xudao_common::fast_path::FastPathPrefix::v4([198, 18, 0, 0], 15)
                                .expect("prefix")
                }),
                "the active Fake-IP pool must be excluded"
            );
        }
        // Without an overriding sniff, a sniffer adds a routing name only, so
        // neither IP nor terminal DIRECT decisions change.
        if cfg!(all(feature = "ebpf", target_os = "linux")) {
            let mut sniff = config.clone();
            sniff.sniffer.enable = true;
            let sniff_engine = Engine::new(sniff).expect("engine");
            let sniff_state = sniff_engine.current();
            assert!(
                sniff_state
                    .effective_plan()
                    .is_some_and(|plan| plan.tcp_direct() == Some(FastPathTcp::DstPort(9000))),
                "unexpected sniffer plan: {:?} mode {:?}",
                sniff_state.fast_path_plan,
                sniff_state.mode()
            );
        }
        let mut global = config.clone();
        global.mode = Mode::Global;
        let mut shadowed = config.clone();
        shadowed
            .outbounds
            .insert(DIRECT.into(), ConfigOutbound::Reject);
        let mut missing_capture = config;
        missing_capture.tun = None;
        for disabled in [global, shadowed, missing_capture] {
            assert!(
                Engine::new(disabled)
                    .expect("engine")
                    .current()
                    .effective_plan()
                    .is_none()
            );
        }
    }

    #[test]
    fn fast_path_plan_limit_does_not_invalidate_the_configuration() {
        let mut config = Config::default();
        config.ebpf.enable = true;
        config.ebpf.interfaces.push("lan0".to_string());
        config.ebpf.max_rules = 1;
        config.rules = vec![
            Rule::IpCidr {
                value: "10.0.0.0/8".parse().expect("prefix"),
                target: "DIRECT".to_string(),
                no_resolve: false,
            },
            Rule::IpCidr {
                value: "192.168.0.0/16".parse().expect("prefix"),
                target: "DIRECT".to_string(),
                no_resolve: false,
            },
            Rule::Match {
                target: "DIRECT".to_string(),
            },
        ];

        let engine = Engine::new(config).expect("userspace config must stay valid");
        assert!(engine.current().fast_path_plan.is_none());
    }

    #[cfg(not(feature = "ebpf"))]
    #[tokio::test]
    async fn required_ebpf_without_the_feature_fails_startup() {
        let mut config = Config::default();
        config.inbounds.push(Inbound {
            name: "mixed".to_string(),
            listen: "127.0.0.1:0".parse().expect("listen"),
            protocols: InboundProtocols::MIXED,
            transparent: false,
            block_quic: false,
        });
        config.ebpf.enable = true;
        config.ebpf.interfaces.push("lan0".to_string());
        config.ebpf.require = true;

        let engine = Arc::new(Engine::new(config).expect("engine"));
        let error = match engine.start().await {
            Ok(_) => panic!("a required fast path must fail startup"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("without the `ebpf` cargo feature"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn dns_geosite_reuses_the_routing_matcher_for_the_same_attribute() {
        let directory = tempfile::tempdir().expect("temp dir");
        let mut config = Config {
            geosite_path: Some(directory.path().join("GeoSite.dat")),
            ..Config::default()
        };
        config.dns.fake_ip_filter = vec!["geosite:TEST@CN".to_string()];
        config.dns.nameserver_policy.insert(
            "geosite:test@cn".to_string(),
            vec![DnsServerSpec::parse("192.0.2.1")],
        );
        let matcher = Arc::new(
            DomainMatcher::new()
                .build_with_regexes([r"^cdn[0-9]+\.example$"])
                .expect("compile geosite"),
        );
        let rules = [Rule::Not {
            rules: vec![Rule::GeoSiteSet {
                code: "TEST@CN".to_string(),
                matcher: Arc::clone(&matcher),
                target: String::new(),
            }],
            target: DIRECT.to_string(),
        }];
        let compiled = load_dns_geosites(&config, &rules).expect("reuse routing geosite");
        assert_eq!(compiled.len(), 1);
        assert!(Arc::ptr_eq(&compiled["test@cn"], &matcher));
        assert!(compiled["test@cn"].matches("CDN12.EXAMPLE"));
    }

    #[test]
    fn dns_geosite_policy_keeps_configured_entries() {
        let mut config = Config::default();
        config.dns.nameserver_policy.insert(
            "geosite:cn".to_string(),
            vec![DnsServerSpec::parse("1.1.1.1")],
        );
        let rules = build_dns_policy(&config.dns);
        assert_eq!(
            rules,
            vec![("geosite:cn".to_string(), vec!["1.1.1.1".to_string()])]
        );
    }

    #[test]
    fn missing_dns_rule_set_fails_engine_without_fallback() {
        let mut config = Config::default();
        config.dns.enable = true;
        config.dns.nameserver_policy.insert(
            "rule-set:missing".to_string(),
            vec![DnsServerSpec::parse("1.1.1.1")],
        );
        let error = match Engine::new(config) {
            Ok(_) => panic!("missing DNS rule-set must fail closed"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("rule-set"), "{error}");
    }

    #[test]
    fn health_probe_limit_is_global() {
        let engine = Engine::new(Config::default()).expect("engine");
        assert_eq!(
            engine.shared.health_probes.available_permits(),
            MAX_CONCURRENT_HEALTH_PROBES
        );
    }

    #[test]
    fn initializes_select_group_from_default_selected() {
        let mut config = Config::default();
        let mut group = ProxyGroup::new(
            "manual",
            GroupKind::Select,
            vec!["DIRECT".to_string(), "REJECT".to_string()],
        );
        group.default_selected = Some("REJECT".to_string());
        config.groups.insert("manual".to_string(), group);
        let engine = Engine::new(config).expect("engine");
        assert_eq!(engine.group_now("manual").as_deref(), Some("REJECT"));

        let mut config = Config::default();
        let mut stale = ProxyGroup::new("manual", GroupKind::Select, vec!["DIRECT".to_string()]);
        stale.default_selected = Some("missing".to_string());
        config.groups.insert("manual".to_string(), stale);
        let engine = Engine::new(config).expect("engine");
        assert_eq!(engine.group_now("manual").as_deref(), Some("DIRECT"));
    }

    #[test]
    fn group_health_plans_share_identical_membership_only() {
        let mut config = Config::default();
        for node in ["a", "b", "c"] {
            config
                .outbounds
                .insert(node.to_string(), ConfigOutbound::Direct);
        }
        for (name, kind, members, url) in [
            (
                "first",
                GroupKind::Fallback,
                vec!["a".to_string(), "b".to_string()],
                "http://127.0.0.1:1/health",
            ),
            (
                "second",
                GroupKind::UrlTest,
                vec!["b".to_string(), "a".to_string()],
                "http://127.0.0.1:2/health",
            ),
            (
                "other",
                GroupKind::Fallback,
                vec!["c".to_string()],
                "http://127.0.0.1:3/health",
            ),
        ] {
            let mut group = ProxyGroup::new(name, kind, members);
            group.url = Some(url.to_string());
            config.groups.insert(name.to_string(), group);
        }
        // Doesn't cover the other group's schedule, so `c` needs its own check.
        config.proxy_providers.insert(
            "provider".to_string(),
            proxy_provider(
                vec!["c".to_string()],
                HealthCheckConfig {
                    enabled: true,
                    url: Some("http://127.0.0.1:4/health".to_string()),
                    ..HealthCheckConfig::default()
                },
            ),
        );

        let engine = Engine::new(config).expect("engine");
        let state = engine.current();
        let plans = &state.group_health;
        let first = &plans["first"];
        let second = &plans["second"];
        let other = &plans["other"];

        assert_eq!(first.targets.as_ref(), second.targets.as_ref());
        assert!(Arc::ptr_eq(&first.targets, &second.targets));
        assert!(Arc::ptr_eq(&first.overrides, &second.overrides));
        assert!(!Arc::ptr_eq(&first.targets, &other.targets));
        assert!(!Arc::ptr_eq(&first.overrides, &other.overrides));
        assert!(other.overrides.contains("c"));

        // Shared membership must not share mutable observations or settings.
        first.observations.record("a", Some(12));
        assert!(second.observations.get("a").is_none());
        assert_eq!(first.settings.url, "http://127.0.0.1:1/health");
        assert_eq!(second.settings.url, "http://127.0.0.1:2/health");
    }

    #[tokio::test]
    async fn health_probes_share_a_global_limit() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let address = slow_status_server(Arc::clone(&active), Arc::clone(&peak)).await;
        let url = format!("http://{address}/status");
        let mut config = Config::default();
        for index in 0..32 {
            config
                .outbounds
                .insert(format!("node{index}"), xudao_config::Outbound::Direct);
        }
        let first: Vec<String> = (0..16).map(|index| format!("node{index}")).collect();
        let second: Vec<String> = (16..32).map(|index| format!("node{index}")).collect();
        let mut group = ProxyGroup::new("first", GroupKind::Fallback, first);
        group.url = Some(url.clone());
        config.groups.insert("first".to_string(), group);
        config.proxy_providers.insert(
            "second".to_string(),
            proxy_provider(
                second,
                HealthCheckConfig {
                    enabled: true,
                    url: Some(url),
                    ..HealthCheckConfig::default()
                },
            ),
        );
        let engine = Engine::new(config).expect("engine");
        let state = engine.current();
        let first = &state.group_health["first"];
        let second = &state.provider_health["second"];

        timeout(Duration::from_secs(10), async {
            tokio::join!(
                state.check_targets("first", &first.targets, &first.settings, Some(first)),
                state.check_targets("second", &second.nodes, &second.settings, None),
            );
        })
        .await
        .expect("test timed out");

        let peak = peak.load(Ordering::SeqCst);
        assert!(peak >= 2, "probes did not overlap: peak={peak}");
        assert!(
            peak <= MAX_CONCURRENT_HEALTH_PROBES,
            "global probe limit exceeded: peak={peak}"
        );
        assert!(
            engine.shared.health_task_peak.load(Ordering::Relaxed) <= MAX_CONCURRENT_HEALTH_PROBES,
            "too many live probe tasks"
        );
    }

    #[tokio::test]
    async fn health_publishes_a_finished_probe_before_taking_the_next_slot() {
        // Fifteen of sixteen global slots are held, so the first target takes the
        // last free slot and finishes while the second target holds it behind a
        // gate; the third target's acquisition is what blocks the round. The
        // finished observation must be recorded before that acquisition resolves,
        // for a success and for a failure.
        timeout(Duration::from_secs(20), async {
            for (first_status, alive) in [(200u16, true), (500, false)] {
                let hits = Arc::new([
                    AtomicUsize::new(0),
                    AtomicUsize::new(0),
                    AtomicUsize::new(0),
                ]);
                let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
                let (release_tx, release_rx) = tokio::sync::oneshot::channel();
                let address =
                    gated_status_server(first_status, Arc::clone(&hits), seen_tx, release_rx).await;
                let mut config = Config::default();
                for node in ["a", "b", "c"] {
                    config
                        .outbounds
                        .insert(node.to_string(), xudao_config::Outbound::Direct);
                }
                let mut group = ProxyGroup::new(
                    "auto",
                    GroupKind::UrlTest,
                    ["a", "b", "c"].map(str::to_string).to_vec(),
                );
                group.url = Some(format!("http://{address}/health"));
                config.groups.insert("auto".to_string(), group);
                let engine = Engine::new(config).expect("engine");
                let state = engine.current();
                let held = Arc::clone(&engine.shared.health_probes)
                    .acquire_many_owned(15)
                    .await
                    .expect("hold global permits");

                let task_state = Arc::clone(&state);
                let handle = tokio::spawn(async move {
                    let plan = &task_state.group_health["auto"];
                    let mut settings =
                        ProbeSettings::new(&task_state.groups["auto"].health_check());
                    // The gated target must not time out while the round is blocked,
                    // so only a scheduling change can publish the earlier result.
                    settings.timeout = Duration::from_secs(30);
                    task_state
                        .check_targets("auto", &plan.targets, &settings, Some(plan))
                        .await;
                });

                timeout(Duration::from_secs(5), seen_rx)
                    .await
                    .expect("the second target never reached its gate")
                    .expect("second target signal");
                assert_eq!(engine.shared.health_probes.available_permits(), 0);
                assert_eq!(
                    hits[2].load(Ordering::SeqCst),
                    0,
                    "the third target must still be queued for a slot"
                );
                timeout(Duration::from_secs(2), async {
                    loop {
                        if engine.health_entry("a").is_some() {
                            return;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("a finished observation was withheld behind the pending slot");

                release_tx.send(()).expect("release the gate");
                timeout(Duration::from_secs(5), handle)
                    .await
                    .expect("the round did not finish")
                    .expect("the round panicked");
                for (index, node) in ["a", "b", "c"].iter().enumerate() {
                    assert_eq!(
                        hits[index].load(Ordering::SeqCst),
                        1,
                        "{node} must be probed exactly once"
                    );
                }
                let first = engine.health_entry("a").expect("first observation");
                assert_eq!(first.alive, alive, "first observation outcome");
                assert_eq!(first.delay.is_some(), alive, "first observation delay");
                assert_eq!(
                    first.consecutive_failures,
                    u32::from(!alive),
                    "first observation failures"
                );
                assert!(
                    engine.health_entry("b").is_some_and(|entry| entry.alive),
                    "the gated target must record a live observation"
                );
                assert!(
                    engine.health_entry("c").is_some_and(|entry| entry.alive),
                    "the queued target must record a live observation"
                );
                drop(held);
            }
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn health_check_enforces_expected_status() {
        timeout(Duration::from_secs(10), async {
            let address = status_server(200).await;
            let url = format!("http://{address}/status");
            let mut config = Config::default();
            let mut group = ProxyGroup::new("auto", GroupKind::UrlTest, vec!["DIRECT".to_string()]);
            group.url = Some(url.clone());
            config.groups.insert("auto".to_string(), group);
            let engine = Engine::new(config).expect("engine");
            let state = engine.current();
            let plan = &state.group_health["auto"];
            let mut settings = ProbeSettings::new(&state.groups["auto"].health_check());
            settings.expected_status = Some(204);
            state
                .check_targets("auto", &plan.targets, &settings, Some(plan))
                .await;
            let entry = engine.health_entry("DIRECT").expect("health entry");
            assert!(!entry.alive);
            assert_eq!(entry.consecutive_failures, 1);

            settings.expected_status = Some(200);
            state
                .check_targets("auto", &plan.targets, &settings, Some(plan))
                .await;
            let entry = engine.health_entry("DIRECT").expect("health entry");
            assert!(entry.alive);
            assert_eq!(entry.consecutive_failures, 0);
        })
        .await
        .expect("test timed out");
    }

    #[test]
    fn max_failed_times_marks_members_dead() {
        let mut config = Config::default();
        config
            .outbounds
            .insert("a".to_string(), xudao_config::Outbound::Direct);
        config
            .outbounds
            .insert("b".to_string(), xudao_config::Outbound::Direct);
        let mut group = ProxyGroup::new(
            "auto",
            GroupKind::Fallback,
            vec!["a".to_string(), "b".to_string()],
        );
        group.max_failed_times = Some(2);
        config.groups.insert("auto".to_string(), group);
        let engine = Engine::new(config).expect("engine");

        engine.health().record("a", None);
        assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
        engine.health().record("a", None);
        assert_eq!(engine.group_now("auto").as_deref(), Some("b"));
        assert!(!engine.is_alive("a"));

        engine.health().record("a", Some(10));
        assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
    }

    #[tokio::test]
    async fn lazy_group_checks_only_after_first_use() {
        timeout(Duration::from_secs(15), async {
            let address = status_server(204).await;
            let url = format!("http://{address}/generate_204");
            let mut config = Config::default();
            config.inbounds.push(Inbound {
                name: "mixed".to_string(),
                listen: "127.0.0.1:0".parse().expect("listen"),
                protocols: InboundProtocols::MIXED,
                transparent: false,
                block_quic: false,
            });
            let mut group = ProxyGroup::new("lazy", GroupKind::UrlTest, vec!["DIRECT".to_string()]);
            group.url = Some(url);
            group.interval_secs = Some(1);
            group.lazy = Some(true);
            config.groups.insert("lazy".to_string(), group);
            let engine = Arc::new(Engine::new(config).expect("engine"));
            let server = Arc::clone(&engine).start().await.expect("server");

            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(
                engine.health_entry("DIRECT").is_none(),
                "lazy group must not check before first use"
            );

            assert_eq!(engine.group_now("lazy").as_deref(), Some("DIRECT"));
            let mut checked = false;
            for _ in 0..50 {
                if engine
                    .health_entry("DIRECT")
                    .and_then(|entry| entry.delay)
                    .is_some()
                {
                    checked = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(checked, "first use must trigger an immediate check");
            server.shutdown();
        })
        .await
        .expect("test timed out");
    }

    pub(super) fn proxy_provider(
        nodes: Vec<String>,
        health_check: HealthCheckConfig,
    ) -> ProxyProvider {
        ProxyProvider {
            kind: ProxyProviderKind::File,
            url: None,
            path: PathBuf::from("provider.yaml"),
            interval_secs: None,
            headers: BTreeMap::new(),
            filter: None,
            exclude_filter: None,
            additional_prefix: None,
            additional_suffix: None,
            health_check,
            proxy: None,
            nodes,
        }
    }

    fn add_test_inbound(config: &mut Config) {
        config.inbounds.push(Inbound {
            name: "mixed".to_string(),
            listen: "127.0.0.1:0".parse().expect("listen"),
            protocols: InboundProtocols::MIXED,
            transparent: false,
            block_quic: false,
        });
    }

    #[tokio::test]
    async fn datapath_monitor_skips_mixed_and_embedded_servers() {
        let mut config = Config::default();
        add_test_inbound(&mut config);
        let mixed = Arc::new(Engine::new(config).expect("engine"))
            .start()
            .await
            .expect("mixed listener");
        assert!(!mixed.monitors_datapath());
        let embedded = Arc::new(Engine::new(Config::default()).expect("engine"))
            .start_embedded()
            .await
            .expect("embedded server");
        assert!(!embedded.monitors_datapath());
    }

    #[tokio::test]
    async fn inbound_bind_retries_an_ephemeral_udp_collision() -> io::Result<()> {
        let mut config = Config::default();
        add_test_inbound(&mut config);
        let inbound = &mut config.inbounds[0];
        inbound.listen = ([127, 0, 0, 2], 0).into();
        let mut occupied = None;
        let (address, tcp, udp) = bind_inbound(inbound, true, async |candidate| {
            if occupied.is_none() {
                occupied = Some(UdpSocket::bind(candidate).await?);
            }
            UdpSocket::bind(candidate).await
        })
        .await
        .expect("bind a fresh TCP/UDP pair");

        let blocker = occupied.expect("occupied the first candidate");
        let rejected = blocker.local_addr()?;
        assert_ne!(address, rejected);
        assert_eq!(tcp.local_addr()?, address);
        assert_eq!(udp.expect("SOCKS relay").local_addr()?, address);
        TcpListener::bind(rejected)
            .await
            .expect("released TCP port");
        Ok(())
    }

    #[tokio::test]
    async fn inbound_bind_returns_the_last_udp_error() -> io::Result<()> {
        let mut config = Config::default();
        add_test_inbound(&mut config);
        let inbound = &mut config.inbounds[0];
        let fixed = UdpSocket::bind("127.0.0.3:0").await?;
        for (listen, kind, limit) in [
            (
                inbound.listen,
                io::ErrorKind::AddrInUse,
                EPHEMERAL_BIND_RETRIES + 1,
            ),
            (inbound.listen, io::ErrorKind::PermissionDenied, 1),
            (fixed.local_addr()?, io::ErrorKind::AddrInUse, 1),
        ] {
            inbound.listen = listen;
            let mut attempts = Vec::new();
            let error = bind_inbound(inbound, true, async |candidate| {
                attempts.push(candidate);
                assert!(attempts.len() <= limit, "unexpected extra bind");
                if listen.port() == 0 {
                    return Err(kind.into());
                }
                assert_eq!(candidate, listen);
                UdpSocket::bind(candidate).await
            })
            .await
            .expect_err("UDP bind failed");

            assert_eq!(attempts.len(), limit);
            assert!(matches!(error, CoreError::Bind { name, addr, source }
                if name == inbound.name && Some(&addr) == attempts.last() && source.kind() == kind));
        }
        Ok(())
    }

    #[tokio::test]
    async fn inbound_bind_skips_udp_when_the_policy_disables_it() -> io::Result<()> {
        let mut config = Config::default();
        add_test_inbound(&mut config);
        let inbound = &config.inbounds[0];
        let (address, tcp, udp) = bind_inbound(inbound, false, async |candidate| {
            UdpSocket::bind(candidate).await
        })
        .await
        .expect("bind TCP without UDP");
        assert!(
            udp.is_none(),
            "UDP must not be bound for a disabled listener"
        );
        assert_eq!(tcp.local_addr()?, address);
        Ok(())
    }

    async fn wait_for_health(engine: &Engine, node: &str, samples: usize) -> MemberHealth {
        timeout(Duration::from_secs(5), async {
            loop {
                // Read without activating the lazy provider.
                if let Some(entry) = engine
                    .health()
                    .get(node)
                    .filter(|entry| entry.history.len() >= samples)
                {
                    return entry;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("scheduled health result")
    }

    #[tokio::test]
    async fn standalone_provider_checks_outbounds_with_its_own_settings() {
        let ok = status_server(200).await;
        let unavailable = status_server(503).await;
        let slow = TcpListener::bind("127.0.0.1:0").await.expect("slow server");
        let slow_address = slow.local_addr().expect("slow address");
        let slow_probe = tokio::spawn(async move {
            let (mut stream, _) = slow.accept().await.expect("accept probe");
            let mut bytes = Vec::new();
            stream
                .read_to_end(&mut bytes)
                .await
                .expect("timed-out client disconnected");
            assert!(bytes.starts_with(b"GET "));
        });
        let mut config = Config::default();
        add_test_inbound(&mut config);
        for (node, address, expected_status, timeout_ms) in [
            ("healthy", ok, Some(200), None),
            ("wrong-status", ok, Some(204), None),
            ("failed", unavailable, None, None),
            ("timed-out", slow_address, None, Some(150)),
            ("rejected-outbound", ok, Some(200), None),
        ] {
            let outbound = if node == "rejected-outbound" {
                ConfigOutbound::Reject
            } else {
                ConfigOutbound::Direct
            };
            config.outbounds.insert(node.to_string(), outbound);
            config.proxy_providers.insert(
                node.to_string(),
                proxy_provider(
                    vec![node.to_string()],
                    HealthCheckConfig {
                        enabled: true,
                        url: Some(format!("http://{address}/status")),
                        expected_status,
                        timeout_ms,
                        ..HealthCheckConfig::default()
                    },
                ),
            );
        }
        config
            .outbounds
            .insert("disabled".to_string(), ConfigOutbound::Direct);
        config.proxy_providers.insert(
            "disabled".to_string(),
            proxy_provider(
                vec!["disabled".to_string()],
                HealthCheckConfig {
                    url: Some("unused invalid URL".to_string()),
                    ..HealthCheckConfig::default()
                },
            ),
        );
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");

        let healthy = wait_for_health(&engine, "healthy", 1).await;
        assert!(healthy.alive);
        assert!(healthy.delay.is_some_and(|delay| delay > 0));
        assert_eq!(healthy.history[0].delay, healthy.delay);
        for node in ["wrong-status", "failed", "timed-out", "rejected-outbound"] {
            let entry = wait_for_health(&engine, node, 1).await;
            assert!(!entry.alive, "{node}");
            assert_eq!(entry.consecutive_failures, 1);
            assert_eq!(entry.delay, None);
            assert_eq!(entry.history[0].delay, None);
        }
        timeout(Duration::from_secs(2), slow_probe)
            .await
            .expect("timeout applied")
            .expect("slow request received");
        assert!(engine.health_entry("disabled").is_none());
        server.shutdown();
    }

    #[tokio::test]
    async fn lazy_provider_activates_on_route_use_and_polls_again() {
        let address = status_server(204).await;
        let mut config = Config::default();
        add_test_inbound(&mut config);
        config
            .outbounds
            .insert("node".to_string(), ConfigOutbound::Direct);
        config.proxy_providers.insert(
            "sub".to_string(),
            proxy_provider(
                vec!["node".to_string()],
                HealthCheckConfig {
                    enabled: true,
                    url: Some(format!("http://{address}/status")),
                    interval_secs: Some(1),
                    lazy: Some(true),
                    ..HealthCheckConfig::default()
                },
            ),
        );
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(engine.health().get("node").is_none());
        assert_eq!(
            engine
                .current()
                .resolve_route("node", 0)
                .map(|route| route.0),
            Some("node")
        );
        let entry = wait_for_health(&engine, "node", 2).await;
        assert!(entry.alive);
        assert!(
            entry.history[1]
                .time
                .duration_since(entry.history[0].time)
                .expect("ordered history")
                >= Duration::from_millis(950)
        );
        server.shutdown();
    }

    #[tokio::test]
    async fn adopted_groups_reuse_provider_probes_and_distinct_group_results_stay_local() {
        let hits = Arc::new(AtomicUsize::new(0));
        let address = counted_status_server(204, Arc::clone(&hits)).await;
        let directory = tempfile::tempdir().expect("temp directory");
        std::fs::write(
            directory.path().join("provider.yaml"),
            "proxies:
  - {name: node, type: direct}
  - {name: filtered, type: direct}
",
        )
        .expect("write provider");
        let path = directory.path().join("config.yaml");
        std::fs::write(
            &path,
            format!(
                "mixed-port: 7890
proxy-providers:
  sub:
    type: file
    path: provider.yaml
    health-check:
      enable: true
      url: http://{address}/status
      expected-status: 204
      lazy: true
proxy-groups:
  - name: adopted
    type: url-test
    use: [sub]
    filter: '^node$'
    proxies: [DIRECT]
    interval: 600
  - name: distinct
    type: fallback
    use: [sub]
    filter: '^node$'
    url: http://{address}/status
    expected-status: 200
rules: ['MATCH,adopted']"
            ),
        )
        .expect("write config");
        let mut config = load_from_path(&path).expect("load YAML").config;
        config.inbounds.clear();
        add_test_inbound(&mut config);
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");

        assert!(engine.group_now("adopted").is_some());
        wait_for_health(&engine, "DIRECT", 1).await;
        assert!(wait_for_health(&engine, "node", 1).await.alive);
        assert!(wait_for_health(&engine, "filtered", 1).await.alive);
        timeout(Duration::from_secs(5), async {
            while engine.is_alive("distinct") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("distinct group used its own expected status");
        assert!(engine.is_alive("adopted"));
        assert!(engine.is_alive("node"));
        assert_eq!(
            engine
                .health_entry("node")
                .expect("provider history")
                .history
                .len(),
            1
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            4,
            "two provider nodes, one ordinary group member, and one distinct group probe"
        );
        server.shutdown();
    }

    #[tokio::test]
    async fn reload_validates_and_restarts_provider_health_schedules() {
        let address = status_server(204).await;
        let mut config = Config::default();
        add_test_inbound(&mut config);
        config
            .outbounds
            .insert("node".to_string(), ConfigOutbound::Direct);
        let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
        let mut server = Arc::clone(&engine).start().await.expect("server");
        config.proxy_providers.insert(
            "sub".to_string(),
            proxy_provider(
                vec!["node".to_string()],
                HealthCheckConfig {
                    enabled: true,
                    url: Some("invalid URL".to_string()),
                    ..HealthCheckConfig::default()
                },
            ),
        );
        assert!(
            matches!(server.reload(config.clone()), Err(CoreError::InvalidConfig(message)) if message.contains("proxy provider `sub` health check URL"))
        );
        assert!(engine.config().proxy_providers.is_empty());
        config
            .proxy_providers
            .get_mut("sub")
            .expect("provider")
            .health_check
            .url = Some(format!("http://{address}/status"));
        server.reload(config.clone()).expect("new health schedule");
        assert!(wait_for_health(&engine, "node", 1).await.alive);
        server
            .reload(config.clone())
            .expect("restart health schedule");
        assert!(wait_for_health(&engine, "node", 2).await.alive);

        config.proxy_providers.clear();
        config.outbounds.remove("node");
        server.reload(config).expect("remove provider");
        assert!(engine.health().get("node").is_none());
        server.shutdown();
    }

    #[test]
    fn provider_schedule_limits_are_validated() {
        let mut config = Config::default();
        let health = HealthCheckConfig {
            enabled: true,
            ..HealthCheckConfig::default()
        };
        for index in 0..MAX_HEALTH_PROVIDERS {
            config.proxy_providers.insert(
                format!("provider-{index}"),
                proxy_provider(Vec::new(), health.clone()),
            );
        }
        assert!(Engine::new(config.clone()).is_ok());
        config.proxy_providers.insert(
            "extra".to_string(),
            proxy_provider(Vec::new(), health.clone()),
        );
        assert!(
            matches!(Engine::new(config), Err(CoreError::InvalidConfig(message)) if message.contains("proxy providers can enable health checks"))
        );

        let mut config = Config::default();
        let nodes: Vec<String> = (0..=MAX_PROVIDER_HEALTH_NODES)
            .map(|index| format!("node-{index}"))
            .collect();
        config.outbounds.extend(
            nodes
                .iter()
                .cloned()
                .map(|name| (name, ConfigOutbound::Direct)),
        );
        config
            .proxy_providers
            .insert("large".to_string(), proxy_provider(nodes, health));
        assert!(
            matches!(Engine::new(config), Err(CoreError::InvalidConfig(message)) if message.contains("proxy provider nodes can enable health checks"))
        );
    }

    async fn slow_status_server(active: Arc<AtomicUsize>, peak: Arc<AtomicUsize>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let active = Arc::clone(&active);
                let peak = Arc::clone(&peak);
                tokio::spawn(async move {
                    let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(current, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let mut request = [0u8; 1024];
                    let _ = stream.read(&mut request).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        address
    }

    async fn status_server(status: u16) -> SocketAddr {
        counted_status_server(status, Arc::new(AtomicUsize::new(0))).await
    }

    async fn counted_status_server(status: u16, hits: Arc<AtomicUsize>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits);
                tokio::spawn(async move {
                    let mut request = [0u8; 1024];
                    let _ = stream.read(&mut request).await;
                    hits.fetch_add(1, Ordering::SeqCst);
                    let response = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        address
    }

    /// Serves three health checks in connection order. The second checker signals
    /// that it holds the last permit and then waits, so an earlier finished result
    /// can be observed while the next acquisition is still pending.
    async fn gated_status_server(
        first_status: u16,
        hits: Arc<[AtomicUsize; 3]>,
        second_seen: tokio::sync::oneshot::Sender<()>,
        second_release: tokio::sync::oneshot::Receiver<()>,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let mut second_seen = Some(second_seen);
            let mut second_release = Some(second_release);
            for index in 0..3 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits);
                let seen = if index == 1 { second_seen.take() } else { None };
                let release = if index == 1 {
                    second_release.take()
                } else {
                    None
                };
                tokio::spawn(async move {
                    let mut request = [0u8; 1024];
                    let _ = stream.read(&mut request).await;
                    hits[index].fetch_add(1, Ordering::SeqCst);
                    let status = if index == 0 { first_status } else { 200 };
                    if let Some(seen) = seen {
                        let _ = seen.send(());
                    }
                    if let Some(release) = release {
                        let _ = release.await;
                    }
                    let response = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        address
    }

    #[test]
    fn url_test_prefers_lowest_delay() {
        let engine = engine(GroupKind::UrlTest, &["DIRECT", "REJECT"]);
        engine.health().record("DIRECT", Some(120));
        engine.health().record("REJECT", Some(20));
        assert_eq!(engine.group_now("auto").as_deref(), Some("REJECT"));
    }

    #[test]
    fn fallback_skips_dead_members() {
        let engine = engine(GroupKind::Fallback, &["DIRECT", "REJECT"]);
        engine.health().record("DIRECT", None);
        engine.health().record("REJECT", Some(30));
        assert_eq!(engine.group_now("auto").as_deref(), Some("REJECT"));

        engine.health().record("REJECT", None);
        assert_eq!(engine.group_now("auto").as_deref(), Some("DIRECT"));
        assert!(!engine.is_alive("auto"));
    }

    #[test]
    fn load_balance_rotates_members() {
        let engine = engine(GroupKind::LoadBalance, &["DIRECT", "REJECT"]);
        let state = engine.current();
        let first = state.resolve_route("auto", 0).expect("route").0.to_string();
        let second = state.resolve_route("auto", 0).expect("route").0.to_string();
        assert_eq!(first, "DIRECT");
        assert_eq!(second, "REJECT");
    }

    #[test]
    fn url_test_tolerance_keeps_current_member() {
        let engine = engine(GroupKind::UrlTest, &["DIRECT", "REJECT"]);
        engine.health().record("DIRECT", Some(100));
        engine.health().record("REJECT", Some(130));
        engine.health().set_selected("auto", "DIRECT");
        let state = engine.current();
        state.refresh_url_test("auto");
        assert_eq!(engine.health().selected("auto").as_deref(), Some("DIRECT"));

        engine.health().record("REJECT", Some(10));
        state.refresh_url_test("auto");
        assert_eq!(engine.health().selected("auto").as_deref(), Some("DIRECT"));

        engine.health().record("REJECT", Some(10));
        state.refresh_url_test("auto");
        assert_eq!(engine.health().selected("auto").as_deref(), Some("REJECT"));
    }

    #[tokio::test]
    async fn programmatic_routing_validation_precedes_snapshot_publication() {
        let mut config = Config::default();
        config.routing.strict = true;
        assert!(
            matches!(Engine::new(config.clone()), Err(CoreError::InvalidConfig(message)) if message.contains("[routing-strict]"))
        );

        config.groups.insert(
            "Pool".into(),
            ProxyGroup::new("Pool", GroupKind::Select, vec![DIRECT.into()]),
        );
        config.routing.unknown_domain = Some("pool".into());
        config.routing.ambiguous_domain = Some("reject".into());
        let engine = Arc::new(Engine::new(config.clone()).unwrap());
        let mut server = server_without_listeners(&engine);
        let previous = engine.current();
        for (key, target) in [
            ("unknown_domain", " "),
            ("ambiguous_domain", "missing"),
            ("conflicting_metadata", GLOBAL),
        ] {
            let mut invalid = config.clone();
            match key {
                "unknown_domain" => invalid.routing.unknown_domain = Some(target.into()),
                "ambiguous_domain" => invalid.routing.ambiguous_domain = Some(target.into()),
                _ => invalid.routing.conflicting_metadata = Some(target.into()),
            }
            assert!(
                matches!(server.reload(invalid), Err(CoreError::InvalidConfig(message)) if message.contains(key) && message.contains("[routing-target]"))
            );
            assert!(Arc::ptr_eq(&previous, &engine.current()));
        }
    }

    #[tokio::test]
    async fn rule_evaluation_uses_connection_metadata() {
        let config = Config {
            rules: vec![
                xudao_rules::Rule::parse_mihomo("SRC-IP-CIDR,10.0.0.0/8,REJECT").expect("rule"),
                xudao_rules::Rule::parse_mihomo("IN-NAME,mixed,REJECT").expect("rule"),
                xudao_rules::Rule::parse_mihomo("MATCH,DIRECT").expect("rule"),
            ],
            ..Config::default()
        };
        let engine = Engine::new(config).expect("engine");
        let state = engine.current();
        let target = Target::parse_authority("example.com:443").expect("target");

        let mut source_match = ConnectionMeta {
            inbound: Arc::from("tproxy"),
            inbound_port: 7891,
            source: "10.1.2.3:1234".parse().expect("source"),
            client_remote: None,
            process: None,
        };
        assert_eq!(
            state
                .select(&target, None, &mut source_match, Network::Tcp)
                .await
                .expect("route")
                .outbound_name,
            "REJECT"
        );

        let mut inbound_match = ConnectionMeta {
            inbound: Arc::from("mixed"),
            inbound_port: 7890,
            source: "192.0.2.1:1234".parse().expect("source"),
            client_remote: None,
            process: None,
        };
        assert_eq!(
            state
                .select(&target, None, &mut inbound_match, Network::Tcp)
                .await
                .expect("route")
                .outbound_name,
            "REJECT"
        );
    }

    #[tokio::test]
    async fn rule_evaluation_uses_process_metadata() {
        let config = Config {
            rules: vec![
                xudao_rules::Rule::parse_mihomo("PROCESS-NAME,git,REJECT").expect("rule"),
                xudao_rules::Rule::parse_mihomo("UID,1000,REJECT").expect("rule"),
                xudao_rules::Rule::parse_mihomo("MATCH,DIRECT").expect("rule"),
            ],
            ..Config::default()
        };
        let engine = Engine::new(config).expect("engine");
        let state = engine.current();
        let target = Target::parse_authority("example.com:443").expect("target");
        let mut meta = ConnectionMeta {
            inbound: Arc::from("mixed"),
            inbound_port: 7890,
            source: "192.0.2.1:1234".parse().expect("source"),
            client_remote: None,
            process: None,
        };

        assert_eq!(
            state
                .select(&target, None, &mut meta, Network::Tcp)
                .await
                .expect("route")
                .outbound_name,
            "DIRECT"
        );

        meta.process = Some(Arc::new(ProcessMetadata {
            uid: 1000,
            pid: Some(42),
            name: Some(Arc::from("git")),
            path: Some(Arc::from("/usr/bin/git")),
        }));
        assert_eq!(
            state
                .select(&target, None, &mut meta, Network::Tcp)
                .await
                .expect("route")
                .outbound_name,
            "REJECT"
        );
    }

    #[test]
    fn mode_can_change_at_runtime() {
        let engine = Engine::new(Config::default()).expect("engine");
        assert_eq!(engine.mode(), Mode::Rule);
        engine.set_mode(Mode::Global).expect("set mode");
        assert_eq!(engine.mode(), Mode::Global);
        engine.set_mode(Mode::Direct).expect("set mode");
        assert_eq!(engine.mode(), Mode::Direct);
    }

    #[tokio::test]
    async fn dns_hosts_patterns_from_both_frontends_reach_the_resolver() {
        let native = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[dns]
enable = true
use_hosts = true
use_system_hosts = false
[dns.hosts]
"Router.Example.Invalid." = "192.0.2.1"
"nas.example.invalid" = ["192.0.2.2", "2001:db8::2"]
".example.invalid" = "192.0.2.3"
"*.Example.Invalid." = "192.0.2.4"
"leaf.*.example.invalid" = "192.0.2.5"
".deep.example.invalid" = "192.0.2.6"
"+.branch.invalid" = ["192.0.2.7", "2001:db8::7"]
"office.example.invalid" = "Node.Branch.Invalid."
[[rules]]
type = "match"
target = "DIRECT"
"#;
        let mihomo = include_str!("../../../tests/compat/mihomo/dns-hosts/config.yaml");
        for config in [
            xudao_config::parse_native(native),
            xudao_config::parse_mihomo(mihomo),
        ] {
            let engine = Engine::new(config.expect("hosts config").config).expect("engine");
            let snapshot = engine.current();
            for (name, qtype, expected) in [
                ("Router.Example.Invalid.", RecordType::A, "192.0.2.1"),
                ("NAS.example.invalid.", RecordType::AAAA, "2001:db8::2"),
                ("node.example.invalid", RecordType::A, "192.0.2.4"),
                ("a.node.example.invalid", RecordType::A, "192.0.2.3"),
                ("leaf.node.example.invalid", RecordType::A, "192.0.2.5"),
                ("a.deep.example.invalid", RecordType::A, "192.0.2.6"),
                ("branch.invalid", RecordType::A, "192.0.2.7"),
                ("a.b.branch.invalid", RecordType::AAAA, "2001:db8::7"),
                ("office.example.invalid", RecordType::AAAA, "2001:db8::7"),
            ] {
                assert_eq!(
                    snapshot
                        .resolver
                        .resolve(name, qtype)
                        .await
                        .expect("hosts answer"),
                    [expected.parse::<IpAddr>().expect("ip")],
                    "{name} {qtype}"
                );
            }
        }
    }

    #[tokio::test]
    async fn doh_through_direct_group_bootstraps_outside_normal_dns_policy() {
        let bootstrap = UdpSocket::bind("127.0.0.1:0").await.expect("bootstrap DNS");
        let policy = UdpSocket::bind("127.0.0.1:0").await.expect("policy DNS");
        let upstream = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("DoH listener");
        let bootstrap_addr = bootstrap.local_addr().expect("bootstrap address");
        let policy_addr = policy.local_addr().expect("policy address");
        let port = upstream.local_addr().expect("DoH address").port();
        let config = xudao_config::parse_mihomo(&format!(
            r#"
mixed-port: 7890
dns:
  enable: true
  use-hosts: false
  use-system-hosts: false
  nameserver: ['https://resolver.test:{port}/dns-query#dns-route']
  default-nameserver: ['udp://{bootstrap_addr}']
  nameserver-policy:
    'resolver.test': ['udp://{policy_addr}']
proxy-groups:
  - {{name: dns-route, type: select, proxies: [REJECT, DIRECT], default-selected: DIRECT}}
"#
        ))
        .expect("parse DNS config");
        let engine = Engine::new(config.config).expect("engine");
        let state = engine.current();
        let serve = async {
            let mut buffer = [0; 1500];
            let (len, sender) = bootstrap
                .recv_from(&mut buffer)
                .await
                .expect("bootstrap query");
            let request = Message::from_vec(&buffer[..len]).expect("decode bootstrap query");
            let question = request.queries.first().expect("bootstrap question");
            assert_eq!(question.name().to_ascii(), "resolver.test.");
            assert_eq!(question.query_type(), RecordType::A);
            let mut response = Message::response(request.metadata.id, OpCode::Query);
            response.add_query(question.clone());
            response.add_answer(Record::from_rdata(
                question.name().clone(),
                60,
                RData::A(A::new(127, 0, 0, 1)),
            ));
            bootstrap
                .send_to(&response.to_vec().expect("encode bootstrap reply"), sender)
                .await
                .expect("send bootstrap reply");

            let (mut stream, _) = upstream.accept().await.expect("accept DoH connection");
            // Read the first TLS record, then close before a handshake can complete.
            assert_eq!(stream.read_u8().await.expect("TLS content type"), 22);
            stream.read_u16().await.expect("TLS record version");
            let len = usize::from(stream.read_u16().await.expect("TLS record length"));
            let mut hello = vec![0; len];
            stream
                .read_exact(&mut hello)
                .await
                .expect("TLS ClientHello");
            assert!(
                hello
                    .windows(b"resolver.test".len())
                    .any(|bytes| bytes == b"resolver.test")
            );
        };

        let mut unexpected = [0; 1500];
        timeout(Duration::from_secs(3), async {
            let result = tokio::select! {
                _ = policy.recv_from(&mut unexpected) => panic!("DoH bootstrap entered normal DNS policy"),
                (_, result) = async { tokio::join!(serve, state.resolver.resolve("query.test", RecordType::A)) } => result,
            };
            assert!(matches!(
                result,
                Err(DnsError::Upstream { context, temporary: true, .. }) if context.contains("TLS handshake with")
            ));

            engine.select_group("dns-route", "REJECT").expect("reject DNS route");
            let result = tokio::select! {
                biased;
                _ = upstream.accept() => panic!("DoH bypassed the selected REJECT outbound"),
                result = state.resolver.resolve("query.test", RecordType::A) => result,
            };
            assert!(matches!(
                result,
                Err(DnsError::Resolve(message)) if message.contains("resolves to REJECT")
            ));
        })
        .await
        .expect("local DNS fixture finished");
    }

    #[tokio::test]
    async fn udp_dns_dialer_reports_unsupported_reject_and_unknown_selectors() {
        let mut config = Config::default();
        config.outbounds.insert(
            "http".to_owned(),
            ConfigOutbound::Http(xudao_config::HttpOutbound {
                server: "127.0.0.1".to_owned(),
                port: 1,
                username: None,
                password: None,
            }),
        );
        let engine = Engine::new(config).expect("engine");
        let state = engine.current();
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("upstream bind");
        let port = upstream.local_addr().expect("upstream address").port();
        let dialer = &state.dns_dialer;
        assert!(matches!(
            dialer.dial_udp("http", "127.0.0.1", port).await,
            Err(DnsError::Unsupported(message)) if message.contains("HTTP outbound")
        ));
        for (proxy, reason) in [("REJECT", "resolves to REJECT"), ("missing", "is unknown")] {
            assert!(matches!(
                dialer.dial_udp(proxy, "127.0.0.1", port).await,
                Err(DnsError::Resolve(message)) if message.contains(reason)
            ));
        }
        let session = dialer
            .dial_udp("direct", "127.0.0.1", port)
            .await
            .expect("DIRECT session");
        assert_eq!(session.tcp_proxy(), Some("DIRECT"));
    }

    #[test]
    fn fake_ip_targets_map_to_domains_and_unmapped_are_rejected() {
        let mut config = Config::default();
        config.dns.enable = true;
        config.dns.mode = ConfigDnsMode::FakeIp;
        config.dns.fake_ip_range = Some("198.18.0.0/24".parse().expect("fake range"));
        config.dns.use_hosts = false;
        config.dns.use_system_hosts = false;
        let engine = Engine::new(config).expect("engine");

        let fake = engine
            .current()
            .resolver
            .fake_ip_for("example.test")
            .expect("fake address");
        let target = Target::parse_authority(&format!("{fake}:443")).expect("target");
        let state = engine.current();
        let (mapped, domain) = state.map_target(target).expect("mapped target");
        assert_eq!(domain.as_deref(), Some("example.test"));
        assert_eq!(mapped.domain(), Some("example.test"));
        assert_eq!(mapped.port, 443);

        let unmapped = Target::parse_authority("198.18.0.254:443").expect("unmapped target");
        let error = state
            .map_target(unmapped)
            .expect_err("unmapped fake IP must be rejected");
        assert!(error.to_string().contains("no domain mapping"), "{error}");
    }

    #[tokio::test]
    async fn flush_after_reload_only_invalidates_the_published_snapshot() {
        let mut config = Config::default();
        add_test_inbound(&mut config);
        config.dns.enable = true;
        config.dns.mode = ConfigDnsMode::FakeIp;
        config.dns.listen = Some("127.0.0.1:0".parse().expect("listen"));
        let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
        let mut server = Arc::clone(&engine).start().await.expect("server");
        let old = engine.current();
        let old_ip = old.resolver.fake_ip_for("old.test").expect("old mapping");

        config.dns.fake_ip_range = Some("192.0.2.0/24".parse().expect("new range"));
        server.reload(config.clone()).expect("reload");
        let current = engine.current();
        let live_ip = current
            .resolver
            .fake_ip_for("live.test")
            .expect("current mapping");
        config.dns.fake_ip_range = Some("2001:db8::/64".parse().expect("IPv6 range"));
        assert!(server.reload(config).is_err());
        assert!(Arc::ptr_eq(&current, &engine.current()));

        engine.flush_fake_ip().expect("flush current snapshot");
        assert!(current.resolver.domain_for_ip(live_ip).is_none());
        assert_eq!(
            old.resolver.domain_for_ip(old_ip).as_deref(),
            Some("old.test")
        );
    }

    async fn http_sniff_stream(host: &str) -> tokio::net::TcpStream {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("sniff listener");
        let address = listener.local_addr().expect("sniff address");
        let host = host.to_string();
        tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(address)
                .await
                .expect("sniff client");
            let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
            stream
                .write_all(request.as_bytes())
                .await
                .expect("sniff write");
        });
        let (stream, _) = listener.accept().await.expect("sniff accept");
        stream
    }

    #[test]
    fn tcp_diagnostics_do_not_echo_malformed_hosts_or_peer_errors() {
        for host in [
            "user:password@example.test",
            "host/path?key=secret",
            "host\nforged",
        ] {
            let target = Target::new(TargetHost::Domain(host.into()), 443).unwrap();
            assert_eq!(TcpTarget(&target).to_string(), "<redacted>:443");
            assert_eq!(target.domain(), Some(host));
        }
        for authority in ["example.test:443", "[2001:db8::1]:443", "192.0.2.1:443"] {
            let target = Target::parse_authority(authority).unwrap();
            assert_eq!(TcpTarget(&target).to_string(), authority);
        }
        let protocol = ProxyError::Protocol("WebSocket upgrade returned `secret`".into());
        assert_eq!(TcpError(&protocol).to_string(), "protocol error");
        let xudp = ProxyError::XudpPeerError;
        assert_eq!(TcpError(&xudp).to_string(), "protocol error");
        let io = ProxyError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "secret",
        ));
        assert_eq!(TcpError(&io).to_string(), "I/O error: connection reset");
    }

    #[tokio::test]
    async fn tcp_rejection_stays_typed_with_and_without_tracking() {
        let config = Config {
            rules: vec![
                Rule::parse_mihomo("DOMAIN,blocked.test,REJECT").unwrap(),
                Rule::parse_mihomo("MATCH,DIRECT").unwrap(),
            ],
            ..Config::default()
        };
        let shared = SharedState {
            tracker: Arc::new(Tracker::new(1)),
            ..SharedState::new()
        };
        let engine = Engine::with_shared(config, Arc::new(shared)).unwrap();
        let meta = ConnectionMeta {
            inbound: "test".into(),
            inbound_port: 7890,
            source: "192.0.2.1:1234".parse().unwrap(),
            client_remote: None,
            process: None,
        };
        let reject = || async {
            let target = Target::parse_authority("blocked.test:443").unwrap();
            let stream = http_sniff_stream("blocked.test").await;
            let result = engine
                .handle_tcp(target, Box::new(stream), meta.clone())
                .await;
            assert!(matches!(result, Err(ProxyError::Rejected)), "{result:?}");
        };
        reject().await;
        assert!(engine.tracker().snapshot().connections.is_empty());

        // Keep the only tracker slot occupied until the API closes the relay.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Target::parse_authority(&listener.local_addr().unwrap().to_string()).unwrap();
        let stream = http_sniff_stream("allowed.test").await;
        let mut relay = engine.handle_tcp(target, Box::new(stream), meta.clone());
        let _remote = tokio::select! {
            accepted = listener.accept() => accepted.unwrap(),
            result = &mut relay => panic!("relay ended before accept: {result:?}"),
        };
        reject().await;
        let connections = engine.tracker().snapshot().connections;
        assert_eq!(connections.len(), 1);
        assert!(engine.tracker().close(connections[0].id));
        timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap();
        assert!(engine.tracker().snapshot().connections.is_empty());
    }

    #[tokio::test]
    async fn sniffer_precedence_and_override_destination() {
        for (force_dns_mapping, override_destination, skip, names, expected) in [
            (false, false, false, 0, "sniffed.test"),
            (false, true, false, 0, "sniffed.test"),
            (true, true, false, 1, "mapped.test"),
            (false, true, true, 1, "mapped.test"),
            (true, true, false, 2, "sniffed.test"),
        ] {
            let mut stream = http_sniff_stream("sniffed.test").await;
            let address = stream.local_addr().unwrap();
            let port = address.port();
            let config = Config {
                sniffer: SnifferConfig {
                    enable: true,
                    force_dns_mapping,
                    parse_pure_ip: true,
                    override_destination,
                    protocols: BTreeMap::from([(
                        SnifferProtocol::Http,
                        vec![PortRange::new(port, port).unwrap()],
                    )]),
                    skip_domain: if skip {
                        vec!["+.sniffed.test".into()]
                    } else {
                        vec![]
                    },
                    ..SnifferConfig::default()
                },
                rules: vec![Rule::parse_mihomo("MATCH,DIRECT").unwrap()],
                ..Config::default()
            };
            let state = Engine::new(config).unwrap().current();
            for name in &["mapped.test", "other.test"][..names] {
                state.shared.domain_map.insert(address.ip(), *name, 60);
            }
            let mut meta = ConnectionMeta {
                inbound: "mixed".into(),
                inbound_port: port,
                source: stream.peer_addr().unwrap(),
                client_remote: None,
                process: None,
            };
            let target = Target::parse_authority(&address.to_string()).unwrap();
            let lookup = state.lookup_target(target.clone()).unwrap();
            let sniffed = state
                .sniff_tcp(&lookup, &mut stream, meta.source.ip())
                .await;
            let (flow, _) = state
                .select_flow(lookup, sniffed, &mut meta, Network::Tcp)
                .await
                .unwrap();
            assert_eq!(flow.host.as_deref(), Some(expected));
            if override_destination && expected == "sniffed.test" {
                assert_eq!(flow.target.domain(), Some(expected));
            } else {
                assert_eq!(flow.target, target);
            }
        }
    }

    #[tokio::test]
    async fn per_protocol_override_controls_the_http_dial_target() {
        for (global, http, rewritten) in [(false, Some(true), true), (true, Some(false), false)] {
            let mut stream = http_sniff_stream("sniffed.test").await;
            let address = stream.local_addr().unwrap();
            let port = address.port();
            let config = Config {
                sniffer: SnifferConfig {
                    enable: true,
                    parse_pure_ip: true,
                    override_destination: global,
                    protocol_overrides: http
                        .map(|value| BTreeMap::from([(SnifferProtocol::Http, value)]))
                        .unwrap_or_default(),
                    protocols: BTreeMap::from([(
                        SnifferProtocol::Http,
                        vec![PortRange::new(port, port).unwrap()],
                    )]),
                    ..SnifferConfig::default()
                },
                rules: vec![Rule::parse_mihomo("MATCH,DIRECT").unwrap()],
                ..Config::default()
            };
            let state = Engine::new(config).unwrap().current();
            let mut meta = ConnectionMeta {
                inbound: "mixed".into(),
                inbound_port: port,
                source: stream.peer_addr().unwrap(),
                client_remote: None,
                process: None,
            };
            let target = Target::parse_authority(&address.to_string()).unwrap();
            let lookup = state.lookup_target(target.clone()).unwrap();
            let sniffed = state
                .sniff_tcp(&lookup, &mut stream, meta.source.ip())
                .await;
            let (flow, _) = state
                .select_flow(lookup, sniffed, &mut meta, Network::Tcp)
                .await
                .unwrap();
            assert_eq!(flow.host.as_deref(), Some("sniffed.test"));
            if rewritten {
                assert_eq!(flow.target.domain(), Some("sniffed.test"));
            } else {
                assert_eq!(flow.target, target);
            }
        }
    }

    #[test]
    fn reports_outbound_health_entries() {
        let engine = engine(GroupKind::UrlTest, &["DIRECT"]);
        engine.health().record("DIRECT", Some(42));
        let entry = engine.health_entry("DIRECT").expect("health entry");
        assert!(entry.alive);
        assert_eq!(entry.delay, Some(42));
        assert_eq!(engine.delay("DIRECT"), Some(42));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod global_tests {
    use super::*;

    fn global_config() -> Config {
        Config {
            mode: Mode::Global,
            rules: vec![Rule::parse_mihomo("MATCH,REJECT").unwrap()],
            ..Config::default()
        }
    }

    fn selector(config: &mut Config, name: &str, members: &[&str]) {
        let members = members.iter().map(|member| (*member).to_owned()).collect();
        config.groups.insert(
            name.into(),
            ProxyGroup::new(name, GroupKind::Select, members),
        );
    }

    async fn selected_route(state: &EngineState, network: Network) -> Route<'_> {
        let target = Target::parse_authority("example.test:443").unwrap();
        let mut meta = ConnectionMeta {
            inbound: Arc::from("mixed"),
            inbound_port: 7890,
            source: "192.0.2.1:1234".parse().unwrap(),
            client_remote: None,
            process: None,
        };
        state
            .select(&target, None, &mut meta, network)
            .await
            .unwrap()
    }

    async fn assert_route(engine: &Engine, expected: &str, groups: &[&str]) {
        let state = engine.current();
        for network in [Network::Tcp, Network::Udp] {
            let route = selected_route(&state, network).await;
            assert_eq!(route.outbound_name, expected);
            assert_eq!(route.groups, groups);
        }
    }

    #[tokio::test]
    async fn flow_routes_capture_each_load_balanced_selection_once() {
        let mut config = Config {
            mode: Mode::Rule,
            rules: vec![Rule::parse_mihomo("MATCH,pool").unwrap()],
            ..Config::default()
        };
        config.groups.insert(
            "Pool".into(),
            ProxyGroup::new(
                "Pool",
                GroupKind::LoadBalance,
                vec!["east".into(), "west".into()],
            ),
        );
        selector(&mut config, "East", &[DIRECT, REJECT]);
        selector(&mut config, "West", &[REJECT]);
        let engine = Engine::new(config).unwrap();
        let state = engine.current();
        let tcp = selected_route(&state, Network::Tcp).await;
        engine.select_group("East", REJECT).unwrap();
        let udp = selected_route(&state, Network::Udp).await;
        assert_eq!(tcp.outbound_name, DIRECT);
        assert_eq!(tcp.groups, ["Pool", "East"]);
        assert_eq!(udp.outbound_name, REJECT);
        assert_eq!(udp.groups, ["Pool", "West"]);
    }

    #[tokio::test]
    async fn implicit_global_preserves_defaults_and_follows_nested_selectors() {
        let mut config = global_config();
        assert_route(&Engine::new(config.clone()).unwrap(), DIRECT, &[GLOBAL]).await;
        config
            .outbounds
            .insert("zulu".into(), ConfigOutbound::Direct);
        config
            .outbounds
            .insert("alpha".into(), ConfigOutbound::Direct);
        assert_route(&Engine::new(config.clone()).unwrap(), "alpha", &[GLOBAL]).await;

        selector(&mut config, "first", &[REJECT]);
        selector(&mut config, "outer", &["inner"]);
        selector(&mut config, "inner", &[DIRECT, "zulu"]);
        let engine = Engine::new(config).unwrap();
        assert!(!engine.config().groups.contains_key(GLOBAL));
        assert_eq!(engine.group_now(GLOBAL).as_deref(), Some("first"));
        assert_route(&engine, REJECT, &[GLOBAL, "first"]).await;
        assert!(engine.select_group(GLOBAL, "global").is_err());
        engine.select_group("global", "OUTER").unwrap();
        assert_route(&engine, DIRECT, &[GLOBAL, "outer", "inner"]).await;
        engine.select_group("inner", "zulu").unwrap();
        assert_route(&engine, "zulu", &[GLOBAL, "outer", "inner"]).await;
        engine.set_mode(Mode::Direct).unwrap();
        assert_route(&engine, DIRECT, &[]).await;
        engine.set_mode(Mode::Rule).unwrap();
        assert_route(&engine, REJECT, &[]).await;
    }

    #[tokio::test]
    async fn implicit_global_preserves_the_full_configured_nesting_limit() {
        let mut config = global_config();
        let mut member = REJECT.to_owned();
        for index in (0..16).rev() {
            let name = format!("group-{index}");
            selector(&mut config, &name, &[&member]);
            member = name;
        }
        let mut unrelated =
            ProxyGroup::new("unrelated-disabled", GroupKind::Select, vec![DIRECT.into()]);
        unrelated.disable_udp = true;
        config.groups.insert("unrelated-disabled".into(), unrelated);
        let engine = Engine::new(config).unwrap();
        let state = engine.current();
        for network in [Network::Tcp, Network::Udp] {
            let route = selected_route(&state, network).await;
            assert_eq!(route.outbound_name, REJECT);
            assert_eq!(route.groups.len(), 17);
            assert_eq!(route.groups[0], GLOBAL);
            assert_eq!(route.groups[16], "group-15");
        }
        assert_eq!(
            state.resolve_route(GLOBAL, 0).map(|route| route.0),
            Some(REJECT)
        );
        engine.health().record(REJECT, Some(37));
        assert_eq!(engine.delay(GLOBAL), Some(37));
    }

    #[tokio::test]
    async fn configured_global_group_or_outbound_takes_precedence_over_first_group() {
        let mut config = global_config();
        selector(&mut config, "A", &[DIRECT]);
        selector(&mut config, "Global", &[REJECT, "A"]);
        let engine = Engine::new(config.clone()).unwrap();
        assert_eq!(engine.proxy_view().groups(), &config.groups);
        assert_route(&engine, REJECT, &["Global"]).await;
        engine.select_group(GLOBAL, "A").unwrap();
        assert_route(&engine, DIRECT, &["Global", "A"]).await;

        config.groups.remove("Global");
        config
            .outbounds
            .insert("gLoBaL".into(), ConfigOutbound::Reject);
        let engine = Engine::new(config).unwrap();
        assert!(engine.proxy_view().find_group(GLOBAL).is_none());
        assert_route(&engine, "gLoBaL", &[]).await;
    }

    #[test]
    fn implicit_global_cannot_close_a_cycle_in_an_incomplete_group_table() {
        let mut config = global_config();
        selector(&mut config, "outer", &["inner"]);
        selector(&mut config, "inner", &["Global"]);
        let engine = Engine::new(config).unwrap();
        assert!(!engine.knows_proxy(GLOBAL));
    }

    #[tokio::test]
    async fn global_selection_survives_reload_and_tracks_provider_membership() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let nodes = dir.path().join("nodes.yaml");
        std::fs::write(
            &path,
            r#"
mode: global
mixed-port: 7890
profile: {store-selected: true}
proxy-providers:
  pool: {type: file, path: nodes.yaml}
proxy-groups:
  - {name: manual, type: select, proxies: [REJECT]}
rules: ['MATCH,DIRECT']
"#,
        )
        .unwrap();
        let original = "proxies: [{name: supplied, type: direct}]\n";
        std::fs::write(&nodes, original).unwrap();
        let prepare = || crate::prepare_config_offline(path.clone(), dir.path().to_owned());
        let store = profile::ProfileStore::new(dir.path());
        let mut prepared = prepare().await.unwrap();
        prepared.loaded.config.inbounds[0].listen.set_port(0);
        let engine = Arc::new(store.build_engine(&prepared).unwrap());
        let mut server = Arc::clone(&engine).start().await.unwrap();
        let initial = engine.proxy_view();
        assert_eq!(
            initial.groups()[GLOBAL].members,
            ["manual", "supplied", DIRECT, REJECT]
        );
        assert_route(&engine, REJECT, &[GLOBAL, "manual"]).await;
        engine.checkpoint_profile().await.unwrap();
        assert!(store.load_selections().unwrap().is_empty());
        engine.select_group(GLOBAL, "SUPPLIED").unwrap();
        assert_route(&engine, "supplied", &[GLOBAL]).await;
        engine.checkpoint_profile().await.unwrap();
        let restored = store.build_engine(&prepare().await.unwrap()).unwrap();
        assert_route(&restored, "supplied", &[GLOBAL]).await;

        server.reload(prepared.loaded.config).unwrap();
        assert_route(&engine, "supplied", &[GLOBAL]).await;
        assert_eq!(engine.proxy_view().groups(), initial.groups());
        for (contents, node) in [
            (
                "proxies: [{name: replacement, type: direct}]\n",
                "replacement",
            ),
            (original, "supplied"),
        ] {
            std::fs::write(&nodes, contents).unwrap();
            engine
                .refresh_provider(ProviderSource::Proxy, "pool")
                .await
                .unwrap();
            let view = engine.proxy_view();
            assert_eq!(view.config().groups, initial.config().groups);
            assert_eq!(
                view.groups()[GLOBAL].members,
                ["manual", node, DIRECT, REJECT]
            );
            assert_eq!(engine.group_now(GLOBAL).as_deref(), Some("manual"));
            assert_route(&engine, REJECT, &[GLOBAL, "manual"]).await;
            engine.checkpoint_profile().await.unwrap();
            assert!(store.load_selections().unwrap().is_empty());
        }
    }
}

#[cfg(all(test, target_os = "android"))]
mod android_tests {
    use xudao_common::net::{ProtectError, android_protector};

    use super::*;

    #[tokio::test]
    async fn embedded_requires_protection_and_preserves_dns_refusal() {
        let mut config = Config::default();
        config.dns.nameservers = vec![DnsServerSpec::parse("udp://127.0.0.1:9#via-direct")];
        config.groups.insert(
            "via-direct".into(),
            ProxyGroup::new("via-direct", GroupKind::Select, vec![DIRECT.into()]),
        );
        let engine = Arc::new(Engine::new(config).expect("engine"));
        assert!(matches!(
            Arc::clone(&engine).start_embedded().await,
            Err(CoreError::Protect(_))
        ));

        let slot = android_protector();
        slot.install(|_: std::os::fd::BorrowedFd<'_>| Err(ProtectError))
            .expect("register protector");
        let server = Arc::clone(&engine).start_embedded().await.expect("start");
        let result = engine
            .current()
            .dialer
            .resolve_direct_addresses("embedded-protection.invalid", 443)
            .await;
        server.shutdown();
        slot.revoke();
        assert!(matches!(result, Err(ProxyError::Protect(_))));
    }
}
