use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use ipnet::IpNet;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::{timeout, timeout_at};
use tokio_rustls::TlsConnector;
use xudao_common::net::{
    IpFamily, OutboundSockets, is_tls_handshake_eof, is_transient_connection_error,
};
use xudao_rules::{DomainMatcher, IpMatcher};

use crate::cache::{CacheAlgorithm, CacheKey, ResponseCache, bound_response_ttls};
use crate::doh3;
use crate::domain_map::DomainMap;
use crate::doq;
use crate::doq_relay::Relay;
use crate::error::DnsError;
use crate::fake_ip::{DEFAULT_FAKE_IP_RANGE, FakeIpFilterMode, FakeIpPools, FakeIpSnapshot};
use crate::hosts::{HostMatch, HostsTable, ResolverHosts};
use crate::policy::{DomainSet, PolicySet};
use crate::upstream::{Nameserver, NameserverKind, NameserverSet, scan_fragment};

mod answers;
#[cfg(target_os = "linux")]
mod evidence;
mod proxy_cache;

use proxy_cache::{Begin, ProxyCache, ProxyCacheKey, cacheable_ttl};

const HOSTS_TTL: u32 = 10;
const BOOTSTRAP_CACHE_CAPACITY: usize = 256;
const BOOTSTRAP_DEFAULT_TTL: u32 = 300;
const BOOTSTRAP_MIN_TTL: u32 = 30;
const BOOTSTRAP_MAX_TTL: u32 = 3600;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
/// Maximum DNS datagram message size.
pub const MAX_DNS_DATAGRAM_BYTES: usize = u16::MAX as usize;
const MAX_DOH_BODY_BYTES: usize = 64 * 1024;
const MAX_TRAILER_LINES: usize = 64;
const MAX_CONCURRENT_PROXIED_QUIC: usize = 64;
const QUIC_CLOSE_GRACE: Duration = Duration::from_millis(100);

static NEXT_ID: AtomicU16 = AtomicU16::new(1);

/// An async byte stream returned by [`DnsDialer`].
pub trait DnsStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> DnsStream for T {}

pub type BoxedIo = Box<dyn DnsStream>;

/// A datagram session for one DNS upstream. Each call sends or receives one
/// complete datagram of at most [`MAX_DNS_DATAGRAM_BYTES`] bytes. For DoQ, the
/// datagrams contain QUIC packets and a pending `recv` may be cancelled to send
/// a datagram. Implementations must preserve datagram framing across cancellation.
#[async_trait]
pub trait DnsDatagramSession: Send {
    async fn send(&mut self, message: &[u8]) -> Result<(), DnsError>;
    async fn recv(&mut self) -> Result<Vec<u8>, DnsError>;

    /// The selected outbound for retrying a truncated UDP response over TCP
    /// or opening a DoQ connection to another bootstrap address. Returning
    /// `None` keeps the original selector for TCP and disables DoQ address
    /// retries, since another dial could select a different group member.
    fn tcp_proxy(&self) -> Option<&str> {
        None
    }

    /// The locally bootstrapped upstream IP to reuse on a TCP retry.
    /// `None` keeps the configured host.
    fn tcp_peer_ip(&self) -> Option<IpAddr> {
        None
    }
}

/// Opens a byte stream or datagram session to a DNS upstream.
#[async_trait]
pub trait DnsDialer: Send + Sync {
    /// Opt in for a route only if its streams, datagrams and retries all enforce
    /// socket protection and propagate refusal as `DnsError::Protect`.
    fn supports_socket_protection(&self, _proxy: &str) -> bool {
        false
    }

    /// Resolve a selector, or route the upstream endpoint when untagged. Return
    /// the canonical leaf name (including `DIRECT` for aliases), never a group.
    /// Reject unknown or rejected routes without dialing or resolving the host.
    fn select_upstream(
        &self,
        _selector: Option<&str>,
        _host: &str,
        _port: u16,
        _udp: bool,
    ) -> Result<String, DnsError> {
        Err(DnsError::Unsupported(
            "DNS upstream route selection is unavailable".into(),
        ))
    }

    async fn dial(&self, proxy: Option<&str>, host: &str, port: u16) -> Result<BoxedIo, DnsError>;

    async fn dial_udp(
        &self,
        proxy: &str,
        host: &str,
        port: u16,
    ) -> Result<Box<dyn DnsDatagramSession>, DnsError> {
        Err(DnsError::Unsupported(format!(
            "DNS dialer does not support UDP to `{host}:{port}` via `{proxy}`"
        )))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsMode {
    #[default]
    Normal,
    FakeIp,
}

pub struct ResolverOptions {
    pub mode: DnsMode,
    /// Require a non-DIRECT leaf for all client and target DNS exchanges.
    pub strict: bool,
    /// Route untagged regular upstreams by their endpoint, not the question name.
    pub respect_rules: bool,
    pub nameservers: Vec<String>,
    pub fallback: Vec<String>,
    /// Delay the fallback request until the primary answer is unusable.
    pub fallback_lazy_query: bool,
    /// Mihomo `fallback-filter` rules that select which primary answers are
    /// replaced by the `fallback` set.
    pub fallback_filter: Option<FallbackFilterOptions>,
    pub default_nameservers: Vec<String>,
    pub proxy_server_nameservers: Vec<String>,
    pub direct_nameservers: Vec<String>,
    /// Apply `nameserver-policy` to direct-name resolution as well.
    pub direct_nameserver_follow_policy: bool,
    /// Prefer HTTP/3 for `https://` DoH upstreams and fall back to HTTP/1.1.
    pub prefer_h3: bool,
    /// Query AAAA records when resolving hostnames.
    pub ipv6: bool,
    /// Ordered `nameserver-policy` rules; the first matching rule wins.
    pub nameserver_policy: Vec<(String, Vec<String>)>,
    /// Compiled geosite matchers keyed by the lowercase `code` (without the
    /// `geosite:` prefix).
    pub geosites: HashMap<String, Arc<DomainMatcher>>,
    /// Compiled provider matchers keyed by exact `rule-set:` name.
    pub rule_sets: HashMap<String, Arc<DomainMatcher>>,
    pub fake_ip_range: Option<IpNet>,
    /// An explicitly empty IPv4 range opts into IPv6-only synthesis.
    pub fake_ip_disable_v4: bool,
    /// Optional synthetic IPv6 network. Omission retains IPv4-only behavior.
    pub fake_ip_range6: Option<IpNet>,
    /// Mihomo profiles require a usable assigned IPv6 address at build time.
    pub fake_ip_check_ipv6: bool,
    pub fake_ip_filter_mode: FakeIpFilterMode,
    pub fake_ip_filter: Vec<String>,
    /// TTL for synthesized A and AAAA answers, clamped to 1..=60 seconds.
    pub fake_ip_answer_ttl: u32,
    /// Lifetime of a domain -> fake IP mapping, clamped to 1..=86400 seconds.
    pub fake_ip_mapping_ttl: u64,
    pub max_fake_ip_entries: usize,
    pub cache_size: usize,
    /// Eviction policy for the DNS answer cache.
    pub cache_algorithm: CacheAlgorithm,
    /// Static answers from the configured `hosts` map, consulted only when
    /// `use_hosts` is enabled.
    pub hosts: Vec<(String, Vec<IpAddr>)>,
    /// Hosts patterns that alias a domain, consulted only with `use_hosts`.
    pub host_aliases: Vec<(String, String)>,
    pub use_hosts: bool,
    pub use_system_hosts: bool,
    pub hosts_file: Option<PathBuf>,
    /// Overrides the path read for `use-system-hosts`; defaults to /etc/hosts.
    pub system_hosts_file: Option<PathBuf>,
    /// Overrides the path read for `system` resolvers; defaults to
    /// /etc/resolv.conf.
    pub resolv_conf: Option<PathBuf>,
    /// Local listener address excluded from `system` resolvers.
    pub listen: Option<SocketAddr>,
    pub mark: Option<u32>,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    /// Custom TLS roots; when unset the Mozilla root store is used.
    pub tls_config: Option<Arc<ClientConfig>>,
    pub dialer: Option<Arc<dyn DnsDialer>>,
    pub domain_map: Arc<DomainMap>,
}

impl ResolverOptions {
    pub fn new<I, S>(nameservers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            nameservers: nameservers.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }
}

/// mihomo `dns.fallback-filter` in resolver form.
///
/// The frontends validate the section; this type only carries the compiled
/// inputs. `geoip` holds the compiled country matcher, so `None` means the
/// database or code was unavailable and country matching is skipped.
#[derive(Debug, Clone, Default)]
pub struct FallbackFilterOptions {
    /// Exact, `+.suffix` and `*.suffix` domains answered by `fallback` only.
    pub domain: Vec<String>,
    /// GeoSite codes resolved through [`ResolverOptions::geosites`].
    pub geosite: Vec<String>,
    /// Address ranges that mark a primary answer as polluted.
    pub ipcidr: Vec<IpNet>,
    /// Country matcher; an address outside it marks the answer as polluted.
    pub geoip: Option<Arc<IpMatcher>>,
}

impl Default for ResolverOptions {
    fn default() -> Self {
        Self {
            mode: DnsMode::Normal,
            strict: false,
            respect_rules: false,
            nameservers: Vec::new(),
            fallback: Vec::new(),
            fallback_lazy_query: true,
            fallback_filter: None,
            default_nameservers: Vec::new(),
            proxy_server_nameservers: Vec::new(),
            direct_nameservers: Vec::new(),
            direct_nameserver_follow_policy: false,
            prefer_h3: false,
            ipv6: true,
            nameserver_policy: Vec::new(),
            geosites: HashMap::new(),
            rule_sets: HashMap::new(),
            fake_ip_range: None,
            fake_ip_disable_v4: false,
            fake_ip_range6: None,
            fake_ip_check_ipv6: false,
            fake_ip_filter_mode: FakeIpFilterMode::Blacklist,
            fake_ip_filter: Vec::new(),
            fake_ip_answer_ttl: 1,
            fake_ip_mapping_ttl: 3600,
            max_fake_ip_entries: 65_536,
            cache_size: 8192,
            cache_algorithm: CacheAlgorithm::default(),
            hosts: Vec::new(),
            host_aliases: Vec::new(),
            use_hosts: false,
            use_system_hosts: false,
            hosts_file: None,
            system_hosts_file: None,
            resolv_conf: None,
            listen: None,
            mark: None,
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(5),
            tls_config: None,
            dialer: None,
            domain_map: Arc::new(DomainMap::new()),
        }
    }
}

/// Alias matching the work-package API spelling.
pub type Options = ResolverOptions;

struct FakeIpState {
    ranges: [Option<IpNet>; 2],
    range6_configured: bool,
    missing_interface: bool,
    capture_pending: AtomicBool,
    filter: DomainSet,
    filter_mode: FakeIpFilterMode,
    answer_ttl: u32,
}

struct FakeIpStorage {
    pools: Mutex<FakeIpPools>,
    // Published once at restoration or handoff. Ordinary destinations never
    // need the allocator lock to check retired address space.
    retired: OnceLock<Vec<(IpNet, Instant)>>,
}

fn fake_ipv6_available(options: &ResolverOptions) -> bool {
    if options.fake_ip_range6.is_none() {
        return false;
    }
    #[cfg(target_os = "linux")]
    if options.fake_ip_check_ipv6 {
        // Check the daemon's network namespace once per generation. A ULA on
        // loopback qualifies, but ::1 and link-local addresses alone do not.
        return nix::ifaddrs::getifaddrs().is_ok_and(|mut interfaces| {
            interfaces.any(|entry| {
                let Some(address) = entry.address else {
                    return false;
                };
                address.as_sockaddr_in6().is_some_and(|socket| {
                    let ip = socket.ip();
                    !ip.is_unspecified()
                        && !ip.is_loopback()
                        && !ip.is_unicast_link_local()
                        && !ip.is_multicast()
                        && ip.to_ipv4_mapped().is_none()
                })
            })
        });
    }
    true
}

#[derive(Debug, Default)]
struct SystemResolvers {
    servers: Vec<Nameserver>,
    source: String,
}

/// Compiled `dns.fallback-filter` matching state.
struct FallbackFilterState {
    /// Domains that must be answered by the fallback set only.
    domain: DomainSet,
    /// Ranges that mark a primary answer as polluted.
    ipcidr: Vec<IpNet>,
    /// Country matcher; an address outside it is polluted.
    geoip: Option<Arc<IpMatcher>>,
}

impl FallbackFilterState {
    fn build(
        options: FallbackFilterOptions,
        geosites: &HashMap<String, Arc<DomainMatcher>>,
        warnings: &mut Vec<String>,
    ) -> Result<Self, DnsError> {
        let mut filter = DomainSet::builder();
        for pattern in options.domain {
            filter.add_pattern(pattern);
        }
        for code in options.geosite {
            let code = code.trim().to_ascii_lowercase();
            // `DomainSet` resolves compiled codes through their `geosite:`
            // pattern, so record both; an unavailable code is reported by the
            // shared builder warning.
            if let Some(matcher) = geosites.get(&code) {
                filter.define_geosite(code.clone(), Arc::clone(matcher));
            }
            filter.add_pattern(format!("geosite:{code}"));
        }
        let domain = filter.build()?;
        warnings.extend(domain.warnings().iter().cloned());
        Ok(Self {
            domain,
            ipcidr: options.ipcidr,
            geoip: options.geoip,
        })
    }

    /// Whether the filter sends this name to the fallback set only.
    fn matches_domain(&self, name: &str) -> bool {
        !self.domain.is_empty() && self.domain.matches(name)
    }

    /// Whether any address is polluted. A missing answer is handled separately.
    ///
    /// The country check exempts private, loopback, link-local, multicast and
    /// unspecified addresses, as the reference does, so a local answer from a
    /// `nameserver-policy` or LAN resolver is never mistaken for a foreign one.
    /// An explicit `ipcidr` entry still marks those addresses.
    fn polluted(&self, addresses: &[IpAddr]) -> bool {
        addresses.iter().any(|address| {
            self.ipcidr.iter().any(|network| network.contains(address))
                || self.geoip.as_ref().is_some_and(|matcher| {
                    !is_local_answer(*address) && !matcher.contains(*address)
                })
        })
    }
}

/// One expanded endpoint. A pinned proxy is already a leaf, not a selector
/// that the transport may expand again on an address or protocol retry.
struct UpstreamRoute {
    server: Nameserver,
    pinned: bool,
}

/// How one query_set call may route its upstreams.
#[derive(Clone, Copy, PartialEq, Eq)]
enum QueryScope {
    /// Ordinary client and target resolution.
    Normal,
    /// Direct-only proxy server and bootstrap resolution.
    Bootstrap,
    /// Application target resolution that must not create local DNS traffic.
    Protected,
}

impl QueryScope {
    fn direct_only(self) -> bool {
        self == Self::Bootstrap
    }

    fn protected(self) -> bool {
        self == Self::Protected
    }
}

/// Keep the original wire presentation for forwarding. Only locally built
/// or rewritten responses need encoding. Address lookups also retain the
/// selected records so callers never have to extract them a second time.
struct QueryAnswer {
    wire: Option<Vec<u8>>,
    message: Message,
    addresses: Vec<IpAddr>,
}

impl QueryAnswer {
    fn local(message: Message) -> Self {
        Self {
            wire: None,
            message,
            addresses: Vec::new(),
        }
    }

    fn hosts(mut message: Message) -> Self {
        // A local hosts record is authoritative. An upstream AD bit cannot
        // authenticate an alias we inserted in front of its answer.
        message.metadata.authoritative = true;
        message.metadata.authentic_data = false;
        Self::local(message)
    }

    fn into_wire(self) -> Result<Vec<u8>, DnsError> {
        match self.wire {
            Some(bytes) => Ok(bytes),
            None => encode_message(self.message),
        }
    }
}

impl UpstreamRoute {
    fn check_session(&self, session: &dyn DnsDatagramSession) -> Result<(), DnsError> {
        if self.pinned
            && let Some(actual) = session.tcp_proxy()
            && Some(actual) != self.server.proxy.as_deref()
        {
            return Err(DnsError::Policy(
                "datagram session changed the pinned route",
            ));
        }
        Ok(())
    }
}

#[derive(Default)]
struct BootstrapCache {
    entries: HashMap<String, BootstrapEntry>,
}

struct BootstrapEntry {
    addresses: Vec<IpAddr>,
    expires: Instant,
}

pub struct Resolver {
    mode: DnsMode,
    strict: bool,
    respect_rules: bool,
    normal: Arc<NameserverSet>,
    /// Whether `normal` came from an explicit `nameservers` list rather than
    /// an implicit default or public fallback. Protected target lookups must
    /// not use implicit upstreams.
    normal_explicit: bool,
    fallback: Option<Arc<NameserverSet>>,
    fallback_lazy_query: bool,
    fallback_filter: Option<FallbackFilterState>,
    proxy_resolution_sets: Vec<Arc<NameserverSet>>,
    direct: Option<Arc<NameserverSet>>,
    direct_follow_policy: bool,
    /// Prefer HTTP/3 for `https://` DoH upstreams.
    prefer_h3: bool,
    ipv6: bool,
    policy: PolicySet,
    terminal_policy: bool,
    fake: Option<FakeIpState>,
    // A generation without active pools still carries pending reuse deadlines.
    fake_pools: Arc<FakeIpStorage>,
    cache: ResponseCache,
    proxy_cache: ProxyCache,
    domain_map: Arc<DomainMap>,
    hosts: ResolverHosts,
    system: SystemResolvers,
    bootstrap: Arc<NameserverSet>,
    bootstrap_cache: Mutex<BootstrapCache>,
    sockets: OutboundSockets,
    mark: Option<u32>,
    connect_timeout: Duration,
    read_timeout: Duration,
    tls_dot: Arc<ClientConfig>,
    tls_doh: Arc<ClientConfig>,
    quic_doq: Result<quinn::ClientConfig, quinn::crypto::rustls::NoInitialCipherSuite>,
    quic_doh3: Result<quinn::ClientConfig, quinn::crypto::rustls::NoInitialCipherSuite>,
    proxied_quic_slots: Arc<Semaphore>,
    dialer: Option<Arc<dyn DnsDialer>>,
    warnings: Vec<String>,
}

impl Resolver {
    pub fn new(options: ResolverOptions) -> Result<Self, DnsError> {
        Self::new_with_fake_ip_from(options, None)
    }

    /// Build fresh DNS policy and transports. For a provider-only update, share
    /// the previous allocator when its range, capacity, and lifetimes match.
    /// DNS queries and flushes can still modify it while the update is staged.
    pub fn new_with_fake_ip_from(
        options: ResolverOptions,
        previous: Option<&Resolver>,
    ) -> Result<Self, DnsError> {
        let mut warnings = Vec::new();

        let nameservers =
            build_nameserver_set(&options.nameservers, options.respect_rules, &mut warnings)?;
        let default_set = build_nameserver_set(&options.default_nameservers, false, &mut warnings)?;
        let proxy_servers =
            build_nameserver_set(&options.proxy_server_nameservers, false, &mut warnings)?;
        // These lists must yield a real address, so a local response code would
        // silently fall through to regular or public DNS. Reject it at load.
        for (label, set) in [
            ("default-nameserver", &default_set),
            ("proxy-server-nameserver", &proxy_servers),
        ] {
            if let Some(set) = set
                && set
                    .servers()
                    .iter()
                    .any(|server| matches!(server.kind, NameserverKind::Rcode(_)))
            {
                return Err(DnsError::Config(format!(
                    "DNS server rcode:// is not valid for {label}; a real address is required"
                )));
            }
        }
        let fallback =
            build_nameserver_set(&options.fallback, options.respect_rules, &mut warnings)?;
        let direct = build_nameserver_set(
            &options.direct_nameservers,
            options.respect_rules,
            &mut warnings,
        )?;

        // Infrastructure sets must not become regular candidates (or vice versa)
        // just because a strict configuration left one side empty.
        let normal_explicit = nameservers.is_some();
        let normal = if options.strict {
            nameservers.unwrap_or_else(|| NameserverSet::new(Vec::new()))
        } else {
            nameservers
                .or_else(|| default_set.clone())
                .unwrap_or_else(public_nameserver_set)
        };
        let proxy_resolution_sets = build_proxy_resolution_sets(
            proxy_servers.as_ref(),
            default_set.as_ref(),
            (!options.strict).then_some(&normal),
        );
        let system = load_system_resolvers(&options, &mut warnings);
        let bootstrap = build_bootstrap(
            default_set.as_ref(),
            proxy_servers.as_ref(),
            options.strict,
            &system,
        );

        let policy = build_policy(&options, &mut warnings)?;
        let fallback_filter = options
            .fallback_filter
            .clone()
            .or_else(|| (!options.fallback_lazy_query).then(FallbackFilterOptions::default))
            .filter(|_| fallback.is_some())
            .map(|filter| FallbackFilterState::build(filter, &options.geosites, &mut warnings))
            .transpose()?;

        let hosts = load_hosts(&options, &mut warnings)?;

        let mut pools = FakeIpPools::default();
        let fake = match options.mode {
            DnsMode::Normal => None,
            DnsMode::FakeIp => {
                let range = match options.fake_ip_range {
                    _ if options.fake_ip_disable_v4 => None,
                    Some(range) => Some(range),
                    None => Some(DEFAULT_FAKE_IP_RANGE.parse::<IpNet>().map_err(|error| {
                        DnsError::Config(format!(
                            "invalid built-in fake-IP range `{DEFAULT_FAKE_IP_RANGE}`: {error}"
                        ))
                    })?),
                };
                let answer_ttl = options.fake_ip_answer_ttl.clamp(1, 60);
                let ipv6_available = fake_ipv6_available(&options);
                if range.is_none() && !options.ipv6 && !options.fake_ip_check_ipv6 {
                    return Err(DnsError::Config(
                        "IPv6-only fake-IP requires dns.ipv6".into(),
                    ));
                }
                pools = FakeIpPools::new(
                    range,
                    options.fake_ip_range6,
                    options.ipv6 && ipv6_available,
                    options.max_fake_ip_entries,
                    options.fake_ip_mapping_ttl,
                    Duration::from_secs(answer_ttl.into()),
                )?;
                let mut filter = DomainSet::builder();
                for (name, matcher) in &options.rule_sets {
                    filter.define_rule_set(name, Arc::clone(matcher));
                }
                for pattern in &options.fake_ip_filter {
                    filter.add_pattern(pattern.clone());
                    if let Some(code) = pattern.trim().strip_prefix("geosite:") {
                        let code = code.trim().to_ascii_lowercase();
                        if let Some(matcher) = options.geosites.get(&code) {
                            filter.define_geosite(code, Arc::clone(matcher));
                        }
                    }
                }
                let filter = filter.build()?;
                warnings.extend(filter.warnings().iter().cloned());
                Some(FakeIpState {
                    ranges: pools.ranges(),
                    range6_configured: options.fake_ip_range6.is_some(),
                    missing_interface: range.is_none() && !ipv6_available,
                    capture_pending: AtomicBool::new(false),
                    filter,
                    filter_mode: options.fake_ip_filter_mode,
                    answer_ttl,
                })
            }
        };

        let fake_pools = match previous {
            Some(old) if old.lock_allocator()?.same_settings(&pools) => Arc::clone(&old.fake_pools),
            _ => Arc::new(FakeIpStorage {
                pools: Mutex::new(pools),
                retired: OnceLock::new(),
            }),
        };
        let base_tls = options.tls_config.unwrap_or_else(default_tls_config);
        let tls_dot = with_alpn(&base_tls, b"dot");
        let tls_doh = with_alpn(&base_tls, b"http/1.1");
        let quic_doq = doq::client_config(with_alpn(&base_tls, b"doq"));
        let quic_doh3 = doh3::client_config(with_alpn(&base_tls, b"h3"));

        for warning in &warnings {
            tracing::warn!(target: "xudao_dns", "{warning}");
        }

        Ok(Self {
            mode: options.mode,
            strict: options.strict,
            respect_rules: options.respect_rules,
            normal,
            normal_explicit,
            fallback,
            fallback_lazy_query: options.fallback_lazy_query,
            fallback_filter,
            proxy_resolution_sets,
            direct,
            direct_follow_policy: options.direct_nameserver_follow_policy,
            prefer_h3: options.prefer_h3,
            ipv6: options.ipv6,
            policy,
            terminal_policy: false,
            fake,
            fake_pools,
            cache: ResponseCache::new(options.cache_size, options.cache_algorithm),
            proxy_cache: ProxyCache::new(options.cache_size),
            domain_map: options.domain_map,
            hosts,
            system,
            bootstrap,
            bootstrap_cache: Mutex::new(BootstrapCache::default()),
            sockets: OutboundSockets::default(),
            mark: options.mark,
            connect_timeout: options.connect_timeout,
            read_timeout: options.read_timeout,
            tls_dot,
            tls_doh,
            quic_doq,
            quic_doh3,
            proxied_quic_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_PROXIED_QUIC)),
            dialer: options.dialer,
            warnings,
        })
    }

    /// Limit a matched mihomo policy to its own upstreams, independently of
    /// fallback scheduling. Standalone resolvers keep their ordered defaults.
    pub fn with_terminal_nameserver_policy(mut self, enabled: bool) -> Self {
        self.terminal_policy = enabled;
        self
    }

    /// Apply the embedder's socket policy before publishing this resolver.
    pub fn with_socket_policy(mut self, sockets: OutboundSockets) -> Self {
        self.sockets = sockets;
        self
    }

    /// Whether client and target queries must use a proxied DNS route.
    pub fn strict(&self) -> bool {
        self.strict
    }

    pub(crate) fn policy_enabled(&self) -> bool {
        self.strict || self.respect_rules
    }

    /// Recheck only a refused listener request. Address questions follow the
    /// hosts alias used for upstream selection, while other types keep QNAME.
    pub(crate) fn matches_terminal_policy(&self, request: &[u8]) -> bool {
        if !self.terminal_policy {
            return false;
        }
        let Ok(message) = Message::from_vec(request) else {
            return false;
        };
        let [question] = message.queries.as_slice() else {
            return false;
        };
        let name = normalize_name(question.name());
        let target = if answers::address_question(&message).is_some() {
            self.host_lookup(&name).0
        } else {
            &name
        };
        self.policy.match_domain(target).is_some()
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub fn domain_map(&self) -> &Arc<DomainMap> {
        &self.domain_map
    }

    /// Resolve a DNS wire request. Synthesizes fake-IP/hosts answers when
    /// applicable and otherwise forwards to the selected upstreams.
    pub async fn query(&self, request: &[u8]) -> Result<Vec<u8>, DnsError> {
        let message =
            Message::from_vec(request).map_err(|error| DnsError::Invalid(error.to_string()))?;
        if message.metadata.message_type != MessageType::Query {
            return Err(DnsError::Invalid("DNS request is not a query".to_string()));
        }
        if message.queries.is_empty() {
            return Err(DnsError::Invalid("DNS request has no query".to_string()));
        }

        self.resolve_wire(&message, request, true)
            .await?
            .into_wire()
    }

    /// Exchange one real DNS question through the active nameserver policy and cache.
    pub async fn exchange(&self, name: Name, qtype: RecordType) -> Result<Message, DnsError> {
        let domain = normalize_name(&name);
        let request = recursive_query(name, qtype);
        let bytes = encode_message_ref(&request)?;
        let response = self
            .resolve_upstream(&request, &bytes, &domain, None)
            .await?;
        Ok(response.message)
    }

    /// Clear ordinary answers for all nameserver sets sharing this resolver.
    pub fn flush_cache(&self) -> Result<(), DnsError> {
        let result = self.cache.clear();
        self.proxy_cache.clear();
        result
    }

    /// Resolve real addresses, never synthesizing a fake IP.
    pub async fn resolve(&self, domain: &str, qtype: RecordType) -> Result<Vec<IpAddr>, DnsError> {
        if !matches!(qtype, RecordType::A | RecordType::AAAA) {
            return Err(DnsError::Unsupported(format!(
                "resolve() only supports A and AAAA queries, got {qtype}"
            )));
        }
        let request = build_query(domain, qtype)?;
        let bytes = encode_message_ref(&request)?;
        let response = self.resolve_wire(&request, &bytes, false).await?;
        if response.message.metadata.response_code != ResponseCode::NoError {
            return Ok(Vec::new());
        }
        answers::terminal_addresses(&response.message, None)
    }

    /// Resolve a proxy server host. This is always direct, never uses fake-IP,
    /// tries proxy-server-nameservers then default-nameservers. Only non-strict
    /// configurations can fall back to the regular nameservers.
    pub async fn resolve_proxy_server(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        let host = host.trim();
        let host = host
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(vec![address]);
        }

        let (target, addresses) = self.host_lookup(host);
        if self.strict && addresses.is_empty() && self.proxy_resolution_sets.is_empty() {
            self.trace_path(None, "proxy-bootstrap", "missing");
            return Err(DnsError::Policy("no explicit proxy server bootstrap"));
        }
        if !addresses.is_empty() {
            self.trace_path(None, "proxy-bootstrap", "hosts");
        }
        self.resolve_from_sets(
            host,
            target,
            addresses,
            &self.proxy_resolution_sets,
            QueryScope::Bootstrap,
            self.query_types(),
        )
        .await
    }

    /// Resolve a direct target hostname. Strict mode always uses the same
    /// policy as proxied targets, ignoring `direct-nameserver`.
    pub async fn resolve_direct(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        self.resolve_direct_family(host, None).await
    }

    /// Resolve one family independently through the DIRECT policy. An unspecified
    /// family keeps the ordinary A-then-AAAA lookup order.
    pub async fn resolve_direct_family(
        &self,
        host: &str,
        family: Option<IpFamily>,
    ) -> Result<Vec<IpAddr>, DnsError> {
        self.resolve_target(host, family, self.direct.as_ref())
            .await
    }

    /// Resolve a proxied datagram destination with the normal target policy.
    pub async fn resolve_proxy_target(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        self.resolve_target(host, None, None).await
    }

    /// Resolve one real wire address for an application target without
    /// creating new direct or system DNS traffic.
    ///
    /// Strict configurations use the ordinary strict target policy and fail
    /// closed on an exchange error. Outside strict mode only an explicitly
    /// proxied primary set is eligible: the matching `nameserver-policy` set,
    /// or the explicit `nameservers` list when no policy matches. Any
    /// ineligible primary, missing usable route, or failed optional exchange
    /// returns `Ok(None)` so the caller keeps the original name. Socket policy
    /// failures are always propagated.
    pub async fn resolve_protected_proxy_target(
        &self,
        host: &str,
    ) -> Result<Option<IpAddr>, DnsError> {
        let host = host.trim();
        let host = host
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(host)
            .trim_end_matches('.');
        if host.is_empty() {
            return self.protected_answer(host, None);
        }
        if let Ok(address) = host.parse::<IpAddr>() {
            return self.protected_answer(host, self.protected_first(&[address]));
        }

        let (target, addresses) = self.host_lookup(host);
        if !addresses.is_empty() {
            return self.protected_answer(host, self.protected_first(addresses));
        }

        let candidates = if self.strict {
            // Ordinary strict candidates: a matching policy is terminal and
            // proxied fallback entries stay eligible.
            self.candidate_sets(target, None, true)
        } else {
            let set = match self.policy.match_domain(target) {
                // A matching policy is terminal even when none of its servers
                // is safe for a protected lookup.
                Some(set) => set,
                None if self.fallback_only(target) => return Ok(None),
                None if self.normal_explicit => Arc::clone(&self.normal),
                None => return Ok(None),
            };
            if !self.protected_set_eligible(&set) {
                return Ok(None);
            }
            vec![set]
        };
        let result = self
            .resolve_from_sets(
                host,
                target,
                &[],
                &candidates,
                QueryScope::Protected,
                self.query_types(),
            )
            .await;
        match result {
            Ok(addresses) => self.protected_answer(host, self.protected_first(&addresses)),
            Err(error) if error.is_socket_policy_error() => Err(error),
            Err(error) if self.strict => Err(error),
            Err(_) => Ok(None),
        }
    }

    async fn resolve_target(
        &self,
        host: &str,
        family: Option<IpFamily>,
        direct: Option<&Arc<NameserverSet>>,
    ) -> Result<Vec<IpAddr>, DnsError> {
        let qtypes: &[RecordType] = match family {
            Some(IpFamily::V4) => &[RecordType::A],
            Some(IpFamily::V6) if self.ipv6 => &[RecordType::AAAA],
            Some(IpFamily::V6) => return Ok(Vec::new()),
            None => self.query_types(),
        };
        let host = host.trim();
        let host = host
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(if family.is_none_or(|family| family.matches(address)) {
                vec![address]
            } else {
                Vec::new()
            });
        }

        let (target, addresses) = self.host_lookup(host);
        let candidates = self.candidate_sets(target, direct, true);
        self.resolve_from_sets(
            host,
            target,
            addresses,
            &candidates,
            QueryScope::Normal,
            qtypes,
        )
        .await
    }

    /// First usable address in A-then-enabled-AAAA order.
    fn protected_first(&self, addresses: &[IpAddr]) -> Option<IpAddr> {
        for qtype in self.query_types() {
            for address in addresses {
                let address = address.to_canonical();
                let matches = matches!(
                    (qtype, address),
                    (RecordType::A, IpAddr::V4(_)) | (RecordType::AAAA, IpAddr::V6(_))
                );
                if matches && let Some(address) = self.protected_target_address(address) {
                    return Some(address);
                }
            }
        }
        None
    }

    fn protected_answer(
        &self,
        host: &str,
        address: Option<IpAddr>,
    ) -> Result<Option<IpAddr>, DnsError> {
        match address {
            Some(address) => Ok(Some(address)),
            // Strict must never fall back to the legacy domain name.
            None if self.strict => Err(DnsError::NoAddresses(host.to_owned())),
            None => Ok(None),
        }
    }

    /// Whether every server in the primary set is explicitly pinned to a
    /// non-DIRECT proxy and cannot require a local bootstrap query.
    fn protected_set_eligible(&self, set: &NameserverSet) -> bool {
        !set.is_empty()
            && set.servers().iter().all(|server| {
                server.effective_proxy().is_some()
                    && !server.explicit_rules()
                    && match &server.kind {
                        // `UdpHost` can bootstrap its endpoint for some proxy
                        // dialers; DoQ bootstraps a hostname unconditionally.
                        NameserverKind::System
                        | NameserverKind::Rcode(_)
                        | NameserverKind::UdpHost { .. } => false,
                        NameserverKind::Quic { host, .. } => {
                            host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok()
                        }
                        // HTTP/3 DoH resolves its peer locally like DoQ, so it
                        // is only safe without a local bootstrap query when the
                        // configured host is already an address literal. A
                        // plain DoH hostname can instead be resolved by the
                        // selected outbound through the ordinary TLS path.
                        NameserverKind::Https { host, h3, .. } if *h3 || self.prefer_h3 => {
                            host.parse::<IpAddr>().is_ok()
                        }
                        _ => true,
                    }
            })
    }

    /// Canonicalize and validate one address for a protected wire target.
    ///
    /// This is a denylist, not a general global-unicast guarantee: it rejects
    /// fake-pool addresses (including IPv4-mapped ones), loopback, unspecified,
    /// 0.0.0.0/8, shared 100.64.0.0/10, link-local, broadcast, multicast,
    /// private and ULA addresses.
    fn protected_target_address(&self, address: IpAddr) -> Option<IpAddr> {
        let address = address.to_canonical();
        if self.is_fake_ip(address) {
            return None;
        }
        let real = match address {
            IpAddr::V4(address) => {
                let octets = address.octets();
                !(address.is_loopback()
                    || address.is_unspecified()
                    || octets[0] == 0
                    || (octets[0] == 100 && (octets[1] & 0xc0) == 0x40)
                    || address.is_link_local()
                    || address.is_broadcast()
                    || address.is_multicast()
                    || address.is_private())
            }
            IpAddr::V6(address) => {
                !(address.is_loopback()
                    || address.is_unspecified()
                    || address.is_unicast_link_local()
                    || address.is_multicast()
                    || address.is_unique_local())
            }
        };
        real.then_some(address)
    }

    fn candidate_sets(
        &self,
        name: &str,
        direct: Option<&Arc<NameserverSet>>,
        address_question: bool,
    ) -> Vec<Arc<NameserverSet>> {
        let direct = direct.filter(|_| !self.strict);
        let mut candidates = Vec::new();
        let policy = (direct.is_none() || self.direct_follow_policy)
            .then(|| self.policy.match_domain(name))
            .flatten();
        if let Some(set) = policy {
            self.trace_path(Some(set.id()), "policy", "matched");
            candidates.push(set);
            if self.strict || self.terminal_policy || self.fallback_filter.is_some() {
                return candidates;
            }
        }
        if let Some(direct) = direct {
            push_unique(&mut candidates, Arc::clone(direct));
            if self.fallback_filter.is_some() {
                return candidates;
            }
        }
        if address_question
            && self.fallback_only(name)
            && let Some(fallback) = &self.fallback
        {
            self.trace_path(Some(fallback.id()), "fallback-filter", "domain");
            return vec![Arc::clone(fallback)];
        }
        push_unique(&mut candidates, Arc::clone(&self.normal));
        // The filter coordinates the two sets as one decision. Preserve the
        // original ordered candidates for native profiles without a filter.
        if self.fallback_filter.is_none()
            && let Some(fallback) = &self.fallback
        {
            push_unique(&mut candidates, Arc::clone(fallback));
        }
        candidates
    }

    fn fallback_only(&self, name: &str) -> bool {
        self.fallback_filter
            .as_ref()
            .is_some_and(|filter| filter.matches_domain(name))
    }

    fn paired_fallback(
        &self,
        request: &Message,
        primary: &NameserverSet,
    ) -> Option<&NameserverSet> {
        self.fallback.as_deref().filter(|_| {
            self.fallback_filter.is_some()
                && primary.id() == self.normal.id()
                && fallback_question(request)
        })
    }

    fn query_types(&self) -> &'static [RecordType] {
        if self.ipv6 {
            &[RecordType::A, RecordType::AAAA]
        } else {
            &[RecordType::A]
        }
    }

    /// Apply one configured alias to an explicit proxy name. Only configured
    /// addresses can replace the remote destination, never system hosts.
    pub fn explicit_host<'a>(&'a self, host: &'a str) -> (&'a str, Option<IpAddr>) {
        let Some((host, addresses)) = self.hosts.explicit_alias(host) else {
            return (host, None);
        };
        let address = addresses.and_then(|addresses| {
            addresses
                .iter()
                .copied()
                .find(IpAddr::is_ipv4)
                .or_else(|| addresses.first().copied())
        });
        (host, address.map(|ip| ip.to_canonical()))
    }

    fn host_lookup<'a>(&'a self, host: &'a str) -> (&'a str, &'a [IpAddr]) {
        match self.hosts.lookup(host) {
            Some(HostMatch::Addresses(addresses)) => (host, addresses),
            Some(HostMatch::Alias(target)) => (target, &[]),
            None => (host, &[]),
        }
    }

    async fn resolve_from_sets(
        &self,
        original: &str,
        host: &str,
        addresses: &[IpAddr],
        sets: &[Arc<NameserverSet>],
        scope: QueryScope,
        qtypes: &[RecordType],
    ) -> Result<Vec<IpAddr>, DnsError> {
        let direct_only = scope.direct_only();
        let protected = scope.protected();
        let alias = lookup_alias(original, host)?;
        let mut last_error = None;
        for (index, qtype) in qtypes.iter().enumerate() {
            let matching: Vec<_> = addresses
                .iter()
                .copied()
                .filter(|address| {
                    matches!(
                        (qtype, address),
                        (RecordType::A, IpAddr::V4(_)) | (RecordType::AAAA, IpAddr::V6(_))
                    )
                })
                .collect();
            if !matching.is_empty() {
                // A static answer for this family also carries the later
                // enabled static families, so a dual-stack entry reaches the
                // dialer's family race without an upstream lookup. An earlier
                // family without a static answer still tries its upstreams
                // first, which keeps the IPv6-only fallback order intact.
                let mut answers = matching;
                for later in &qtypes[index + 1..] {
                    answers.extend(addresses.iter().copied().filter(|address| {
                        matches!(
                            (later, address),
                            (RecordType::A, IpAddr::V4(_)) | (RecordType::AAAA, IpAddr::V6(_))
                        )
                    }));
                }
                #[cfg(target_os = "linux")]
                for &address in &answers {
                    self.learn_host(original, address);
                }
                return Ok(answers);
            }
            let request = build_query(host, *qtype)?;
            let bytes = encode_message_ref(&request)?;
            // The proxy-server path is the only direct-only resolution. Keep
            // its answers in a separate cache, keyed by the actual question.
            let cache_name = (direct_only
                && alias.is_none()
                && self.proxy_cache.enabled()
                && request.queries.len() == 1)
                .then(|| request.queries[0].name().clone());
            for (set_index, set) in sets.iter().enumerate() {
                let key = cache_name
                    .as_ref()
                    .map(|name| ProxyCacheKey::new(name.clone(), *qtype, set.id()));
                let mut owner = None;
                if *qtype == RecordType::A && set_index == 0 {
                    if let Some(key) = &key {
                        match self.proxy_cache.begin(key.clone()) {
                            Begin::Hit(addresses) => return Ok(addresses),
                            Begin::Wait {
                                mut receiver,
                                deadline,
                            } => {
                                // One absolute window from the first
                                // registration; recheck exactly once.
                                let _ = timeout_at(deadline, receiver.changed()).await;
                                if let Some(addresses) = self.proxy_cache.get(key) {
                                    return Ok(addresses);
                                }
                            }
                            Begin::Owner(lease) => owner = Some(lease),
                            Begin::Bypass => {}
                        }
                    }
                } else if let Some(key) = &key
                    && let Some(addresses) = self.proxy_cache.get(key)
                {
                    return Ok(addresses);
                }
                match self
                    .query_candidate(&request, &bytes, set, scope, Some(host), alias.as_ref())
                    .await
                {
                    Ok((answer, _)) => {
                        if protected {
                            if answer.wire.is_none() {
                                // The configured nameserver answered locally
                                // (for example rcode://name_error). This is
                                // terminal across sets and families.
                                return Err(DnsError::Policy(
                                    "a local DNS response code is not a protected target",
                                ));
                            }
                            return Ok(answer.addresses);
                        }
                        let message = answer.message;
                        let addresses = answer.addresses;
                        let cacheable = key.and_then(|key| {
                            let received_at = Instant::now();
                            let ttl = cacheable_ttl(&request, &message, &addresses)?;
                            self.cache_addresses_are_real(&addresses)
                                .then(|| (key, received_at + Duration::from_secs(u64::from(ttl))))
                        });
                        if let Some((key, expires)) = cacheable {
                            if let Some(owner) = owner {
                                owner.complete(&addresses, expires);
                            } else {
                                self.proxy_cache.publish(key, &addresses, expires);
                            }
                        } else {
                            drop(owner);
                        }
                        #[cfg(target_os = "linux")]
                        self.learn_answers(&request, &message, alias.as_ref(), None);
                        #[cfg(not(target_os = "linux"))]
                        self.record_answers(&message, alias.as_ref());
                        return Ok(addresses);
                    }
                    Err(error) => {
                        drop(owner);
                        if error.is_socket_policy_error() {
                            return Err(error);
                        }
                        if protected && !self.strict {
                            // A selected DIRECT route is terminal across every
                            // family; any other exchange failure is optional and
                            // must not trigger a second lookup. A NODATA result
                            // still allows the enabled AAAA or another set.
                            if !matches!(error, DnsError::NoAddresses(_)) {
                                return Err(error);
                            }
                        }
                        remember_dns_error(&mut last_error, error);
                    }
                }
            }
        }

        Err(last_error.unwrap_or_else(|| DnsError::NoAddresses(host.to_owned())))
    }

    fn lock_allocator(&self) -> Result<MutexGuard<'_, FakeIpPools>, DnsError> {
        self.fake_pools
            .pools
            .lock()
            .map_err(|_| DnsError::Resolve("fake-IP allocator lock is poisoned".to_string()))
    }

    /// Copy live assignments only when the allocator changed since the last checkpoint.
    pub fn fake_ip_snapshot(
        &self,
        previous: Option<u64>,
    ) -> Result<Option<(u64, FakeIpSnapshot)>, DnsError> {
        if self.fake.is_none() {
            return Ok(None);
        }
        let allocator = self.lock_allocator()?;
        let revision = allocator.revision();
        if previous == Some(revision) {
            return Ok(None);
        }
        let snapshot = allocator.snapshot(Instant::now(), FakeIpSnapshot::wall_clock_ms()?);
        Ok(Some((revision, snapshot)))
    }

    /// Restore into a new resolver before publication, using its own filter and hosts policy.
    pub fn restore_fake_ip(&self, snapshot: FakeIpSnapshot) -> Result<(), DnsError> {
        if self.fake.is_some() {
            let mut pools = self.lock_allocator()?;
            pools.restore(
                snapshot,
                Instant::now(),
                FakeIpSnapshot::wall_clock_ms()?,
                |name| self.restorable_domain(name),
            )?;
            self.fake_pools.retired.get_or_init(|| pools.held.clone());
        }
        Ok(())
    }

    fn restorable_domain(&self, name: &str) -> bool {
        self.fake_eligible(name) && self.hosts.lookup(name).is_none()
    }

    /// Prepare kernel exclusions without retiring the predecessor. A final
    /// query can still allocate until publication, so include its entire old
    /// network here. Userspace uses the exact deadlines sampled at handoff.
    pub fn fake_ip_capture_ranges(&self, previous: Option<&Self>) -> Result<Vec<IpNet>, DnsError> {
        let now = Instant::now();
        let old = previous.unwrap_or(self);
        let active = self.fake_ip_ranges();
        let mut ranges: Vec<_> = old.retired_fake_ip_ranges(now).collect();
        let prior = old.fake_ip_ranges();
        if active[1].is_some() || prior[1].is_some() || !ranges.is_empty() {
            for net in prior.into_iter().flatten() {
                // Removing IPv6 also retires the IPv4 LAN override, even
                // if the IPv4 allocator itself continues on the same prefix.
                let retiring =
                    !active.contains(&Some(net)) || (prior[1].is_some() && active[1].is_none());
                if retiring && !ranges.contains(&net) {
                    ranges.push(net);
                }
            }
        }
        crate::fake_ip::check_range_limit(ranges.len())?;
        for net in active.into_iter().flatten() {
            if !ranges.contains(&net) {
                ranges.push(net);
            }
        }
        Ok(ranges)
    }

    fn retired_fake_ip_ranges(&self, now: Instant) -> impl Iterator<Item = IpNet> + '_ {
        self.fake_pools
            .retired
            .get()
            .into_iter()
            .flatten()
            .filter_map(move |&(net, until)| (until > now).then_some(net))
    }

    /// Original deadlines for installing expiring Linux capture exceptions.
    pub fn retired_fake_ip_deadlines(&self) -> &[(IpNet, Instant)] {
        self.fake_pools.retired.get().map_or(&[], Vec::as_slice)
    }

    /// A bound listener must wait until transparent routing owns its prefixes.
    pub fn set_fake_ip_capture_pending(&self, pending: bool) {
        if let Some(fake) = &self.fake {
            fake.capture_pending.store(pending, Ordering::Release);
        }
    }

    /// Commit a full reload into this unpublished resolver after all fallible publication steps.
    pub fn inherit_fake_ip(&self, previous: &Self) {
        if Arc::ptr_eq(&previous.fake_pools, &self.fake_pools) {
            return;
        }
        let mut allocator = previous
            .fake_pools
            .pools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut next = self
            .fake_pools
            .pools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Err(error) = allocator.handoff(&mut next, Instant::now(), |name| {
            self.restorable_domain(name)
        }) {
            // The engine preflights the limit before publication. A standalone
            // caller that skipped staging cannot retire this live allocator.
            tracing::warn!(%error, "Fake-IP handoff rejected");
            return;
        }
        self.fake_pools.retired.get_or_init(|| next.held.clone());
    }

    /// Invalidate both directions of the fake-IP mapping for this resolver.
    pub fn flush_fake_ip(&self) -> Result<(), DnsError> {
        if self.fake.is_some() {
            self.lock_allocator()?.flush(Instant::now());
        }
        Ok(())
    }

    pub fn fake_ip_for(&self, domain: &str) -> Option<IpAddr> {
        self.try_fake_ip_for(domain).ok().flatten()
    }

    fn try_fake_ip_for(&self, domain: &str) -> Result<Option<IpAddr>, DnsError> {
        let ascii;
        let domain = if domain.is_ascii() {
            domain
        } else {
            ascii = parse_domain(domain)?.to_ascii();
            &ascii
        };
        if domain.is_empty() || !self.fake_eligible(domain) {
            return Ok(None);
        }
        self.lock_allocator()?.allocate(domain, false)
    }

    pub fn domain_for_ip(&self, address: IpAddr) -> Option<String> {
        self.fake.as_ref()?;
        let domain = self.fake_pools.pools.lock().ok()?.domain_for_ip(address)?;
        // A second address for a pre-migration IDN can outlive the upgrade.
        if domain.is_ascii() {
            Some(domain)
        } else {
            Some(xudao_common::domain::normalize_labels(&domain))
        }
    }

    /// The original IPv4-only API for existing consumers.
    pub fn fake_ip_range(&self) -> Result<Option<IpNet>, DnsError> {
        Ok(self.fake_ip_ranges()[0])
    }

    /// Complete active networks in IPv4, IPv6 order, fixed for this generation.
    pub fn fake_ip_ranges(&self) -> [Option<IpNet>; 2] {
        self.fake.as_ref().map_or([None, None], |fake| fake.ranges)
    }

    /// Check the live namespace before startup or publication. Offline config
    /// validation must not depend on addresses assigned to the current host.
    pub fn validate_live_fake_ip(&self) -> Result<(), DnsError> {
        if self
            .fake
            .as_ref()
            .is_some_and(|fake| fake.missing_interface)
        {
            return Err(DnsError::Config(
                "IPv6-only fake-IP requires an assigned IPv6 unicast address".into(),
            ));
        }
        Ok(())
    }

    /// Membership stays fail-closed independently of the mutable reverse index.
    pub fn is_fake_ip(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        self.fake.as_ref().is_some_and(|fake| {
            fake.ranges[usize::from(address.is_ipv6())]
                .is_some_and(|range| range.contains(&address))
        }) || self
            .fake_pools
            .retired
            .get()
            .is_some_and(|held| !held.is_empty())
            && self
                .retired_fake_ip_ranges(Instant::now())
                .any(|range| range.contains(&address))
    }

    /// Cache only addresses that are not in the configured fake-IP range.
    /// Canonicalization also catches IPv4-mapped IPv6 addresses, which the
    /// allocator's IPv4 range check would otherwise miss. This changes only
    /// whether an answer is cached, never the answer returned to the caller.
    fn cache_addresses_are_real(&self, addresses: &[IpAddr]) -> bool {
        addresses.iter().all(|&address| !self.is_fake_ip(address))
    }

    fn fake_eligible(&self, domain: &str) -> bool {
        if self.mode != DnsMode::FakeIp {
            return false;
        }
        let Some(fake) = &self.fake else {
            return false;
        };
        match fake.filter_mode {
            FakeIpFilterMode::Blacklist => !fake.filter.matches(domain),
            FakeIpFilterMode::Whitelist => fake.filter.matches(domain),
        }
    }

    fn fake_answer_ttl(&self) -> u32 {
        self.fake.as_ref().map(|fake| fake.answer_ttl).unwrap_or(1)
    }

    fn hosts_response(
        &self,
        request: &Message,
        _name: &str,
        addresses: &[IpAddr],
    ) -> Option<Message> {
        let query = request.queries.first()?;
        #[cfg(target_os = "linux")]
        let evidence = query.name().to_ascii();
        let mut response = None;
        for &address in addresses {
            let data = match (query.query_type, address) {
                (RecordType::A, IpAddr::V4(address)) => RData::A(A(address)),
                (RecordType::AAAA, IpAddr::V6(address)) => RData::AAAA(AAAA(address)),
                _ => continue,
            };
            response
                .get_or_insert_with(|| synth_response(request, None))
                .add_answer(Record::from_rdata(query.name().clone(), HOSTS_TTL, data));
            #[cfg(target_os = "linux")]
            self.learn_host(&evidence, address);
            #[cfg(not(target_os = "linux"))]
            self.domain_map.insert(address, _name, HOSTS_TTL);
        }
        response
    }

    fn fake_response(&self, request: &Message, name: &str) -> Option<Message> {
        let query = request.queries.first()?;
        let fake = self.fake.as_ref()?;
        // An explicit DNS family switch suppresses even filtered wire lookups.
        // A missing local interface suppresses only synthetic addresses.
        if fake.range6_configured && !self.ipv6 && query.query_type == RecordType::AAAA {
            return Some(synth_response(request, None));
        }
        if name.is_empty() || !self.fake_eligible(name) {
            return None;
        }
        match query.query_type {
            RecordType::A | RecordType::AAAA => {
                if fake.capture_pending.load(Ordering::Acquire) {
                    let mut response = synth_response(request, None);
                    response.metadata.response_code = ResponseCode::ServFail;
                    return Some(response);
                }
                let ipv6 = query.query_type == RecordType::AAAA;
                let data = match self
                    .lock_allocator()
                    .and_then(|mut pools| pools.allocate(name, ipv6))
                {
                    Ok(Some(IpAddr::V4(address))) => RData::A(A(address)),
                    Ok(Some(IpAddr::V6(address))) => RData::AAAA(AAAA(address)),
                    Ok(None) => return Some(synth_response(request, None)),
                    Err(_) => {
                        let mut response = synth_response(request, None);
                        response.metadata.response_code = ResponseCode::ServFail;
                        return Some(response);
                    }
                };
                let record = Record::from_rdata(query.name().clone(), self.fake_answer_ttl(), data);
                Some(synth_response(request, Some(record)))
            }
            // Never expose real ipv4hint or ipv6hint addresses for synthetic names.
            RecordType::HTTPS | RecordType::SVCB => Some(synth_response(request, None)),
            _ => None,
        }
    }

    async fn resolve_wire(
        &self,
        request: &Message,
        request_bytes: &[u8],
        client_query: bool,
    ) -> Result<QueryAnswer, DnsError> {
        let query = request
            .queries
            .first()
            .ok_or_else(|| DnsError::Invalid("DNS request has no query".to_string()))?;
        let name = normalize_name(query.name());
        let single_in = request.metadata.op_code == OpCode::Query
            && request.queries.len() == 1
            && query.query_class == DNSClass::IN;

        if single_in
            && query.query_type == RecordType::CNAME
            && let Some(target) = self.hosts.alias(&name)
        {
            let cname = hosts_cname(query, alias_name(target)?);
            return Ok(QueryAnswer::hosts(synth_response(request, Some(cname))));
        }
        if single_in && matches!(query.query_type, RecordType::A | RecordType::AAAA) {
            match self.hosts.lookup(&name) {
                Some(HostMatch::Addresses(addresses)) => {
                    if let Some(response) = self.hosts_response(request, &name, addresses) {
                        return Ok(QueryAnswer::hosts(response));
                    }
                    // A client gets NODATA for a known host's missing family
                    // in every DNS mode. Internal resolve() may still look up
                    // the requested family through the usual real DNS policy.
                    if client_query {
                        return Ok(QueryAnswer::hosts(synth_response(request, None)));
                    }
                }
                Some(HostMatch::Alias(target)) => {
                    return self.resolve_wire_alias(request, target, client_query).await;
                }
                None => {}
            }
        }
        if client_query
            && single_in
            && let Some(response) = self.fake_response(request, &name)
        {
            return Ok(QueryAnswer::local(response));
        }
        self.resolve_upstream(request, request_bytes, &name, None)
            .await
    }

    async fn resolve_wire_alias(
        &self,
        request: &Message,
        target: &str,
        allow_fake: bool,
    ) -> Result<QueryAnswer, DnsError> {
        let mut rewritten = request.clone();
        let target_name = alias_name(target)?;
        let original = &request.queries[0];
        let cname = hosts_cname(original, target_name.clone());
        rewritten.queries[0].set_name(target_name);

        let mut response = if let Some(response) = allow_fake
            .then(|| self.fake_response(&rewritten, target))
            .flatten()
        {
            response
        } else {
            let bytes = encode_message_ref(&rewritten)?;
            self.resolve_upstream(&rewritten, &bytes, target, Some(original.name()))
                .await?
                .message
        };
        response.queries.clone_from(&request.queries);
        // A cached target response can belong to a different client's query.
        response.metadata.recursion_desired = request.metadata.recursion_desired;
        response.metadata.checking_disabled = request.metadata.checking_disabled;
        response.answers.insert(0, cname);
        Ok(QueryAnswer::hosts(response))
    }

    async fn resolve_upstream(
        &self,
        request: &Message,
        request_bytes: &[u8],
        name: &str,
        alias: Option<&Name>,
    ) -> Result<QueryAnswer, DnsError> {
        let mut last_error = None;
        for set in self.candidate_sets(name, None, fallback_question(request)) {
            match self
                .query_set_cached(request, request_bytes, alias, &set)
                .await
            {
                Ok(response) => return Ok(response),
                Err(error) if error.is_socket_policy_error() => return Err(error),
                Err(error) => remember_dns_error(&mut last_error, error),
            }
        }

        Err(last_error
            .unwrap_or_else(|| DnsError::Resolve("no DNS upstream is configured".to_string())))
    }

    async fn query_set_cached(
        &self,
        request: &Message,
        request_bytes: &[u8],
        alias: Option<&Name>,
        set: &Arc<NameserverSet>,
    ) -> Result<QueryAnswer, DnsError> {
        // A cache key represents one question from a standard DNS query.
        let mut key = match request.queries.as_slice() {
            [query] if request.metadata.op_code == OpCode::Query => Some(CacheKey {
                name: normalize_name(query.name()),
                qtype: u16::from(query.query_type),
                qclass: u16::from(query.query_class),
                set_id: set.id(),
            }),
            _ => None,
        };
        let mut candidate = set.as_ref();
        if let Some(key) = &mut key {
            // Only the selected response enters the cache. A previously
            // selected fallback also avoids a speculative primary query.
            for source in std::iter::once(candidate).chain(self.paired_fallback(request, set)) {
                key.set_id = source.id();
                if let Some((mut cached, expires)) = self.cache.get(key)
                    && let Some(id) = cached.get_mut(..2)
                {
                    id.copy_from_slice(&request.metadata.id.to_be_bytes());
                    // The key folds name case, so a hit can answer a differently
                    // spelled question than the one that filled the entry.
                    Self::echo_question_case(&mut cached, request_bytes);
                    // Bound the TTLs before decoding so the replayed wire and
                    // the decoded message (also used by alias replies) carry
                    // the remaining lifetime with a single decode.
                    let remaining = expires.saturating_duration_since(Instant::now()).as_secs();
                    bound_response_ttls(&mut cached, u32::try_from(remaining).unwrap_or(u32::MAX));
                    // Textual cache keys are normalized. Check the actual DNS labels.
                    if let Ok(message) = Message::from_vec(&cached)
                        && answers::matches_request(request, &message)
                    {
                        // An extra hosts alias can invalidate a chain accepted
                        // for the upstream name, for example by closing a loop.
                        if alias.is_some()
                            && let Some(fallback) = self.paired_fallback(request, source)
                            && answers::terminal_addresses(&message, alias).is_err()
                        {
                            candidate = fallback;
                            continue;
                        }
                        #[cfg(target_os = "linux")]
                        self.learn_answers(request, &message, alias, Some(expires));
                        return Ok(QueryAnswer {
                            wire: Some(cached),
                            message,
                            addresses: Vec::new(),
                        });
                    }
                }
            }
        }

        let (answer, selected) = self
            .query_candidate(
                request,
                request_bytes,
                candidate,
                QueryScope::Normal,
                None,
                alias,
            )
            .await?;
        if !answer.message.metadata.truncation {
            #[cfg(target_os = "linux")]
            self.learn_answers(request, &answer.message, alias, None);
            #[cfg(not(target_os = "linux"))]
            self.record_answers(&answer.message, alias);
            if let (Some(mut key), Some(wire)) = (key, &answer.wire) {
                key.set_id = selected;
                self.cache.insert(key, wire);
            }
        }
        Ok(answer)
    }

    /// Echo the current question's spelling in cached wire bytes.
    ///
    /// A cache key folds name case, so a hit can answer a question spelled
    /// differently than the one that filled the entry. Rewrite only the letter
    /// case of the cached question name in place: equal label lengths keep
    /// every name-compression pointer and every following byte at its cached
    /// offset. A compressed, truncated or otherwise different question stays
    /// untouched.
    fn echo_question_case(wire: &mut [u8], request: &[u8]) -> bool {
        let mut offset = 12;
        let end = loop {
            let (Some(&cached_length), Some(&current_length)) =
                (wire.get(offset), request.get(offset))
            else {
                return false;
            };
            if cached_length & 0xc0 != 0 || cached_length != current_length {
                return false;
            }
            if cached_length == 0 {
                break offset + 1;
            }
            let (Some(cached), Some(current)) = (
                wire.get(offset + 1..offset + 1 + usize::from(cached_length)),
                request.get(offset + 1..offset + 1 + usize::from(current_length)),
            ) else {
                return false;
            };
            if !cached
                .iter()
                .zip(current)
                .all(|(cached, current)| cached.eq_ignore_ascii_case(current))
            {
                return false;
            }
            offset += 1 + usize::from(cached_length);
        };
        let mut offset = 12;
        while offset < end {
            let length = usize::from(wire[offset]);
            if length == 0 {
                break;
            }
            wire[offset + 1..offset + 1 + length]
                .copy_from_slice(&request[offset + 1..offset + 1 + length]);
            offset += 1 + length;
        }
        true
    }

    /// Select one result before publishing cache entries or routing evidence.
    /// Both futures belong to the query, so completing or cancelling it also
    /// drops any unfinished speculative exchange.
    async fn query_candidate(
        &self,
        request: &Message,
        request_bytes: &[u8],
        set: &NameserverSet,
        scope: QueryScope,
        host: Option<&str>,
        alias: Option<&Name>,
    ) -> Result<(QueryAnswer, u64), DnsError> {
        let lookup = host.map(|host| (host, alias));
        let primary = self.query_set(request, request_bytes, set, scope, lookup);
        let Some(fallback) = self
            .paired_fallback(request, set)
            .filter(|_| !scope.direct_only())
        else {
            return primary.await.map(|answer| (answer, set.id()));
        };
        let secondary = self.query_set(request, request_bytes, fallback, scope, lookup);
        tokio::pin!(secondary);
        let (result, early) = if self.fallback_lazy_query || scope.protected() {
            (primary.await, None)
        } else {
            tokio::pin!(primary);
            tokio::select! {
                biased;
                result = &mut primary => (result, None),
                answer = &mut secondary => (primary.await, Some(answer)),
            }
        };
        let primary_error = match result {
            Ok(mut answer) => {
                // Local rcode actions are terminal and never require fallback.
                if answer.wire.is_none() {
                    return Ok((answer, set.id()));
                }
                if host.is_none() {
                    answer.addresses =
                        answers::terminal_addresses(&answer.message, alias).unwrap_or_default();
                }
                if !answer.addresses.is_empty()
                    && !self
                        .fallback_filter
                        .as_ref()
                        .is_some_and(|filter| filter.polluted(&answer.addresses))
                {
                    return Ok((answer, set.id()));
                }
                self.trace_path(Some(set.id()), "fallback-filter", "ip");
                if scope.protected() && !self.strict {
                    return Err(DnsError::Policy("protected primary answer rejected"));
                }
                None
            }
            Err(error) if error.is_socket_policy_error() || (scope.protected() && !self.strict) => {
                return Err(error);
            }
            Err(error) => Some(error),
        };
        // The ordinary upstream route check enforces strict DNS on the
        // fallback too. An ineligible fallback cannot authorize a rejected IP.
        let answer = match early {
            Some(result) => result,
            None => secondary.await,
        };
        answer
            .map(|answer| (answer, fallback.id()))
            .map_err(|error| preferred_dns_error(primary_error, error))
    }

    fn trace_path(&self, set_id: Option<u64>, path: &'static str, outcome: &'static str) {
        static EVENTS: AtomicU64 = AtomicU64::new(0);
        if !self.policy_enabled() || !tracing::enabled!(target: "xudao_dns", tracing::Level::DEBUG)
        {
            return;
        }
        let count = EVENTS.fetch_add(1, Ordering::Relaxed);
        if count < 8 || count.is_multiple_of(1024) {
            tracing::debug!(target: "xudao_dns", strict = self.strict, respect_rules = self.respect_rules,
                set_id, path, outcome, "DNS resolver path");
        }
    }

    fn upstream_route(
        &self,
        server: &Nameserver,
        endpoint: &NameserverKind,
        scope: QueryScope,
    ) -> Result<UpstreamRoute, DnsError> {
        let direct_only = scope.direct_only();
        let protected = scope.protected();
        // An explicit `#RULES` asks for rule selection in every mode; a plain
        // untagged upstream only follows rules when globally enabled. A
        // non-strict protected lookup never follows rules; strict keeps its
        // ordinary rules/proxied-system policy.
        let by_rules = !direct_only
            && (!protected || self.strict)
            && (server.explicit_rules() || (self.respect_rules && server.proxy.is_none()));
        // UDP setup can fail before a session reports its leaf. Resolve an
        // explicit selector now so HTTP/1.1 fallback cannot reselect the group.
        let h3_fallback = self.prefer_h3
            && self.quic_doh3.is_ok()
            && matches!(endpoint, NameserverKind::Https { h3: false, .. });
        let pin_selector = self.strict || protected || h3_fallback;
        let pinned =
            !direct_only && (by_rules || (pin_selector && server.effective_proxy().is_some()));
        if (self.strict || protected) && !direct_only && !pinned {
            return Err(DnsError::Policy("a proxied upstream is required"));
        }
        let kind = endpoint.clone();
        let proxy = if pinned {
            let (host, port, udp) = kind
                .endpoint(self.prefer_h3)
                .ok_or(DnsError::Policy("unexpanded system resolver"))?;
            let dialer = self.dialer.as_deref().ok_or_else(|| {
                DnsError::Unsupported("DNS route selection requires a dialer".into())
            })?;
            let selector = if server.explicit_rules() {
                None
            } else {
                server.proxy.as_deref()
            };
            let leaf = dialer.select_upstream(selector, &host, port, udp)?;
            if leaf.is_empty() || leaf.trim() != leaf || leaf.eq_ignore_ascii_case("REJECT") {
                return Err(DnsError::Policy("invalid DNS upstream route"));
            }
            if leaf.eq_ignore_ascii_case("DIRECT") {
                if self.strict || protected {
                    return Err(DnsError::Policy("upstream route resolves to DIRECT"));
                }
                // Only hostname UDP needs a delegate for direct bootstrap.
                matches!(endpoint, NameserverKind::UdpHost { .. }).then_some(leaf)
            } else {
                Some(leaf)
            }
        } else if self.strict || self.respect_rules {
            server.effective_proxy().map(str::to_owned)
        } else {
            server.proxy.clone()
        };
        Ok(UpstreamRoute {
            server: Nameserver {
                kind,
                proxy,
                rules: false,
            },
            pinned,
        })
    }

    async fn query_set(
        &self,
        request: &Message,
        request_bytes: &[u8],
        set: &NameserverSet,
        scope: QueryScope,
        lookup: Option<(&str, Option<&Name>)>,
    ) -> Result<QueryAnswer, DnsError> {
        let direct_only = scope.direct_only();
        let protected = scope.protected();
        let mut last_error = None;
        let mut attempted = false;

        'servers: for server in set.servers() {
            if protected && !self.strict && matches!(server.kind, NameserverKind::System) {
                return Err(DnsError::Policy(
                    "system resolver is not eligible for a protected lookup",
                ));
            }
            if direct_only && (server.effective_proxy().is_some() || server.explicit_rules()) {
                continue;
            }
            if let NameserverKind::Rcode(code) = &server.kind {
                // A fixed response code needs no outbound endpoint, so it can
                // never select a proxy or send a bootstrap query.
                if direct_only {
                    continue;
                }
                let mut response = synth_response(request, None);
                response.metadata.response_code = *code;
                self.trace_path(Some(set.id()), "rcode", "local");
                return Ok(QueryAnswer::local(response));
            }
            let path = if direct_only {
                "proxy-bootstrap"
            } else if server.proxy.is_some() {
                "selector"
            } else if self.respect_rules {
                "rules"
            } else if matches!(server.kind, NameserverKind::System) {
                "system"
            } else {
                "untagged"
            };
            let servers = match &server.kind {
                NameserverKind::System => {
                    if self.system.servers.is_empty() {
                        remember_dns_error(
                            &mut last_error,
                            DnsError::SystemUnavailable(self.system.source.clone()),
                        );
                        continue;
                    }
                    self.system.servers.as_slice()
                }
                _ => std::slice::from_ref(server),
            };
            for endpoint in servers {
                // The system file supplies addresses, not routing decisions.
                attempted = true;
                let route = match self.upstream_route(server, &endpoint.kind, scope) {
                    Ok(route) => route,
                    Err(error) if error.is_socket_policy_error() => return Err(error),
                    Err(error) => {
                        // A selected DIRECT route is terminal for a protected
                        // non-strict lookup; a merely unavailable server may
                        // let the next explicitly proxied server answer.
                        if protected && !self.strict && matches!(error, DnsError::Policy(_)) {
                            return Err(error);
                        }
                        self.trace_path(Some(set.id()), path, error.code());
                        remember_dns_error(&mut last_error, error);
                        continue;
                    }
                };
                let nameserver = &route.server;
                let outcome = if nameserver.effective_proxy().is_some() {
                    "proxy"
                } else {
                    "direct"
                };
                self.trace_path(Some(set.id()), path, outcome);
                let mut budget = self.connect_timeout + self.read_timeout;
                if matches!(
                    nameserver.kind,
                    NameserverKind::Udp(_) | NameserverKind::UdpHost { .. }
                ) && nameserver.effective_proxy().is_some()
                {
                    // Allow a fresh connect and exchange if UDP needs a TCP retry.
                    budget = budget.saturating_mul(2);
                }
                let result = answers::exchange(
                    request,
                    nameserver,
                    budget,
                    self.query_nameserver(&route, request_bytes),
                )
                .await;
                let mut answer = match result {
                    Ok(answer) => answer,
                    Err(error) if error.is_socket_policy_error() => return Err(error),
                    Err(error) => {
                        remember_dns_error(&mut last_error, error);
                        continue;
                    }
                };
                if let Some((host, alias)) = lookup {
                    match self.lookup_addresses(&answer.message, host, alias, scope) {
                        Ok(ips) => answer.addresses = ips,
                        Err(error) => {
                            let retry = protected
                                || (self.strict && !direct_only)
                                || matches!(error, DnsError::Invalid(_));
                            remember_dns_error(&mut last_error, error);
                            if retry {
                                continue;
                            }
                            break 'servers;
                        }
                    }
                }
                return Ok(answer);
            }
        }

        if !attempted && self.strict {
            return Err(last_error.unwrap_or(DnsError::Policy("no eligible DNS upstream")));
        }
        if !attempted {
            return Err(DnsError::Resolve(
                "no direct DNS upstream is available".to_string(),
            ));
        }
        Err(last_error.unwrap_or_else(|| DnsError::Resolve("all DNS upstreams failed".to_string())))
    }

    fn lookup_addresses(
        &self,
        message: &Message,
        host: &str,
        alias: Option<&Name>,
        scope: QueryScope,
    ) -> Result<Vec<IpAddr>, DnsError> {
        let mut addresses = answers::terminal_addresses(message, alias)?;
        if scope.protected() {
            addresses.retain(|&ip| self.protected_target_address(ip).is_some());
        }
        if addresses.is_empty() {
            return Err(DnsError::NoAddresses(host.to_owned()));
        }
        Ok(addresses)
    }

    async fn query_bootstrap_server(
        &self,
        nameserver: &Nameserver,
        request: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        if nameserver.explicit_rules() {
            return Err(DnsError::Unsupported(
                "bootstrap DNS cannot follow routing rules".to_string(),
            ));
        }
        match &nameserver.kind {
            NameserverKind::Udp(address) => {
                let response = self.query_udp(*address, request).await?;
                if is_truncated(&response) {
                    self.query_tcp_direct(*address, request).await
                } else {
                    Ok(response)
                }
            }
            NameserverKind::Tcp(address) => self.query_tcp_direct(*address, request).await,
            NameserverKind::Tls { host, port } => {
                // Only a literal IP is eligible, so the bootstrap cannot recurse
                // into itself. The direct connection still passes through the
                // normal socket protections and `tls_connect` keeps the usual
                // hostname (or IP SAN) verification.
                let address = host.parse::<IpAddr>().map_err(|_| {
                    DnsError::Unsupported(
                        "bootstrap DoT DNS requires a literal IP host".to_string(),
                    )
                })?;
                let stream = Box::new(
                    self.connect_tcp_direct(SocketAddr::new(address, *port))
                        .await?,
                );
                let mut tls = self
                    .tls_connect(host, stream, Arc::clone(&self.tls_dot), nameserver)
                    .await?;
                self.exchange_stream(&mut tls, request).await
            }
            _ => Err(DnsError::Unsupported(
                "bootstrap DNS must use a plain UDP or TCP upstream, or DoT to a literal IP"
                    .to_string(),
            )),
        }
    }

    async fn query_nameserver(
        &self,
        route: &UpstreamRoute,
        request: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        let nameserver = &route.server;
        match &nameserver.kind {
            NameserverKind::System => Err(DnsError::Resolve(
                "system resolver was not expanded".to_string(),
            )),
            NameserverKind::Rcode(_) => Err(DnsError::Resolve(
                "a fixed response code must be answered locally".to_string(),
            )),
            NameserverKind::Udp(address) => {
                if let Some(proxy) = nameserver.effective_proxy() {
                    return self
                        .query_udp_proxied(
                            proxy,
                            &address.ip().to_string(),
                            address.port(),
                            route,
                            request,
                        )
                        .await;
                }
                let response = self.query_udp(*address, request).await?;
                if is_truncated(&response) {
                    self.query_tcp_direct(*address, request).await
                } else {
                    Ok(response)
                }
            }
            NameserverKind::UdpHost { host, port } => {
                // A rule-selected DIRECT leaf also needs the dialer's hostname bootstrap.
                let proxy = nameserver.proxy.as_deref().ok_or_else(|| {
                    DnsError::Unsupported(format!(
                        "UDP DNS upstream `{nameserver}` requires a proxy"
                    ))
                })?;
                self.query_udp_proxied(proxy, host, *port, route, request)
                    .await
            }
            NameserverKind::Tcp(address) => {
                let mut stream = match nameserver.proxy.as_deref() {
                    Some(proxy) => {
                        self.dial_proxied(
                            proxy,
                            &address.ip().to_string(),
                            address.port(),
                            nameserver,
                        )
                        .await?
                    }
                    None => Box::new(self.connect_tcp_direct(*address).await?),
                };
                self.exchange_stream(&mut stream, request).await
            }
            NameserverKind::Tls { host, port } => {
                let stream = self
                    .connect_host(host, *port, nameserver.proxy.as_deref(), nameserver)
                    .await?;
                let mut tls = self
                    .tls_connect(host, stream, Arc::clone(&self.tls_dot), nameserver)
                    .await?;
                self.exchange_stream(&mut tls, request).await
            }
            NameserverKind::Https {
                host,
                port,
                path,
                h3,
            } => {
                // An explicit hint or h3:// URL commits the upstream to
                // HTTP/3. The global preference only tries HTTP/3 first and
                // keeps the ordinary HTTPS transport as the fallback.
                if *h3 {
                    return self.query_doh3(host, *port, path, route, request).await;
                }
                // A TLS configuration that cannot build a QUIC client is a
                // local capability limit, so skip the H3 attempt entirely.
                if self.prefer_h3 && self.quic_doh3.is_ok() {
                    match self.query_doh3(host, *port, path, route, request).await {
                        Ok(response) => return Ok(response),
                        Err(error) if !may_fall_back_from_h3(&error) => return Err(error),
                        // A transport failure falls through to HTTP/1.1.
                        Err(_) => {}
                    }
                }
                let stream = self
                    .connect_host(host, *port, nameserver.proxy.as_deref(), nameserver)
                    .await?;
                let mut tls = self
                    .tls_connect(host, stream, Arc::clone(&self.tls_doh), nameserver)
                    .await?;
                self.exchange_https(&mut tls, host, *port, path, request)
                    .await
            }
            NameserverKind::Quic { host, port } => {
                self.query_doq(host, *port, route, request).await
            }
        }
    }

    async fn query_doq(
        &self,
        host: &str,
        port: u16,
        route: &UpstreamRoute,
        request: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        let label = &route.server;
        let config = self.quic_doq.as_ref().map_err(|error| {
            DnsError::Config(format!(
                "TLS configuration for {label} cannot use QUIC: {error}"
            ))
        })?;
        let (proxy_route, slot) = if let Some(proxy) = label.effective_proxy() {
            let dialer = self.require_dialer(proxy, label)?;
            let slot = Arc::clone(&self.proxied_quic_slots)
                .try_acquire_owned()
                .map_err(|_| DnsError::Resolve("too many concurrent proxied DoQ queries".into()))?;
            (Some((proxy, dialer)), Some(slot))
        } else {
            (None, None)
        };
        let addresses = match host.parse::<IpAddr>() {
            Ok(address) => vec![address],
            Err(_) => self.bootstrap_host(host).await?,
        };

        let mut last_error = None;
        let mut pinned_proxy = if route.pinned {
            label.effective_proxy().map(str::to_owned)
        } else {
            None
        };
        for ip in addresses {
            let address = SocketAddr::new(ip, port);
            let started = tokio::time::Instant::now();
            let connect_timeout =
                || DnsError::Unavailable(format!("timeout connecting to {label} at {address}"));
            let open_endpoint = async {
                if let Some((proxy, dialer)) = proxy_route {
                    let selector = pinned_proxy.as_deref().unwrap_or(proxy);
                    self.sockets
                        .check_delegate(|| dialer.supports_socket_protection(selector))?;
                    let session = dialer.dial_udp(selector, &ip.to_string(), port).await?;
                    route.check_session(session.as_ref())?;
                    if pinned_proxy.is_none() {
                        pinned_proxy = session.tcp_proxy().map(str::to_owned);
                    }
                    let (endpoint, relay) = Relay::endpoint(address, session)?;
                    return Ok((endpoint, Some(relay)));
                }
                let socket = bind_udp_socket(address, self.mark, &self.sockets)?.into();
                let endpoint = if self.sockets.requires_protection() {
                    doq::protected_endpoint(socket)?
                } else {
                    quinn::Endpoint::new(
                        quinn::EndpointConfig::default(),
                        None,
                        socket,
                        Arc::new(quinn::TokioRuntime),
                    )?
                };
                Ok((endpoint, None))
            };
            let opened = timeout(self.connect_timeout, open_endpoint)
                .await
                .map_err(|_| connect_timeout())
                .and_then(|result| result);
            let can_retry = proxy_route.is_none() || pinned_proxy.is_some();
            let (endpoint, relay) = match opened {
                Ok(opened) => opened,
                Err(error) if error.is_socket_policy_error() => return Err(error),
                Err(error) if !can_retry => return Err(error),
                Err(error) => {
                    remember_dns_error(&mut last_error, error);
                    continue;
                }
            };
            let attempt = async {
                let connecting = endpoint
                    .connect_with(config.clone(), address, host)
                    .map_err(|error| {
                        DnsError::Resolve(format!(
                            "connecting to {label} at {address} failed: {error}"
                        ))
                    })?;
                let remaining = self.connect_timeout.saturating_sub(started.elapsed());
                let connection = timeout(remaining, connecting)
                    .await
                    .map_err(|_| connect_timeout())?
                    .map_err(|error| {
                        let temporary = matches!(
                            error,
                            quinn::ConnectionError::TimedOut | quinn::ConnectionError::Reset
                        );
                        DnsError::Upstream {
                            context: format!("QUIC handshake with {label} at {address} failed"),
                            source: Box::new(error),
                            temporary,
                        }
                    })?;
                // As with direct DoQ, only connection failures allow another address attempt.
                let result = timeout(self.read_timeout, doq::exchange(&connection, request))
                    .await
                    .map_err(|_| {
                        DnsError::Unavailable(format!("timeout reading DoQ response from {label}"))
                    })
                    .and_then(|result| result);
                let code = if matches!(result, Err(DnsError::Invalid(_))) {
                    doq::PROTOCOL_ERROR
                } else {
                    doq::NO_ERROR
                };
                connection.close(code, b"");
                Ok(result)
            };
            let mut relay = relay.map(|relay| Box::pin(relay.run()));
            let result = if let Some(relay) = &mut relay {
                tokio::select! {
                    biased;
                    result = attempt => result,
                    error = relay => return Err(error),
                }
            } else {
                attempt.await
            };
            match result {
                Ok(result) => {
                    if let Some(relay) = relay {
                        // Keep the same relay future alive to send the QUIC close, even if a
                        // proxy write is in progress. The grace period is outside the query budget.
                        tokio::spawn(async move {
                            let _slot = slot;
                            tokio::select! {
                                _ = relay => {},
                                _ = timeout(QUIC_CLOSE_GRACE, endpoint.wait_idle()) => {},
                            }
                        });
                    }
                    return result;
                }
                Err(error) if !can_retry => return Err(error),
                Err(error) => remember_dns_error(&mut last_error, error),
            }
        }
        Err(last_error
            .unwrap_or_else(|| DnsError::Resolve(format!("no addresses available for {label}"))))
    }

    /// Exchange one query over HTTP/3 DoH. The transport mirrors proxied DoQ:
    /// a selected outbound carries the QUIC datagrams, TLS still verifies the
    /// configured name, and each uncached query opens one connection.
    async fn query_doh3(
        &self,
        host: &str,
        port: u16,
        path: &str,
        route: &UpstreamRoute,
        request: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        let label = &route.server;
        let config = self.quic_doh3.as_ref().map_err(|error| {
            DnsError::Config(format!(
                "TLS configuration for {label} cannot use HTTP/3: {error}"
            ))
        })?;
        let (proxy_route, slot) = if let Some(proxy) = label.effective_proxy() {
            let dialer = self.require_dialer(proxy, label)?;
            let slot = Arc::clone(&self.proxied_quic_slots)
                .try_acquire_owned()
                .map_err(|_| {
                    DnsError::Resolve("too many concurrent proxied HTTP/3 queries".into())
                })?;
            (Some((proxy, dialer)), Some(slot))
        } else {
            (None, None)
        };
        let addresses = match host.parse::<IpAddr>() {
            Ok(address) => vec![address],
            Err(_) => self.bootstrap_host(host).await?,
        };
        let authority = host_header(host, port);

        let mut last_error = None;
        let mut pinned_proxy = if route.pinned {
            label.effective_proxy().map(str::to_owned)
        } else {
            None
        };
        for ip in addresses {
            let address = SocketAddr::new(ip, port);
            let started = tokio::time::Instant::now();
            let connect_timeout =
                || DnsError::Unavailable(format!("timeout connecting to {label} at {address}"));
            let open_endpoint = async {
                if let Some((proxy, dialer)) = proxy_route {
                    let selector = pinned_proxy.as_deref().unwrap_or(proxy);
                    self.sockets
                        .check_delegate(|| dialer.supports_socket_protection(selector))?;
                    let session = dialer.dial_udp(selector, &ip.to_string(), port).await?;
                    route.check_session(session.as_ref())?;
                    if pinned_proxy.is_none() {
                        pinned_proxy = session.tcp_proxy().map(str::to_owned);
                    }
                    let (endpoint, relay) = Relay::endpoint(address, session)?;
                    return Ok((endpoint, Some(relay)));
                }
                let socket = bind_udp_socket(address, self.mark, &self.sockets)?.into();
                let endpoint = if self.sockets.requires_protection() {
                    doq::protected_endpoint(socket)?
                } else {
                    quinn::Endpoint::new(
                        quinn::EndpointConfig::default(),
                        None,
                        socket,
                        Arc::new(quinn::TokioRuntime),
                    )?
                };
                Ok((endpoint, None))
            };
            let opened = timeout(self.connect_timeout, open_endpoint)
                .await
                .map_err(|_| connect_timeout())
                .and_then(|result| result);
            let can_retry = proxy_route.is_none() || pinned_proxy.is_some();
            let (endpoint, relay) = match opened {
                Ok(opened) => opened,
                Err(error) if error.is_socket_policy_error() => return Err(error),
                Err(error) if matches!(error, DnsError::Policy(_)) => return Err(error),
                Err(error) if !retryable_h3_transport(&error) => return Err(error),
                Err(error) if !can_retry => return Err(error),
                Err(error) => {
                    remember_dns_error(&mut last_error, error);
                    continue;
                }
            };
            let attempt = async {
                let connecting = endpoint
                    .connect_with(config.clone(), address, host)
                    .map_err(|error| {
                        DnsError::Resolve(format!(
                            "connecting to {label} at {address} failed: {error}"
                        ))
                    })?;
                let remaining = self.connect_timeout.saturating_sub(started.elapsed());
                let connection = timeout(remaining, connecting)
                    .await
                    .map_err(|_| connect_timeout())?
                    .map_err(|error| {
                        let temporary = matches!(
                            error,
                            quinn::ConnectionError::TimedOut | quinn::ConnectionError::Reset
                        ) || is_h3_alpn_mismatch(&error);
                        DnsError::Upstream {
                            context: format!("QUIC handshake with {label} at {address} failed"),
                            source: Box::new(error),
                            temporary,
                        }
                    })?;
                // As with direct DoQ, only connection failures allow another address attempt.
                let result = timeout(
                    self.read_timeout,
                    doh3::exchange(&connection, &authority, path, request),
                )
                .await
                .map_err(|_| {
                    DnsError::Unavailable(format!("timeout reading DoH3 response from {label}"))
                })
                .and_then(|result| result);
                connection.close(doq::NO_ERROR, b"");
                Ok(result)
            };
            let mut relay = relay.map(|relay| Box::pin(relay.run()));
            let result = if let Some(relay) = &mut relay {
                tokio::select! {
                    biased;
                    result = attempt => result,
                    error = relay => return Err(error),
                }
            } else {
                attempt.await
            };
            match result {
                Ok(result) => {
                    if let Some(relay) = relay {
                        // Keep the same relay future alive to send the QUIC close, even if a
                        // proxy write is in progress. The grace period is outside the query budget.
                        tokio::spawn(async move {
                            let _slot = slot;
                            tokio::select! {
                                _ = relay => {},
                                _ = timeout(QUIC_CLOSE_GRACE, endpoint.wait_idle()) => {},
                            }
                        });
                    }
                    return result;
                }
                Err(error) if !can_retry => return Err(error),
                Err(error) if error.is_socket_policy_error() => return Err(error),
                Err(error) if matches!(error, DnsError::Policy(_)) => return Err(error),
                Err(error) if !retryable_h3_transport(&error) => return Err(error),
                Err(error) => remember_dns_error(&mut last_error, error),
            }
        }
        Err(last_error
            .unwrap_or_else(|| DnsError::Resolve(format!("no addresses available for {label}"))))
    }

    async fn connect_host(
        &self,
        host: &str,
        port: u16,
        proxy: Option<&str>,
        label: &Nameserver,
    ) -> Result<BoxedIo, DnsError> {
        if let Some(proxy) = proxy {
            return self.dial_proxied(proxy, host, port, label).await;
        }
        if let Ok(address) = host.parse::<IpAddr>() {
            let stream = self
                .connect_tcp_direct(SocketAddr::new(address, port))
                .await?;
            return Ok(Box::new(stream));
        }

        let addresses = self.bootstrap_host(host).await?;
        let mut last_error = None;
        for address in addresses {
            match self
                .connect_tcp_direct(SocketAddr::new(address, port))
                .await
            {
                Ok(stream) => return Ok(Box::new(stream)),
                Err(error) if error.is_socket_policy_error() => return Err(error),
                Err(error) => remember_dns_error(&mut last_error, error),
            }
        }
        Err(last_error
            .unwrap_or_else(|| DnsError::Resolve(format!("no addresses available for `{host}`"))))
    }

    async fn dial_proxied(
        &self,
        proxy: &str,
        host: &str,
        port: u16,
        label: &Nameserver,
    ) -> Result<BoxedIo, DnsError> {
        self.require_dialer(proxy, label)?
            .dial(Some(proxy), host, port)
            .await
    }

    fn require_dialer(&self, proxy: &str, label: &Nameserver) -> Result<&dyn DnsDialer, DnsError> {
        let dialer = self.dialer.as_deref().ok_or_else(|| {
            DnsError::Unsupported(format!(
                "DNS upstream `{label}` requires proxy `{proxy}`, but no DNS dialer is configured"
            ))
        })?;
        self.sockets
            .check_delegate(|| dialer.supports_socket_protection(proxy))?;
        Ok(dialer)
    }

    /// Resolve an upstream hostname through the direct bootstrap nameservers.
    pub async fn bootstrap_host(&self, original: &str) -> Result<Vec<IpAddr>, DnsError> {
        let (host, addresses) = self.host_lookup(original);
        if !addresses.is_empty() {
            self.trace_path(None, "server-bootstrap", "hosts");
            return Ok(addresses.to_vec());
        }
        // Only the address list survives a cache hit. An alias and its target
        // must not share it because the alias adds a hop to the CNAME walk.
        let key = original.trim_end_matches('.').to_ascii_lowercase();
        if let Some(addresses) = self.bootstrap_cache_get(&key) {
            self.trace_path(None, "server-bootstrap", "cache");
            return Ok(addresses);
        }
        if self.bootstrap.is_empty() {
            self.trace_path(None, "server-bootstrap", "missing");
            return Err(DnsError::Policy("no explicit DNS server bootstrap"));
        }
        self.trace_path(Some(self.bootstrap.id()), "server-bootstrap", "direct");

        let alias = lookup_alias(original, host)?;
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let mut last_error = None;
        for qtype in [RecordType::A, RecordType::AAAA] {
            let request = build_query(&host, qtype)?;
            let bytes = encode_message_ref(&request)?;
            for server in self.bootstrap.servers() {
                if server.is_proxied() {
                    continue;
                }
                let result = answers::exchange(
                    &request,
                    server,
                    self.connect_timeout + self.read_timeout,
                    self.query_bootstrap_server(server, &bytes),
                )
                .await
                .and_then(|answer| {
                    let addresses = self.lookup_addresses(
                        &answer.message,
                        &host,
                        alias.as_ref(),
                        QueryScope::Bootstrap,
                    )?;
                    Ok((addresses, bootstrap_ttl(&answer.message)))
                });
                match result {
                    Ok((addresses, ttl)) => {
                        if ttl != 0 {
                            self.bootstrap_cache_insert(key, addresses.clone(), ttl);
                        }
                        return Ok(addresses);
                    }
                    Err(error) if error.is_socket_policy_error() => return Err(error),
                    Err(error) => remember_dns_error(&mut last_error, error),
                }
            }
        }

        Err(DnsError::Bootstrap(
            host.clone(),
            Box::new(last_error.unwrap_or(DnsError::NoAddresses(host))),
        ))
    }

    fn bootstrap_cache_get(&self, host: &str) -> Option<Vec<IpAddr>> {
        let now = Instant::now();
        let mut cache = self.bootstrap_cache.lock().ok()?;
        let entry = cache.entries.get(host)?;
        if entry.expires <= now {
            cache.entries.remove(host);
            return None;
        }
        Some(entry.addresses.clone())
    }

    fn bootstrap_cache_insert(&self, host: String, addresses: Vec<IpAddr>, ttl: u32) {
        let Ok(mut cache) = self.bootstrap_cache.lock() else {
            return;
        };
        if cache.entries.len() >= BOOTSTRAP_CACHE_CAPACITY {
            let now = Instant::now();
            cache.entries.retain(|_, entry| entry.expires > now);
            if cache.entries.len() >= BOOTSTRAP_CACHE_CAPACITY
                && let Some(oldest) = cache.entries.keys().next().cloned()
            {
                cache.entries.remove(&oldest);
            }
        }
        cache.entries.insert(
            host,
            BootstrapEntry {
                addresses,
                expires: Instant::now() + Duration::from_secs(u64::from(ttl)),
            },
        );
    }

    async fn tls_connect(
        &self,
        host: &str,
        stream: BoxedIo,
        config: Arc<ClientConfig>,
        label: &Nameserver,
    ) -> Result<tokio_rustls::client::TlsStream<BoxedIo>, DnsError> {
        let server_name = ServerName::try_from(host.to_string()).map_err(|error| {
            DnsError::Invalid(format!("invalid TLS server name `{host}`: {error}"))
        })?;
        let connector = TlsConnector::from(config);
        timeout(self.connect_timeout, connector.connect(server_name, stream))
            .await
            .map_err(|_| {
                DnsError::Unavailable(format!("timeout during TLS handshake with {label}"))
            })?
            .map_err(|error| {
                let temporary = (is_transient_connection_error(error.kind())
                    || is_tls_handshake_eof(&error))
                    && !error
                        .get_ref()
                        .is_some_and(|cause| cause.is::<rustls::Error>());
                DnsError::Upstream {
                    context: format!("TLS handshake with {label} failed"),
                    source: Box::new(error),
                    temporary,
                }
            })
    }

    async fn exchange_stream<S>(&self, stream: &mut S, request: &[u8]) -> Result<Vec<u8>, DnsError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if request.len() > u16::MAX as usize {
            return Err(DnsError::Invalid(
                "DNS request is larger than 65535 bytes".to_string(),
            ));
        }
        let exchange = async {
            stream
                .write_all(&(request.len() as u16).to_be_bytes())
                .await?;
            stream.write_all(request).await?;
            let mut length = [0u8; 2];
            stream.read_exact(&mut length).await?;
            let length = u16::from_be_bytes(length) as usize;
            if length == 0 {
                return Err(DnsError::Invalid("empty DNS TCP response".to_string()));
            }
            let mut response = vec![0u8; length];
            stream.read_exact(&mut response).await?;
            Ok(response)
        };
        timeout(self.read_timeout, exchange)
            .await
            .map_err(|_| DnsError::Unavailable("timeout reading DNS response".to_string()))?
    }

    async fn exchange_https<S>(
        &self,
        stream: &mut S,
        host: &str,
        port: u16,
        path: &str,
        request: &[u8],
    ) -> Result<Vec<u8>, DnsError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let host_header = host_header(host, port);
        let head = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             Accept: application/dns-message\r\n\
             Content-Type: application/dns-message\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n",
            request.len()
        );
        let exchange = async {
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(request).await?;
            read_http_response(stream).await
        };
        timeout(self.read_timeout, exchange)
            .await
            .map_err(|_| DnsError::Unavailable("timeout reading DoH response".to_string()))?
    }

    async fn query_udp_proxied(
        &self,
        proxy: &str,
        host: &str,
        port: u16,
        route: &UpstreamRoute,
        request: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        let label = &route.server;
        if request.len() > MAX_DNS_DATAGRAM_BYTES {
            return Err(DnsError::Invalid(format!(
                "DNS datagram request exceeds {MAX_DNS_DATAGRAM_BYTES} bytes"
            )));
        }
        let dialer = self.require_dialer(proxy, label)?;
        let mut session = timeout(self.connect_timeout, dialer.dial_udp(proxy, host, port))
            .await
            .map_err(|_| {
                DnsError::Unavailable(format!("timeout connecting to {label} over UDP"))
            })??;
        route.check_session(session.as_ref())?;
        let response = timeout(self.read_timeout, async {
            session.send(request).await?;
            session.recv().await
        })
        .await
        .map_err(|_| DnsError::Unavailable(format!("timeout exchanging UDP DNS with {label}")))??;
        if response.len() > MAX_DNS_DATAGRAM_BYTES {
            return Err(DnsError::Invalid(format!(
                "DNS datagram response from {label} exceeds {MAX_DNS_DATAGRAM_BYTES} bytes"
            )));
        }
        if !is_truncated(&response) {
            return Ok(response);
        }
        // A truncated body may not be parseable, so validate the header before retrying.
        if response.len() < 12 || response[2] & 0x80 == 0 || response.get(..2) != request.get(..2) {
            return Err(DnsError::Invalid(format!(
                "invalid truncated UDP DNS response from {label}"
            )));
        }

        let proxy = if route.pinned {
            proxy
        } else {
            session.tcp_proxy().unwrap_or(proxy)
        }
        .to_owned();
        let peer_ip = session.tcp_peer_ip().map(|ip| ip.to_string());
        drop(session);
        let host = peer_ip.as_deref().unwrap_or(host);
        let mut stream = timeout(
            self.connect_timeout,
            self.dial_proxied(&proxy, host, port, label),
        )
        .await
        .map_err(|_| {
            DnsError::Unavailable(format!("timeout connecting to {label} for TCP retry"))
        })??;
        self.exchange_stream(&mut stream, request).await
    }

    async fn query_udp(&self, address: SocketAddr, request: &[u8]) -> Result<Vec<u8>, DnsError> {
        let socket = bind_udp_socket(address, self.mark, &self.sockets)?;
        socket.connect(&address.into())?;
        let socket = UdpSocket::from_std(socket.into())?;

        timeout(self.read_timeout, socket.send(request))
            .await
            .map_err(|_| DnsError::Unavailable(format!("timeout sending to {address}")))??;
        let mut buffer = vec![0u8; MAX_DNS_DATAGRAM_BYTES];
        let length = timeout(self.read_timeout, socket.recv(&mut buffer))
            .await
            .map_err(|_| DnsError::Unavailable(format!("timeout querying {address}")))??;
        if length == 0 {
            return Err(DnsError::Resolve(format!("empty response from {address}")));
        }
        buffer.truncate(length);
        Ok(buffer)
    }

    async fn connect_tcp_direct(&self, address: SocketAddr) -> Result<TcpStream, DnsError> {
        let mark = self.mark;
        let connect = async move {
            let socket = Socket::new(
                Domain::for_address(address),
                Type::STREAM,
                Some(Protocol::TCP),
            )?;
            self.sockets.protect(&socket, mark)?;
            socket.set_nonblocking(true)?;
            if let Some(mark) = mark {
                socket
                    .set_mark(mark)
                    .map_err(|error| DnsError::SocketMark(Arc::new(error)))?;
            }
            #[cfg(target_os = "linux")]
            self.sockets.bind_egress(&socket, address)?;
            match socket.connect(&address.into()) {
                Ok(()) => {}
                Err(error)
                    if error.raw_os_error() == Some(libc::EINPROGRESS)
                        || error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(DnsError::Io(error)),
            }
            let stream = TcpStream::from_std(socket.into())?;
            stream.writable().await?;
            if let Some(error) = stream.take_error()? {
                return Err(DnsError::Io(error));
            }
            Ok(stream)
        };
        timeout(self.connect_timeout, connect)
            .await
            .map_err(|_| DnsError::Unavailable(format!("timeout connecting to {address}")))?
    }

    async fn query_tcp_direct(
        &self,
        address: SocketAddr,
        request: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        let mut stream = self.connect_tcp_direct(address).await?;
        self.exchange_stream(&mut stream, request).await
    }

    #[cfg(not(target_os = "linux"))]
    fn record_answers(&self, message: &Message, alias: Option<&Name>) {
        let Some(query) = answers::address_question(message) else {
            return;
        };
        if message.metadata.response_code != ResponseCode::NoError {
            return;
        }
        let answers::TerminalAnswer::Address(owner, ttl) =
            answers::terminal_answer(query.name(), &message.answers, alias)
        else {
            return;
        };
        for record in &message.answers {
            if record.dns_class != DNSClass::IN || !record.name.eq_ignore_root(owner) {
                continue;
            }
            let Some(address) = answer_address(record, query.query_type) else {
                continue;
            };
            let domain = normalize_name(owner);
            if domain.is_empty() || self.is_fake_ip(address) {
                continue;
            }
            self.domain_map.insert(address, domain, ttl.min(record.ttl));
        }
        self.domain_map.gc();
    }
}

fn bind_udp_socket(
    address: SocketAddr,
    mark: Option<u32>,
    sockets: &OutboundSockets,
) -> Result<Socket, DnsError> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    sockets.protect(&socket, mark)?;
    socket.set_nonblocking(true)?;
    if let Some(mark) = mark {
        socket
            .set_mark(mark)
            .map_err(|error| DnsError::SocketMark(Arc::new(error)))?;
    }
    #[cfg(target_os = "linux")]
    sockets.bind_egress(&socket, address)?;
    let bind = if address.is_ipv4() {
        SocketAddr::from(([0u8; 4], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    socket.bind(&bind.into())?;
    Ok(socket)
}

fn build_nameserver_set(
    values: &[String],
    respect_rules: bool,
    warnings: &mut Vec<String>,
) -> Result<Option<Arc<NameserverSet>>, DnsError> {
    let mut servers = Vec::with_capacity(values.len());
    for value in values {
        // A fragment parameter is a hint, never a proxy selector. The hints are
        // a bounded count, so a warning never carries a key, a host, or any
        // other configured text.
        let scan = match value.rsplit_once('#') {
            Some((_, fragment)) => scan_fragment(Some(fragment))?,
            None => Default::default(),
        };
        let server = Nameserver::parse_with_rules(value, respect_rules)?;
        // One bounded, name-free warning per category. The categories are
        // independent, so the order of entries cannot suppress one.
        let mut kinds = Vec::with_capacity(2);
        if scan.h3 && !matches!(server.kind, NameserverKind::Https { .. }) {
            kinds.push(
                "DNS server HTTP/3 (h3) hint is only supported on https DoH upstreams; the hint is ignored",
            );
        }
        if scan.other {
            kinds.push("DNS server fragment has unsupported parameters; they are ignored");
        }
        for kind in kinds {
            if !warnings.iter().any(|existing| existing == kind) {
                warnings.push(kind.to_string());
            }
        }
        servers.push(server);
    }
    Ok((!servers.is_empty()).then(|| NameserverSet::new(servers)))
}

fn public_nameserver_set() -> Arc<NameserverSet> {
    NameserverSet::new(vec![
        Nameserver {
            kind: NameserverKind::Udp(SocketAddr::from(([1u8, 1, 1, 1], 53))),
            proxy: None,
            rules: false,
        },
        Nameserver {
            kind: NameserverKind::Udp(SocketAddr::from(([8u8, 8, 8, 8], 53))),
            proxy: None,
            rules: false,
        },
    ])
}

fn build_proxy_resolution_sets(
    proxy_servers: Option<&Arc<NameserverSet>>,
    default_set: Option<&Arc<NameserverSet>>,
    normal: Option<&Arc<NameserverSet>>,
) -> Vec<Arc<NameserverSet>> {
    let mut sets = Vec::new();
    if let Some(set) = proxy_servers {
        push_unique(&mut sets, Arc::clone(set));
    }
    if let Some(set) = default_set {
        push_unique(&mut sets, Arc::clone(set));
    }
    if let Some(set) = normal {
        push_unique(&mut sets, Arc::clone(set));
    }
    sets
}

fn push_unique(sets: &mut Vec<Arc<NameserverSet>>, set: Arc<NameserverSet>) {
    if !sets.iter().any(|existing| existing.id() == set.id()) {
        sets.push(set);
    }
}

fn build_bootstrap(
    default_set: Option<&Arc<NameserverSet>>,
    proxy_servers: Option<&Arc<NameserverSet>>,
    strict: bool,
    system: &SystemResolvers,
) -> Arc<NameserverSet> {
    let mut servers = Vec::new();
    let mut system_servers = system.servers.as_slice();
    // An explicit set is a policy decision. Widening it to public plain DNS
    // would expose bootstrap names outside the configured upstreams.
    let mut explicit = false;
    // Only use endpoints that cannot require recursive hostname bootstrap.
    for set in default_set
        .into_iter()
        .chain(proxy_servers.filter(|_| strict))
    {
        explicit |= !set.is_empty();
        for server in set.servers() {
            // An explicit `#DIRECT` names no hop, so it stays eligible; only a
            // real selector needs a proxied dial and is skipped here.
            if server.effective_proxy().is_some() || server.explicit_rules() {
                continue;
            }
            match &server.kind {
                NameserverKind::Udp(_) | NameserverKind::Tcp(_) => servers.push(Nameserver {
                    kind: server.kind.clone(),
                    proxy: None,
                    rules: false,
                }),
                // DoT to a literal IP needs no hostname bootstrap, so it stays
                // nonrecursive while keeping the query on verified TLS.
                NameserverKind::Tls { host, .. } if host.parse::<IpAddr>().is_ok() => {
                    servers.push(Nameserver {
                        kind: server.kind.clone(),
                        proxy: None,
                        rules: false,
                    });
                }
                NameserverKind::System => {
                    // An explicit `system` entry is honoured in every mode, and
                    // the single take keeps repeated entries from multiplying
                    // the resolver file.
                    servers.extend_from_slice(std::mem::take(&mut system_servers));
                }
                _ => {}
            }
        }
    }
    if servers.is_empty() && !strict && !explicit {
        public_nameserver_set()
    } else {
        NameserverSet::new(servers)
    }
}

fn build_policy(
    options: &ResolverOptions,
    warnings: &mut Vec<String>,
) -> Result<PolicySet, DnsError> {
    let mut builder = PolicySet::builder();
    for (code, matcher) in &options.geosites {
        builder.define_geosite(code, Arc::clone(matcher));
    }
    for (name, matcher) in &options.rule_sets {
        builder.define_rule_set(name, Arc::clone(matcher));
    }
    for (pattern, values) in &options.nameserver_policy {
        match build_nameserver_set(values, options.respect_rules, warnings)? {
            Some(set) => {
                builder.add_rule(pattern.clone(), set);
            }
            None if options.strict => {
                // Even an empty match is terminal: do not expose the question to another set.
                builder.add_rule(pattern.clone(), NameserverSet::new(Vec::new()));
            }
            None => warnings.push(format!(
                "dns.nameserver-policy: rule `{pattern}` has no usable upstreams; skipping it"
            )),
        }
    }
    let policy = builder.build()?;
    warnings.extend(policy.warnings().iter().cloned());
    Ok(policy)
}

fn load_system_resolvers(options: &ResolverOptions, warnings: &mut Vec<String>) -> SystemResolvers {
    let path = options
        .resolv_conf
        .clone()
        .unwrap_or_else(|| PathBuf::from("/etc/resolv.conf"));
    let mut servers = Vec::new();
    match std::fs::metadata(&path) {
        Ok(metadata) if metadata.len() > 1024 * 1024 => {
            warnings.push(format!(
                "system resolver file `{}` is too large; ignoring it",
                path.display()
            ));
        }
        Ok(_) => match std::fs::read_to_string(&path) {
            Ok(text) => {
                for line in text.lines() {
                    let line = line.split(['#', ';']).next().unwrap_or("");
                    let mut fields = line.split_whitespace();
                    if fields.next() != Some("nameserver") {
                        continue;
                    }
                    let Some(value) = fields.next() else {
                        continue;
                    };
                    let value = value.split('%').next().unwrap_or(value);
                    let Ok(address) = value.parse::<IpAddr>() else {
                        continue;
                    };
                    if address.is_loopback() || address.is_unspecified() {
                        continue;
                    }
                    if let Some(listen) = options.listen
                        && (listen.ip() == address
                            || (listen.port() == 53 && listen.ip().is_unspecified()))
                    {
                        continue;
                    }
                    let server = Nameserver {
                        kind: NameserverKind::Udp(SocketAddr::new(address, 53)),
                        proxy: None,
                        rules: false,
                    };
                    if !servers
                        .iter()
                        .any(|existing: &Nameserver| existing.kind == server.kind)
                    {
                        servers.push(server);
                    }
                }
            }
            Err(error) => warnings.push(format!(
                "failed to read system resolvers from `{}`: {error}",
                path.display()
            )),
        },
        Err(error) => warnings.push(format!(
            "failed to stat system resolver file `{}`: {error}",
            path.display()
        )),
    }
    SystemResolvers {
        servers,
        source: path.display().to_string(),
    }
}

fn load_hosts(
    options: &ResolverOptions,
    warnings: &mut Vec<String>,
) -> Result<ResolverHosts, DnsError> {
    let mut files = HostsTable::new();
    if options.use_hosts
        && let Some(path) = &options.hosts_file
    {
        match HostsTable::load_file(path) {
            Ok(table) => files.merge_missing(table),
            Err(error) => warnings.push(format!(
                "failed to load hosts from `{}`: {error}",
                path.display()
            )),
        }
    }
    if options.use_system_hosts {
        let path = options
            .system_hosts_file
            .clone()
            .unwrap_or_else(|| PathBuf::from("/etc/hosts"));
        match HostsTable::load_file(&path) {
            Ok(table) => files.merge_missing(table),
            Err(error) => warnings.push(format!(
                "failed to load system hosts from `{}`: {error}",
                path.display()
            )),
        }
    }
    if options.use_hosts {
        ResolverHosts::new(&options.hosts, &options.host_aliases, files)
    } else {
        ResolverHosts::new(&[], &[], files)
    }
}

fn default_tls_config() -> Arc<ClientConfig> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn with_alpn(base: &ClientConfig, alpn: &[u8]) -> Arc<ClientConfig> {
    let mut config = base.clone();
    config.alpn_protocols = vec![alpn.to_vec()];
    Arc::new(config)
}

fn parse_domain(domain: &str) -> Result<Name, DnsError> {
    if domain.is_ascii() {
        Name::from_ascii(domain)
    } else {
        Name::from_utf8(domain)
    }
    .map_err(|error| DnsError::Invalid(format!("invalid domain `{domain}`: {error}")))
}

fn build_query(domain: &str, qtype: RecordType) -> Result<Message, DnsError> {
    let name = parse_domain(domain)?;
    let mut message = recursive_query(name, qtype);
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    message.set_edns(edns);
    Ok(message)
}

fn recursive_query(name: Name, qtype: RecordType) -> Message {
    let mut message = Message::new(next_id(), MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name, qtype));
    message
}

fn next_id() -> u16 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

fn synth_response(request: &Message, answer: Option<Record>) -> Message {
    let mut response = Message::response(request.metadata.id, request.metadata.op_code);
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.checking_disabled = request.metadata.checking_disabled;
    response.queries = request.queries.clone();
    if let Some(edns) = &request.edns {
        let mut edns = edns.clone();
        edns.set_max_payload(edns.max_payload().max(512));
        response.set_edns(edns);
    }
    if let Some(answer) = answer {
        response.add_answer(answer);
    }
    response
}

fn alias_name(target: &str) -> Result<Name, DnsError> {
    let mut name = Name::from_ascii(target)
        .map_err(|error| DnsError::Invalid(format!("invalid hosts alias `{target}`: {error}")))?;
    name.set_fqdn(true);
    Ok(name)
}

fn hosts_cname(query: &Query, target: Name) -> Record {
    Record::from_rdata(query.name().clone(), HOSTS_TTL, RData::CNAME(CNAME(target)))
}

fn normalize_name(name: &Name) -> String {
    name.to_ascii().trim_end_matches('.').to_ascii_lowercase()
}

/// The mihomo address exchange also handles explicit CNAME questions.
fn fallback_question(request: &Message) -> bool {
    request.metadata.op_code == OpCode::Query
        && matches!(
            request.queries.as_slice(),
            [question] if question.query_class == DNSClass::IN
                && matches!(question.query_type, RecordType::A | RecordType::AAAA | RecordType::CNAME)
        )
}

/// Addresses the `fallback-filter` country check never treats as foreign.
///
/// This mirrors the reference's private, loopback, link-local, multicast and
/// unspecified exemption, so a local answer from a LAN or policy resolver is
/// not mistaken for a polluted one. Shared address space (100.64.0.0/10),
/// documentation ranges and reserved ranges stay comparable on purpose.
fn is_local_answer(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => {
            address.is_loopback()
                || address.is_private()
                || address.is_link_local()
                || address.is_multicast()
                || address.is_unspecified()
        }
        IpAddr::V6(address) => {
            address.is_loopback()
                || address.is_unspecified()
                || address.is_unique_local()
                || address.is_unicast_link_local()
                || address.is_multicast()
        }
    }
}

fn encode_message(message: Message) -> Result<Vec<u8>, DnsError> {
    message
        .to_vec()
        .map_err(|error| DnsError::Invalid(error.to_string()))
}

fn encode_message_ref(message: &Message) -> Result<Vec<u8>, DnsError> {
    message
        .to_vec()
        .map_err(|error| DnsError::Invalid(error.to_string()))
}

#[cfg(test)]
fn extract_addresses(message: &Message, qtype: RecordType) -> Vec<IpAddr> {
    message
        .answers
        .iter()
        .filter_map(|record| answer_address(record, qtype))
        .collect()
}

fn answer_address(record: &Record, qtype: RecordType) -> Option<IpAddr> {
    match (&record.data, qtype) {
        (RData::A(address), RecordType::A) => Some(IpAddr::V4(address.0)),
        (RData::AAAA(address), RecordType::AAAA) => Some(IpAddr::V6(address.0)),
        _ => None,
    }
}

fn lookup_alias(original: &str, host: &str) -> Result<Option<Name>, DnsError> {
    (original != host)
        .then(|| Name::from_str_relaxed(original))
        .transpose()
        .map_err(|error| DnsError::Invalid(format!("invalid hosts alias: {error}")))
}

/// Failures that may be retried on another bootstrap address or over
/// HTTP/1.1: only transport-level errors are retryable. Certificate, routing
/// policy, malformed-body and HTTP-status failures stay terminal.
fn retryable_h3_transport(error: &DnsError) -> bool {
    matches!(
        error,
        DnsError::Unavailable(_) | DnsError::Io(_) | DnsError::Upstream { .. }
    ) && crate::error::transient_upstream_failure(error)
}

/// Whether a QUIC handshake failed because the peer refused the `h3` ALPN.
/// TLS alerts are encoded as `0x100 | alert`, and 120 is
/// `no_application_protocol`.
fn is_h3_alpn_mismatch(error: &quinn::ConnectionError) -> bool {
    let alert = quinn::TransportErrorCode::crypto(120);
    match error {
        quinn::ConnectionError::TransportError(transport) => transport.code == alert,
        // Some peers report the TLS alert through a CONNECTION_CLOSE frame.
        quinn::ConnectionError::ConnectionClosed(close) => close.error_code == alert,
        _ => false,
    }
}

/// Whether a failed preferred H3 attempt may retry the same upstream over
/// HTTP/1.1. The allowlist excludes certificate, credential, routing-policy,
/// malformed-body and HTTP-status failures; an outbound that cannot carry UDP
/// is a transport-capability failure that the TLS path can still serve.
fn may_fall_back_from_h3(error: &DnsError) -> bool {
    retryable_h3_transport(error) || matches!(error, DnsError::Unsupported(_))
}

fn remember_dns_error(last: &mut Option<DnsError>, error: DnsError) {
    *last = Some(preferred_dns_error(last.take(), error));
}

fn preferred_dns_error(last: Option<DnsError>, error: DnsError) -> DnsError {
    let priority = |error: &DnsError| match error {
        // Skipping an ineligible entry must not hide an actual exchange error.
        DnsError::NoAddresses(_) | DnsError::Policy(_) => 0,
        // A refusal remains hard unless another configured resolver route is
        // waiting for the startup routing table to expand.
        DnsError::Refused(_) => 2,
        DnsError::StartupRoutePending(_) => 3,
        error if error.is_temporary() => 1,
        _ => 4,
    };
    last.filter(|last| priority(last) > priority(&error))
        .unwrap_or(error)
}

fn bootstrap_ttl(message: &Message) -> u32 {
    let ttl = message
        .answers
        .iter()
        .map(|record| record.ttl)
        .min()
        .unwrap_or(BOOTSTRAP_DEFAULT_TTL);
    if ttl == 0 {
        0
    } else {
        ttl.clamp(BOOTSTRAP_MIN_TTL, BOOTSTRAP_MAX_TTL)
    }
}

fn is_truncated(response: &[u8]) -> bool {
    response.len() >= 4 && response[2] & 0x02 != 0
}

fn host_header(host: &str, port: u16) -> String {
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == 443 {
        host
    } else {
        format!("{host}:{port}")
    }
}

async fn read_http_response<S>(stream: &mut S) -> Result<Vec<u8>, DnsError>
where
    S: AsyncRead + Unpin,
{
    let mut reader = BufReader::new(stream);
    let status_line = read_line(&mut reader, 1024).await?;
    let status_text = String::from_utf8_lossy(&status_line);
    let mut fields = status_text.split_whitespace();
    let version = fields.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(DnsError::Invalid(
            "DoH server did not use HTTP/1.1".to_string(),
        ));
    }
    let status = fields
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| DnsError::Invalid("DoH response has no status code".to_string()))?;
    if !(200..=299).contains(&status) {
        return Err(DnsError::Resolve(format!(
            "DoH server returned HTTP status {status}"
        )));
    }

    let mut content_length = None;
    let mut chunked = false;
    let mut header_bytes = 0usize;
    loop {
        let line = read_line(&mut reader, 8192).await?;
        header_bytes += line.len();
        if header_bytes > MAX_HTTP_HEADER_BYTES {
            return Err(DnsError::Invalid(
                "DoH response headers are too large".to_string(),
            ));
        }
        let line = line.strip_suffix(b"\r\n").unwrap_or(&line);
        if line.is_empty() {
            break;
        }
        let text = String::from_utf8_lossy(line);
        let Some((name, value)) = text.split_once(':') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                let length = value.trim().parse::<usize>().map_err(|_| {
                    DnsError::Invalid("DoH response has an invalid Content-Length".to_string())
                })?;
                if length > MAX_DOH_BODY_BYTES {
                    return Err(DnsError::Invalid(format!(
                        "DoH response body exceeds {MAX_DOH_BODY_BYTES} bytes"
                    )));
                }
                content_length = Some(length);
            }
            "transfer-encoding" => {
                chunked = value
                    .split(',')
                    .any(|value| value.trim().eq_ignore_ascii_case("chunked"));
            }
            _ => {}
        }
    }

    if chunked {
        read_chunked(&mut reader).await
    } else if let Some(length) = content_length {
        let mut body = vec![0u8; length];
        reader.read_exact(&mut body).await?;
        Ok(body)
    } else {
        let mut body = Vec::new();
        let mut limited = (&mut reader).take((MAX_DOH_BODY_BYTES + 1) as u64);
        limited.read_to_end(&mut body).await?;
        if body.len() > MAX_DOH_BODY_BYTES {
            return Err(DnsError::Invalid(format!(
                "DoH response body exceeds {MAX_DOH_BODY_BYTES} bytes"
            )));
        }
        Ok(body)
    }
}

async fn read_chunked<R>(reader: &mut R) -> Result<Vec<u8>, DnsError>
where
    R: AsyncBufRead + Unpin,
{
    let mut body = Vec::new();
    loop {
        let line = read_line(reader, 1024).await?;
        let line = line.strip_suffix(b"\r\n").unwrap_or(&line);
        let text = String::from_utf8_lossy(line);
        let size_text = text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| DnsError::Invalid("invalid DoH chunk size".to_string()))?;
        if size == 0 {
            for _ in 0..MAX_TRAILER_LINES {
                let trailer = read_line(reader, 8192).await?;
                if trailer == b"\r\n" || trailer == b"\n" {
                    return Ok(body);
                }
            }
            return Err(DnsError::Invalid(
                "DoH chunked trailers are too large".to_string(),
            ));
        }
        if body.len() + size > MAX_DOH_BODY_BYTES {
            return Err(DnsError::Invalid(format!(
                "DoH response body exceeds {MAX_DOH_BODY_BYTES} bytes"
            )));
        }
        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk).await?;
        body.extend_from_slice(&chunk);
        let terminator = read_line(reader, 2).await?;
        if terminator != b"\r\n" && terminator != b"\n" {
            return Err(DnsError::Invalid(
                "invalid DoH chunk terminator".to_string(),
            ));
        }
    }
}

async fn read_line<R>(reader: &mut R, max: usize) -> Result<Vec<u8>, DnsError>
where
    R: AsyncBufRead + Unpin,
{
    let mut out = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Err(DnsError::Invalid(
                "unexpected EOF while reading HTTP headers".to_string(),
            ));
        }
        if let Some(position) = available.iter().position(|byte| *byte == b'\n') {
            if out.len() + position + 1 > max {
                return Err(DnsError::Invalid(
                    "HTTP header line is too long".to_string(),
                ));
            }
            out.extend_from_slice(&available[..=position]);
            reader.consume(position + 1);
            return Ok(out);
        }
        if out.len() + available.len() > max {
            return Err(DnsError::Invalid(
                "HTTP header line is too long".to_string(),
            ));
        }
        let length = available.len();
        out.extend_from_slice(available);
        reader.consume(length);
    }
}

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;

#[cfg(all(test, not(target_os = "android")))]
mod protection_tests;

#[cfg(test)]
mod routing_tests;

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use hickory_proto::rr::rdata::A;

    use super::*;

    fn fake_options() -> ResolverOptions {
        let mut options = ResolverOptions::new(["1.1.1.1"]);
        options.mode = DnsMode::FakeIp;
        options.fake_ip_range = Some("198.18.0.0/15".parse().expect("range"));
        options.fake_ip_filter = vec!["+.lan".to_string()];
        options.fake_ip_answer_ttl = 1;
        options
    }

    fn query_bytes(domain: &str, qtype: RecordType) -> Vec<u8> {
        let mut message = Message::new(7, MessageType::Query, OpCode::Query);
        message.add_query(Query::query(Name::from_ascii(domain).expect("name"), qtype));
        message.to_vec().expect("encode")
    }

    #[test]
    fn fake_ip_range_reports_the_active_network() {
        for (mode, configured, expected) in [
            (DnsMode::FakeIp, None, Some(DEFAULT_FAKE_IP_RANGE)),
            (DnsMode::FakeIp, Some("192.0.2.1/24"), Some("192.0.2.0/24")),
            (DnsMode::Normal, Some("192.0.2.1/24"), None),
        ] {
            let mut options = fake_options();
            options.mode = mode;
            options.fake_ip_range = configured.map(|net| net.parse().unwrap());
            let resolver = Resolver::new(options).unwrap();
            assert_eq!(
                resolver.fake_ip_range().unwrap(),
                expected.map(|net| net.parse().unwrap())
            );
        }
    }

    #[tokio::test]
    async fn fake_ip_answers_are_stable_and_reversible() {
        let resolver = Resolver::new(fake_options()).expect("resolver");
        let request = query_bytes("example.com.", RecordType::A);
        let first = resolver.query(&request).await.expect("first");
        let second = resolver.query(&request).await.expect("second");
        assert_eq!(first, second);

        let message = Message::from_vec(&first).expect("parse");
        let answer = message.answers[0].data.clone();
        let RData::A(A(address)) = answer else {
            panic!("expected A answer");
        };
        assert_eq!(
            resolver.domain_for_ip(IpAddr::V4(address)).as_deref(),
            Some("example.com")
        );
        assert!(resolver.is_fake_ip(IpAddr::V4(address)));
        assert_eq!(message.answers[0].ttl, 1);
        assert_eq!(
            resolver.fake_ip_for("example.com"),
            Some(IpAddr::V4(address))
        );
    }

    #[test]
    fn staged_resolver_sees_queries_and_flushes_before_publication() {
        let options = || {
            let mut options = fake_options();
            options.fake_ip_range = Some("198.18.0.1/32".parse().expect("single address"));
            options.fake_ip_answer_ttl = 60;
            options
        };
        let active = Resolver::new(options()).expect("active resolver");
        let staged = Resolver::new_with_fake_ip_from(options(), Some(&active)).expect("candidate");
        let address = active.fake_ip_for("cached.test").expect("fake address");
        assert_eq!(
            staged.domain_for_ip(address).as_deref(),
            Some("cached.test")
        );
        active.flush_fake_ip().expect("flush active resolver");
        assert!(staged.domain_for_ip(address).is_none());
        assert!(staged.try_fake_ip_for("other.test").is_err());
    }

    #[tokio::test]
    async fn fake_ip_handoff_retires_provider_handles_and_rejects_late_queries() {
        let original = Resolver::new(fake_options()).expect("original");
        let provider =
            Resolver::new_with_fake_ip_from(fake_options(), Some(&original)).expect("provider");
        let live = Resolver::new(fake_options()).expect("candidate");
        let cached = original
            .fake_ip_for("cached.test")
            .expect("answer during staging");
        live.inherit_fake_ip(&provider);
        let request = query_bytes("late.test.", RecordType::A);
        for old in [&original, &provider] {
            assert_eq!(old.fake_ip_for("cached.test"), None);
            let bytes = old.query(&request).await.expect("retired response");
            let response = Message::from_vec(&bytes).expect("DNS response");
            assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
            assert!(response.answers.is_empty());
        }
        assert_eq!(live.fake_ip_for("cached.test"), Some(cached));
        let bytes = live.query(&request).await.expect("live response");
        let response = Message::from_vec(&bytes).expect("DNS response");
        let late = extract_addresses(&response, RecordType::A)[0];
        assert_ne!(late, cached);
        assert_eq!(live.domain_for_ip(late).as_deref(), Some("late.test"));
        assert_eq!(original.domain_for_ip(late), None);
        live.flush_fake_ip().expect("flush current resolver");
        assert_eq!(live.domain_for_ip(cached), None);
        assert_eq!(
            original.domain_for_ip(cached).as_deref(),
            Some("cached.test")
        );
    }

    #[tokio::test]
    async fn fake_ip_handoff_rechecks_filters_and_hosts_and_reserves_dropped_answers() {
        let mut options = fake_options();
        options.fake_ip_range = Some("198.18.0.0/30".parse().expect("two hosts"));
        options.fake_ip_answer_ttl = 60;
        let old = Resolver::new(options).expect("old");
        let blocked = old.fake_ip_for("blocked.test").expect("first");
        let hosted = old.fake_ip_for("hosted.test").expect("second");
        let mut options = fake_options();
        options.fake_ip_range = Some("198.18.0.1/30".parse().expect("same pool"));
        options.fake_ip_filter.push("blocked.test".into());
        options.use_hosts = true;
        options
            .hosts
            .push(("hosted.test".into(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
        let live = Resolver::new(options).expect("new");
        live.inherit_fake_ip(&old);
        assert_eq!(live.domain_for_ip(blocked), None);
        assert_eq!(live.domain_for_ip(hosted), None);
        assert_eq!(live.fake_ip_for("blocked.test"), None);
        assert!(live.try_fake_ip_for("other.test").is_err());
        assert_eq!(old.domain_for_ip(blocked).as_deref(), Some("blocked.test"));
        assert_eq!(old.domain_for_ip(hosted).as_deref(), Some("hosted.test"));
        let bytes = live
            .query(&query_bytes("hosted.test.", RecordType::A))
            .await
            .expect("hosts");
        let response = Message::from_vec(&bytes).expect("DNS response");
        assert_eq!(
            extract_addresses(&response, RecordType::A),
            [IpAddr::V4(Ipv4Addr::LOCALHOST)]
        );
    }

    #[test]
    fn restoring_a_snapshot_cannot_reactivate_an_empty_retired_fake_ip_resolver() {
        let old = Resolver::new(fake_options()).expect("old");
        let live = Resolver::new(fake_options()).expect("live");
        live.inherit_fake_ip(&old);
        let (_, snapshot) = live
            .fake_ip_snapshot(None)
            .expect("snapshot")
            .expect("enabled");
        assert!(old.restore_fake_ip(snapshot).is_err());
        assert_eq!(old.fake_ip_for("late.test"), None);
        assert!(live.fake_ip_for("live.test").is_some());
    }

    #[tokio::test]
    async fn flushed_single_address_pool_returns_servfail_and_preserves_real_dns() {
        let mut options = fake_options();
        options.fake_ip_range = Some("198.18.0.1/32".parse().expect("single address"));
        options.fake_ip_answer_ttl = 60;
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("upstream");
        options.nameservers = vec![format!(
            "udp://{}",
            upstream.local_addr().expect("upstream address")
        )];
        options.use_hosts = false;
        options.use_system_hosts = false;
        let resolver = Resolver::new(options).expect("resolver");
        let real_query = query_bytes("real.lan.", RecordType::A);
        let server = tokio::spawn(async move {
            let mut buf = [0; 512];
            let (len, peer) = upstream.recv_from(&mut buf).await.expect("upstream query");
            let request = Message::from_vec(&buf[..len]).expect("parse query");
            let record = Record::from_rdata(
                request.queries[0].name().clone(),
                60,
                RData::A(A(Ipv4Addr::LOCALHOST)),
            );
            let answer = synth_response(&request, Some(record))
                .to_vec()
                .expect("encode answer");
            upstream
                .send_to(&answer, peer)
                .await
                .expect("upstream answer");
        });
        let real_answer = resolver.query(&real_query).await.expect("real answer");
        timeout(Duration::from_secs(2), server)
            .await
            .expect("upstream timeout")
            .expect("upstream served one request");
        let old = resolver.fake_ip_for("old.test").expect("fake address");
        resolver.flush_fake_ip().expect("flush");
        assert!(resolver.domain_for_ip(old).is_none());
        assert!(resolver.is_fake_ip(old));
        assert_eq!(
            resolver
                .domain_map()
                .lookup(&IpAddr::V4(Ipv4Addr::LOCALHOST))
                .as_deref(),
            Some("real.lan")
        );
        let cached = resolver.query(&real_query).await.expect("cached answer");
        let cached_message = Message::from_vec(&cached).expect("parse cached reply");
        let original = Message::from_vec(&real_answer).expect("parse first reply");
        assert_eq!(cached_message.queries, original.queries);
        assert_eq!(cached_message.answers.len(), original.answers.len());
        for (cached, original) in cached_message.answers.iter().zip(&original.answers) {
            assert_eq!(cached.name, original.name);
            assert_eq!(cached.data, original.data);
            // A hit replays the cached answer with its remaining lifetime.
            assert!(cached.ttl < original.ttl);
        }

        let response = resolver
            .query(&query_bytes("new.test.", RecordType::A))
            .await
            .expect("DNS response");
        let message = Message::from_vec(&response).expect("parse");
        assert_eq!(message.metadata.response_code, ResponseCode::ServFail);
        assert!(message.answers.is_empty());
        assert!(resolver.domain_for_ip(old).is_none());
    }

    #[tokio::test]
    async fn fake_ip_aaaa_svcb_and_https_answers_are_empty() {
        let mut resolver = Resolver::new(fake_options()).expect("resolver");
        // Make accidental forwarding fail without contacting a real upstream.
        resolver.normal = NameserverSet::new(Vec::new());
        for qtype in [RecordType::AAAA, RecordType::SVCB, RecordType::HTTPS] {
            let request = build_query("example.test.", qtype).expect("query");
            let response = resolver
                .query(&request.to_vec().expect("encode"))
                .await
                .unwrap_or_else(|error| panic!("expected local {qtype} response: {error}"));
            let message = Message::from_vec(&response).expect("parse");
            assert_eq!(message.metadata.message_type, MessageType::Response);
            assert_eq!(message.metadata.id, request.metadata.id);
            assert_eq!(message.queries, request.queries);
            assert_eq!(message.metadata.response_code, ResponseCode::NoError);
            assert!(message.answers.is_empty(), "unexpected {qtype} answers");
        }
    }

    #[test]
    fn fake_ip_forwards_svcb_and_https_for_filtered_names_and_redir_host() {
        for (mode, filter, name) in [
            (DnsMode::FakeIp, FakeIpFilterMode::Blacklist, "printer.lan"),
            (DnsMode::FakeIp, FakeIpFilterMode::Whitelist, "example.test"),
            (DnsMode::Normal, FakeIpFilterMode::Blacklist, "example.test"),
        ] {
            let mut options = fake_options();
            options.mode = mode;
            options.fake_ip_filter_mode = filter;
            let resolver = Resolver::new(options).expect("resolver");
            for qtype in [RecordType::SVCB, RecordType::HTTPS] {
                let request = build_query(name, qtype).expect("query");
                assert!(resolver.fake_response(&request, name).is_none());
            }
        }
    }

    #[tokio::test]
    async fn fake_ip_filter_blacklists_matching_domains() {
        let resolver = Resolver::new(fake_options()).expect("resolver");
        assert!(resolver.fake_ip_for("example.com").is_some());
        assert!(resolver.fake_ip_for("printer.lan").is_none());
        let mut options = fake_options();
        options.fake_ip_filter_mode = FakeIpFilterMode::Whitelist;
        let resolver = Resolver::new(options).expect("resolver");
        assert!(resolver.fake_ip_for("example.com").is_none());
        assert!(resolver.fake_ip_for("printer.lan").is_some());
    }

    #[tokio::test]
    async fn fake_ip_filter_uses_compiled_geosite_matcher() {
        let mut options = fake_options();
        options.fake_ip_filter = vec!["geosite:private".to_string()];
        let matcher = DomainMatcher::new()
            .build_with_regexes([r"^printer[0-9]+\.lan$"])
            .expect("compile regex-only geosite");
        options
            .geosites
            .insert("private".to_string(), Arc::new(matcher));
        let mut unrelated = DomainMatcher::new();
        unrelated.push_suffix("example.com");
        options
            .geosites
            .insert("unrelated".to_string(), Arc::new(unrelated.build()));
        let resolver = Resolver::new(options).expect("resolver");
        assert!(resolver.fake_ip_for("PRINTER12.LAN.").is_none());
        assert!(resolver.fake_ip_for("printer.lan").is_some());
        assert!(resolver.fake_ip_for("example.com").is_some());
    }

    #[test]
    fn fake_ip_filter_uses_rule_set_matcher() {
        let mut matcher = DomainMatcher::new();
        matcher.push_suffix("blocked.test");
        let mut options = fake_options();
        options.fake_ip_filter = vec!["rule-set:Names".to_string()];
        options
            .rule_sets
            .insert("Names".to_string(), Arc::new(matcher.build()));
        let resolver = Resolver::new(options).expect("resolver");
        assert!(resolver.fake_ip_for("blocked.test").is_none());
        assert!(resolver.fake_ip_for("allowed.test").is_some());

        let mut mismatch = fake_options();
        mismatch.fake_ip_filter = vec!["rule-set:names".to_string()];
        mismatch
            .rule_sets
            .insert("Names".to_string(), Arc::new(DomainMatcher::new().build()));
        assert!(Resolver::new(mismatch).is_err());
    }

    #[test]
    fn nameserver_policy_uses_rule_set_matcher() {
        let mut matcher = DomainMatcher::new();
        matcher.push_suffix("blocked.test");
        let mut options = ResolverOptions::new(["1.1.1.1"]);
        options
            .rule_sets
            .insert("Names".to_string(), Arc::new(matcher.build()));
        options.nameserver_policy =
            vec![("rule-set:Names".to_string(), vec!["192.0.2.1".to_string()])];

        let policy = build_policy(&options, &mut Vec::new()).expect("policy");
        assert!(policy.match_domain("www.blocked.test").is_some());
        assert!(policy.match_domain("allowed.test").is_none());
    }

    #[tokio::test]
    async fn hosts_answers_come_before_upstreams() {
        let path = std::env::temp_dir().join(format!(
            "xudao-hosts-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = std::fs::File::create(&path).expect("create hosts");
        writeln!(file, "192.0.2.44 hosts.example").expect("write hosts");
        drop(file);

        let mut options = ResolverOptions::new(Vec::<String>::new());
        options.use_hosts = true;
        options.hosts_file = Some(path.clone());
        let resolver = Resolver::new(options).expect("resolver");
        let addresses = resolver
            .resolve("hosts.example", RecordType::A)
            .await
            .expect("resolve");
        assert_eq!(addresses, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 44))]);
        assert_eq!(
            resolver
                .domain_map()
                .lookup(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 44)))
                .as_deref(),
            Some("hosts.example")
        );
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn configured_hosts_patterns_answer_before_fake_ip() {
        let mut options = fake_options();
        options.use_hosts = true;
        options.hosts = vec![(
            "*.Example.".to_string(),
            vec![
                "192.0.2.44".parse().expect("ip"),
                "2001:db8::44".parse().expect("ip"),
            ],
        )];
        let resolver = Resolver::new(options).expect("resolver");

        let response = resolver
            .query(&query_bytes("hosts.example.", RecordType::A))
            .await
            .expect("A answer");
        let message = Message::from_vec(&response).expect("parse");
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].ttl, HOSTS_TTL);
        let RData::A(A(address)) = message.answers[0].data else {
            panic!("expected A answer");
        };
        assert_eq!(address, Ipv4Addr::new(192, 0, 2, 44));
        let address = IpAddr::V4(address);
        assert!(!resolver.is_fake_ip(address));
        assert_eq!(
            resolver.domain_map().lookup(&address).as_deref(),
            Some("hosts.example")
        );

        let response = resolver
            .query(&query_bytes("hosts.example.", RecordType::AAAA))
            .await
            .expect("AAAA answer");
        let message = Message::from_vec(&response).expect("parse");
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].ttl, HOSTS_TTL);
        let RData::AAAA(AAAA(address)) = message.answers[0].data else {
            panic!("expected AAAA answer");
        };
        assert_eq!(address, Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x44));
    }

    #[tokio::test]
    async fn configured_hosts_are_ignored_when_use_hosts_is_false() {
        let mut options = fake_options();
        options.use_hosts = false;
        options.hosts = vec![(
            "example.com".to_string(),
            vec!["192.0.2.44".parse().expect("ip")],
        )];
        let resolver = Resolver::new(options).expect("resolver");

        let response = resolver
            .query(&query_bytes("example.com.", RecordType::A))
            .await
            .expect("fake answer");
        let message = Message::from_vec(&response).expect("parse");
        let RData::A(A(address)) = message.answers[0].data else {
            panic!("expected A answer");
        };
        assert!(resolver.is_fake_ip(IpAddr::V4(address)));
    }

    #[tokio::test]
    async fn configured_hosts_answer_fake_ip_filtered_names() {
        let mut options = fake_options();
        options.use_hosts = true;
        options.fake_ip_filter = vec!["+.lan".to_string()];
        options.hosts = vec![(
            "printer.lan".to_string(),
            vec!["192.0.2.50".parse().expect("ip")],
        )];
        let resolver = Resolver::new(options).expect("resolver");

        let response = resolver
            .query(&query_bytes("printer.lan.", RecordType::A))
            .await
            .expect("hosts answer");
        let message = Message::from_vec(&response).expect("parse");
        let RData::A(A(address)) = message.answers[0].data else {
            panic!("expected A answer");
        };
        assert_eq!(address, Ipv4Addr::new(192, 0, 2, 50));
        assert!(!resolver.is_fake_ip(IpAddr::V4(address)));
    }

    #[test]
    fn fake_answer_ttl_is_clamped() {
        let mut options = fake_options();
        options.fake_ip_answer_ttl = 0;
        let resolver = Resolver::new(options).expect("resolver");
        assert_eq!(resolver.fake_answer_ttl(), 1);
        let mut options = fake_options();
        options.fake_ip_answer_ttl = 500;
        let resolver = Resolver::new(options).expect("resolver");
        assert_eq!(resolver.fake_answer_ttl(), 60);
    }

    #[test]
    fn doh_host_header_includes_non_default_port() {
        assert_eq!(host_header("dns.example", 443), "dns.example");
        assert_eq!(host_header("dns.example", 8443), "dns.example:8443");
        assert_eq!(host_header("::1", 443), "[::1]");
        assert_eq!(host_header("::1", 8443), "[::1]:8443");
    }

    #[test]
    fn proxied_udp_upstreams_are_retained() {
        let resolver =
            Resolver::new(ResolverOptions::new(["udp://1.1.1.1#proxy"])).expect("resolver");
        assert_eq!(resolver.normal.servers().len(), 1);
        assert_eq!(
            resolver.normal.servers()[0].to_string(),
            "udp://1.1.1.1:53#proxy"
        );
    }

    #[test]
    fn system_resolvers_ignore_loopback_and_own_address() {
        let path = std::env::temp_dir().join(format!(
            "xudao-resolv-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(
            &path,
            "# comment\nnameserver 127.0.0.1\nnameserver ::1\nnameserver 127.0.0.53\nnameserver 192.0.2.53\n",
        )
        .expect("write resolv.conf");

        let options = ResolverOptions {
            resolv_conf: Some(path.clone()),
            ..ResolverOptions::default()
        };
        let mut warnings = Vec::new();
        let system = load_system_resolvers(&options, &mut warnings);
        assert!(warnings.is_empty(), "warnings: {warnings:?}");
        assert_eq!(system.servers.len(), 1);
        assert!(matches!(
            &system.servers[0].kind,
            NameserverKind::Udp(address)
                if address.ip() == IpAddr::from([192, 0, 2, 53])
        ));
        let _ = std::fs::remove_file(path);
    }
}
