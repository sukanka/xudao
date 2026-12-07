use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use xudao_config::{
    Config, DIRECT, GroupKind, InboundProtocols, Mode, Outbound as ConfigOutbound, ProxyGroup,
    REJECT, WsOptions as ConfigWsOptions,
};
use xudao_dns::{DnsService, DomainMap, Options as DnsOptions, parse_upstreams};
use xudao_proxy::probe;
use xudao_proxy::{
    ConnectionMeta, Hysteria2Outbound, Outbound as ProxyOutbound, ProxyError, Target,
    TrafficHandler, WsOptions as ProxyWsOptions,
};
use xudao_rules::{Engine as RuleEngine, Flow, Network};

use crate::health::{
    DEFAULT_HEALTH_INTERVAL, DEFAULT_HEALTH_TOLERANCE_MS, DEFAULT_HEALTH_URL, HealthState,
};
use crate::tracker::{ConnectionInfo, MAX_TRACKED_CONNECTIONS, Tracker};

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("failed to bind inbound `{name}` on {addr}: {source}")]
    Bind {
        name: String,
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("no inbound listeners are configured")]
    NoInbounds,
    #[error("unsupported runtime feature: {0}")]
    Unsupported(String),
    #[error("failed to start transparent inbound `{name}`: {source}")]
    DataPath {
        name: String,
        #[source]
        source: xudao_datapath::DataPathError,
    },
    #[error("failed to start DNS service: {source}")]
    Dns {
        #[source]
        source: xudao_dns::DnsError,
    },
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
}

pub struct Engine {
    config: Config,
    rules: RuleEngine,
    outbounds: BTreeMap<String, ProxyOutbound>,
    groups: BTreeMap<String, ProxyGroup>,
    group_selection: RwLock<HashMap<String, String>>,
    group_counters: RwLock<HashMap<String, AtomicU64>>,
    mode: RwLock<Mode>,
    outbound_mark: Option<u32>,
    domain_map: Arc<DomainMap>,
    health: Arc<HealthState>,
    tracker: Arc<Tracker>,
}

struct Route<'a> {
    outbound_name: &'a str,
    outbound: &'a ProxyOutbound,
    rule: Option<String>,
}

pub struct RunningServer {
    addresses: Vec<(String, SocketAddr)>,
    handles: Vec<JoinHandle<()>>,
    _tproxy: Vec<xudao_datapath::tproxy::TproxyServer>,
    _dns: Option<DnsService>,
}

impl RunningServer {
    pub fn addresses(&self) -> &[(String, SocketAddr)] {
        &self.addresses
    }

    pub fn shutdown(self) {
        for handle in &self.handles {
            handle.abort();
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        for handle in &self.handles {
            handle.abort();
        }
    }
}

impl Engine {
    pub fn new(config: Config) -> Result<Self, CoreError> {
        let mut outbounds = BTreeMap::new();
        for (name, outbound) in &config.outbounds {
            outbounds.insert(name.clone(), convert_outbound(outbound));
        }
        let rules = RuleEngine::new(config.rules.clone());
        let groups = config.groups.clone();
        let outbound_mark = config
            .inbounds
            .iter()
            .any(|inbound| inbound.transparent)
            .then_some(xudao_datapath::MARK);

        for (name, group) in &groups {
            if group.kind != GroupKind::Select {
                let url = group.url.as_deref().unwrap_or(DEFAULT_HEALTH_URL);
                probe::HttpUrl::parse(url).map_err(|error| {
                    CoreError::InvalidConfig(format!(
                        "proxy group `{name}` health check URL is invalid: {error}"
                    ))
                })?;
            }
        }
        let mut group_counters = HashMap::new();
        for (name, group) in &groups {
            if group.kind == GroupKind::LoadBalance {
                group_counters.insert(name.clone(), AtomicU64::new(0));
            }
        }

        let initial_mode = config.mode;
        tracing::debug!(mark = ?outbound_mark, "engine configured");
        Ok(Self {
            config,
            rules,
            outbounds,
            groups,
            group_selection: RwLock::new(HashMap::new()),
            group_counters: RwLock::new(group_counters),
            mode: RwLock::new(initial_mode),
            outbound_mark,
            domain_map: Arc::new(DomainMap::new()),
            health: Arc::new(HealthState::new()),
            tracker: Arc::new(Tracker::new(MAX_TRACKED_CONNECTIONS)),
        })
    }

    pub async fn start(self: Arc<Self>) -> Result<RunningServer, CoreError> {
        if self.config.inbounds.is_empty() {
            return Err(CoreError::NoInbounds);
        }
        if self.config.tun.as_ref().is_some_and(|tun| tun.enable) {
            return Err(CoreError::Unsupported(
                "TUN datapath is not implemented yet; set tun.enable to false".to_string(),
            ));
        }
        if config_has_geo_rules(&self.config.rules) {
            return Err(CoreError::InvalidConfig(
                "GEOIP/GEOSITE rules were not expanded because geo data is unavailable; \
                 set general.geoip_path/general.geosite_path or XUDAO_GEOIP_PATH/XUDAO_GEOSITE_PATH"
                    .to_string(),
            ));
        }

        let dns = if self.config.dns.enable {
            let listen = self
                .config
                .dns
                .listen
                .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 1053)));
            let upstream_values: Vec<String> = self
                .config
                .dns
                .nameservers
                .iter()
                .filter(|server| !server.value.eq_ignore_ascii_case("system"))
                .map(|server| server.value.clone())
                .collect();
            let upstreams =
                parse_upstreams(&upstream_values).map_err(|source| CoreError::Dns { source })?;
            let options = DnsOptions {
                listen,
                upstreams,
                mark: self.outbound_mark,
            };
            Some(
                xudao_dns::start(options, Arc::clone(&self.domain_map))
                    .await
                    .map_err(|source| CoreError::Dns { source })?,
            )
        } else {
            None
        };
        let dns_port = dns
            .as_ref()
            .map(DnsService::listen_addr)
            .map(|addr| addr.port());

        let mut bound = Vec::with_capacity(self.config.inbounds.len());
        for inbound in &self.config.inbounds {
            if inbound.transparent {
                continue;
            }
            let listener =
                TcpListener::bind(inbound.listen)
                    .await
                    .map_err(|source| CoreError::Bind {
                        name: inbound.name.clone(),
                        addr: inbound.listen,
                        source,
                    })?;
            let address = listener.local_addr().map_err(|source| CoreError::Bind {
                name: inbound.name.clone(),
                addr: inbound.listen,
                source,
            })?;
            bound.push((inbound.name.clone(), address, inbound.protocols, listener));
        }

        let mut addresses = Vec::with_capacity(self.config.inbounds.len());
        if let Some(service) = &dns {
            addresses.push(("dns".to_string(), service.listen_addr()));
        }
        let mut tproxy = Vec::new();
        for inbound in &self.config.inbounds {
            if !inbound.transparent {
                continue;
            }
            let handler: Arc<dyn TrafficHandler> = self.clone();
            let server = xudao_datapath::tproxy::start(
                inbound.name.clone(),
                inbound.listen,
                dns_port,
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

        let mut handles = Vec::with_capacity(bound.len());
        for (name, address, protocols, listener) in bound {
            addresses.push((name.clone(), address));
            let handler: Arc<dyn TrafficHandler> = self.clone();
            handles.push(tokio::spawn(async move {
                tracing::info!(inbound = %name, %address, "listening");
                let inbound_name: Arc<str> = Arc::from(name.as_str());
                if let Err(error) = xudao_proxy::serve(
                    listener,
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

        for (name, group) in &self.groups {
            if matches!(
                group.kind,
                GroupKind::UrlTest | GroupKind::Fallback | GroupKind::LoadBalance
            ) {
                let engine = Arc::clone(&self);
                let name = name.clone();
                handles.push(tokio::spawn(async move {
                    engine.run_health_loop(name).await;
                }));
            }
        }

        Ok(RunningServer {
            addresses,
            handles,
            _tproxy: tproxy,
            _dns: dns,
        })
    }

    fn select<'a>(
        &'a self,
        target: &Target,
        domain: Option<&str>,
        meta: &ConnectionMeta,
    ) -> Result<Route<'a>, ProxyError> {
        match self.mode() {
            Mode::Direct => {
                let (outbound_name, outbound) = self.find_outbound(DIRECT).ok_or_else(|| {
                    ProxyError::Protocol("DIRECT outbound is missing".to_string())
                })?;
                Ok(Route {
                    outbound_name,
                    outbound,
                    rule: None,
                })
            }
            Mode::Global => {
                let name = self
                    .groups
                    .keys()
                    .next()
                    .map(String::as_str)
                    .or_else(|| {
                        self.outbounds
                            .keys()
                            .find(|name| {
                                !name.eq_ignore_ascii_case(DIRECT)
                                    && !name.eq_ignore_ascii_case(REJECT)
                            })
                            .map(String::as_str)
                    })
                    .unwrap_or(DIRECT);
                let (outbound_name, outbound) = self
                    .resolve_route(name, 0)
                    .ok_or_else(|| ProxyError::Protocol(format!("outbound `{name}` is missing")))?;
                Ok(Route {
                    outbound_name,
                    outbound,
                    rule: None,
                })
            }
            Mode::Rule => {
                let flow = Flow {
                    domain: domain.or_else(|| target.domain()),
                    dst_ip: target.ip(),
                    dst_port: target.port,
                    src_ip: Some(meta.source.ip()),
                    src_port: meta.source.port(),
                    inbound: Some(meta.inbound.as_ref()),
                    inbound_port: meta.inbound_port,
                    network: Network::Tcp,
                    process_name: None,
                    process_path: None,
                    uid: None,
                };
                let (name, rule) = self.rules.route_with_rule(&flow).ok_or_else(|| {
                    ProxyError::Protocol(format!("no rule matched target {target}"))
                })?;
                let (outbound_name, outbound) = self.resolve_route(name, 0).ok_or_else(|| {
                    ProxyError::Protocol(format!("rule targets unknown outbound `{name}`"))
                })?;
                Ok(Route {
                    outbound_name,
                    outbound,
                    rule: Some(describe_rule(rule)),
                })
            }
        }
    }

    fn find_outbound<'a>(&'a self, name: &str) -> Option<(&'a str, &'a ProxyOutbound)> {
        self.outbounds
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(key, value)| (key.as_str(), value))
    }

    fn find_group<'a>(&'a self, name: &str) -> Option<(&'a str, &'a ProxyGroup)> {
        self.groups
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(key, group)| (key.as_str(), group))
    }

    fn resolve_route<'a>(
        &'a self,
        name: &str,
        depth: usize,
    ) -> Option<(&'a str, &'a ProxyOutbound)> {
        if depth > 16 {
            return None;
        }
        if let Some(outbound) = self.find_outbound(name) {
            return Some(outbound);
        }
        let (canonical, group) = self.find_group(name)?;
        let member = self.choose_member(canonical, group, true)?;
        self.resolve_route(&member, depth + 1)
    }

    fn choose_member(&self, canonical: &str, group: &ProxyGroup, advance: bool) -> Option<String> {
        let first = group.members.first()?.clone();
        match group.kind {
            GroupKind::Select => {
                let selected = self
                    .group_selection
                    .read()
                    .ok()
                    .and_then(|selection| selection.get(canonical).cloned());
                Some(selected.unwrap_or(first))
            }
            GroupKind::UrlTest => {
                if let Some(selected) = self.health.selected(canonical) {
                    if self.member_alive(&selected, 0) {
                        return Some(selected);
                    }
                }
                let mut best: Option<(String, u32)> = None;
                for member in &group.members {
                    if !self.member_alive(member, 0) {
                        continue;
                    }
                    let delay = self.member_delay(member, 0).unwrap_or(u32::MAX);
                    if best.as_ref().is_none_or(|(_, current)| delay < *current) {
                        best = Some((member.clone(), delay));
                    }
                }
                Some(best.map(|(member, _)| member).unwrap_or(first))
            }
            GroupKind::Fallback => Some(
                group
                    .members
                    .iter()
                    .find(|member| self.member_alive(member, 0))
                    .cloned()
                    .unwrap_or(first),
            ),
            GroupKind::LoadBalance => {
                let alive: Vec<&String> = group
                    .members
                    .iter()
                    .filter(|member| self.member_alive(member, 0))
                    .collect();
                let members: Vec<&String> = if alive.is_empty() {
                    group.members.iter().collect()
                } else {
                    alive
                };
                let index = self
                    .group_counters
                    .read()
                    .ok()
                    .and_then(|counters| {
                        counters.get(canonical).map(|counter| {
                            let value = if advance {
                                counter.fetch_add(1, Ordering::Relaxed)
                            } else {
                                counter.load(Ordering::Relaxed)
                            };
                            value as usize
                        })
                    })
                    .unwrap_or(0);
                members
                    .get(index % members.len())
                    .map(|member| (*member).clone())
            }
        }
    }

    fn member_alive(&self, name: &str, depth: usize) -> bool {
        if depth > 16 {
            return false;
        }
        if let Some((canonical, _)) = self.find_outbound(name) {
            return self
                .health
                .get(canonical)
                .map(|entry| entry.alive)
                .unwrap_or(true);
        }
        if let Some((_, group)) = self.find_group(name) {
            return group
                .members
                .iter()
                .any(|member| self.member_alive(member, depth + 1));
        }
        false
    }

    fn member_delay(&self, name: &str, depth: usize) -> Option<u32> {
        if depth > 16 {
            return None;
        }
        if let Some((canonical, _)) = self.find_outbound(name) {
            return self.health.get(canonical).and_then(|entry| entry.delay);
        }
        let (canonical, group) = self.find_group(name)?;
        match group.kind {
            GroupKind::Select => {
                let member = self
                    .group_selection
                    .read()
                    .ok()
                    .and_then(|selection| selection.get(canonical).cloned())
                    .or_else(|| group.members.first().cloned())?;
                self.member_delay(&member, depth + 1)
            }
            GroupKind::Fallback => group
                .members
                .iter()
                .find(|member| self.member_alive(member, depth + 1))
                .and_then(|member| self.member_delay(member, depth + 1))
                .or_else(|| {
                    group
                        .members
                        .first()
                        .and_then(|member| self.member_delay(member, depth + 1))
                }),
            GroupKind::UrlTest | GroupKind::LoadBalance => group
                .members
                .iter()
                .filter(|member| self.member_alive(member, depth + 1))
                .filter_map(|member| self.member_delay(member, depth + 1))
                .min(),
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn mode(&self) -> Mode {
        self.mode
            .read()
            .map(|mode| *mode)
            .unwrap_or(self.config.mode)
    }

    /// Change the routing mode for new connections.
    pub fn set_mode(&self, mode: Mode) -> Result<(), String> {
        let mut current = self
            .mode
            .write()
            .map_err(|_| "routing mode state is poisoned".to_string())?;
        *current = mode;
        Ok(())
    }

    pub fn group_now(&self, name: &str) -> Option<String> {
        let (canonical, group) = self.find_group(name)?;
        self.choose_member(canonical, group, false)
    }

    pub fn health(&self) -> &HealthState {
        &self.health
    }

    pub fn tracker(&self) -> &Tracker {
        &self.tracker
    }

    /// Register a connection manually; primarily useful for tests and embedded
    /// users that relay traffic outside the built-in inbounds.
    pub fn track_connection(
        &self,
        info: ConnectionInfo,
    ) -> Option<crate::tracker::TrackedConnection> {
        self.tracker.track(info)
    }

    /// Whether an outbound or group currently has a healthy route.
    pub fn is_alive(&self, name: &str) -> bool {
        self.member_alive(name, 0)
    }

    /// Latest delay in milliseconds for an outbound or group.
    pub fn delay(&self, name: &str) -> Option<u32> {
        self.member_delay(name, 0)
    }

    /// Whether an outbound or group with this name exists.
    pub fn knows_proxy(&self, name: &str) -> bool {
        self.find_outbound(name).is_some() || self.find_group(name).is_some()
    }

    /// Probe the current route for a proxy or group and record the result.
    pub async fn probe_delay(&self, name: &str, url: &str) -> Result<u32, String> {
        let (outbound_name, outbound) = self
            .resolve_route(name, 0)
            .ok_or_else(|| format!("unknown proxy or group `{name}`"))?;
        let delay = xudao_proxy::probe::http_delay(outbound, url, self.outbound_mark)
            .await
            .map_err(|error| error.to_string())?;
        let millis = u32::try_from(delay.as_millis()).unwrap_or(u32::MAX).max(1);
        let canonical = outbound_name.to_string();
        self.health.record(&canonical, Some(millis));
        Ok(millis)
    }

    /// Health entry for an outbound, including check history.
    pub fn health_entry(&self, name: &str) -> Option<crate::health::MemberHealth> {
        let (canonical, _) = self.find_outbound(name)?;
        self.health.get(canonical)
    }

    pub fn select_group(&self, name: &str, member: &str) -> Result<(), String> {
        let (canonical, group) = self
            .find_group(name)
            .ok_or_else(|| format!("unknown proxy group `{name}`"))?;
        if group.kind != GroupKind::Select {
            return Err(format!("proxy group `{name}` is not a selector"));
        }
        if !group
            .members
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(member))
        {
            return Err(format!("proxy group `{name}` has no member `{member}`"));
        }
        let mut selected = self
            .group_selection
            .write()
            .map_err(|_| "proxy group state is poisoned".to_string())?;
        selected.insert(canonical.to_string(), member.to_string());
        Ok(())
    }

    async fn run_health_loop(self: Arc<Self>, name: String) {
        loop {
            let Some((canonical, group)) = self
                .find_group(&name)
                .map(|(canonical, group)| (canonical.to_string(), group.clone()))
            else {
                return;
            };
            let url = group
                .url
                .clone()
                .unwrap_or_else(|| DEFAULT_HEALTH_URL.to_string());
            let interval = Duration::from_secs(
                group
                    .interval_secs
                    .unwrap_or(DEFAULT_HEALTH_INTERVAL.as_secs()),
            );
            let tolerance = group.tolerance_ms.unwrap_or(DEFAULT_HEALTH_TOLERANCE_MS);
            self.check_group(&canonical, &group, &url, tolerance).await;
            tokio::time::sleep(interval).await;
        }
    }

    async fn check_group(&self, canonical: &str, group: &ProxyGroup, url: &str, tolerance_ms: u64) {
        let targets = self.probe_targets(&group.members);
        if targets.is_empty() {
            return;
        }

        let semaphore = Arc::new(Semaphore::new(16));
        let mut tasks = JoinSet::new();
        for target in targets {
            let Some((outbound_name, outbound)) = self.find_outbound(&target) else {
                continue;
            };
            let outbound = outbound.clone();
            let outbound_name = outbound_name.to_string();
            let url = url.to_string();
            let mark = self.outbound_mark;
            let semaphore = Arc::clone(&semaphore);
            tasks.spawn(async move {
                let _permit = semaphore.acquire_owned().await.ok()?;
                let result = probe::http_delay(&outbound, &url, mark).await;
                Some((outbound_name, result))
            });
        }

        while let Some(joined) = tasks.join_next().await {
            let Ok(Some((name, result))) = joined else {
                continue;
            };
            match result {
                Ok(delay) => {
                    let millis = u32::try_from(delay.as_millis()).unwrap_or(u32::MAX).max(1);
                    self.health.record(&name, Some(millis));
                }
                Err(error) => {
                    tracing::debug!(group = %canonical, outbound = %name, %error, "health check failed");
                    self.health.record(&name, None);
                }
            }
        }

        if group.kind == GroupKind::UrlTest {
            self.refresh_url_test(canonical, group, tolerance_ms);
        }
    }

    fn probe_targets(&self, members: &[String]) -> BTreeSet<String> {
        let mut targets = BTreeSet::new();
        for member in members {
            self.collect_probe_targets(member, 0, &mut targets);
        }
        targets
    }

    fn collect_probe_targets(&self, name: &str, depth: usize, targets: &mut BTreeSet<String>) {
        if depth > 16 {
            return;
        }
        if let Some((canonical, _)) = self.find_outbound(name) {
            targets.insert(canonical.to_string());
            return;
        }
        if let Some((_, group)) = self.find_group(name) {
            for member in &group.members {
                self.collect_probe_targets(member, depth + 1, targets);
            }
        }
    }

    fn refresh_url_test(&self, canonical: &str, group: &ProxyGroup, tolerance_ms: u64) {
        let fastest = group
            .members
            .iter()
            .filter(|member| self.member_alive(member, 0))
            .filter_map(|member| {
                self.member_delay(member, 0)
                    .map(|delay| (member.clone(), delay))
            })
            .min_by_key(|(_, delay)| *delay);
        let Some((fastest_member, fastest_delay)) = fastest else {
            return;
        };
        let tolerance = u32::try_from(tolerance_ms).unwrap_or(u32::MAX);
        let chosen = self
            .health
            .selected(canonical)
            .and_then(|current| {
                if !self.member_alive(&current, 0) {
                    return None;
                }
                let current_delay = self.member_delay(&current, 0).unwrap_or(u32::MAX);
                (current_delay <= fastest_delay.saturating_add(tolerance)).then_some(current)
            })
            .unwrap_or(fastest_member);
        self.health.set_selected(canonical, &chosen);
    }
}

#[async_trait]
impl TrafficHandler for Engine {
    async fn handle_tcp(
        &self,
        target: Target,
        stream: TcpStream,
        meta: ConnectionMeta,
    ) -> xudao_proxy::Result<()> {
        let mapped_domain = target
            .ip()
            .and_then(|address| self.domain_map.lookup(&address));
        let route = self.select(&target, mapped_domain.as_deref(), &meta)?;
        let info = ConnectionInfo {
            source: meta.source,
            inbound: meta.inbound.to_string(),
            inbound_port: meta.inbound_port,
            destination: target.authority(),
            host: mapped_domain
                .clone()
                .or_else(|| target.domain().map(str::to_string)),
            destination_ip: target.ip(),
            destination_port: target.port,
            outbound: route.outbound_name.to_string(),
            rule: route.rule.clone(),
        };
        let tracked = self.tracker.track(info);
        tracing::debug!(%target, outbound = %route.outbound_name, "connecting");
        let remote = route.outbound.connect(&target, self.outbound_mark).await?;
        let (uplink, downlink) = match &tracked {
            Some(connection) => {
                tokio::select! {
                    result = xudao_proxy::relay::relay_counted(
                        stream,
                        remote,
                        connection.upload_counter(),
                        connection.download_counter(),
                    ) => result?,
                    _ = connection.closed() => {
                        tracing::debug!(%target, outbound = %route.outbound_name, "connection closed through the API");
                        (0, 0)
                    }
                }
            }
            None => xudao_proxy::relay::relay(stream, remote).await?,
        };
        drop(tracked);
        tracing::debug!(%target, outbound = %route.outbound_name, uplink, downlink, "connection closed");
        Ok(())
    }
}

fn describe_rule(rule: &xudao_rules::Rule) -> String {
    let payload = rule.payload();
    if payload.is_empty() {
        rule.kind().to_string()
    } else {
        format!("{},{payload}", rule.kind())
    }
}

fn convert_outbound(outbound: &ConfigOutbound) -> ProxyOutbound {
    match outbound {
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
            ws: convert_ws(settings.ws.as_ref()),
        },
        ConfigOutbound::Vless(settings) => ProxyOutbound::Vless {
            server: settings.server.clone(),
            port: settings.port,
            uuid: settings.uuid.clone(),
            tls: settings.tls,
            sni: settings.sni.clone(),
            skip_cert_verify: settings.skip_cert_verify,
            ws: convert_ws(settings.ws.as_ref()),
        },
        ConfigOutbound::Vmess(settings) => ProxyOutbound::Vmess {
            server: settings.server.clone(),
            port: settings.port,
            uuid: settings.uuid.clone(),
            cipher: settings.cipher.clone(),
            tls: settings.tls,
            sni: settings.sni.clone(),
            skip_cert_verify: settings.skip_cert_verify,
            ws: convert_ws(settings.ws.as_ref()),
        },
        ConfigOutbound::Hysteria2(settings) => ProxyOutbound::Hysteria2(Hysteria2Outbound::new(
            &settings.server,
            settings.port,
            &settings.password,
            settings.sni.as_deref(),
            settings.skip_cert_verify,
            settings.obfs_password.as_deref(),
        )),
    }
}

fn convert_ws(options: Option<&ConfigWsOptions>) -> Option<ProxyWsOptions> {
    options.map(|options| ProxyWsOptions {
        path: options.path.clone(),
        host: options.host.clone(),
        headers: options.headers.clone(),
    })
}

fn to_proxy_protocols(protocols: InboundProtocols) -> xudao_proxy::Protocols {
    xudao_proxy::Protocols {
        socks: protocols.socks,
        http: protocols.http,
    }
}

fn config_has_geo_rules(rules: &[xudao_rules::Rule]) -> bool {
    rules.iter().any(|rule| match rule {
        xudao_rules::Rule::GeoIp { .. } | xudao_rules::Rule::GeoSite { .. } => true,
        xudao_rules::Rule::And { rules, .. }
        | xudao_rules::Rule::Or { rules, .. }
        | xudao_rules::Rule::Not { rules, .. } => config_has_geo_rules(rules),
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn url_test_prefers_lowest_delay() {
        let engine = engine(GroupKind::UrlTest, &["DIRECT", "REJECT"]);
        engine.health.record("DIRECT", Some(120));
        engine.health.record("REJECT", Some(20));
        assert_eq!(engine.group_now("auto").as_deref(), Some("REJECT"));
    }

    #[test]
    fn fallback_skips_dead_members() {
        let engine = engine(GroupKind::Fallback, &["DIRECT", "REJECT"]);
        engine.health.record("DIRECT", None);
        engine.health.record("REJECT", Some(30));
        assert_eq!(engine.group_now("auto").as_deref(), Some("REJECT"));

        engine.health.record("REJECT", None);
        assert_eq!(engine.group_now("auto").as_deref(), Some("DIRECT"));
        assert!(!engine.is_alive("auto"));
    }

    #[test]
    fn load_balance_rotates_members() {
        let engine = engine(GroupKind::LoadBalance, &["DIRECT", "REJECT"]);
        let first = engine
            .resolve_route("auto", 0)
            .expect("route")
            .0
            .to_string();
        let second = engine
            .resolve_route("auto", 0)
            .expect("route")
            .0
            .to_string();
        assert_eq!(first, "DIRECT");
        assert_eq!(second, "REJECT");
    }

    #[test]
    fn url_test_tolerance_keeps_current_member() {
        let engine = engine(GroupKind::UrlTest, &["DIRECT", "REJECT"]);
        engine.health.record("DIRECT", Some(100));
        engine.health.record("REJECT", Some(130));
        engine.health.set_selected("auto", "DIRECT");
        let group = engine.groups.get("auto").expect("group");

        engine.refresh_url_test("auto", group, 50);
        assert_eq!(engine.health.selected("auto").as_deref(), Some("DIRECT"));

        engine.health.record("REJECT", Some(10));
        engine.refresh_url_test("auto", group, 50);
        assert_eq!(engine.health.selected("auto").as_deref(), Some("REJECT"));
    }

    #[test]
    fn rule_evaluation_uses_connection_metadata() {
        let config = Config {
            rules: vec![
                xudao_rules::Rule::parse_mihomo("SRC-IP-CIDR,10.0.0.0/8,REJECT").expect("rule"),
                xudao_rules::Rule::parse_mihomo("IN-NAME,mixed,REJECT").expect("rule"),
                xudao_rules::Rule::parse_mihomo("MATCH,DIRECT").expect("rule"),
            ],
            ..Config::default()
        };
        let engine = Engine::new(config).expect("engine");
        let target = Target::parse_authority("example.com:443").expect("target");

        let source_match = ConnectionMeta {
            inbound: Arc::from("tproxy"),
            inbound_port: 7891,
            source: "10.1.2.3:1234".parse().expect("source"),
        };
        assert_eq!(
            engine
                .select(&target, None, &source_match)
                .expect("route")
                .outbound_name,
            "REJECT"
        );

        let inbound_match = ConnectionMeta {
            inbound: Arc::from("mixed"),
            inbound_port: 7890,
            source: "192.0.2.1:1234".parse().expect("source"),
        };
        assert_eq!(
            engine
                .select(&target, None, &inbound_match)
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

    #[test]
    fn reports_outbound_health_entries() {
        let engine = engine(GroupKind::UrlTest, &["DIRECT"]);
        engine.health.record("DIRECT", Some(42));
        let entry = engine.health_entry("DIRECT").expect("health entry");
        assert!(entry.alive);
        assert_eq!(entry.delay, Some(42));
        assert_eq!(engine.delay("DIRECT"), Some(42));
    }
}
