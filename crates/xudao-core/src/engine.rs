use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use xudao_config::{
    Config, DIRECT, GroupKind, InboundProtocols, Mode, Outbound as ConfigOutbound, ProxyGroup,
    REJECT,
};
use xudao_dns::{DnsService, DomainMap, Options as DnsOptions, parse_upstreams};
use xudao_proxy::{
    ConnectionMeta, Hysteria2Outbound, Outbound as ProxyOutbound, ProxyError, Target,
    TrafficHandler,
};
use xudao_rules::{Engine as RuleEngine, Flow, Network};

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
}

pub struct Engine {
    config: Config,
    rules: RuleEngine,
    outbounds: BTreeMap<String, ProxyOutbound>,
    groups: BTreeMap<String, ProxyGroup>,
    group_selection: RwLock<HashMap<String, String>>,
    outbound_mark: Option<u32>,
    domain_map: Arc<DomainMap>,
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
        tracing::debug!(mark = ?outbound_mark, "engine configured");
        Ok(Self {
            config,
            rules,
            outbounds,
            groups,
            group_selection: RwLock::new(HashMap::new()),
            outbound_mark,
            domain_map: Arc::new(DomainMap::new()),
            tracker: Arc::new(Tracker::new(MAX_TRACKED_CONNECTIONS)),
        })
    }

    pub async fn start(self: Arc<Self>) -> Result<RunningServer, CoreError> {
        if self.config.inbounds.is_empty() {
            return Err(CoreError::NoInbounds);
        }

        let dns = if self.config.dns.enable {
            let listen = self
                .config
                .dns
                .listen
                .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 1053)));
            let upstreams = parse_upstreams(&self.config.dns.nameservers)
                .map_err(|source| CoreError::Dns { source })?;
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
        match self.config.mode {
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
        let member = if group.kind == GroupKind::Select {
            self.group_selection
                .read()
                .ok()
                .and_then(|selected| selected.get(canonical).cloned())
                .or_else(|| group.members.first().cloned())?
        } else {
            group.members.first()?.clone()
        };
        self.resolve_route(&member, depth + 1)
    }

    pub fn config(&self) -> &Config {
        &self.config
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

    pub fn group_now(&self, name: &str) -> Option<String> {
        let (canonical, group) = self.find_group(name)?;
        if group.kind == GroupKind::Select {
            self.group_selection
                .read()
                .ok()
                .and_then(|selected| selected.get(canonical).cloned())
                .or_else(|| group.members.first().cloned())
        } else {
            group.members.first().cloned()
        }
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
        },
        ConfigOutbound::Vless(settings) => ProxyOutbound::Vless {
            server: settings.server.clone(),
            port: settings.port,
            uuid: settings.uuid.clone(),
            tls: settings.tls,
            sni: settings.sni.clone(),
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

fn to_proxy_protocols(protocols: InboundProtocols) -> xudao_proxy::Protocols {
    xudao_proxy::Protocols {
        socks: protocols.socks,
        http: protocols.http,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
