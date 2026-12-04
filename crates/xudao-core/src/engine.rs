use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use xudao_config::{Config, DIRECT, InboundProtocols, Mode, Outbound as ConfigOutbound, REJECT};
use xudao_proxy::{Outbound as ProxyOutbound, ProxyError, Target, TrafficHandler};
use xudao_rules::{Engine as RuleEngine, Flow, Network};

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
}

pub struct Engine {
    config: Config,
    rules: RuleEngine,
    outbounds: BTreeMap<String, ProxyOutbound>,
    outbound_mark: Option<u32>,
}

pub struct RunningServer {
    addresses: Vec<(String, SocketAddr)>,
    handles: Vec<JoinHandle<()>>,
    _tproxy: Vec<xudao_datapath::tproxy::TproxyServer>,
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
            outbound_mark,
        })
    }

    pub async fn start(self: Arc<Self>) -> Result<RunningServer, CoreError> {
        if self.config.inbounds.is_empty() {
            return Err(CoreError::NoInbounds);
        }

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
        let mut tproxy = Vec::new();
        for inbound in &self.config.inbounds {
            if !inbound.transparent {
                continue;
            }
            let handler: Arc<dyn TrafficHandler> = self.clone();
            let server = xudao_datapath::tproxy::start(inbound.listen, handler)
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
                if let Err(error) =
                    xudao_proxy::serve(listener, to_proxy_protocols(protocols), handler).await
                {
                    tracing::error!(inbound = %name, %error, "inbound stopped");
                }
            }));
        }

        Ok(RunningServer {
            addresses,
            handles,
            _tproxy: tproxy,
        })
    }

    fn select<'a>(&'a self, target: &Target) -> Result<(&'a str, &'a ProxyOutbound), ProxyError> {
        match self.config.mode {
            Mode::Direct => self
                .find_outbound(DIRECT)
                .ok_or_else(|| ProxyError::Protocol("DIRECT outbound is missing".to_string())),
            Mode::Global => {
                let name = self
                    .outbounds
                    .keys()
                    .find(|name| {
                        !name.eq_ignore_ascii_case(DIRECT) && !name.eq_ignore_ascii_case(REJECT)
                    })
                    .map(String::as_str)
                    .unwrap_or(DIRECT);
                self.find_outbound(name)
                    .ok_or_else(|| ProxyError::Protocol(format!("outbound `{name}` is missing")))
            }
            Mode::Rule => {
                let flow = Flow {
                    domain: target.domain(),
                    dst_ip: target.ip(),
                    dst_port: target.port,
                    network: Network::Tcp,
                };
                let name = self.rules.route(&flow).ok_or_else(|| {
                    ProxyError::Protocol(format!("no rule matched target {target}"))
                })?;
                self.find_outbound(name).ok_or_else(|| {
                    ProxyError::Protocol(format!("rule targets unknown outbound `{name}`"))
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
}

#[async_trait]
impl TrafficHandler for Engine {
    async fn handle_tcp(&self, target: Target, stream: TcpStream) -> xudao_proxy::Result<()> {
        let (outbound_name, outbound) = self.select(&target)?;
        tracing::debug!(%target, outbound = %outbound_name, "connecting");
        let remote = outbound.connect(&target, self.outbound_mark).await?;
        let (uplink, downlink) = xudao_proxy::relay::relay(stream, remote).await?;
        tracing::debug!(%target, outbound = %outbound_name, uplink, downlink, "connection closed");
        Ok(())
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
    }
}

fn to_proxy_protocols(protocols: InboundProtocols) -> xudao_proxy::Protocols {
    xudao_proxy::Protocols {
        socks: protocols.socks,
        http: protocols.http,
    }
}
