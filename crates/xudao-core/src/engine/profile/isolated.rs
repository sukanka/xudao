//! Read-only outbound policy for one isolated Linux environment.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::mpsc;
use xudao_config::{
    Config, DnsConfig, DnsServerSpec, EbpfConfig, GroupKind, Mode, Outbound, PreparedConfig,
    ProxyGroup,
};
use xudao_proxy::udp::{InboundPackets, OutboundReplies, QueuedUdpHandler, UdpQueues};
use xudao_proxy::{
    BoxedPeekableStream, ConnectionMeta, InboundType, IngressMetadata, ProxyError, Target,
    TcpAdmission, TrafficHandler, UdpFlow,
};
use xudao_rules::Rule;

use super::{CoreError, Engine, EngineState, ProfileStore};
use crate::engine::{GLOBAL, SharedState, convert_outbound, dns_upstream_ip};

mod policy;
#[cfg(test)]
mod policy_tests;

const MAX_GROUP_DEPTH: usize = 16;

impl ProfileStore {
    /// Pin one proxy from [`crate::prepare_config_offline`] and return the child's
    /// DNS destination. The caller owns the TUN and starts no daemon services.
    pub fn build_isolated(
        &self,
        prepared: &PreparedConfig,
        selector: &str,
        dns: Option<IpAddr>,
    ) -> Result<(Arc<dyn TrafficHandler>, IpAddr), CoreError> {
        let (name, proxy) = selected_proxy(prepared, selector)?;
        let config = &prepared.loaded.config;
        let handler = Isolated::new(config, name, proxy)?;
        let dns = child_dns(&config.dns, dns)?;
        Ok((Arc::new(handler), dns))
    }

    /// Freeze a named Linux policy from [`crate::prepare_config_offline`]. Each
    /// new flow chooses among the eligible leaves in this environment only.
    pub fn build_isolated_policy(
        &self,
        prepared: &PreparedConfig,
        policy: &str,
        dns: Option<IpAddr>,
    ) -> Result<(Arc<dyn TrafficHandler>, IpAddr), CoreError> {
        let handler = policy::freeze(prepared, policy)?.build()?;
        let dns = child_dns(&prepared.loaded.config.dns, dns)?;
        Ok((Arc::new(handler), dns))
    }
}

fn missing_proxy() -> CoreError {
    CoreError::InvalidConfig("exec proxy or selected member is missing [exec-proxy-missing]".into())
}

fn group_depth() -> CoreError {
    CoreError::InvalidConfig(format!(
        "exec proxy selection is cyclic or exceeds {MAX_GROUP_DEPTH} groups [exec-proxy-depth]"
    ))
}

fn named<'a, T>(items: &'a BTreeMap<String, T>, name: &str) -> Option<(&'a String, &'a T)> {
    items
        .get_key_value(name)
        .or_else(|| items.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)))
}

fn validate_snapshot(prepared: &PreparedConfig) -> Result<(), CoreError> {
    if prepared.selection_load_failed {
        return Err(CoreError::InvalidConfig(
            "exec cannot use an unreadable selector snapshot [profile-selected-invalid]".into(),
        ));
    }
    Ok(())
}

fn selected_member<'a>(
    prepared: &PreparedConfig,
    name: &str,
    group: &'a ProxyGroup,
) -> Result<&'a str, CoreError> {
    let member = if prepared.loaded.config.profile.store_selected
        && let Some(saved) = prepared.selections.get(&name.to_ascii_lowercase())
    {
        // A vanished choice must not silently switch an invocation to a different proxy.
        group
            .members
            .iter()
            .find(|item| item.eq_ignore_ascii_case(saved))
    } else if group.default_selected.is_some() || prepared.ignored_group_defaults.contains(name) {
        group.default_member()
    } else {
        group.members.first()
    };
    member.map(String::as_str).ok_or_else(missing_proxy)
}

fn selected_proxy<'a>(
    prepared: &'a PreparedConfig,
    selector: &str,
) -> Result<(&'a str, &'a Outbound), CoreError> {
    let config = &prepared.loaded.config;
    // Walk only configured names, before the engine can synthesize GLOBAL.
    let mut member = selector;
    for depth in 0..=MAX_GROUP_DEPTH {
        if let Some((name, proxy)) = named(&config.outbounds, member) {
            return Ok((name, proxy));
        }
        if depth == MAX_GROUP_DEPTH {
            break;
        }
        let (name, group) = named(&config.groups, member).ok_or_else(missing_proxy)?;
        if group.kind != GroupKind::Select {
            return Err(CoreError::InvalidConfig(
                "exec cannot pin an automatic proxy group [exec-proxy-automatic]".into(),
            ));
        }
        validate_snapshot(prepared)?;
        if group.disable_udp {
            return Err(udp_required());
        }
        member = selected_member(prepared, name, group)?;
    }
    Err(group_depth())
}

fn dialable(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        // Exclude 0/8, multicast, reserved addresses and limited broadcast.
        IpAddr::V4(ip) => (1..224).contains(&ip.octets()[0]) && !ip.is_link_local(),
        IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_unicast_link_local(),
    }
}

fn usable_dns(ip: &IpAddr) -> bool {
    let ip = ip.to_canonical();
    dialable(ip)
        && !ip.is_loopback()
        && ip != Ipv4Addr::new(192, 0, 2, 1)
        && ip != Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)
}

fn plain_nameserver(server: &DnsServerSpec) -> Option<IpAddr> {
    // A socket's IPv6 scope cannot be carried into the child's network namespace.
    if server.proxy.is_some() || server.value.contains('%') {
        return None;
    }
    if let Ok(ip) = server.value.parse() {
        return Some(ip);
    }
    let addr: SocketAddr = server.value.parse().ok()?;
    (addr.port() == 53).then_some(addr.ip())
}

fn child_dns(config: &DnsConfig, requested: Option<IpAddr>) -> Result<IpAddr, CoreError> {
    match requested {
        Some(ip) if usable_dns(&ip) => Ok(ip),
        Some(_) => Err(CoreError::InvalidConfig(
            "--dns requires a usable external IP address [exec-dns-invalid]".into(),
        )),
        None => config
            .nameservers
            .iter()
            .filter_map(plain_nameserver)
            .find(usable_dns)
            .ok_or_else(|| {
                CoreError::InvalidConfig(
                    "no usable plain nameserver on port 53, specify --dns [exec-dns-required]"
                        .into(),
                )
            }),
    }
}

fn udp_required() -> CoreError {
    CoreError::InvalidConfig("exec requires a UDP-capable proxy [exec-proxy-udp]".into())
}

fn validate_endpoint(config: &Config, name: &str, proxy: &Outbound) -> Result<(), CoreError> {
    let (server, port) = match proxy {
        Outbound::Direct | Outbound::Reject => {
            return Err(CoreError::InvalidConfig(
                "exec cannot use DIRECT or REJECT [exec-proxy-forbidden]".into(),
            ));
        }
        Outbound::Http(_) | Outbound::Ssh(_) => return Err(udp_required()),
        Outbound::Socks5(node) => (&node.server, node.port),
        Outbound::Shadowsocks(node) => (&node.server, node.port),
        Outbound::Trojan(node) => (&node.server, node.port),
        Outbound::Vless(node) => (&node.server, node.port),
        Outbound::Vmess(node) => (&node.server, node.port),
        Outbound::Hysteria2(node) => (&node.server, node.port),
        Outbound::Tuic(node) => (&node.server, node.port),
    };
    if port == 0 || !dns_upstream_ip(server).is_some_and(dialable) {
        return Err(CoreError::InvalidConfig(
            "exec requires a dialable literal proxy IP and port [exec-proxy-endpoint]".into(),
        ));
    }
    // Both the effective declaration and the transport must permit UDP before filtering.
    if config.isolated_udp_disabled.contains(name) || !convert_outbound(proxy)?.supports_udp() {
        return Err(udp_required());
    }
    Ok(())
}

// Keep the snapshot and queue budgets without retaining a reload or control handle.
struct Isolated {
    state: Arc<EngineState>,
    admission: Arc<TcpAdmission>,
    queues: Arc<UdpQueues>,
}

impl Isolated {
    fn new(config: &Config, name: &str, proxy: &Outbound) -> Result<Self, CoreError> {
        validate_endpoint(config, name, proxy)?;
        let config = Self::config(
            name.to_owned(),
            [(name.to_owned(), proxy.clone())].into(),
            config.max_tcp_connections,
        );
        let shared = SharedState {
            isolated_exec: true,
            ..SharedState::new()
        };
        Self::from_config(config, shared)
    }

    fn config(
        target: String,
        outbounds: BTreeMap<String, Outbound>,
        max_tcp_connections: Option<usize>,
    ) -> Config {
        Config {
            mode: Mode::Rule,
            outbounds,
            rules: vec![Rule::Match { target }],
            // Suppress the implicit selector that would advertise DIRECT and REJECT.
            startup_pending_dns_groups: [GLOBAL.to_ascii_lowercase()].into(),
            // Keep bootstrap empty and disable host overrides.
            dns: DnsConfig {
                strict: true,
                use_hosts: false,
                use_system_hosts: false,
                ..Default::default()
            },
            max_tcp_connections,
            ebpf: EbpfConfig {
                enable: false,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn from_config(config: Config, shared: SharedState) -> Result<Self, CoreError> {
        let engine = Arc::new(Engine::with_shared(config, Arc::new(shared))?);
        let state = engine.current();
        let (Some(admission), Some(udp)) = (engine.tcp_admission(), engine.queued_udp()) else {
            return Err(CoreError::InvalidConfig(
                "exec requires Linux TCP and UDP admission [exec-admission]".into(),
            ));
        };
        Ok(Self {
            state,
            admission,
            queues: udp.queues(),
        })
    }
}

fn require_literal(target: &Target) -> xudao_proxy::Result<()> {
    if target.port == 0 || target.ip().is_none() {
        return Err(ProxyError::Protocol(
            "exec requires a literal destination IP and port [exec-target]".into(),
        ));
    }
    Ok(())
}

#[async_trait]
impl TrafficHandler for Isolated {
    fn tcp_admission(&self) -> Option<Arc<TcpAdmission>> {
        Some(Arc::clone(&self.admission))
    }

    fn queued_udp(self: Arc<Self>) -> Option<Arc<dyn QueuedUdpHandler>> {
        Some(self)
    }

    async fn handle_tcp(
        &self,
        target: Target,
        stream: BoxedPeekableStream,
        meta: ConnectionMeta,
    ) -> xudao_proxy::Result<()> {
        self.handle_tcp_with_ingress(target, stream, meta, InboundType::Tun.into())
            .await
    }

    async fn handle_tcp_with_ingress(
        &self,
        target: Target,
        stream: BoxedPeekableStream,
        meta: ConnectionMeta,
        ingress: IngressMetadata,
    ) -> xudao_proxy::Result<()> {
        require_literal(&target)?;
        self.state.handle_tcp(target, stream, meta, ingress).await
    }

    async fn handle_udp(
        &self,
        flow: UdpFlow,
        packets: mpsc::Receiver<Vec<u8>>,
        replies: mpsc::Sender<Vec<u8>>,
    ) -> xudao_proxy::Result<()> {
        self.handle_queued_udp(
            flow,
            InboundPackets::Plain(packets),
            OutboundReplies::Plain(replies),
            InboundType::Tun,
        )
        .await
    }
}

#[async_trait]
impl QueuedUdpHandler for Isolated {
    fn queues(&self) -> Arc<UdpQueues> {
        Arc::clone(&self.queues)
    }

    async fn handle_queued_udp(
        &self,
        flow: UdpFlow,
        packets: InboundPackets,
        replies: OutboundReplies,
        inbound_type: InboundType,
    ) -> xudao_proxy::Result<()> {
        self.handle_queued_udp_with_ingress(flow, packets, replies, inbound_type.into())
            .await
    }

    async fn handle_queued_udp_with_ingress(
        &self,
        flow: UdpFlow,
        packets: InboundPackets,
        replies: OutboundReplies,
        ingress: IngressMetadata,
    ) -> xudao_proxy::Result<()> {
        require_literal(&flow.target)?;
        self.state.handle_udp(flow, packets, replies, ingress).await
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio::time::timeout;
    use xudao_config::ProxyGroup;

    use super::*;
    use crate::engine::profile::SELECTED;
    use crate::prepare_config_offline;

    const DNS_QUERY: &[u8] =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05probe\x04test\x00\x00\x01\x00\x01";

    const YAML: &str = r#"
mixed-port: 7890
mode: direct
max-tcp-connections: 1
profile: {store-selected: true, store-fake-ip: true}
proxies:
  - {name: Edge, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: TcpOnly, type: socks5, server: 127.0.0.1, port: 1082, udp: false}
  - {name: TcpVmess, type: vmess, server: 127.0.0.1, port: 443, uuid: 00000000-0000-0000-0000-000000000001, udp: false}
  - {name: Bypass, type: direct}
  - {name: Block, type: reject}
  - {name: Web, type: http, server: 127.0.0.1, port: 8080}
  - {name: Disabled, type: vless, server: 127.0.0.1, port: 443, uuid: 00000000-0000-0000-0000-000000000000, udp: false}
  - {name: Named, type: socks5, server: private.invalid, port: 1081, username: sensitive}
  - {name: Invalid, type: socks5, server: '::', port: 1081}
proxy-groups:
  - {name: Manual, type: select, proxies: [Bypass, Nested]}
  - {name: Nested, type: select, proxies: [Block, eDgE], default-selected: edge}
  - {name: Auto, type: url-test, proxies: [Edge]}
  - {name: Indirect, type: select, proxies: [Auto]}
  - {name: Backup, type: fallback, proxies: [Edge]}
  - {name: Rotate, type: load-balance, proxies: [Edge]}
hosts: {relay.test: 127.0.0.1, private.invalid: 127.0.0.1}
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.0/24
  nameserver: [system, '192.0.2.2#DIRECT', 'udp://192.0.2.3', '192.0.2.4:5353', '127.0.0.1', '[2001:db8::53]:53', '192.0.2.5']
  proxy-server-nameserver: [127.0.0.1]
sniffer: {enable: true, parse-pure-ip: true, sniff: {dns: {ports: [53]}}}
rules: ['MATCH,DIRECT']
"#;

    async fn offline(base: &Path, file: &str, text: &str) -> PreparedConfig {
        let path = base.join(file);
        fs::write(&path, text).unwrap();
        prepare_config_offline(path, base.to_owned()).await.unwrap()
    }

    #[tokio::test]
    async fn rejects_unsafe_leaves_and_automatic_or_missing_choices() {
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::new(dir.path());
        store
            .write(SELECTED, &[("Auto", "Edge"), ("Manual", "Edge")])
            .unwrap();
        let prepared = offline(dir.path(), "profile.yaml", YAML).await;
        for (selector, code) in [
            ("DIRECT", "forbidden"),
            ("bypass", "forbidden"),
            ("REJECT", "forbidden"),
            ("Block", "forbidden"),
            ("Named", "endpoint"),
            ("Invalid", "endpoint"),
            ("Web", "udp"),
            ("tcponly", "udp"),
            ("TcpVmess", "udp"),
            ("Disabled", "udp"),
            ("Indirect", "automatic"),
            ("Backup", "automatic"),
            ("Rotate", "automatic"),
            ("GLOBAL", "missing"),
            ("absent", "missing"),
            ("Manual", "missing"),
        ] {
            let error = store
                .build_isolated(&prepared, selector, None)
                .err()
                .expect("must reject")
                .to_string();
            assert!(
                error.contains(&format!("[exec-proxy-{code}]")),
                "{selector}: {error}"
            );
            assert!(!error.contains("sensitive") && !error.contains("private.invalid"));
        }
    }

    #[tokio::test]
    async fn unreadable_snapshot_blocks_only_selects_that_use_it() {
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::new(dir.path());
        store.write(SELECTED, &"sensitive").unwrap();
        let prepared = offline(dir.path(), "profile.yaml", YAML).await;
        assert!(prepared.selections.is_empty());
        assert!(
            prepared
                .loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("[profile-selected-invalid]"))
        );
        let disabled = YAML.replace("store-selected: true", "store-selected: false");
        let disabled = offline(dir.path(), "profile.yaml", &disabled).await;
        store.build_isolated(&disabled, "Nested", None).unwrap();

        store.write(SELECTED, &[("Nested", "Edge")]).unwrap();
        let error = store
            .build_isolated(&prepared, "Nested", None)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("[profile-selected-invalid]"), "{error}");
        assert!(!error.contains("sensitive"));
        store.build_isolated(&prepared, "Edge", None).unwrap();
    }

    #[tokio::test]
    async fn dropped_default_requires_a_saved_choice_only_on_the_selected_path() {
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::new(dir.path());
        let yaml = r#"
mixed-port: 7890
mode: global
profile: {store-selected: true}
proxies:
  - {name: First, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: Chosen, type: socks5, server: 127.0.0.1, port: 1081}
proxy-groups:
  - {name: GLOBAL, type: fallback, proxies: [First]}
  - {name: Outer, type: select, proxies: [inner, Chosen]}
  - {name: Inner, type: select, proxies: [First, Chosen], default-selected: sensitive}
dns: {nameserver: [192.0.2.53]}
rules: ['MATCH,GLOBAL']
"#;
        let prepared = offline(dir.path(), "profile.yaml", yaml).await;
        assert!(
            prepared.loaded.config.groups["Inner"]
                .default_selected
                .is_none()
        );
        let engine = store.build_engine(&prepared).unwrap();
        assert_eq!(engine.group_now("Inner").as_deref(), Some("First"));
        store.build_isolated(&prepared, "Chosen", None).unwrap();
        let error = store
            .build_isolated(&prepared, "Outer", None)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("[exec-proxy-missing]"), "{error}");
        assert!(!error.contains("sensitive"));

        store.write(SELECTED, &[("INNER", "chosen")]).unwrap();
        let prepared = offline(dir.path(), "profile.yaml", yaml).await;
        let (name, proxy) = selected_proxy(&prepared, "outer").unwrap();
        assert_eq!(name, "Chosen");
        let isolated = Isolated::new(&prepared.loaded.config, name, proxy).unwrap();
        assert!(isolated.state.groups.is_empty());
        assert_eq!(isolated.state.outbounds.len(), 1);
        assert!(isolated.state.outbounds.contains_key("Chosen"));
    }

    #[tokio::test]
    async fn bounds_nested_selections_and_rejects_cycles() {
        let dir = tempfile::tempdir().unwrap();
        let mut prepared = offline(dir.path(), "profile.yaml", YAML).await;
        let mut member = "Edge".to_string();
        for index in 1..=17 {
            let name = format!("group{index}");
            let group = ProxyGroup::new(&name, GroupKind::Select, vec![member]);
            prepared.loaded.config.groups.insert(name.clone(), group);
            member = name;
        }
        assert_eq!(selected_proxy(&prepared, "group16").unwrap().0, "Edge");
        assert!(selected_proxy(&prepared, "group17").is_err());
        prepared
            .loaded
            .config
            .groups
            .get_mut("group1")
            .unwrap()
            .members = vec!["group2".into()];
        assert!(selected_proxy(&prepared, "group1").is_err());
    }

    #[tokio::test]
    async fn native_explicit_global_uses_first_member_and_requires_dns_without_plain_servers() {
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::new(dir.path());
        let prepared = offline(
            dir.path(),
            "profile.toml",
            r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[outbounds.Exit]
type = "socks5"
server = "::1"
port = 1080
[proxy-groups.GLOBAL]
type = "select"
proxies = ["exit", "REJECT"]
[dns]
nameservers = ["system", "https://192.0.2.2/dns-query", "192.0.2.3#Exit"]
fallback = ["192.0.2.4"]
default_nameservers = ["192.0.2.5"]
[[rules]]
type = "match"
target = "DIRECT"
"#,
        )
        .await;
        let error = store
            .build_isolated(&prepared, "global", None)
            .err()
            .unwrap();
        assert!(error.to_string().contains("[exec-dns-required]"));
        let ip = IpAddr::from([192, 0, 2, 53]);
        let (_, dns) = store.build_isolated(&prepared, "gLoBaL", Some(ip)).unwrap();
        assert_eq!(dns, ip);
        assert!(!dir.path().join("profile").exists());
    }

    #[test]
    fn skips_unusable_nameservers_but_never_replaces_an_invalid_override() {
        for invalid in [
            "127.0.0.53",
            "::1",
            "::ffff:127.0.0.1",
            "192.0.2.1",
            "::ffff:192.0.2.1",
            "fd00::1",
            "0.0.0.0",
            "::",
            "255.255.255.255",
            "224.0.0.1",
            "ff02::1",
            "169.254.1.2",
            "fe80::1",
        ] {
            let config = DnsConfig {
                nameservers: [invalid, "10.0.0.2:53"].map(DnsServerSpec::parse).into(),
                ..Default::default()
            };
            assert_eq!(
                child_dns(&config, None).unwrap(),
                IpAddr::from([10, 0, 0, 2])
            );
            assert!(
                child_dns(&config, Some(invalid.parse().unwrap())).is_err(),
                "{invalid}"
            );
        }
    }

    async fn pinned_handler(listener: &TcpListener) -> (Arc<dyn TrafficHandler>, IpAddr) {
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::new(dir.path());
        let profile = YAML.replace(
            "port: 1080",
            &format!("port: {}", listener.local_addr().unwrap().port()),
        );
        store.write(SELECTED, &[("mANUAL", "nESTED")]).unwrap();
        let prepared = offline(dir.path(), "profile.yaml", &profile).await;
        // Build from the choices observed at preparation, even if the daemon has since changed them.
        store
            .write(SELECTED, &[("Manual", "Bypass"), ("Nested", "Block")])
            .unwrap();
        let result = store.build_isolated(&prepared, "MANUAL", None).unwrap();
        assert_eq!(store.load_selections().unwrap()["manual"], "Bypass");
        result
    }

    async fn socks_request(listener: &TcpListener, expected: &[u8]) -> TcpStream {
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        peer.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        peer.write_all(&[5, 0]).await.unwrap();
        let mut request = vec![0; expected.len()];
        peer.read_exact(&mut request).await.unwrap();
        assert_eq!(request, expected);
        peer
    }

    fn meta() -> ConnectionMeta {
        ConnectionMeta {
            inbound: "exec".into(),
            inbound_port: 0,
            source: SocketAddr::from(([192, 0, 2, 1], 3456)),
            client_remote: None,
            process: None,
        }
    }

    #[tokio::test]
    async fn saved_and_default_choices_pin_literal_tcp_and_queued_udp_despite_direct_mode() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (handler, dns) = pinned_handler(&listener).await;
        assert_eq!(dns, "2001:db8::53".parse::<IpAddr>().unwrap());
        assert_eq!(handler.tcp_admission().unwrap().snapshot().limit, 1);
        timeout(Duration::from_secs(3), async {
            let mut app = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            app.write_u16(DNS_QUERY.len() as u16).await.unwrap();
            app.write_all(DNS_QUERY).await.unwrap();
            app.shutdown().await.unwrap();
            let target = Target::parse_authority("198.18.0.42:53").unwrap();
            let tcp = handler.handle_tcp(target, Box::new(stream), meta());
            let proxy = async {
                let mut peer = socks_request(&listener, &[5, 1, 0, 1, 198, 18, 0, 42, 0, 53]).await;
                peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
                    .await
                    .unwrap();
                assert_eq!(peer.read_u16().await.unwrap() as usize, DNS_QUERY.len());
                let mut query = [0; DNS_QUERY.len()];
                peer.read_exact(&mut query).await.unwrap();
                assert_eq!(query, DNS_QUERY);
            };
            tokio::join!(tcp, proxy).0.unwrap();

            let udp = handler.queued_udp().unwrap();
            let queues = udp.queues();
            let (tx, packets) = mpsc::channel(1);
            let (replies, mut rx) = mpsc::channel(1);
            tx.try_send(queues.try_ingress(DNS_QUERY).unwrap()).unwrap();
            let flow = UdpFlow {
                target: Target::parse_authority(&format!("[{dns}]:53")).unwrap(),
                client: meta().source,
                meta: meta(),
            };
            let relay = udp.handle_queued_udp(
                flow,
                InboundPackets::Charged(packets),
                OutboundReplies::Charged(replies, udp.queues()),
                InboundType::Tun,
            );
            let proxy = async {
                let mut peer = socks_request(&listener, &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                assert!(queues.snapshot().ingress.charged_bytes > 0);
                let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let [hi, lo] = socket.local_addr().unwrap().port().to_be_bytes();
                peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo])
                    .await
                    .unwrap();
                let mut buf = [0; 64];
                let (n, from) = socket.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..4], &[0, 0, 0, 4]);
                assert_eq!(
                    &buf[4..20],
                    &"2001:db8::53".parse::<Ipv6Addr>().unwrap().octets()
                );
                assert_eq!(&buf[20..22], &53u16.to_be_bytes());
                assert_eq!(&buf[22..n], DNS_QUERY);
                socket.send_to(&buf[..n], from).await.unwrap();
                let reply = rx.recv().await.unwrap();
                assert!(queues.snapshot().replies.charged_bytes > 0);
                assert_eq!(reply.into_inner(), DNS_QUERY);
                drop(tx);
                // Keep the control connection alive until the relay drains its input.
                peer
            };
            tokio::join!(relay, proxy).0.unwrap();
            assert_eq!(queues.snapshot().ingress.charged_bytes, 0);
            assert_eq!(queues.snapshot().replies.charged_bytes, 0);
        })
        .await
        .expect("local SOCKS5 proxy");
    }

    #[tokio::test]
    async fn only_exec_rejects_a_socks_udp_relay_on_another_ip_before_sending() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let [hi, lo] = relay.local_addr().unwrap().port().to_be_bytes();
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::new(dir.path());
        let profile = YAML
            .replace(
                "port: 1080",
                &format!("port: {}", listener.local_addr().unwrap().port()),
            )
            .replace("mode: direct", "mode: rule")
            .replace("MATCH,DIRECT", "MATCH,Edge");
        let prepared = offline(dir.path(), "profile.yaml", &profile).await;
        let (isolated, _) = store.build_isolated(&prepared, "Edge", None).unwrap();
        let daemon = store.build_engine(&prepared).unwrap();
        let mut config = prepared.loaded.config;
        config.inbounds.clear();
        let embedded = Engine::new(config).unwrap();
        let send = async |handler: &dyn TrafficHandler| {
            let (tx, packets) = mpsc::channel(1);
            tx.try_send(DNS_QUERY.to_vec()).unwrap();
            drop(tx);
            let (replies, _rx) = mpsc::channel(1);
            let flow = UdpFlow {
                target: Target::parse_authority("192.0.2.53:53").unwrap(),
                client: meta().source,
                meta: meta(),
            };
            let proxy = async {
                let mut peer = socks_request(&listener, &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 2, hi, lo])
                    .await
                    .unwrap();
                peer
            };
            tokio::join!(handler.handle_udp(flow, packets, replies), proxy).0
        };
        timeout(Duration::from_secs(3), async {
            let result = send(isolated.as_ref()).await;
            assert!(matches!(result, Err(ProxyError::Protocol(_))), "{result:?}");
            let mut packet = [0; 64];
            assert!(
                timeout(Duration::from_millis(50), relay.recv(&mut packet))
                    .await
                    .is_err()
            );
            for engine in [&daemon, &embedded] {
                send(engine).await.unwrap();
                let len = relay.recv(&mut packet).await.unwrap();
                assert_eq!(&packet[10..len], DNS_QUERY);
            }
        })
        .await
        .expect("local SOCKS5 relay policy");
    }

    #[tokio::test]
    async fn rejects_domains_and_denies_socks_relay_bootstrap_even_with_profile_hosts() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (handler, _) = pinned_handler(&listener).await;
        let run = |target: &str| {
            let flow = UdpFlow {
                target: Target::parse_authority(target).unwrap(),
                client: meta().source,
                meta: meta(),
            };
            handler.handle_udp(flow, mpsc::channel(1).1, mpsc::channel(1).0)
        };
        timeout(Duration::from_secs(3), async {
            let error = run("relay.test:53").await.unwrap_err();
            assert!(error.to_string().contains("[exec-target]"));
            let proxy = async {
                let mut peer = socks_request(&listener, &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                peer.write_all(b"\x05\x00\x00\x03\x0arelay.test\x00\x35")
                    .await
                    .unwrap();
            };
            let (result, ()) = tokio::join!(run("192.0.2.53:53"), proxy);
            assert!(matches!(result, Err(ProxyError::Protocol(_))), "{result:?}");
        })
        .await
        .expect("no DNS bootstrap");
    }
}
