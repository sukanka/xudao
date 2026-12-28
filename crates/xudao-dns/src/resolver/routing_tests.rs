use super::*;
use crate::upstream::parse_nameservers;

const ANSWER: [u8; 4] = [192, 0, 2, 7];

#[derive(Debug, PartialEq)]
enum Call {
    Select(Option<String>, String, u16, bool),
    Udp(String, String, u16),
    Tcp(String, String, u16),
}

struct RecordingDialer {
    calls: Mutex<Vec<Call>>,
    leaf: &'static str,
}

impl RecordingDialer {
    fn new(leaf: &'static str) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::default(),
            leaf,
        })
    }

    fn calls(&self) -> Vec<Call> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

#[async_trait]
impl DnsDialer for RecordingDialer {
    fn select_upstream(
        &self,
        selector: Option<&str>,
        host: &str,
        port: u16,
        udp: bool,
    ) -> Result<String, DnsError> {
        self.calls.lock().unwrap().push(Call::Select(
            selector.map(str::to_owned),
            host.into(),
            port,
            udp,
        ));
        match selector {
            Some("alias") => Ok("DIRECT".into()),
            Some("offline") => Ok("offline".into()),
            Some("missing" | "REJECT") => Err(DnsError::Resolve("route unavailable".into())),
            Some("denied") => Err(DnsError::Protect(xudao_common::net::ProtectError)),
            _ => Ok(self.leaf.into()),
        }
    }

    async fn dial(&self, proxy: Option<&str>, host: &str, port: u16) -> Result<BoxedIo, DnsError> {
        self.calls
            .lock()
            .unwrap()
            .push(Call::Tcp(proxy.unwrap().into(), host.into(), port));
        Err(DnsError::Unavailable("test upstream offline".into()))
    }

    async fn dial_udp(
        &self,
        proxy: &str,
        host: &str,
        port: u16,
    ) -> Result<Box<dyn DnsDatagramSession>, DnsError> {
        self.calls
            .lock()
            .unwrap()
            .push(Call::Udp(proxy.into(), host.into(), port));
        if proxy == "mark-failed" {
            return Err(DnsError::SocketMark(Arc::new(
                io::ErrorKind::PermissionDenied.into(),
            )));
        }
        if matches!(proxy, "pool" | "offline") {
            return Err(DnsError::Unavailable("test upstream offline".into()));
        }
        Ok(Box::new(Datagram {
            proxy: proxy.into(),
            response: Vec::new(),
        }))
    }
}

struct Datagram {
    proxy: String,
    response: Vec<u8>,
}

#[async_trait]
impl DnsDatagramSession for Datagram {
    async fn send(&mut self, message: &[u8]) -> Result<(), DnsError> {
        assert_ne!(self.proxy, "changed", "sent on the wrong route");
        self.response = support::response_bytes(message, ANSWER);
        if self.proxy == "truncate" {
            self.response[2] |= 0x02;
        }
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>, DnsError> {
        Ok(std::mem::take(&mut self.response))
    }

    fn tcp_proxy(&self) -> Option<&str> {
        (self.proxy == "changed").then_some("DIRECT")
    }
}

#[tokio::test]
async fn system_expansion_retains_the_selector_on_every_address() {
    let dialer = RecordingDialer::new("unused");
    let mut options = ResolverOptions::new(["system#pool"]);
    options.dialer = Some(dialer.clone());
    let mut resolver = Resolver::new(options).unwrap();
    resolver.system.servers = parse_nameservers(&["127.0.0.1".into(), "::1".into()]).unwrap();

    assert!(resolver.resolve_proxy_server("node.test").await.is_err());
    assert!(dialer.calls().is_empty());
    assert!(matches!(
        resolver.resolve("client.test", RecordType::A).await,
        Err(DnsError::Unavailable(_))
    ));
    assert_eq!(
        dialer.calls(),
        [
            Call::Udp("pool".into(), "127.0.0.1".into(), 53),
            Call::Udp("pool".into(), "::1".into(), 53),
        ]
    );
}

#[tokio::test]
async fn system_rules_select_each_expanded_udp_endpoint() {
    let dialer = RecordingDialer::new("offline");
    let mut options = ResolverOptions::new(["system"]);
    options.respect_rules = true;
    options.dialer = Some(dialer.clone());
    let mut resolver = Resolver::new(options).unwrap();
    resolver.system.servers = parse_nameservers(&["127.0.0.1:5300".into(), "::1".into()]).unwrap();

    assert!(matches!(
        resolver.resolve("client.test", RecordType::A).await,
        Err(DnsError::Unavailable(_))
    ));
    assert_eq!(
        dialer.calls(),
        [
            Call::Select(None, "127.0.0.1".into(), 5300, true),
            Call::Udp("offline".into(), "127.0.0.1".into(), 5300),
            Call::Select(None, "::1".into(), 53, true),
            Call::Udp("offline".into(), "::1".into(), 53),
        ]
    );
}

#[tokio::test]
async fn system_skips_rules_for_direct_overrides_and_infrastructure() {
    for (server, respect_rules, direct_only) in [
        ("system", false, false),
        ("system#DIRECT", true, false),
        ("system", true, true),
    ] {
        let (address, task) = support::udp_upstream(ANSWER, 1).await;
        let dialer = RecordingDialer::new("unused");
        let mut options = ResolverOptions::new([server]);
        options.respect_rules = respect_rules;
        options.dialer = Some(dialer.clone());
        let mut resolver = Resolver::new(options).unwrap();
        resolver.system.servers = parse_nameservers(&[address.to_string()]).unwrap();
        let result = if direct_only {
            resolver.resolve_proxy_server("node.test").await
        } else {
            resolver.resolve_direct("client.test").await
        };
        assert_eq!(result.unwrap(), [IpAddr::from(ANSWER)]);
        assert!(dialer.calls().is_empty());
        task.await.unwrap();
    }
}

#[tokio::test]
async fn rules_are_opt_in_and_explicit_selectors_take_precedence() {
    assert!(!ResolverOptions::default().respect_rules);
    assert!(Resolver::new(ResolverOptions::new(["udp://dns.test"])).is_err());
    for (respect_rules, suffix) in [(false, ""), (true, "#dIrEcT")] {
        let (address, task) = support::udp_upstream(ANSWER, 1).await;
        let dialer = RecordingDialer::new("unused");
        let mut options = ResolverOptions::new([format!("{address}{suffix}")]);
        options.respect_rules = respect_rules;
        options.dialer = Some(dialer.clone());
        let resolver = Resolver::new(options).unwrap();
        assert_eq!(
            resolver.resolve_direct("client.test").await.unwrap(),
            [IpAddr::from(ANSWER)]
        );
        assert!(dialer.calls().is_empty());
        task.await.unwrap();
    }
    let dialer = RecordingDialer::new("unused");
    let mut options = ResolverOptions::new(["udp://dns.test#manual"]);
    options.respect_rules = true;
    options.dialer = Some(dialer.clone());
    let resolver = Resolver::new(options).unwrap();
    resolver.resolve_proxy_target("client.test").await.unwrap();
    assert_eq!(
        dialer.calls(),
        [Call::Udp("manual".into(), "dns.test".into(), 53)]
    );
}

#[tokio::test]
async fn rules_select_the_endpoint_once_for_udp_and_its_tcp_retry() {
    let dialer = RecordingDialer::new("truncate");
    let mut options = ResolverOptions::new(["udp://DNS.Test:5300"]);
    options.respect_rules = true;
    options.dialer = Some(dialer.clone());
    let resolver = Resolver::new(options).unwrap();
    assert!(matches!(
        resolver.resolve("client.test", RecordType::A).await,
        Err(DnsError::Unavailable(_))
    ));
    assert_eq!(
        dialer.calls(),
        [
            Call::Select(None, "dns.test".into(), 5300, true),
            Call::Udp("truncate".into(), "dns.test".into(), 5300),
            Call::Tcp("truncate".into(), "dns.test".into(), 5300),
        ]
    );
}

#[tokio::test]
async fn stream_rules_use_the_endpoint_without_the_doh_path_or_question() {
    let dialer = RecordingDialer::new("leaf");
    let mut options = ResolverOptions::new([
        "tcp://[::1]:5353",
        "tls://dns.test",
        "https://web.test:8443/hidden?key=private",
        "https://[::1]/dns-query",
    ]);
    options.respect_rules = true;
    options.dialer = Some(dialer.clone());
    let resolver = Resolver::new(options).unwrap();
    assert!(
        resolver
            .resolve("client.test", RecordType::A)
            .await
            .is_err()
    );
    assert_eq!(
        dialer.calls(),
        [
            Call::Select(None, "::1".into(), 5353, false),
            Call::Tcp("leaf".into(), "::1".into(), 5353),
            Call::Select(None, "dns.test".into(), 853, false),
            Call::Tcp("leaf".into(), "dns.test".into(), 853),
            Call::Select(None, "web.test".into(), 8443, false),
            Call::Tcp("leaf".into(), "web.test".into(), 8443),
            Call::Select(None, "::1".into(), 443, false),
            Call::Tcp("leaf".into(), "::1".into(), 443),
        ]
    );
}

#[tokio::test]
async fn doq_rules_pin_before_bootstrap_even_when_the_first_dial_fails() {
    let dialer = RecordingDialer::new("offline");
    let mut options = ResolverOptions::new(["quic://dns.test:8853"]);
    options.respect_rules = true;
    options.dialer = Some(dialer.clone());
    options.use_hosts = true;
    options.hosts = vec![(
        "dns.test".into(),
        vec![IpAddr::from([127, 0, 0, 1]), IpAddr::from([127, 0, 0, 2])],
    )];
    let resolver = Resolver::new(options).unwrap();
    assert!(
        resolver
            .resolve("client.test", RecordType::A)
            .await
            .is_err()
    );
    assert_eq!(
        dialer.calls(),
        [
            Call::Select(None, "dns.test".into(), 8853, true),
            Call::Udp("offline".into(), "127.0.0.1".into(), 8853),
            Call::Udp("offline".into(), "127.0.0.2".into(), 8853),
        ]
    );
}

#[tokio::test]
async fn mismatched_datagram_route_fails_before_sending() {
    let dialer = RecordingDialer::new("changed");
    let mut options = ResolverOptions::new(["127.0.0.1"]);
    options.respect_rules = true;
    options.dialer = Some(dialer);
    let resolver = Resolver::new(options).unwrap();
    let error = resolver
        .resolve("client.test", RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "E_DNS_POLICY");
}

#[tokio::test]
async fn missing_selection_support_does_not_dial_an_unverified_route() {
    struct LegacyDialer;

    #[async_trait]
    impl DnsDialer for LegacyDialer {
        async fn dial(&self, _: Option<&str>, _: &str, _: u16) -> Result<BoxedIo, DnsError> {
            panic!("dialed an unverified route")
        }
    }

    for (strict, server) in [(true, "tcp://127.0.0.1#group"), (false, "tcp://127.0.0.1")] {
        let mut options = ResolverOptions::new([server]);
        options.strict = strict;
        options.respect_rules = !strict;
        options.dialer = Some(Arc::new(LegacyDialer));
        let resolver = Resolver::new(options).unwrap();
        assert!(matches!(
            resolver.resolve("client.test", RecordType::A).await,
            Err(DnsError::Unsupported(_))
        ));
    }
}

fn strict_options(dialer: &Arc<RecordingDialer>) -> ResolverOptions {
    ResolverOptions {
        strict: true,
        ipv6: false,
        dialer: Some(dialer.clone()),
        ..ResolverOptions::default()
    }
}

#[tokio::test]
async fn strict_has_no_implicit_normal_or_infrastructure_sets() {
    let defaults = Resolver::new(ResolverOptions::default()).unwrap();
    assert!(!defaults.strict());
    assert!(!defaults.normal.is_empty());
    assert!(!defaults.bootstrap.is_empty());

    let dialer = RecordingDialer::new("leaf");
    let mut options = strict_options(&dialer);
    options.use_hosts = true;
    options.hosts = vec![("mapped.test".into(), vec![IpAddr::from(ANSWER)])];
    let resolver = Resolver::new(options).unwrap();
    assert!(resolver.strict());
    assert!(resolver.normal.is_empty());
    assert!(resolver.proxy_resolution_sets.is_empty());
    assert!(resolver.bootstrap.is_empty());
    for result in [
        resolver.resolve("client.test", RecordType::A).await,
        resolver.resolve_direct("client.test").await,
        resolver.resolve_proxy_target("client.test").await,
        resolver.resolve_proxy_server("node.test").await,
        resolver.bootstrap_host("dns.test").await,
    ] {
        assert_eq!(result.unwrap_err().code(), "E_DNS_POLICY");
    }
    for result in [
        resolver.resolve_proxy_server("mapped.test").await,
        resolver.bootstrap_host("mapped.test").await,
        resolver.resolve_direct("mapped.test").await,
        resolver.resolve_proxy_target("mapped.test").await,
    ] {
        assert_eq!(result.unwrap(), [IpAddr::from(ANSWER)]);
    }
    assert!(dialer.calls().is_empty());
}

#[tokio::test]
async fn strict_bootstrap_is_explicit_direct_and_never_a_target_candidate() {
    for proxy_set in [false, true] {
        let (addr, task) = support::udp_upstream(ANSWER, 2).await;
        let dialer = RecordingDialer::new("leaf");
        let mut options = strict_options(&dialer);
        options.respect_rules = true;
        let servers = vec!["127.0.0.1#pool".into(), format!("{addr}#DIRECT")];
        if proxy_set {
            options.proxy_server_nameservers = servers;
        } else {
            options.default_nameservers = servers;
        }
        let resolver = Resolver::new(options).unwrap();
        assert!(resolver.normal.is_empty());
        assert_eq!(
            resolver.resolve_proxy_server("node.test").await.unwrap(),
            [IpAddr::from(ANSWER)]
        );
        assert_eq!(
            resolver.bootstrap_host("dns.test").await.unwrap(),
            [IpAddr::from(ANSWER)]
        );
        task.await.unwrap();
        assert!(resolver.resolve_proxy_target("node.test").await.is_err());
        assert!(resolver.resolve("dns.test", RecordType::A).await.is_err());
        assert!(dialer.calls().is_empty());
    }
}

#[tokio::test]
async fn strict_blocks_direct_entries_and_aliases_before_any_bootstrap_or_dial() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let dialer = RecordingDialer::new("leaf");
    let mut options = strict_options(&dialer);
    options.nameservers = vec![
        addr.to_string(),
        format!("{addr}#direct"),
        "system".into(),
        "quic://dns.test#DIRECT".into(),
        "quic://dns.test#alias".into(),
        "tcp://127.0.0.1#alias".into(),
    ];
    options.read_timeout = Duration::from_millis(50);
    let mut resolver = Resolver::new(options).unwrap();
    resolver.system.servers = parse_nameservers(&[addr.to_string()]).unwrap();
    assert!(resolver.proxy_resolution_sets.is_empty());
    assert!(resolver.resolve_proxy_server("node.test").await.is_err());
    assert!(resolver.bootstrap_host("dns.test").await.is_err());
    assert!(matches!(
        resolver.resolve("client.test", RecordType::A).await,
        Err(DnsError::Policy(_))
    ));
    assert_eq!(
        dialer.calls(),
        [
            Call::Select(Some("alias".into()), "dns.test".into(), 853, true),
            Call::Select(Some("alias".into()), "127.0.0.1".into(), 53, false),
        ]
    );
    assert_eq!(
        socket.try_recv(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn strict_policy_is_terminal_for_wire_direct_and_xudp_even_when_empty() {
    let dialer = RecordingDialer::new("leaf");
    let mut options = strict_options(&dialer);
    options.nameservers = vec!["127.0.0.1#normal".into()];
    options.fallback = vec!["127.0.0.1#fallback".into()];
    options.direct_nameservers = vec!["127.0.0.1#direct-group".into()];
    options.nameserver_policy = vec![
        (
            "+.blocked.test".into(),
            vec!["127.0.0.1#DIRECT".into(), "127.0.0.1#offline".into()],
        ),
        ("empty.test".into(), Vec::new()),
    ];
    let resolver = Resolver::new(options).unwrap();
    for (name, expected) in [
        ("client.blocked.test", "E_DNS_RESOLVE"),
        ("empty.test", "E_DNS_POLICY"),
    ] {
        let wire = support::query_bytes(name, RecordType::A, 42);
        assert_eq!(resolver.query(&wire).await.unwrap_err().code(), expected);
        assert_eq!(
            resolver
                .resolve_direct_family(name, Some(IpFamily::V4))
                .await
                .unwrap_err()
                .code(),
            expected
        );
        assert_eq!(
            resolver
                .resolve_proxy_target(name)
                .await
                .unwrap_err()
                .code(),
            expected
        );
    }
    let expected: Vec<_> = (0..3)
        .flat_map(|_| {
            [
                Call::Select(Some("offline".into()), "127.0.0.1".into(), 53, true),
                Call::Udp("offline".into(), "127.0.0.1".into(), 53),
            ]
        })
        .collect();
    assert_eq!(dialer.calls(), expected);
    assert_eq!(
        resolver.resolve_direct("other.test").await.unwrap(),
        [IpAddr::from(ANSWER)]
    );
    assert_eq!(
        dialer.calls(),
        [
            Call::Select(Some("normal".into()), "127.0.0.1".into(), 53, true),
            Call::Udp("leaf".into(), "127.0.0.1".into(), 53),
        ]
    );
}

#[tokio::test]
async fn strict_skips_ineligible_candidates_and_pins_each_expanded_fallback() {
    let dialer = RecordingDialer::new("leaf");
    let mut options = strict_options(&dialer);
    options.nameservers = vec!["127.0.0.1#REJECT".into(), "127.0.0.1#missing".into()];
    options.fallback = vec!["127.0.0.1#DIRECT".into(), "system#pool".into()];
    let mut resolver = Resolver::new(options).unwrap();
    resolver.system.servers = parse_nameservers(&["[::1]:5353".into()]).unwrap();
    assert_eq!(
        resolver.resolve_proxy_target("client.test").await.unwrap(),
        [IpAddr::from(ANSWER)]
    );
    assert_eq!(
        dialer.calls(),
        [
            Call::Select(Some("REJECT".into()), "127.0.0.1".into(), 53, true),
            Call::Select(Some("missing".into()), "127.0.0.1".into(), 53, true),
            Call::Select(Some("pool".into()), "::1".into(), 5353, true),
            Call::Udp("leaf".into(), "::1".into(), 5353),
        ]
    );
}

#[tokio::test]
async fn strict_rules_require_a_non_direct_leaf_for_system_and_regular_servers() {
    for leaf in ["DIRECT", "REJECT", "leaf"] {
        let dialer = RecordingDialer::new(leaf);
        let mut options = strict_options(&dialer);
        options.respect_rules = true;
        options.nameservers = vec![
            "system#DIRECT".into(),
            "system".into(),
            "127.0.0.1#DIRECT".into(),
            "127.0.0.1:5300".into(),
        ];
        let mut resolver = Resolver::new(options).unwrap();
        resolver.system.servers = parse_nameservers(&["127.0.0.1".into()]).unwrap();
        let result = resolver.resolve("client.test", RecordType::A).await;
        let mut calls = vec![Call::Select(None, "127.0.0.1".into(), 53, true)];
        if leaf == "leaf" {
            assert_eq!(result.unwrap(), [IpAddr::from(ANSWER)]);
            calls.push(Call::Udp("leaf".into(), "127.0.0.1".into(), 53));
        } else {
            assert_eq!(result.unwrap_err().code(), "E_DNS_POLICY");
            calls.push(Call::Select(None, "127.0.0.1".into(), 5300, true));
        }
        assert_eq!(dialer.calls(), calls);
    }
}

#[tokio::test]
async fn strict_socket_policy_failures_are_terminal_during_selection_and_dial() {
    for (selector, leaf, code) in [
        ("denied", "leaf", "E_PROTECT"),
        ("pool", "mark-failed", "E_DNS_IO"),
    ] {
        let dialer = RecordingDialer::new(leaf);
        let mut options = strict_options(&dialer);
        options.nameservers = vec![format!("127.0.0.1#{selector}"), "127.0.0.1#other".into()];
        options.fallback = vec!["127.0.0.1#fallback".into()];
        let resolver = Resolver::new(options).unwrap();
        assert_eq!(
            resolver
                .resolve_direct("client.test")
                .await
                .unwrap_err()
                .code(),
            code
        );
        let mut calls = vec![Call::Select(
            Some(selector.into()),
            "127.0.0.1".into(),
            53,
            true,
        )];
        if leaf == "mark-failed" {
            calls.push(Call::Udp(leaf.into(), "127.0.0.1".into(), 53));
        }
        assert_eq!(dialer.calls(), calls);
    }
}

/// Answer exactly one length-prefixed DNS query over an accepted DoT stream.
async fn answer_one_dot_query(
    mut stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    answer: [u8; 4],
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut length = [0u8; 2];
    stream.read_exact(&mut length).await.unwrap();
    let mut query = vec![0u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut query).await.unwrap();
    let response = support::response_bytes(&query, answer);
    stream
        .write_all(&(response.len() as u16).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&response).await.unwrap();
    stream.flush().await.unwrap();
}

fn bootstrap_options(strict: bool, default_nameservers: Vec<String>) -> ResolverOptions {
    let mut options = if strict {
        let dialer = RecordingDialer::new("leaf");
        let mut options = strict_options(&dialer);
        options.nameservers = vec!["127.0.0.1#pool".into()];
        options
    } else {
        ResolverOptions::new(["127.0.0.1:53"])
    };
    options.default_nameservers = default_nameservers;
    options.connect_timeout = Duration::from_secs(1);
    options.read_timeout = Duration::from_secs(1);
    options
}

#[tokio::test]
async fn literal_ip_dot_default_nameserver_bootstraps_over_verified_tls() {
    const BOOTSTRAP_ANSWER: [u8; 4] = [192, 0, 2, 90];
    for strict in [false, true] {
        let (server_config, client) = support::tls_pair(&["127.0.0.1"], b"dot");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let stream = support::accept_tls(listener, server_config).await;
            answer_one_dot_query(stream, BOOTSTRAP_ANSWER).await;
        });

        let mut options =
            bootstrap_options(strict, vec![format!("tls://127.0.0.1:{}", address.port())]);
        options.tls_config = Some(client);
        let resolver = Resolver::new(options).unwrap();

        let servers = resolver.bootstrap.servers();
        assert_eq!(servers.len(), 1, "strict={strict}");
        assert!(matches!(servers[0].kind, NameserverKind::Tls { .. }));
        assert!(
            !servers
                .iter()
                .any(|server| matches!(server.kind, NameserverKind::Udp(_)))
        );
        assert_eq!(
            resolver.bootstrap_host("bootstrap.test").await.unwrap(),
            [IpAddr::from(BOOTSTRAP_ANSWER)]
        );
        peer.await.unwrap();
    }
}

#[tokio::test]
async fn hostname_dot_default_nameserver_never_widens_to_public_plain_udp() {
    for strict in [false, true] {
        let options = bootstrap_options(strict, vec!["tls://dns.bootstrap.test".into()]);
        let resolver = Resolver::new(options).unwrap();
        assert!(
            resolver.bootstrap.servers().is_empty(),
            "an explicit hostname DoT set must not add public plain UDP (strict={strict})"
        );
        assert_eq!(
            resolver
                .bootstrap_host("lookup.test")
                .await
                .unwrap_err()
                .code(),
            "E_DNS_POLICY"
        );
    }
}

#[tokio::test]
async fn failed_literal_dot_bootstrap_never_falls_back_to_public_udp() {
    // The peer certificate names a different host, so verification must fail.
    let (server_config, client) = support::tls_pair(&["other.test"], b"dot");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let _ = tokio_rustls::TlsAcceptor::from(server_config)
            .accept(stream)
            .await;
    });

    let mut options = bootstrap_options(false, vec![format!("tls://127.0.0.1:{}", address.port())]);
    options.tls_config = Some(client);
    let resolver = Resolver::new(options).unwrap();

    let servers = resolver.bootstrap.servers();
    assert_eq!(servers.len(), 1);
    assert!(matches!(servers[0].kind, NameserverKind::Tls { .. }));
    assert!(
        !servers
            .iter()
            .any(|server| matches!(server.kind, NameserverKind::Udp(_)))
    );
    assert!(resolver.bootstrap_host("lookup.test").await.is_err());
    peer.await.unwrap();
}

#[tokio::test]
async fn explicit_system_bootstrap_honours_resolvers_without_duplicates() {
    for strict in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("resolv.conf");
        std::fs::write(&path, "nameserver 192.0.2.61\nnameserver 192.0.2.62\n").unwrap();
        let mut options = bootstrap_options(strict, vec!["system".into(), "system".into()]);
        options.resolv_conf = Some(path);
        let resolver = Resolver::new(options).unwrap();

        let servers = resolver.bootstrap.servers();
        let addresses: Vec<_> = servers
            .iter()
            .filter_map(|server| match &server.kind {
                NameserverKind::Udp(address) => Some(address.ip().to_string()),
                _ => None,
            })
            .collect();
        assert_eq!(
            addresses,
            vec!["192.0.2.61".to_string(), "192.0.2.62".to_string()],
            "repeated system entries must not duplicate resolvers (strict={strict})"
        );
        assert_eq!(servers.len(), 2);
    }
}

#[tokio::test]
async fn empty_system_bootstrap_fails_closed() {
    for strict in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("resolv.conf");
        std::fs::write(&path, "# no usable nameservers\n").unwrap();
        let mut options = bootstrap_options(strict, vec!["system".into()]);
        options.resolv_conf = Some(path);
        let resolver = Resolver::new(options).unwrap();
        assert!(
            resolver.bootstrap.servers().is_empty(),
            "an empty explicit system set must not widen to public plain UDP (strict={strict})"
        );
        assert_eq!(
            resolver
                .bootstrap_host("lookup.test")
                .await
                .unwrap_err()
                .code(),
            "E_DNS_POLICY"
        );
    }
}

#[tokio::test]
async fn explicit_direct_selectors_are_eligible_but_proxy_selectors_are_not() {
    for strict in [false, true] {
        let options = bootstrap_options(
            strict,
            vec![
                "udp://192.0.2.71:53#DIRECT".into(),
                "tcp://192.0.2.72:53#DIRECT".into(),
                "tls://192.0.2.73#DIRECT".into(),
                "udp://192.0.2.74:53#pool".into(),
                "tls://192.0.2.75#pool".into(),
                // An intentional duplicate retry stays eligible and ordered.
                "udp://192.0.2.71:53#DIRECT".into(),
            ],
        );
        let resolver = Resolver::new(options).unwrap();
        let servers = resolver.bootstrap.servers();
        assert_eq!(servers.len(), 4, "strict={strict}: {servers:?}");
        assert!(
            matches!(&servers[0].kind, NameserverKind::Udp(a) if a.ip() == IpAddr::from([192, 0, 2, 71]))
                && matches!(&servers[3].kind, NameserverKind::Udp(a) if a.ip() == IpAddr::from([192, 0, 2, 71])),
            "configured duplicate retries must be kept in order"
        );
        assert!(
            servers.iter().all(|server| server.proxy.is_none()),
            "a proxy selector must not enter the bootstrap set"
        );
        assert!(servers.iter().any(|server| matches!(
            &server.kind,
            NameserverKind::Udp(address) if address.ip() == IpAddr::from([192, 0, 2, 71])
        )));
        assert!(servers.iter().any(|server| matches!(
            &server.kind,
            NameserverKind::Tcp(address) if address.ip() == IpAddr::from([192, 0, 2, 72])
        )));
        assert!(servers.iter().any(|server| matches!(
            &server.kind,
            NameserverKind::Tls { host, .. } if host == "192.0.2.73"
        )));
    }
}

#[tokio::test]
async fn rcode_upstreams_answer_locally_without_traffic() {
    for (raw, expected) in [
        ("rcode://success", ResponseCode::NoError),
        ("rcode://nxdomain", ResponseCode::NXDomain),
        ("rcode://name_error", ResponseCode::NXDomain),
        ("rcode://refused", ResponseCode::Refused),
        ("rcode://servfail", ResponseCode::ServFail),
        ("rcode://notimp", ResponseCode::NotImp),
        ("rcode://formerr", ResponseCode::FormErr),
    ] {
        let resolver = Resolver::new(ResolverOptions::new([raw])).unwrap();
        assert!(matches!(
            resolver.normal.servers()[0].kind,
            NameserverKind::Rcode(_)
        ));
        let message = resolver
            .exchange(Name::from_ascii("blocked.test").unwrap(), RecordType::A)
            .await
            .unwrap_or_else(|error| panic!("{raw}: {error}"));
        assert_eq!(message.metadata.response_code, expected, "{raw}");
        assert!(message.answers.is_empty(), "{raw}");
        assert_eq!(message.queries.len(), 1, "{raw}");
    }
}

#[tokio::test]
async fn repeated_h3_hints_emit_only_the_h3_warning() {
    for order in [
        [
            "rcode://success#h3=true&h3=true",
            "rcode://refused#h3=false&h3=true",
        ],
        [
            "rcode://refused#h3=false&h3=true",
            "rcode://success#h3=true&h3=true",
        ],
    ] {
        let mut options = ResolverOptions::new(order);
        options.respect_rules = true;
        let resolver = Resolver::new(options).unwrap();
        let warnings = resolver.warnings();
        assert_eq!(
            warnings.iter().filter(|w| w.contains("HTTP/3")).count(),
            1,
            "one HTTP/3 warning: {warnings:?}"
        );
        assert_eq!(
            warnings
                .iter()
                .filter(|w| w.contains("unsupported parameters"))
                .count(),
            0,
            "repeated H3 hints must not add the generic warning: {warnings:?}"
        );
    }
}

#[tokio::test]
async fn fragment_warning_categories_are_independent_of_order() {
    for order in [
        ["rcode://success#other=1", "rcode://refused#h3=true&h3=true"],
        ["rcode://refused#h3=true&h3=true", "rcode://success#other=1"],
    ] {
        let mut options = ResolverOptions::new(order);
        options.respect_rules = true;
        let resolver = Resolver::new(options).unwrap();
        let warnings = resolver.warnings();
        let h3 = warnings.iter().filter(|w| w.contains("HTTP/3")).count();
        let other = warnings
            .iter()
            .filter(|w| w.contains("unsupported parameters"))
            .count();
        assert_eq!(h3, 1, "HTTP/3 category must appear once: {warnings:?}");
        assert_eq!(other, 1, "other category must appear once: {warnings:?}");
    }
}

#[tokio::test]
async fn fragment_hints_warn_once_without_echoing_private_text() {
    let mut h3 = ResolverOptions::new(["rcode://success#h3=true"]);
    h3.respect_rules = true;
    let warnings = Resolver::new(h3).unwrap().warnings().to_vec();
    let h3_warning: Vec<_> = warnings
        .iter()
        .filter(|warning| warning.contains("HTTP/3"))
        .collect();
    assert_eq!(h3_warning.len(), 1);
    assert!(h3_warning[0].contains("h3"));

    let mut other = ResolverOptions::new(["rcode://success#secret-internal=1"]);
    other.respect_rules = true;
    let warnings = Resolver::new(other).unwrap().warnings().to_vec();
    let generic: Vec<_> = warnings
        .iter()
        .filter(|warning| warning.contains("unsupported parameters"))
        .collect();
    assert_eq!(generic.len(), 1);
    assert!(!generic[0].contains("secret-internal"));
}

#[tokio::test]
async fn selected_leaf_named_rules_keeps_its_identity() {
    for strict in [false, true] {
        let dialer = RecordingDialer::new("RULES");
        let mut options = if strict {
            let mut options = strict_options(&dialer);
            options.nameservers = vec!["udp://dns.test:53#RULES".into()];
            options
        } else {
            let mut options = ResolverOptions::new(["udp://dns.test:53#RULES"]);
            options.respect_rules = false;
            options
        };
        options.dialer = Some(dialer.clone());
        let resolver = Resolver::new(options).unwrap();
        let resolved = if strict {
            resolver.resolve_proxy_target("client.test").await
        } else {
            resolver.resolve("client.test", RecordType::A).await
        };
        assert_eq!(resolved.unwrap(), [IpAddr::from(ANSWER)], "strict={strict}");
        assert_eq!(
            dialer.calls(),
            [
                Call::Select(None, "dns.test".into(), 53, true),
                Call::Udp("RULES".into(), "dns.test".into(), 53)
            ],
            "a leaf named RULES must stay proxied (strict={strict})"
        );
    }
}

#[tokio::test]
async fn doq_route_keeps_a_leaf_named_rules() {
    for strict in [false, true] {
        let dialer = RecordingDialer::new("RULES");
        let mut options = if strict {
            let mut options = strict_options(&dialer);
            options.nameservers = vec!["quic://127.0.0.1:853#RULES".into()];
            options
        } else {
            ResolverOptions::new(["quic://127.0.0.1:853#RULES"])
        };
        options.dialer = Some(dialer.clone());
        let resolver = Resolver::new(options).unwrap();
        let server = Nameserver::parse("quic://127.0.0.1:853#RULES").unwrap();

        // This is the route `query_doq` receives; it must keep the selected
        // leaf named RULES instead of turning it into a direct dial.
        let route = resolver
            .upstream_route(&server, &server.kind, false)
            .unwrap();
        assert!(route.pinned, "strict={strict}");
        assert_eq!(
            route.server.proxy.as_deref(),
            Some("RULES"),
            "strict={strict}"
        );
        assert_eq!(
            route.server.effective_proxy(),
            Some("RULES"),
            "a DoQ leaf named RULES must stay proxied (strict={strict})"
        );
        assert!(matches!(
            dialer.calls().as_slice(),
            [Call::Select(None, _, 853, true)]
        ));
    }
}

#[test]
fn rcode_is_rejected_for_infrastructure_nameservers() {
    // Positive control: this literal endpoint is valid on its own.
    assert!(Resolver::new(ResolverOptions::new(["udp://127.0.0.1:53#DIRECT"])).is_ok());

    let mut default = ResolverOptions::new(["udp://127.0.0.1:53#DIRECT"]);
    default.default_nameservers = vec!["rcode://refused".into()];
    assert!(Resolver::new(default).is_err(), "default-nameserver");

    let mut proxy = ResolverOptions::new(["udp://127.0.0.1:53#DIRECT"]);
    proxy.proxy_server_nameservers = vec!["rcode://nxdomain".into()];
    assert!(Resolver::new(proxy).is_err(), "proxy-server-nameserver");
}
