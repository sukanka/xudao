use super::*;
use crate::upstream::parse_nameservers;
use hickory_proto::op::OpCode;
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record};
use std::collections::{HashMap, VecDeque};
use std::net::Ipv6Addr;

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
    answer: [u8; 4],
    answer_aaaa: Option<[u8; 16]>,
    empty_a: bool,
}

impl RecordingDialer {
    fn new(leaf: &'static str) -> Arc<Self> {
        Self::with_answers(leaf, ANSWER, None, false)
    }

    fn with_answers(
        leaf: &'static str,
        answer: [u8; 4],
        answer_aaaa: Option<[u8; 16]>,
        empty_a: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::default(),
            leaf,
            answer,
            answer_aaaa,
            empty_a,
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
            Some("fallback") => Ok("leaf".into()),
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
            answer: self.answer,
            answer_aaaa: self.answer_aaaa,
            empty_a: self.empty_a,
        }))
    }
}

struct Datagram {
    proxy: String,
    response: Vec<u8>,
    answer: [u8; 4],
    answer_aaaa: Option<[u8; 16]>,
    empty_a: bool,
}

#[async_trait]
impl DnsDatagramSession for Datagram {
    async fn send(&mut self, message: &[u8]) -> Result<(), DnsError> {
        assert_ne!(self.proxy, "changed", "sent on the wrong route");
        self.response = datagram_response(message, self.answer, self.answer_aaaa, self.empty_a);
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

fn datagram_response(
    message: &[u8],
    answer: [u8; 4],
    answer_aaaa: Option<[u8; 16]>,
    empty_a: bool,
) -> Vec<u8> {
    if !empty_a && answer_aaaa.is_none() {
        return support::response_bytes(message, answer);
    }
    let request = Message::from_vec(message).expect("request parse");
    let query = request.queries[0].clone();
    let mut response = Message::response(request.metadata.id, OpCode::Query);
    response.metadata.recursion_available = true;
    response.add_query(query.clone());
    match query.query_type {
        RecordType::A if !empty_a => {
            response.add_answer(Record::from_rdata(
                query.name().clone(),
                60,
                RData::A(A::new(answer[0], answer[1], answer[2], answer[3])),
            ));
        }
        RecordType::AAAA => {
            if let Some(bytes) = answer_aaaa {
                response.add_answer(Record::from_rdata(
                    query.name().clone(),
                    60,
                    RData::AAAA(AAAA(Ipv6Addr::from(bytes))),
                ));
            }
        }
        _ => {}
    }
    response.to_vec().expect("response encode")
}

type ResponseBuilder = Box<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

/// A dialer that scripts selector choices and raw answer bytes.
struct BuilderDialer {
    calls: Mutex<Vec<Call>>,
    selects: Mutex<VecDeque<Result<&'static str, DnsError>>>,
    responses: Mutex<VecDeque<ResponseBuilder>>,
}

impl BuilderDialer {
    fn new(responses: Vec<ResponseBuilder>) -> Arc<Self> {
        Self::with_selects(Vec::new(), responses)
    }

    fn with_selects(
        selects: Vec<Result<&'static str, DnsError>>,
        responses: Vec<ResponseBuilder>,
    ) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::default(),
            selects: Mutex::new(selects.into()),
            responses: Mutex::new(responses.into()),
        })
    }

    fn calls(&self) -> Vec<Call> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

#[async_trait]
impl DnsDialer for BuilderDialer {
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
        match self.selects.lock().unwrap().pop_front() {
            Some(result) => result.map(str::to_owned),
            None => Ok("leaf".into()),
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
        let builder = self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| DnsError::Unavailable("no scripted response".into()))?;
        Ok(Box::new(BuilderDatagram {
            builder,
            response: None,
        }))
    }
}

struct BuilderDatagram {
    builder: ResponseBuilder,
    response: Option<Vec<u8>>,
}

#[async_trait]
impl DnsDatagramSession for BuilderDatagram {
    async fn send(&mut self, message: &[u8]) -> Result<(), DnsError> {
        self.response = Some((self.builder)(message));
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>, DnsError> {
        self.response
            .take()
            .ok_or_else(|| DnsError::Unavailable("no response".into()))
    }
}

fn record_response(records: Vec<Record>) -> ResponseBuilder {
    Box::new(move |request| {
        let request = Message::from_vec(request).expect("request");
        let mut response = Message::response(request.metadata.id, OpCode::Query);
        response.add_query(request.queries[0].clone());
        response.answers = records.clone();
        response.to_vec().expect("response")
    })
}

fn custom_response(
    customize: impl Fn(&Message, &mut Message) + Send + Sync + 'static,
) -> ResponseBuilder {
    Box::new(move |request| {
        let request = Message::from_vec(request).expect("request");
        let mut response = Message::response(request.metadata.id, OpCode::Query);
        response.add_query(request.queries[0].clone());
        customize(&request, &mut response);
        response.to_vec().expect("response")
    })
}

fn a_record(owner: &str, address: [u8; 4], ttl: u32) -> Record {
    Record::from_rdata(
        Name::from_ascii(owner).expect("owner"),
        ttl,
        RData::A(A::new(address[0], address[1], address[2], address[3])),
    )
}

fn cname_record(owner: &str, target: &str, ttl: u32) -> Record {
    Record::from_rdata(
        Name::from_ascii(owner).expect("owner"),
        ttl,
        RData::CNAME(CNAME(Name::from_ascii(target).expect("target"))),
    )
}

async fn protected_scripted(
    dialer: Arc<BuilderDialer>,
    ipv6: bool,
) -> (Result<Option<IpAddr>, DnsError>, Vec<Call>) {
    let mut options = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
    options.ipv6 = ipv6;
    let resolver = Resolver::new(options).unwrap();
    let result = resolver.resolve_protected_proxy_target("client.test").await;
    (result, dialer.calls())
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
            .upstream_route(&server, &server.kind, QueryScope::Normal)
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

fn protected_options<D: DnsDialer + 'static>(
    dialer: &Arc<D>,
    servers: Vec<String>,
) -> ResolverOptions {
    ResolverOptions {
        ipv6: false,
        dialer: Some(dialer.clone() as Arc<dyn DnsDialer>),
        nameservers: servers,
        ..ResolverOptions::default()
    }
}

fn mapped(answer: [u8; 4]) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[10] = 0xff;
    bytes[11] = 0xff;
    bytes[12..].copy_from_slice(&answer);
    bytes
}

#[tokio::test]
async fn protected_nonstrict_uses_policy_then_explicit_normal() {
    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
    options.nameserver_policy = vec![("protected.test".into(), vec!["127.0.0.1#policy".into()])];
    let resolver = Resolver::new(options).unwrap();

    assert_eq!(
        resolver
            .resolve_protected_proxy_target("protected.test")
            .await
            .unwrap(),
        Some(IpAddr::from(ANSWER))
    );
    assert_eq!(
        dialer.calls(),
        [
            Call::Select(Some("policy".into()), "127.0.0.1".into(), 53, true),
            Call::Udp("leaf".into(), "127.0.0.1".into(), 53),
        ]
    );

    assert_eq!(
        resolver
            .resolve_protected_proxy_target("ordinary.test")
            .await
            .unwrap(),
        Some(IpAddr::from(ANSWER))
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
async fn protected_nonstrict_keeps_domain_for_ineligible_primaries() {
    let direct = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    direct.set_nonblocking(true).unwrap();
    let direct_addr = direct.local_addr().unwrap();
    for servers in [
        Vec::new(),
        vec![direct_addr.to_string()],
        vec![format!("{direct_addr}#DIRECT")],
        vec!["system#pool".into()],
        vec!["rcode://name_error#pool".into()],
        vec![format!("{}#pool", direct_addr), direct_addr.to_string()],
        vec!["udp://dns.test#pool".into()],
    ] {
        let dialer = RecordingDialer::new("leaf");
        let mut options = protected_options(&dialer, servers);
        options.default_nameservers = vec![direct_addr.to_string()];
        let resolver = Resolver::new(options).unwrap();
        assert_eq!(
            resolver
                .resolve_protected_proxy_target("blocked.test")
                .await
                .unwrap(),
            None
        );
        assert!(dialer.calls().is_empty());
    }
    assert_eq!(
        direct.recv(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );

    // A matching ineligible policy must not fall through to a healthy normal
    // or fallback set.
    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
    options.fallback = vec!["127.0.0.1#fallback".into()];
    options.nameserver_policy = vec![("blocked.test".into(), vec!["127.0.0.1#DIRECT".into()])];
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("blocked.test")
            .await
            .unwrap(),
        None
    );
    assert!(dialer.calls().is_empty());
}

#[tokio::test]
async fn protected_nonstrict_tries_the_next_eligible_server_but_not_direct() {
    let dialer = RecordingDialer::new("leaf");
    let options = protected_options(
        &dialer,
        vec!["127.0.0.1#offline".into(), "127.0.0.1#fallback".into()],
    );
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("client.test")
            .await
            .unwrap(),
        Some(IpAddr::from(ANSWER))
    );
    assert_eq!(
        dialer.calls(),
        [
            Call::Select(Some("offline".into()), "127.0.0.1".into(), 53, true),
            Call::Udp("offline".into(), "127.0.0.1".into(), 53),
            Call::Select(Some("fallback".into()), "127.0.0.1".into(), 53, true),
            Call::Udp("leaf".into(), "127.0.0.1".into(), 53),
        ]
    );

    // A selector that resolves to DIRECT is terminal and never reaches the
    // next configured server.
    let dialer = RecordingDialer::new("leaf");
    let options = protected_options(
        &dialer,
        vec!["127.0.0.1#alias".into(), "127.0.0.1#fallback".into()],
    );
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("client.test")
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        dialer.calls(),
        [Call::Select(
            Some("alias".into()),
            "127.0.0.1".into(),
            53,
            true
        )]
    );

    // Socket policy failures are always propagated.
    let dialer = RecordingDialer::new("leaf");
    let resolver =
        Resolver::new(protected_options(&dialer, vec!["127.0.0.1#denied".into()])).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("client.test")
            .await
            .unwrap_err()
            .code(),
        "E_PROTECT"
    );
}

#[tokio::test]
async fn protected_strict_keeps_strict_policy_and_fails_closed() {
    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
    options.strict = true;
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("client.test")
            .await
            .unwrap(),
        Some(IpAddr::from(ANSWER))
    );

    // An ineligible policy is terminal and fails closed.
    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
    options.strict = true;
    options.nameserver_policy = vec![("blocked.test".into(), vec!["127.0.0.1#DIRECT".into()])];
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("blocked.test")
            .await
            .unwrap_err()
            .code(),
        "E_DNS_POLICY"
    );
    assert!(dialer.calls().is_empty());

    // A proxied fallback remains eligible.
    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(&dialer, vec!["127.0.0.1#offline".into()]);
    options.strict = true;
    options.fallback = vec!["127.0.0.1#fallback".into()];
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("client.test")
            .await
            .unwrap(),
        Some(IpAddr::from(ANSWER))
    );
    assert_eq!(
        dialer.calls(),
        [
            Call::Select(Some("offline".into()), "127.0.0.1".into(), 53, true),
            Call::Udp("offline".into(), "127.0.0.1".into(), 53),
            Call::Select(Some("fallback".into()), "127.0.0.1".into(), 53, true),
            Call::Udp("leaf".into(), "127.0.0.1".into(), 53),
        ]
    );

    // Strict keeps its ordinary rules and proxied system policy.
    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(&dialer, vec!["127.0.0.1".into()]);
    options.strict = true;
    options.respect_rules = true;
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("client.test")
            .await
            .unwrap(),
        Some(IpAddr::from(ANSWER))
    );
    assert_eq!(
        dialer.calls(),
        [
            Call::Select(None, "127.0.0.1".into(), 53, true),
            Call::Udp("leaf".into(), "127.0.0.1".into(), 53),
        ]
    );

    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(&dialer, vec!["system#pool".into()]);
    options.strict = true;
    let mut resolver = Resolver::new(options).unwrap();
    resolver.system.servers = parse_nameservers(&["127.0.0.1".into()]).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("client.test")
            .await
            .unwrap(),
        Some(IpAddr::from(ANSWER))
    );
    assert_eq!(
        dialer.calls(),
        [
            Call::Select(Some("pool".into()), "127.0.0.1".into(), 53, true),
            Call::Udp("leaf".into(), "127.0.0.1".into(), 53),
        ]
    );

    // A local rcode primary is terminal: the proxied fallback is never
    // contacted and strict mode fails closed without a usable address.
    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(&dialer, vec!["rcode://name_error#pool".into()]);
    options.strict = true;
    options.fallback = vec!["127.0.0.1#fallback".into()];
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("client.test")
            .await
            .unwrap_err()
            .code(),
        "E_DNS_POLICY"
    );
    assert!(dialer.calls().is_empty());

    for (answer, answer_aaaa, empty_a) in [([10, 0, 0, 1], None, false), (ANSWER, None, true)] {
        let dialer = RecordingDialer::with_answers("leaf", answer, answer_aaaa, empty_a);
        let mut options = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
        options.strict = true;
        let resolver = Resolver::new(options).unwrap();
        assert_eq!(
            resolver
                .resolve_protected_proxy_target("client.test")
                .await
                .unwrap_err()
                .code(),
            "E_DNS_RESOLVE"
        );
    }
}

#[tokio::test]
async fn protected_nonstrict_prefers_a_and_falls_back_to_enabled_aaaa() {
    let dialer = RecordingDialer::with_answers("leaf", ANSWER, None, false);
    let mut options = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
    options.ipv6 = true;
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("client.test")
            .await
            .unwrap(),
        Some(IpAddr::from(ANSWER))
    );
    assert!(matches!(
        dialer.calls().as_slice(),
        [Call::Select(_, _, 53, true), Call::Udp(_, _, 53)]
    ));

    let aaaa = "2001:db8::7".parse::<Ipv6Addr>().unwrap().octets();
    let dialer = RecordingDialer::with_answers("leaf", ANSWER, Some(aaaa), true);
    let mut options = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
    options.ipv6 = true;
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("client.test")
            .await
            .unwrap(),
        Some(IpAddr::V6("2001:db8::7".parse().unwrap()))
    );
    assert_eq!(
        dialer.calls(),
        [
            Call::Select(Some("normal".into()), "127.0.0.1".into(), 53, true),
            Call::Udp("leaf".into(), "127.0.0.1".into(), 53),
            Call::Select(Some("normal".into()), "127.0.0.1".into(), 53, true),
            Call::Udp("leaf".into(), "127.0.0.1".into(), 53),
        ]
    );
}

#[tokio::test]
async fn protected_target_address_canonicalizes_and_filters() {
    let dialer = RecordingDialer::new("leaf");
    let resolver =
        Resolver::new(protected_options(&dialer, vec!["127.0.0.1#normal".into()])).unwrap();
    assert_eq!(
        resolver.protected_target_address(IpAddr::from(ANSWER)),
        Some(IpAddr::from(ANSWER))
    );
    assert_eq!(
        resolver.protected_target_address(IpAddr::V6(Ipv6Addr::from(mapped(ANSWER)))),
        Some(IpAddr::from(ANSWER))
    );
    for address in [
        IpAddr::from([127, 0, 0, 1]),
        IpAddr::from([10, 0, 0, 1]),
        IpAddr::from([169, 254, 1, 1]),
        IpAddr::from([0, 0, 0, 0]),
        IpAddr::from([0, 1, 2, 3]),
        IpAddr::from([100, 64, 0, 0]),
        IpAddr::from([100, 100, 0, 1]),
        IpAddr::from([100, 127, 255, 255]),
        IpAddr::from([224, 0, 0, 1]),
        IpAddr::from([255, 255, 255, 255]),
        IpAddr::V6(Ipv6Addr::from(mapped([0, 1, 2, 3]))),
        IpAddr::V6(Ipv6Addr::from(mapped([100, 64, 0, 1]))),
        IpAddr::V6("fc00::1".parse().unwrap()),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V6("::1".parse().unwrap()),
        IpAddr::V6("::".parse().unwrap()),
    ] {
        assert_eq!(resolver.protected_target_address(address), None);
    }
    for address in [
        IpAddr::from([1, 2, 3, 4]),
        IpAddr::from([100, 63, 255, 255]),
        IpAddr::from([100, 128, 0, 0]),
        IpAddr::from([192, 0, 2, 7]),
    ] {
        assert_eq!(resolver.protected_target_address(address), Some(address));
    }

    let mut fake = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
    fake.mode = DnsMode::FakeIp;
    let resolver = Resolver::new(fake).unwrap();
    assert_eq!(
        resolver.protected_target_address(IpAddr::from([198, 18, 0, 1])),
        None
    );
    assert_eq!(
        resolver.protected_target_address(IpAddr::V6(Ipv6Addr::from(mapped([198, 18, 0, 1])))),
        None
    );
}

#[tokio::test]
async fn protected_nonstrict_never_contacts_direct_or_system_sets() {
    let direct = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    direct.set_nonblocking(true).unwrap();
    let direct_addr = direct.local_addr().unwrap();
    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
    options.direct_nameservers = vec![direct_addr.to_string()];
    let mut resolver = Resolver::new(options).unwrap();
    resolver.system.servers = parse_nameservers(&[direct_addr.to_string()]).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("client.test")
            .await
            .unwrap(),
        Some(IpAddr::from(ANSWER))
    );
    assert_eq!(
        direct.recv(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn protected_hosts_honour_family_order_and_predicate() {
    let public_v6: Ipv6Addr = "2001:db8::7".parse().unwrap();
    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
    options.use_hosts = true;
    options.hosts = vec![(
        "mapped.test".into(),
        vec![IpAddr::V6(public_v6), IpAddr::from(ANSWER)],
    )];
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("mapped.test")
            .await
            .unwrap(),
        Some(IpAddr::from(ANSWER))
    );
    assert!(dialer.calls().is_empty());

    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
    options.use_hosts = true;
    options.hosts = vec![("v6.test".into(), vec![IpAddr::V6(public_v6)])];
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("v6.test")
            .await
            .unwrap(),
        None
    );

    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
    options.use_hosts = true;
    options.ipv6 = true;
    options.hosts = vec![("v6.test".into(), vec![IpAddr::V6(public_v6)])];
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("v6.test")
            .await
            .unwrap(),
        Some(IpAddr::V6(public_v6))
    );

    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
    options.use_hosts = true;
    options.hosts = vec![("local.test".into(), vec![IpAddr::from([10, 0, 0, 1])])];
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("local.test")
            .await
            .unwrap(),
        None
    );

    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
    options.use_hosts = true;
    options.strict = true;
    options.hosts = vec![("local.test".into(), vec![IpAddr::from([10, 0, 0, 1])])];
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("local.test")
            .await
            .unwrap_err()
            .code(),
        "E_DNS_RESOLVE"
    );
}

#[tokio::test]
async fn protected_strict_explicit_rules_still_select_a_leaf() {
    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(&dialer, vec!["127.0.0.1#RULES".into()]);
    options.strict = true;
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("client.test")
            .await
            .unwrap(),
        Some(IpAddr::from(ANSWER))
    );
    assert_eq!(
        dialer.calls(),
        [
            Call::Select(None, "127.0.0.1".into(), 53, true),
            Call::Udp("leaf".into(), "127.0.0.1".into(), 53),
        ]
    );
}

#[tokio::test]
async fn protected_literal_destinations_use_the_same_predicate() {
    let dialer = RecordingDialer::new("leaf");
    let resolver =
        Resolver::new(protected_options(&dialer, vec!["127.0.0.1#normal".into()])).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("192.0.2.7")
            .await
            .unwrap(),
        Some(IpAddr::from(ANSWER))
    );
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("10.0.0.1")
            .await
            .unwrap(),
        None
    );
    assert!(dialer.calls().is_empty());

    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
    options.strict = true;
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("10.0.0.1")
            .await
            .unwrap_err()
            .code(),
        "E_DNS_RESOLVE"
    );
}

struct PerSelectorDialer {
    calls: Mutex<Vec<Call>>,
    answers: Mutex<HashMap<&'static str, [u8; 4]>>,
}

impl PerSelectorDialer {
    fn new(answers: &[(&'static str, [u8; 4])]) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::default(),
            answers: Mutex::new(answers.iter().copied().collect()),
        })
    }

    fn calls(&self) -> Vec<Call> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

#[async_trait]
impl DnsDialer for PerSelectorDialer {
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
        Ok(selector.unwrap_or("leaf").to_string())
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
        let answer = self
            .answers
            .lock()
            .unwrap()
            .get(proxy)
            .copied()
            .unwrap_or(ANSWER);
        Ok(Box::new(Datagram {
            proxy: proxy.into(),
            response: Vec::new(),
            answer,
            answer_aaaa: None,
            empty_a: false,
        }))
    }
}

#[tokio::test]
async fn protected_rejects_wrong_echo_and_invalid_aliases() {
    let cases: Vec<(&str, ResponseBuilder)> = vec![
        (
            "wrong name",
            custom_response(|_, response| {
                response.queries[0].set_name(Name::from_ascii("other.test.").unwrap());
                response.answers = vec![a_record("client.test.", ANSWER, 60)];
            }),
        ),
        (
            "wrong type",
            custom_response(|_, response| {
                response.queries[0].set_query_type(RecordType::AAAA);
                response.answers = vec![a_record("client.test.", ANSWER, 60)];
            }),
        ),
        (
            "wrong class",
            custom_response(|_, response| {
                response.queries[0].set_query_class(DNSClass::CH);
                response.answers = vec![a_record("client.test.", ANSWER, 60)];
            }),
        ),
        (
            "wrong opcode",
            custom_response(|_, response| {
                response.metadata.op_code = OpCode::Notify;
                response.answers = vec![a_record("client.test.", ANSWER, 60)];
            }),
        ),
        (
            "wrong id",
            custom_response(|_, response| {
                response.metadata.id = response.metadata.id.wrapping_add(1);
                response.answers = vec![a_record("client.test.", ANSWER, 60)];
            }),
        ),
        (
            "conflicting alias",
            record_response(vec![
                cname_record("client.test.", "a.test.", 60),
                cname_record("client.test.", "b.test.", 60),
            ]),
        ),
        (
            "alias cycle",
            record_response(vec![
                cname_record("client.test.", "a.test.", 60),
                cname_record("a.test.", "client.test.", 60),
            ]),
        ),
        (
            "unrelated owner only",
            record_response(vec![a_record("evil.test.", [192, 0, 2, 9], 60)]),
        ),
        (
            "non-IN terminal owner",
            record_response(vec![{
                let mut record = a_record("client.test.", ANSWER, 60);
                record.dns_class = DNSClass::CH;
                record
            }]),
        ),
    ];
    for (label, builder) in cases {
        let (result, calls) = protected_scripted(BuilderDialer::new(vec![builder]), false).await;
        assert_eq!(result.unwrap(), None, "{label}");
        assert!(matches!(
            calls.as_slice(),
            [Call::Select(_, _, 53, true), Call::Udp(proxy, _, 53)] if proxy == "leaf"
        ));
    }

    let dialer = BuilderDialer::new(vec![custom_response(|_, response| {
        response.queries[0].set_name(Name::from_ascii("other.test.").unwrap());
        response.answers = vec![a_record("client.test.", ANSWER, 60)];
    })]);
    let mut options = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
    options.strict = true;
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("client.test")
            .await
            .unwrap_err()
            .code(),
        "E_DNS_INVALID"
    );
}

#[tokio::test]
async fn protected_accepts_terminal_owner_with_mixed_order_and_ttl_zero() {
    let cases: Vec<(&str, ResponseBuilder)> = vec![
        (
            "unrelated first",
            record_response(vec![
                a_record("evil.test.", [192, 0, 2, 9], 60),
                a_record("client.test.", ANSWER, 60),
            ]),
        ),
        (
            "mixed order alias",
            record_response(vec![
                a_record("end.test.", ANSWER, 60),
                cname_record("mid.test.", "end.test.", 30),
                cname_record("client.test.", "start.test.", 60),
                cname_record("start.test.", "mid.test.", 50),
            ]),
        ),
        (
            "zero ttl immediate",
            record_response(vec![a_record("client.test.", ANSWER, 0)]),
        ),
    ];
    for (label, builder) in cases {
        let (result, calls) = protected_scripted(BuilderDialer::new(vec![builder]), false).await;
        assert_eq!(result.unwrap(), Some(IpAddr::from(ANSWER)), "{label}");
        assert!(matches!(
            calls.as_slice(),
            [Call::Select(_, _, 53, true), Call::Udp(proxy, _, 53)] if proxy == "leaf"
        ));
    }
}

#[tokio::test]
async fn protected_filters_unusable_before_aaaa_and_alternate_servers() {
    let aaaa = "2001:db8::7".parse::<Ipv6Addr>().unwrap().octets();
    let dialer = RecordingDialer::with_answers("leaf", [10, 0, 0, 1], Some(aaaa), false);
    let mut options = protected_options(&dialer, vec!["127.0.0.1#normal".into()]);
    options.ipv6 = true;
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("client.test")
            .await
            .unwrap(),
        Some(IpAddr::V6("2001:db8::7".parse().unwrap()))
    );
    assert_eq!(
        dialer.calls(),
        [
            Call::Select(Some("normal".into()), "127.0.0.1".into(), 53, true),
            Call::Udp("leaf".into(), "127.0.0.1".into(), 53),
            Call::Select(Some("normal".into()), "127.0.0.1".into(), 53, true),
            Call::Udp("leaf".into(), "127.0.0.1".into(), 53),
        ]
    );

    let dialer = PerSelectorDialer::new(&[("private", [10, 0, 0, 1]), ("public", ANSWER)]);
    let resolver = Resolver::new(protected_options(
        &dialer,
        vec!["127.0.0.1#private".into(), "127.0.0.1#public".into()],
    ))
    .unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("client.test")
            .await
            .unwrap(),
        Some(IpAddr::from(ANSWER))
    );
    assert_eq!(
        dialer.calls(),
        [
            Call::Select(Some("private".into()), "127.0.0.1".into(), 53, true),
            Call::Udp("private".into(), "127.0.0.1".into(), 53),
            Call::Select(Some("public".into()), "127.0.0.1".into(), 53, true),
            Call::Udp("public".into(), "127.0.0.1".into(), 53),
        ]
    );
}

#[tokio::test]
async fn protected_direct_selector_is_terminal_across_families() {
    let dialer = BuilderDialer::with_selects(vec![Ok("DIRECT"), Ok("leaf")], Vec::new());
    let (result, calls) = protected_scripted(dialer, true).await;
    assert_eq!(result.unwrap(), None);
    assert_eq!(
        calls,
        [Call::Select(
            Some("normal".into()),
            "127.0.0.1".into(),
            53,
            true
        )]
    );
}

#[tokio::test]
async fn protected_strict_skips_ineligible_direct_entry_and_uses_proxy() {
    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(
        &dialer,
        vec!["127.0.0.1#DIRECT".into(), "127.0.0.1#normal".into()],
    );
    options.strict = true;
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver
            .resolve_protected_proxy_target("client.test")
            .await
            .unwrap(),
        Some(IpAddr::from(ANSWER))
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
async fn strict_ordinary_rcode_is_terminal_without_fallback() {
    let dialer = RecordingDialer::new("leaf");
    let mut options = protected_options(&dialer, vec!["rcode://name_error#pool".into()]);
    options.strict = true;
    options.fallback = vec!["127.0.0.1#fallback".into()];
    let resolver = Resolver::new(options).unwrap();

    // The ordinary strict target path keeps its local no-query answer and
    // never asks the proxied fallback.
    assert!(
        resolver
            .resolve_proxy_target("client.test")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(dialer.calls().is_empty());
}
