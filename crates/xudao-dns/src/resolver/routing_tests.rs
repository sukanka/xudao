#[path = "../../tests/support/mod.rs"]
mod support;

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
        Ok(self.leaf.into())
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
