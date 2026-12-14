use super::*;

#[derive(Debug, PartialEq)]
enum Call {
    Udp(String, String, u16),
}

#[derive(Default)]
struct RecordingDialer(Mutex<Vec<Call>>);

#[async_trait]
impl DnsDialer for RecordingDialer {
    async fn dial(&self, _: Option<&str>, _: &str, _: u16) -> Result<BoxedIo, DnsError> {
        panic!("unexpected stream dial")
    }

    async fn dial_udp(
        &self,
        proxy: &str,
        host: &str,
        port: u16,
    ) -> Result<Box<dyn DnsDatagramSession>, DnsError> {
        self.0
            .lock()
            .unwrap()
            .push(Call::Udp(proxy.into(), host.into(), port));
        Err(DnsError::Unavailable("test upstream offline".into()))
    }
}

#[tokio::test]
async fn system_expansion_retains_the_selector_on_every_address() {
    let dialer = Arc::new(RecordingDialer::default());
    let mut options = ResolverOptions::new(["system#pool"]);
    options.dialer = Some(dialer.clone());
    let mut resolver = Resolver::new(options).unwrap();
    resolver.system.servers = parse_nameservers(&["127.0.0.1".into(), "::1".into()]).unwrap();

    assert!(resolver.resolve_proxy_server("node.test").await.is_err());
    assert!(dialer.0.lock().unwrap().is_empty());
    assert!(matches!(
        resolver.resolve("client.test", RecordType::A).await,
        Err(DnsError::Unavailable(_))
    ));
    assert_eq!(
        *dialer.0.lock().unwrap(),
        [
            Call::Udp("pool".into(), "127.0.0.1".into(), 53),
            Call::Udp("pool".into(), "::1".into(), 53),
        ]
    );
}
