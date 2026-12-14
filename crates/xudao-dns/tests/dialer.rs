mod support;

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::rr::RecordType;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xudao_dns::{
    BoxedIo, DnsDatagramSession, DnsDialer, DnsError, MAX_DNS_DATAGRAM_BYTES, Resolver,
    ResolverOptions,
};

#[derive(Debug, PartialEq, Eq)]
enum Transport {
    Tcp,
    Udp,
}

type DialRecord = (Transport, Option<String>, String, u16);
type DialLog = Arc<Mutex<Vec<DialRecord>>>;

struct MockDialer {
    seen: DialLog,
    address: [u8; 4],
}

#[async_trait::async_trait]
impl DnsDialer for MockDialer {
    async fn dial(&self, proxy: Option<&str>, host: &str, port: u16) -> Result<BoxedIo, DnsError> {
        self.record(Transport::Tcp, proxy, host, port);
        let (client, mut server) = tokio::io::duplex(4096);
        let address = self.address;
        tokio::spawn(async move {
            let mut length = [0u8; 2];
            server
                .read_exact(&mut length)
                .await
                .expect("dialer request length");
            let mut request = vec![0u8; u16::from_be_bytes(length) as usize];
            server
                .read_exact(&mut request)
                .await
                .expect("dialer request");
            let response = support::response_bytes(&request, address);
            server
                .write_all(&(response.len() as u16).to_be_bytes())
                .await
                .expect("dialer response length");
            server.write_all(&response).await.expect("dialer response");
        });
        Ok(Box::new(client))
    }

    async fn dial_udp(
        &self,
        proxy: &str,
        host: &str,
        port: u16,
    ) -> Result<Box<dyn DnsDatagramSession>, DnsError> {
        self.record(Transport::Udp, Some(proxy), host, port);
        match proxy {
            "connect-timeout" => return std::future::pending().await,
            "http" => {
                return Err(DnsError::Unsupported(
                    "HTTP outbound does not support UDP".into(),
                ));
            }
            _ => {}
        }
        Ok(Box::new(MockDatagram {
            proxy: proxy.to_owned(),
            address: self.address,
            response: None,
        }))
    }
}

impl MockDialer {
    fn record(&self, transport: Transport, proxy: Option<&str>, host: &str, port: u16) {
        self.seen.lock().expect("dialer log").push((
            transport,
            proxy.map(str::to_owned),
            host.to_owned(),
            port,
        ));
    }
}

struct MockDatagram {
    proxy: String,
    address: [u8; 4],
    response: Option<Vec<u8>>,
}

#[async_trait::async_trait]
impl DnsDatagramSession for MockDatagram {
    async fn send(&mut self, message: &[u8]) -> Result<(), DnsError> {
        if self.proxy == "send-timeout" {
            return std::future::pending().await;
        }
        let mut response = support::response_bytes(message, self.address);
        match self.proxy.as_str() {
            "truncated" | "xudp" | "bad-id" => {
                response[2] |= 0x02;
                response.truncate(12);
                if self.proxy == "bad-id" {
                    response[0] ^= 1;
                }
            }
            "oversized" => response.resize(MAX_DNS_DATAGRAM_BYTES + 1, 0),
            _ => {}
        }
        self.response = Some(response);
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>, DnsError> {
        if self.proxy == "read-timeout" {
            return std::future::pending().await;
        }
        Ok(self
            .response
            .take()
            .expect("UDP request sent before receive"))
    }

    fn tcp_proxy(&self) -> Option<&str> {
        matches!(self.proxy.as_str(), "truncated" | "xudp").then_some("selected-member")
    }

    fn tcp_peer_ip(&self) -> Option<IpAddr> {
        (self.proxy == "xudp").then(|| "2001:db8::53".parse().expect("peer IP"))
    }
}

#[tokio::test]
async fn resolves_through_injected_proxy_dialer() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut options = ResolverOptions::new(["tcp://127.0.0.1:53#proxy".to_string()]);
    options.dialer = Some(Arc::new(MockDialer {
        seen: Arc::clone(&seen),
        address: [192, 0, 2, 48],
    }));
    options.connect_timeout = Duration::from_secs(3);
    options.read_timeout = Duration::from_secs(3);
    let resolver = Resolver::new(options).expect("resolver");

    let addresses = resolver
        .resolve("example.com.", RecordType::A)
        .await
        .expect("resolve through dialer");
    assert_eq!(addresses, vec!["192.0.2.48".parse::<IpAddr>().expect("ip")]);

    {
        let seen = seen.lock().expect("dialer log");
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0],
            dial_record(Transport::Tcp, "proxy", "127.0.0.1", 53)
        );
    }

    assert!(
        resolver.resolve_proxy_server("example.com").await.is_err(),
        "proxy-server resolution must stay direct"
    );
}

#[tokio::test]
async fn proxied_upstream_without_a_dialer_returns_unsupported() {
    let options = ResolverOptions::new(["tcp://127.0.0.1:53#proxy".to_string()]);
    let resolver = Resolver::new(options).expect("resolver");
    let error = resolver
        .resolve("example.com.", RecordType::A)
        .await
        .expect_err("proxied upstream needs a dialer");
    assert!(matches!(error, DnsError::Unsupported(_)), "{error}");
}

fn dial_record(transport: Transport, proxy: &str, host: &str, port: u16) -> DialRecord {
    (transport, Some(proxy.to_owned()), host.to_owned(), port)
}

async fn resolve_udp<const N: usize>(
    nameservers: [&str; N],
) -> (Result<Vec<IpAddr>, DnsError>, Vec<DialRecord>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut options = ResolverOptions::new(nameservers);
    options.dialer = Some(Arc::new(MockDialer {
        seen: Arc::clone(&seen),
        address: [192, 0, 2, 48],
    }));
    options.connect_timeout = Duration::from_millis(30);
    options.read_timeout = Duration::from_millis(30);
    let resolver = Resolver::new(options).expect("resolver");
    let result = resolver.resolve("example.test.", RecordType::A).await;
    let log = std::mem::take(&mut *seen.lock().expect("dialer log"));
    (result, log)
}

#[tokio::test]
async fn proxied_udp_dials_ip_literals_and_hostnames() {
    for (nameserver, host, port) in [
        ("192.0.2.1#proxy", "192.0.2.1", 53),
        ("udp://[2001:db8::53]:5353#proxy", "2001:db8::53", 5353),
        ("udp://DNS.EXAMPLE.:5300#proxy", "dns.example", 5300),
    ] {
        let (result, log) = resolve_udp([nameserver]).await;
        assert_eq!(
            result.expect("proxied DNS"),
            [IpAddr::from([192, 0, 2, 48])]
        );
        assert_eq!(log, [dial_record(Transport::Udp, "proxy", host, port)]);
    }
}

#[tokio::test]
async fn proxied_udp_times_out_during_connect_send_and_receive() {
    for (proxy, phase) in [
        ("connect-timeout", "timeout connecting"),
        ("send-timeout", "timeout exchanging"),
        ("read-timeout", "timeout exchanging"),
    ] {
        let nameserver = format!("192.0.2.1#{proxy}");
        let (result, log) = resolve_udp([&nameserver]).await;
        let Err(DnsError::Unavailable(message)) = result else {
            panic!("expected a DNS timeout, got {result:?}");
        };
        assert!(message.contains(phase), "{message}");
        assert_eq!(log, [dial_record(Transport::Udp, proxy, "192.0.2.1", 53)]);
    }
}

#[tokio::test]
async fn proxied_udp_truncation_retries_tcp_on_the_selected_member() {
    let (result, log) = resolve_udp(["udp://dns.example:5300#truncated"]).await;
    assert_eq!(result.expect("TCP answer"), [IpAddr::from([192, 0, 2, 48])]);
    assert_eq!(
        log,
        [
            dial_record(Transport::Udp, "truncated", "dns.example", 5300),
            dial_record(Transport::Tcp, "selected-member", "dns.example", 5300),
        ]
    );
}

#[tokio::test]
async fn proxied_udp_truncation_reuses_the_bootstrapped_ip_on_the_selected_member() {
    let (result, log) = resolve_udp(["udp://dns.example:5300#xudp"]).await;
    assert_eq!(result.expect("TCP answer"), [IpAddr::from([192, 0, 2, 48])]);
    assert_eq!(
        log,
        [
            dial_record(Transport::Udp, "xudp", "dns.example", 5300),
            dial_record(Transport::Tcp, "selected-member", "2001:db8::53", 5300),
        ]
    );
}

#[tokio::test]
async fn proxied_udp_rejects_invalid_responses_without_tcp_retry() {
    for proxy in ["bad-id", "oversized"] {
        let nameserver = format!("192.0.2.1#{proxy}");
        let (result, log) = resolve_udp([&nameserver]).await;
        assert!(matches!(result, Err(DnsError::Invalid(_))), "{result:?}");
        assert_eq!(log, [dial_record(Transport::Udp, proxy, "192.0.2.1", 53)]);
    }
}

#[tokio::test]
async fn proxied_udp_preserves_unsupported_outbound_error() {
    let (result, log) = resolve_udp(["192.0.2.1#http"]).await;
    assert!(
        matches!(result, Err(DnsError::Unsupported(_))),
        "{result:?}"
    );
    assert_eq!(log, [dial_record(Transport::Udp, "http", "192.0.2.1", 53)]);
}

#[tokio::test]
async fn proxied_udp_tries_remaining_nameservers_in_order() {
    let (result, log) = resolve_udp([
        "192.0.2.1#http",
        "192.0.2.2#read-timeout",
        "192.0.2.3#proxy",
        "192.0.2.4#unused",
    ])
    .await;
    assert_eq!(
        result.expect("third answer"),
        [IpAddr::from([192, 0, 2, 48])]
    );
    assert_eq!(
        log,
        [
            dial_record(Transport::Udp, "http", "192.0.2.1", 53),
            dial_record(Transport::Udp, "read-timeout", "192.0.2.2", 53),
            dial_record(Transport::Udp, "proxy", "192.0.2.3", 53),
        ]
    );
}

#[tokio::test]
async fn udp_direct_selector_does_not_require_a_dialer() {
    let (address, upstream) = support::udp_upstream([192, 0, 2, 48], 1).await;
    let resolver =
        Resolver::new(ResolverOptions::new([format!("udp://{address}#direct")])).expect("resolver");
    let result = resolver.resolve("example.test.", RecordType::A).await;
    assert_eq!(
        result.expect("direct UDP answer"),
        [IpAddr::from([192, 0, 2, 48])]
    );
    upstream.await.expect("DNS upstream");
}
