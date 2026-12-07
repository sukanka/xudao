mod support;

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::rr::RecordType;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xudao_dns::{BoxedIo, DnsDialer, DnsError, Resolver, ResolverOptions};

type DialRecord = (Option<String>, String, u16);
type DialLog = Arc<Mutex<Vec<DialRecord>>>;

struct MockDialer {
    seen: DialLog,
    address: [u8; 4],
}

#[async_trait::async_trait]
impl DnsDialer for MockDialer {
    async fn dial(&self, proxy: Option<&str>, host: &str, port: u16) -> Result<BoxedIo, DnsError> {
        {
            let mut seen = self
                .seen
                .lock()
                .map_err(|_| DnsError::Resolve("dialer log is poisoned".to_string()))?;
            seen.push((proxy.map(str::to_string), host.to_string(), port));
        }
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
        assert_eq!(seen[0].0.as_deref(), Some("proxy"));
        assert_eq!(seen[0].1, "127.0.0.1");
        assert_eq!(seen[0].2, 53);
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
