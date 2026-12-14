mod support;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::RecordType;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use xudao_dns::{
    BoxedIo, DnsDatagramSession, DnsDialer, DnsError, ListenerOptions, Resolver, ResolverOptions,
    start_with_resolver,
};

const LOOPBACK: &str = "127.0.0.1:0";
const DEADLINE: Duration = Duration::from_secs(3);
const PROXY_ANSWER: [u8; 4] = [192, 0, 2, 42];

#[derive(Default)]
struct Recorder {
    dials: Mutex<Vec<(String, SocketAddr)>>,
}

#[async_trait::async_trait]
impl DnsDialer for Recorder {
    fn select_upstream(
        &self,
        selector: Option<&str>,
        _host: &str,
        _port: u16,
        _udp: bool,
    ) -> Result<String, DnsError> {
        Ok(match selector {
            Some("proxy") => "leaf",
            Some(name) => name,
            None => "DIRECT",
        }
        .to_owned())
    }

    fn supports_socket_protection(&self, _proxy: &str) -> bool {
        true // All proxied exchanges stay in memory.
    }

    async fn dial(&self, _: Option<&str>, _: &str, _: u16) -> Result<BoxedIo, DnsError> {
        panic!("unexpected TCP upstream")
    }

    async fn dial_udp(
        &self,
        proxy: &str,
        host: &str,
        port: u16,
    ) -> Result<Box<dyn DnsDatagramSession>, DnsError> {
        let endpoint = SocketAddr::new(host.parse().expect("numeric upstream"), port);
        self.dials
            .lock()
            .unwrap()
            .push((proxy.to_owned(), endpoint));
        if proxy != "leaf" {
            return Err(DnsError::Unavailable("simulated proxy outage".into()));
        }
        Ok(Box::new(Reply(Vec::new())))
    }
}

struct Reply(Vec<u8>);

#[async_trait::async_trait]
impl DnsDatagramSession for Reply {
    async fn send(&mut self, request: &[u8]) -> Result<(), DnsError> {
        self.0 = support::response_bytes(request, PROXY_ANSWER);
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>, DnsError> {
        Ok(std::mem::take(&mut self.0))
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn system_expansion_preserves_the_explicit_proxy() -> io::Result<()> {
    use std::io::Write;
    use std::os::fd::BorrowedFd;
    use xudao_common::net::{OutboundSockets, ProtectError, ProtectorSlot};

    let mut conf = tempfile::NamedTempFile::new()?;
    writeln!(conf, "nameserver 192.0.2.53")?;
    let dialer = Arc::new(Recorder::default());
    let mut options = ResolverOptions::new(["system#proxy"]);
    options.resolv_conf = Some(conf.path().to_owned());
    options.strict = true;
    options.respect_rules = true;
    options.dialer = Some(dialer.clone());

    // Block even the first packet if expansion accidentally drops the selector.
    let guard = Arc::new(ProtectorSlot::default());
    guard
        .install(|_: BorrowedFd<'_>| Err(ProtectError))
        .unwrap();
    let resolver = Resolver::new(options)
        .unwrap()
        .with_socket_policy(OutboundSockets::protected(guard.clone()));
    let result = resolver.resolve("system.test.", RecordType::A).await;
    assert_eq!(guard.failures(), 0);
    assert_eq!(result.unwrap(), [IpAddr::from(PROXY_ANSWER)]);
    assert_eq!(
        *dialer.dials.lock().unwrap(),
        [("leaf".into(), "192.0.2.53:53".parse().unwrap())]
    );
    Ok(())
}

fn policy_options(spy: SocketAddr, dialer: Arc<Recorder>) -> ResolverOptions {
    let mut options = ResolverOptions::new([format!("{spy}#normal")]);
    options.nameserver_policy = vec![("+.private.test".into(), vec![format!("{spy}#policy")])];
    // A strict policy must not fall through even to a working proxied fallback.
    options.fallback = vec![spy.to_string(), format!("{spy}#proxy")];
    options.default_nameservers = vec![spy.to_string()];
    options.dialer = Some(dialer);
    options
}

fn assert_servfail(request: &[u8], response: &[u8]) {
    let request = Message::from_vec(request).unwrap();
    let response = Message::from_vec(response).unwrap();
    assert_eq!(response.metadata.message_type, MessageType::Response);
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(response.metadata.id, request.metadata.id);
    assert_eq!(response.queries, request.queries);
    assert!(response.answers.is_empty());
}

#[tokio::test]
async fn strict_policy_failure_returns_servfail_over_udp_and_tcp_without_leaking() -> io::Result<()>
{
    let spy = std::net::UdpSocket::bind(LOOPBACK)?;
    spy.set_nonblocking(true)?;
    let upstream = spy.local_addr()?;
    let dialer = Arc::new(Recorder::default());
    let mut options = policy_options(upstream, dialer.clone());
    options.strict = true;
    let service = start_with_resolver(ListenerOptions {
        listen: LOOPBACK.parse().unwrap(),
        resolver: Arc::new(Resolver::new(options).unwrap()),
        mark: None,
    })
    .await
    .unwrap();

    let result = timeout(DEADLINE, async {
        let request = support::query_bytes("udp.private.test.", RecordType::A, 0x1234);
        let udp = UdpSocket::bind(LOOPBACK).await?;
        udp.connect(service.listen_addr()).await?;
        udp.send(&request).await?;
        let mut response = [0; 512];
        let n = udp.recv(&mut response).await?;
        assert_servfail(&request, &response[..n]);

        let request = support::query_bytes("tcp.private.test.", RecordType::A, 0x5678);
        let mut tcp = TcpStream::connect(service.listen_addr()).await?;
        tcp.write_u16(request.len() as u16).await?;
        tcp.write_all(&request).await?;
        let mut response = vec![0; usize::from(tcp.read_u16().await?)];
        tcp.read_exact(&mut response).await?;
        assert_servfail(&request, &response);
        Ok(())
    })
    .await;

    assert_eq!(
        spy.recv(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        *dialer.dials.lock().unwrap(),
        [("policy".into(), upstream), ("policy".into(), upstream)]
    );
    result?
}

#[tokio::test]
async fn default_policy_failure_still_reaches_the_direct_fallback() -> io::Result<()> {
    let answer = [192, 0, 2, 99];
    let (spy, task) = support::udp_upstream(answer, 1).await;
    let dialer = Arc::new(Recorder::default());
    let options = policy_options(spy, dialer.clone());
    assert!(!options.strict && !options.respect_rules);
    let resolver = Resolver::new(options).unwrap();
    timeout(DEADLINE, async {
        let result = resolver
            .resolve("compat.private.test.", RecordType::A)
            .await;
        assert_eq!(result.unwrap(), [IpAddr::from(answer)]);
        task.await.unwrap();
    })
    .await?;
    assert_eq!(
        *dialer.dials.lock().unwrap(),
        [("policy".into(), spy), ("normal".into(), spy)]
    );
    Ok(())
}
