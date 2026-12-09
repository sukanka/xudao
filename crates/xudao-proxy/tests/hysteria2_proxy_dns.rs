//! Black-box regression coverage for Hysteria2 proxy-server host resolution.
//!
//! The configured proxy-server resolver must resolve a Hysteria2 node's server
//! hostname for both TCP streams and UDP sessions. The node uses an
//! unresolvable `.invalid` name, so only the injected resolver can resolve it.
//! The resolver answers with loopback, and a loopback UDP peer proves the
//! resolved address is the one actually dialed. No public network is used.

use std::error::Error;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::time::timeout;
use xudao_proxy::{Dialer, HostResolver, Hysteria2Outbound, Outbound, ProxyError, Target};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const PROXY_HOST: &str = "hy2.example.invalid";
const AUTH: &str = "acceptance-auth";
const SNI: &str = "hy2.example.invalid";
const STEP_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Default)]
struct RecordingResolver {
    calls: Mutex<Vec<(&'static str, String)>>,
    called: Notify,
}

impl RecordingResolver {
    fn calls(&self) -> Vec<(&'static str, String)> {
        self.calls.lock().expect("resolver call log").clone()
    }
}

#[async_trait]
impl HostResolver for RecordingResolver {
    async fn resolve_proxy_server(&self, host: &str) -> Result<Vec<IpAddr>, ProxyError> {
        self.calls
            .lock()
            .expect("resolver call log")
            .push(("proxy", host.to_string()));
        self.called.notify_one();
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }

    async fn resolve_direct(&self, host: &str) -> Result<Vec<IpAddr>, ProxyError> {
        self.calls
            .lock()
            .expect("resolver call log")
            .push(("direct", host.to_string()));
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Tcp,
    Udp,
}

async fn exercise(mode: Mode) -> TestResult {
    let resolver = Arc::new(RecordingResolver::default());
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let peer_port = peer.local_addr()?.port();
    let outbound = Outbound::Hysteria2(Hysteria2Outbound::new(
        PROXY_HOST,
        peer_port,
        AUTH,
        Some(SNI),
        true,
        None,
    ));
    let resolver_trait: Arc<dyn HostResolver> = resolver.clone();
    let dialer = Dialer::new(None, Some(resolver_trait));
    let target = Target::parse_authority("192.0.2.10:443")?;

    let connect = async move {
        match mode {
            Mode::Tcp => {
                let _ = outbound.connect(&target, &dialer).await;
            }
            Mode::Udp => {
                let _ = outbound.connect_udp(&target, &dialer).await;
            }
        }
    };
    tokio::pin!(connect);

    // Resolution happens before rsteria2 opens the QUIC connection. Requiring
    // the configured resolver before any datagram makes the baseline failure
    // deterministic: the system resolver cannot resolve the `.invalid` name.
    timeout(STEP_TIMEOUT, async {
        tokio::select! {
            biased;
            () = resolver.called.notified() => Ok::<(), Box<dyn Error>>(()),
            () = &mut connect => Err(
                "Hysteria2 finished without consulting the configured proxy-server resolver"
                    .into(),
            ),
        }
    })
    .await
    .map_err(|_| "configured proxy-server resolver was not called for Hysteria2")??;

    // The resolver returned loopback, so a QUIC datagram must reach the local
    // peer on the configured port. This proves the resolved address was used.
    let mut datagram = [0u8; 2048];
    timeout(STEP_TIMEOUT, async {
        tokio::select! {
            biased;
            received = peer.recv_from(&mut datagram) => {
                let (size, source) = received?;
                assert!(size > 0, "resolved peer received an empty datagram");
                assert_eq!(source.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
                Ok::<(), Box<dyn Error>>(())
            }
            () = &mut connect => Err(
                "Hysteria2 finished without dialing the resolved proxy-server address".into(),
            ),
        }
    })
    .await
    .map_err(|_| "resolved proxy-server peer received no Hysteria2 datagram")??;

    let calls = resolver.calls();
    assert!(!calls.is_empty(), "proxy-server resolver was not called");
    assert!(
        calls
            .iter()
            .all(|(kind, host)| *kind == "proxy" && host == PROXY_HOST),
        "unexpected resolver calls: {calls:?}"
    );
    Ok(())
}

#[tokio::test]
async fn hysteria2_tcp_uses_the_proxy_server_resolver() -> TestResult {
    exercise(Mode::Tcp).await
}

#[tokio::test]
async fn hysteria2_udp_uses_the_proxy_server_resolver() -> TestResult {
    exercise(Mode::Udp).await
}
