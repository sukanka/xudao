use std::io;
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use rsteria2::{Config, DuplexStream, HysteriaClient};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::BoxedStream;
use crate::dialer::Dialer;
use crate::error::{ProxyError, Result};
use crate::target::Target;
use crate::udp::UdpSession;

const TCP_OPEN_TIMEOUT: Duration = Duration::from_secs(30);
const UDP_OPEN_TIMEOUT: Duration = Duration::from_secs(10);

fn check_socket_policy(dialer: &Dialer) -> Result<()> {
    if dialer.permits(xudao_common::net::SocketPath::Hysteria2) {
        return Ok(());
    }
    Err(ProxyError::Unsupported(
        "Hysteria2 cannot protect its library-owned UDP socket".into(),
    ))
}

#[derive(Clone)]
pub struct Hysteria2Outbound {
    shared: Arc<SharedClient>,
}

struct SharedClient {
    server: String,
    port: u16,
    config: Config,
    current: Mutex<Option<(Dialer, Arc<HysteriaClient>)>>,
}

pub struct Hysteria2HopConfig {
    pub ports: String,
    pub interval_secs: RangeInclusive<u64>,
}

impl Hysteria2Outbound {
    pub fn new(
        server: &str,
        port: u16,
        password: &str,
        sni: Option<&str>,
        skip_cert_verify: bool,
        obfs_password: Option<&str>,
    ) -> Self {
        Self::new_with_hopping(
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            obfs_password,
            None,
        )
    }

    pub fn new_with_hopping(
        server: &str,
        port: u16,
        password: &str,
        sni: Option<&str>,
        skip_cert_verify: bool,
        obfs_password: Option<&str>,
        hopping: Option<Hysteria2HopConfig>,
    ) -> Self {
        let server = server.trim();
        let server = server
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(server);
        let mut config = Config {
            server_name: sni
                .filter(|name| !name.is_empty())
                .unwrap_or(server)
                .to_string(),
            auth: password.to_string(),
            insecure: skip_cert_verify,
            obfs_password: obfs_password.unwrap_or_default().to_string(),
            ..Default::default()
        };
        if let Some(hopping) = hopping {
            config.hop_ports = hopping.ports;
            config.hop_interval_min_secs = *hopping.interval_secs.start();
            config.hop_interval_max_secs = *hopping.interval_secs.end();
        }
        Self {
            shared: Arc::new(SharedClient {
                server: server.to_string(),
                port,
                config,
                current: Mutex::new(None),
            }),
        }
    }

    pub(crate) async fn connect(&self, target: &Target, dialer: &Dialer) -> Result<BoxedStream> {
        check_socket_policy(dialer)?;
        timeout(TCP_OPEN_TIMEOUT, async {
            let authority = target.authority();
            let mut client = self.shared.client(dialer).await?;
            let stream = match client.tcp_connect(&authority).await {
                Err(_) if client.connection().close_reason().is_some() => {
                    client = self.shared.client(dialer).await?;
                    client.tcp_connect(&authority).await
                }
                result => result,
            }
            .map_err(connect_error)?;
            Ok(Box::new(TcpStream {
                stream,
                _client: client,
            }) as BoxedStream)
        })
        .await
        .map_err(|_| ProxyError::Timeout("hysteria2: TCP stream open timed out".to_string()))?
    }

    pub(crate) async fn connect_udp(
        &self,
        target: &Target,
        dialer: &Dialer,
    ) -> Result<Box<dyn UdpSession>> {
        check_socket_policy(dialer)?;
        timeout(UDP_OPEN_TIMEOUT, async {
            let client = self.shared.client(dialer).await?;
            let session = client.udp().map_err(connect_error)?;
            Ok(Box::new(DatagramSession {
                session,
                target: target.authority(),
                _client: client,
            }) as Box<dyn UdpSession>)
        })
        .await
        .map_err(|_| ProxyError::Connect("hysteria2: UDP session timed out".to_string()))?
    }
}

impl SharedClient {
    async fn client(&self, dialer: &Dialer) -> Result<Arc<HysteriaClient>> {
        // Serialize establishment so concurrent TCP and UDP opens share the
        // authenticated connection and a single DNS lookup.
        let mut current = self.current.lock().await;
        if let Some((_, client)) = current.as_ref().filter(|(context, client)| {
            context.shares_context(dialer) && client.connection().close_reason().is_none()
        }) {
            return Ok(Arc::clone(client));
        }

        let config = self.resolved_config(dialer).await?;
        let client = Arc::new(rsteria2::connect(&config).await.map_err(connect_error)?);
        *current = Some((dialer.clone(), Arc::clone(&client)));
        Ok(client)
    }

    async fn resolved_config(&self, dialer: &Dialer) -> Result<Config> {
        let address = dialer
            .resolve_proxy_addresses(&self.server, self.port)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| {
                ProxyError::Connect(format!(
                    "hysteria2: no addresses returned for `{}`",
                    self.server
                ))
            })?;
        let mut config = self.config.clone();
        // rsteria2 splits at the last colon and passes the host to Tokio's
        // tuple lookup, which recognizes numeric IPv6 without brackets.
        config.server_addr = format!("{}:{}", address.ip(), address.port());
        Ok(config)
    }
}

fn connect_error(error: rsteria2::Error) -> ProxyError {
    ProxyError::Connect(format!("hysteria2: {error}"))
}

// rsteria2 closes the QUIC connection when the client drops. Keep it alive
// while a stream or session still uses it after a cache replacement.
struct TcpStream {
    stream: DuplexStream,
    _client: Arc<HysteriaClient>,
}

impl AsyncRead for TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct DatagramSession {
    session: rsteria2::UdpSession,
    target: String,
    _client: Arc<HysteriaClient>,
}

#[async_trait]
impl UdpSession for DatagramSession {
    async fn send(&mut self, payload: &[u8]) -> Result<()> {
        self.session
            .send(payload, &self.target)
            .map_err(|error| ProxyError::Protocol(format!("hysteria2: {error}")))
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        self.session
            .recv()
            .await
            .map(|(payload, _source)| payload)
            .map_err(|error| ProxyError::Protocol(format!("hysteria2: {error}")))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use quinn::crypto::rustls::{HandshakeData, QuicServerConfig};

    use super::*;
    use crate::{HostResolver, Outbound};

    const SERVER: &str = "hy2.example.invalid";
    const SNI: &str = "tls.example.invalid";
    const AUTH: &str = "test-auth";

    type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
    type H3Connection = h3::server::Connection<h3_quinn::Connection, &'static [u8]>;

    struct ProxyResolver {
        lookups: AtomicUsize,
        answers: Vec<Vec<IpAddr>>,
    }

    impl ProxyResolver {
        fn new(answers: Vec<Vec<IpAddr>>) -> Arc<Self> {
            Arc::new(Self {
                lookups: AtomicUsize::new(0),
                answers,
            })
        }
    }

    #[async_trait]
    impl HostResolver for ProxyResolver {
        async fn resolve_proxy_server(&self, host: &str) -> Result<Vec<IpAddr>> {
            assert_eq!(host, SERVER);
            let index = self.lookups.fetch_add(1, Ordering::Relaxed);
            self.answers
                .get(index)
                .cloned()
                .ok_or_else(|| ProxyError::Connect("test proxy resolver failed".to_string()))
        }

        async fn resolve_direct(&self, _: &str) -> Result<Vec<IpAddr>> {
            panic!("Hysteria2 should use the proxy-server resolver")
        }
    }

    #[tokio::test]
    async fn resolved_endpoint_preserves_tls_and_hopping_options() -> TestResult {
        let resolver = ProxyResolver::new(vec![vec!["2001:db8::1".parse()?, "192.0.2.1".parse()?]]);
        let dialer = Dialer::new(None, Some(resolver.clone()));
        let outbound = Hysteria2Outbound::new_with_hopping(
            SERVER,
            443,
            AUTH,
            Some(SNI),
            true,
            Some("test-obfs"),
            Some(Hysteria2HopConfig {
                ports: "8443,9000-9002".into(),
                interval_secs: 5..=15,
            }),
        );
        let config = outbound.shared.resolved_config(&dialer).await?;
        assert_eq!(config.server_addr, "2001:db8::1:443");
        assert_eq!(config.server_name, SNI);
        assert_eq!(config.auth, AUTH);
        assert!(config.insecure);
        assert_eq!(config.obfs_password, "test-obfs");
        assert_eq!(config.hop_ports, "8443,9000-9002");
        assert_eq!(config.hop_interval_min_secs, 5);
        assert_eq!(config.hop_interval_max_secs, 15);
        assert_eq!(resolver.lookups.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn literal_ips_bypass_dns_and_supply_the_default_tls_name() -> TestResult {
        let resolver = ProxyResolver::new(vec![]);
        let dialer = Dialer::new(None, Some(resolver.clone()));
        for (server, ip) in [("192.0.2.1", "192.0.2.1"), ("::1", "::1"), ("[::1]", "::1")] {
            let outbound = Hysteria2Outbound::new(server, 443, AUTH, Some(""), false, None);
            let config = outbound.shared.resolved_config(&dialer).await?;
            assert_eq!(config.server_addr, format!("{ip}:443"));
            assert_eq!(config.server_name, ip);
        }
        assert_eq!(resolver.lookups.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    async fn tcp_and_udp_surface_proxy_dns_failures() -> TestResult {
        let resolver = ProxyResolver::new(vec![vec![]]);
        let dialer = Dialer::new(None, Some(resolver.clone()));
        let outbound =
            Outbound::Hysteria2(Hysteria2Outbound::new(SERVER, 443, AUTH, None, true, None));
        let target = Target::parse_authority("target.example.invalid:53")?;
        assert!(matches!(
            outbound.connect(&target, &dialer).await,
            Err(ProxyError::Connect(message)) if message.contains("no addresses returned")
        ));
        assert!(matches!(
            outbound.connect_udp(&target, &dialer).await,
            Err(ProxyError::Connect(message)) if message == "test proxy resolver failed"
        ));
        assert_eq!(resolver.lookups.load(Ordering::Relaxed), 2);
        Ok(())
    }

    fn endpoint(address: SocketAddr) -> TestResult<quinn::Endpoint> {
        let cert = rcgen::generate_simple_self_signed(vec![SERVER.to_string()])?;
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                cert.key_pair.serialize_der().try_into()?,
            )?;
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        Ok(quinn::Endpoint::server(config, address)?)
    }

    async fn accept(endpoint: &quinn::Endpoint) -> TestResult<(quinn::Connection, H3Connection)> {
        let connection = endpoint.accept().await.ok_or("endpoint closed")?.await?;
        let handshake = connection
            .handshake_data()
            .ok_or("missing handshake data")?
            .downcast::<HandshakeData>()
            .map_err(|_| "unexpected handshake data")?;
        assert_eq!(handshake.server_name.as_deref(), Some(SERVER));
        let mut h3 = h3::server::builder()
            .build(h3_quinn::Connection::new(connection.clone()))
            .await?;
        let (request, mut response) = h3
            .accept()
            .await?
            .ok_or("missing auth request")?
            .resolve_request()
            .await?;
        assert_eq!(request.headers()["hysteria-auth"], AUTH);
        response
            .send_response(
                http::Response::builder()
                    .status(233)
                    .header("Hysteria-UDP", "true")
                    .body(())?,
            )
            .await?;
        response.finish().await?;
        // Dropping the server-side H3 driver closes the shared QUIC connection.
        Ok((connection, h3))
    }

    #[tokio::test]
    async fn shared_client_resolves_again_after_quic_closes() -> TestResult {
        let first_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let second_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        let first = endpoint(SocketAddr::new(first_ip, 0))?;
        let port = first.local_addr()?.port();
        let second = endpoint(SocketAddr::new(second_ip, port))?;
        let resolver = ProxyResolver::new(vec![vec![first_ip], vec![second_ip]]);
        let dialer = Dialer::new(None, Some(resolver.clone()));
        let hysteria = Hysteria2Outbound::new(SERVER, port, AUTH, None, true, None);
        let outbound = Outbound::Hysteria2(hysteria.clone());
        let clone = outbound.clone();
        let target = Target::parse_authority("target.example.invalid:53")?;

        timeout(Duration::from_secs(5), async {
            let open = async {
                tokio::try_join!(
                    outbound.connect(&target, &dialer),
                    clone.connect_udp(&target, &dialer)
                )
            };
            let (peer, sessions) = tokio::join!(accept(&first), open);
            let (peer, _h3) = peer?;
            let _sessions = sessions?;
            let client = hysteria.shared.client(&dialer).await?;
            assert_eq!(resolver.lookups.load(Ordering::Relaxed), 1);

            peer.close(0u32.into(), b"reconnect");
            client.connection().closed().await;
            let (peer, session) =
                tokio::join!(accept(&second), clone.connect_udp(&target, &dialer));
            let _peer = peer?;
            let _session = session?;
            let client = hysteria.shared.client(&dialer).await?;
            assert_eq!(client.connection().remote_address().ip(), second_ip);
            assert_eq!(resolver.lookups.load(Ordering::Relaxed), 2);
            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .await??;
        Ok(())
    }
}
