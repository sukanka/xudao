//! TUIC v5 client transport.

mod lifecycle;
mod socket;
mod udp;
mod wire;

#[cfg(all(test, target_os = "linux"))]
mod peer_tests;
#[cfg(all(test, target_os = "linux"))]
mod transport_tests;

use std::future::Future;
use std::net::SocketAddr;

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use quinn::crypto::rustls::{HandshakeData, QuicClientConfig};
use quinn::{ClientConfig, Connection, Endpoint, EndpointConfig, TransportConfig, VarInt};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use xudao_common::net::{ProtectError, SocketPath};

use crate::dialer::Dialer;
use crate::error::{ProxyError, Result};
use crate::target::Target;
use crate::{BoxedStream, UdpSession};
use lifecycle::{EndpointOwner, TcpStream};

const MAX_ENDPOINTS: usize = 128;
const MAX_ADDRESSES: usize = 4;
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
const QUIC_IDLE_TIMEOUT: VarInt = VarInt::from_u32(30_000);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
const MAX_WINDOW: u32 = 256 * 1024;
const DATAGRAM_BUFFER: usize = 128 * 1024;
const MAX_QUIC_PAYLOAD: u16 = 1_400;
const ALPN: &[u8] = b"h3";

static ADMISSION: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_ENDPOINTS)));
static ROOTS: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
    Arc::new(RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    })
});

#[derive(Clone)]
pub struct TuicOutbound {
    server: String,
    port: u16,
    uuid: [u8; 16],
    password: String,
    sni: Option<String>,
    roots: Arc<RootCertStore>,
}

impl TuicOutbound {
    pub fn new(server: &str, port: u16, uuid: [u8; 16], password: &str, sni: Option<&str>) -> Self {
        Self {
            server: server.to_owned(),
            port,
            uuid,
            password: password.to_owned(),
            sni: sni.map(str::to_owned),
            roots: ROOTS.clone(),
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    fn with_test_root(mut self, root: rustls::pki_types::CertificateDer<'static>) -> Result<Self> {
        Arc::make_mut(&mut self.roots)
            .add(root)
            .map_err(|error| ProxyError::Connect(format!("invalid TUIC test root: {error}")))?;
        Ok(self)
    }

    pub(crate) async fn connect(&self, target: &Target, dialer: &Dialer) -> Result<BoxedStream> {
        setup(dialer, async {
            let mut command = vec![0x05, 0x01];
            wire::put_address(&mut command, target)?;
            let mut flow = self.open_flow(dialer, &ADMISSION, true).await?;
            self.authenticate(&flow.connection).await?;
            let (mut send, recv) = flow
                .connection
                .open_bi()
                .await
                .map_err(|_| ProxyError::Connect("could not open TUIC TCP stream".into()))?;
            send.write_all(&command)
                .await
                .map_err(|_| ProxyError::Connect("could not send TUIC Connect command".into()))?;
            flow.endpoint.start_heartbeat(&flow.connection);
            Ok(Box::new(TcpStream::new(send, recv, flow)) as BoxedStream)
        })
        .await
    }

    pub(crate) async fn connect_udp(
        &self,
        target: &Target,
        dialer: &Dialer,
    ) -> Result<Box<dyn UdpSession>> {
        setup(dialer, async {
            let mut encoded_target = Vec::new();
            wire::put_address(&mut encoded_target, target)?;
            let mut flow = self.open_flow(dialer, &ADMISSION, false).await?;
            if flow.connection.max_datagram_size().is_none() {
                return Err(ProxyError::Unsupported(
                    "TUIC peer did not negotiate QUIC DATAGRAM support".into(),
                ));
            }
            self.authenticate(&flow.connection).await?;
            flow.endpoint.start_heartbeat(&flow.connection);
            flow.endpoint
                .on_close(lifecycle::dissociate(flow.connection.clone()));
            let session = udp::Session::new(flow, target, encoded_target);
            Ok(Box::new(session) as Box<dyn UdpSession>)
        })
        .await
    }

    async fn open_flow(
        &self,
        dialer: &Dialer,
        admission: &Arc<Semaphore>,
        tcp: bool,
    ) -> Result<Flow> {
        if self.uuid == [0; 16] || !(1..=1024).contains(&self.password.len()) {
            return Err(ProxyError::Protocol("invalid TUIC v5 credentials".into()));
        }
        let mut first_permit = Some(admit(admission)?);
        let identity = self.sni.as_deref().unwrap_or(&self.server);
        let identity = identity
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(identity);
        let identity = ServerName::try_from(identity)
            .map_err(|_| ProxyError::Connect("invalid TUIC TLS identity".into()))?;
        let identity = identity.to_str();
        let config = self.client_config(tcp)?;
        let addresses = dialer
            .resolve_proxy_addresses(&self.server, self.port)
            .await?;

        let mut error = ProxyError::Connect("TUIC peer resolved to no addresses".into());
        for address in addresses.into_iter().take(MAX_ADDRESSES) {
            // The preceding endpoint can still be draining after a timeout or failed handshake.
            let permit = first_permit.take().map_or_else(|| admit(admission), Ok)?;
            let socket = match dialer.bind_udp(address).await {
                Err(ProxyError::Io(io))
                    if matches!(
                        io.raw_os_error(),
                        Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)
                    ) =>
                {
                    error = ProxyError::Io(io);
                    continue;
                }
                socket => socket?,
            };
            let mut endpoint_config = EndpointConfig::default();
            endpoint_config
                .max_udp_payload_size(MAX_QUIC_PAYLOAD)
                .map_err(|_| ProxyError::Connect("invalid TUIC QUIC UDP payload limit".into()))?;
            // Quinn's native UDP backend can open unapproved GSO/GRO probe sockets.
            let endpoint = if dialer.requires_protection() {
                Endpoint::new_with_abstract_socket(
                    endpoint_config,
                    None,
                    Arc::new(socket::ProtectedSocket { io: socket }),
                    Arc::new(quinn::TokioRuntime),
                )
            } else {
                Endpoint::new(
                    endpoint_config,
                    None,
                    socket.into_std()?,
                    Arc::new(socket::Runtime),
                )
            }?;
            let connecting = endpoint.connect_with(config.clone(), address, &identity);
            let owner = EndpointOwner::new(endpoint, permit);
            let connecting = connecting.map_err(|error| {
                ProxyError::Connect(format!("opening TUIC QUIC to {address}: {error}"))
            })?;
            match timeout(HANDSHAKE_TIMEOUT, connecting).await {
                Ok(Ok(connection)) => {
                    check_alpn(&connection)?;
                    return Ok(Flow {
                        connection,
                        endpoint: owner,
                    });
                }
                Ok(Err(failure)) if retryable_handshake(&failure) => {
                    error = handshake_error(address, failure);
                }
                Ok(Err(failure)) => return Err(handshake_error(address, failure)),
                Err(_) => {
                    error = ProxyError::Timeout(format!("TUIC QUIC handshake with {address}"))
                }
            }
        }
        Err(error)
    }

    fn client_config(&self, tcp: bool) -> Result<ClientConfig> {
        let mut tls = rustls::ClientConfig::builder_with_provider(crate::tls::ring_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| ProxyError::Connect("could not configure TUIC TLS 1.3".into()))?
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.enable_early_data = false;
        tls.resumption = rustls::client::Resumption::disabled();
        let tls = QuicClientConfig::try_from(tls)
            .map_err(|_| ProxyError::Connect("could not configure TUIC QUIC TLS".into()))?;
        let mut config = ClientConfig::new(Arc::new(tls));

        let mut mtu = quinn::MtuDiscoveryConfig::default();
        mtu.upper_bound(MAX_QUIC_PAYLOAD);
        let mut transport = TransportConfig::default();
        transport
            .congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default()))
            .max_concurrent_bidi_streams(0u32.into())
            .max_concurrent_uni_streams(0u32.into())
            .stream_receive_window(MAX_WINDOW.into())
            .receive_window(MAX_WINDOW.into())
            .send_window(u64::from(MAX_WINDOW))
            .datagram_receive_buffer_size(Some(DATAGRAM_BUFFER))
            .datagram_send_buffer_size(DATAGRAM_BUFFER)
            .max_idle_timeout(Some(QUIC_IDLE_TIMEOUT.into()))
            .mtu_discovery_config(Some(mtu));
        if tcp {
            // Quinn configures keepalive before ALPN and transport negotiation.
            // The ACKs elicited by TUIC heartbeats normally postpone the fallback PING.
            transport.keep_alive_interval(Some(Duration::from_secs(15)));
        }
        config.transport_config(Arc::new(transport));
        Ok(config)
    }

    async fn authenticate(&self, connection: &Connection) -> Result<()> {
        let mut command = [0; 50];
        command[..2].copy_from_slice(&[0x05, 0x00]);
        command[2..18].copy_from_slice(&self.uuid);
        connection
            .export_keying_material(&mut command[18..], &self.uuid, self.password.as_bytes())
            .map_err(|_| {
                ProxyError::Protocol("could not export TUIC authentication material".into())
            })?;
        let mut stream = connection
            .open_uni()
            .await
            .map_err(|_| ProxyError::Connect("could not open TUIC Authenticate stream".into()))?;
        stream
            .write_all(&command)
            .await
            .map_err(|_| ProxyError::Connect("could not send TUIC Authenticate command".into()))?;
        stream
            .finish()
            .map_err(|_| ProxyError::Connect("could not finish TUIC Authenticate stream".into()))
    }
}

struct Flow {
    connection: Connection,
    endpoint: EndpointOwner,
}

async fn setup<T>(dialer: &Dialer, open: impl Future<Output = Result<T>>) -> Result<T> {
    if !dialer.permits(SocketPath::Tuic)
        || (dialer.requires_protection() && dialer.mark().is_some())
    {
        return Err(ProtectError.into());
    }
    timeout(SETUP_TIMEOUT, open)
        .await
        .map_err(|_| ProxyError::Timeout("TUIC flow setup".into()))?
}

fn admit(admission: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit> {
    admission
        .clone()
        .try_acquire_owned()
        .map_err(|_| ProxyError::Connect("TUIC endpoint limit reached".into()))
}

fn check_alpn(connection: &Connection) -> Result<()> {
    let handshake = connection
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok());
    if handshake.as_ref().and_then(|data| data.protocol.as_deref()) != Some(ALPN) {
        return Err(ProxyError::Protocol(
            "TUIC peer did not negotiate h3".into(),
        ));
    }
    Ok(())
}

fn retryable_handshake(failure: &quinn::ConnectionError) -> bool {
    use quinn::{ConnectionError, TransportErrorCode};
    let code = match failure {
        ConnectionError::TimedOut | ConnectionError::Reset | ConnectionError::VersionMismatch => {
            return true;
        }
        ConnectionError::TransportError(error) => error.code,
        ConnectionError::ConnectionClosed(close) => close.error_code,
        _ => return false,
    };
    matches!(
        code,
        TransportErrorCode::CONNECTION_REFUSED | TransportErrorCode::NO_VIABLE_PATH
    )
}

fn handshake_error(address: SocketAddr, failure: quinn::ConnectionError) -> ProxyError {
    if matches!(failure, quinn::ConnectionError::TimedOut) {
        return ProxyError::Timeout(format!("TUIC QUIC handshake with {address}"));
    }
    if matches!(failure, quinn::ConnectionError::Reset) {
        return std::io::Error::new(std::io::ErrorKind::ConnectionReset, failure).into();
    }
    // QUIC close reasons may contain arbitrary peer-supplied text.
    let reason = match failure {
        quinn::ConnectionError::TransportError(error) => format!("transport error {}", error.code),
        quinn::ConnectionError::VersionMismatch => "QUIC version mismatch".into(),
        _ => "connection closed during handshake".into(),
    };
    ProxyError::Connect(format!(
        "TUIC QUIC handshake with {address} failed: {reason}"
    ))
}
