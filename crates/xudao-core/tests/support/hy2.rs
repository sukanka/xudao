//! Offline loopback Hysteria2 peer for adaptive-QUIC tests.
//!
//! One quinn connection completes the h3 `/auth` handshake and then reads UDP
//! datagrams directly. Sessions seen while `echo` is set get exactly their
//! first payload fragments echoed back; everything else is counted and dropped.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quinn::crypto::rustls::QuicServerConfig;
use tokio::sync::oneshot;

use xudao_config::parse_mihomo;
use xudao_core::Engine;

pub const V1: &[u8] = include_bytes!("../../../../tests/fixtures/quic/rfc9001-client-initial.bin");
pub const STEP: Duration = Duration::from_secs(8);

const SNI: &str = "quic.test";
const AUTH: &str = "fixture-auth";

#[derive(Default)]
pub struct Peer {
    echo: AtomicU8,
    datagrams: AtomicUsize,
    // Session -> (first packet id, fragments still to echo). A key marks a
    // session seen, so stale or later fragments of another session are dropped.
    echoes: Mutex<HashMap<u32, (u16, u8)>>,
}

impl Peer {
    pub fn echo(&self, on: bool) {
        self.echo.store(u8::from(on), Ordering::SeqCst);
    }

    pub fn datagrams(&self) -> usize {
        self.datagrams.load(Ordering::SeqCst)
    }
}

pub async fn serve(endpoint: quinn::Endpoint, peer: Arc<Peer>, mut stop: oneshot::Receiver<()>) {
    let connection = endpoint.accept().await.unwrap().await.unwrap();
    let quinn = h3_quinn::Connection::new(connection.clone());
    let mut h3: h3::server::Connection<_, &[u8]> =
        h3::server::builder().build(quinn).await.unwrap();
    let request = h3.accept().await.unwrap().unwrap();
    let (_, mut response) = request.resolve_request().await.unwrap();
    let mut ok = http::Response::new(());
    *ok.status_mut() = 233u16.try_into().unwrap();
    ok.headers_mut()
        .insert("Hysteria-UDP", "true".parse().unwrap());
    response.send_response(ok).await.unwrap();
    response.finish().await.unwrap();
    let _h3 = h3;
    loop {
        let datagram = tokio::select! {
            biased;
            _ = &mut stop => return,
            datagram = connection.read_datagram() => datagram,
        };
        let Ok(datagram) = datagram else { return };
        peer.datagrams.fetch_add(1, Ordering::SeqCst);
        let session = u32::from_be_bytes(datagram[..4].try_into().unwrap());
        let packet = u16::from_be_bytes(datagram[4..6].try_into().unwrap());
        let mut echoes = peer.echoes.lock().unwrap();
        let Some((first, left)) = echoes.get_mut(&session) else {
            let echo = peer.echo.load(Ordering::SeqCst) == 1;
            let _ = echo.then(|| connection.send_datagram(datagram.clone()));
            let left = datagram[7].saturating_sub(1) * u8::from(echo);
            echoes.insert(session, (packet, left));
            continue;
        };
        if *first == packet && *left > 0 && connection.send_datagram(datagram.clone()).is_ok() {
            *left -= 1;
        }
    }
}

pub fn endpoint() -> quinn::Endpoint {
    let cert = rcgen::generate_simple_self_signed(vec![SNI.to_string()]).unwrap();
    let chain = vec![cert.cert.der().clone()];
    let key = cert.key_pair.serialize_der().try_into().unwrap();
    let builder = rustls::ServerConfig::builder().with_no_client_auth();
    let mut tls = builder.with_single_cert(chain, key).unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = QuicServerConfig::try_from(tls).unwrap();
    quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    )
    .unwrap()
}

pub fn engine(port: u16) -> Engine {
    let yaml = format!(
        "mixed-port: 7890\nadaptive-quic: true\ndns: {{enable: false}}\nsniffer: {{enable: false}}\n\
         proxies:\n  - {{name: hy, type: hysteria2, server: 127.0.0.1, port: {port}, password: \"{AUTH}\", sni: {SNI}, skip-cert-verify: true}}\n\
         rules: ['DOMAIN,quic.test,hy', 'DOMAIN,other.test,hy', 'MATCH,REJECT']"
    );
    Engine::new(parse_mihomo(&yaml).unwrap().config).unwrap()
}
