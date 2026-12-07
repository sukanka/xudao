mod support;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::rr::RecordType;
use rustls::ClientConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use xudao_dns::{Resolver, ResolverOptions};

async fn spawn_dot(
    response_address: [u8; 4],
) -> (SocketAddr, Arc<ClientConfig>, tokio::task::JoinHandle<()>) {
    let (server_config, client_config) = support::tls_pair(&["127.0.0.1"], b"dot");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("DoT bind");
    let address = listener.local_addr().expect("DoT address");
    let task = tokio::spawn(async move {
        let mut tls = support::accept_tls(listener, server_config).await;
        let mut length = [0u8; 2];
        tls.read_exact(&mut length)
            .await
            .expect("DoT request length");
        let mut request = vec![0u8; u16::from_be_bytes(length) as usize];
        tls.read_exact(&mut request).await.expect("DoT request");
        let response = support::response_bytes(&request, response_address);
        tls.write_all(&(response.len() as u16).to_be_bytes())
            .await
            .expect("DoT response length");
        tls.write_all(&response).await.expect("DoT response");
    });
    (address, client_config, task)
}

#[tokio::test]
async fn resolves_over_dot() {
    let (address, client_config, task) = spawn_dot([192, 0, 2, 46]).await;
    let mut options = ResolverOptions::new([format!("tls://127.0.0.1:{}", address.port())]);
    options.tls_config = Some(client_config);
    options.connect_timeout = Duration::from_secs(3);
    options.read_timeout = Duration::from_secs(3);
    let resolver = Resolver::new(options).expect("resolver");
    let addresses = resolver
        .resolve("example.com.", RecordType::A)
        .await
        .expect("resolve over DoT");
    assert_eq!(addresses, vec!["192.0.2.46".parse::<IpAddr>().expect("ip")]);
    task.await.expect("DoT server");
}
