mod support;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use rustls::ClientConfig;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UdpSocket};
use xudao_dns::{Resolver, ResolverOptions};

async fn spawn_doh(
    response_address: [u8; 4],
) -> (SocketAddr, Arc<ClientConfig>, tokio::task::JoinHandle<()>) {
    let (server_config, client_config) = support::tls_pair(&["doh.test"], b"http/1.1");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("DoH bind");
    let address = listener.local_addr().expect("DoH address");
    let task = tokio::spawn(async move {
        let mut tls = support::accept_tls(listener, server_config).await;
        let (head, body) = support::read_http_request(&mut tls).await;
        assert!(
            head.starts_with("POST /dns-query HTTP/1.1"),
            "unexpected DoH request: {head}"
        );
        let host = format!("host: doh.test:{}", address.port());
        assert!(
            head.to_ascii_lowercase().contains(&host),
            "missing Host header: {head}"
        );
        let response = support::response_bytes(&body, response_address);
        let header = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: application/dns-message\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n",
            response.len()
        );
        tls.write_all(header.as_bytes()).await.expect("DoH headers");
        tls.write_all(&response).await.expect("DoH body");
    });
    (address, client_config, task)
}

#[tokio::test]
async fn bootstraps_doh_hostname_via_default_nameservers() {
    let (doh_address, client_config, doh_task) = spawn_doh([192, 0, 2, 47]).await;

    let bootstrap = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bootstrap bind");
    let bootstrap_address = bootstrap.local_addr().expect("bootstrap address");
    let bootstrap_task = tokio::spawn(async move {
        let mut buffer = [0u8; 1500];
        let (length, peer) = bootstrap
            .recv_from(&mut buffer)
            .await
            .expect("bootstrap receive");
        let request = Message::from_vec(&buffer[..length]).expect("bootstrap request");
        assert_eq!(
            request.queries[0]
                .name()
                .to_utf8()
                .trim_end_matches('.')
                .to_ascii_lowercase(),
            "doh.test"
        );
        let response = support::response_bytes(&buffer[..length], [127, 0, 0, 1]);
        bootstrap
            .send_to(&response, peer)
            .await
            .expect("bootstrap send");
    });

    let mut options =
        ResolverOptions::new([format!("https://doh.test:{}/dns-query", doh_address.port())]);
    options.default_nameservers = vec![format!("udp://{bootstrap_address}")];
    options.tls_config = Some(client_config);
    options.connect_timeout = Duration::from_secs(3);
    options.read_timeout = Duration::from_secs(3);
    let resolver = Resolver::new(options).expect("resolver");
    let addresses = resolver
        .resolve("example.com.", RecordType::A)
        .await
        .expect("resolve through bootstrapped DoH");
    assert_eq!(addresses, vec!["192.0.2.47".parse::<IpAddr>().expect("ip")]);

    bootstrap_task.await.expect("bootstrap task");
    doh_task.await.expect("DoH task");
}
