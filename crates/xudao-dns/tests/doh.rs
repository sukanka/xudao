mod support;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::rr::RecordType;
use rustls::ClientConfig;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use xudao_dns::{Resolver, ResolverOptions};

async fn spawn_doh(
    response_address: [u8; 4],
    chunked: bool,
) -> (SocketAddr, Arc<ClientConfig>, tokio::task::JoinHandle<()>) {
    let (server_config, client_config) = support::tls_pair(&["127.0.0.1"], b"http/1.1");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("DoH bind");
    let address = listener.local_addr().expect("DoH address");
    let task = tokio::spawn(async move {
        let mut tls = support::accept_tls(listener, server_config).await;
        let (head, body) = support::read_http_request(&mut tls).await;
        assert!(
            head.starts_with("POST /dns-query HTTP/1.1"),
            "unexpected DoH request: {head}"
        );
        let host = format!("host: 127.0.0.1:{}", address.port());
        assert!(
            head.to_ascii_lowercase().contains(&host),
            "missing Host header: {head}"
        );

        let response = support::response_bytes(&body, response_address);
        if chunked {
            tls.write_all(
                b"HTTP/1.1 200 OK\r\n\
                  Content-Type: application/dns-message\r\n\
                  Transfer-Encoding: chunked\r\n\
                  Connection: close\r\n\
                  \r\n",
            )
            .await
            .expect("chunked headers");
            let split = response.len() / 2;
            for chunk in [&response[..split], &response[split..]] {
                tls.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await
                    .expect("chunk size");
                tls.write_all(chunk).await.expect("chunk");
                tls.write_all(b"\r\n").await.expect("chunk terminator");
            }
            tls.write_all(b"0\r\n\r\n").await.expect("final chunk");
        } else {
            let header = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: application/dns-message\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\
                 \r\n",
                response.len()
            );
            tls.write_all(header.as_bytes())
                .await
                .expect("content-length headers");
            tls.write_all(&response).await.expect("body");
        }
    });
    (address, client_config, task)
}

async fn resolve(address: SocketAddr, client_config: Arc<ClientConfig>) -> Vec<IpAddr> {
    let mut options =
        ResolverOptions::new([format!("https://127.0.0.1:{}/dns-query", address.port())]);
    options.tls_config = Some(client_config);
    options.connect_timeout = Duration::from_secs(3);
    options.read_timeout = Duration::from_secs(3);
    let resolver = Resolver::new(options).expect("resolver");
    resolver
        .resolve("example.com.", RecordType::A)
        .await
        .expect("resolve over DoH")
}

#[tokio::test]
async fn resolves_over_doh_with_content_length() {
    let (address, client_config, task) = spawn_doh([192, 0, 2, 44], false).await;
    let addresses = resolve(address, client_config).await;
    assert_eq!(addresses, vec!["192.0.2.44".parse::<IpAddr>().expect("ip")]);
    task.await.expect("DoH server");
}

#[tokio::test]
async fn resolves_over_doh_with_chunked_response() {
    let (address, client_config, task) = spawn_doh([192, 0, 2, 45], true).await;
    let addresses = resolve(address, client_config).await;
    assert_eq!(addresses, vec!["192.0.2.45".parse::<IpAddr>().expect("ip")]);
    task.await.expect("DoH server");
}
