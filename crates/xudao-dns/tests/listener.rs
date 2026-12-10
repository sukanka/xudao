mod support;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::Message;
use hickory_proto::rr::{RData, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use xudao_dns::{ListenerOptions, Resolver, ResolverOptions, start_with_resolver};

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("probe bind");
    let port = listener.local_addr().expect("probe address").port();
    drop(listener);
    port
}

fn assert_address(message: &Message, expected: [u8; 4]) {
    assert_eq!(message.answers.len(), 1);
    let RData::A(address) = &message.answers[0].data else {
        panic!("expected an A answer");
    };
    assert_eq!(
        address.0,
        Ipv4Addr::new(expected[0], expected[1], expected[2], expected[3])
    );
}

#[tokio::test]
async fn serves_udp_and_tcp_queries() {
    let (upstream, upstream_task) = support::udp_upstream([192, 0, 2, 33], 3).await;
    let resolver = Arc::new(
        Resolver::new(ResolverOptions::new([format!("udp://{upstream}")])).expect("resolver"),
    );
    let service = start_with_resolver(ListenerOptions {
        listen: SocketAddr::from(([127, 0, 0, 1], free_port())),
        resolver,
        mark: None,
    })
    .await
    .expect("start listener");

    let udp_request = support::query_bytes("udp.example.", RecordType::A, 1);
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("udp client");
    client
        .send_to(&udp_request, service.listen_addr())
        .await
        .expect("udp send");
    let mut buffer = [0u8; 1500];
    let (length, _) = timeout(Duration::from_secs(3), client.recv_from(&mut buffer))
        .await
        .expect("udp response timeout")
        .expect("udp response");
    let response = Message::from_vec(&buffer[..length]).expect("udp response parse");
    assert_address(&response, [192, 0, 2, 33]);

    let mut stream = TcpStream::connect(service.listen_addr())
        .await
        .expect("tcp connect");
    for (name, id) in [("tcp-first.example.", 2), ("tcp-second.example.", 3)] {
        let request = support::query_bytes(name, RecordType::A, id);
        stream
            .write_u16(request.len() as u16)
            .await
            .expect("tcp length");
        stream.write_all(&request).await.expect("tcp request");
        let length = timeout(Duration::from_secs(3), stream.read_u16())
            .await
            .expect("tcp response length timeout")
            .expect("tcp response length");
        let mut response = vec![0u8; usize::from(length)];
        timeout(Duration::from_secs(3), stream.read_exact(&mut response))
            .await
            .expect("tcp response timeout")
            .expect("tcp response");
        let response = Message::from_vec(&response).expect("tcp response parse");
        assert_eq!(response.metadata.id, id);
        assert_address(&response, [192, 0, 2, 33]);
    }

    drop(service);
    upstream_task.await.expect("upstream task");
}
