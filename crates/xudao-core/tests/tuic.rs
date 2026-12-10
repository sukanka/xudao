//! Exercise the configured resolver and outbound conversion together. The
//! independent peer suite covers the verified handshake after the Initial.

use std::time::Duration;

use hickory_proto::op::{Message, OpCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;
use xudao_config::parse_mihomo;
use xudao_core::Engine;

#[tokio::test]
async fn tuic_group_uses_configured_proxy_server_dns_before_quic() {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ordinary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = parse_mihomo(&format!(
        "mixed-port: 7890\nipv6: false\ndns:\n  enable: false\n  ipv6: false\n  nameserver: ['udp://{}']\n  proxy-server-nameserver: ['udp://{}']\nproxies:\n  - name: peer\n    type: tuic\n    server: tuic-peer.invalid\n    port: {}\n    uuid: 11111111-1111-4111-8111-111111111111\n    password: fixture\nproxy-groups:\n  - {{ name: relay, type: select, proxies: [peer] }}\nrules: ['MATCH,relay']\n",
        ordinary.local_addr().unwrap(), bootstrap.local_addr().unwrap(), peer.local_addr().unwrap().port()
    )).unwrap().config;
    let engine = Engine::new(config).unwrap();
    let url = format!("http://{}/", target.local_addr().unwrap());
    let expected = async {
        let mut buf = [0; 1500];
        let (size, from) = bootstrap.recv_from(&mut buf).await.unwrap();
        let request = Message::from_vec(&buf[..size]).unwrap();
        let question = &request.queries[0];
        assert_eq!(question.name().to_ascii(), "tuic-peer.invalid.");
        assert_eq!(question.query_type(), RecordType::A);
        let mut response = Message::response(request.metadata.id, OpCode::Query);
        response.metadata.recursion_available = true;
        response.add_query(question.clone());
        response.add_answer(Record::from_rdata(
            question.name().clone(),
            60,
            RData::A(A::new(127, 0, 0, 1)),
        ));
        bootstrap
            .send_to(&response.to_vec().unwrap(), from)
            .await
            .unwrap();
        let (size, _) = peer.recv_from(&mut buf).await.unwrap();
        assert!(size >= 1200);
        assert_eq!(buf[0] & 0xb0, 0x80); // Long header, QUIC v1 Initial.
        assert_eq!(&buf[1..5], &[0, 0, 0, 1]);
    };
    let mut unexpected = [0; 512];
    timeout(Duration::from_secs(4), async {
        tokio::select! {
            result = engine.probe_delay("relay", &url) => panic!("probe finished before QUIC: {result:?}"),
            _ = ordinary.recv_from(&mut unexpected) => panic!("peer used the ordinary DNS resolver"),
            _ = target.accept() => panic!("probe bypassed its selected TUIC outbound"),
            _ = expected => {}
        }
    }).await.unwrap();
}
