use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;
use xudao_config::parse_mihomo;
use xudao_core::{Engine, RunningServer};

const LOCAL: &str = "127.0.0.1:0";
const DEADLINE: Duration = Duration::from_secs(5);

async fn start(upstream: SocketAddr, tag: &str, strict: bool, routes: &str) -> RunningServer {
    let mut config = parse_mihomo(&format!(
        r#"
mixed-port: 7890
dns:
  enable: true
  use-hosts: false
  use-system-hosts: false
  respect-rules: true
  strict: {strict}
  nameserver: ['tcp://{upstream}{tag}']
{routes}
"#
    ))
    .expect("parse DNS routing config")
    .config;
    // The YAML frontend requires an inbound; embedded mode binds only DNS.
    config.inbounds.clear();
    Arc::new(Engine::new(config).expect("engine"))
        .start_embedded()
        .await
        .expect("start loopback DNS")
}

async fn query(server: &RunningServer, expected: ResponseCode) {
    let mut request = Message::new(7, MessageType::Query, OpCode::Query);
    request.add_query(Query::query(
        Name::from_ascii("client.test.").unwrap(),
        RecordType::A,
    ));
    let client = UdpSocket::bind(LOCAL).await.unwrap();
    client.connect(server.addresses()[0].1).await.unwrap();
    client.send(&request.to_vec().unwrap()).await.unwrap();
    let mut buf = [0; 512];
    let len = client.recv(&mut buf).await.unwrap();
    let reply = Message::from_vec(&buf[..len]).unwrap();
    assert_eq!(reply.metadata.id, request.metadata.id);
    assert_eq!(reply.metadata.response_code, expected);
    if expected == ResponseCode::ServFail {
        assert!(reply.answers.is_empty());
    } else {
        assert_eq!(reply.answers[0].data, RData::A(A::new(192, 0, 2, 7)));
    }
}

async fn answer(listener: &TcpListener, socks_target_port: Option<u16>) {
    let (mut peer, _) = listener.accept().await.unwrap();
    if let Some(port) = socks_target_port {
        let mut greeting = [0; 3];
        peer.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        peer.write_all(&[5, 0]).await.unwrap();
        let mut connect = [0; 10];
        peer.read_exact(&mut connect).await.unwrap();
        assert_eq!(connect[..8], [5, 1, 0, 1, 127, 0, 0, 1]);
        assert_eq!(connect[8..], port.to_be_bytes());
        peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
            .await
            .unwrap();
    }
    let mut wire = vec![0; usize::from(peer.read_u16().await.unwrap())];
    peer.read_exact(&mut wire).await.unwrap();
    let request = Message::from_vec(&wire).unwrap();
    let question = &request.queries[0];
    assert_eq!(question.name().to_ascii(), "client.test.");
    let mut reply = Message::response(request.metadata.id, OpCode::Query);
    reply.add_query(question.clone());
    reply.add_answer(Record::from_rdata(
        question.name().clone(),
        60,
        RData::A(A::new(192, 0, 2, 7)),
    ));
    let wire = reply.to_vec().unwrap();
    peer.write_u16(wire.len() as u16).await.unwrap();
    peer.write_all(&wire).await.unwrap();
}

async fn forbid_direct(direct: &TcpListener, run: impl Future<Output = ()>) {
    tokio::select! {
        biased;
        _ = direct.accept() => panic!("unexpected direct DNS connection"),
        () = run => {}
    }
}

#[tokio::test]
async fn respect_rules_routes_the_upstream_not_the_question_unless_tagged() {
    timeout(DEADLINE, async {
        let direct = TcpListener::bind(LOCAL).await.unwrap();
        let addr = direct.local_addr().unwrap();
        let reject = "rules: ['DOMAIN,client.test,DIRECT', 'IP-CIDR,127.0.0.1/32,REJECT,no-resolve', 'MATCH,DIRECT']";
        let blocked = start(addr, "", false, reject).await;
        forbid_direct(&direct, query(&blocked, ResponseCode::ServFail)).await;

        let allow = format!("rules: ['DOMAIN,client.test,REJECT', 'DST-PORT,{},DIRECT', 'MATCH,REJECT']", addr.port());
        for (tag, rules) in [("", allow.as_str()), ("#DIRECT", reject)] {
            let server = start(addr, tag, false, rules).await;
            tokio::join!(query(&server, ResponseCode::NoError), answer(&direct, None));
        }
    })
    .await
    .expect("endpoint routing deadline");
}

#[tokio::test]
async fn strict_checks_the_selected_leaf_before_dialing() {
    timeout(DEADLINE, async {
        let direct = TcpListener::bind(LOCAL).await.unwrap();
        let addr = direct.local_addr().unwrap();
        let socks = TcpListener::bind(LOCAL).await.unwrap();
        let port = socks.local_addr().unwrap().port();
        let routes = format!(
            r#"
proxies:
  - {{name: local, type: direct}}
  - {{name: tunnel, type: socks5, server: 127.0.0.1, port: {port}}}
proxy-groups:
  - {{name: pick, type: select, proxies: [DIRECT, local, tunnel]}}
rules: ['MATCH,REJECT']
"#
        );
        let server = start(addr, "#pick", true, &routes).await;
        forbid_direct(&direct, async {
            for member in ["DIRECT", "local"] {
                server.engine().select_group("pick", member).unwrap();
                query(&server, ResponseCode::ServFail).await;
            }
            server.engine().select_group("pick", "tunnel").unwrap();
            tokio::join!(
                query(&server, ResponseCode::NoError),
                answer(&socks, Some(addr.port()))
            );
        })
        .await;
    })
    .await
    .expect("strict DNS deadline");
}
