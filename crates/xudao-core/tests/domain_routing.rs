#![cfg(target_os = "linux")]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::BorrowedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_proto::rr::RecordType;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;
use xudao_common::net::{OutboundSockets, ProtectorSlot};
use xudao_config::{Config, GroupKind, Outbound, ProxyGroup};
use xudao_core::Engine;
use xudao_core::tracker::DomainSource::{DnsAssociation, Unknown};
use xudao_core::tracker::{ConnectionNetwork as Network, ConnectionRecord, DomainStatus};
use xudao_proxy::{ConnectionMeta, ProxyError, Target, TargetHost, TrafficHandler, UdpFlow};
use xudao_rules::Rule;

const LOCAL: &str = "127.0.0.1:0";
const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const DEADLINE: Duration = Duration::from_secs(5);

fn config(rules: &[&str]) -> Config {
    let mut config = Config::default();
    config.dns.enable = true;
    config.dns.strict = true; // Hosts only, with no upstream resolvers.
    config.dns.use_system_hosts = false;
    for name in ["a.test", "b.test"] {
        config.dns.hosts.insert(name.into(), vec![IP]);
    }
    config.outbounds.insert("other".into(), Outbound::Direct);
    config.rules = rules
        .iter()
        .map(|r| Rule::parse_mihomo(r).unwrap())
        .collect();
    config
}

async fn resolve(engine: &Engine, name: &str) {
    let resolver = engine.enabled_dns_resolver().unwrap();
    assert_eq!(resolver.resolve(name, RecordType::A).await.unwrap(), [IP]);
}

fn flow(remote: SocketAddr) -> UdpFlow {
    let client = SocketAddr::new(IP, 34567);
    UdpFlow {
        target: Target::new(TargetHost::Ip(remote.ip()), remote.port()).unwrap(),
        client,
        meta: ConnectionMeta {
            inbound: "test".into(),
            inbound_port: 0,
            source: client,
            client_remote: None,
            process: None,
        },
    }
}

fn tracked(engine: &Engine, network: Network, remote: SocketAddr) -> Arc<ConnectionRecord> {
    let mut records = engine.tracker().snapshot().connections;
    assert_eq!(records.len(), 1);
    let record = records.pop().unwrap();
    assert_eq!(record.network, network);
    assert_eq!(record.destination, remote.to_string());
    assert_eq!(record.destination_ip, Some(remote.ip()));
    assert_eq!(record.destination_port, remote.port());
    assert_eq!(record.host, None);
    record
}

async fn tcp(
    engine: &Engine,
    mid_flow: impl FnOnce(),
) -> xudao_proxy::Result<Arc<ConnectionRecord>> {
    let inbound = TcpListener::bind(LOCAL).await?;
    let mut client = TcpStream::connect(inbound.local_addr()?).await?;
    let (stream, _) = inbound.accept().await?;
    let listener = TcpListener::bind(LOCAL).await?;
    let remote = listener.local_addr()?;
    let UdpFlow { target, meta, .. } = flow(remote);
    let relay = engine.handle_tcp(target, Box::new(stream), meta);
    let exchange = async move {
        let (mut peer, _) = listener.accept().await?;
        client.write_u8(42).await?;
        assert_eq!(peer.read_u8().await?, 42);
        mid_flow();
        peer.write_u8(43).await?;
        assert_eq!(client.read_u8().await?, 43);
        Ok(tracked(engine, Network::Tcp, remote))
    };
    let ((), record) = tokio::try_join!(relay, exchange)?;
    Ok(record)
}

async fn udp(engine: &Engine) -> xudao_proxy::Result<Arc<ConnectionRecord>> {
    let peer = UdpSocket::bind(LOCAL).await?;
    let remote = peer.local_addr()?;
    let (packets, input) = mpsc::channel(1);
    let (output, mut replies) = mpsc::channel(1);
    packets.try_send(b"ping".to_vec()).unwrap();
    let relay = engine.handle_udp(flow(remote), input, output);
    let exchange = async move {
        let mut buf = [0; 16];
        let (len, from) = peer.recv_from(&mut buf).await?;
        assert_eq!(&buf[..len], b"ping");
        peer.send_to(b"pong", from).await?;
        assert_eq!(replies.recv().await.unwrap(), b"pong");
        let record = tracked(engine, Network::Udp, remote);
        drop(packets);
        Ok(record)
    };
    let ((), record) = tokio::try_join!(relay, exchange)?;
    Ok(record)
}

#[tokio::test]
async fn shared_policy_rotates_once_per_flow_without_choosing_a_host() {
    timeout(DEADLINE, async {
        let mut config = config(&["DOMAIN,a.test,pool", "DOMAIN,b.test,pool", "MATCH,REJECT"]);
        let members = vec!["DIRECT".into(), "other".into()];
        let pool = ProxyGroup::new("pool", GroupKind::LoadBalance, members);
        config.groups.insert("pool".into(), pool);
        let engine = Engine::new(config).unwrap();
        resolve(&engine, "a.test").await;
        resolve(&engine, "b.test").await;
        let first = tcp(&engine, || {}).await.unwrap();
        let second = udp(&engine).await.unwrap();
        assert_eq!(engine.group_now("pool").as_deref(), Some("DIRECT"));
        for (record, member) in [(first, "DIRECT"), (second, "other")] {
            assert_eq!(record.chains().collect::<Vec<_>>(), [member, "pool"]);
            assert_eq!(record.rule.as_deref(), Some("DomainConsensus"));
            assert_eq!(record.domain.source, DnsAssociation);
            assert_eq!(record.domain.status, DomainStatus::Consensus);
        }
    })
    .await
    .expect("consensus routing deadline");
}

#[tokio::test]
async fn strict_routing_accounts_for_missing_and_unseen_names() {
    timeout(DEADLINE, async {
        let mut config = config(&["DOMAIN-SUFFIX,test,DIRECT", "MATCH,REJECT"]);
        config.routing.strict = true;
        config.routing.unknown_domain = Some("other".into());
        let engine = Engine::new(config).unwrap();
        for (name, source, status) in [
            (None, Unknown, DomainStatus::Unknown),
            (Some("a.test"), DnsAssociation, DomainStatus::Unknown),
            (Some("b.test"), DnsAssociation, DomainStatus::Ambiguous),
        ] {
            if let Some(name) = name {
                resolve(&engine, name).await;
            }
            for record in [
                tcp(&engine, || {}).await.unwrap(),
                udp(&engine).await.unwrap(),
            ] {
                assert_eq!(record.outbound, "other");
                assert_eq!(record.rule.as_deref(), Some("UnknownDomain"));
                assert_eq!(record.domain.source, source);
                assert_eq!(record.domain.status, status);
            }
        }
    })
    .await
    .expect("strict routing deadline");
}

#[tokio::test]
async fn distinct_policies_sharing_a_leaf_reject_only_new_flows_after_reload() {
    timeout(DEADLINE, async {
        let mut config = config(&["DOMAIN,a.test,via", "DOMAIN,b.test,DIRECT", "MATCH,other"]);
        config.groups.insert(
            "via".into(),
            ProxyGroup::new("via", GroupKind::Select, vec!["DIRECT".into()]),
        );
        // Count outbound socket creation synchronously, including UDP before its first send.
        let dials = Arc::new(AtomicUsize::new(0));
        let counter = dials.clone();
        let slot = Arc::new(ProtectorSlot::default());
        slot.install(move |_: BorrowedFd<'_>| {
            counter.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })
        .unwrap();
        let engine = Arc::new(
            Engine::new_protected(config.clone(), OutboundSockets::protected(slot)).unwrap(),
        );
        let mut server = engine.clone().start_embedded().await.unwrap();
        resolve(&engine, "a.test").await;
        resolve(&engine, "b.test").await;

        let datagram = udp(&engine).await.unwrap();
        config.routing.ambiguous_domain = Some("REJECT".into());
        let stream = tcp(&engine, || server.reload(config).unwrap())
            .await
            .unwrap();
        for record in [datagram, stream] {
            assert_eq!(record.domain.source, DnsAssociation);
            assert_eq!(record.domain.status, DomainStatus::Ambiguous);
            assert_eq!(record.rule.as_deref(), Some("Match"));
            assert_eq!(record.outbound, "other");
        }
        assert_eq!(dials.load(Ordering::Relaxed), 2);

        assert!(matches!(
            tcp(&engine, || {}).await,
            Err(ProxyError::Rejected)
        ));
        assert!(matches!(udp(&engine).await, Err(ProxyError::Rejected)));
        assert_eq!(dials.load(Ordering::Relaxed), 2);
        server.shutdown();
    })
    .await
    .expect("reload routing deadline");
}
