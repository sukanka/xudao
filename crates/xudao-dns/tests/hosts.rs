mod support;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use hickory_proto::op::{Message, OpCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use tokio::net::UdpSocket;
use xudao_common::net::IpFamily;
use xudao_dns::{Resolver, ResolverOptions};

#[tokio::test]
async fn proxied_targets_use_normal_policy_and_direct_family_lookups_follow_their_policy() {
    let policy = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("policy upstream");
    let other = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("ordinary upstream");
    let domain = "subscription.test";
    let ipv4 = Ipv4Addr::new(192, 0, 2, 1);
    let ipv6: Ipv6Addr = "2001:db8::1".parse().expect("IPv6 answer");
    let resolver = |enable_ipv6, direct_follow_policy| {
        let ordinary = other.local_addr().expect("ordinary address").to_string();
        Resolver::new(ResolverOptions {
            ipv6: enable_ipv6,
            connect_timeout: Duration::from_millis(300),
            read_timeout: Duration::from_millis(300),
            direct_nameservers: vec![ordinary.clone()],
            direct_nameserver_follow_policy: direct_follow_policy,
            nameserver_policy: vec![(
                domain.to_owned(),
                vec![format!(
                    "udp://{}#DIRECT",
                    policy.local_addr().expect("policy address")
                )],
            )],
            ..ResolverOptions::new([ordinary])
        })
        .expect("resolver")
    };
    assert!(
        resolver(false, true)
            .resolve_direct_family(domain, Some(IpFamily::V6))
            .await
            .expect("IPv6 disabled")
            .is_empty()
    );
    let proxied = resolver(false, false);
    let resolver = resolver(true, true);
    let lookups = async {
        assert_eq!(
            proxied.resolve_proxy_target(domain).await.unwrap(),
            [IpAddr::V4(ipv4)]
        );
        for (family, expected) in [
            (IpFamily::V4, IpAddr::V4(ipv4)),
            (IpFamily::V6, IpAddr::V6(ipv6)),
        ] {
            let addresses = resolver
                .resolve_direct_family(domain, Some(family))
                .await
                .expect("family lookup");
            assert_eq!(addresses, [expected]);
        }
    };
    let answers = async {
        for (qtype, data) in [
            (RecordType::A, RData::A(A(ipv4))),
            (RecordType::A, RData::A(A(ipv4))),
            (RecordType::AAAA, RData::AAAA(AAAA(ipv6))),
        ] {
            let mut buf = [0; 512];
            let (len, peer) = policy.recv_from(&mut buf).await.expect("policy lookup");
            let request = Message::from_vec(&buf[..len]).expect("request");
            let query = &request.queries[0];
            assert_eq!(query.query_type, qtype);
            assert_eq!(query.name().to_ascii(), "subscription.test.");
            let mut response = Message::response(request.metadata.id, OpCode::Query);
            response.add_query(query.clone());
            response.add_answer(Record::from_rdata(query.name().clone(), 60, data));
            policy
                .send_to(&response.to_vec().expect("answer"), peer)
                .await
                .expect("reply");
        }
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(lookups, answers)
    })
    .await
    .expect("bounded lookup");
    assert_eq!(
        other
            .try_recv(&mut [0; 512])
            .expect_err("ordinary upstream unused")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn system_hosts_file_is_used_only_when_enabled() {
    let directory = tempfile::tempdir().expect("temp dir");
    let hosts_path = directory.path().join("hosts");
    std::fs::write(&hosts_path, "127.0.0.1 localhost.test\n").expect("write hosts");

    let enabled = ResolverOptions {
        use_system_hosts: true,
        system_hosts_file: Some(hosts_path.clone()),
        ..ResolverOptions::default()
    };
    let resolver = Resolver::new(enabled).expect("resolver");
    let addresses = resolver
        .resolve("localhost.test.", RecordType::A)
        .await
        .expect("hosts answer");
    assert_eq!(
        addresses,
        vec!["127.0.0.1".parse::<IpAddr>().expect("address")]
    );

    let (upstream, upstream_task) = support::udp_upstream([192, 0, 2, 77], 1).await;
    let disabled = ResolverOptions {
        use_system_hosts: false,
        system_hosts_file: Some(hosts_path),
        connect_timeout: Duration::from_millis(500),
        read_timeout: Duration::from_millis(500),
        ..ResolverOptions::new([format!("udp://{upstream}")])
    };
    let resolver = Resolver::new(disabled).expect("resolver");
    let addresses = resolver
        .resolve("localhost.test.", RecordType::A)
        .await
        .expect("upstream answer");
    assert_eq!(
        addresses,
        vec!["192.0.2.77".parse::<IpAddr>().expect("address")]
    );
    upstream_task.await.expect("upstream task");
}

#[tokio::test]
async fn configured_hosts_take_precedence_over_system_hosts() {
    let directory = tempfile::tempdir().expect("temp dir");
    let hosts_path = directory.path().join("hosts");
    std::fs::write(
        &hosts_path,
        "192.0.2.99 hosts.test\n192.0.2.98 system-only.test\n192.0.2.97 child.pattern.test\n",
    )
    .expect("write hosts");

    let options = ResolverOptions {
        hosts: vec![
            (
                "Hosts.TEST.".to_string(),
                vec!["192.0.2.44".parse().expect("ip")],
            ),
            (
                ".pattern.test".to_string(),
                vec!["192.0.2.45".parse().expect("ip")],
            ),
        ],
        use_hosts: true,
        use_system_hosts: true,
        system_hosts_file: Some(hosts_path),
        ..ResolverOptions::default()
    };
    let resolver = Resolver::new(options).expect("resolver");

    let addresses = resolver
        .resolve("hosts.test.", RecordType::A)
        .await
        .expect("configured answer");
    assert_eq!(
        addresses,
        vec!["192.0.2.44".parse::<IpAddr>().expect("address")]
    );

    let addresses = resolver
        .resolve("system-only.test.", RecordType::A)
        .await
        .expect("system answer");
    assert_eq!(
        addresses,
        vec!["192.0.2.98".parse::<IpAddr>().expect("address")]
    );

    let addresses = resolver
        .resolve("child.pattern.test", RecordType::A)
        .await
        .expect("suffix answer over system entry");
    assert_eq!(addresses, ["192.0.2.45".parse::<IpAddr>().expect("ip")]);

    let addresses = resolver
        .resolve_direct("hosts.test.")
        .await
        .expect("direct configured answer");
    assert_eq!(
        addresses,
        vec!["192.0.2.44".parse::<IpAddr>().expect("address")]
    );
}

#[tokio::test]
async fn hosts_pattern_misses_and_family_mismatches_follow_normal_resolution() {
    let (upstream, upstream_task) = support::udp_upstream([192, 0, 2, 77], 6).await;
    let options = ResolverOptions {
        hosts: vec![
            (
                "*.one.test".into(),
                vec!["192.0.2.1".parse().expect("ipv4")],
            ),
            (".two.test".into(), vec!["192.0.2.2".parse().expect("ipv4")]),
            (
                "v6.one.test".into(),
                vec!["2001:db8::1".parse().expect("ipv6")],
            ),
        ],
        use_hosts: true,
        connect_timeout: Duration::from_millis(500),
        read_timeout: Duration::from_millis(500),
        ..ResolverOptions::new([format!("udp://{upstream}")])
    };
    let resolver = Resolver::new(options).expect("resolver");
    for name in [
        "one.test",
        "x.y.one.test",
        "two.test",
        "not-two.test",
        "v6.one.test",
    ] {
        assert_eq!(
            resolver
                .resolve(name, RecordType::A)
                .await
                .expect("upstream answer"),
            ["192.0.2.77".parse::<IpAddr>().expect("upstream ip")],
            "{name}"
        );
    }
    let resolver = Resolver::new(ResolverOptions {
        use_hosts: false,
        hosts: vec![(
            "*.one.test".into(),
            vec!["192.0.2.1".parse().expect("ipv4")],
        )],
        ..ResolverOptions::new([format!("udp://{upstream}")])
    })
    .expect("resolver");
    assert_eq!(
        resolver
            .resolve("child.one.test", RecordType::A)
            .await
            .expect("upstream answer"),
        ["192.0.2.77".parse::<IpAddr>().expect("upstream ip")]
    );
    upstream_task.await.expect("upstream task");
}

#[tokio::test]
async fn hosts_aliases_follow_patterns_and_preserve_dns_question() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("mock upstream");
    let upstream_addr = upstream.local_addr().expect("upstream address");
    let upstream_task = tokio::spawn(async move {
        let mut buffer = [0; 1500];
        let (len, peer) = upstream
            .recv_from(&mut buffer)
            .await
            .expect("alias request");
        let request = Message::from_vec(&buffer[..len]).expect("decode alias request");
        assert_eq!(request.queries[0].name().to_ascii(), "external.test.");
        let answer = support::response_bytes(&buffer[..len], [192, 0, 2, 55]);
        let mut answer = Message::from_vec(&answer).expect("mock response");
        answer.metadata.authentic_data = true;
        let answer = answer.to_vec().expect("encode mock response");
        upstream
            .send_to(&answer, peer)
            .await
            .expect("send alias response");
    });
    let ipv4 = "192.0.2.10".parse::<IpAddr>().expect("ipv4");
    let resolver = Resolver::new(ResolverOptions {
        hosts: vec![("*.target.test".into(), vec![ipv4])],
        host_aliases: vec![
            ("*.aliases.test".into(), "next.test".into()),
            ("next.test".into(), "node.target.test".into()),
            ("wire.test".into(), "next-external.test".into()),
            ("next-external.test".into(), "external.test".into()),
        ],
        use_hosts: true,
        connect_timeout: Duration::from_millis(500),
        read_timeout: Duration::from_millis(500),
        ..ResolverOptions::new([format!("udp://{upstream_addr}")])
    })
    .expect("resolver");
    assert_eq!(
        resolver
            .resolve_direct("node.aliases.test")
            .await
            .expect("direct"),
        [ipv4]
    );
    assert_eq!(
        resolver
            .resolve_proxy_server("node.aliases.test")
            .await
            .expect("proxy"),
        [ipv4]
    );

    let response = resolver
        .query(&support::query_bytes("wire.test.", RecordType::CNAME, 42))
        .await
        .expect("CNAME answer");
    let response = Message::from_vec(&response).expect("parse CNAME response");
    let RData::CNAME(target) = &response.answers[0].data else {
        panic!("expected CNAME")
    };
    assert_eq!(target.0.to_ascii(), "next-external.test.");

    let response = resolver
        .query(&support::query_bytes("wire.test.", RecordType::A, 43))
        .await
        .expect("aliased upstream answer");
    let response = Message::from_vec(&response).expect("parse A response");
    assert_eq!(response.metadata.id, 43);
    assert!(!response.metadata.authentic_data);
    assert_eq!(response.queries[0].name().to_ascii(), "wire.test.");
    assert_eq!(response.answers.len(), 2);
    let RData::CNAME(target) = &response.answers[0].data else {
        panic!("expected CNAME")
    };
    assert_eq!(target.0.to_ascii(), "external.test.");
    assert_eq!(response.answers[0].name.to_ascii(), "wire.test.");
    assert_eq!(response.answers[1].name.to_ascii(), "external.test.");
    assert!(matches!(&response.answers[1].data, RData::A(ip) if ip.0.octets() == [192, 0, 2, 55]));
    upstream_task.await.expect("upstream task");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn aliases_share_cached_bytes_but_keep_distinct_query_names() {
    use xudao_dns::DomainCandidates::{Ambiguous, Unique};

    let ip = IpAddr::from([192, 0, 2, 55]);
    let (upstream, server) = support::udp_upstream([192, 0, 2, 55], 1).await;
    let resolver = Resolver::new(ResolverOptions {
        use_hosts: true,
        host_aliases: vec![("*.alias.test".into(), "target.test".into())],
        read_timeout: Duration::from_millis(500),
        ..ResolverOptions::new([upstream.to_string()])
    })
    .expect("resolver");
    let map = resolver.domain_map();
    resolver
        .resolve("one.alias.test", RecordType::A)
        .await
        .expect("upstream");
    server.await.expect("single upstream response");
    assert_eq!(map.candidates(&ip), Unique("one.alias.test".into()));
    for name in ["two.alias.test", "target.test", "ONE.ALIAS.TEST."] {
        assert_eq!(
            resolver
                .resolve(name, RecordType::A)
                .await
                .expect("cache hit"),
            [ip]
        );
    }
    resolver.flush_cache().expect("flush");
    assert_eq!(map.lookup(&ip), None);
    assert_eq!(
        map.candidates(&ip),
        Ambiguous {
            names: vec![
                "one.alias.test".into(),
                "two.alias.test".into(),
                "target.test".into()
            ],
            overflow: false,
        }
    );
}

#[test]
fn resolver_bounds_alias_chains_and_detects_pattern_cycles() {
    for (aliases, expected_error) in [
        (vec![("loop.test".into(), "loop.test".into())], "cycle"),
        (
            vec![
                ("a.test".into(), "b.test".into()),
                ("b.test".into(), "a.test".into()),
            ],
            "cycle",
        ),
        (
            vec![("+.loop.test".into(), "next.loop.test".into())],
            "cycle",
        ),
        (
            (0..17)
                .map(|index| {
                    (
                        format!("node{index}.test"),
                        format!("node{}.test", index + 1),
                    )
                })
                .collect(),
            "16 hops",
        ),
    ] {
        let result = Resolver::new(ResolverOptions {
            host_aliases: aliases,
            use_hosts: true,
            ..ResolverOptions::default()
        });
        let Err(error) = result else {
            panic!("expected {expected_error}")
        };
        assert!(error.to_string().contains(expected_error), "{error}");
    }
    Resolver::new(ResolverOptions {
        host_aliases: (0..16)
            .map(|index| {
                (
                    format!("node{index}.test"),
                    format!("node{}.test", index + 1),
                )
            })
            .collect(),
        use_hosts: true,
        ..ResolverOptions::default()
    })
    .expect("16-hop chain is accepted");
}
