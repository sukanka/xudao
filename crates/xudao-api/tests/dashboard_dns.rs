use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, NS, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;
use xudao_api::{ApiServer, start};
use xudao_config::{
    ApiConfig, Config, DnsMode, DnsServerSpec, GroupKind, Inbound, InboundProtocols, ProxyGroup,
};
use xudao_core::Engine;

const BEARER: &str = "Authorization: Bearer secret\r\n";

fn loopback() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn dns_server(socket: &UdpSocket) -> DnsServerSpec {
    DnsServerSpec::parse(&format!("udp://{}", socket.local_addr().unwrap()))
}

fn config(socket: &UdpSocket) -> Config {
    let mut config = Config::default();
    config.dns.enable = true;
    config.dns.listen = Some(loopback());
    config.dns.nameservers = vec![dns_server(socket)];
    config.dns.use_system_hosts = false;
    config.inbounds.push(Inbound {
        name: "mixed".into(),
        listen: loopback(),
        protocols: InboundProtocols::MIXED,
        transparent: false,
        block_quic: false,
    });
    config
}

async fn api(engine: &Arc<Engine>, secret: Option<&str>) -> ApiServer {
    start(
        Arc::clone(engine),
        ApiConfig {
            listen: loopback(),
            secret: secret.map(str::to_owned),
        },
    )
    .await
    .unwrap()
}

async fn call(address: SocketAddr, method: &str, path: &str, headers: &str, status: u16) -> String {
    call_with_body(address, method, path, headers, "", status).await
}

async fn call_with_body(
    address: SocketAddr,
    method: &str,
    path: &str,
    headers: &str,
    body: &str,
    status: u16,
) -> String {
    let response = timeout(Duration::from_secs(8), async {
        let mut stream = TcpStream::connect(address).await.unwrap();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{headers}Connection: close\r\n\r\n{body}"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    })
    .await
    .expect("controller deadline");
    assert!(
        response.starts_with(&format!("HTTP/1.1 {status} ")),
        "{method} {path}: {response}"
    );
    response.split_once("\r\n\r\n").unwrap().1.to_owned()
}

async fn get(address: SocketAddr, path: &str) -> Value {
    serde_json::from_str(&call(address, "GET", path, BEARER, 200).await).unwrap()
}

async fn serve_one(socket: &UdpSocket, answer: impl FnOnce(&mut Message)) {
    let mut buf = [0; 2048];
    let (size, peer) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
        .await
        .expect("query reached local nameserver")
        .unwrap();
    let request = Message::from_vec(&buf[..size]).unwrap();
    assert_eq!(request.queries.len(), 1);
    assert!(request.metadata.recursion_desired);
    let mut reply = Message::response(request.metadata.id, OpCode::Query);
    reply.metadata.recursion_desired = true;
    reply.metadata.recursion_available = true;
    reply.queries = request.queries;
    answer(&mut reply);
    socket
        .send_to(&reply.to_vec().unwrap(), peer)
        .await
        .unwrap();
}

fn address_answer(last: u8) -> impl FnOnce(&mut Message) {
    move |reply| {
        let owner = reply.queries[0].name().clone();
        reply.add_answer(Record::from_rdata(
            owner,
            90,
            RData::A(A::new(192, 0, 2, last)),
        ));
    }
}

async fn served_get(
    address: SocketAddr,
    path: &str,
    socket: &UdpSocket,
    answer: impl FnOnce(&mut Message),
) -> Value {
    let (reply, ()) = tokio::join!(get(address, path), serve_one(socket, answer));
    reply
}

#[tokio::test]
async fn queries_share_the_effective_policy_cache_across_api_calls_and_follow_reload() {
    let normal = UdpSocket::bind(loopback()).await.unwrap();
    let policy = UdpSocket::bind(loopback()).await.unwrap();
    let mut config = config(&normal);
    config.dns.mode = DnsMode::FakeIp;
    config
        .dns
        .nameserver_policy
        .insert("policy.test".into(), vec![dns_server(&policy)]);
    let engine = Arc::new(Engine::new(config.clone()).unwrap());
    let mut running = Arc::clone(&engine).start().await.unwrap();
    let server = api(&engine, Some("secret")).await;
    let address = server.address();
    let path = "/dns/query?name=policy.test";
    let first = served_get(address, path, &policy, address_answer(1)).await;
    assert_eq!(
        first,
        json!({
            "Status": 0, "Question": [{"Name":"policy.test.","Qtype":1,"Qclass":1}],
            "TC":false,"RD":true,"RA":true,"AD":false,"CD":false,
            "Answer":[{"name":"policy.test.","type":1,"TTL":90,"data":"192.0.2.1"}]
        })
    );
    call(
        address,
        "POST",
        "/cache/dns/flush",
        "Authorization: Bearer wrong\r\n",
        401,
    )
    .await;
    let secretless = api(&engine, None).await;
    call(
        secretless.address(),
        "POST",
        "/cache/dns/flush",
        "Origin: https://untrusted.test\r\n",
        403,
    )
    .await;
    assert_eq!(get(address, path).await, first);
    assert!(
        call(address, "POST", "/cache/dns/flush", BEARER, 204)
            .await
            .is_empty()
    );
    let fresh = served_get(address, path, &policy, address_answer(2)).await;
    assert_eq!(fresh["Answer"][0]["data"], "192.0.2.2");

    config.dns.nameserver_policy.clear();
    config.dns.mode = DnsMode::RedirHost;
    running.reload(config).unwrap();
    let reloaded = served_get(address, path, &normal, address_answer(3)).await;
    assert_eq!(reloaded["Answer"][0]["data"], "192.0.2.3");
    let dns = running
        .addresses()
        .iter()
        .find(|(name, _)| name == "dns")
        .unwrap()
        .1;
    let cached = listener_query(dns, "policy.test.").await;
    assert_eq!(cached.answers[0].data, RData::A(A::new(192, 0, 2, 3)));
    call(address, "POST", "/cache/dns/flush", BEARER, 204).await;
    let (fresh, ()) = tokio::join!(
        listener_query(dns, "policy.test."),
        serve_one(&normal, address_answer(4))
    );
    assert_eq!(fresh.answers[0].data, RData::A(A::new(192, 0, 2, 4)));
    assert_eq!(get(address, path).await["Answer"][0]["data"], "192.0.2.4");
}

#[tokio::test]
async fn response_keeps_dns_flags_sections_text_and_negative_status() {
    let socket = UdpSocket::bind(loopback()).await.unwrap();
    let engine = Arc::new(Engine::new(config(&socket)).unwrap());
    let server = api(&engine, None).await;
    let reply = served_get(
        server.address(),
        "/dns/query?name=txt.test.&type=TXT",
        &socket,
        |reply| {
            reply.metadata.authentic_data = true;
            reply.metadata.checking_disabled = true;
            let owner = reply.queries[0].name().clone();
            let ns = Name::from_ascii("ns.test.").unwrap();
            let txt =
                TXT::try_new([b"one".as_slice(), b"two\"\\\xff".as_slice()].into_iter()).unwrap();
            reply.add_answer(Record::from_rdata(owner.clone(), 60, RData::TXT(txt)));
            reply.add_authority(Record::from_rdata(owner, 120, RData::NS(NS(ns.clone()))));
            reply.add_additional(Record::from_rdata(ns, 120, RData::A(A::new(192, 0, 2, 7))));
        },
    )
    .await;
    assert_eq!(
        reply,
        json!({
            "Status":0, "Question":[{"Name":"txt.test.","Qtype":16,"Qclass":1}],
            "TC":false,"RD":true,"RA":true,"AD":true,"CD":true,
            "Answer":[{"name":"txt.test.","type":16,"TTL":60,"data":r#""one" "two\"\\\255""#}],
            "Authority":[{"name":"txt.test.","type":2,"TTL":120,"data":"ns.test."}],
            "Additional":[{"name":"ns.test.","type":1,"TTL":120,"data":"192.0.2.7"}]
        })
    );
    let negative = served_get(
        server.address(),
        "/dns/query?name=absent.test&type=AAAA",
        &socket,
        |reply| {
            reply.metadata.response_code = ResponseCode::NXDomain;
        },
    )
    .await;
    assert_eq!(
        negative,
        json!({"Status":3,"Question":[{"Name":"absent.test.","Qtype":28,"Qclass":1}],"TC":false,"RD":true,"RA":true,"AD":false,"CD":false})
    );
    let (body, ()) = tokio::join!(
        call(
            server.address(),
            "GET",
            "/dns/query?name=failed.test",
            BEARER,
            500
        ),
        serve_one(&socket, |reply| reply.metadata.response_code =
            ResponseCode::ServFail),
    );
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["code"],
        "E_DNS_RESOLVE"
    );
}

async fn listener_query(address: SocketAddr, name: &str) -> Message {
    let mut query = Message::new(9, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    let client = UdpSocket::bind(loopback()).await.unwrap();
    client
        .send_to(&query.to_vec().unwrap(), address)
        .await
        .unwrap();
    let mut buf = [0; 512];
    let (size, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    Message::from_vec(&buf[..size]).unwrap()
}

#[tokio::test]
async fn ordinary_flush_preserves_live_fake_ip_and_the_single_address_quarantine() {
    let socket = UdpSocket::bind(loopback()).await.unwrap();
    let mut config = config(&socket);
    config.dns.mode = DnsMode::FakeIp;
    config.dns.fake_ip_range = Some("198.18.0.9/32".parse().unwrap());
    let engine = Arc::new(Engine::new(config).unwrap());
    let running = Arc::clone(&engine).start().await.unwrap();
    let address = running
        .addresses()
        .iter()
        .find(|(name, _)| name == "dns")
        .unwrap()
        .1;
    let server = api(&engine, Some("secret")).await;
    let api = server.address();
    let live = listener_query(address, "live.test.").await;
    assert_eq!(live.answers[0].data, RData::A(A::new(198, 18, 0, 9)));
    call(api, "POST", "/cache/dns/flush", BEARER, 204).await;
    let resolver = engine.enabled_dns_resolver().unwrap();
    let fake = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 9));
    assert_eq!(resolver.domain_for_ip(fake).as_deref(), Some("live.test"));
    assert_eq!(
        listener_query(address, "live.test.").await.answers,
        live.answers
    );
    call(api, "POST", "/cache/fakeip/flush", BEARER, 204).await;
    call(api, "POST", "/cache/dns/flush", BEARER, 204).await;
    assert!(resolver.domain_for_ip(fake).is_none());
    let reserved = listener_query(address, "other.test.").await;
    assert_eq!(reserved.metadata.response_code, ResponseCode::ServFail);
    assert!(reserved.answers.is_empty());
}

#[tokio::test]
async fn authentication_disabled_dns_and_input_boundaries() {
    let disabled = Arc::new(Engine::new(Config::default()).unwrap());
    let server = api(&disabled, Some("secret")).await;
    let addr = server.address();
    for headers in ["", "Authorization: Bearer wrong\r\n"] {
        call(addr, "GET", "/dns/query?type=bad", headers, 401).await;
        call(addr, "POST", "/cache/dns/flush", headers, 401).await;
        call(addr, "GET", "/group", headers, 401).await;
    }
    let body = call(addr, "GET", "/dns/query?type=bad", BEARER, 500).await;
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["message"],
        "DNS section is disabled"
    );
    assert!(
        call(addr, "POST", "/cache/dns/flush", BEARER, 204)
            .await
            .is_empty()
    );
    call(addr, "GET", "/cache/dns/flush", BEARER, 405).await;
    call(addr, "POST", "/dns/query", BEARER, 405).await;

    let socket = UdpSocket::bind(loopback()).await.unwrap();
    let enabled = Arc::new(Engine::new(config(&socket)).unwrap());
    let server = api(&enabled, Some("secret")).await;
    let addr = server.address();
    let max_name = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61),
    ]
    .join(".");
    for (query, code) in [
        ("name=test&type=aaaa".to_owned(), "E_DNS_TYPE"),
        ("name=test&type=1".into(), "E_DNS_TYPE"),
        (format!("name=test&type={}", "X".repeat(17)), "E_DNS_TYPE"),
        ("name=bad..test".into(), "E_DNS_NAME"),
        ("name=bad%20name".into(), "E_DNS_NAME"),
        (format!("name={}.test", "a".repeat(64)), "E_DNS_NAME"),
        (format!("name={max_name}e"), "E_DNS_NAME"),
        (
            format!("name=test&ignored={}", "x".repeat(1024)),
            "E_DNS_QUERY",
        ),
    ] {
        let body = call(addr, "GET", &format!("/dns/query?{query}"), BEARER, 400).await;
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], code);
    }
    let path = format!("/dns/query?name={max_name}.&type=");
    let max = served_get(addr, &path, &socket, address_answer(5)).await;
    assert_eq!(
        max["Question"][0],
        json!({"Name":format!("{max_name}."),"Qtype":1,"Qclass":1})
    );
    let uri = served_get(
        addr,
        "/dns/query?name=service.test&type=URI",
        &socket,
        |_| {},
    )
    .await;
    assert_eq!(uri["Question"][0]["Qtype"], 256);
    let root = served_get(addr, "/dns/query", &socket, |_| {}).await;
    assert_eq!(root["Question"][0]["Name"], ".");
}

const DASHBOARD_GROUPS: &str = r#"
mixed-port: 7890
mode: global
proxies:
  - {name: node-a, type: direct}
  - {name: node-b, type: direct}
proxy-groups:
  - {name: Z-auto, type: url-test, proxies: [node-a, node-b], url: http://127.0.0.1/}
  - {name: A-manual, type: select, proxies: [DIRECT, REJECT]}
  - {name: C-pool, type: load-balance, proxies: [node-a, node-b], url: http://127.0.0.1/}
  - {name: B-backup, type: fallback, proxies: [node-a, node-b], url: http://127.0.0.1/}
"#;

async fn yaml_dashboard(yaml: &str) -> ApiServer {
    let config = xudao_config::parse_mihomo(yaml).unwrap().config;
    let engine = Arc::new(Engine::new(config).unwrap());
    api(&engine, Some("secret")).await
}

async fn assert_group_order(addr: SocketAddr, expected: &[&str]) -> Value {
    let listing = get(addr, "/group").await;
    let groups = listing["proxies"].as_array().unwrap();
    assert_eq!(groups.len(), expected.len());
    let body = call(addr, "GET", "/proxies", BEARER, 200).await;
    let proxies = serde_json::from_str::<Value>(&body).unwrap();
    // Value can sort object keys. Match keys (not member names in `all`) on the wire.
    let mut remaining = body.as_str();
    for (group, &name) in groups.iter().zip(expected) {
        assert_eq!(group["name"], name);
        assert_eq!(group, &proxies["proxies"][name]);
        remaining = remaining
            .split_once(&format!("\"{name}\":"))
            .unwrap_or_else(|| panic!("missing or out-of-order key {name} in {body}"))
            .1;
    }
    proxies
}

#[tokio::test]
async fn yaml_group_order_changes_the_dashboard_but_not_the_global_route() {
    let server = yaml_dashboard(DASHBOARD_GROUPS).await;
    let addr = server.address();
    let listing = assert_group_order(
        addr,
        &["Z-auto", "A-manual", "C-pool", "B-backup", "GLOBAL"],
    )
    .await;
    let proxies = &listing["proxies"];
    assert_eq!(proxies["Z-auto"]["type"], "URLTest");
    assert_eq!(proxies["A-manual"]["type"], "Selector");
    assert_eq!(
        proxies["GLOBAL"]["all"],
        json!([
            "Z-auto", "A-manual", "C-pool", "B-backup", "node-a", "node-b", "DIRECT", "REJECT"
        ])
    );
    assert_eq!(proxies["GLOBAL"]["now"], "A-manual");

    // The local probe must reach DIRECT via A-manual, not node-a via Z-auto.
    let query = format!("url=http://{addr}/version&expected=401");
    let delay = get(addr, &format!("/proxies/GLOBAL/delay?{query}")).await;
    assert!(delay["delay"].as_u64().unwrap() > 0);
    assert_eq!(get(addr, "/proxies/DIRECT").await["delay"], delay["delay"]);
    assert_eq!(get(addr, "/proxies/node-a").await["delay"], 0);
}

#[tokio::test]
async fn explicit_global_keeps_its_declared_position_members_and_default() {
    let server = yaml_dashboard(
        r#"
mixed-port: 7890
mode: global
proxy-groups:
  - {name: Z-first, type: select, proxies: [DIRECT]}
  - {name: GLOBAL, type: select, proxies: [DIRECT, REJECT], default-selected: REJECT}
  - {name: Y-last, type: select, proxies: [REJECT]}
"#,
    )
    .await;
    let listing = assert_group_order(server.address(), &["Z-first", "GLOBAL", "Y-last"]).await;
    let global = &listing["proxies"]["GLOBAL"];
    assert_eq!(global["type"], "Selector");
    assert_eq!(global["all"], json!(["DIRECT", "REJECT"]));
    assert_eq!(global["now"], "REJECT");
}

async fn put_member(addr: SocketAddr, path: &str, member: &str, status: u16) -> Value {
    let body = json!({"name": member}).to_string();
    let headers = format!(
        "{BEARER}Content-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    let response = call_with_body(addr, "PUT", path, &headers, &body, status).await;
    serde_json::from_str(&response).unwrap()
}

async fn assert_automatic_choice(addr: SocketAddr, name: &str, fixed: &str, now: &str) {
    let group = get(addr, &format!("/group/{name}")).await;
    assert_eq!(group["fixed"], fixed, "{group}");
    assert_eq!(group["now"], now, "{group}");
    assert_eq!(get(addr, &format!("/proxies/{name}")).await, group);
    assert_eq!(get(addr, "/proxies").await["proxies"][name], group);
    let listing = get(addr, "/group").await;
    assert!(
        listing["proxies"].as_array().unwrap().contains(&group),
        "missing {group} in {listing}"
    );
}

#[tokio::test]
async fn url_test_and_fallback_accept_authenticated_overrides_and_resume_on_delete() {
    let server = yaml_dashboard(DASHBOARD_GROUPS).await;
    let addr = server.address();
    for (name, kind) in [("Z-auto", "URLTest"), ("B-backup", "Fallback")] {
        let path = format!("/proxies/{name}");
        assert_eq!(get(addr, &path).await["type"], kind);
        call(addr, "PUT", &path, "", 401).await;
        assert_automatic_choice(addr, name, "", "node-a").await;

        assert_eq!(put_member(addr, &path, "node-b", 200).await, json!({}));
        assert_automatic_choice(addr, name, "node-b", "node-b").await;

        // DIRECT exists but is not a member of either automatic group.
        assert_eq!(
            put_member(addr, &path, "DIRECT", 400).await["code"],
            "E_API_INVALID_SELECTION"
        );
        call(addr, "DELETE", &path, "", 401).await;
        assert_automatic_choice(addr, name, "node-b", "node-b").await;

        assert!(call(addr, "DELETE", &path, BEARER, 204).await.is_empty());
        assert_automatic_choice(addr, name, "", "node-a").await;
    }
}

#[tokio::test]
async fn load_balance_rejects_overrides_and_select_rejects_delete() {
    let server = yaml_dashboard(DASHBOARD_GROUPS).await;
    let addr = server.address();
    let pool = "/proxies/C-pool";
    assert_eq!(get(addr, pool).await["type"], "LoadBalance");
    assert_eq!(
        put_member(addr, pool, "node-b", 400).await["code"],
        "E_API_INVALID_SELECTION"
    );
    call(addr, "DELETE", pool, BEARER, 400).await;

    let manual = "/proxies/A-manual";
    assert_eq!(put_member(addr, manual, "REJECT", 200).await, json!({}));
    call(addr, "DELETE", manual, BEARER, 400).await;
    assert_eq!(get(addr, manual).await["now"], "REJECT");
}

#[tokio::test]
async fn singular_group_route_lists_only_group_objects() {
    let mut config = Config::default();
    config.groups.insert(
        "manual".into(),
        ProxyGroup::new("manual", GroupKind::Select, vec!["DIRECT".into()]),
    );
    let engine = Arc::new(Engine::new(config).unwrap());
    let server = api(&engine, Some("secret")).await;
    let addr = server.address();
    let group = get(addr, "/proxies/manual").await;
    assert_eq!(group["type"], "Selector");
    assert_eq!(group["all"], json!(["DIRECT"]));
    let global = get(addr, "/proxies/GLOBAL").await;
    assert_eq!(global["type"], "Selector");
    assert_eq!(global["now"], "manual");
    assert_eq!(global["all"], json!(["manual", "DIRECT", "REJECT"]));
    for path in ["/group", "/group/"] {
        assert_eq!(get(addr, path).await, json!({"proxies":[group, global]}));
    }
    for path in ["/group/manual", "/group/manual/"] {
        assert_eq!(get(addr, path).await, group);
        call(addr, "GET", path, "", 401).await;
    }
    for name in ["DIRECT", "absent", "MANUAL"] {
        let body = call(addr, "GET", &format!("/group/{name}"), BEARER, 404).await;
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap(),
            json!({"message": "Resource not found"})
        );
    }
    call(addr, "GET", "/groups", BEARER, 404).await;
}

#[tokio::test]
async fn global_selection_is_shared_by_proxy_and_group_reads_and_delays() {
    let mut config = Config::default();
    config
        .outbounds
        .insert("node".into(), xudao_config::Outbound::Direct);
    config.groups.insert(
        "manual".into(),
        ProxyGroup::new("manual", GroupKind::Select, vec!["REJECT".into()]),
    );
    let engine = Arc::new(Engine::new(config).unwrap());
    let server = api(&engine, Some("secret")).await;
    let addr = server.address();
    let initial = get(addr, "/group/GLOBAL").await;
    assert_eq!(initial["now"], "manual");
    assert_eq!(
        initial["all"],
        json!(["manual", "node", "DIRECT", "REJECT"])
    );
    assert_eq!(get(addr, "/proxies").await["proxies"]["GLOBAL"], initial);

    assert_eq!(
        put_member(addr, "/proxies/GLOBAL", "node", 200).await,
        json!({})
    );
    assert_eq!(engine.group_now("GLOBAL").as_deref(), Some("node"));
    let selected = get(addr, "/proxies/GLOBAL").await;
    assert_eq!(selected["now"], "node");
    assert_eq!(get(addr, "/group/GLOBAL").await, selected);
    assert_eq!(get(addr, "/proxies").await["proxies"]["GLOBAL"], selected);
    assert_eq!(get(addr, "/group").await["proxies"][1], selected);

    // The test controller itself returns 401 to unauthenticated probes.
    let query = format!("url=http://{addr}/version&expected=401");
    let delay = get(addr, &format!("/proxies/GLOBAL/delay?{query}")).await;
    assert!(delay["delay"].as_u64().unwrap() > 0);
    let delays = get(addr, &format!("/group/GLOBAL/delay?{query}")).await;
    assert_eq!(delays.as_object().unwrap().len(), 4);
    assert!(delays["node"].as_u64().unwrap() > 0);
    assert!(delays["DIRECT"].as_u64().unwrap() > 0);
    assert_eq!(delays["REJECT"], 0);
    assert_eq!(delays["manual"], 0);
}

#[tokio::test]
async fn global_alias_preserves_the_configured_name_and_kind() {
    let mut config = Config::default();
    config.groups.insert(
        "Global".into(),
        ProxyGroup::new("Global", GroupKind::Fallback, vec!["REJECT".into()]),
    );
    let engine = Arc::new(Engine::new(config).unwrap());
    let server = api(&engine, Some("secret")).await;
    let addr = server.address();
    let global = get(addr, "/group/GLOBAL").await;
    assert_eq!(global["name"], "Global");
    assert_eq!(global["type"], "Fallback");
    assert_eq!(global["all"], json!(["REJECT"]));
    assert_eq!(get(addr, "/proxies/GLOBAL").await, global);
    assert_eq!(get(addr, "/group").await["proxies"], json!([global]));
    let proxies = get(addr, "/proxies").await;
    assert_eq!(proxies["proxies"]["Global"], global);
    assert!(proxies["proxies"].get("GLOBAL").is_none());
}

#[tokio::test]
async fn configured_global_outbound_is_only_a_proxy() {
    let mut config = Config::default();
    config
        .outbounds
        .insert("global".into(), xudao_config::Outbound::Reject);
    let engine = Arc::new(Engine::new(config).unwrap());
    let server = api(&engine, Some("secret")).await;
    let addr = server.address();
    let outbound = get(addr, "/proxies/GLOBAL").await;
    assert_eq!(outbound["name"], "global");
    assert_eq!(outbound["type"], "Reject");
    let proxies = get(addr, "/proxies").await;
    assert_eq!(proxies["proxies"]["global"], outbound);
    assert!(proxies["proxies"].get("GLOBAL").is_none());
    assert_eq!(get(addr, "/group").await["proxies"], json!([]));
    call(addr, "GET", "/group/GLOBAL", BEARER, 404).await;
}

#[tokio::test]
async fn saturated_queries_fail_promptly_and_release_slots_after_deadline() {
    let blackhole = UdpSocket::bind(loopback()).await.unwrap();
    let fallback = UdpSocket::bind(loopback()).await.unwrap();
    let mut config = config(&blackhole);
    config.dns.fallback = vec![dns_server(&fallback)];
    let engine = Arc::new(Engine::new(config).unwrap());
    let server = api(&engine, None).await;
    let addr = server.address();
    let mut pending = JoinSet::new();
    for i in 0..16 {
        pending.spawn(async move {
            call(addr, "GET", &format!("/dns/query?name=n{i}.test"), "", 500).await
        });
    }
    timeout(Duration::from_secs(2), async {
        for _ in 0..16 {
            blackhole.recv_from(&mut [0; 512]).await.unwrap();
        }
    })
    .await
    .expect("each admitted request reached the upstream");
    let busy = call(addr, "GET", "/dns/query?name=busy.test", "", 429).await;
    assert_eq!(
        serde_json::from_str::<Value>(&busy).unwrap()["code"],
        "E_DNS_BUSY"
    );
    while let Some(result) = pending.join_next().await {
        let error: Value = serde_json::from_str(&result.unwrap()).unwrap();
        assert_eq!(error["code"], "E_DNS_TIMEOUT");
    }
    assert_eq!(
        served_get(
            addr,
            "/dns/query?name=fresh.test",
            &blackhole,
            address_answer(6)
        )
        .await["Status"],
        0
    );
}
