#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::{sleep, timeout};
use xudao_config::PreparedConfig;
use xudao_core::{CoreError, Engine, RunningServer, prepare_config};
use xudao_rules::Rule;

const LOOPBACK: &str = "127.0.0.1:0";
const FIRST: &str = "first.invalid";
const ROTATED: &str = "rotated.invalid";
const REJECTED: &str = "rejected.invalid";
const GEOSITE: &str = "/geosite.dat";
const REPLACEMENT: &str = "/replacement.dat";
const PROVIDER: &str = "GEOSITE,ROUTE\n";
const WAIT: Duration = Duration::from_secs(4);

fn profile(origin: SocketAddr) -> String {
    format!(
        r#"
mixed-port: 7890
mode: rule
geodata-mode: true
geodata-loader: standard
geo-auto-update: true
geo-update-interval: 1
geox-url:
  geosite: 'http://{origin}{GEOSITE}'
dns:
  enable: true
  use-system-hosts: false
  nameserver: ['udp://127.0.0.1:9']
  enhanced-mode: fake-ip
  fake-ip-filter-mode: whitelist
  fake-ip-filter: ['geosite:DNS']
rule-providers:
  local:
    type: file
    behavior: classical
    format: text
    path: rules.txt
rules: ['RULE-SET,local,REJECT', 'MATCH,DIRECT']
"#
    )
}

fn geosite(domain: &str) -> Vec<u8> {
    // V2Ray GeoSiteList entries with separate routing and DNS codes, each
    // containing one Full (exact) domain. All lengths fit single-byte varints.
    assert!(domain.len() < 100);
    let domain_len = domain.len() as u8;
    let mut data = Vec::new();
    for code in [b"ROUTE".as_slice(), b"DNS"] {
        let code_len = code.len() as u8;
        data.extend([0x0a, 8 + code_len + domain_len, 0x0a, code_len]);
        data.extend(code);
        data.extend([0x12, 4 + domain_len, 0x08, 3, 0x12, domain_len]);
        data.extend(domain.as_bytes());
    }
    data
}

fn age_geosite_v1(bundle: &Path) {
    let file = OpenOptions::new()
        .write(true)
        .read(true)
        .open(bundle)
        .expect("open test bundle");
    let mut magic = [0; 8];
    file.read_exact_at(&mut magic, 0)
        .expect("read bundle magic");
    assert_eq!(&magic, b"XUDAOG01");
    // v1 starts with the magic and two 48-byte entries (GeoIP, GeoSite).
    // In the GeoSite entry, the fetched timestamp follows the 8-byte length.
    file.write_all_at(&0_u64.to_le_bytes(), 8 + 48 + 8)
        .expect("age only the GeoSite entry");
}

async fn serve_geosite(origin: &TcpListener, path: &str, body: &[u8]) {
    let (mut stream, _) = timeout(WAIT, origin.accept())
        .await
        .unwrap_or_else(|_| panic!("deadline for GET {path}"))
        .expect("accept GeoSite download");
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        assert!(headers.len() < 4096, "oversized GeoSite request headers");
        headers.push(stream.read_u8().await.expect("read request header"));
    }
    let request_line = std::str::from_utf8(&headers)
        .expect("HTTP request headers")
        .lines()
        .next();
    let expected = format!("GET {path} HTTP/1.1");
    assert_eq!(request_line, Some(expected.as_str()));
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .await
        .expect("HTTP headers");
    stream.write_all(body).await.expect("GeoSite response");
}

async fn prepare(path: &Path) -> Result<PreparedConfig, CoreError> {
    let base = path.parent().expect("test data directory");
    let mut prepared = prepare_config(path.into(), base.into()).await?;
    let config = &mut prepared.loaded.config;
    config.inbounds[0].listen.set_port(0);
    config.dns.listen = Some(LOOPBACK.parse().expect("ephemeral DNS address"));
    Ok(prepared)
}

async fn prepare_cached(path: &Path, origin: &TcpListener) -> PreparedConfig {
    tokio::select! {
        prepared = prepare(path) => prepared.expect("prepare from accepted GeoSite cache"),
        connection = origin.accept() => {
            let _connection = connection.expect("accept unexpected GeoSite request");
            panic!("preparation tried to download an accepted same-URL GeoSite entry");
        }
    }
}

fn build_engine(prepared: PreparedConfig) -> Arc<Engine> {
    let engine = Arc::new(Engine::new(prepared.loaded.config.clone()).expect("build engine"));
    prepared.publish().expect("publish configuration");
    engine
}

fn routes_to_reject(engine: &Engine, domain: &str) -> bool {
    engine.rules().iter().any(|rule| {
        matches!(rule, Rule::GeoSiteSet { matcher, target, .. }
            if target == "REJECT" && matcher.matches(domain))
    })
}

async fn assert_generation(server: &RunningServer, matched: &str, absent: &str) {
    let engine = server.engine();
    assert!(
        routes_to_reject(&engine, matched),
        "routing missed {matched}"
    );
    assert!(
        !routes_to_reject(&engine, absent),
        "routing still matches {absent}"
    );
    let resolver = engine.enabled_dns_resolver().expect("active DNS resolver");
    assert!(
        resolver.fake_ip_for(absent).is_none(),
        "DNS still matches {absent}"
    );

    let (_, address) = server
        .addresses()
        .iter()
        .find(|(name, _)| name == "dns")
        .expect("live DNS listener");
    let client = UdpSocket::bind(LOOPBACK).await.expect("bind DNS client");
    client.connect(*address).await.expect("connect DNS client");
    let mut query = Message::new(7, MessageType::Query, OpCode::Query);
    query.add_query(Query::query(
        Name::from_ascii(matched).expect("query name"),
        RecordType::A,
    ));
    client
        .send(&query.to_vec().expect("encode DNS query"))
        .await
        .expect("send DNS query");
    let mut bytes = [0; 512];
    let len = timeout(WAIT, client.recv(&mut bytes))
        .await
        .expect("live DNS reply deadline")
        .expect("receive DNS reply");
    let reply = Message::from_vec(&bytes[..len]).expect("decode DNS reply");
    assert!(
        matches!(reply.answers.first().map(|answer| &answer.data),
        Some(RData::A(ip)) if resolver.is_fake_ip(IpAddr::V4(ip.0))),
        "DNS missed {matched}"
    );
}

#[tokio::test]
async fn scheduled_and_rejected_geo_downloads_use_live_bootstrap_dns() {
    use hickory_proto::rr::{Record, rdata::A};
    use xudao_config::DnsServerSpec;

    let data = tempfile::tempdir().unwrap();
    let base = data.path();
    let path = base.join("profile.yaml");
    let origin = TcpListener::bind(LOOPBACK).await.unwrap();
    let bootstrap = UdpSocket::bind(LOOPBACK).await.unwrap();
    let active = profile(origin.local_addr().unwrap())
        .replace("http://127.0.0.1:", "http://schedule.invalid:");
    fs::write(&path, &active).unwrap();
    fs::write(base.join("rules.txt"), PROVIDER).unwrap();
    xudao_config::prepare_daemon_config(&path, base, None, &|_, _| Ok(geosite(FIRST)))
        .expect("seed without a hostname lookup")
        .publish()
        .unwrap();
    age_geosite_v1(&base.join(".xudao-geo/databases.v1"));
    let mut initial = prepare_cached(&path, &origin).await;
    // Only the published resolver knows how to reach these origins. Its normal
    // nameserver is deliberately unusable, and the candidate has no bootstrap peer.
    initial.loaded.config.dns.default_nameservers = vec![DnsServerSpec::parse(&format!(
        "udp://{}",
        bootstrap.local_addr().unwrap()
    ))];
    let engine = build_engine(initial);
    let mut server = Arc::clone(&engine).start().await.expect("server");
    let serve = async {
        for host in ["schedule.invalid.", "reload.invalid."] {
            let mut buf = [0; 512];
            let (len, peer) = bootstrap.recv_from(&mut buf).await.unwrap();
            let request = Message::from_vec(&buf[..len]).unwrap();
            let query = &request.queries[0];
            assert_eq!(query.name().to_ascii(), host);
            assert_eq!(query.query_type(), RecordType::A);
            let mut response = Message::response(request.metadata.id, OpCode::Query);
            response.add_query(query.clone());
            response.add_answer(Record::from_rdata(
                query.name().clone(),
                60,
                RData::A(A::new(127, 0, 0, 1)),
            ));
            bootstrap
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
            serve_geosite(&origin, GEOSITE, &geosite(ROTATED)).await;
        }
    };
    let reload = async {
        while !routes_to_reject(&engine, ROTATED) {
            sleep(Duration::from_millis(10)).await;
        }
        let live = engine.config();
        let candidate = active.replace("schedule.invalid", "reload.invalid");
        fs::write(&path, format!("interface-name: candidate0\n{candidate}")).unwrap();
        let prepared = engine
            .prepare_config_for_reload(path, base.into())
            .await
            .expect("stage reload");
        // The file still specifies port 7890, while the live fixture uses an ephemeral port.
        assert!(matches!(
            server.reload_prepared(prepared),
            Err(CoreError::RestartRequired(_))
        ));
        assert!(Arc::ptr_eq(&live, &engine.config()));
    };
    timeout(WAIT, async { tokio::join!(serve, reload) })
        .await
        .expect("both geo downloads must use the live bootstrap peer");
}

#[tokio::test]
async fn scheduled_geosite_refresh_updates_live_matchers_and_keeps_last_good_bundle() {
    timeout(Duration::from_secs(12), async {
        let data = tempfile::tempdir().expect("test data directory");
        let path = data.path().join("profile.yaml");
        let provider = data.path().join("rules.txt");
        let bundle = data.path().join(".xudao-geo/databases.v1");
        let stage = data.path().join(".xudao-geo/.staged");
        let origin = TcpListener::bind(LOOPBACK)
            .await
            .expect("bind GeoSite origin");
        let active_profile = profile(origin.local_addr().expect("GeoSite origin address"));
        fs::write(&path, &active_profile).expect("write active profile");
        fs::write(&provider, PROVIDER).expect("write local rule provider");

        let old_data = geosite(FIRST);
        let (initial, ()) =
            tokio::join!(prepare(&path), serve_geosite(&origin, GEOSITE, &old_data));
        initial
            .expect("prepare initial GeoSite")
            .publish()
            .expect("seed accepted cache");
        age_geosite_v1(&bundle);

        let engine = build_engine(prepare_cached(&path, &origin).await);
        let pending_profile = active_profile
            .replace(GEOSITE, REPLACEMENT)
            .replace("udp://127.0.0.1:9", "udp://127.0.0.1:0");
        fs::write(&path, pending_profile)
            .expect("write pending invalid DNS setting and GeoSite URL");
        fs::write(&provider, "GEOSITE,ABSENT\n").expect("write pending provider edit");
        let mut server = Arc::clone(&engine)
            .start()
            .await
            .expect("start with aged cache");
        // Withhold the origin response until the running server shows the old generation.
        assert_generation(&server, FIRST, ROTATED).await;
        let new_data = geosite(ROTATED);
        serve_geosite(&origin, GEOSITE, &new_data).await;
        timeout(WAIT, async {
            while !routes_to_reject(&server.engine(), ROTATED) {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("publish scheduled GeoSite refresh");
        assert_generation(&server, ROTATED, FIRST).await;
        let accepted = fs::read(&bundle).expect("read refreshed bundle");
        assert!(
            accepted.ends_with(&new_data),
            "refresh must replace cached GeoSite data"
        );

        fs::write(&provider, PROVIDER).expect("restore valid provider for manual reload");
        let (malformed, ()) = tokio::join!(
            prepare(&path),
            serve_geosite(&origin, REPLACEMENT, &[0x0a, 0x80]),
        );
        let error = malformed.err().expect("reject truncated GeoSite protobuf");
        assert!(
            error.to_string().contains("failed to parse geosite data"),
            "{error}"
        );
        assert_eq!(fs::read(&bundle).expect("read accepted bundle"), accepted);

        // Valid geodata can stage, but the pending DNS upstream fails engine validation.
        let rejected_data = geosite(REJECTED);
        let (candidate, ()) = tokio::join!(
            prepare(&path),
            serve_geosite(&origin, REPLACEMENT, &rejected_data)
        );
        let candidate = candidate.expect("stage replacement from a changed URL");
        assert!(stage.exists(), "reload must have an unpublished bundle");
        let active = engine.config();
        let error = server
            .reload_prepared(candidate)
            .expect_err("reject invalid DNS upstream");
        assert!(
            matches!(error, CoreError::Dns { .. }) && error.to_string().contains("uses port 0"),
            "{error}"
        );
        assert!(
            Arc::ptr_eq(&engine.config(), &active),
            "rejected reload swapped the active config"
        );
        assert_eq!(fs::read(&bundle).expect("read retained bundle"), accepted);
        assert!(!stage.exists(), "rejected reload left a staged bundle");
        assert_generation(&server, ROTATED, REJECTED).await;
        server.shutdown();

        fs::write(&path, active_profile).expect("restore accepted profile");
        let restarted = build_engine(prepare_cached(&path, &origin).await)
            .start()
            .await
            .expect("restart from refreshed cache");
        assert_generation(&restarted, ROTATED, FIRST).await;
        assert_eq!(
            fs::read(&bundle).expect("read bundle after restart"),
            accepted
        );
        restarted.shutdown();
    })
    .await
    .expect("managed GeoSite lifecycle deadline");
}
