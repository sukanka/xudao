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
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};
use xudao_config::{ConfigError, GeoDatabase, PreparedConfig};
use xudao_core::{CoreError, Engine, ProviderSource, RunningServer, prepare_config};
use xudao_rules::Rule;

const LOOPBACK: &str = "127.0.0.1:0";
const FIRST: &str = "first.invalid";
const ROTATED: &str = "rotated.invalid";
const REJECTED: &str = "rejected.invalid";
const GEOSITE: &str = "/geosite.dat";
const REPLACEMENT: &str = "/replacement.dat";
const PROVIDER: &str = "GEOSITE,ROUTE\n";
const BUNDLE: &str = ".xudao-geo/databases.v1";
const WAIT: Duration = Duration::from_secs(4);

fn dns_profile(origin: SocketAddr, interval: u64) -> String {
    format!(
        r#"
mixed-port: 7890
mode: rule
geodata-mode: true
geodata-loader: standard
geo-auto-update: true
geo-update-interval: {interval}
geox-url:
  geosite: 'http://{origin}{GEOSITE}'
dns:
  enable: true
  use-system-hosts: false
  nameserver: ['udp://127.0.0.1:9']
  enhanced-mode: fake-ip
  fake-ip-filter-mode: whitelist"#
    )
}

fn profile(origin: SocketAddr) -> String {
    let dns = dns_profile(origin, 1);
    format!(
        r#"{dns}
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

async fn accept_geosite(origin: &TcpListener, path: &str) -> TcpStream {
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
    stream
}

async fn reply_geosite(mut stream: TcpStream, body: &[u8]) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await
}

async fn serve_geosite(origin: &TcpListener, path: &str, body: &[u8]) {
    reply_geosite(accept_geosite(origin, path).await, body)
        .await
        .expect("GeoSite response");
}

async fn prepare(path: &Path) -> Result<PreparedConfig, CoreError> {
    let base = path.parent().expect("test data directory");
    prepare_config(path.into(), base.into())
        .await
        .map(with_ephemeral_listeners)
}

fn prepare_pending(base: &Path, origin: SocketAddr, policy_port: u16) -> PreparedConfig {
    let path = base.join("profile.yaml");
    let dns = dns_profile(origin, 0);
    let text = format!(
        r#"{dns}
  fake-ip-filter: ['{FIRST}', 'geosite:DNS']
  nameserver-policy:
    'geosite:DNS': ['udp://127.0.0.1:{policy_port}']
rules: ['MATCH,DIRECT']
"#
    );
    fs::write(&path, text).unwrap();
    let prepared = xudao_config::prepare_daemon_config(&path, base, None, &|_, _| {
        Err(ConfigError::DeferredGeoDownload("fetch-transport"))
    })
    .expect("defer DNS-only GeoSite download");
    assert!(prepared.loaded.config.geo_pending(GeoDatabase::Site));
    assert!(!prepared.loaded.config.geo_refresh_enabled());
    with_ephemeral_listeners(prepared)
}

fn with_ephemeral_listeners(mut prepared: PreparedConfig) -> PreparedConfig {
    let config = &mut prepared.loaded.config;
    config.inbounds[0].listen.set_port(0);
    config.dns.listen = Some(LOOPBACK.parse().expect("ephemeral DNS address"));
    prepared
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
    assert_dns(server, matched, absent).await;
}

async fn assert_dns(server: &RunningServer, matched: &str, absent: &str) {
    let resolver = server
        .engine()
        .enabled_dns_resolver()
        .expect("active DNS resolver");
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

#[test]
fn pending_geosite_still_validates_nameserver_policy_upstreams() {
    let data = tempfile::tempdir().unwrap();
    let prepared = prepare_pending(data.path(), "127.0.0.1:9".parse().unwrap(), 0);
    let error = Engine::new(prepared.loaded.config)
        .err()
        .expect("reject port zero even while the policy matcher is unavailable");
    assert!(
        matches!(error, CoreError::Dns { .. }) && error.to_string().contains("uses port 0"),
        "{error}"
    );
}

#[tokio::test]
async fn pending_dns_only_geosite_retries_and_restores_the_live_fake_ip_filter() {
    timeout(WAIT * 3, async {
        let data = tempfile::tempdir().unwrap();
        let bundle = data.path().join(BUNDLE);
        let origin = TcpListener::bind(LOOPBACK).await.unwrap();
        let engine = build_engine(prepare_pending(data.path(), origin.local_addr().unwrap(), 9));
        let pending = engine.config();
        let server = Arc::clone(&engine).start().await.expect("start while pending");
        assert_dns(&server, FIRST, ROTATED).await;

        accept_geosite(&origin, GEOSITE)
            .await
            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let retry = accept_geosite(&origin, GEOSITE).await;
        assert!(Arc::ptr_eq(&pending, &engine.config()));
        assert!(!bundle.exists());
        assert_dns(&server, FIRST, ROTATED).await;
        let bytes = geosite(ROTATED);
        reply_geosite(retry, &bytes).await.unwrap();
        while engine.config().geo_pending(GeoDatabase::Site) {
            sleep(Duration::from_millis(10)).await;
        }
        assert_dns(&server, ROTATED, REJECTED).await;
        assert!(fs::read(bundle).unwrap().ends_with(&bytes));
        server.shutdown();
    })
    .await
    .expect("retry and publish DNS-only GeoSite");
}

#[tokio::test]
async fn geosite_recovery_preserves_an_in_flight_one_shot_provider() {
    timeout(WAIT * 2, async {
        let data = tempfile::tempdir().unwrap();
        let path = data.path().join("profile.yaml");
        let origin = TcpListener::bind(LOOPBACK).await.unwrap();
        let provider = TcpListener::bind(LOOPBACK).await.unwrap();
        let address = provider.local_addr().unwrap();
        let geo = origin.local_addr().unwrap();
        let text = format!(
            r#"
mixed-port: 7890
geodata-mode: true
geodata-loader: standard
geox-url: {{geosite: 'http://{geo}{GEOSITE}'}}
proxy-groups:
  - {{name: fetch, type: url-test, proxies: [DIRECT], url: 'http://127.0.0.1:9/health'}}
proxy-providers:
  remote: {{type: http, url: 'http://{address}/nodes', proxy: fetch, path: nodes.yaml, interval: 0}}
rules: ['GEOSITE,ROUTE,REJECT', 'MATCH,DIRECT']
"#
        );
        fs::write(&path, text).unwrap();
        let mut prepared = xudao_config::prepare_daemon_config_with_routes(
            &path,
            data.path(),
            &|_, _, _, _| panic!("URL-test needs the live engine"),
            &|_, _| Err(ConfigError::DeferredGeoDownload("fetch-transport")),
        )
        .unwrap();
        prepared.loaded.config.inbounds[0].listen.set_port(0);
        let engine = build_engine(prepared);
        let _server = Arc::clone(&engine).start().await.unwrap();
        let request = accept_geosite(&provider, "/nodes").await;
        assert!(engine.config().geo_pending(GeoDatabase::Site));
        serve_geosite(&origin, GEOSITE, &geosite(FIRST)).await;
        while engine.config().geo_pending(GeoDatabase::Site) {
            sleep(Duration::from_millis(10)).await;
        }
        assert!(routes_to_reject(&engine, FIRST));

        let body = b"proxies: [{name: downloaded, type: direct}]\n";
        reply_geosite(request, body).await.unwrap();
        // The same worker answers this request only after the startup update finishes.
        tokio::select! {
            biased;
            _ = provider.accept() => panic!("duplicate provider download"),
            result = engine.refresh_provider(ProviderSource::Proxy, "missing") => {
                assert_eq!(result.unwrap_err().code(), "provider-not-found");
            }
        }
        assert!(engine.knows_proxy("downloaded"));
        assert_eq!(fs::read(data.path().join("nodes.yaml")).unwrap(), body);
        assert!(routes_to_reject(&engine, FIRST));
    })
    .await
    .expect("publish the single provider response after GeoSite recovery");
}

#[tokio::test]
async fn reload_retires_an_in_flight_pending_geosite_download() {
    timeout(WAIT * 2, async {
        let data = tempfile::tempdir().unwrap();
        let origin = TcpListener::bind(LOOPBACK).await.unwrap();
        let address = origin.local_addr().unwrap();
        let engine = build_engine(prepare_pending(data.path(), address, 9));
        let retired = Arc::downgrade(&engine.config());
        let mut server = Arc::clone(&engine).start().await.unwrap();
        let request = accept_geosite(&origin, GEOSITE).await;

        let path = data.path().join("profile.yaml");
        let dns = dns_profile(address, 0);
        fs::write(
            &path,
            format!("{dns}\n  fake-ip-filter: ['{FIRST}']\nrules: ['MATCH,DIRECT']\n"),
        )
        .unwrap();
        server
            .reload_prepared(prepare(&path).await.unwrap())
            .unwrap();
        let active = engine.config();
        // Cancellation can close the socket before the origin replies.
        if let Err(error) = reply_geosite(request, &geosite(ROTATED)).await {
            use std::io::ErrorKind::{BrokenPipe, ConnectionReset};
            assert!(
                matches!(error.kind(), BrokenPipe | ConnectionReset),
                "{error}"
            );
        }
        // A blocking worker pins its snapshot through the publication attempt.
        while retired.upgrade().is_some() {
            sleep(Duration::from_millis(10)).await;
        }
        assert!(Arc::ptr_eq(&active, &engine.config()));
        assert!(!data.path().join(BUNDLE).exists());
        assert_dns(&server, FIRST, ROTATED).await;
        server.shutdown();
    })
    .await
    .expect("retire blocked GeoSite retry on reload");
}

#[tokio::test]
async fn strict_scheduled_geo_keeps_direct_transport_and_engine_dns_across_redirects() {
    let data = tempfile::tempdir().unwrap();
    let base = data.path();
    let path = base.join("profile.yaml");
    let origin = TcpListener::bind(LOOPBACK).await.unwrap();
    let addr = origin.local_addr().unwrap();
    let profile = profile(addr)
        .replace("http://127.0.0.1:", "http://mirror.invalid:")
        .replace("MATCH,DIRECT", "MATCH,REJECT");
    fs::write(&path, &profile).unwrap();
    fs::write(base.join("rules.txt"), PROVIDER).unwrap();
    xudao_config::prepare_daemon_config(&path, base, None, &|_, _| Ok(geosite(FIRST)))
        .unwrap()
        .publish()
        .unwrap();
    age_geosite_v1(&base.join(BUNDLE));
    let strict = profile.replace(
        "dns:\n",
        "hosts: {mirror.invalid: 127.0.0.1, cdn.invalid: 127.0.0.1}\ndns:\n  strict: true\n",
    );
    fs::write(&path, strict).unwrap();
    let engine = build_engine(prepare_cached(&path, &origin).await);
    let _server = Arc::clone(&engine).start().await.unwrap();
    let mut stream = accept_geosite(&origin, GEOSITE).await;
    let redirect = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://cdn.invalid:{}{REPLACEMENT}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        addr.port()
    );
    stream.write_all(redirect.as_bytes()).await.unwrap();
    drop(stream);
    serve_geosite(&origin, REPLACEMENT, &geosite(ROTATED)).await;
    timeout(WAIT, async {
        while !routes_to_reject(&engine, ROTATED) {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("publish strict scheduled GeoSite update");
}

#[tokio::test]
async fn scheduled_and_rejected_geo_downloads_use_system_dns() {
    use xudao_config::DnsServerSpec;

    let data = tempfile::tempdir().unwrap();
    let base = data.path();
    let path = base.join("profile.yaml");
    let origin = TcpListener::bind(LOOPBACK).await.unwrap();
    let dns_trap = UdpSocket::bind(LOOPBACK).await.unwrap();
    let active =
        profile(origin.local_addr().unwrap()).replace("http://127.0.0.1:", "http://localhost:");
    fs::write(&path, &active).unwrap();
    fs::write(base.join("rules.txt"), PROVIDER).unwrap();
    xudao_config::prepare_daemon_config(&path, base, None, &|_, _| Ok(geosite(FIRST)))
        .expect("seed without a hostname lookup")
        .publish()
        .unwrap();
    age_geosite_v1(&base.join(BUNDLE));
    let mut initial = prepare_cached(&path, &origin).await;
    // Only the system resolver should handle localhost. Trap both engine paths.
    let peer = DnsServerSpec::parse(&format!("udp://{}", dns_trap.local_addr().unwrap()));
    initial.loaded.config.dns.nameservers = vec![peer.clone()];
    initial.loaded.config.dns.default_nameservers = vec![peer];
    let engine = build_engine(initial);
    let mut server = Arc::clone(&engine).start().await.expect("server");
    let serve = async {
        serve_geosite(&origin, GEOSITE, &geosite(ROTATED)).await;
        serve_geosite(&origin, REPLACEMENT, &geosite(REJECTED)).await;
    };
    let reload = async {
        while !routes_to_reject(&engine, ROTATED) {
            sleep(Duration::from_millis(10)).await;
        }
        let live = engine.config();
        let candidate = active.replace(GEOSITE, REPLACEMENT);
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
    let mut buf = [0; 512];
    timeout(WAIT, async {
        tokio::select! {
            biased;
            _ = dns_trap.recv_from(&mut buf) => panic!("geo download entered engine DNS"),
            _ = async { tokio::join!(serve, reload) } => {}
        }
    })
    .await
    .expect("both geo downloads must reach the local origin");
}

#[tokio::test]
async fn scheduled_geosite_refresh_updates_live_matchers_and_keeps_last_good_bundle() {
    timeout(Duration::from_secs(12), async {
        let data = tempfile::tempdir().expect("test data directory");
        let path = data.path().join("profile.yaml");
        let provider = data.path().join("rules.txt");
        let bundle = data.path().join(BUNDLE);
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

fn follow_profile(origin: SocketAddr, follow: bool, reject_origin: bool) -> String {
    let flag = if follow {
        "geo-update-follow-mode: true\n"
    } else {
        ""
    };
    let rules = if reject_origin {
        "rules:\n  - 'IP-CIDR,127.0.0.1/32,REJECT'\n  - 'RULE-SET,local,REJECT'\n  - 'MATCH,DIRECT'\n"
    } else {
        "rules:\n  - 'RULE-SET,local,REJECT'\n  - 'MATCH,DIRECT'\n"
    };
    profile(origin)
        .replace("mode: rule\n", &format!("mode: rule\n{flag}"))
        .replace(
            "rules: ['RULE-SET,local,REJECT', 'MATCH,DIRECT']",
            rules.trim_end(),
        )
}

async fn seed_scheduled(
    path: &Path,
    provider: &Path,
    bundle: &Path,
    origin: &TcpListener,
    body: &[u8],
) -> Vec<u8> {
    fs::write(provider, PROVIDER).expect("write local rule provider");
    let (prepared, ()) = tokio::join!(prepare(path), serve_geosite(origin, GEOSITE, body));
    prepared
        .expect("prepare initial GeoSite")
        .publish()
        .expect("seed accepted cache");
    age_geosite_v1(bundle);
    fs::read(bundle).expect("read accepted bundle")
}

#[tokio::test]
async fn scheduled_refresh_opt_in_routing_and_direct_default() {
    timeout(Duration::from_secs(20), async {
        // Opt-in: the active rule rejects the origin, so the refresh must fail
        // without any direct attempt and retain the accepted generation.
        let data = tempfile::tempdir().expect("opt-in data");
        let path = data.path().join("profile.yaml");
        let provider = data.path().join("rules.txt");
        let bundle = data.path().join(BUNDLE);
        let origin = TcpListener::bind(LOOPBACK).await.expect("bind origin");
        let address = origin.local_addr().expect("origin address");
        fs::write(&path, follow_profile(address, true, true)).expect("write opt-in profile");
        let retained = seed_scheduled(&path, &provider, &bundle, &origin, &geosite(FIRST)).await;
        let engine = build_engine(prepare_cached(&path, &origin).await);
        let server = Arc::clone(&engine).start().await.expect("start opt-in");
        assert_generation(&server, FIRST, ROTATED).await;
        assert!(
            timeout(Duration::from_millis(900), origin.accept())
                .await
                .is_err(),
            "opt-in scheduled refresh must not reach a rejected direct origin"
        );
        assert_generation(&server, FIRST, ROTATED).await;
        assert_eq!(
            fs::read(&bundle).expect("retained bundle"),
            retained,
            "rejected origin must retain the accepted cache"
        );
        server.shutdown();

        // Opt-in success: allowed origin refreshes through the routed fetcher.
        let data = tempfile::tempdir().expect("opt-in success data");
        let path = data.path().join("profile.yaml");
        let provider = data.path().join("rules.txt");
        let bundle = data.path().join(BUNDLE);
        let origin = TcpListener::bind(LOOPBACK).await.expect("bind origin");
        let address = origin.local_addr().expect("origin address");
        fs::write(&path, follow_profile(address, true, false)).expect("write profile");
        seed_scheduled(&path, &provider, &bundle, &origin, &geosite(FIRST)).await;
        let engine = build_engine(prepare_cached(&path, &origin).await);
        let server = Arc::clone(&engine)
            .start()
            .await
            .expect("start opt-in success");
        assert_generation(&server, FIRST, ROTATED).await;
        serve_geosite(&origin, GEOSITE, &geosite(ROTATED)).await;
        timeout(WAIT, async {
            while !routes_to_reject(&server.engine(), ROTATED) {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("opt-in scheduled refresh uses the routed origin");
        server.shutdown();

        // Default: the direct scheduled path ignores the same REJECT rule.
        let data = tempfile::tempdir().expect("default data");
        let path = data.path().join("profile.yaml");
        let provider = data.path().join("rules.txt");
        let bundle = data.path().join(BUNDLE);
        let origin = TcpListener::bind(LOOPBACK).await.expect("bind origin");
        let address = origin.local_addr().expect("origin address");
        fs::write(&path, follow_profile(address, false, true)).expect("write default profile");
        seed_scheduled(&path, &provider, &bundle, &origin, &geosite(FIRST)).await;
        let engine = build_engine(prepare_cached(&path, &origin).await);
        let server = Arc::clone(&engine).start().await.expect("start default");
        assert_generation(&server, FIRST, ROTATED).await;
        serve_geosite(&origin, GEOSITE, &geosite(ROTATED)).await;
        timeout(WAIT, async {
            while !routes_to_reject(&server.engine(), ROTATED) {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("default scheduled refresh uses the direct origin");
        server.shutdown();
    })
    .await
    .expect("scheduled refresh routing test");
}
