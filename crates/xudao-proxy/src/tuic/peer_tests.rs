use std::fs::{self, DirBuilder, File};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::{sleep, timeout};

use super::TuicOutbound;
use crate::{Dialer, HostResolver, Outbound, ProxyError, Target};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
const SERVER_NAME: &str = "tuic-server.example.invalid";
const SNI: &str = "tuic-peer.example.invalid";
const TARGET_NAME: &str = "tuic-echo.example.invalid";
const LISTENER: &str = "tuic-v5-fixture";
const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const CASE_TIMEOUT: Duration = Duration::from_secs(12);
const NO_RELAY_WINDOW: Duration = Duration::from_millis(350);

#[derive(Default)]
struct ProxyResolver(AtomicUsize);

#[async_trait::async_trait]
impl HostResolver for ProxyResolver {
    async fn resolve_proxy_server(&self, host: &str) -> crate::error::Result<Vec<IpAddr>> {
        assert_eq!(host, SERVER_NAME, "only the TUIC server uses client DNS");
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(vec![LOOPBACK.into()])
    }

    async fn resolve_direct(&self, host: &str) -> crate::error::Result<Vec<IpAddr>> {
        panic!("TUIC unexpectedly used the client's direct resolver for {host}");
    }
}

struct Mihomo {
    home: PathBuf,
    child: Option<Child>,
}

impl Mihomo {
    fn new() -> TestResult<Self> {
        let home = std::env::temp_dir()
            .canonicalize()?
            .join(format!("xudao-tuic-v5-{:032x}", rand::random::<u128>()));
        DirBuilder::new().mode(0o700).create(&home)?;
        Ok(Self { home, child: None })
    }

    fn certificates(&self) -> TestResult<CertificateDer<'static>> {
        let root_key = KeyPair::generate()?;
        let mut root = CertificateParams::default();
        root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root.distinguished_name
            .push(DnType::CommonName, "TUIC fixture CA");
        let root = root.self_signed(&root_key)?;

        let leaf_key = KeyPair::generate()?;
        let mut leaf = CertificateParams::new(vec![SNI.to_owned()])?;
        leaf.distinguished_name.push(DnType::CommonName, SNI);
        leaf.extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let leaf = leaf.signed_by(&leaf_key, &root, &root_key)?;
        fs::write(self.home.join("leaf.pem"), leaf.pem())?;
        fs::write(self.home.join("leaf.key"), leaf_key.serialize_pem())?;
        Ok(root.der().clone())
    }

    async fn start(
        &mut self,
        uuid: uuid::Uuid,
        secret: &str,
        tcp_port: u16,
        udp_port: u16,
        dns_port: u16,
    ) -> TestResult<u16> {
        fs::write(
            self.home.join("config.yaml"),
            format!(
                r#"allow-lan: false
ipv6: false
log-level: info
mode: rule
find-process-mode: 'off'
geo-auto-update: false
geox-url:
  geoip: http://127.0.0.1:0/geoip.dat
  geosite: http://127.0.0.1:0/geosite.dat
  mmdb: http://127.0.0.1:0/geoip.metadb
  asn: http://127.0.0.1:0/asn.mmdb
ntp:
  enable: false
profile:
  store-selected: false
  store-fake-ip: false
hosts:
  {TARGET_NAME}: {LOOPBACK}
dns:
  enable: true
  use-hosts: true
  use-system-hosts: false
  default-nameserver: ["{LOOPBACK}:{dns_port}"]
  nameserver: ["{LOOPBACK}:{dns_port}"]
  fallback: []
  fallback-filter:
    geoip: false
rules:
  - AND,((NETWORK,TCP),(DST-PORT,{tcp_port}),(DOMAIN,{TARGET_NAME})),DIRECT
  - AND,((NETWORK,TCP),(DST-PORT,{tcp_port}),(IP-CIDR,{LOOPBACK}/32,no-resolve)),DIRECT
  - AND,((NETWORK,UDP),(DST-PORT,{udp_port}),(DOMAIN,{TARGET_NAME})),DIRECT
  - AND,((NETWORK,UDP),(DST-PORT,{udp_port}),(IP-CIDR,{LOOPBACK}/32,no-resolve)),DIRECT
  - MATCH,REJECT
listeners:
  - name: {LISTENER}
    type: tuic
    listen: {LOOPBACK}
    certificate: leaf.pem
    private-key: leaf.key
    alpn: [h3]
    max-udp-relay-packet-size: 1000
    users:
      {uuid}: '{secret}'
"#
            ),
        )?;
        let binary = std::env::var_os("MIHOMO_BIN").unwrap_or_else(|| "/usr/bin/mihomo".into());
        let binary = fs::canonicalize(binary)?;
        let log = File::create(self.home.join("mihomo.log"))?;
        self.child = Some(
            Command::new(binary)
                .env_clear()
                .env("HOME", &self.home)
                .current_dir(&self.home)
                .arg("-d")
                .arg(&self.home)
                .args(["-f", "config.yaml"])
                .stdin(Stdio::null())
                .stdout(log.try_clone()?)
                .stderr(log)
                .spawn()?,
        );

        // With no port in the listener config, Mihomo binds UDP port 0 and
        // logs the actual address only after the listener has started.
        let ready = format!("Tuic[{LISTENER}] proxy listening at: ");
        let bind_error = format!("Listener {LISTENER} listen err:");
        let address = timeout(STARTUP_TIMEOUT, async {
            loop {
                if let Some(status) = self.child.as_mut().expect("Mihomo child").try_wait()? {
                    return Err(format!("Mihomo exited during startup with {status}").into());
                }
                let log = fs::read_to_string(self.home.join("mihomo.log"))?;
                for line in log.lines().filter(|line| line.ends_with('"')) {
                    if let Some((_, address)) = line.split_once(&ready) {
                        return Ok::<SocketAddrV4, Box<dyn std::error::Error>>(
                            address.trim_end_matches('"').parse()?,
                        );
                    }
                    if line.contains(&bind_error) {
                        return Err("Mihomo failed to start the TUIC listener".into());
                    }
                }
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .map_err(|_| "Mihomo TUIC listener did not become ready")??;
        assert_eq!(*address.ip(), LOOPBACK);
        assert!(![0, tcp_port, udp_port, dns_port].contains(&address.port()));
        match std::net::UdpSocket::bind(address) {
            Err(error) if error.kind() == ErrorKind::AddrInUse => Ok(address.port()),
            Err(error) => Err(error.into()),
            Ok(_) => Err(format!("Mihomo listener did not hold UDP address {address}").into()),
        }
    }
}

impl Drop for Mihomo {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }

        if let Err(error) = fs::remove_dir_all(&self.home) {
            eprintln!("Could not remove Mihomo fixture directory: {error}");
        }
    }
}

async fn tcp_echo(
    outbound: &Outbound,
    target: &Target,
    dialer: &Dialer,
    echo: &TcpListener,
) -> TestResult {
    let payload: Vec<u8> = (0..65_553).map(|index| (index % 251) as u8).collect();
    let limit = (payload.len() + 1) as u64;
    let client = async {
        let mut stream = outbound.connect(target, dialer).await?;
        stream.write_all(&payload).await?;
        stream.shutdown().await?;
        let mut received = Vec::new();
        stream.take(limit).read_to_end(&mut received).await?;
        assert!(received == payload, "TCP reply changed after half-close");
        Ok::<(), ProxyError>(())
    };
    let server = async {
        let (mut stream, _) = echo.accept().await?;
        let mut received = Vec::new();
        // Wait for EOF before replying so the exchange requires a TCP FIN.
        (&mut stream).take(limit).read_to_end(&mut received).await?;
        assert!(
            received == payload,
            "TCP echo target received different data"
        );
        stream.write_all(&received).await?;
        stream.shutdown().await?;
        Ok::<(), ProxyError>(())
    };
    tokio::try_join!(client, server)?;
    Ok(())
}

async fn udp_echo(
    outbound: &Outbound,
    target: &Target,
    dialer: &Dialer,
    echo: &UdpSocket,
) -> TestResult {
    let fragmented: Vec<u8> = (0..8_192).map(|index| (index % 251) as u8).collect();
    let mut session = outbound.connect_udp(target, dialer).await?;
    let mut buffer = vec![0; fragmented.len() + 1];
    // 8192 bytes requires several native TUIC datagrams in each direction.
    for payload in [b"tuic-udp".as_slice(), &fragmented] {
        session.send(payload).await?;
        let (len, source) = echo.recv_from(&mut buffer).await?;
        assert!(
            &buffer[..len] == payload,
            "UDP echo target received different data"
        );
        echo.send_to(&buffer[..len], source).await?;
        assert!(session.recv().await? == payload, "UDP reply changed");
    }
    Ok(())
}

async fn dns_exchange(
    outbound: &Outbound,
    target: &Target,
    dialer: &Dialer,
    dns: &UdpSocket,
) -> TestResult {
    // A single A question for echo.test and a loopback address answer.
    let query = b"\xab\xcd\x01\x00\0\x01\0\0\0\0\0\0\x04echo\x04test\0\0\x01\0\x01";
    let mut answer = query.to_vec();
    answer[2..4].copy_from_slice(&[0x81, 0x80]);
    answer[7] = 1;
    answer.extend_from_slice(b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\x7f\0\0\x01");
    let mut session = outbound.connect_udp(target, dialer).await?;
    session.send(query).await?;
    let mut buf = [0; 512];
    let (len, from) = dns.recv_from(&mut buf).await?;
    assert_eq!(&buf[..len], query);
    dns.send_to(&answer, from).await?;
    assert_eq!(session.recv().await?, answer);
    Ok(())
}

async fn reject(
    outbound: &Outbound,
    dialer: &Dialer,
    tcp_target: &Target,
    udp_target: &Target,
    tcp: &TcpListener,
    udp: &UdpSocket,
) -> TestResult {
    let tcp_io = async {
        let mut stream = outbound.connect(tcp_target, dialer).await?;
        stream.write_all(b"must not reach TCP echo").await?;
        stream.shutdown().await?;
        stream.read_u8().await?;
        Ok::<(), ProxyError>(())
    };
    let udp_io = async {
        let mut session = outbound.connect_udp(udp_target, dialer).await?;
        session.send(b"must not reach UDP echo").await?;
        session.recv().await?;
        Ok::<(), ProxyError>(())
    };
    // TUIC has no authentication ACK, so attempt application I/O after setup.
    let refused = async {
        let (tcp_result, udp_result) = tokio::join!(tcp_io, udp_io);
        let tcp_error = tcp_result.err().ok_or("TCP returned application data")?;
        let udp_error = udp_result.err().ok_or("UDP returned application data")?;
        sleep(NO_RELAY_WINDOW).await;
        eprintln!("  TCP refused ({tcp_error}); UDP refused ({udp_error}); no echo traffic");
        Ok(())
    };
    let mut byte = [0];
    tokio::select! {
        biased;
        stream = tcp.accept() => {
            stream?;
            Err("unexpected connection at the TCP echo target".into())
        }
        packet = udp.recv_from(&mut byte) => {
            packet?;
            Err("unexpected datagram at the UDP echo target".into())
        }
        result = refused => result,
    }
}

async fn case(name: &str, test: impl Future<Output = TestResult>) -> TestResult {
    timeout(CASE_TIMEOUT, test)
        .await
        .map_err(|_| format!("{name}: timed out"))?
        .map_err(|error| format!("{name}: {error}"))?;
    eprintln!("TUIC interop {name}: PASS");
    Ok(())
}

async fn exercise(peer: &mut Mihomo) -> TestResult {
    let udp = UdpSocket::bind((LOOPBACK, 0)).await?;
    let dns = UdpSocket::bind((LOOPBACK, 0)).await?;
    // Reserve the TCP echo port in the UDP namespace so the kernel cannot
    // give Mihomo or either UDP fixture the same port number.
    let (tcp, _port_guard) = loop {
        let tcp = TcpListener::bind((LOOPBACK, 0)).await?;
        match UdpSocket::bind(tcp.local_addr()?).await {
            Ok(guard) => break (tcp, guard),
            Err(error) if error.kind() == ErrorKind::AddrInUse => continue,
            Err(error) => return Err(error.into()),
        }
    };
    let tcp_port = tcp.local_addr()?.port();
    let udp_port = udp.local_addr()?.port();
    let dns_port = dns.local_addr()?.port();
    let uuid = uuid::Builder::from_random_bytes(rand::random()).into_uuid();
    let secret = hex::encode(rand::random::<[u8; 24]>());
    let root = peer.certificates()?;
    let peer_port = peer
        .start(uuid, &secret, tcp_port, udp_port, dns_port)
        .await?;
    eprintln!("Mihomo TUIC v5 bound UDP {LOOPBACK}:{peer_port}");

    let resolver = Arc::new(ProxyResolver::default());
    let dialer = Dialer::new(None, Some(resolver.clone()));
    let outbound = |server: &str, secret: &str, sni: &str, trust_root| {
        let outbound = TuicOutbound::new(server, peer_port, *uuid.as_bytes(), secret, Some(sni));
        if trust_root {
            outbound.with_test_root(root.clone()).map(Outbound::Tuic)
        } else {
            Ok(Outbound::Tuic(outbound))
        }
    };
    let domain_tcp = Target::parse_authority(&format!("{TARGET_NAME}:{tcp_port}"))?;
    let domain_udp = Target::parse_authority(&format!("{TARGET_NAME}:{udp_port}"))?;
    let literal_tcp = Target::parse_authority(&tcp.local_addr()?.to_string())?;
    let literal_udp = Target::parse_authority(&udp.local_addr()?.to_string())?;

    let named = outbound(SERVER_NAME, &secret, SNI, true)?;
    case(
        "TCP domain integrity and half-close",
        tcp_echo(&named, &domain_tcp, &dialer, &tcp),
    )
    .await?;
    case(
        "native UDP domain small and fragmented",
        udp_echo(&named, &domain_udp, &dialer, &udp),
    )
    .await?;
    assert_eq!(resolver.0.load(Ordering::Relaxed), 2);
    eprintln!("TUIC interop configured proxy-server DNS: PASS");

    let wrong_secret = format!("{secret}-wrong");
    let loopback = LOOPBACK.to_string();
    for (name, secret, sni, trusted) in [
        ("wrong SNI", secret.as_str(), "wrong.example.invalid", true),
        ("untrusted CA", secret.as_str(), SNI, false),
        ("bad authentication", wrong_secret.as_str(), SNI, true),
    ] {
        let rejected = outbound(&loopback, secret, sni, trusted)?;
        case(
            name,
            reject(&rejected, &dialer, &literal_tcp, &literal_udp, &tcp, &udp),
        )
        .await?;
    }

    let literal = outbound(&loopback, &secret, SNI, true)?;
    case(
        "TCP literal integrity and half-close",
        tcp_echo(&literal, &literal_tcp, &dialer, &tcp),
    )
    .await?;
    case(
        "native UDP literal small and fragmented",
        udp_echo(&literal, &literal_udp, &dialer, &udp),
    )
    .await?;
    case(
        "proxied DNS question and answer",
        dns_exchange(&literal, &literal_udp, &dialer, &udp),
    )
    .await?;
    assert_eq!(
        resolver.0.load(Ordering::Relaxed),
        2,
        "literal peer bypasses DNS"
    );
    let mut byte = [0];
    assert!(
        timeout(NO_RELAY_WINDOW, dns.recv_from(&mut byte))
            .await
            .is_err(),
        "Mihomo used the fallback DNS sink despite the hosts entry"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "run tests/interop/run-tuic-v5.sh with localhost socket access and Mihomo 1.19.34"]
async fn mihomo_tuic_v5() {
    let mut peer = Mihomo::new().expect("create isolated Mihomo home");
    if let Err(error) = exercise(&mut peer).await {
        panic!("Mihomo TUIC v5 interop failed: {error}");
    }
}
