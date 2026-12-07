use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use xudao_proxy::{Dialer, HostResolver, Outbound, ProxyError, Target};

#[derive(Default)]
struct FakeResolver {
    calls: Mutex<Vec<(&'static str, String)>>,
}

impl FakeResolver {
    fn calls(&self) -> Vec<(&'static str, String)> {
        self.calls.lock().expect("resolve log").clone()
    }
}

#[async_trait]
impl HostResolver for FakeResolver {
    async fn resolve_proxy_server(&self, host: &str) -> Result<Vec<IpAddr>, ProxyError> {
        self.calls
            .lock()
            .expect("resolve log")
            .push(("proxy", host.to_string()));
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }

    async fn resolve_direct(&self, host: &str) -> Result<Vec<IpAddr>, ProxyError> {
        self.calls
            .lock()
            .expect("resolve log")
            .push(("direct", host.to_string()));
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }
}

#[tokio::test]
async fn proxy_server_hostname_uses_the_proxy_resolver() {
    let resolver = Arc::new(FakeResolver::default());
    let proxy = socks5_echo_server().await;
    let outbound = Outbound::Socks5 {
        server: "proxy.test".to_string(),
        port: proxy.port(),
        username: None,
        password: None,
    };
    let resolver_trait: Arc<dyn HostResolver> = resolver.clone();
    let dialer = Dialer::new(None, Some(resolver_trait));
    let target = Target::parse_authority("192.0.2.10:443").expect("target");

    let mut stream = outbound.connect(&target, &dialer).await.expect("connect");

    stream.write_all(b"ping").await.expect("write");
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.expect("read");
    assert_eq!(&reply, b"ping");
    assert_eq!(resolver.calls(), vec![("proxy", "proxy.test".to_string())]);
}

#[tokio::test]
async fn direct_hostname_uses_the_direct_resolver() {
    let resolver = Arc::new(FakeResolver::default());
    let echo = echo_server().await;
    let target = Target::parse_authority(&format!("direct.test:{}", echo.port())).expect("target");
    let resolver_trait: Arc<dyn HostResolver> = resolver.clone();
    let dialer = Dialer::new(None, Some(resolver_trait));

    let mut stream = Outbound::Direct
        .connect(&target, &dialer)
        .await
        .expect("connect");
    stream.write_all(b"direct").await.expect("write");
    let mut reply = [0u8; 6];
    stream.read_exact(&mut reply).await.expect("read");
    assert_eq!(&reply, b"direct");
    assert_eq!(
        resolver.calls(),
        vec![("direct", "direct.test".to_string())]
    );
}

#[tokio::test]
async fn dialer_falls_back_to_the_system_resolver() {
    let echo = echo_server().await;
    let target = Target::parse_authority(&format!("localhost:{}", echo.port())).expect("target");
    let mut stream = Outbound::Direct
        .connect(&target, &Dialer::default())
        .await
        .expect("connect");
    stream.write_all(b"system").await.expect("write");
    let mut reply = [0u8; 6];
    stream.read_exact(&mut reply).await.expect("read");
    assert_eq!(&reply, b"system");
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
    let address = listener.local_addr().expect("echo address");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.into_split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    address
}

async fn socks5_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("socks bind");
    let address = listener.local_addr().expect("socks address");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = socks5_session(stream).await;
            });
        }
    });
    address
}

async fn socks5_session(mut stream: TcpStream) -> Result<(), std::io::Error> {
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    let mut methods = vec![0u8; greeting[1] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[0x05, 0x00]).await?;

    let mut request = [0u8; 4];
    stream.read_exact(&mut request).await?;
    let remaining = match request[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            length[0] as usize + 2
        }
        _ => return Ok(()),
    };
    let mut rest = vec![0u8; remaining];
    stream.read_exact(&mut rest).await?;
    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    let (mut reader, mut writer) = stream.into_split();
    tokio::io::copy(&mut reader, &mut writer).await?;
    Ok(())
}
