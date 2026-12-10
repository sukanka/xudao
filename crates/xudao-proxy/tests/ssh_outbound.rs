use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use russh::Channel;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{self, Auth, ChannelOpenHandle, VerifiedPublicKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use xudao_proxy::{Dialer, HostResolver, Outbound, ProxyError, SshOutbound, Target};

const SSH_HOST: &str = "ssh-peer.invalid";
const USER: &str = "test-user";
const TEST_CREDENTIAL: &str = "test-only-credential";
const TEST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Password,
    PublicKey,
    Destination(String, u32),
}

struct Peer {
    accepted_key: Option<PublicKey>,
    events: UnboundedSender<Event>,
}

impl server::Handler for Peer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, credential: &str) -> Result<Auth, Self::Error> {
        let _ = self.events.send(Event::Password);
        Ok(if user == USER && credential == TEST_CREDENTIAL {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let _ = self.events.send(Event::PublicKey);
        Ok(
            if user == USER
                && self
                    .accepted_key
                    .as_ref()
                    .is_some_and(|accepted| accepted.key_data() == key.public_key.key_data())
            {
                Auth::Accept
            } else {
                Auth::reject()
            },
        )
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        host: &str,
        port: u32,
        _originator_host: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let _ = self.events.send(Event::Destination(host.to_owned(), port));
        reply.accept().await;
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            let mut message = [0; 4];
            stream.read_exact(&mut message).await?;
            assert_eq!(stream.read(&mut [0]).await?, 0);
            stream.write_all(&message).await?;
            stream.shutdown().await
        });
        Ok(())
    }
}

struct Resolver;

#[async_trait]
impl HostResolver for Resolver {
    async fn resolve_proxy_server(&self, host: &str) -> xudao_proxy::Result<Vec<IpAddr>> {
        assert_eq!(host, SSH_HOST);
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }

    async fn resolve_direct(&self, host: &str) -> xudao_proxy::Result<Vec<IpAddr>> {
        panic!("unexpected local destination lookup for {host}");
    }
}

fn test_key(seed: u8) -> PrivateKey {
    PrivateKey::new(Ed25519Keypair::from_seed(&[seed; 32]).into(), "test-only").expect("test key")
}

async fn peer(
    accepted_key: Option<PublicKey>,
) -> (SocketAddr, UnboundedReceiver<Event>, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback bind");
    let address = listener.local_addr().expect("peer address");
    let (events, rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let config = server::Config {
            keys: vec![test_key(1)],
            auth_rejection_time: Duration::ZERO,
            ..server::Config::default()
        };
        let Ok((_handle, session)) = server::start_stream(
            Arc::new(config),
            socket,
            Peer {
                accepted_key,
                events,
            },
        )
        .await
        else {
            return;
        };
        let _ = session.await;
    });
    (address, rx, task)
}

fn client(
    peer: SocketAddr,
    pin: u8,
    credential: Option<&str>,
    key: Option<PrivateKey>,
) -> Outbound {
    let mut pinned = test_key(pin).public_key().clone();
    pinned.set_comment("local pin comment");
    Outbound::Ssh(SshOutbound::new(
        SSH_HOST.into(),
        peer.port(),
        USER.into(),
        credential.map(str::to_owned),
        key.map(Arc::new),
        Arc::from([pinned]),
        vec![Algorithm::Ed25519],
    ))
}

fn dialer() -> Dialer {
    Dialer::new(None, Some(Arc::new(Resolver)))
}

async fn relay(client: &Outbound, authority: &str) {
    let target = Target::parse_authority(authority).expect("test destination");
    timeout(TEST_TIMEOUT, async {
        let mut stream = client
            .connect(&target, &dialer())
            .await
            .expect("SSH connect");
        stream.write_all(b"ping").await.expect("write through SSH");
        stream.shutdown().await.expect("send SSH EOF");
        let mut reply = Vec::new();
        stream
            .read_to_end(&mut reply)
            .await
            .expect("read through SSH");
        assert_eq!(reply, b"ping");
    })
    .await
    .expect("local SSH relay deadline");
}

#[tokio::test]
async fn carries_original_domain_and_ipv6_with_each_auth_method() {
    let (address, mut events, task) = peer(None).await;
    relay(
        &client(address, 1, Some(TEST_CREDENTIAL), None),
        "target.invalid:8443",
    )
    .await;
    assert_eq!(events.try_recv().expect("authentication"), Event::Password);
    assert_eq!(
        events.try_recv().expect("channel request"),
        Event::Destination("target.invalid".into(), 8443)
    );
    task.abort();

    let key = test_key(2);
    let (address, mut events, task) = peer(Some(key.public_key().clone())).await;
    relay(&client(address, 1, None, Some(key)), "[2001:db8::7]:8080").await;
    assert_eq!(events.try_recv().expect("authentication"), Event::PublicKey);
    assert_eq!(
        events.try_recv().expect("channel request"),
        Event::Destination("2001:db8::7".into(), 8080)
    );
    task.abort();
}

#[tokio::test]
async fn rejects_wrong_host_key_before_authentication_and_rejects_udp() {
    let (address, mut events, task) = peer(None).await;
    let client = client(address, 3, Some(TEST_CREDENTIAL), None);
    let target = Target::parse_authority("target.invalid:443").expect("test destination");
    let error = timeout(TEST_TIMEOUT, client.connect(&target, &dialer()))
        .await
        .expect("local SSH deadline")
        .err()
        .expect("untrusted host key");
    assert!(error.to_string().contains("[ssh-host-key]"), "{error}");
    assert!(
        events.try_recv().is_err(),
        "untrusted peer saw authentication"
    );
    assert!(
        matches!(client.connect_udp(&target, &dialer()).await, Err(ProxyError::Unsupported(message)) if message.contains("[ssh-udp]"))
    );
    task.abort();
}

#[tokio::test]
async fn handles_authentication_rejection_and_password_fallback() {
    let (address, mut events, task) = peer(None).await;
    let wrong_credential = "test-wrong-credential";
    let rejecting_client = client(address, 1, Some(wrong_credential), None);
    let target = Target::parse_authority("target.invalid:443").expect("test destination");
    let error = timeout(TEST_TIMEOUT, rejecting_client.connect(&target, &dialer()))
        .await
        .expect("local SSH deadline")
        .err()
        .expect("rejected authentication");
    assert!(error.to_string().contains("[ssh-auth]"), "{error}");
    assert!(!format!("{error:?}").contains(wrong_credential));
    assert_eq!(events.try_recv().expect("authentication"), Event::Password);
    assert!(
        events.try_recv().is_err(),
        "channel opened despite failed auth"
    );
    task.abort();

    let (address, mut events, task) = peer(None).await;
    relay(
        &client(address, 1, Some(TEST_CREDENTIAL), Some(test_key(2))),
        "target.invalid:443",
    )
    .await;
    assert_eq!(
        events.try_recv().expect("first authentication"),
        Event::PublicKey
    );
    assert_eq!(
        events.try_recv().expect("second authentication"),
        Event::Password
    );
    assert_eq!(
        events.try_recv().expect("channel request"),
        Event::Destination("target.invalid".into(), 443)
    );
    task.abort();
}
